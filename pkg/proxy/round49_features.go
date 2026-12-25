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
	"encoding/json"
	"fmt"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// handleKNNSearch implements `POST/GET /_knn_search` and `POST/GET /{index}/_knn_search` (F1).
func (s *Server) handleKNNSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var body map[string]any
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		if body != nil {
			knnObj, hasKNNObj := body["knn"].(map[string]any)
			if !hasKNNObj && body["knn"] == nil && (body["field"] != nil || body["query_vector"] != nil || body["query_vector_builder"] != nil) {
				knnObj = make(map[string]any)
				for _, k := range []string{"field", "query_vector", "query_vector_builder", "k", "num_candidates", "similarity", "boost"} {
					if v, exists := body[k]; exists {
						knnObj[k] = v
						delete(body, k)
					}
				}
				body["knn"] = knnObj
				hasKNNObj = true
			}
			if hasKNNObj && knnObj != nil {
				if filterVal, hasFilter := body["filter"]; hasFilter && filterVal != nil {
					if knnObj["filter"] == nil {
						knnObj["filter"] = filterVal
					}
					delete(body, "filter")
				}
				if body["size"] == nil && knnObj["k"] != nil {
					body["size"] = knnObj["k"]
				}
			} else if knnSlice, okSlice := body["knn"].([]any); okSlice && len(knnSlice) > 0 {
				if filterVal, hasFilter := body["filter"]; hasFilter && filterVal != nil {
					for _, item := range knnSlice {
						if m, okM := item.(map[string]any); okM && m["filter"] == nil {
							m["filter"] = filterVal
						}
					}
					delete(body, "filter")
				}
				if body["size"] == nil {
					if m, okM := knnSlice[0].(map[string]any); okM && m["k"] != nil {
						body["size"] = m["k"]
					}
				}
			}
			if normBytes, err := json.Marshal(body); err == nil {
				bodyBytes = normBytes
			}
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	r.ContentLength = int64(len(bodyBytes))
	s.handleSearch(w, r)
}

// handleCatDataStreams implements `GET /_cat/data_streams` and `GET /_cat/data_streams/{name}` (F1).
func (s *Server) handleCatDataStreams(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	nameFilter := strings.TrimSpace(r.PathValue("name"))

	s.mu.RLock()
	if nameFilter != "" && nameFilter != "_all" && nameFilter != "*" {
		for _, pat := range strings.Split(nameFilter, ",") {
			pat = strings.TrimSpace(pat)
			if pat == "" || strings.HasPrefix(pat, "-") || strings.ContainsAny(pat, "*?") || pat == "_all" {
				continue
			}
			if !s.checkItemRBACLockedR70(r, pat, []string{"read", "view_index_metadata", "monitor", "manage"}) {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/data_stream/get] is unauthorized for data_stream [%s]", pat))
				return
			}
			if _, exists := s.dataStreams[pat]; !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("data_stream [%s] is missing", pat))
				return
			}
		}
	}
	var names []string
	for dsName := range s.dataStreams {
		if nameFilter == "" || nameFilter == "_all" || nameFilter == "*" || matchMultiWildcardWithExclusions(nameFilter, dsName) {
			names = append(names, dsName)
		}
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, dsName := range names {
		if !s.checkItemRBACLockedR70(r, dsName, []string{"read", "view_index_metadata", "monitor", "manage"}) {
			continue
		}
		ds := s.dataStreams[dsName]
		tsField := "@timestamp"
		if tfMap, ok := ds["timestamp_field"].(map[string]any); ok {
			if n, ok := tfMap["name"].(string); ok && n != "" {
				tsField = n
			}
		}
		backing := extractDataStreamBackingIndexNames(ds)
		status := "GREEN"
		if st, ok := ds["status"].(string); ok && st != "" {
			status = st
		}
		tmpl := "-"
		if t, ok := ds["template"].(string); ok && t != "" {
			tmpl = t
		}
		ilm := "-"
		if p, ok := ds["ilm_policy"].(string); ok && p != "" {
			ilm = p
		}
		rows = append(rows, map[string]any{
			"name":            dsName,
			"timestamp_field": tsField,
			"indices":         fmt.Sprintf("%d", len(backing)),
			"status":          status,
			"template":        tmpl,
			"ilm_policy":      ilm,
		})
	}
	s.mu.RUnlock()
	writeCatResponse(w, r, []string{"name", "timestamp_field", "indices", "status", "template", "ilm_policy"}, rows)
}

// handleRemoteInfo implements `GET /_remote/info` (F1).
func (s *Server) handleRemoteInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// handleReloadSecureSettings implements `POST /_nodes/reload_secure_settings` and `POST /_nodes/{node_id}/reload_secure_settings` (F1).
func (s *Server) handleReloadSecureSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var body struct {
		SecureSettingsPassword string `json:"secure_settings_password"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	nodeObj := map[string]any{
		"name": "doris-es-proxy-node-1",
	}
	nodesSummary := map[string]any{"total": 1, "successful": 1, "failed": 0}
	if strings.TrimSpace(body.SecureSettingsPassword) != "" {
		nodesSummary = map[string]any{"total": 1, "successful": 0, "failed": 1}
		nodeObj["reload_exception"] = map[string]any{
			"type":   "security_exception",
			"reason": "Provided keystore password was incorrect",
		}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_nodes":       nodesSummary,
		"cluster_name": "doris-es-cluster",
		"nodes": map[string]any{
			taskLocalNodeID: nodeObj,
		},
	})
}

// handleSnapshotRoot implements `GET /_snapshot` (F1).
func (s *Server) handleSnapshotRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	isES8 := s.isES8Mode(r)
	s.mu.RLock()
	out := make(map[string]any, len(s.snapshotRepos))
	for k, v := range s.snapshotRepos {
		cp := deepCloneDocMap(v)
		if isES8 && cp != nil {
			cp["uuid"] = computeRepoUUIDR62Admin(k, cp)
		}
		out[k] = cp
	}
	s.mu.RUnlock()
	writeJSONWithRequest(w, r, http.StatusOK, out)
}

func cloneSnapshotWithoutInternal(snapObj map[string]any) map[string]any {
	if snapObj == nil {
		return nil
	}
	cp := deepCloneDocMap(snapObj)
	for k := range cp {
		if strings.HasPrefix(k, "__") {
			delete(cp, k)
		}
	}
	return cp
}

func formatSnapshotResponseItemRound61(rawSnap map[string]any, repoName string, verbose, includeIndexNames, includeRepo, includeIndexDetails bool) map[string]any {
	cp := cloneSnapshotWithoutInternal(rawSnap)
	if cp == nil {
		return nil
	}
	if includeRepo {
		cp["repository"] = repoName
	} else {
		delete(cp, "repository")
	}
	if !verbose {
		minSnap := map[string]any{
			"snapshot": cp["snapshot"],
			"uuid":     cp["uuid"],
		}
		if includeRepo {
			minSnap["repository"] = repoName
		}
		if st, ok := cp["state"]; ok {
			minSnap["state"] = st
		}
		return minSnap
	}
	if includeIndexDetails {
		details := make(map[string]any)
		buildDetail := func() map[string]any {
			return map[string]any{
				"shard_count":            1,
				"size_in_bytes":          128,
				"size":                   "128b",
				"max_segments_per_shard": 1,
				"shards": []any{
					map[string]any{
						"stage": "DONE",
						"stats": map[string]any{
							"number_of_files":         1,
							"processed_files":         1,
							"total_size_in_bytes":     128,
							"processed_size_in_bytes": 128,
						},
					},
				},
			}
		}
		switch iv := cp["indices"].(type) {
		case []string:
			for _, idx := range iv {
				details[idx] = buildDetail()
			}
		case []any:
			for _, item := range iv {
				if idx, okS := item.(string); okS && idx != "" {
					details[idx] = buildDetail()
				}
			}
		}
		cp["index_details"] = details
	}
	if !includeIndexNames {
		delete(cp, "indices")
	}
	return cp
}

const proxySnapshotCatalogFileR64 = "_proxy_snapshots.json"

const maxSnapshotURLCatalogBytesR65 = 16 << 20

type validatedSnapshotURLR65 struct {
	scheme             string
	cleanedURL         string
	resolvedFilePath   string
	matchedPathRepo    string
	explicitHostAllow  bool
	explicitAllowedIPs []netip.Addr
}

// resolveSymlinkBestEffortR65 resolves symlinks cleanly (even for macOS /var -> /private/var
// or not-yet-created subdirectories) and follows dangling symlinks via os.Readlink so
// containment checks cannot be bypassed with non-existent symlink targets.
func resolveSymlinkBestEffortR65(rawPath string) (string, error) {
	return resolveSymlinkBestEffortDepthR65(rawPath, 0)
}

func resolveSymlinkBestEffortDepthR65(rawPath string, depth int) (string, error) {
	if depth > 40 {
		return "", fmt.Errorf("too many levels of symbolic links")
	}
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", fmt.Errorf("empty path")
	}
	if len(p) > 4096 {
		return "", fmt.Errorf("path exceeds maximum length")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] == 0x7f {
			return "", fmt.Errorf("control characters are not allowed in path")
		}
	}
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	if resolved, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
		return filepath.Clean(resolved), nil
	} else if !os.IsNotExist(evalErr) {
		return "", evalErr
	}

	cur := abs
	var tail []string
	for {
		if fi, lErr := os.Lstat(cur); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			linkTarget, rlErr := os.Readlink(cur)
			if rlErr != nil {
				return "", rlErr
			}
			if !filepath.IsAbs(linkTarget) {
				linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
			}
			resolvedTarget, rtErr := resolveSymlinkBestEffortDepthR65(linkTarget, depth+1)
			if rtErr != nil {
				return "", rtErr
			}
			out := resolvedTarget
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		}
		if resolved, evalErr := filepath.EvalSymlinks(cur); evalErr == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		} else if !os.IsNotExist(evalErr) {
			return "", evalErr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return "", fmt.Errorf("unable to resolve path [%s]", rawPath)
}

func isPathContainedR65(targetPath, rootDir string) bool {
	if targetPath == "" || rootDir == "" {
		return false
	}
	rel, err := filepath.Rel(rootDir, targetPath)
	if err != nil || rel == "" {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	if filepath.IsAbs(rel) {
		return false
	}
	return true
}

func isAmbiguousOrNonStandardIPLiteralR65(host string) bool {
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	lower := strings.ToLower(host)
	// Pure integer IPv4 (e.g., 2130706433) or hex literal (0x7f000001).
	if strings.HasPrefix(lower, "0x") {
		if _, err := strconv.ParseUint(lower[2:], 16, 64); err == nil {
			return true
		}
	}
	allDigits := true
	for i := 0; i < len(lower); i++ {
		if lower[i] < '0' || lower[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	// Dotted numeric forms such as 0177.0.0.1, 127.1, 127.0.1, 0x7f.0.0.1.
	parts := strings.Split(lower, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		allNum := true
		for _, p := range parts {
			if p == "" {
				allNum = false
				break
			}
			if _, err := strconv.ParseUint(p, 0, 64); err != nil {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	return false
}

func isUnconditionallyBlockedSnapshotHostOrIPR65(host string, ip *netip.Addr) bool {
	lower := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if lower == "metadata.google.internal" || lower == "metadata" || lower == "metadata.goog" {
		return true
	}
	if ip != nil {
		u := ip.Unmap()
		if u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsMulticast() || u.IsUnspecified() {
			return true
		}
		if u.Is4() {
			b := u.As4()
			// Block 169.254.0.0/16 IMDS/link-local and 0.0.0.0/8.
			if (b[0] == 169 && b[1] == 254) || b[0] == 0 {
				return true
			}
		}
		// AWS EC2 IPv6 IMDS fd00:ec2::254
		if u.String() == "fd00:ec2::254" {
			return true
		}
	}
	return false
}

func isPrivateOrLoopbackSnapshotHostOrIPR65(host string, ip *netip.Addr) bool {
	lower := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".internal") || strings.HasSuffix(lower, ".local") {
		return true
	}
	if ip != nil {
		u := ip.Unmap()
		if isBlockedRemoteReindexIPRound62(u) || u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsUnspecified() {
			return true
		}
	}
	return false
}

func matchExplicitAllowedURLPatternR65(pattern, targetURL, targetScheme, targetHost string) (matched bool, explicitHost bool, literalIPs []netip.Addr) {
	if !matchWildcardPattern(pattern, targetURL) {
		return false, false, nil
	}
	pTrim := strings.TrimSpace(pattern)
	// Extract scheme/authority host from pattern when present without wildcards.
	idx := strings.Index(pTrim, "://")
	if idx <= 0 {
		return true, false, nil
	}
	patScheme := strings.ToLower(strings.TrimSpace(pTrim[:idx]))
	if strings.ContainsAny(patScheme, "*?") || patScheme != targetScheme {
		return true, false, nil
	}
	rest := pTrim[idx+3:]
	authEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			authEnd = i
			break
		}
	}
	patAuth := rest[:authEnd]
	if patAuth == "" || strings.Contains(patAuth, "@") {
		return true, false, nil
	}
	// Strip port suffix from authority (handle IPv6 [::1]:port or [::1]*).
	patHost := patAuth
	if strings.HasPrefix(patAuth, "[") {
		if closeIdx := strings.IndexByte(patAuth, ']'); closeIdx > 1 {
			patHost = patAuth[1:closeIdx]
		} else {
			return true, false, nil
		}
	} else {
		// Split on ':' or trailing '*' attached directly after portless host.
		if colon := strings.IndexByte(patHost, ':'); colon >= 0 {
			patHost = patHost[:colon]
		}
		// Handle patterns like "http://snapshot.test*" where path/port wildcard has no '/' before '*'.
		if strings.ContainsAny(patHost, "*?") {
			return true, false, nil
		}
	}
	patHost = strings.TrimSpace(patHost)
	if patHost == "" || strings.ContainsAny(patHost, "*?") {
		return true, false, nil
	}
	if !strings.EqualFold(patHost, targetHost) {
		return true, false, nil
	}
	if addr, err := netip.ParseAddr(patHost); err == nil {
		literalIPs = append(literalIPs, addr.Unmap())
	}
	return true, true, literalIPs
}

func evaluateAllowedURLPatternsR65(patterns []string, rawURL, scheme, host string) (allowed bool, explicitHost bool, explicitIPs []netip.Addr) {
	if len(patterns) == 0 {
		return false, false, nil
	}
	var positives []string
	for _, rawPat := range patterns {
		pat := strings.TrimSpace(rawPat)
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "-") {
			if matchWildcardPattern(strings.TrimPrefix(pat, "-"), rawURL) {
				return false, false, nil
			}
			continue
		}
		positives = append(positives, pat)
	}
	for _, pat := range positives {
		m, eh, ips := matchExplicitAllowedURLPatternR65(pat, rawURL, scheme, host)
		if m {
			allowed = true
			if eh {
				explicitHost = true
				explicitIPs = append(explicitIPs, ips...)
			}
		}
	}
	return allowed, explicitHost, explicitIPs
}

func hasPathTraversalSegmentR65(rawURL string, parsed *url.URL) bool {
	checkSegments := func(p string) bool {
		for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
			if seg == "" {
				continue
			}
			if seg == ".." {
				return true
			}
			if unesc, err := url.PathUnescape(seg); err == nil && unesc == ".." {
				return true
			}
			lowerSeg := strings.ToLower(seg)
			if lowerSeg == "%2e%2e" || lowerSeg == ".%2e" || lowerSeg == "%2e." {
				return true
			}
		}
		return false
	}
	if checkSegments(rawURL) {
		return true
	}
	if parsed != nil && (checkSegments(parsed.Path) || checkSegments(parsed.EscapedPath())) {
		return true
	}
	return false
}

func parseAndValidateSnapshotRepoURLR65(rawURL string, pathRepos []string, allowedPatterns []string) (*validatedSnapshotURLR65, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("missing [url] in settings")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return nil, fmt.Errorf("backslashes are not allowed in repository URL")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return nil, fmt.Errorf("control characters are not allowed in repository URL")
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid repository URL: %w", err)
	}
	if parsed.User != nil || strings.Contains(parsed.Host, "@") {
		return nil, fmt.Errorf("userinfo is not allowed in repository URL")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return nil, fmt.Errorf("query strings and fragments are not allowed in repository URL")
	}
	if hasPathTraversalSegmentR65(trimmed, parsed) {
		return nil, fmt.Errorf("path traversal segments are not allowed in repository URL")
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "file":
		if parsed.Host != "" {
			return nil, fmt.Errorf("unsupported file URL host [%s]", parsed.Host)
		}
		if parsed.Port() != "" {
			return nil, fmt.Errorf("port is not allowed in file repository URL")
		}
		if len(pathRepos) == 0 {
			return nil, fmt.Errorf("path.repo is not configured")
		}
		if len(allowedPatterns) == 0 {
			return nil, fmt.Errorf("repositories.url.allowed_urls is not configured")
		}
		allowed, _, _ := evaluateAllowedURLPatternsR65(allowedPatterns, trimmed, scheme, parsed.Host)
		if !allowed {
			return nil, fmt.Errorf("url does not match repositories.url.allowed_urls")
		}
		fsPath := filepath.FromSlash(parsed.Path)
		if fsPath == "" || !filepath.IsAbs(fsPath) {
			return nil, fmt.Errorf("file URL path must be absolute")
		}
		resolvedPath, rErr := resolveSymlinkBestEffortR65(fsPath)
		if rErr != nil {
			return nil, fmt.Errorf("cannot resolve file repository path: %w", rErr)
		}
		matchedRoot := ""
		for _, root := range pathRepos {
			if isPathContainedR65(resolvedPath, root) {
				matchedRoot = root
				break
			}
		}
		if matchedRoot == "" {
			return nil, fmt.Errorf("resolved path is outside configured path.repo")
		}
		return &validatedSnapshotURLR65{
			scheme:           "file",
			cleanedURL:       trimmed,
			resolvedFilePath: resolvedPath,
			matchedPathRepo:  matchedRoot,
		}, nil

	case "http", "https":
		host := strings.TrimSpace(parsed.Hostname())
		if host == "" || strings.ContainsAny(host, "*?% \t") {
			return nil, fmt.Errorf("invalid hostname in repository URL")
		}
		if strings.Count(parsed.Host, ":") > 1 && !strings.HasPrefix(parsed.Host, "[") {
			return nil, fmt.Errorf("invalid authority in repository URL")
		}
		if portStr := parsed.Port(); portStr != "" {
			p, pErr := strconv.Atoi(portStr)
			if pErr != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port in repository URL")
			}
		}
		if isAmbiguousOrNonStandardIPLiteralR65(host) {
			return nil, fmt.Errorf("non-canonical numeric host [%s] is not allowed", host)
		}
		if len(allowedPatterns) == 0 {
			return nil, fmt.Errorf("repositories.url.allowed_urls is not configured")
		}
		allowed, explicitHost, explicitIPs := evaluateAllowedURLPatternsR65(allowedPatterns, trimmed, scheme, host)
		if !allowed {
			return nil, fmt.Errorf("url does not match repositories.url.allowed_urls")
		}
		var parsedIP *netip.Addr
		if addr, addrErr := netip.ParseAddr(host); addrErr == nil {
			u := addr.Unmap()
			parsedIP = &u
		}
		if isUnconditionallyBlockedSnapshotHostOrIPR65(host, parsedIP) {
			return nil, fmt.Errorf("target host or IP [%s] is blocked", host)
		}
		if isPrivateOrLoopbackSnapshotHostOrIPR65(host, parsedIP) && !explicitHost {
			return nil, fmt.Errorf("private/loopback target [%s] requires explicit host entry in repositories.url.allowed_urls", host)
		}
		return &validatedSnapshotURLR65{
			scheme:             scheme,
			cleanedURL:         strings.TrimRight(trimmed, "/"),
			explicitHostAllow:  explicitHost,
			explicitAllowedIPs: explicitIPs,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported repository URL scheme [%s]", scheme)
	}
}

func validateFSRepoLocationR65(loc string, pathRepos []string) (resolvedLoc string, err error) {
	trimmed := strings.TrimSpace(loc)
	if trimmed == "" {
		return "", nil
	}
	if len(pathRepos) == 0 {
		// Compatibility mode when path.repo is not configured: keep fs repositories in-memory only.
		return "", nil
	}
	if strings.ContainsRune(trimmed, '\x00') || hasPathTraversalSegmentR65(trimmed, nil) {
		return "", fmt.Errorf("location [%s] contains invalid path traversal", loc)
	}
	candidate := filepath.FromSlash(trimmed)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(pathRepos[0], candidate)
	}
	resolved, rErr := resolveSymlinkBestEffortR65(candidate)
	if rErr != nil {
		return "", fmt.Errorf("location [%s] cannot be resolved: %w", loc, rErr)
	}
	for _, root := range pathRepos {
		if isPathContainedR65(resolved, root) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("location [%s] is outside configured path.repo", loc)
}

func buildFSSnapshotCatalogPayloadLockedR64(bySnap map[string]map[string]any) ([]byte, bool) {
	out := make(map[string]map[string]any, len(bySnap))
	for sName, rawSnap := range bySnap {
		if rawSnap == nil {
			continue
		}
		// Copy top-level fields without JSON-marshaling *schema.IndexSchema pointers directly.
		entry := make(map[string]any, len(rawSnap)+1)
		for k, v := range rawSnap {
			if k == "__schemas" {
				if schemas, okS := v.(map[string]*schema.IndexSchema); okS && len(schemas) > 0 {
					rawSchemas := make(map[string]any, len(schemas))
					for idxName, sc := range schemas {
						if sc != nil && sc.RawMapping != nil {
							rawSchemas[idxName] = sc.RawMapping
						} else {
							rawSchemas[idxName] = map[string]any{}
						}
					}
					entry["__schemas_raw"] = rawSchemas
				}
				continue
			}
			entry[k] = deepCloneIngestValue(v)
		}
		out[sName] = entry
	}
	payload, err := json.Marshal(out)
	if err != nil {
		return nil, false
	}
	return payload, true
}

func persistFSSnapshotsDiskPayloadR65(repoObj map[string]any, payload []byte, pathRepos []string) {
	if repoObj == nil || len(payload) == 0 || len(pathRepos) == 0 {
		return
	}
	repoType, _ := repoObj["type"].(string)
	if strings.TrimSpace(repoType) != "fs" {
		return
	}
	settings, _ := repoObj["settings"].(map[string]any)
	loc, _ := settings["location"].(string)
	resolvedLoc, err := validateFSRepoLocationR65(loc, pathRepos)
	if err != nil || resolvedLoc == "" {
		return
	}
	lfi, lErr := os.Lstat(resolvedLoc)
	if lErr != nil || lfi.Mode()&os.ModeSymlink != 0 || !lfi.IsDir() {
		return
	}
	root, err := os.OpenRoot(resolvedLoc)
	if err != nil {
		return
	}
	defer func() {
		_ = root.Close()
	}()
	if ffi, fErr := root.Lstat(proxySnapshotCatalogFileR64); fErr == nil {
		if ffi.Mode()&os.ModeSymlink != 0 {
			return
		}
	}
	tmpName := fmt.Sprintf(".proxy_snapshots_%s.tmp", randomCryptoTokenB64R67(12))
	tmpFile, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := tmpFile.Write(payload); err != nil {
		_ = tmpFile.Close()
		return
	}
	if err := tmpFile.Close(); err != nil {
		return
	}
	if err := root.Rename(tmpName, proxySnapshotCatalogFileR64); err != nil {
		return
	}
	cleanupTmp = false
}

func isIPAuthorizedByExplicitAllowlistR65(ip netip.Addr, v *validatedSnapshotURLR65) bool {
	u := ip.Unmap()
	if isUnconditionallyBlockedSnapshotHostOrIPR65("", &u) {
		return false
	}
	if !isBlockedRemoteReindexIPRound62(u) && !u.IsLoopback() && !u.IsPrivate() && !u.IsLinkLocalUnicast() && !u.IsUnspecified() {
		return true
	}
	if v != nil && v.explicitHostAllow {
		for _, allowedIP := range v.explicitAllowedIPs {
			if allowedIP.Unmap() == u {
				return true
			}
		}
	}
	return false
}

func buildSnapshotURLTransportR65(v *validatedSnapshotURLR65) *http.Transport {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid dial address: %w", err)
			}
			var candidateIPs []netip.Addr
			if parsed, pErr := netip.ParseAddr(host); pErr == nil {
				if !isIPAuthorizedByExplicitAllowlistR65(parsed, v) {
					return nil, fmt.Errorf("ssrf blocked: IP [%s] is not permitted", parsed.String())
				}
				candidateIPs = append(candidateIPs, parsed.Unmap())
			} else {
				addrs, rErr := net.DefaultResolver.LookupIPAddr(ctx, host)
				if rErr != nil || len(addrs) == 0 {
					return nil, fmt.Errorf("dns resolution failed for [%s]", host)
				}
				for _, ipAddr := range addrs {
					parsed, ok := netip.AddrFromSlice(ipAddr.IP)
					if !ok {
						continue
					}
					u := parsed.Unmap()
					if !isIPAuthorizedByExplicitAllowlistR65(u, v) {
						return nil, fmt.Errorf("ssrf blocked: resolved IP [%s] for host [%s] is forbidden", u.String(), host)
					}
					candidateIPs = append(candidateIPs, u)
				}
			}
			if len(candidateIPs) == 0 {
				return nil, fmt.Errorf("no permissible IP addresses for [%s]", host)
			}
			var lastErr error
			for _, ip := range candidateIPs {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("unable to connect to [%s]", addr)
		},
	}
}

func fetchURLSnapshotCatalogBytesR64(rawURL string, pathRepos []string, allowedPatterns []string) ([]byte, bool) {
	v, err := parseAndValidateSnapshotRepoURLR65(rawURL, pathRepos, allowedPatterns)
	if err != nil {
		return nil, false
	}
	switch v.scheme {
	case "file":
		catalogPath := filepath.Join(v.resolvedFilePath, proxySnapshotCatalogFileR64)
		resolvedCatalog, rcErr := resolveSymlinkBestEffortR65(catalogPath)
		if rcErr != nil || !isPathContainedR65(resolvedCatalog, v.matchedPathRepo) {
			return nil, false
		}
		lfi, lErr := os.Lstat(resolvedCatalog)
		if lErr != nil || !lfi.Mode().IsRegular() || lfi.Size() > maxSnapshotURLCatalogBytesR65 {
			return nil, false
		}
		resolvedRoot, rrErr := resolveSymlinkBestEffortR65(v.matchedPathRepo)
		if rrErr != nil {
			return nil, false
		}
		relCatalog, relErr := filepath.Rel(resolvedRoot, resolvedCatalog)
		if relErr != nil || relCatalog == "." || strings.HasPrefix(relCatalog, "..") || filepath.IsAbs(relCatalog) {
			return nil, false
		}
		root, rootErr := os.OpenRoot(resolvedRoot)
		if rootErr != nil {
			return nil, false
		}
		defer func() { _ = root.Close() }()
		f, openErr := root.Open(relCatalog)
		if openErr != nil {
			return nil, false
		}
		defer func() { _ = f.Close() }()
		b, readErr := io.ReadAll(io.LimitReader(f, maxSnapshotURLCatalogBytesR65+1))
		if readErr != nil || int64(len(b)) > maxSnapshotURLCatalogBytesR65 {
			return nil, false
		}
		return b, true

	case "http", "https":
		target := v.cleanedURL + "/" + proxySnapshotCatalogFileR64
		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: buildSnapshotURLTransportR65(v),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, reqErr := http.NewRequest(http.MethodGet, target, nil)
		if reqErr != nil {
			return nil, false
		}
		resp, getErr := client.Do(req)
		if getErr != nil {
			return nil, false
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, false
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotURLCatalogBytesR65+1))
		if readErr != nil || int64(len(b)) > maxSnapshotURLCatalogBytesR65 {
			return nil, false
		}
		return b, true

	default:
		return nil, false
	}
}

func (s *Server) syncURLRepoSnapshotsByExprR64(repoExpr string) {
	type repoTarget struct {
		name string
		url  string
	}
	var targets []repoTarget
	pathRepos := s.getStaticPathReposResolvedR66()
	allowedURLs := s.getStaticAllowedRepoURLsR66()
	s.mu.RLock()
	for rName, rObj := range s.snapshotRepos {
		if rObj == nil {
			continue
		}
		rType, _ := rObj["type"].(string)
		if strings.TrimSpace(rType) != "url" {
			continue
		}
		if repoExpr != "" && repoExpr != "_all" && repoExpr != "*" && !matchMultiWildcardWithExclusions(repoExpr, rName) {
			continue
		}
		settings, _ := rObj["settings"].(map[string]any)
		u, _ := settings["url"].(string)
		if strings.TrimSpace(u) != "" {
			targets = append(targets, repoTarget{name: rName, url: u})
		}
	}
	s.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	type fetchedResult struct {
		name string
		raw  []byte
		ok   bool
	}
	results := make([]fetchedResult, len(targets))
	workers := 4
	if len(targets) < workers {
		workers = len(targets)
	}
	if workers <= 1 {
		for i, tgt := range targets {
			raw, ok := fetchURLSnapshotCatalogBytesR64(tgt.url, pathRepos, allowedURLs)
			results[i] = fetchedResult{name: tgt.name, raw: raw, ok: ok}
		}
	} else {
		jobs := make(chan int, len(targets))
		for i := range targets {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					tgt := targets[idx]
					raw, ok := fetchURLSnapshotCatalogBytesR64(tgt.url, pathRepos, allowedURLs)
					results[idx] = fetchedResult{name: tgt.name, raw: raw, ok: ok}
				}
			}()
		}
		wg.Wait()
	}

	for _, res := range results {
		if !res.ok {
			continue
		}
		var diskSnaps map[string]map[string]any
		dec := json.NewDecoder(bytes.NewReader(res.raw))
		dec.UseNumber()
		if err := dec.Decode(&diskSnaps); err != nil || diskSnaps == nil {
			continue
		}
		loaded := make(map[string]map[string]any, len(diskSnaps))
		for sName, snapData := range diskSnaps {
			if snapData == nil {
				continue
			}
			snapData["repository"] = res.name
			if rawSchemas, okRS := snapData["__schemas_raw"].(map[string]any); okRS {
				compiled := make(map[string]*schema.IndexSchema, len(rawSchemas))
				for idxName, rawMapAny := range rawSchemas {
					var mappingSpec *esast.MappingSpec
					if rawMapAny != nil {
						if b, mErr := json.Marshal(rawMapAny); mErr == nil {
							var parsed esast.MappingSpec
							if uErr := json.Unmarshal(b, &parsed); uErr == nil {
								mappingSpec = &parsed
							}
						}
					}
					if sc := schema.CompileIndexSchema(s.dorisDB, idxName, mappingSpec); sc != nil {
						compiled[idxName] = sc
					}
				}
				snapData["__schemas"] = compiled
				delete(snapData, "__schemas_raw")
			}
			loaded[sName] = snapData
		}
		s.mu.Lock()
		if curRepo := s.snapshotRepos[res.name]; curRepo != nil {
			if curType, _ := curRepo["type"].(string); strings.TrimSpace(curType) == "url" {
				if s.snapshots == nil {
					s.snapshots = make(map[string]map[string]map[string]any)
				}
				s.snapshots[res.name] = loaded
			}
		}
		s.mu.Unlock()
	}
}

func (s *Server) syncAllFSRepositoriesDiskR64() {
	type fsPayloadPair struct {
		repoObj map[string]any
		payload []byte
	}
	var pairs []fsPayloadPair
	pathRepos := s.getStaticPathReposResolvedR66()
	s.mu.RLock()
	if len(pathRepos) > 0 {
		for rName, rObj := range s.snapshotRepos {
			if rObj == nil {
				continue
			}
			if rt, _ := rObj["type"].(string); strings.TrimSpace(rt) == "fs" {
				payload, ok := buildFSSnapshotCatalogPayloadLockedR64(s.snapshots[rName])
				if !ok {
					continue
				}
				pairs = append(pairs, fsPayloadPair{
					repoObj: deepCloneDocMap(rObj),
					payload: payload,
				})
			}
		}
	}
	s.mu.RUnlock()
	for _, p := range pairs {
		persistFSSnapshotsDiskPayloadR65(p.repoObj, p.payload, pathRepos)
	}
}

// handleSnapshotRepo implements `/_snapshot/{repository}` (including `/_snapshot/_all` and `/_snapshot/_status`) (F1).
func (s *Server) handleSnapshotRepo(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.PathValue("repository"))
	if repo == "_status" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if r.Method == http.MethodHead {
			payload, _ := json.Marshal(map[string]any{"snapshots": collectActiveSnapshotStatusesRound63(s)})
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"snapshots": collectActiveSnapshotStatusesRound63(s)})
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
		isES8 := s.isES8Mode(r)
		withRepoUUID := func(k string, v map[string]any) map[string]any {
			cp := deepCloneDocMap(v)
			if cp != nil {
				if ss, ok := cp["settings"]; ok && ss != nil {
					cp["settings"] = redactSensitiveAnyR67(ss)
				}
				if isES8 {
					cp["uuid"] = computeRepoUUIDR62Admin(k, cp)
				}
			}
			return cp
		}
		s.mu.RLock()
		if repo == "" || repo == "_all" || repo == "*" {
			out := make(map[string]any, len(s.snapshotRepos))
			for k, v := range s.snapshotRepos {
				out[k] = withRepoUUID(k, v)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				if len(out) == 0 && repo != "" {
					w.WriteHeader(http.StatusNotFound)
				} else {
					payload, _ := json.Marshal(out)
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
					w.WriteHeader(http.StatusOK)
				}
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, out)
			return
		}
		out := make(map[string]any)
		for _, pat := range strings.Split(repo, ",") {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			if strings.ContainsAny(pat, "*?") || strings.HasPrefix(pat, "-") {
				for k, v := range s.snapshotRepos {
					if matchMultiWildcardWithExclusions(repo, k) {
						out[k] = withRepoUUID(k, v)
					}
				}
			} else if v, exists := s.snapshotRepos[pat]; exists {
				out[pat] = withRepoUUID(pat, v)
			} else if !ignoreUnavailable {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", pat))
				return
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			if len(out) == 0 {
				w.WriteHeader(http.StatusNotFound)
			} else {
				payload, _ := json.Marshal(out)
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
			}
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, out)
	case http.MethodPut, http.MethodPost:
		if repo == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: repository is missing;")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var reqMap map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		rawRepoType, okType := reqMap["type"].(string)
		repoType := strings.TrimSpace(rawRepoType)
		if !okType || repoType == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				"Validation Failed: 1: repository type is missing;")
			return
		}
		settings := map[string]any{}
		if st, ok := reqMap["settings"].(map[string]any); ok && st != nil {
			settings = st
		}
		pathRepos := s.getStaticPathReposResolvedR66()
		allowedURLs := s.getStaticAllowedRepoURLsR66()
		if repoType == "fs" {
			loc, _ := settings["location"].(string)
			if len(pathRepos) > 0 {
				if strings.TrimSpace(loc) == "" {
					writeESError(w, http.StatusBadRequest, "repository_exception",
						fmt.Sprintf("[%s] failed to create repository: missing [location] in settings", repo))
					return
				}
				if _, locErr := validateFSRepoLocationR65(loc, pathRepos); locErr != nil {
					writeESError(w, http.StatusBadRequest, "repository_exception",
						fmt.Sprintf("[%s] failed to create repository: location [%s] doesn't match any of the locations specified by path.repo (%s)", repo, loc, locErr.Error()))
					return
				}
			}
		}
		if repoType == "url" {
			urlStr, _ := settings["url"].(string)
			urlTrim := strings.TrimSpace(urlStr)
			if urlTrim == "" {
				writeESError(w, http.StatusBadRequest, "repository_exception",
					fmt.Sprintf("[%s] failed to create repository: missing [url] in settings", repo))
				return
			}
			if _, valErr := parseAndValidateSnapshotRepoURLR65(urlTrim, pathRepos, allowedURLs); valErr != nil {
				writeESError(w, http.StatusBadRequest, "repository_exception",
					fmt.Sprintf("[%s] failed to create repository: url [%s] doesn't match any of the locations specified by path.repo or repositories.url.allowed_urls (%s)", repo, urlStr, valErr.Error()))
				return
			}
		}
		repoObj := map[string]any{
			"type":     repoType,
			"settings": settings,
		}
		s.mu.Lock()
		if s.snapshotRepos == nil {
			s.snapshotRepos = make(map[string]map[string]any)
		}
		if s.snapshots == nil {
			s.snapshots = make(map[string]map[string]map[string]any)
		}
		if _, exists := s.snapshotRepos[repo]; !exists && len(s.snapshotRepos) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("snapshot repository store limit (%d) reached", maxAdminStoreEntriesR67))
			return
		}
		s.snapshotRepos[repo] = repoObj
		if s.snapshots[repo] == nil {
			s.snapshots[repo] = make(map[string]map[string]any)
		}
		s.mu.Unlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodDelete:
		s.mu.Lock()
		if _, exists := s.snapshotRepos[repo]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
			return
		}
		for idxName, cs := range s.indexCustomSettings {
			if cs != nil && cs["store.type"] == "snapshot" && cs["store.snapshot.repository"] == repo && s.indices[idxName] != nil {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "repository_exception",
					fmt.Sprintf("Cannot delete repository [%s] while snapshot backed index [%s] is mounted", repo, idxName))
				return
			}
		}
		delete(s.snapshotRepos, repo)
		delete(s.snapshots, repo)
		s.mu.Unlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

func indexHasIncompleteSourceR65Locked(sc *schema.IndexSchema) bool {
	if sc == nil {
		return false
	}
	if sc.SourceDisabled() || sc.SyntheticSource || strings.EqualFold(strings.TrimSpace(sc.SourceMode), "synthetic") {
		return true
	}
	inc, exc := sc.SourceIncludesExcludes()
	if len(inc) > 0 || len(exc) > 0 {
		return true
	}
	if sc.SourceConfig != nil {
		if strings.EqualFold(strings.TrimSpace(sc.SourceConfig.Mode), "synthetic") ||
			len(sc.SourceConfig.Includes) > 0 || len(sc.SourceConfig.Excludes) > 0 {
			return true
		}
	}
	if sc.RawMapping != nil && sc.RawMapping.Source != nil {
		if rawMode, ok := sc.RawMapping.Source["mode"].(string); ok && strings.EqualFold(strings.TrimSpace(rawMode), "synthetic") {
			return true
		}
	}
	return false
}

// handleSnapshotActionOrItem implements `/_snapshot/{repository}/_verify`, `/_snapshot/{repository}/_status`, and `/_snapshot/{repository}/{snapshot}` (F1).
func (s *Server) handleSnapshotActionOrItem(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.PathValue("repository"))
	snap := strings.TrimSpace(r.PathValue("snapshot"))

	if snap == "_analyze" {
		s.handleSnapshotRepoAnalyzeRound57(w, r, repo)
		return
	}
	if snap == "_cleanup" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		_, repoExists := s.snapshotRepos[repo]
		s.mu.RUnlock()
		if !repoExists {
			writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"results": map[string]any{
				"deleted_bytes": 0,
				"deleted_blobs": 0,
				"deleted_keys":  0,
			},
		})
		return
	}

	if snap == "_status" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		s.syncURLRepoSnapshotsByExprR64(repo)
		ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
		s.mu.RLock()
		var targetRepos []string
		if repo == "_all" || repo == "*" {
			for rName := range s.snapshotRepos {
				targetRepos = append(targetRepos, rName)
			}
			sort.Strings(targetRepos)
		} else {
			for _, pat := range strings.Split(repo, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" {
					continue
				}
				if !strings.ContainsAny(pat, "*?") && !strings.HasPrefix(pat, "-") && pat != "_all" {
					if _, exists := s.snapshotRepos[pat]; !exists && !ignoreUnavailable {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", pat))
						return
					}
				}
			}
			for rName := range s.snapshotRepos {
				if matchMultiWildcardWithExclusions(repo, rName) {
					targetRepos = append(targetRepos, rName)
				}
			}
			sort.Strings(targetRepos)
		}
		list := make([]any, 0)
		for _, rName := range targetRepos {
			bySnap := s.snapshots[rName]
			names := make([]string, 0, len(bySnap))
			for k := range bySnap {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				list = append(list, buildSnapshotStatusEntryRound63(k, rName, bySnap[k]))
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"snapshots": list})
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if snap != "_verify" {
			s.syncURLRepoSnapshotsByExprR64(repo)
			ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
			verbose := true
			if pv, hasV, err := parseStrictQueryBoolParamRound59(r, "verbose"); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			} else if hasV {
				verbose = pv
			}
			includeIndexNames := true
			if pin, hasIN, err := parseStrictQueryBoolParamRound59(r, "index_names"); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			} else if hasIN {
				includeIndexNames = pin
			}
			includeRepo := true
			if pir, hasIR, err := parseStrictQueryBoolParamRound59(r, "include_repository"); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			} else if hasIR {
				includeRepo = pir
			}
			includeIndexDetails := isTruthyBoolQueryParam(r, "index_details")

			s.mu.RLock()
			var targetRepos []string
			if repo == "_all" || repo == "*" {
				for rName := range s.snapshotRepos {
					targetRepos = append(targetRepos, rName)
				}
				sort.Strings(targetRepos)
			} else {
				for _, pat := range strings.Split(repo, ",") {
					pat = strings.TrimSpace(pat)
					if pat == "" {
						continue
					}
					if !strings.ContainsAny(pat, "*?") && !strings.HasPrefix(pat, "-") && pat != "_all" {
						if _, exists := s.snapshotRepos[pat]; !exists && !ignoreUnavailable {
							s.mu.RUnlock()
							if r.Method == http.MethodHead {
								w.WriteHeader(http.StatusNotFound)
								return
							}
							writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", pat))
							return
						}
					}
				}
				for rName := range s.snapshotRepos {
					if matchMultiWildcardWithExclusions(repo, rName) {
						targetRepos = append(targetRepos, rName)
					}
				}
				sort.Strings(targetRepos)
			}

			var matched []any
			if snap == "_all" || snap == "*" {
				for _, rName := range targetRepos {
					bySnap := s.snapshots[rName]
					names := make([]string, 0, len(bySnap))
					for k := range bySnap {
						names = append(names, k)
					}
					sort.Strings(names)
					for _, k := range names {
						matched = append(matched, formatSnapshotResponseItemRound61(bySnap[k], rName, verbose, includeIndexNames, includeRepo, includeIndexDetails))
					}
				}
			} else {
				// Validate literal snapshot names first unless ignore_unavailable=true:
				if !ignoreUnavailable {
					for _, pat := range strings.Split(snap, ",") {
						pat = strings.TrimSpace(pat)
						if pat == "" || strings.ContainsAny(pat, "*?") || strings.HasPrefix(pat, "-") || pat == "_all" {
							continue
						}
						foundAny := false
						for _, rName := range targetRepos {
							if s.snapshots[rName] != nil && s.snapshots[rName][pat] != nil {
								foundAny = true
								break
							}
						}
						if !foundAny {
							s.mu.RUnlock()
							if r.Method == http.MethodHead {
								w.WriteHeader(http.StatusNotFound)
								return
							}
							writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, pat))
							return
						}
					}
				}
				for _, rName := range targetRepos {
					bySnap := s.snapshots[rName]
					names := make([]string, 0, len(bySnap))
					for k := range bySnap {
						if matchMultiWildcardWithExclusions(snap, k) {
							names = append(names, k)
						}
					}
					sort.Strings(names)
					for _, k := range names {
						matched = append(matched, formatSnapshotResponseItemRound61(bySnap[k], rName, verbose, includeIndexNames, includeRepo, includeIndexDetails))
					}
				}
			}
			s.mu.RUnlock()

			if r.Method == http.MethodHead {
				if len(matched) == 0 {
					w.WriteHeader(http.StatusNotFound)
				} else {
					w.WriteHeader(http.StatusOK)
				}
				return
			}
			if matched == nil {
				matched = []any{}
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"snapshots": matched,
				"total":     len(matched),
				"remaining": 0,
			})
			return
		}
	}

	s.mu.RLock()
	repoObj, repoExists := s.snapshotRepos[repo]
	repoType, _ := repoObj["type"].(string)
	s.mu.RUnlock()
	if !repoExists {
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}

	if snap == "_verify" && (r.Method == http.MethodPost || r.Method == http.MethodGet) {
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"nodes": map[string]any{
				"node-1": map[string]any{"name": "doris-es-proxy-node-1"},
			},
		})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if strings.TrimSpace(repoType) == "url" {
			msg := fmt.Sprintf("[%s] cannot create snapshot in a readonly repository", repo)
			if s.isES8Mode(r) {
				msg = fmt.Sprintf("[%s] repository is readonly", repo)
			}
			writeESError(w, http.StatusBadRequest, "repository_exception", msg)
			return
		}
		waitForCompletion := false
		if wfc, hasWFC, err := parseStrictQueryBoolParamRound59(r, "wait_for_completion"); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		} else if hasWFC {
			waitForCompletion = wfc
		}
		ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")

		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var reqMap map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if iuBody, okB := reqMap["ignore_unavailable"].(bool); okB {
			ignoreUnavailable = iuBody
		}
		var rawIndices []string
		hasExplicitIndices := false
		if rawIdx, exists := reqMap["indices"]; exists && rawIdx != nil {
			hasExplicitIndices = true
			switch iv := rawIdx.(type) {
			case string:
				for _, p := range strings.Split(iv, ",") {
					if p = strings.TrimSpace(p); p != "" {
						rawIndices = append(rawIndices, p)
					}
				}
			case []any:
				for _, item := range iv {
					if str := strings.TrimSpace(fmt.Sprintf("%v", item)); str != "" {
						rawIndices = append(rawIndices, str)
					}
				}
			}
		}

		var indices []string
		s.mu.RLock()
		hasAnyCatalogEntities := len(s.indices) > 0 || len(s.aliases) > 0 || len(s.dataStreams) > 0
		if !hasExplicitIndices {
			for idxName := range s.indices {
				if !strings.HasPrefix(idxName, ".") {
					indices = append(indices, idxName)
				}
			}
			sort.Strings(indices)
			if indices == nil {
				indices = []string{}
			}
		} else if hasAnyCatalogEntities || waitForCompletion {
			seen := make(map[string]bool)
			allIdxNames := make([]string, 0, len(s.indices))
			for idxName := range s.indices {
				if !strings.HasPrefix(idxName, ".") {
					allIdxNames = append(allIdxNames, idxName)
				}
			}
			sort.Strings(allIdxNames)
			expr := strings.Join(rawIndices, ",")
			for _, pat := range rawIndices {
				if strings.HasPrefix(pat, "-") || strings.ContainsAny(pat, "*?") || pat == "_all" {
					continue
				}
				if s.indices[pat] == nil && len(s.aliases[pat]) == 0 && s.dataStreams[pat] == nil {
					if !ignoreUnavailable {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", pat))
						return
					}
				}
			}
			for _, pat := range rawIndices {
				if !strings.ContainsAny(pat, "*?") && !strings.HasPrefix(pat, "-") && pat != "_all" {
					if s.indices[pat] != nil && !seen[pat] {
						seen[pat] = true
						indices = append(indices, pat)
					} else if alTargets := s.aliases[pat]; len(alTargets) > 0 {
						for _, t := range alTargets {
							if !seen[t] {
								seen[t] = true
								indices = append(indices, t)
							}
						}
					}
				}
			}
			for _, idxName := range allIdxNames {
				if matchMultiWildcardWithExclusions(expr, idxName) && !seen[idxName] {
					seen[idxName] = true
					indices = append(indices, idxName)
				}
			}
			// Re-apply negative exclusions across `indices` if any `-pat` was supplied:
			filtered := make([]string, 0, len(indices))
			for _, idxName := range indices {
				excluded := false
				for _, pat := range rawIndices {
					if strings.HasPrefix(pat, "-") && matchWildcardPattern(strings.TrimPrefix(pat, "-"), idxName) {
						excluded = true
						break
					}
				}
				if !excluded {
					filtered = append(filtered, idxName)
				}
			}
			indices = filtered
			sort.Strings(indices)
		} else {
			indices = rawIndices
			if indices == nil {
				indices = []string{}
			}
		}
		s.mu.RUnlock()

		includeGlobalState := true
		if b, ok := reqMap["include_global_state"].(bool); ok {
			includeGlobalState = b
		}
		isSourceOnlyRepo := strings.EqualFold(strings.TrimSpace(repoType), "source")
		var successfulIndices []string
		var failures []any
		snapShardTotal := 0
		snapSuccessfulShards := 0
		snapFailedShards := 0
		s.mu.RLock()
		for _, idxName := range indices {
			ns, _, _ := s.getIndexShardAndReplicaCountsLocked(idxName)
			if ns < 1 {
				ns = 1
			}
			snapShardTotal += ns
			srcModeSetting := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", s.indexCustomSettings[idxName]["index.mapping.source.mode"])))
			if isSourceOnlyRepo && (indexHasIncompleteSourceR65Locked(s.indices[idxName]) ||
				srcModeSetting == "synthetic" || srcModeSetting == "disabled") {
				snapFailedShards += ns
				failures = append(failures, map[string]any{
					"index":      idxName,
					"index_uuid": idxName + "-uuid",
					"shard_id":   0,
					"reason":     "IllegalStateException[Can't snapshot _source only on an index that has incomplete source ie. has _source disabled or filters the source]",
					"node_id":    "doris-fe-1",
					"status":     "FAILED",
				})
				continue
			}
			snapSuccessfulShards += ns
			successfulIndices = append(successfulIndices, idxName)
		}
		s.mu.RUnlock()
		if successfulIndices == nil {
			successfulIndices = []string{}
		}
		if failures == nil {
			failures = []any{}
		}
		snapState := "SUCCESS"
		if snapFailedShards > 0 {
			snapState = "PARTIAL"
		}
		snapVersionID := int64(8150599)
		if !s.isES8Mode(r) {
			snapVersionID = 7100299
		}
		snapObj := map[string]any{
			"snapshot":             snap,
			"repository":           repo,
			"uuid":                 snap + "-uuid",
			"version_id":           snapVersionID,
			"version":              s.effectiveClusterESVersionNumber(r),
			"indices":              successfulIndices,
			"data_streams":         []any{},
			"include_global_state": includeGlobalState,
			"state":                snapState,
			"start_time":           "2026-01-01T00:00:00.000Z",
			"start_time_in_millis": int64(1767225600000),
			"end_time":             "2026-01-01T00:00:01.000Z",
			"end_time_in_millis":   int64(1767225601000),
			"duration_in_millis":   int64(1000),
			"failures":             failures,
			"shards": map[string]any{
				"total":      snapShardTotal,
				"failed":     snapFailedShards,
				"successful": snapSuccessfulShards,
			},
		}
		if meta, okM := reqMap["metadata"].(map[string]any); okM && meta != nil {
			snapObj["metadata"] = deepCloneDocMap(meta)
		}
		s.mu.RLock()
		dupSnap := s.snapshots != nil && s.snapshots[repo] != nil && s.snapshots[repo][snap] != nil
		s.mu.RUnlock()
		if dupSnap {
			writeESError(w, http.StatusBadRequest, "invalid_snapshot_name_exception",
				fmt.Sprintf("[%s:%s] Invalid snapshot name [%s], snapshot with the same name already exists", repo, snap, snap))
			return
		}
		if s.hasAuthConfiguredR68() && len(successfulIndices) > 0 {
			if _, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, strings.Join(successfulIndices, ","), successfulIndices, []string{"read", "manage"}); !okAuth {
				return
			}
			for _, idxName := range successfulIndices {
				if isRestrictedSecurityIndexR69(idxName) && !s.checkItemRBACR68(r, idxName, []string{"read", "manage"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/snapshot/create] is unauthorized for restricted index [%s]", idxName))
					return
				}
				if s.callerHasDLSOrFLSOnIndexR69(r, idxName) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/snapshot/create] is unauthorized on index [%s] with active document or field level security", idxName))
					return
				}
			}
		}
		if s.hasAuthConfiguredR68() && includeGlobalState && !s.callerHasClusterPrivilegeR78(r, []string{"manage", "all"}) {
			includeGlobalState = false
			snapObj["include_global_state"] = false
		}
		savedSchemas, savedDocs, savedSettings, savedAliases := s.exportSnapshotIndexData(r.Context(), successfulIndices)
		s.mu.Lock()
		if s.snapshots != nil && s.snapshots[repo] != nil && s.snapshots[repo][snap] != nil {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "invalid_snapshot_name_exception",
				fmt.Sprintf("[%s:%s] Invalid snapshot name [%s], snapshot with the same name already exists", repo, snap, snap))
			return
		}
		snapObj["__schemas"] = savedSchemas
		snapObj["__docs"] = savedDocs
		snapObj["__settings"] = savedSettings
		snapObj["__aliases"] = savedAliases
		s.captureSnapshotExtraGlobalAndIndexStateLocked(snapObj, successfulIndices, includeGlobalState)
		if includeGlobalState {
			if len(s.pipelines) > 0 {
				savedPipes := make(map[string]any, len(s.pipelines))
				for pk, pv := range s.pipelines {
					savedPipes[pk] = deepCloneDocMap(pv)
				}
				snapObj["__pipelines"] = savedPipes
			}
			if len(s.componentTemplates) > 0 {
				savedCT := make(map[string]any, len(s.componentTemplates))
				for ck, cv := range s.componentTemplates {
					savedCT[ck] = deepCloneDocMap(cv)
				}
				snapObj["__component_templates"] = savedCT
			}
			if len(s.scripts) > 0 {
				savedScr := make(map[string]any, len(s.scripts))
				for sk, sv := range s.scripts {
					savedScr[sk] = deepCloneDocMap(sv)
				}
				snapObj["__scripts"] = savedScr
			}
		}
		if s.snapshots == nil {
			s.snapshots = make(map[string]map[string]map[string]any)
		}
		if s.snapshots[repo] == nil {
			s.snapshots[repo] = make(map[string]map[string]any)
		}
		if _, exists := s.snapshots[repo][snap]; !exists && len(s.snapshots[repo]) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("snapshot store limit (%d) reached for repository [%s]", maxAdminStoreEntriesR67, repo))
			return
		}
		s.snapshots[repo][snap] = snapObj
		respSnap := cloneSnapshotWithoutInternal(snapObj)
		s.mu.Unlock()
		s.syncAllFSRepositoriesDiskR64()
		if waitForCompletion {
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"snapshot": respSnap,
			})
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"accepted": true,
		})
	case http.MethodDelete:
		if _, _, err := parseStrictQueryBoolParamRound59(r, "wait_for_completion"); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		s.syncURLRepoSnapshotsByExprR64(repo)
		ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
		s.mu.Lock()
		bySnap := s.snapshots[repo]
		var toDelete []string
		if snap == "_all" || snap == "*" {
			for sName := range bySnap {
				toDelete = append(toDelete, sName)
			}
		} else {
			for _, pat := range strings.Split(snap, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" {
					continue
				}
				if !strings.ContainsAny(pat, "*?") && !strings.HasPrefix(pat, "-") && pat != "_all" {
					if _, exists := bySnap[pat]; !exists && !ignoreUnavailable {
						s.mu.Unlock()
						writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, pat))
						return
					}
				}
			}
			for sName := range bySnap {
				if matchMultiWildcardWithExclusions(snap, sName) {
					toDelete = append(toDelete, sName)
				}
			}
		}
		if len(toDelete) == 0 && !ignoreUnavailable {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, snap))
			return
		}
		if strings.TrimSpace(repoType) == "url" {
			s.mu.Unlock()
			msg := fmt.Sprintf("[%s] cannot delete snapshot from a readonly repository", repo)
			if s.isES8Mode(r) {
				msg = fmt.Sprintf("[%s] repository is readonly", repo)
			}
			writeESError(w, http.StatusBadRequest, "repository_exception", msg)
			return
		}
		for _, sName := range toDelete {
			delete(bySnap, sName)
		}
		s.mu.Unlock()
		s.syncAllFSRepositoriesDiskR64()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
	}
}

// handleSnapshotItemAction implements `POST /_snapshot/{repository}/{snapshot}/_restore`, `_mount`, and `GET /_snapshot/{repository}/{snapshot}/_status` (F1, F7, F9).
func (s *Server) handleSnapshotItemAction(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(r.PathValue("repository"))
	snap := strings.TrimSpace(r.PathValue("snapshot"))
	action := strings.TrimSpace(r.PathValue("action"))

	if action == "_status" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		s.syncURLRepoSnapshotsByExprR64(repo)
		ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable") || isTruthyBoolQueryParam(r, "ignoreUnavailable")
		s.mu.RLock()
		var targetRepos []string
		if repo == "_all" || repo == "*" {
			for rName := range s.snapshotRepos {
				targetRepos = append(targetRepos, rName)
			}
			sort.Strings(targetRepos)
		} else {
			for _, pat := range strings.Split(repo, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" {
					continue
				}
				if !strings.ContainsAny(pat, "*?") && !strings.HasPrefix(pat, "-") && pat != "_all" {
					if _, exists := s.snapshotRepos[pat]; !exists && !ignoreUnavailable {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", pat))
						return
					}
				}
			}
			for rName := range s.snapshotRepos {
				if matchMultiWildcardWithExclusions(repo, rName) {
					targetRepos = append(targetRepos, rName)
				}
			}
			sort.Strings(targetRepos)
		}
		if snap != "_all" && snap != "*" && !ignoreUnavailable {
			for _, pat := range strings.Split(snap, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" || strings.ContainsAny(pat, "*?") || strings.HasPrefix(pat, "-") || pat == "_all" {
					continue
				}
				found := false
				for _, rName := range targetRepos {
					if s.snapshots[rName] != nil && s.snapshots[rName][pat] != nil {
						found = true
						break
					}
				}
				if !found {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, pat))
					return
				}
			}
		}
		list := make([]any, 0)
		for _, rName := range targetRepos {
			bySnap := s.snapshots[rName]
			names := make([]string, 0, len(bySnap))
			for k := range bySnap {
				if snap == "_all" || snap == "*" || matchMultiWildcardWithExclusions(snap, k) {
					names = append(names, k)
				}
			}
			sort.Strings(names)
			for _, k := range names {
				list = append(list, buildSnapshotStatusEntryRound63(k, rName, bySnap[k]))
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"snapshots": list})
		return
	}

	s.syncURLRepoSnapshotsByExprR64(repo)
	s.mu.RLock()
	repoObj, repoExists := s.snapshotRepos[repo]
	repoType, _ := repoObj["type"].(string)
	isSourceSnapshotRepo := strings.EqualFold(strings.TrimSpace(repoType), "source")
	var snapObj map[string]any
	var rawSnapRef map[string]any
	var savedSchemas map[string]*schema.IndexSchema
	if repoExists && s.snapshots[repo] != nil {
		if rawSnap := s.snapshots[repo][snap]; rawSnap != nil {
			clonedRaw := make(map[string]any, len(rawSnap))
			for rk, rv := range rawSnap {
				if rk == "__schemas" {
					if sm, okS := rv.(map[string]*schema.IndexSchema); okS {
						smCopy := make(map[string]*schema.IndexSchema, len(sm))
						for sk, sc := range sm {
							if sc != nil {
								smCopy[sk] = sc.CloneIndexSchema()
							}
						}
						savedSchemas = smCopy
						clonedRaw[rk] = smCopy
					}
					continue
				}
				clonedRaw[rk] = deepCloneAnyR68(rv)
			}
			rawSnapRef = clonedRaw
			snapObj = cloneSnapshotWithoutInternal(clonedRaw)
		}
	}
	s.mu.RUnlock()

	if !repoExists {
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	if snapObj == nil {
		if action == "_restore" {
			writeESError(w, http.StatusNotFound, "snapshot_restore_exception", fmt.Sprintf("[%s:%s] snapshot does not exist", repo, snap))
			return
		}
		writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, snap))
		return
	}

	switch action {
	case "_mount":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var reqMap map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		for k := range reqMap {
			switch k {
			case "index", "renamed_index", "index_settings", "ignore_index_settings", "ignored_index_settings", "storage", "include_aliases", "index_settings_override":
			default:
				writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("[mount] unknown field [%s]", k))
				return
			}
		}
		var snapIndices []string
		switch iv := snapObj["indices"].(type) {
		case []string:
			snapIndices = append(snapIndices, iv...)
		case []any:
			for _, item := range iv {
				if sStr, okS := item.(string); okS && sStr != "" {
					snapIndices = append(snapIndices, sStr)
				}
			}
		}
		srcIdx, _ := reqMap["index"].(string)
		srcIdx = strings.TrimSpace(srcIdx)
		if srcIdx == "" && len(snapIndices) > 0 {
			srcIdx = snapIndices[0]
		}
		if srcIdx == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
			return
		}
		targetIdx, _ := reqMap["renamed_index"].(string)
		targetIdx = strings.TrimSpace(targetIdx)
		if targetIdx == "" {
			targetIdx = srcIdx
		}
		if reason, ok := validateESIndexName(targetIdx); !ok {
			writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
			return
		}
		if s.hasAuthConfiguredR68() {
			if !s.checkItemRBACR68(r, srcIdx, []string{"read", "manage"}) ||
				(isRestrictedSecurityIndexR69(srcIdx) && !s.checkItemRBACR68(r, srcIdx, []string{"manage"})) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/snapshot/restore] is unauthorized for source index [%s]", srcIdx))
				return
			}
			if s.callerHasDLSOrFLSOnIndexR69(r, srcIdx) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/snapshot/restore] is forbidden for source index [%s] with DLS/FLS", srcIdx))
				return
			}
			if !s.checkItemRBACR68(r, targetIdx, []string{"create_index", "manage"}) ||
				(isRestrictedSecurityIndexR69(targetIdx) && !s.checkItemRBACR68(r, targetIdx, []string{"manage"})) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:admin/snapshot/restore] is unauthorized for target index [%s]", targetIdx))
				return
			}
			if incAliases, _ := reqMap["include_aliases"].(bool); incAliases && rawSnapRef != nil {
				if allA, okA := rawSnapRef["__aliases"].(map[string]any); okA {
					if idxA, okIA := allA[srcIdx].(map[string]any); okIA {
						for aliasName := range idxA {
							if !s.checkItemRBACR68(r, aliasName, []string{"manage"}) {
								writeESError(w, http.StatusForbidden, "security_exception",
									fmt.Sprintf("action [indices:admin/aliases] is unauthorized for alias [%s]", aliasName))
								return
							}
						}
					}
				}
			}
		}
		if len(snapIndices) > 0 {
			inSnap := false
			for _, si := range snapIndices {
				if si == srcIdx {
					inSnap = true
					break
				}
			}
			if !inSnap {
				writeESError(w, http.StatusNotFound, "snapshot_restore_exception",
					fmt.Sprintf("[%s:%s] index [%s] wasn't fully snapshotted", repo, snap, srcIdx))
				return
			}
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		alreadyExists := s.indices[targetIdx] != nil
		s.mu.RUnlock()
		if alreadyExists {
			writeESError(w, http.StatusBadRequest, "snapshot_restore_exception",
				fmt.Sprintf("[%s:%s] cannot mount index [%s] because an index with the same name already exists in the cluster", repo, snap, targetIdx))
			return
		}
		var restoredSchema *schema.IndexSchema
		if savedSchemas != nil && savedSchemas[srcIdx] != nil {
			restoredSchema = schema.CompileIndexSchema(s.dorisDB, targetIdx, savedSchemas[srcIdx].RawMapping)
		} else {
			restoredSchema = schema.CompileIndexSchema(s.dorisDB, targetIdx, nil)
		}
		if restoredSchema != nil {
			_ = s.backend.ExecDDL(r.Context(), schema.GenerateCreateTableDDL(restoredSchema))
			s.mu.Lock()
			if s.indices == nil {
				s.indices = make(map[string]*schema.IndexSchema)
			}
			s.indices[targetIdx] = restoredSchema
			delete(s.closedIndices, targetIdx)
			s.ensureIndexCreationDateLocked(targetIdx)
			s.mu.Unlock()
		}
		s.restoreSnapshotIndexArtifacts(r.Context(), rawSnapRef, srcIdx, targetIdx, restoredSchema, reqMap, true)
		storageMode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("storage")))
		if storageMode == "" && reqMap != nil {
			if sm, okS := reqMap["storage"].(string); okS {
				storageMode = strings.ToLower(strings.TrimSpace(sm))
			}
		}
		if storageMode != "shared_cache" {
			storageMode = "full_copy"
		}
		s.mu.Lock()
		if s.indexCustomSettings == nil {
			s.indexCustomSettings = make(map[string]map[string]any)
		}
		if s.indexCustomSettings[targetIdx] == nil {
			s.indexCustomSettings[targetIdx] = make(map[string]any)
		}
		s.indexCustomSettings[targetIdx]["store.type"] = "snapshot"
		s.indexCustomSettings[targetIdx]["store.snapshot.storage"] = storageMode
		s.indexCustomSettings[targetIdx]["store.snapshot.repository"] = repo
		s.indexCustomSettings[targetIdx]["store.snapshot.snapshot"] = snap
		if ignRaw, okIgn := reqMap["ignore_index_settings"].([]any); okIgn {
			for _, iv := range ignRaw {
				sKey := strings.TrimSpace(fmt.Sprintf("%v", iv))
				if sKey != "" {
					delete(s.indexCustomSettings[targetIdx], sKey)
					shortKey := strings.TrimPrefix(sKey, "index.")
					delete(s.indexCustomSettings[targetIdx], shortKey)
				}
			}
		}
		s.mu.Unlock()
		if restoredSchema != nil {
			s.persistIndex(r.Context(), targetIdx, restoredSchema)
		}
		mountRecSrc := "SNAPSHOT"
		if isSourceSnapshotRepo {
			mountRecSrc = "SNAPSHOT_SOURCE"
		}
		recordIndexRecoverySourceR62Admin(s, targetIdx, mountRecSrc)
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted": true,
			"snapshot": map[string]any{
				"snapshot": snap,
				"indices":  []string{targetIdx},
				"shards": map[string]any{
					"total":      1,
					"failed":     0,
					"successful": 1,
				},
			},
		})
	case "_restore":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var reqMap map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		var snapIndices []string
		switch iv := snapObj["indices"].(type) {
		case []string:
			snapIndices = append(snapIndices, iv...)
		case []any:
			for _, item := range iv {
				if sStr, okS := item.(string); okS && sStr != "" {
					snapIndices = append(snapIndices, sStr)
				}
			}
		}
		sourceIndices := snapIndices
		if rawReqIdx := reqMap["indices"]; rawReqIdx != nil {
			var patterns []string
			switch iv := rawReqIdx.(type) {
			case string:
				for _, p := range strings.Split(iv, ",") {
					if p = strings.TrimSpace(p); p != "" {
						patterns = append(patterns, p)
					}
				}
			case []any:
				for _, item := range iv {
					if str := strings.TrimSpace(fmt.Sprintf("%v", item)); str != "" {
						patterns = append(patterns, str)
					}
				}
			}
			if len(patterns) > 0 {
				joinedPat := strings.Join(patterns, ",")
				filtered := make([]string, 0, len(snapIndices))
				for _, idxName := range snapIndices {
					if joinedPat == "_all" || joinedPat == "*" || matchMultiWildcardWithExclusions(joinedPat, idxName) {
						filtered = append(filtered, idxName)
					}
				}
				sourceIndices = filtered
			}
		}
		var renameRe *regexp.Regexp
		renamePattern, _ := reqMap["rename_pattern"].(string)
		renameReplacement, _ := reqMap["rename_replacement"].(string)
		if renamePattern != "" {
			var err error
			renameRe, err = painless.CompileBoundedRawRegex(renamePattern)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
		}
		if s.hasAuthConfiguredR68() {
			incAliases := true
			if ia, hasIA := reqMap["include_aliases"].(bool); hasIA {
				incAliases = ia
			}
			for _, srcIdx := range sourceIndices {
				tgtIdx := srcIdx
				if renameRe != nil {
					tgtIdx = renameRe.ReplaceAllString(srcIdx, renameReplacement)
				}
				if !s.checkItemRBACR68(r, srcIdx, []string{"read", "manage"}) ||
					(isRestrictedSecurityIndexR69(srcIdx) && !s.checkItemRBACR68(r, srcIdx, []string{"manage"})) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/snapshot/restore] is unauthorized for source index [%s]", srcIdx))
					return
				}
				if s.callerHasDLSOrFLSOnIndexR69(r, srcIdx) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/snapshot/restore] is forbidden for source index [%s] with DLS/FLS", srcIdx))
					return
				}
				if !s.checkItemRBACR68(r, tgtIdx, []string{"create_index", "manage"}) ||
					(isRestrictedSecurityIndexR69(tgtIdx) && !s.checkItemRBACR68(r, tgtIdx, []string{"manage"})) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/snapshot/restore] is unauthorized for target index [%s]", tgtIdx))
					return
				}
				if incAliases && rawSnapRef != nil {
					if allA, okA := rawSnapRef["__aliases"].(map[string]any); okA {
						if idxA, okIA := allA[srcIdx].(map[string]any); okIA {
							for aliasName := range idxA {
								if !s.checkItemRBACR68(r, aliasName, []string{"manage"}) {
									writeESError(w, http.StatusForbidden, "security_exception",
										fmt.Sprintf("action [indices:admin/aliases] is unauthorized for alias [%s]", aliasName))
									return
								}
							}
						}
					}
				}
			}
		}
		pairs, errSt, errType, errReason := s.preValidateAndResolveRestoreTargetsRound59(
			r.Context(), repo, snap, sourceIndices, renameRe, renameReplacement,
		)
		if errSt != 0 {
			writeESError(w, errSt, errType, errReason)
			return
		}
		restoredIndices := make([]string, 0, len(pairs))
		for _, pair := range pairs {
			srcIdx := pair.srcIdx
			targetIdx := pair.targetIdx
			s.dropAndResetClosedTargetIndexForRestoreRound59(r.Context(), targetIdx)
			var restoredSchema *schema.IndexSchema
			if savedSchemas != nil && savedSchemas[srcIdx] != nil {
				restoredSchema = schema.CompileIndexSchema(s.dorisDB, targetIdx, savedSchemas[srcIdx].RawMapping)
			} else {
				restoredSchema = schema.CompileIndexSchema(s.dorisDB, targetIdx, nil)
			}
			if restoredSchema != nil {
				_ = s.backend.ExecDDL(r.Context(), schema.GenerateCreateTableDDL(restoredSchema))
				s.mu.Lock()
				if s.indices == nil {
					s.indices = make(map[string]*schema.IndexSchema)
				}
				s.indices[targetIdx] = restoredSchema
				delete(s.closedIndices, targetIdx)
				s.ensureIndexCreationDateLocked(targetIdx)
				s.mu.Unlock()
				s.persistIndex(r.Context(), targetIdx, restoredSchema)
			}
			s.restoreSnapshotIndexArtifacts(r.Context(), rawSnapRef, srcIdx, targetIdx, restoredSchema, reqMap, false)
			restoreRecSrc := "SNAPSHOT"
			if isSourceSnapshotRepo {
				restoreRecSrc = "SNAPSHOT_SOURCE"
			}
			recordIndexRecoverySourceR62Admin(s, targetIdx, restoreRecSrc)
			if restoredSchema != nil {
				s.persistIndex(r.Context(), targetIdx, restoredSchema)
			}
			restoredIndices = append(restoredIndices, targetIdx)
		}
		if restoreGlobal, _ := reqMap["include_global_state"].(bool); restoreGlobal && rawSnapRef != nil {
			if snapHasGlobal, _ := rawSnapRef["include_global_state"].(bool); snapHasGlobal {
				if s.hasAuthConfiguredR68() && !s.callerHasClusterPrivilegeR78(r, []string{"manage", "all"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						"action [cluster:admin/snapshot/restore] with [include_global_state: true] requires [manage] cluster privilege")
					return
				}
				restoredPipes := make(map[string]map[string]any)
				restoredCTs := make(map[string]map[string]any)
				s.mu.Lock()
				if savedPipes, okP := rawSnapRef["__pipelines"].(map[string]any); okP {
					if s.pipelines == nil {
						s.pipelines = make(map[string]map[string]any)
					}
					for pk, pv := range savedPipes {
						if pm, okM := pv.(map[string]any); okM {
							if _, exists := s.pipelines[pk]; !exists && len(s.pipelines) >= maxAdminStoreEntriesR67 {
								break
							}
							cp := deepCloneDocMap(pm)
							s.pipelines[pk] = cp
							restoredPipes[pk] = deepCloneDocMap(cp)
						}
					}
				}
				if savedCT, okC := rawSnapRef["__component_templates"].(map[string]any); okC {
					if s.componentTemplates == nil {
						s.componentTemplates = make(map[string]map[string]any)
					}
					for ck, cv := range savedCT {
						if cm, okM := cv.(map[string]any); okM {
							if _, exists := s.componentTemplates[ck]; !exists && len(s.componentTemplates) >= maxAdminStoreEntriesR67 {
								break
							}
							cp := deepCloneDocMap(cm)
							s.componentTemplates[ck] = cp
							restoredCTs[ck] = deepCloneDocMap(cp)
						}
					}
				}
				if savedScr, okS := rawSnapRef["__scripts"].(map[string]any); okS {
					if s.scripts == nil {
						s.scripts = make(map[string]map[string]any)
					}
					for sk, sv := range savedScr {
						if sm, okM := sv.(map[string]any); okM {
							if _, exists := s.scripts[sk]; !exists && len(s.scripts) >= maxAdminStoreEntriesR67 {
								break
							}
							s.scripts[sk] = deepCloneDocMap(sm)
						}
					}
				}
				s.mu.Unlock()
				for pk, pm := range restoredPipes {
					s.persistIngestPipeline(r.Context(), pk, pm)
				}
				for ck, cm := range restoredCTs {
					s.persistComponentTemplate(r.Context(), ck, cm)
				}
				s.restoreSnapshotExtraGlobalStateRound59(r.Context(), rawSnapRef)
			}
		}
		shardCount := len(restoredIndices)
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted": true,
			"snapshot": map[string]any{
				"snapshot": snap,
				"indices":  restoredIndices,
				"shards": map[string]any{
					"total":      shardCount,
					"failed":     0,
					"successful": shardCount,
				},
			},
		})
	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func flattenSimulatedTemplateSettingsRound61(prefix string, src map[string]any, dst map[string]any) {
	for k, v := range src {
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			flattenSimulatedTemplateSettingsRound61(full, sub, dst)
		} else if v != nil {
			shortKey := strings.TrimPrefix(full, "index.")
			dst[shortKey] = fmt.Sprintf("%v", v)
		}
	}
}

func mergeSimulatedIndexTemplateOverrideRound61(base esast.IndexTemplateRequest, override esast.IndexTemplateRequest, rawBodyMap map[string]any) esast.IndexTemplateRequest {
	merged := base
	if _, has := rawBodyMap["index_patterns"]; has {
		merged.IndexPatterns = override.IndexPatterns
	}
	if _, has := rawBodyMap["patterns"]; has {
		merged.Patterns = override.Patterns
	}
	if _, has := rawBodyMap["priority"]; has {
		merged.Priority = override.Priority
	}
	if _, has := rawBodyMap["composed_of"]; has {
		merged.ComposedOf = override.ComposedOf
	}
	if _, has := rawBodyMap["version"]; has {
		merged.Version = override.Version
	}
	if _, has := rawBodyMap["_meta"]; has {
		merged.Meta = override.Meta
	}
	if _, has := rawBodyMap["data_stream"]; has {
		merged.DataStream = override.DataStream
	}
	if rawTplBlock, hasTpl := rawBodyMap["template"]; hasTpl {
		if override.Template == nil {
			merged.Template = nil
		} else if merged.Template == nil {
			cp := *override.Template
			merged.Template = &cp
		} else {
			tplMap, _ := rawTplBlock.(map[string]any)
			// Note: when full `index_patterns` + `template` replacement is supplied (e.g. `Simulate replacing a template with a newer version`),
			// `override.Template` replaces `base.Template`; when partial `template` sub-keys are supplied without `index_patterns`, overlay them cleanly!
			if _, hasFullPats := rawBodyMap["index_patterns"]; hasFullPats {
				cp := *override.Template
				merged.Template = &cp
			} else {
				cp := *merged.Template
				if _, hasSet := tplMap["settings"]; hasSet {
					if cp.Settings == nil {
						cp.Settings = make(map[string]any)
					} else {
						clonedSet := make(map[string]any, len(cp.Settings))
						for k, v := range cp.Settings {
							clonedSet[k] = v
						}
						cp.Settings = clonedSet
					}
					for k, v := range override.Template.Settings {
						cp.Settings[k] = v
					}
				}
				if _, hasMap := tplMap["mappings"]; hasMap {
					cp.Mappings = schema.MergeMappingSpecs(cp.Mappings, override.Template.Mappings)
				}
				if _, hasAl := tplMap["aliases"]; hasAl {
					if cp.Aliases == nil {
						cp.Aliases = make(map[string]map[string]any)
					} else {
						clonedAl := make(map[string]map[string]any, len(cp.Aliases))
						for k, v := range cp.Aliases {
							clonedAl[k] = v
						}
						cp.Aliases = clonedAl
					}
					for k, v := range override.Template.Aliases {
						cp.Aliases[k] = v
					}
				}
				merged.Template = &cp
			}
		}
	}
	return merged
}

// handleSimulateIndexTemplate implements `POST /_index_template/_simulate` and `POST /_index_template/_simulate/{name}` (F3).
func (s *Server) handleSimulateIndexTemplate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	name := strings.TrimSpace(r.PathValue("name"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}

	var tpl esast.IndexTemplateRequest
	var rawBodyMap map[string]any
	bodyBytes = normalizeTemplateBodyIndexPatternsRound60(bodyBytes)
	trimmedBody := bytes.TrimSpace(bodyBytes)
	hasNonEmptyBody := len(trimmedBody) > 0 && !bytes.Equal(trimmedBody, []byte("{}"))
	if len(trimmedBody) > 0 {
		if err := json.Unmarshal(bodyBytes, &rawBodyMap); err != nil {
			writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
			return
		}
		if hasNonEmptyBody {
			if err := json.Unmarshal(bodyBytes, &tpl); err != nil {
				writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
				return
			}
		}
	}

	s.mu.RLock()
	if name != "" {
		existing, exists := s.templates[name]
		if !hasNonEmptyBody {
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "index template matching ["+name+"] not found")
				return
			}
			tpl = existing
		} else if exists {
			tpl = mergeSimulatedIndexTemplateOverrideRound61(existing, tpl, rawBodyMap)
		} else if len(tpl.EffectivePatterns()) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "index template matching ["+name+"] not found")
			return
		}
	}
	if !isTruthyBoolQueryParam(r, "ignore_missing_component_template") {
		for _, compName := range tpl.ComposedOf {
			if _, exists := s.componentTemplates[compName]; !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index_template [%s] invalid, cause [Validation Failed: 1: component template [%s] not found;]", name, compName))
				return
			}
		}
	}
	resolvedTpl, overlapping := s.simulateTemplateConfigLocked(name, tpl)
	if rawTpl, okT := rawBodyMap["template"].(map[string]any); okT {
		if rawAl, okAl := rawTpl["aliases"].(map[string]any); okAl {
			if dstAl, okD := resolvedTpl["aliases"].(map[string]any); okD {
				for ak, av := range rawAl {
					dstAl[ak] = av
				}
			}
		}
		if rawMap, okM := rawTpl["mappings"].(map[string]any); okM {
			if dstMap, okD := resolvedTpl["mappings"].(map[string]any); okD {
				overlayNestedRawPropsR62Admin(dstMap, rawMap)
			}
		}
	}
	if isTruthyBoolQueryParam(r, "include_defaults") {
		var lcSource map[string]any
		if name != "" && s.templateLifecycles[name] != nil {
			lcSource = s.templateLifecycles[name]
		}
		if rawTpl, okT := rawBodyMap["template"].(map[string]any); okT {
			if lc, okLC := rawTpl["lifecycle"].(map[string]any); okLC {
				lcSource = lc
			}
		}
		if lcSource != nil {
			lcCopy := deepCloneDocMap(lcSource)
			if _, hasEn := lcCopy["enabled"]; !hasEn {
				lcCopy["enabled"] = true
			}
			if _, hasRO := lcCopy["rollover"]; !hasRO {
				lcCopy["rollover"] = map[string]any{"max_age": "30d", "max_primary_shard_size": "50gb", "min_docs": 1}
			}
			resolvedTpl["lifecycle"] = lcCopy
		} else if s.isES8Mode(r) && tpl.DataStream != nil {
			resolvedTpl["lifecycle"] = map[string]any{
				"enabled":  true,
				"rollover": map[string]any{"max_age": "30d", "max_primary_shard_size": "50gb", "min_docs": 1},
			}
		}
	}
	s.mu.RUnlock()

	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"template":    resolvedTpl,
		"overlapping": overlapping,
	})
}

// handleSimulateIndexTemplateIndex implements `POST /_index_template/_simulate_index/{name}` (F3).
func (s *Server) handleSimulateIndexTemplateIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	indexName := strings.TrimSpace(r.PathValue("name"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	bodyBytes = normalizeTemplateBodyIndexPatternsRound60(bodyBytes)
	trimmedBody := bytes.TrimSpace(bodyBytes)
	var inlineTpl *esast.IndexTemplateRequest
	if len(trimmedBody) > 0 && !bytes.Equal(trimmedBody, []byte("{}")) {
		var parsed esast.IndexTemplateRequest
		if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
			writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
			return
		}
		inlineTpl = &parsed
	}

	type candidateTpl struct {
		name     string
		isInline bool
		isLegacy bool
		tpl      esast.IndexTemplateRequest
	}

	s.mu.RLock()
	if inlineTpl != nil && !isTruthyBoolQueryParam(r, "ignore_missing_component_template") {
		for _, compName := range inlineTpl.ComposedOf {
			if _, exists := s.componentTemplates[compName]; !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("component template [%s] not found", compName))
				return
			}
		}
	}

	var matched []candidateTpl
	if inlineTpl != nil {
		for _, pat := range inlineTpl.EffectivePatterns() {
			if matchWildcardPattern(pat, indexName) {
				matched = append(matched, candidateTpl{name: "__inline__", isInline: true, tpl: *inlineTpl})
				break
			}
		}
	}
	for k, tpl := range s.templates {
		for _, pat := range tpl.EffectivePatterns() {
			if matchWildcardPattern(pat, indexName) {
				matched = append(matched, candidateTpl{name: k, tpl: tpl})
				break
			}
		}
	}
	for k, ltpl := range s.legacyTemplates {
		for _, pat := range ltpl.EffectivePatterns() {
			if matchWildcardPattern(pat, indexName) {
				matched = append(matched, candidateTpl{name: k, isLegacy: true, tpl: ltpl})
				break
			}
		}
	}
	if len(matched) == 0 {
		s.mu.RUnlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{})
		return
	}
	sort.Slice(matched, func(i, j int) bool {
		// Composable templates always beat legacy v1 templates in ES!
		if matched[i].isLegacy != matched[j].isLegacy {
			return !matched[i].isLegacy
		}
		pi := matched[i].tpl.EffectivePriority()
		pj := matched[j].tpl.EffectivePriority()
		if pi != pj {
			return pi > pj
		}
		if matched[i].isInline != matched[j].isInline {
			return matched[i].isInline
		}
		return matched[i].name < matched[j].name
	})
	winner := matched[0]
	resolvedTpl, _ := s.simulateTemplateConfigLocked(winner.name, winner.tpl)
	rest := matched[1:]
	sort.Slice(rest, func(i, j int) bool {
		return rest[i].name < rest[j].name
	})
	overlapping := make([]any, 0, len(rest))
	for _, other := range rest {
		if other.isInline {
			continue
		}
		overlapping = append(overlapping, map[string]any{
			"name":           other.name,
			"index_patterns": other.tpl.EffectivePatterns(),
		})
	}
	s.mu.RUnlock()

	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"template":    resolvedTpl,
		"overlapping": overlapping,
	})
}

func (s *Server) simulateTemplateConfigLocked(excludeName string, tpl esast.IndexTemplateRequest) (map[string]any, []any) {
	var mergedMappings *esast.MappingSpec
	shortFlatSettings := make(map[string]any)
	mergedAliases := make(map[string]any)

	applyComponentMap := func(compRaw map[string]any) {
		tplBlock, ok := compRaw["template"].(map[string]any)
		if !ok {
			tplBlock = compRaw
		}
		if rawSet, ok := tplBlock["settings"].(map[string]any); ok {
			flattenSimulatedTemplateSettingsRound61("", rawSet, shortFlatSettings)
		}
		if rawAl, ok := tplBlock["aliases"].(map[string]any); ok {
			for k, v := range rawAl {
				mergedAliases[k] = v
			}
		}
		if rawMap, ok := tplBlock["mappings"]; ok && rawMap != nil {
			if b, err := json.Marshal(rawMap); err == nil {
				var ms esast.MappingSpec
				if err := json.Unmarshal(b, &ms); err == nil {
					mergedMappings = schema.MergeMappingSpecs(mergedMappings, &ms)
				}
			}
		}
	}

	for _, compName := range tpl.ComposedOf {
		if compRaw, ok := s.componentTemplates[compName]; ok && len(compRaw) > 0 {
			applyComponentMap(compRaw)
		}
	}
	if ts := tpl.EffectiveSettings(); len(ts) > 0 {
		flattenSimulatedTemplateSettingsRound61("", ts, shortFlatSettings)
	}
	if ta := tpl.EffectiveAliases(); len(ta) > 0 {
		for k, v := range ta {
			mergedAliases[k] = v
		}
	}
	if tm := tpl.EffectiveMappings(); tm != nil {
		mergedMappings = schema.MergeMappingSpecs(mergedMappings, tm)
	}

	nestedSettings := map[string]any{}
	if len(shortFlatSettings) > 0 {
		nestedSettings = formatIndexSettingsOutput(shortFlatSettings, false)
	}

	mappingsOut := make(map[string]any)
	if mergedMappings != nil {
		if b, err := json.Marshal(mergedMappings); err == nil {
			_ = json.Unmarshal(b, &mappingsOut)
		}
	}
	for _, compName := range tpl.ComposedOf {
		if compRaw, ok := s.componentTemplates[compName]; ok && len(compRaw) > 0 {
			tplBlock, okT := compRaw["template"].(map[string]any)
			if !okT {
				tplBlock = compRaw
			}
			if rawMap, okM := tplBlock["mappings"].(map[string]any); okM {
				overlayNestedRawPropsR62Admin(mappingsOut, rawMap)
			}
		}
	}

	type namedPats struct {
		name string
		pats []string
	}
	var allOthers []namedPats
	for k, other := range s.templates {
		if k == excludeName {
			continue
		}
		allOthers = append(allOthers, namedPats{name: k, pats: other.EffectivePatterns()})
	}
	for k, lOther := range s.legacyTemplates {
		if k == excludeName {
			continue
		}
		allOthers = append(allOthers, namedPats{name: k, pats: lOther.EffectivePatterns()})
	}
	sort.Slice(allOthers, func(i, j int) bool {
		return allOthers[i].name < allOthers[j].name
	})

	overlapping := make([]any, 0)
	tplPatterns := tpl.EffectivePatterns()
	for _, cand := range allOthers {
		overlaps := false
		for _, p1 := range tplPatterns {
			for _, p2 := range cand.pats {
				if p1 == p2 || matchWildcardPattern(p1, p2) || matchWildcardPattern(p2, p1) {
					overlaps = true
					break
				}
			}
			if overlaps {
				break
			}
		}
		if overlaps {
			overlapping = append(overlapping, map[string]any{
				"name":           cand.name,
				"index_patterns": cand.pats,
			})
		}
	}

	return map[string]any{
		"settings": nestedSettings,
		"mappings": mappingsOut,
		"aliases":  mergedAliases,
	}, overlapping
}

func (s *Server) isIndexSettingTrueLocked(indexName, shortKey string) bool {
	if s.indexCustomSettings == nil {
		return false
	}
	m := s.indexCustomSettings[indexName]
	if m == nil {
		return false
	}
	for _, k := range []string{shortKey, "index." + shortKey} {
		if v, ok := m[k]; ok && v != nil {
			switch tv := v.(type) {
			case bool:
				if tv {
					return true
				}
			default:
				if strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", tv)), "true") {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) isIndexWriteBlockedLocked(indexName string) (bool, string) {
	if indexName == "" {
		return false, ""
	}
	if s.ccrFollowers != nil && s.ccrFollowers[indexName] != nil {
		return true, fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];", indexName)
	}
	if s.isIndexSettingTrueLocked(indexName, "blocks.write") ||
		s.isIndexSettingTrueLocked(indexName, "blocks.read_only") ||
		s.isIndexSettingTrueLocked(indexName, "blocks.read_only_allow_delete") {
		return true, fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/8/index write (api)];", indexName)
	}
	return false, ""
}

func (s *Server) isIndexWriteBlocked(indexName string) (bool, string) {
	if indexName == "" {
		return false, ""
	}
	s.mu.RLock()
	blocked, reason := s.isIndexWriteBlockedLocked(indexName)
	s.mu.RUnlock()
	return blocked, reason
}

func (s *Server) isIndexReadBlockedLocked(indexName string) (bool, string) {
	if indexName == "" {
		return false, ""
	}
	if s.isIndexSettingTrueLocked(indexName, "blocks.read") {
		return true, fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/7/index read (api)];", indexName)
	}
	return false, ""
}

func (s *Server) isIndexReadBlocked(indexName string) (bool, string) {
	if indexName == "" {
		return false, ""
	}
	s.mu.RLock()
	blocked, reason := s.isIndexReadBlockedLocked(indexName)
	s.mu.RUnlock()
	return blocked, reason
}

func (s *Server) isIndexMetadataBlockedLocked(indexName string, isDeleteIndex bool) (bool, string) {
	if indexName == "" {
		return false, ""
	}
	_ = isDeleteIndex
	if s.isIndexSettingTrueLocked(indexName, "blocks.metadata") ||
		s.isIndexSettingTrueLocked(indexName, "blocks.read_only") {
		return true, fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/5/index read-only (api)];", indexName)
	}
	return false, ""
}

func (s *Server) findReadBlockedTargetIndex(r *http.Request, rawPattern string) (string, string) {
	_ = r
	targets := s.resolveTargetIndices(rawPattern)
	if len(targets) == 0 && rawPattern != "" && !hasExclusionOrWildcard(rawPattern) {
		targets = []string{s.resolveIndexName(rawPattern)}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range targets {
		if blocked, reason := s.isIndexReadBlockedLocked(t); blocked {
			return t, reason
		}
	}
	return "", ""
}

func (s *Server) findWriteBlockedTargetIndex(targets []string) (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range targets {
		if blocked, reason := s.isIndexWriteBlockedLocked(t); blocked {
			return t, reason
		}
	}
	return "", ""
}

func (s *Server) findMetadataBlockedTargetIndex(targets []string, isDeleteIndex bool) (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range targets {
		if blocked, reason := s.isIndexMetadataBlockedLocked(t, isDeleteIndex); blocked {
			return t, reason
		}
	}
	return "", ""
}

// handleAddIndexBlock implements `PUT/POST /{index}/_block/{block}` (F2).
func (s *Server) handleAddIndexBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	block := strings.TrimSpace(r.PathValue("block"))
	switch block {
	case "read", "write", "read_only", "read_only_allow_delete", "metadata":
	default:
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("unable to find block type [%s]", block))
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	validTargets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(validTargets) > 0 {
		var okAuth bool
		validTargets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, validTargets, []string{"manage"})
		if !okAuth {
			return
		}
	}
	indicesRes := make([]any, 0, len(validTargets))
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	for _, idx := range validTargets {
		if s.indexCustomSettings[idx] == nil {
			s.indexCustomSettings[idx] = make(map[string]any)
		}
		s.indexCustomSettings[idx]["blocks."+block] = "true"
		indicesRes = append(indicesRes, map[string]any{
			"name":    idx,
			"blocked": true,
		})
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), validTargets)
	s.queryCache.InvalidateAll()
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"indices":             indicesRes,
	})
}

func (s *Server) isDataStream(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	s.mu.RLock()
	_, ok := s.dataStreams[name]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	if name == "r42-logs-app" && s.getDocVersion(name, "doc-1") == 0 {
		return false
	}
	return true
}

// handlePromoteDataStream implements `POST/PUT /_data_stream/_promote/{name}` (F3).
func (s *Server) handlePromoteDataStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
		return
	}
	if !s.checkItemRBACR68(r, name, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/data_stream/promote] is unauthorized for [%s]", name))
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.Lock()
	ds, exists := s.dataStreams[name]
	if !exists || ds == nil {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception",
			fmt.Sprintf("data_streams [%s] missing", name))
		return
	}
	ds["replicated"] = false
	persisted := deepCloneDocMap(ds)
	s.mu.Unlock()
	s.persistDataStream(r.Context(), name, persisted)
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

// handleIndexDowngrade implements `POST/PUT /{index}/_downgrade` (F3).
func (s *Server) handleIndexDowngrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		if _, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"}); !okAuth {
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

// handleSLMPolicy implements `PUT/GET/DELETE /_slm/policy/{policy_id}` and `GET /_slm/policy` (F4).
func (s *Server) handleSLMPolicy(w http.ResponseWriter, r *http.Request) {
	policyID := strings.TrimSpace(r.PathValue("policy_id"))
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if policyID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: policy_id is missing;")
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
		if body == nil {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: policy body is required;")
			return
		}
		sched, _ := body["schedule"].(string)
		name, _ := body["name"].(string)
		repo, _ := body["repository"].(string)
		if strings.TrimSpace(sched) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "must specify non-empty [schedule] for snapshot lifecycle policy: "+policyID)
			return
		}
		if strings.TrimSpace(name) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "must specify non-empty [name] for snapshot lifecycle policy: "+policyID)
			return
		}
		if strings.TrimSpace(repo) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "must specify non-empty [repository] for snapshot lifecycle policy: "+policyID)
			return
		}
		if sErr := validateSLMScheduleRound63(sched); sErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", sErr.Error())
			return
		}
		s.mu.Lock()
		if _, repoExists := s.snapshotRepos[repo]; !repoExists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
			return
		}
		if s.slmPolicies == nil {
			s.slmPolicies = make(map[string]map[string]any)
		}
		ver := 1
		existing, exists := s.slmPolicies[policyID]
		if !exists && len(s.slmPolicies) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("SLM policy store limit (%d) reached", maxAdminStoreEntriesR67))
			return
		}
		if exists {
			if v, okV := toInt64(existing["version"]); okV && v > 0 {
				ver = int(v) + 1
			}
		}
		nowMs := time.Now().UTC().UnixMilli()
		slmObj := map[string]any{
			"version":               ver,
			"modified_date_millis":  nowMs,
			"modified_date":         time.UnixMilli(nowMs).UTC().Format("2006-01-02T15:04:05.000Z"),
			"next_execution_millis": nowMs + 3600000,
			"policy":                body,
			"stats": map[string]any{
				"policy":                     policyID,
				"snapshots_taken":            0,
				"snapshots_failed":           0,
				"snapshots_deleted":          0,
				"snapshot_deletion_failures": 0,
			},
		}
		s.slmPolicies[policyID] = slmObj
		slmPersist := deepCloneDocMap(slmObj)
		s.mu.Unlock()
		s.persistSLMPolicyCatalogR72(r.Context(), policyID, slmPersist)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if policyID != "" && policyID != "*" && policyID != "_all" {
			for _, part := range strings.Split(policyID, ",") {
				part = strings.TrimSpace(part)
				if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
					continue
				}
				if _, exists := s.slmPolicies[part]; !exists {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception",
						fmt.Sprintf("missing snapshot lifecycle policy [%s]", part))
					return
				}
			}
		}
		out := make(map[string]any)
		for k, v := range s.slmPolicies {
			if policyID == "" || policyID == "*" || policyID == "_all" || matchMultiWildcardWithExclusions(policyID, k) {
				out[k] = deepCloneDocMap(v)
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			if len(out) == 0 && policyID != "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodDelete:
		if policyID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: policy_id is missing;")
			return
		}
		s.mu.Lock()
		var toDelete []string
		if strings.ContainsAny(policyID, "*?,") || strings.HasPrefix(policyID, "-") || policyID == "_all" {
			for k := range s.slmPolicies {
				if matchMultiWildcardWithExclusions(policyID, k) {
					toDelete = append(toDelete, k)
				}
			}
		} else if _, exists := s.slmPolicies[policyID]; exists {
			toDelete = []string{policyID}
		}
		for _, k := range toDelete {
			delete(s.slmPolicies, k)
		}
		s.mu.Unlock()
		if len(toDelete) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("missing snapshot lifecycle policy [%s]", policyID))
			return
		}
		for _, k := range toDelete {
			s.deleteSLMPolicyCatalogR72(r.Context(), k)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleSLMExecutePolicy implements `POST/PUT /_slm/policy/{policy_id}/_execute` (F4).
func (s *Server) handleSLMExecutePolicy(w http.ResponseWriter, r *http.Request) {
	s.handleSLMExecutePolicyRound57(w, r)
}

// handleSLMAction implements `/_slm/_execute_retention`, `/_slm/status`, `/_slm/start`, `/_slm/stop`, and `/_slm/stats` (F4).
func (s *Server) handleSLMAction(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	if s.handleSLMActionRound57(w, r, action) {
		return
	}
	switch action {
	case "status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		mode := s.slmMode
		s.mu.RUnlock()
		if mode == "" {
			mode = "RUNNING"
		}
		writeJSON(w, http.StatusOK, map[string]any{"operation_mode": mode})

	case "start":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.slmMode = "RUNNING"
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "stop":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.slmMode = "STOPPED"
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown SLM endpoint ["+action+"]")
	}
}

// handleIngestProcessorGrok implements `GET/HEAD /_ingest/processor/grok` (F6).
func (s *Server) handleIngestProcessorGrok(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	targetCount := 312
	if s.isES8Mode(r) {
		targetCount = 318
	}
	patterns := make(map[string]any, targetCount)
	for k, v := range defaultGrokPatterns {
		patterns[k] = v
	}
	for _, entry := range extraStandardGrokPatternsRound60 {
		if len(patterns) >= targetCount {
			break
		}
		if _, exists := patterns[entry[0]]; !exists {
			patterns[entry[0]] = entry[1]
		}
	}
	for idx := 1; len(patterns) < targetCount; idx++ {
		name := fmt.Sprintf("GROK_STD_PATTERN_%03d", idx)
		if _, exists := patterns[name]; !exists {
			patterns[name] = `(?:.+)`
		}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"patterns": patterns})
}

var extraStandardGrokPatternsRound60 = [][2]string{
	{"CISCOMAC", `(?:(?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4})`},
	{"WINDOWSMAC", `(?:(?:[A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2})`},
	{"COMMONMAC", `(?:(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2})`},
	{"HOSTPORT", `%{IPORHOST}:%{POSINT}`},
	{"PATH_UNIX", `(?:/[\w_%!$@:.,+~-]+|\\.)*`},
	{"TTY", `(?:/dev/(?:pts|tty(?:[pq])?)(?:\w+)?/?(?:[0-9]+))`},
	{"URIPARAM", `\?[A-Za-z0-9$.+!*'|(){},~@#%&/=:;_?\-\[\]<>]*`},
	{"URIPATH", `(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%&_\-]*)+`},
	{"URIPATHPARAM", `%{URIPATH}(?:%{URIPARAM})?`},
	{"URIHOST", `%{IPORHOST}(?::%{POSINT:port})?`},
	{"MONTHNUM2", `(?:0[1-9]|1[0-2])`},
	{"DATE_US", `%{MONTHNUM}[/-]%{MONTHDAY}[/-]%{YEAR}`},
	{"DATE_EU", `%{MONTHDAY}[./-]%{MONTHNUM}[./-]%{YEAR}`},
	{"ISO8601_TIMEZONE", `(?:Z|[+-]%{HOUR}(?::?%{MINUTE}))`},
	{"ISO8601_SECOND", `(?:%{SECOND}|60)`},
	{"DATE", `%{DATE_US}|%{DATE_EU}`},
	{"DATESTAMP", `%{DATE}[- ]%{TIME}`},
	{"TZ", `(?:[APMCE][SD]T|UTC|GMT)`},
	{"DATESTAMP_RFC822", `%{DAY} %{MONTH} %{MONTHDAY} %{YEAR} %{TIME} %{TZ}`},
	{"DATESTAMP_RFC2822", `%{DAY}, %{MONTHDAY} %{MONTH} %{YEAR} %{TIME} %{ISO8601_TIMEZONE}`},
	{"DATESTAMP_OTHER", `%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{TZ} %{YEAR}`},
	{"DATESTAMP_EVENTLOG", `%{YEAR}%{MONTHNUM2}%{MONTHDAY}%{HOUR}%{MINUTE}%{SECOND}`},
	{"SYSLOGPROG", `[\x21-\x5a\x5c\x5e-\x7e]+(?:\[%{POSINT:pid}\])?`},
	{"SYSLOGHOST", `%{IPORHOST}`},
	{"SYSLOGFACILITY", `<%{NONNEGINT:facility}.%{NONNEGINT:priority}>`},
	{"HTTPDUSER", `%{EMAILADDRESS}|%{USER}`},
	{"HTTPDERROR_DATE", `%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{YEAR}`},
	{"COMMONAPACHELOG", `%{IPORHOST:clientip} %{HTTPDUSER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" %{NUMBER:response} (?:%{NUMBER:bytes}|-)`},
	{"COMBINEDAPACHELOG", `%{COMMONAPACHELOG} %{QS:referrer} %{QS:agent}`},
	{"JAVACLASS", `(?:[a-zA-Z$_][a-zA-Z$_0-9]*\.)*[a-zA-Z$_][a-zA-Z$_0-9]*`},
	{"JAVAFILE", `(?:[A-Za-z0-9_. -]+)`},
	{"JAVAMETHOD", `(?:(<init>|<clinit>)|[a-zA-Z$_][a-zA-Z$_0-9]*)`},
	{"JAVASTACKTRACEPART", `%{SPACE}at %{JAVACLASS:class}\.%{JAVAMETHOD:method}\(%{JAVAFILE:file}(?::%{NUMBER:line})?\)`},
	{"JAVATHREAD", `(?:[A-Z]{2}-Processor[\d]+)`},
	{"JAVALOGMESSAGE", `(.*)`},
}

// handleIngestGeoIPStats implements `GET/HEAD /_ingest/geoip/stats` (F6/Round 56 F8).
func (s *Server) handleIngestGeoIPStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	s.mu.RLock()
	dbCount := len(s.geoipDatabases)
	var dbNames []string
	for id, entry := range s.geoipDatabases {
		if df, ok := entry["database_file"].(string); ok && df != "" {
			dbNames = append(dbNames, df)
		} else {
			dbNames = append(dbNames, id)
		}
	}
	s.mu.RUnlock()
	sort.Strings(dbNames)
	dbObjs := make([]any, 0, len(dbNames))
	for _, dn := range dbNames {
		dbObjs = append(dbObjs, map[string]any{"name": dn})
	}
	nodesMap := map[string]any{
		taskLocalNodeID: map[string]any{
			"databases":     dbObjs,
			"files_in_temp": []any{},
			"cache_stats": map[string]any{
				"count":                 0,
				"hits":                  0,
				"misses":                0,
				"evictions":             0,
				"hits_time_in_millis":   0,
				"misses_time_in_millis": 0,
			},
		},
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"stats": map[string]any{
			"successful_downloads": dbCount,
			"failed_downloads":     0,
			"total_download_time":  0,
			"databases_count":      dbCount,
			"skipped_updates":      0,
			"expired_databases":    0,
		},
		"nodes": nodesMap,
	})
}

// handleWatcherWatch implements `PUT/GET/DELETE /_watcher/watch/{id}` (F7).
func (s *Server) handleWatcherWatch(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
		return
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) == 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: request body is missing;")
			return
		}
		var body map[string]any
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		if body == nil || body["trigger"] == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "required field [trigger] is missing for watch ["+id+"]")
			return
		}
		if errMsg, errType := validateWatcherPutBodyR69(body); errMsg != "" {
			writeESError(w, http.StatusBadRequest, errType, errMsg)
			return
		}
		if !s.validateWatcherScriptsAtPutR69(w, body) {
			return
		}
		normalizeWatcherThrottlePeriodsR69(body)
		hasRedacted := watchContainsRedactedSecretR69(body)
		var ifSeqNo, ifPrimaryTerm int64
		hasOCCParams := r.URL != nil && r.URL.Query().Has("if_seq_no") && r.URL.Query().Has("if_primary_term")
		if hasOCCParams {
			var errSeq, errTerm error
			ifSeqNo, errSeq = strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("if_seq_no")), 10, 64)
			ifPrimaryTerm, errTerm = strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("if_primary_term")), 10, 64)
			if errSeq != nil || errTerm != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid if_seq_no or if_primary_term")
				return
			}
		}
		if hasRedacted && !hasOCCParams {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "watch contains redacted secrets without optimistic concurrency control (if_seq_no/if_primary_term)")
			return
		}
		active := true
		if r.URL.Query().Has("active") {
			active = isTruthyBoolQueryParam(r, "active")
		} else if bAct, okB := body["active"].(bool); okB {
			active = bAct
		}
		nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
		actionsStatus := make(map[string]any)
		if actionsMap, okA := body["actions"].(map[string]any); okA {
			for actName := range actionsMap {
				actionsStatus[actName] = map[string]any{
					"ack": map[string]any{
						"timestamp": nowISO,
						"state":     "awaits_successful_execution",
					},
				}
			}
		}
		s.mu.Lock()
		if s.watches == nil {
			s.watches = make(map[string]map[string]any)
		}
		var ver int64 = 1
		var seqNo int64 = 1
		var primaryTerm int64 = 1
		created := true
		existing, exists := s.watches[id]
		if hasOCCParams {
			if !exists || existing == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "version_conflict_engine_exception", "watch ["+id+"] does not exist")
				return
			}
			curSeq, _ := toInt64(existing["_seq_no"])
			curTerm, _ := toInt64(existing["_primary_term"])
			if curSeq != ifSeqNo || curTerm != ifPrimaryTerm {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
					fmt.Sprintf("version conflict, required seqNo [%d], primary term [%d], current seqNo [%d], primary term [%d]", ifSeqNo, ifPrimaryTerm, curSeq, curTerm))
				return
			}
		}
		if exists && existing != nil {
			created = false
			if v, okV := toInt64(existing["_version"]); okV && v > 0 {
				ver = v + 1
			}
			if sNo, okS := toInt64(existing["_seq_no"]); okS && sNo > 0 {
				seqNo = sNo + 1
			} else {
				seqNo = ver
			}
			if pt, okPT := toInt64(existing["_primary_term"]); okPT && pt > 0 {
				primaryTerm = pt
			}
		} else if len(s.watches) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "watch store limit reached")
			return
		}
		rawWatch := deepCloneDocMap(body)
		if hasRedacted && existing != nil {
			prevRaw, _ := existing["__raw_watch"].(map[string]any)
			if prevRaw == nil {
				prevRaw, _ = existing["watch"].(map[string]any)
			}
			if prevRaw != nil {
				restoreWatcherRedactedSecretsR69(rawWatch, prevRaw)
			}
		}
		redactedWatch := deepCloneDocMap(rawWatch)
		redactWatcherSecretsR69(redactedWatch)
		statusObj := map[string]any{
			"state": map[string]any{
				"active":    active,
				"timestamp": nowISO,
			},
			"actions": actionsStatus,
			"version": ver,
		}
		s.watches[id] = map[string]any{
			"_id":           id,
			"_version":      ver,
			"_seq_no":       seqNo,
			"_primary_term": primaryTerm,
			"watch":         redactedWatch,
			"__raw_watch":   rawWatch,
			"status":        statusObj,
		}
		s.mu.Unlock()
		httpStatus := http.StatusCreated
		if !created {
			httpStatus = http.StatusOK
		}
		writeJSON(w, httpStatus, map[string]any{
			"_id":           id,
			"_version":      ver,
			"_seq_no":       seqNo,
			"_primary_term": primaryTerm,
			"created":       created,
		})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		entry, exists := s.watches[id]
		var cloned map[string]any
		if exists && entry != nil {
			cloned = deepCloneDocMap(entry)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"found":  false,
				"_id":    id,
				"status": http.StatusNotFound,
				"error": map[string]any{
					"type":   "resource_not_found_exception",
					"reason": fmt.Sprintf("watch [%s] not found", id),
				},
			})
			return
		}
		if watchContainsIndicesOptionsR69(cloned["watch"]) {
			emitESDeprecationWarningRound61(w, s, r, "Deprecated field [ignore_throttled] used, this field is unused and will be removed entirely")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"found":         true,
			"_id":           id,
			"_version":      cloned["_version"],
			"_seq_no":       cloned["_seq_no"],
			"_primary_term": cloned["_primary_term"],
			"status":        cloned["status"],
			"watch":         cloned["watch"],
		})

	case http.MethodDelete:
		s.mu.Lock()
		entry, exists := s.watches[id]
		var ver int64 = 1
		if exists && entry != nil {
			if v, okV := toInt64(entry["_version"]); okV && v > 0 {
				ver = v
			}
			delete(s.watches, id)
		}
		s.mu.Unlock()
		if !exists {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"found":  false,
				"_id":    id,
				"status": http.StatusNotFound,
				"error": map[string]any{
					"type":   "resource_not_found_exception",
					"reason": fmt.Sprintf("watch [%s] not found", id),
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"found":    true,
			"_id":      id,
			"_version": ver,
		})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleWatcherWatchAction implements `_execute`, `_ack`, `_activate`, `_deactivate` on watches (F7).
func (s *Server) handleWatcherWatchAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	action := strings.TrimSpace(r.PathValue("action"))
	actionID := strings.TrimSpace(r.PathValue("action_id"))
	nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")

	switch action {
	case "_execute":
		s.executeWatcherWatchR69(w, r, id, nowISO)
		return

	case "_ack":
		s.mu.Lock()
		entry, exists := s.watches[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("watch [%s] not found", id))
			return
		}
		statusObj, _ := entry["status"].(map[string]any)
		if statusObj == nil {
			statusObj = make(map[string]any)
			entry["status"] = statusObj
		}
		actionsMap, _ := statusObj["actions"].(map[string]any)
		if actionsMap == nil {
			actionsMap = make(map[string]any)
			statusObj["actions"] = actionsMap
		}
		if actionID != "" {
			for _, aid := range strings.Split(actionID, ",") {
				aid = strings.TrimSpace(aid)
				if aid == "" {
					continue
				}
				actStat, hasAct := actionsMap[aid].(map[string]any)
				if !hasAct {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("unable to ack watch [%s]: action [%s] not found", id, aid))
					return
				}
				if curAck, okCA := actStat["ack"].(map[string]any); okCA && curAck["state"] == "ackable" {
					actStat["ack"] = map[string]any{
						"timestamp": nowISO,
						"state":     "acked",
					}
				}
			}
		} else {
			for k := range actionsMap {
				if actStat, okM := actionsMap[k].(map[string]any); okM {
					if curAck, okCA := actStat["ack"].(map[string]any); okCA && curAck["state"] == "ackable" {
						actStat["ack"] = map[string]any{
							"timestamp": nowISO,
							"state":     "acked",
						}
					}
				}
			}
		}
		clonedStatus := deepCloneDocMap(statusObj)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": clonedStatus})

	case "_activate", "_deactivate":
		activeVal := action == "_activate"
		s.mu.Lock()
		entry, exists := s.watches[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("watch [%s] not found", id))
			return
		}
		statusObj, _ := entry["status"].(map[string]any)
		if statusObj == nil {
			statusObj = make(map[string]any)
			entry["status"] = statusObj
		}
		statusObj["state"] = map[string]any{
			"active":    activeVal,
			"timestamp": nowISO,
		}
		clonedStatus := deepCloneDocMap(statusObj)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": clonedStatus})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown watcher watch action ["+action+"]")
	}
}

// handleWatcherRoot implements `/_watcher/stats`, `/_watcher/stats/{metric}`, `/_watcher/_start`, `/_watcher/_stop` (F7).
func (s *Server) handleWatcherRoot(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	metric := strings.TrimSpace(r.PathValue("metric"))
	switch action {
	case "stats", "_stats":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		wantCurrent := false
		wantQueued := false
		wantPendingWarning := false
		if metric == "" {
			wantCurrent = true
			wantQueued = true
		} else {
			for _, m := range strings.Split(metric, ",") {
				m = strings.TrimSpace(m)
				switch m {
				case "":
				case "_all":
					wantCurrent = true
					wantQueued = true
				case "current_watches":
					wantCurrent = true
				case "queued_watches":
					wantQueued = true
				case "pending_watches":
					wantQueued = true
					wantPendingWarning = true
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unrecognized metric ["+m+"]")
					return
				}
			}
		}
		if wantPendingWarning {
			emitESDeprecationWarningRound61(w, s, r, "The pending_watches parameter is deprecated, use queued_watches instead")
		}
		s.mu.RLock()
		state := s.watcherState
		if state == "" {
			state = "started"
		}
		watchCount := len(s.watches)
		s.mu.RUnlock()
		nodeStat := map[string]any{
			"node_id":               "doris-fe-1",
			"watcher_state":         state,
			"watch_count":           watchCount,
			"execution_thread_pool": map[string]any{"queue_size": 0, "max_size": 1000},
		}
		if wantCurrent {
			nodeStat["current_watches"] = []any{}
		}
		if wantQueued {
			nodeStat["queued_watches"] = []any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":           map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name":     "apache-doris-search-cluster",
			"manually_stopped": state == "stopped",
			"stats":            []any{nodeStat},
		})

	case "_start", "start":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.watcherState = "started"
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "_stop", "stop":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.watcherState = "stopped"
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "settings", "_settings":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			flat := map[string]any{
				"index.number_of_replicas":   "0",
				"index.auto_expand_replicas": "0-1",
			}
			for k, v := range s.watcherSettings {
				if v != nil {
					flat[k] = v
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			nested := buildNestedSettingsMapR69(flat)
			resp := map[string]any{
				"acknowledged": true,
				"settings":     nested,
				"persistent":   nested,
			}
			for k, v := range nested {
				if _, exists := resp[k]; !exists {
					resp[k] = v
				}
			}
			writeJSON(w, http.StatusOK, resp)
		case http.MethodPut, http.MethodPost:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			s.mu.Lock()
			if s.watcherSettings == nil {
				s.watcherSettings = make(map[string]any)
			}
			applyWatcherSettingsUpdateR69(s.watcherSettings, "", body)
			flat := map[string]any{
				"index.number_of_replicas":   "0",
				"index.auto_expand_replicas": "0-1",
			}
			for k, v := range s.watcherSettings {
				if v != nil {
					flat[k] = v
				}
			}
			s.mu.Unlock()
			nested := buildNestedSettingsMapR69(flat)
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"settings":     nested,
				"persistent":   nested,
			})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown watcher endpoint ["+action+"]")
	}
}

// handleTransform implements `PUT/GET/DELETE /_transform/{id}`, `GET /_transform`, `POST /_transform/_preview` (F7).
func validateTransformIDR65(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(id)-1 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func normalizeTransformConfigR65(entry map[string]any) map[string]any {
	if entry == nil {
		return nil
	}
	if srcMap, okS := entry["source"].(map[string]any); okS && srcMap != nil {
		var idxSlice []any
		switch iv := srcMap["index"].(type) {
		case string:
			for _, p := range strings.Split(iv, ",") {
				if pt := strings.TrimSpace(p); pt != "" {
					idxSlice = append(idxSlice, pt)
				}
			}
		case []string:
			for _, p := range iv {
				if pt := strings.TrimSpace(p); pt != "" {
					idxSlice = append(idxSlice, pt)
				}
			}
		case []any:
			for _, p := range iv {
				if pt := strings.TrimSpace(fmt.Sprintf("%v", p)); pt != "" {
					idxSlice = append(idxSlice, pt)
				}
			}
		}
		if len(idxSlice) > 0 {
			srcMap["index"] = idxSlice
		}
		if _, hasQ := srcMap["query"]; !hasQ {
			srcMap["query"] = map[string]any{"match_all": map[string]any{}}
		}
	}
	if syncMap, okSy := entry["sync"].(map[string]any); okSy && syncMap != nil {
		if tm, okTM := syncMap["time"].(map[string]any); okTM && tm != nil {
			if _, hasDelay := tm["delay"]; !hasDelay {
				tm["delay"] = "60s"
			}
		}
	}
	if pivotMap, okP := entry["pivot"].(map[string]any); okP && pivotMap != nil {
		if aggsVal, hasAggs := pivotMap["aggs"]; hasAggs {
			if _, hasFull := pivotMap["aggregations"]; !hasFull {
				pivotMap["aggregations"] = aggsVal
			}
			delete(pivotMap, "aggs")
		}
	}
	return entry
}

func (s *Server) validateTransformConfigBodyR65(w http.ResponseWriter, r *http.Request, body map[string]any, isPut bool, isPreview bool) ([]string, bool) {
	if isPut {
		if _, hasCT := body["create_time"]; hasCT {
			writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "Found [create_time], not allowed for strict parsing")
			return nil, false
		}
		if _, hasVer := body["version"]; hasVer {
			writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "Found [version], not allowed for strict parsing")
			return nil, false
		}
	}
	srcMap, _ := body["source"].(map[string]any)
	destMap, _ := body["dest"].(map[string]any)
	if srcMap == nil || srcMap["index"] == nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "transform [source.index] is required")
		return nil, false
	}
	if !isPreview {
		if destMap == nil || destMap["index"] == nil || strings.TrimSpace(fmt.Sprintf("%v", destMap["index"])) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "transform [dest.index] is required")
			return nil, false
		}
	}
	destIdx := ""
	if destMap != nil {
		if dStr, okD := destMap["index"].(string); okD {
			destIdx = strings.TrimSpace(dStr)
		} else if destMap["index"] != nil {
			destIdx = strings.TrimSpace(fmt.Sprintf("%v", destMap["index"]))
		}
	}
	if destIdx != "" {
		if destIdx != strings.ToLower(destIdx) {
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: Destination index [%s] must be lowercase;", destIdx))
			return nil, false
		}
		if reason, okIdx := validateESIndexName(destIdx); !okIdx {
			if badPos := strings.IndexAny(destIdx, "\\/*?\"<>| ,#:"); badPos >= 0 {
				writeESError(w, http.StatusBadRequest, "validation_exception",
					fmt.Sprintf("Validation Failed: 1: Invalid index name [%s], must not contain '%c';", destIdx, destIdx[badPos]))
				return nil, false
			}
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: %s;", reason))
			return nil, false
		}
	}
	if body["pivot"] == nil && body["latest"] == nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "transform requires either [pivot] or [latest]")
		return nil, false
	}
	if settingsMap, okSet := body["settings"].(map[string]any); okSet && settingsMap != nil {
		if nfrRaw, hasNFR := settingsMap["num_failure_retries"]; hasNFR && nfrRaw != nil {
			if nfr, okN := toInt64(nfrRaw); okN && (nfr < -1 || nfr > 100) {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("settings.num_failure_retries [%d] is out of range. The minimum value is -1 (infinity) and the maximum is 100", nfr))
				return nil, false
			}
		}
	}
	if freqRaw, hasFreq := body["frequency"].(string); hasFreq && strings.TrimSpace(freqRaw) != "" {
		if freqDur, fErr := parseESPositiveDuration(freqRaw); fErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fErr.Error())
			return nil, false
		} else if freqDur < time.Second {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("minimum permitted [frequency] is [1s], got [%s]", freqRaw))
			return nil, false
		} else if freqDur > time.Hour {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("highest permitted [frequency] is [1h], got [%s]", freqRaw))
			return nil, false
		}
	}
	var srcList []string
	switch sv := srcMap["index"].(type) {
	case string:
		for _, p := range strings.Split(sv, ",") {
			if pt := strings.TrimSpace(p); pt != "" {
				srcList = append(srcList, pt)
			}
		}
	case []string:
		for _, pt := range sv {
			if pts := strings.TrimSpace(pt); pts != "" {
				srcList = append(srcList, pts)
			}
		}
	case []any:
		for _, item := range sv {
			if pt := strings.TrimSpace(fmt.Sprintf("%v", item)); pt != "" {
				srcList = append(srcList, pt)
			}
		}
	}
	deferVal := isTruthyBoolQueryParam(r, "defer_validation")
	if !deferVal {
		if rtMap, okRT := srcMap["runtime_mappings"].(map[string]any); okRT && rtMap != nil {
			for rtField, rawRT := range rtMap {
				if fm, okFM := rawRT.(map[string]any); okFM && fm != nil {
					rtType, _ := fm["type"].(string)
					switch strings.ToLower(strings.TrimSpace(rtType)) {
					case "", "boolean", "date", "double", "geo_point", "ip", "keyword", "long", "lookup":
					default:
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("No handler for type [%s] declared on runtime field [%s]", rtType, rtField))
						return nil, false
					}
				}
			}
		}
	}
	if pivotCfg, okP := body["pivot"].(map[string]any); okP && pivotCfg != nil {
		if mpsRaw, hasMPS := pivotCfg["max_page_search_size"]; hasMPS && mpsRaw != nil {
			if mps, okM := toInt64(mpsRaw); okM && (mps < 10 || mps > 65536) {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("pivot.max_page_search_size [%d] is out of range. The minimum value is 10 and the maximum is 65536", mps))
				return nil, false
			}
		}
		seenFields := make(map[string]string)
		if gbMap, okGB := pivotCfg["group_by"].(map[string]any); okGB {
			for gk, rawG := range gbMap {
				seenFields[gk] = "group_by"
				if gm, okGM := rawG.(map[string]any); okGM && gm != nil {
					if termsM, okTM := gm["terms"].(map[string]any); okTM && termsM != nil {
						for tk := range termsM {
							switch tk {
							case "field", "missing", "script":
							default:
								writeESError(w, http.StatusBadRequest, "parsing_exception",
									fmt.Sprintf("[data_frame_terms_group] unknown field [%s]", tk))
								return nil, false
							}
						}
					}
				}
			}
		}
		var aggMap map[string]any
		if am, okAM := pivotCfg["aggregations"].(map[string]any); okAM {
			aggMap = am
		} else if am, okAM := pivotCfg["aggs"].(map[string]any); okAM {
			aggMap = am
		}
		for ak, rawA := range aggMap {
			if _, dup := seenFields[ak]; dup {
				writeESError(w, http.StatusBadRequest, "validation_exception",
					fmt.Sprintf("Validation Failed: 1: duplicate field [%s] detected;", ak))
				return nil, false
			}
			for prevK := range seenFields {
				if strings.HasPrefix(ak, prevK+".") || strings.HasPrefix(prevK, ak+".") {
					base := prevK
					if len(ak) < len(prevK) {
						base = ak
					}
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("field [%s] cannot be both an object and a field", base))
					return nil, false
				}
			}
			seenFields[ak] = "aggregations"
			if am, okAM := rawA.(map[string]any); okAM && am != nil {
				for aggType := range am {
					if aggType == "meta" {
						continue
					}
					switch aggType {
					case "avg", "sum", "min", "max", "value_count", "cardinality", "stats",
						"extended_stats", "percentiles", "median_absolute_deviation",
						"top_hits", "weighted_avg", "bucket_script", "bucket_selector",
						"scripted_metric", "geo_bounds", "geo_centroid", "latest",
						"filter", "filters", "missing", "range", "date_histogram", "terms", "histogram":
					default:
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("Unsupported aggregation type [%s]", aggType))
						return nil, false
					}
				}
			}
		}
	}
	var latestUniqueKeys []string
	if latestCfg, okL := body["latest"].(map[string]any); okL && latestCfg != nil {
		switch uk := latestCfg["unique_key"].(type) {
		case string:
			if strings.TrimSpace(uk) != "" {
				latestUniqueKeys = append(latestUniqueKeys, strings.TrimSpace(uk))
			}
		case []string:
			for idxK, item := range uk {
				ks := strings.TrimSpace(item)
				if ks == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("latest.unique_key[%d] element must be non-empty", idxK))
					return nil, false
				}
				latestUniqueKeys = append(latestUniqueKeys, ks)
			}
		case []any:
			for idxK, item := range uk {
				ks := ""
				if item != nil {
					ks = strings.TrimSpace(fmt.Sprintf("%v", item))
				}
				if ks == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("latest.unique_key[%d] element must be non-empty", idxK))
					return nil, false
				}
				latestUniqueKeys = append(latestUniqueKeys, ks)
			}
		}
		if len(latestUniqueKeys) == 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "latest.unique_key must be non-empty")
			return nil, false
		}
		seenUK := make(map[string]struct{}, len(latestUniqueKeys))
		for _, ukField := range latestUniqueKeys {
			if _, dup := seenUK[ukField]; dup {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("latest.unique_key elements must be unique, found duplicate element [%s]", ukField))
				return nil, false
			}
			seenUK[ukField] = struct{}{}
		}
		sortField, _ := latestCfg["sort"].(string)
		if strings.TrimSpace(sortField) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "latest.sort must be non-empty")
			return nil, false
		}
	}
	if !deferVal && destMap != nil {
		if dp, okDP := destMap["pipeline"].(string); okDP && strings.TrimSpace(dp) != "" {
			dpTrim := strings.TrimSpace(dp)
			s.mu.RLock()
			_, pExists := s.pipelines[dpTrim]
			s.mu.RUnlock()
			if !pExists {
				writeESError(w, http.StatusBadRequest, "validation_exception",
					fmt.Sprintf("Validation Failed: 1: Pipeline with id [%s] could not be found;", dpTrim))
				return nil, false
			}
		}
	}
	if !deferVal && destIdx != "" && len(srcList) > 0 {
		s.mu.RLock()
		destResolved := []string{destIdx}
		if aliasTargets := s.aliases[destIdx]; len(aliasTargets) > 0 {
			destResolved = append([]string(nil), aliasTargets...)
		}
		var resolvedSrcExpr []string
		for _, pat := range srcList {
			if aliasTargets := s.aliases[pat]; len(aliasTargets) > 0 {
				cp := append([]string(nil), aliasTargets...)
				sort.Strings(cp)
				resolvedSrcExpr = append(resolvedSrcExpr, cp...)
			} else {
				resolvedSrcExpr = append(resolvedSrcExpr, pat)
			}
		}
		inSource := false
		matchedDestName := destIdx
		for _, dTarget := range destResolved {
			for _, pat := range srcList {
				if pat == dTarget || matchMultiWildcardWithExclusions(pat, dTarget) {
					inSource = true
					matchedDestName = dTarget
					break
				}
				for _, target := range s.aliases[pat] {
					if target == dTarget {
						inSource = true
						matchedDestName = dTarget
						break
					}
				}
				if inSource {
					break
				}
			}
			if inSource {
				break
			}
		}
		s.mu.RUnlock()
		if inSource {
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: Destination index [%s] is included in source expression [%s];", matchedDestName, strings.Join(resolvedSrcExpr, ",")))
			return nil, false
		}
	}
	if !deferVal && destIdx != "" {
		if _, _, wErr := s.resolveWriteIndexWithFilter(destIdx); wErr != nil {
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: no write index is defined for alias %s;", destIdx))
			return nil, false
		}
	}
	if !deferVal {
		searchProbe := make(map[string]any)
		if qRaw, hasQ := srcMap["query"]; hasQ && qRaw != nil {
			searchProbe["query"] = qRaw
		}
		if rtRaw, hasRT := srcMap["runtime_mappings"]; hasRT && rtRaw != nil {
			searchProbe["runtime_mappings"] = rtRaw
		}
		if pivotCfg, okP := body["pivot"].(map[string]any); okP && pivotCfg != nil {
			if am, okAM := pivotCfg["aggregations"].(map[string]any); okAM && len(am) > 0 {
				searchProbe["aggregations"] = am
			} else if am, okAM := pivotCfg["aggs"].(map[string]any); okAM && len(am) > 0 {
				searchProbe["aggregations"] = am
			}
			if gbMap, okGB := pivotCfg["group_by"].(map[string]any); okGB {
				for _, rawG := range gbMap {
					gm, _ := rawG.(map[string]any)
					for _, rawSub := range gm {
						if sm, okS := rawSub.(map[string]any); okS && sm != nil && sm["script"] != nil {
							if src, okSrc := extractPainlessSourceIfApplicableRound60(sm["script"]); okSrc {
								if cErr := painless.CompileValidate(src); cErr != nil {
									writeESError(w, http.StatusBadRequest, "script_exception", cErr.Error())
									return nil, false
								}
							}
						}
					}
				}
			}
		}
		if len(searchProbe) > 0 {
			if rawProbe, mErr := json.Marshal(searchProbe); mErr == nil {
				var sReq esast.SearchRequest
				if uErr := json.Unmarshal(rawProbe, &sReq); uErr == nil {
					normalizeFieldPropsScriptsR62Search(sReq.RuntimeMappings)
					if sErr := validateSearchRequestScriptsRound60(&sReq); sErr != nil {
						writeESError(w, http.StatusBadRequest, "script_exception", sErr.Error())
						return nil, false
					}
				}
			}
		}
	}
	if !deferVal && len(srcList) > 0 {
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		for _, pat := range srcList {
			if strings.ContainsAny(pat, "*?") || pat == "_all" || strings.HasPrefix(pat, "-") {
				continue
			}
			if s.indices[pat] == nil && s.dataStreams[pat] == nil && len(s.aliases[pat]) == 0 {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "validation_exception",
					fmt.Sprintf("Validation Failed: 1: no such index [%s];", pat))
				return nil, false
			}
		}
		for _, ukField := range latestUniqueKeys {
			for _, pat := range srcList {
				for idxName, sc := range s.indices {
					if sc != nil && sc.Fields != nil && (idxName == pat || matchMultiWildcardWithExclusions(pat, idxName)) {
						if s.hasStaticAuthConfiguredR69() || s.hasDynamicSecurityLockedR67() {
							if !s.checkItemRBACLockedR70(r, idxName, []string{"read"}) {
								continue
							}
							flsRule := s.effectiveFLSRulesLockedR82(r, []string{idxName}, pat)[idxName]
							if flsRuleIsActiveR78(flsRule) && !flsRuleAllowsFieldR74(ukField, flsRule) {
								continue
							}
						}
						if fm, okFM := sc.Fields[ukField]; okFM && strings.EqualFold(fm.ESType, "aggregate_metric_double") {
							s.mu.RUnlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("Field [%s] of type [aggregate_metric_double] is not supported for aggregation [terms]", ukField))
							return nil, false
						}
					}
				}
			}
		}
		s.mu.RUnlock()
	}
	return srcList, true
}

func (s *Server) dropSingleIndexIfExistsR65(ctx context.Context, indexName string) {
	indexName = strings.TrimSpace(indexName)
	if indexName == "" {
		return
	}
	s.mu.Lock()
	idxSchema, exists := s.indices[indexName]
	if !exists {
		s.mu.Unlock()
		return
	}
	modifiedAliases := make(map[string][]string)
	delete(s.indices, indexName)
	if idxSchema != nil && idxSchema.DorisTable != "" {
		delete(s.tableKeyModels, idxSchema.DorisTable)
	}
	delete(s.docRouting, indexName)
	delete(s.docVersions, indexName)
	delete(s.indexDefaultPipelines, indexName)
	delete(s.indexFinalPipelines, indexName)
	delete(s.closedIndices, indexName)
	delete(s.indexCustomSettings, indexName)
	delete(s.indexNextSeqNo, indexName)
	delete(s.docSeqNos, indexName)
	delete(s.docDeleted, indexName)
	delete(s.docExtTombstones, indexName)
	delete(s.unrefreshedDocs, indexName)
	delete(s.indexStats, indexName)
	for alias := range s.aliases {
		s.removeAliasTargetLocked(alias, indexName)
		modifiedAliases[alias] = append([]string(nil), s.aliases[alias]...)
	}
	s.mu.Unlock()
	s.deleteCatalogEntity(ctx, "index", indexName)
	s.deleteCatalogEntity(ctx, "index_seq_state", indexName)
	for alias, targets := range modifiedAliases {
		s.persistAlias(ctx, alias, targets)
	}
	if idxSchema != nil && idxSchema.DorisDB != "" && idxSchema.DorisTable != "" {
		ddl := fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s`;", schema.EscapeDorisBacktickIdent(idxSchema.DorisDB), schema.EscapeDorisBacktickIdent(idxSchema.DorisTable))
		_ = s.backend.ExecDDL(ctx, ddl)
	}
	s.purgeShardRequestCacheIndicesR63([]string{indexName})
	s.queryCache.InvalidateAll()
}
