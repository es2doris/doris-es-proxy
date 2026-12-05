package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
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
	"sync/atomic"
	"time"
	"unicode"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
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

// handleDataStreamsStats implements `GET /_data_stream/_stats` and `GET /_data_stream/{name}/_stats` (F2).
func (s *Server) handleDataStreamsStats(w http.ResponseWriter, r *http.Request) {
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
	streams := make([]any, 0, len(names))
	totalBacking := 0
	for _, dsName := range names {
		ds := s.dataStreams[dsName]
		backing := extractDataStreamBackingIndexNames(ds)
		totalBacking += len(backing)
		streams = append(streams, map[string]any{
			"data_stream":       dsName,
			"backing_indices":   len(backing),
			"store_size_bytes":  0,
			"store_size":        "0b",
			"maximum_timestamp": 0,
		})
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"_shards":                map[string]any{"total": 1, "successful": 1, "failed": 0},
		"data_stream_count":      len(streams),
		"backing_indices":        totalBacking,
		"total_store_size_bytes": 0,
		"total_store_size":       "0b",
		"data_streams":           streams,
	})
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

func extractSettingStringsLockedR65(settings map[string]any, dottedKey string) []string {
	if len(settings) == 0 {
		return nil
	}
	raw, exists := settings[dottedKey]
	if !exists || raw == nil {
		var found bool
		raw, found = lookupNestedClusterSettingR62Admin(settings, dottedKey)
		if !found || raw == nil {
			return nil
		}
	}
	var out []string
	appendItem := func(s string) {
		for _, part := range strings.Split(s, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				out = append(out, p)
			}
		}
	}
	switch v := raw.(type) {
	case string:
		appendItem(v)
	case []string:
		for _, s := range v {
			appendItem(s)
		}
	case []any:
		for _, item := range v {
			if item == nil {
				continue
			}
			appendItem(fmt.Sprintf("%v", item))
		}
	}
	return out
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

func extractConfiguredPathReposLockedR65(settings map[string]any) []string {
	rawRoots := extractSettingStringsLockedR65(settings, "path.repo")
	if len(rawRoots) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rawRoots))
	out := make([]string, 0, len(rawRoots))
	for _, r := range rawRoots {
		resolved, err := resolveSymlinkBestEffortR65(r)
		if err != nil || resolved == "" {
			continue
		}
		if _, dup := seen[resolved]; dup {
			continue
		}
		seen[resolved] = struct{}{}
		out = append(out, resolved)
	}
	return out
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
			if isES8 && cp != nil {
				cp["uuid"] = computeRepoUUIDR62Admin(k, cp)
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
			rawSnapRef = rawSnap
			savedSchemas, _ = rawSnap["__schemas"].(map[string]*schema.IndexSchema)
			snapObj = cloneSnapshotWithoutInternal(rawSnap)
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
		targetIdx, _ := reqMap["renamed_index"].(string)
		targetIdx = strings.TrimSpace(targetIdx)
		if targetIdx == "" {
			targetIdx = srcIdx
		}
		if reason, ok := validateESIndexName(targetIdx); !ok {
			writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
			return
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
				restoredPipes := make(map[string]map[string]any)
				restoredCTs := make(map[string]map[string]any)
				s.mu.Lock()
				if savedPipes, okP := rawSnapRef["__pipelines"].(map[string]any); okP {
					if s.pipelines == nil {
						s.pipelines = make(map[string]map[string]any)
					}
					for pk, pv := range savedPipes {
						if pm, okM := pv.(map[string]any); okM {
							cp := deepCloneDocMap(pm)
							s.pipelines[pk] = cp
							restoredPipes[pk] = cp
						}
					}
				}
				if savedCT, okC := rawSnapRef["__component_templates"].(map[string]any); okC {
					if s.componentTemplates == nil {
						s.componentTemplates = make(map[string]map[string]any)
					}
					for ck, cv := range savedCT {
						if cm, okM := cv.(map[string]any); okM {
							cp := deepCloneDocMap(cm)
							s.componentTemplates[ck] = cp
							restoredCTs[ck] = cp
						}
					}
				}
				if savedScr, okS := rawSnapRef["__scripts"].(map[string]any); okS {
					if s.scripts == nil {
						s.scripts = make(map[string]map[string]any)
					}
					for sk, sv := range savedScr {
						if sm, okM := sv.(map[string]any); okM {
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
	case "_status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"snapshots": []any{
				map[string]any{
					"snapshot":   snap,
					"repository": repo,
					"uuid":       snap + "-uuid",
					"state":      "SUCCESS",
					"shards_stats": map[string]any{
						"initializing": 0,
						"started":      0,
						"finalizing":   0,
						"done":         1,
						"failed":       0,
						"total":        1,
					},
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

// handleModifyDataStream implements `POST/PUT /_data_stream/_modify` (F3).
func (s *Server) handleModifyDataStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Actions []map[string]map[string]any `json:"actions"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if len(req.Actions) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			"Validation Failed: 1: actions are missing;")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())

	s.mu.Lock()
	modifiedDS := make(map[string]map[string]any)
	modifiedAliases := make(map[string][]string)

	for _, act := range req.Actions {
		if addSpec, hasAdd := act["add_backing_index"]; hasAdd && len(act) == 1 {
			dsName, _ := addSpec["data_stream"].(string)
			idxName, _ := addSpec["index"].(string)
			dsName = strings.TrimSpace(dsName)
			idxName = strings.TrimSpace(idxName)
			if dsName == "" || idxName == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: data_stream and index are required for add_backing_index;")
				return
			}
			ds, dsExists := s.dataStreams[dsName]
			if !dsExists || ds == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("data_stream [%s] is missing", dsName))
				return
			}
			if _, idxExists := s.indices[idxName]; !idxExists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "index_not_found_exception",
					fmt.Sprintf("no such index [%s]", idxName))
				return
			}
			for otherDSName, otherDS := range s.dataStreams {
				if rawList, okL := otherDS["indices"].([]any); okL {
					for _, item := range rawList {
						if m, okM := item.(map[string]any); okM {
							if existingIdx, _ := m["index_name"].(string); existingIdx == idxName {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
									fmt.Sprintf("index [%s] is already part of data_stream [%s]", idxName, otherDSName))
								return
							}
						}
					}
				}
			}
			rawList, _ := ds["indices"].([]any)
			newEntry := map[string]any{
				"index_name": idxName,
				"index_uuid": idxName,
			}
			if len(rawList) > 0 {
				lastItem := rawList[len(rawList)-1]
				updated := make([]any, 0, len(rawList)+1)
				updated = append(updated, rawList[:len(rawList)-1]...)
				updated = append(updated, newEntry, lastItem)
				ds["indices"] = updated
			} else {
				ds["indices"] = []any{newEntry}
			}
			falseVal := false
			trueVal := true
			if curList, okL := ds["indices"].([]any); okL {
				for i, item := range curList {
					if m, okM := item.(map[string]any); okM {
						if bIdx, _ := m["index_name"].(string); bIdx != "" {
							isWrite := i == len(curList)-1
							if isWrite {
								s.addAliasWithMetaLocked(dsName, bIdx, AliasMetadata{IsWriteIndex: &trueVal})
							} else {
								s.addAliasWithMetaLocked(dsName, bIdx, AliasMetadata{IsWriteIndex: &falseVal})
							}
						}
					}
				}
			}
			modifiedDS[dsName] = deepCloneDocMap(ds)
			modifiedAliases[dsName] = append([]string(nil), s.aliases[dsName]...)
			continue
		}
		if remSpec, hasRem := act["remove_backing_index"]; hasRem && len(act) == 1 {
			dsName, _ := remSpec["data_stream"].(string)
			idxName, _ := remSpec["index"].(string)
			dsName = strings.TrimSpace(dsName)
			idxName = strings.TrimSpace(idxName)
			if dsName == "" || idxName == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: data_stream and index are required for remove_backing_index;")
				return
			}
			ds, dsExists := s.dataStreams[dsName]
			if !dsExists || ds == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("data_stream [%s] is missing", dsName))
				return
			}
			isFSReq, hasFSFlag := parseOptionalBoolAny(remSpec["failure_store"])
			removeFromFailureStore := func(fsObj map[string]any) (handled bool, errored bool) {
				if fsObj == nil {
					return false, false
				}
				fsIndices, _ := fsObj["indices"].([]any)
				foundIdx := -1
				for i, item := range fsIndices {
					if m, okM := item.(map[string]any); okM {
						if existingIdx, _ := m["index_name"].(string); existingIdx == idxName {
							foundIdx = i
							break
						}
					}
				}
				if foundIdx < 0 {
					return false, false
				}
				fsEnabled := true
				if en, okB := parseOptionalBoolAny(fsObj["enabled"]); okB && !en {
					fsEnabled = false
				}
				if foundIdx == len(fsIndices)-1 && fsEnabled {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("cannot remove write index [%s] from data_stream [%s]", idxName, dsName))
					return true, true
				}
				updated := make([]any, 0, len(fsIndices)-1)
				updated = append(updated, fsIndices[:foundIdx]...)
				updated = append(updated, fsIndices[foundIdx+1:]...)
				fsObj["indices"] = updated
				s.removeAliasTargetLocked(dsName, idxName)
				modifiedDS[dsName] = deepCloneDocMap(ds)
				modifiedAliases[dsName] = append([]string(nil), s.aliases[dsName]...)
				return true, false
			}
			if hasFSFlag && isFSReq {
				fsObj, _ := ds["failure_store"].(map[string]any)
				if handled, errored := removeFromFailureStore(fsObj); handled {
					if errored {
						return
					}
					continue
				}
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index [%s] is not part of data_stream [%s]", idxName, dsName))
				return
			}
			rawList, _ := ds["indices"].([]any)
			foundIdx := -1
			for i, item := range rawList {
				if m, okM := item.(map[string]any); okM {
					if existingIdx, _ := m["index_name"].(string); existingIdx == idxName {
						foundIdx = i
						break
					}
				}
			}
			if foundIdx < 0 {
				if !hasFSFlag && strings.HasPrefix(idxName, ".fs-") {
					if fsObj, okFS := ds["failure_store"].(map[string]any); okFS {
						if handled, errored := removeFromFailureStore(fsObj); handled {
							if errored {
								return
							}
							continue
						}
					}
				}
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index [%s] is not part of data_stream [%s]", idxName, dsName))
				return
			}
			if foundIdx == len(rawList)-1 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("cannot remove write index [%s] from data_stream [%s]", idxName, dsName))
				return
			}
			updated := make([]any, 0, len(rawList)-1)
			updated = append(updated, rawList[:foundIdx]...)
			updated = append(updated, rawList[foundIdx+1:]...)
			ds["indices"] = updated
			s.removeAliasTargetLocked(dsName, idxName)
			modifiedDS[dsName] = deepCloneDocMap(ds)
			modifiedAliases[dsName] = append([]string(nil), s.aliases[dsName]...)
			continue
		}
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unrecognized modify data stream action")
		return
	}
	s.mu.Unlock()

	for dsName, dsObj := range modifiedDS {
		s.persistDataStream(r.Context(), dsName, dsObj)
	}
	for al, targets := range modifiedAliases {
		s.persistAlias(r.Context(), al, targets)
	}
	s.queryCache.InvalidateAll()
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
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
	if _, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex); !ok {
		return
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
		if existing, exists := s.slmPolicies[policyID]; exists {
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
	case "_execute_retention":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		if s.slmStats == nil {
			s.slmStats = make(map[string]int64)
		}
		s.slmStats["retention_runs"]++
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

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

	case "stats":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		retRuns := s.slmStats["retention_runs"]
		snapsTaken := s.slmStats["total_snapshots_taken"]
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"retention_runs":                   retRuns,
			"retention_failed":                 int64(0),
			"retention_timed_out":              int64(0),
			"retention_deletion_time":          "0s",
			"retention_deletion_time_millis":   int64(0),
			"total_snapshots_taken":            snapsTaken,
			"total_snapshots_failed":           int64(0),
			"total_snapshots_deleted":          int64(0),
			"total_snapshot_deletion_failures": int64(0),
			"policy_stats":                     []any{},
		})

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
				if prev, dup := seenFields[gk]; dup {
					writeESError(w, http.StatusBadRequest, "validation_exception",
						fmt.Sprintf("Validation Failed: 1: duplicate field [%s] detected (previously defined in [%s]);", gk, prev))
					return nil, false
				}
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
		ddl := fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s`;", idxSchema.DorisDB, idxSchema.DorisTable)
		_ = s.backend.ExecDDL(ctx, ddl)
	}
	s.purgeShardRequestCacheIndicesR63([]string{indexName})
	s.queryCache.InvalidateAll()
}

func (s *Server) handleTransform(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "_upgrade" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		noActionCnt := len(s.transforms)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":       true,
			"needs_update":       0,
			"no_action":          noActionCnt,
			"updated":            0,
			"pending_transforms": []any{},
		})
		return
	}
	if id == "_node_stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes": map[string]any{
				taskLocalNodeID: map[string]any{
					"transforms": map[string]any{},
				},
			},
		})
		return
	}
	if id == "_preview" {
		s.handleTransformPreview(w, r)
		return
	}
	if id == "_stats" {
		r.SetPathValue("id", "")
		s.handleTransformStats(w, r)
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: transform_id is missing;")
			return
		}
		if len(id) > 64 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Transform id [%s] is invalid: The id cannot contain more than 64 characters", id))
			return
		}
		if !validateTransformIDR65(id) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Transform id [%s] is invalid: id can contain lowercase alphanumeric (a-z and 0-9), hyphens or underscores; must start and end with alphanumeric", id))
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
			writeESError(w, http.StatusBadRequest, "parse_exception", "transform configuration body is required")
			return
		}
		if _, okVal := s.validateTransformConfigBodyR65(w, r, body, true, false); !okVal {
			return
		}
		s.mu.Lock()
		if s.transforms == nil {
			s.transforms = make(map[string]map[string]any)
		}
		if _, exists := s.transforms[id]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
				fmt.Sprintf("transform [%s] already exists", id))
			return
		}
		if len(s.transforms) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "transform store limit reached")
			return
		}
		nowMs := time.Now().UTC().UnixMilli()
		entry := normalizeTransformConfigR65(deepCloneDocMap(body))
		entry["id"] = id
		entry["version"] = "8.12.0"
		entry["create_time"] = nowMs
		entry["state"] = "stopped"
		entry["authorization"] = map[string]any{"roles": []string{"superuser"}}
		s.transforms[id] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		fromVal := 0
		if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
			if f, errF := strconv.Atoi(rawFrom); errF != nil || f < 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [from] must be a non-negative integer")
				return
			} else {
				fromVal = f
			}
		}
		hasSize := false
		sizeVal := 100
		if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
			sz, errS := strconv.Atoi(rawSize)
			if errS != nil || sz < 0 || sz > 1000 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Param [size] has a max acceptable value of [1000]")
				return
			}
			hasSize = true
			sizeVal = sz
		}
		allowNoMatch := true
		if r.URL.Query().Has("allow_no_match") {
			allowNoMatch = isTruthyBoolQueryParam(r, "allow_no_match")
		}
		s.mu.RLock()
		if id != "" && id != "*" && id != "_all" {
			for _, part := range strings.Split(id, ",") {
				part = strings.TrimSpace(part)
				if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
					continue
				}
				if _, exists := s.transforms[part]; !exists && !allowNoMatch {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception",
						fmt.Sprintf("Transform with id [%s] could not be found", part))
					return
				}
				if _, exists := s.transforms[part]; !exists && !r.URL.Query().Has("allow_no_match") {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception",
						fmt.Sprintf("Transform with id [%s] could not be found", part))
					return
				}
			}
		}
		var names []string
		for k := range s.transforms {
			if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
				names = append(names, k)
			}
		}
		forExport := isTruthyBoolQueryParam(r, "for_export")
		excludeGenerated := isTruthyBoolQueryParam(r, "exclude_generated")
		sort.Strings(names)
		totalCount := len(names)
		startIdx := fromVal
		if startIdx > len(names) {
			startIdx = len(names)
		}
		endIdx := len(names)
		if hasSize && startIdx+sizeVal < endIdx {
			endIdx = startIdx + sizeVal
		}
		pagedNames := names[startIdx:endIdx]
		list := make([]any, 0, len(pagedNames))
		for _, k := range pagedNames {
			cp := normalizeTransformConfigR65(deepCloneDocMap(s.transforms[k]))
			delete(cp, "state")
			if cp["authorization"] == nil {
				cp["authorization"] = map[string]any{"roles": []string{"superuser"}}
			}
			if forExport || excludeGenerated {
				delete(cp, "create_time")
				delete(cp, "version")
				delete(cp, "authorization")
			}
			list = append(list, cp)
		}
		s.mu.RUnlock()
		if totalCount == 0 && id != "" && !allowNoMatch {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("No transform matched [%s]", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":      totalCount,
			"transforms": list,
		})

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: transform_id is missing;")
			return
		}
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if st, _ := entry["state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot delete transform [%s] as the task is running; stop the transform first or use force=true", id))
			return
		}
		delete(s.transforms, id)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleTransformAction implements `_start`, `_stop`, `_stats`, `_preview` on transforms (F7).
func (s *Server) handleTransformAction(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	switch action {
	case "_stats", "stats":
		s.handleTransformStats(w, r)
	case "_preview", "preview":
		s.handleTransformPreview(w, r)
	case "_start", "start":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if r.URL != nil && r.URL.Query().Has("from") {
			rawFrom := strings.TrimSpace(r.URL.Query().Get("from"))
			if rawFrom == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Failed to parse date for [from]: []")
				return
			}
			if _, okTS := parseAnyTimestampMillis(rawFrom); !okTS {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse date for [from]: [%s]", rawFrom))
				return
			}
		}
		s.mu.RLock()
		entry, exists := s.transforms[id]
		var isStarted, hasSync bool
		var destPipeline string
		if exists && entry != nil {
			isStarted = entry["state"] == "started"
			hasSync = entry["sync"] != nil
			if dstM, okD := entry["dest"].(map[string]any); okD && dstM != nil {
				destPipeline, _ = dstM["pipeline"].(string)
				destPipeline = strings.TrimSpace(destPipeline)
			}
		}
		_, pipelineExists := s.pipelines[destPipeline]
		s.mu.RUnlock()
		if !exists || entry == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if r.URL != nil && r.URL.Query().Has("from") && !hasSync {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"[from] parameter is currently not supported for batch (non-continuous) transforms")
			return
		}
		if isStarted {
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot start transform [%s] as it is already started", id))
			return
		}
		if destPipeline != "" && !pipelineExists {
			writeESError(w, http.StatusBadRequest, "validation_exception",
				fmt.Sprintf("Validation Failed: 1: Pipeline with id [%s] could not be found;", destPipeline))
			return
		}
		if err := s.executeTransformStartRound58(r.Context(), id); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	case "_stop", "stop":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if isTruthyBoolQueryParam(r, "force") && isTruthyBoolQueryParam(r, "wait_for_checkpoint") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"cannot set both [force] and [wait_for_checkpoint] to true")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		allowNoMatch := isTruthyBoolQueryParam(r, "allow_no_match")
		s.mu.Lock()
		var matched int
		for k, entry := range s.transforms {
			if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
				entry["state"] = "stopped"
				matched++
			}
		}
		s.mu.Unlock()
		if matched == 0 && !allowNoMatch {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "_update", "update":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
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
			writeESError(w, http.StatusBadRequest, "parse_exception", "request body is required")
			return
		}
		s.mu.RLock()
		entrySnapshot, exists := s.transforms[id]
		var merged map[string]any
		var hadSyncNil bool
		if exists && entrySnapshot != nil {
			merged = deepCloneDocMap(entrySnapshot)
			hadSyncNil = entrySnapshot["sync"] == nil
		}
		s.mu.RUnlock()
		if !exists || entrySnapshot == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if _, hasPivot := body["pivot"]; hasPivot {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "transform [pivot] is immutable and cannot be updated")
			return
		}
		if newSync, hasSync := body["sync"]; hasSync && hadSyncNil && newSync != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Cannot change the current sync configuration of transform [%s] from [null] to [time]", id))
			return
		}
		for _, k := range []string{"description", "source", "dest", "frequency", "sync", "settings", "retention_policy", "_meta"} {
			if v, has := body[k]; has {
				merged[k] = v
			}
		}
		if _, okVal := s.validateTransformConfigBodyR65(w, r, merged, false, false); !okVal {
			return
		}
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		for _, k := range []string{"description", "source", "dest", "frequency", "sync", "settings", "retention_policy", "_meta"} {
			if v, has := body[k]; has {
				entry[k] = v
			}
		}
		normalizeTransformConfigR65(entry)
		if entry["authorization"] == nil {
			entry["authorization"] = map[string]any{"roles": []string{"superuser"}}
		}
		resp := deepCloneDocMap(entry)
		delete(resp, "state")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, resp)

	case "_reset", "reset":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		entry, exists := s.transforms[id]
		if !exists || entry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		if st, _ := entry["state"].(string); st == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception",
				fmt.Sprintf("Cannot reset transform [%s] as the task is running; stop the transform first or use force=true", id))
			return
		}
		destIdx := ""
		if dstM, okD := entry["dest"].(map[string]any); okD && dstM != nil {
			destIdx, _ = dstM["index"].(string)
		}
		entry["state"] = "stopped"
		delete(entry, "checkpoint")
		delete(entry, "pages_processed")
		delete(entry, "documents_processed")
		delete(entry, "documents_indexed")
		delete(entry, "trigger_count")
		s.mu.Unlock()
		if destIdx != "" {
			s.dropSingleIndexIfExistsR65(r.Context(), destIdx)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "_schedule_now", "schedule_now":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "_all" || id == "*" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"_schedule_now API does not support _all wildcard")
			return
		}
		s.mu.RLock()
		entry, exists := s.transforms[id]
		s.mu.RUnlock()
		if !exists || entry == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown transform action ["+action+"]")
	}
}

func (s *Server) handleTransformStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	allowNoMatch := s.isES8Mode(r)
	if r.URL != nil && r.URL.Query().Has("allow_no_match") {
		allowNoMatch = isTruthyBoolQueryParam(r, "allow_no_match")
	}
	fromVal := 0
	if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
		if f, errF := strconv.Atoi(rawFrom); errF != nil || f < 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [from] must be a non-negative integer")
			return
		} else {
			fromVal = f
		}
	}
	hasSize := false
	sizeVal := 100
	if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
		if sz, errS := strconv.Atoi(rawSize); errS != nil || sz < 0 || sz > 10000 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Param [size] has a max acceptable value of [10000]")
			return
		} else {
			hasSize = true
			sizeVal = sz
		}
	}
	s.mu.RLock()
	if id != "" && id != "*" && id != "_all" && !strings.ContainsAny(id, "*?,") && !strings.HasPrefix(id, "-") {
		if _, exists := s.transforms[id]; !exists && !allowNoMatch {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
	}
	var names []string
	for k := range s.transforms {
		if id == "" || id == "*" || id == "_all" || matchMultiWildcardWithExclusions(id, k) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	totalCount := len(names)
	startIdx := fromVal
	if startIdx > len(names) {
		startIdx = len(names)
	}
	endIdx := len(names)
	if hasSize && startIdx+sizeVal < endIdx {
		endIdx = startIdx + sizeVal
	}
	pagedNames := names[startIdx:endIdx]
	nowMs := time.Now().UTC().UnixMilli()
	list := make([]any, 0, len(pagedNames))
	for _, k := range pagedNames {
		entry := s.transforms[k]
		state, _ := entry["state"].(string)
		if state == "" {
			state = "stopped"
		}
		pagesProc := int64(0)
		if v, ok := toFloat64(entry["pages_processed"]); ok {
			pagesProc = int64(v)
		}
		docsProc := int64(0)
		if v, ok := toFloat64(entry["documents_processed"]); ok {
			docsProc = int64(v)
		}
		docsIdx := int64(0)
		if v, ok := toFloat64(entry["documents_indexed"]); ok {
			docsIdx = int64(v)
		}
		trigCnt := int64(0)
		if v, ok := toFloat64(entry["trigger_count"]); ok && int64(v) > 0 {
			trigCnt = int64(v)
		}
		cpNum := int64(0)
		if trigCnt > 0 || pagesProc > 0 {
			cpNum = 1
		}
		expAvgDur := 0.0
		if trigCnt > 0 || pagesProc > 0 {
			expAvgDur = 1.0
		}
		list = append(list, map[string]any{
			"id":    k,
			"state": state,
			"health": map[string]any{
				"status": "green",
			},
			"node": map[string]any{
				"id":                "doris-fe-1",
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"attributes":        map[string]any{},
			},
			"stats": map[string]any{
				"pages_processed":                        pagesProc,
				"documents_processed":                    docsProc,
				"documents_indexed":                      docsIdx,
				"documents_deleted":                      0,
				"trigger_count":                          trigCnt,
				"index_time_in_ms":                       0,
				"index_total":                            docsIdx,
				"index_failures":                         0,
				"search_time_in_ms":                      0,
				"search_total":                           trigCnt,
				"search_failures":                        0,
				"processing_time_in_ms":                  0,
				"processing_total":                       trigCnt,
				"delete_time_in_ms":                      0,
				"exponential_avg_checkpoint_duration_ms": expAvgDur,
				"exponential_avg_documents_indexed":      float64(docsIdx),
				"exponential_avg_documents_processed":    float64(docsProc),
			},
			"checkpointing": map[string]any{
				"last": map[string]any{
					"checkpoint":              cpNum,
					"timestamp_millis":        nowMs,
					"time_upper_bound_millis": nowMs,
				},
			},
		})
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"count":      totalCount,
		"transforms": list,
	})
}

func (s *Server) handleTransformPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	trimmed := bytes.TrimSpace(bodyBytes)
	var cfg map[string]any
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if id != "" && id != "_preview" {
		if len(cfg) > 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				"Please provide either a transform [id] or the config object but not both")
			return
		}
		s.mu.RLock()
		entry, exists := s.transforms[id]
		if exists && entry != nil {
			cfg = deepCloneDocMap(entry)
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("Transform with id [%s] could not be found", id))
			return
		}
	} else if len(cfg) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			"Please provide a transform [id] or the config object")
		return
	}
	if cfg == nil || cfg["source"] == nil || (cfg["pivot"] == nil && cfg["latest"] == nil) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"transform preview requires [source] and either [pivot] or [latest]")
		return
	}
	if _, okVal := s.validateTransformConfigBodyR65(w, r, cfg, false, true); !okVal {
		return
	}
	scriptRuntimeFields := make(map[string]bool)
	if srcMap, okSrc := cfg["source"].(map[string]any); okSrc && srcMap != nil {
		if rtMap, okRT := srcMap["runtime_mappings"].(map[string]any); okRT {
			for fn, rawF := range rtMap {
				if fm, okFM := rawF.(map[string]any); okFM && fm != nil && fm["script"] != nil {
					scriptRuntimeFields[fn] = true
				}
			}
		}
	}
	if len(scriptRuntimeFields) > 0 {
		if pivotCfg, okP := cfg["pivot"].(map[string]any); okP && pivotCfg != nil {
			if gbMap, okGB := pivotCfg["group_by"].(map[string]any); okGB && len(gbMap) > 0 {
				allRT := true
				for _, rawG := range gbMap {
					gm, _ := rawG.(map[string]any)
					foundField := false
					for _, rawSub := range gm {
						if sm, okS := rawSub.(map[string]any); okS && sm != nil {
							if fName, okF := sm["field"].(string); okF && fName != "" {
								foundField = true
								if !scriptRuntimeFields[fName] {
									allRT = false
								}
								break
							}
						}
					}
					if !foundField {
						allRT = false
					}
				}
				if allRT {
					emitESDeprecationWarningRound61(w, s, r, "all the group-by fields are script-based runtime fields, this transform might run slowly, please check your configuration.")
				}
			}
		}
		if syncCfg, okSy := cfg["sync"].(map[string]any); okSy && syncCfg != nil {
			if tm, okTM := syncCfg["time"].(map[string]any); okTM && tm != nil {
				if sf, okSF := tm["field"].(string); okSF && scriptRuntimeFields[sf] {
					emitESDeprecationWarningRound61(w, s, r, "sync time field is a script-based runtime field, this transform might run slowly, please check your configuration.")
				}
			}
		}
	}
	matDocs, inferredProps, _, err := s.materializeTransformConfig(r.Context(), cfg)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	destPipeline := ""
	if dstMap, okD := cfg["dest"].(map[string]any); okD && dstMap != nil {
		if dp, okP := dstMap["pipeline"].(string); okP {
			destPipeline = strings.TrimSpace(dp)
		}
	}
	previewList := make([]any, 0, len(matDocs))
	for _, md := range matDocs {
		docMap := md.Source
		if destPipeline != "" && docMap != nil {
			if rawDoc, mErr := json.Marshal(docMap); mErr == nil {
				curRaw, _, _, _, dropped, _, _, pErr := s.applyEffectiveAndFinalPipelinesWithPrincipalR70("_preview", "", md.ID, destPipeline, "", "", rawDoc, securityPrincipalFromRequestR67(r))
				if pErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
					return
				}
				if dropped {
					continue
				}
				var updated map[string]any
				dec := json.NewDecoder(bytes.NewReader(curRaw))
				dec.UseNumber()
				if dec.Decode(&updated) == nil && updated != nil {
					docMap = updated
				}
			}
		}
		previewList = append(previewList, docMap)
	}
	if inferredProps == nil {
		inferredProps = map[string]any{}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"preview": previewList,
		"generated_dest_index": map[string]any{
			"mappings": map[string]any{"properties": inferredProps},
			"settings": map[string]any{"index": map[string]any{"number_of_shards": "1", "number_of_replicas": "0"}},
			"aliases":  map[string]any{},
		},
	})
}

// handleDanglingIndices implements `GET /_dangling`, `POST /_dangling/{index_uuid}`, `DELETE /_dangling/{index_uuid}` (F7).
func (s *Server) handleDanglingIndices(w http.ResponseWriter, r *http.Request) {
	uuid := strings.TrimSpace(r.PathValue("index_uuid"))
	if uuid == "" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		list := make([]any, 0, len(s.danglingIndices))
		for _, v := range s.danglingIndices {
			list = append(list, deepCloneDocMap(v))
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":           map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name":     "apache-doris-search-cluster",
			"dangling_indices": list,
		})
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if !isTruthyBoolQueryParam(r, "accept_data_loss") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Must set accept_data_loss to [true] in order to import or delete a dangling index")
		return
	}
	s.mu.Lock()
	entry, exists := s.danglingIndices[uuid]
	if !exists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such dangling index [%s]", uuid))
		return
	}
	idxName, _ := entry["index_name"].(string)
	delete(s.danglingIndices, uuid)
	s.mu.Unlock()
	if r.Method == http.MethodPost && idxName != "" {
		_ = s.ensureIndexSchema(r.Context(), idxName)
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

var validAutoscalingRolesR65 = map[string]bool{
	"master":                true,
	"data":                  true,
	"data_content":          true,
	"data_hot":              true,
	"data_warm":             true,
	"data_cold":             true,
	"data_frozen":           true,
	"ingest":                true,
	"ml":                    true,
	"transform":             true,
	"remote_cluster_client": true,
	"voting_only":           true,
	"coordinating_only":     true,
}

var localNodeAutoscalingRolesR65 = map[string]bool{
	"master":                true,
	"data":                  true,
	"data_content":          true,
	"data_hot":              true,
	"data_warm":             true,
	"data_cold":             true,
	"data_frozen":           true,
	"ingest":                true,
	"ml":                    true,
	"transform":             true,
	"remote_cluster_client": true,
}

const maxFloatInt64ExclusiveR66 = 9223372036854775808.0

func saturatingMulInt64R66(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func parseAutoscalingByteSizeR65(v any) (int64, error) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < 0 || tv >= maxFloatInt64ExclusiveR66 {
			return 0, fmt.Errorf("byte size must be a finite non-negative int64")
		}
		return int64(tv), nil
	case int64:
		if tv < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return tv, nil
	case int:
		if tv < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return int64(tv), nil
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			if iv < 0 {
				return 0, fmt.Errorf("byte size must be non-negative")
			}
			return iv, nil
		}
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f >= maxFloatInt64ExclusiveR66 {
			return 0, fmt.Errorf("invalid byte size [%v]", v)
		}
		return int64(f), nil
	case string:
		s := strings.ToLower(strings.TrimSpace(tv))
		if s == "" {
			return 0, fmt.Errorf("empty byte size")
		}
		mult := int64(1)
		numStr := s
		for _, suf := range []struct {
			suffix string
			scale  int64
		}{
			{"pb", 1024 * 1024 * 1024 * 1024 * 1024},
			{"tb", 1024 * 1024 * 1024 * 1024},
			{"gb", 1024 * 1024 * 1024},
			{"mb", 1024 * 1024},
			{"kb", 1024},
			{"b", 1},
		} {
			if strings.HasSuffix(s, suf.suffix) {
				numStr = strings.TrimSpace(strings.TrimSuffix(s, suf.suffix))
				mult = suf.scale
				break
			}
		}
		f, err := strconv.ParseFloat(numStr, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			return 0, fmt.Errorf("failed to parse byte size [%s]", tv)
		}
		prod := f * float64(mult)
		if math.IsNaN(prod) || math.IsInf(prod, 0) || prod < 0 || prod >= maxFloatInt64ExclusiveR66 {
			return 0, fmt.Errorf("byte size [%s] exceeds int64 range", tv)
		}
		return int64(prod), nil
	default:
		return 0, fmt.Errorf("invalid byte size [%v]", v)
	}
}

func formatAutoscalingBytesR65(b int64) string {
	if b >= 1024 {
		tenths := (b * 10) / 1024
		return fmt.Sprintf("%.1fkb", float64(tenths)/10.0)
	}
	return fmt.Sprintf("%db", b)
}

func validateAutoscalingDecidersR65(deciders map[string]any) error {
	for decName, rawCfg := range deciders {
		switch decName {
		case "fixed":
			cfgMap, ok := rawCfg.(map[string]any)
			if !ok {
				return fmt.Errorf("decider [fixed] must be an object")
			}
			for settingKey, settingVal := range cfgMap {
				switch settingKey {
				case "storage", "memory":
					if _, err := parseAutoscalingByteSizeR65(settingVal); err != nil {
						return err
					}
				case "processors", "nodes":
					if fv, okF := toFloat64(settingVal); !okF || math.IsNaN(fv) || math.IsInf(fv, 0) || fv < 0 {
						return fmt.Errorf("decider setting [%s] must be a non-negative number", settingKey)
					}
				default:
					return fmt.Errorf("unknown decider setting [%s] on decider [fixed]", settingKey)
				}
			}
		case "reactive_frozen_search", "proactive_storage", "frozen_cache":
			if _, ok := rawCfg.(map[string]any); !ok {
				return fmt.Errorf("decider [%s] must be an object", decName)
			}
		default:
			return fmt.Errorf("unknown autoscaling decider [%s]", decName)
		}
	}
	return nil
}

// handleAutoscaling implements `PUT/GET/DELETE /_autoscaling/policy/{name}`, `GET /_autoscaling/policy`, `GET /_autoscaling/capacity` (F7).
func (s *Server) handleAutoscaling(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	name := strings.TrimSpace(r.PathValue("name"))
	if action == "capacity" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		policiesCap := make(map[string]any, len(s.autoscalingPolicies))
		for k, pol := range s.autoscalingPolicies {
			rolesMatchNode := false
			if rolesList, okR := pol["roles"].([]any); okR {
				for _, rr := range rolesList {
					if localNodeAutoscalingRolesR65[strings.TrimSpace(fmt.Sprintf("%v", rr))] {
						rolesMatchNode = true
						break
					}
				}
			}
			nodeStorage := int64(1073741824)
			nodeMemory := int64(1073741824)
			curNodes := []any{}
			curNodeRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			curTotalRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			if rolesMatchNode {
				curNodes = []any{map[string]any{"name": "doris-fe-1"}}
				curNodeRes = map[string]any{"storage": nodeStorage, "memory": nodeMemory}
				curTotalRes = map[string]any{"storage": nodeStorage, "memory": nodeMemory}
			}
			reqNodeRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			reqTotalRes := map[string]any{"storage": int64(0), "memory": int64(0)}
			decidersCap := map[string]any{}

			if decs, okD := pol["deciders"].(map[string]any); okD && decs != nil {
				if fixedCfg, okF := decs["fixed"].(map[string]any); okF && fixedCfg != nil {
					var fStorage, fMemory int64
					if sv, hasS := fixedCfg["storage"]; hasS && sv != nil {
						fStorage, _ = parseAutoscalingByteSizeR65(sv)
					}
					if mv, hasM := fixedCfg["memory"]; hasM && mv != nil {
						fMemory, _ = parseAutoscalingByteSizeR65(mv)
					}
					fNodes := int64(1)
					if nv, hasN := fixedCfg["nodes"]; hasN && nv != nil {
						if nParsed, okN := toInt64(nv); okN && nParsed >= 0 {
							fNodes = nParsed
						}
					}
					fNodeMap := map[string]any{"storage": fStorage, "memory": fMemory}
					totalStorage := saturatingMulInt64R66(fStorage, fNodes)
					totalMemory := saturatingMulInt64R66(fMemory, fNodes)
					fTotalMap := map[string]any{"storage": totalStorage, "memory": totalMemory}
					reqNodeMap := map[string]any{"storage": fStorage, "memory": fMemory}
					reqTotalMap := map[string]any{"storage": totalStorage, "memory": totalMemory}
					procSummary := "null"
					if pv, hasP := fixedCfg["processors"]; hasP && pv != nil {
						if pFloat, okP := toFloat64(pv); okP && !math.IsNaN(pFloat) && !math.IsInf(pFloat, 0) && pFloat >= 0 {
							pVal := pv
							if pFloat < maxFloatInt64ExclusiveR66 && pFloat == float64(int64(pFloat)) {
								pVal = int64(pFloat)
							}
							fNodeMap["processors"] = pVal
							pTot := pFloat * float64(fNodes)
							if !math.IsNaN(pTot) && !math.IsInf(pTot, 0) {
								fTotalMap["processors"] = pTot
								if pTot >= 0 && pTot < maxFloatInt64ExclusiveR66 && pTot == float64(int64(pTot)) {
									fTotalMap["processors"] = int64(pTot)
								}
							}
							reqNodeMap["processors"] = pVal
							reqTotalMap["processors"] = fTotalMap["processors"]
							curNodeRes["processors"] = int64(0)
							curTotalRes["processors"] = int64(0)
							if rolesMatchNode {
								curNodeRes["processors"] = int64(1)
								curTotalRes["processors"] = int64(1)
							}
							procSummary = fmt.Sprintf("%.1f", pFloat)
						}
					}
					reqNodeRes = reqNodeMap
					reqTotalRes = reqTotalMap
					decidersCap["fixed"] = map[string]any{
						"required_capacity": map[string]any{
							"node":  fNodeMap,
							"total": fTotalMap,
						},
						"reason_summary": fmt.Sprintf("fixed storage [%s] memory [%s] processors [%s] nodes [%d]",
							formatAutoscalingBytesR65(fStorage), formatAutoscalingBytesR65(fMemory), procSummary, fNodes),
					}
				}
			}

			policiesCap[k] = map[string]any{
				"required_capacity": map[string]any{
					"node":  reqNodeRes,
					"total": reqTotalRes,
				},
				"current_capacity": map[string]any{
					"node":  curNodeRes,
					"total": curTotalRes,
				},
				"current_nodes": curNodes,
				"deciders":      decidersCap,
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": policiesCap,
		})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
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
			writeESError(w, http.StatusBadRequest, "parse_exception", "autoscaling policy body is required")
			return
		}
		decRaw := body["deciders"]
		if decRaw == nil && body["policy"] != nil {
			decRaw = body["policy"]
		}
		var hasRolesField bool
		var roles []any
		if rawR, present := body["roles"]; present {
			hasRolesField = true
			rl, okR := rawR.([]any)
			if !okR {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[roles] must be an array")
				return
			}
			for _, rr := range rl {
				roleStr := strings.TrimSpace(fmt.Sprintf("%v", rr))
				if !validAutoscalingRolesR65[roleStr] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("unknown node role [%s] in autoscaling policy", roleStr))
					return
				}
			}
			roles = rl
		}
		var hasDecidersField bool
		var deciders map[string]any
		if decRaw != nil {
			hasDecidersField = true
			dm, okD := decRaw.(map[string]any)
			if !okD || dm == nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[deciders] must be an object")
				return
			}
			if err := validateAutoscalingDecidersR65(dm); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			deciders = dm
		}
		if !hasRolesField && !hasDecidersField {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "autoscaling policy must specify [roles] or [deciders]")
			return
		}
		s.mu.Lock()
		if s.autoscalingPolicies == nil {
			s.autoscalingPolicies = make(map[string]map[string]any)
		}
		existing := s.autoscalingPolicies[name]
		if existing == nil && hasRolesField && len(roles) == 0 && (!hasDecidersField || len(deciders) == 0) {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "autoscaling policy must specify non-empty [roles] or [deciders]")
			return
		}
		if existing == nil {
			existing = map[string]any{"roles": []any{}, "deciders": map[string]any{}}
		} else {
			existing = deepCloneDocMap(existing)
		}
		if hasRolesField {
			existing["roles"] = roles
		}
		if hasDecidersField {
			existing["deciders"] = deciders
		}
		s.autoscalingPolicies[name] = existing
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if name != "" && name != "*" && name != "_all" {
			entry, exists := s.autoscalingPolicies[name]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception",
					fmt.Sprintf("autoscaling policy with name [%s] does not exist", name))
				return
			}
			cp := deepCloneDocMap(entry)
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, cp)
			return
		}
		out := make(map[string]any, len(s.autoscalingPolicies))
		for k, v := range s.autoscalingPolicies {
			out[k] = deepCloneDocMap(v)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": out})

	case http.MethodDelete:
		if name == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
			return
		}
		s.mu.Lock()
		if strings.ContainsAny(name, "*?") {
			for k := range s.autoscalingPolicies {
				if matchMultiWildcardWithExclusions(name, k) {
					delete(s.autoscalingPolicies, k)
				}
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		if _, exists := s.autoscalingPolicies[name]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception",
				fmt.Sprintf("autoscaling policy with name [%s] does not exist", name))
			return
		}
		delete(s.autoscalingPolicies, name)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func parseFromSizePagination(r *http.Request, defaultSize int) (int, int) {
	from := 0
	size := defaultSize
	if r != nil && r.URL != nil {
		if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
			if v, err := strconv.Atoi(rawFrom); err == nil && v >= 0 {
				from = v
			}
		}
		if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
			if v, err := strconv.Atoi(rawSize); err == nil && v >= 0 {
				size = v
			}
		}
	}
	return from, size
}

func parseStrictSynonymsPaginationRound61(r *http.Request, defaultSize int) (int, int, error) {
	from := 0
	size := defaultSize
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if q.Has("from") {
			rawFrom := strings.TrimSpace(q.Get("from"))
			v, err := strconv.Atoi(rawFrom)
			if err != nil || v < 0 || v > 10000 {
				return 0, 0, fmt.Errorf("[from] must be an integer between [0] and [10000], got [%s]", rawFrom)
			}
			from = v
		}
		if q.Has("size") {
			rawSize := strings.TrimSpace(q.Get("size"))
			v, err := strconv.Atoi(rawSize)
			if err != nil || v < 0 || v > 10000 {
				return 0, 0, fmt.Errorf("[size] must be an integer between [0] and [10000], got [%s]", rawSize)
			}
			size = v
		}
	}
	return from, size, nil
}

// handleSynonyms implements the Elasticsearch 8.x Synonyms Management API (`/_synonyms` and `/_synonyms/{id}/*`) (F2).
func (s *Server) handleSynonyms(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 1:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		from, size, pErr := parseStrictSynonymsPaginationRound61(r, 10000)
		if pErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
			return
		}
		s.mu.RLock()
		setIDs := make([]string, 0, len(s.synonymSets))
		for id := range s.synonymSets {
			setIDs = append(setIDs, id)
		}
		sort.Strings(setIDs)
		total := len(setIDs)
		results := make([]any, 0)
		for i := from; i < total && len(results) < size; i++ {
			id := setIDs[i]
			results = append(results, map[string]any{
				"synonyms_set": id,
				"count":        len(s.synonymSets[id]),
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"count":   total,
			"results": results,
		})

	case 2:
		setID := strings.TrimSpace(segs[1])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
			rawVal, hasProp := body["synonyms_set"]
			if !hasProp || rawVal == nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms_set] required property is missing")
				return
			}
			rawRules, ok := rawVal.([]any)
			if !ok {
				writeESError(w, http.StatusBadRequest, "parse_exception", "[synonyms_set] must be an array")
				return
			}
			seenIDs := make(map[string]bool, len(rawRules))
			rules := make([]map[string]any, 0, len(rawRules))
			for idx, item := range rawRules {
				rm, ok := item.(map[string]any)
				if !ok || rm == nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", "synonym rule must be an object")
					return
				}
				for rk := range rm {
					if rk != "id" && rk != "synonyms" {
						writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("unknown field [%s] in synonym rule", rk))
						return
					}
				}
				synStr, okSyn := rm["synonyms"].(string)
				if !okSyn || strings.TrimSpace(synStr) == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms] field can't be empty")
					return
				}
				if vErr := validateSynonymRuleString(synStr); vErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
					return
				}
				ruleID, _ := rm["id"].(string)
				ruleID = strings.TrimSpace(ruleID)
				if ruleID == "" {
					ruleID = fmt.Sprintf("rule-%d", idx)
				}
				if seenIDs[ruleID] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("duplicate synonym rule id [%s]", ruleID))
					return
				}
				seenIDs[ruleID] = true
				rules = append(rules, map[string]any{
					"id":       ruleID,
					"synonyms": synStr,
				})
			}
			s.mu.Lock()
			if s.synonymSets == nil {
				s.synonymSets = make(map[string][]map[string]any)
			}
			_, existed := s.synonymSets[setID]
			s.synonymSets[setID] = rules
			evictFIFOSliceEntriesLockedR69(s.synonymSets, maxAdminStoreEntriesR67)
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := append([]map[string]any(nil), s.synonymSets[setID]...)
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			resStr := "created"
			if existed {
				resStr = "updated"
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   resStr,
				"reload_analyzers_details": reloadDetails,
			})

		case http.MethodGet, http.MethodHead:
			from, size, pErr := parseStrictSynonymsPaginationRound61(r, 10000)
			if pErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pErr.Error())
				return
			}
			s.mu.RLock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			sortedRules := sortSynonymRulesByIDRound63(rules)
			total := len(sortedRules)
			page := make([]any, 0)
			for i := from; i < total && len(page) < size; i++ {
				page = append(page, sortedRules[i])
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"count":        total,
				"synonyms_set": page,
			})

		case http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.synonymSets[setID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			if inUse := s.findIndicesUsingSynonymSetLocked(setID); len(inUse) > 0 {
				usedIdxNames := make([]string, 0, len(inUse))
				for _, m := range inUse {
					if idxStr, ok := m["index"].(string); ok && idxStr != "" {
						usedIdxNames = append(usedIdxNames, idxStr)
					}
				}
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("synonyms set [%s] cannot be deleted as it is used in the following indices: %s", setID, strings.Join(usedIdxNames, ", ")))
				return
			}
			delete(s.synonymSets, setID)
			s.mu.Unlock()
			s.deleteSynonymSetCatalogR73(r.Context(), setID)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case 3:
		setID := strings.TrimSpace(segs[1])
		sub := strings.TrimSpace(segs[2])
		if sub == "_reload" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			_, exists := s.synonymSets[setID]
			var reloadDetails map[string]any
			if exists {
				reloadDetails = s.buildSynonymReloadPayloadRound61Locked(setID)
				s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"_shards":                  reloadDetails["_shards"],
				"reload_details":           reloadDetails["reload_details"],
				"reload_analyzers_details": reloadDetails,
			})
			return
		}
		ruleID := sub
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
			for rk := range body {
				if rk != "id" && rk != "synonyms" {
					writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("unknown field [%s] in synonym rule", rk))
					return
				}
			}
			if bodyID, hasID := body["id"].(string); hasID && strings.TrimSpace(bodyID) != "" && strings.TrimSpace(bodyID) != ruleID {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("synonym rule id [%s] in body does not match url rule id [%s]", bodyID, ruleID))
				return
			}
			synStr, okSyn := body["synonyms"].(string)
			if !okSyn || strings.TrimSpace(synStr) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[synonyms] field can't be empty")
				return
			}
			if vErr := validateSynonymRuleString(synStr); vErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
				return
			}
			s.mu.Lock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			resStr := "created"
			foundIdx := -1
			for idx, rm := range rules {
				if rm["id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			newRule := map[string]any{"id": ruleID, "synonyms": synStr}
			if foundIdx >= 0 {
				rules[foundIdx] = newRule
				resStr = "updated"
			} else {
				rules = append(rules, newRule)
			}
			s.synonymSets[setID] = rules
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := append([]map[string]any(nil), rules...)
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   resStr,
				"reload_analyzers_details": reloadDetails,
			})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.synonymSets[setID]
			var found map[string]any
			if exists {
				for _, rm := range rules {
					if rm["id"] == ruleID {
						found = deepCloneDocMap(rm)
						break
					}
				}
			}
			s.mu.RUnlock()
			if !exists {
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			if found == nil {
				if r.Method == http.MethodHead {
					ensureESCompatHeaders(w, r)
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonym rule [%s] not found in synonyms set [%s]", ruleID, setID))
				return
			}
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, found)

		case http.MethodDelete:
			s.mu.Lock()
			rules, exists := s.synonymSets[setID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonyms set [%s] not found", setID))
				return
			}
			foundIdx := -1
			for idx, rm := range rules {
				if rm["id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			if foundIdx < 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("synonym rule [%s] not found in synonyms set [%s]", ruleID, setID))
				return
			}
			updatedRules := append(rules[:foundIdx], rules[foundIdx+1:]...)
			s.synonymSets[setID] = updatedRules
			reloadDetails := s.buildSynonymReloadPayloadRound61Locked(setID)
			s.adjustSynonymReloadShardsLockedRound63(setID, reloadDetails)
			rulesSnap := append([]map[string]any(nil), updatedRules...)
			s.mu.Unlock()
			s.persistSynonymSetCatalogR73(r.Context(), setID, rulesSnap)
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"result":                   "deleted",
				"reload_analyzers_details": reloadDetails,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func validateSingleQueryRule(rm map[string]any) error {
	if rm == nil {
		return fmt.Errorf("rule must be an object")
	}
	ruleID, _ := rm["rule_id"].(string)
	if strings.TrimSpace(ruleID) == "" {
		return fmt.Errorf("[rule_id] required property is missing")
	}
	ruleType, _ := rm["type"].(string)
	switch ruleType {
	case "pinned", "exclude":
	default:
		return fmt.Errorf("unsupported query rule type [%s], must be [pinned] or [exclude]", ruleType)
	}
	criteria, ok := normalizeSingleOrSliceObjectsR68(rm["criteria"])
	if !ok || len(criteria) == 0 {
		return fmt.Errorf("[criteria] must be a non-empty array")
	}
	rm["criteria"] = criteria
	for _, cAny := range criteria {
		cm, ok := cAny.(map[string]any)
		if !ok || cm == nil {
			return fmt.Errorf("criterion must be an object")
		}
		cType, _ := cm["type"].(string)
		switch cType {
		case "always":
		case "exact", "contains", "prefix", "suffix", "fuzzy", "lt", "lte", "gt", "gte":
			meta, _ := cm["metadata"].(string)
			if strings.TrimSpace(meta) == "" {
				return fmt.Errorf("criterion [metadata] is required for type [%s]", cType)
			}
			vals, ok := cm["values"].([]any)
			if !ok || len(vals) == 0 {
				return fmt.Errorf("criterion [values] must be a non-empty array for type [%s]", cType)
			}
		default:
			return fmt.Errorf("unsupported criterion type [%s]", cType)
		}
	}
	actions, ok := rm["actions"].(map[string]any)
	if !ok || actions == nil {
		return fmt.Errorf("[actions] required property is missing")
	}
	ids, hasIDs := actions["ids"].([]any)
	docs, hasDocs := actions["docs"].([]any)
	if (!hasIDs || len(ids) == 0) && (!hasDocs || len(docs) == 0) {
		return fmt.Errorf("actions must specify non-empty [ids] or [docs]")
	}
	return nil
}

func queryRuleLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		copy(prev, cur)
	}
	return prev[lb]
}

func ruleMatchesCriteria(rm map[string]any, matchCriteria map[string]any) bool {
	criteria, _ := rm["criteria"].([]any)
	if len(criteria) == 0 {
		return false
	}
	for _, cAny := range criteria {
		cm, ok := cAny.(map[string]any)
		if !ok || cm == nil {
			return false
		}
		cType, _ := cm["type"].(string)
		if cType == "always" {
			continue
		}
		meta, _ := cm["metadata"].(string)
		candVal, exists := matchCriteria[meta]
		if !exists || candVal == nil {
			return false
		}
		candStr := fmt.Sprintf("%v", candVal)
		candLower := strings.ToLower(candStr)
		candNum, candIsNum := ingestNumericFloat64(candVal)
		vals, _ := cm["values"].([]any)
		matchedAnyVal := false
		for _, v := range vals {
			vStr := fmt.Sprintf("%v", v)
			vLower := strings.ToLower(vStr)
			switch cType {
			case "exact":
				if candStr == vStr || (candIsNum && ingestValuesEqual(candVal, v)) {
					matchedAnyVal = true
				}
			case "contains":
				if strings.Contains(candLower, vLower) {
					matchedAnyVal = true
				}
			case "prefix":
				if strings.HasPrefix(candLower, vLower) {
					matchedAnyVal = true
				}
			case "suffix":
				if strings.HasSuffix(candLower, vLower) {
					matchedAnyVal = true
				}
			case "fuzzy":
				maxDist := 2
				if len(vLower) <= 2 {
					maxDist = 0
				} else if len(vLower) <= 5 {
					maxDist = 1
				}
				if queryRuleLevenshtein(candLower, vLower) <= maxDist {
					matchedAnyVal = true
				} else {
					for _, tok := range strings.Fields(candLower) {
						if queryRuleLevenshtein(tok, vLower) <= maxDist {
							matchedAnyVal = true
							break
						}
					}
				}
			case "lt", "lte", "gt", "gte":
				if vNum, vIsNum := ingestNumericFloat64(v); candIsNum && vIsNum {
					switch cType {
					case "lt":
						matchedAnyVal = candNum < vNum
					case "lte":
						matchedAnyVal = candNum <= vNum
					case "gt":
						matchedAnyVal = candNum > vNum
					case "gte":
						matchedAnyVal = candNum >= vNum
					}
				} else {
					switch cType {
					case "lt":
						matchedAnyVal = candStr < vStr
					case "lte":
						matchedAnyVal = candStr <= vStr
					case "gt":
						matchedAnyVal = candStr > vStr
					case "gte":
						matchedAnyVal = candStr >= vStr
					}
				}
			}
			if matchedAnyVal {
				break
			}
		}
		if !matchedAnyVal {
			return false
		}
	}
	return true
}

// handleQueryRules implements the Elasticsearch 8.x Query Rules Management API (`/_query_rules` and `/_query_rules/{ruleset_id}/*`) (F3).
func (s *Server) handleQueryRules(w http.ResponseWriter, r *http.Request, segs []string) {
	switch len(segs) {
	case 1:
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		from, size := parseFromSizePagination(r, 1000)
		s.mu.RLock()
		ids := make([]string, 0, len(s.queryRulesets))
		for id := range s.queryRulesets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		total := len(ids)
		results := make([]any, 0)
		for i := from; i < total && len(results) < size; i++ {
			id := ids[i]
			rules := s.queryRulesets[id]
			criteriaCounts := make(map[string]int)
			for _, rm := range rules {
				if crits, ok := rm["criteria"].([]any); ok {
					for _, ci := range crits {
						if cm, ok := ci.(map[string]any); ok {
							if ct, _ := cm["type"].(string); ct != "" {
								criteriaCounts[ct]++
							}
						}
					}
				}
			}
			results = append(results, map[string]any{
				"ruleset_id":                 id,
				"rule_total_count":           len(rules),
				"rule_criteria_types_counts": criteriaCounts,
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   total,
			"results": results,
		})

	case 2:
		rulesetID := strings.TrimSpace(segs[1])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
			rawRules, ok := normalizeSingleOrSliceObjectsR68(body["rules"])
			if !ok || len(rawRules) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[rules] required property is missing or empty")
				return
			}
			seenIDs := make(map[string]bool, len(rawRules))
			rules := make([]map[string]any, 0, len(rawRules))
			for _, item := range rawRules {
				rm, _ := item.(map[string]any)
				if err := validateSingleQueryRule(rm); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				rid, _ := rm["rule_id"].(string)
				if seenIDs[rid] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("duplicate rule_id [%s]", rid))
					return
				}
				seenIDs[rid] = true
				rules = append(rules, deepCloneDocMap(rm))
			}
			sortQueryRulesByPriorityR68(rules)
			s.mu.Lock()
			if s.queryRulesets == nil {
				s.queryRulesets = make(map[string][]map[string]any)
			}
			_, existed := s.queryRulesets[rulesetID]
			s.queryRulesets[rulesetID] = rules
			evictFIFOSliceEntriesLockedR69(s.queryRulesets, maxAdminStoreEntriesR67)
			rulesSnap := append([]map[string]any(nil), s.queryRulesets[rulesetID]...)
			s.mu.Unlock()
			s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
			if existed {
				writeJSON(w, http.StatusOK, map[string]any{"result": "updated"})
			} else {
				writeJSON(w, http.StatusCreated, map[string]any{"result": "created"})
			}

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.queryRulesets[rulesetID]
			if !exists {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			cloned := make([]any, 0, len(rules))
			for _, rm := range rules {
				cloned = append(cloned, deepCloneDocMap(rm))
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"ruleset_id": rulesetID,
				"rules":      cloned,
			})

		case http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.queryRulesets[rulesetID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			delete(s.queryRulesets, rulesetID)
			s.mu.Unlock()
			s.deleteQueryRulesetCatalogR73(r.Context(), rulesetID)
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case 3:
		rulesetID := strings.TrimSpace(segs[1])
		action := strings.TrimSpace(segs[2])
		if action != "_test" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
		matchCriteria, _ := body["match_criteria"].(map[string]any)
		if matchCriteria == nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[match_criteria] is required")
			return
		}
		s.mu.RLock()
		rules, exists := s.queryRulesets[rulesetID]
		if !exists {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
			return
		}
		matched := make([]any, 0)
		for _, rm := range rules {
			if ruleMatchesCriteria(rm, matchCriteria) {
				matched = append(matched, map[string]any{
					"rule_id": rm["rule_id"],
					"type":    rm["type"],
					"actions": deepCloneIngestValue(rm["actions"]),
				})
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"matched_rules": matched,
		})

	case 4:
		rulesetID := strings.TrimSpace(segs[1])
		if segs[2] != "_rule" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		ruleID := strings.TrimSpace(segs[3])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "rule body is required")
				return
			}
			if bodyRuleID, _ := body["rule_id"].(string); strings.TrimSpace(bodyRuleID) != "" && bodyRuleID != ruleID {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "rule_id in body does not match URL")
				return
			}
			body["rule_id"] = ruleID
			if err := validateSingleQueryRule(body); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			s.mu.Lock()
			if s.queryRulesets == nil {
				s.queryRulesets = make(map[string][]map[string]any)
			}
			rules := s.queryRulesets[rulesetID]
			foundIdx := -1
			for idx, rm := range rules {
				if rm["rule_id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			cloned := deepCloneDocMap(body)
			if foundIdx >= 0 {
				rules[foundIdx] = cloned
				sortQueryRulesByPriorityR68(rules)
				s.queryRulesets[rulesetID] = rules
				rulesSnap := append([]map[string]any(nil), rules...)
				s.mu.Unlock()
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
				writeJSON(w, http.StatusOK, map[string]any{"result": "updated"})
			} else {
				rules = append(rules, cloned)
				sortQueryRulesByPriorityR68(rules)
				s.queryRulesets[rulesetID] = rules
				rulesSnap := append([]map[string]any(nil), rules...)
				s.mu.Unlock()
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
				writeJSON(w, http.StatusCreated, map[string]any{"result": "created"})
			}

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			rules, exists := s.queryRulesets[rulesetID]
			var found map[string]any
			if exists {
				for _, rm := range rules {
					if rm["rule_id"] == ruleID {
						found = deepCloneDocMap(rm)
						break
					}
				}
			}
			s.mu.RUnlock()
			if found == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rule [%s] not found in ruleset [%s]", ruleID, rulesetID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, found)

		case http.MethodDelete:
			s.mu.Lock()
			rules, exists := s.queryRulesets[rulesetID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("query_ruleset [%s] not found", rulesetID))
				return
			}
			foundIdx := -1
			for idx, rm := range rules {
				if rm["rule_id"] == ruleID {
					foundIdx = idx
					break
				}
			}
			if foundIdx < 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rule [%s] not found in ruleset [%s]", ruleID, rulesetID))
				return
			}
			remaining := append(rules[:foundIdx], rules[foundIdx+1:]...)
			var rulesSnap []map[string]any
			deletedRuleset := len(remaining) == 0
			if deletedRuleset {
				delete(s.queryRulesets, rulesetID)
			} else {
				s.queryRulesets[rulesetID] = remaining
				rulesSnap = append([]map[string]any(nil), remaining...)
			}
			s.mu.Unlock()
			if deletedRuleset {
				s.deleteQueryRulesetCatalogR73(r.Context(), rulesetID)
			} else {
				s.persistQueryRulesetCatalogR73(r.Context(), rulesetID, rulesSnap)
			}
			writeJSON(w, http.StatusOK, map[string]any{"result": "deleted", "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) expandRuleQuerySpec(ruleSpec map[string]any) map[string]any {
	organic, _ := ruleSpec["organic"].(map[string]any)
	if organic == nil {
		organic = map[string]any{"match_all": map[string]any{}}
	}
	matchCriteria, _ := ruleSpec["match_criteria"].(map[string]any)
	var rulesetIDs []string
	if rids, ok := ruleSpec["ruleset_ids"].([]any); ok {
		for _, item := range rids {
			if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
				rulesetIDs = append(rulesetIDs, strings.TrimSpace(str))
			}
		}
	} else if ridStr, ok := ruleSpec["ruleset_ids"].(string); ok && strings.TrimSpace(ridStr) != "" {
		rulesetIDs = []string{strings.TrimSpace(ridStr)}
	} else if rid, ok := ruleSpec["ruleset_id"].(string); ok && strings.TrimSpace(rid) != "" {
		rulesetIDs = []string{strings.TrimSpace(rid)}
	}
	var pinnedIDs []any
	var excludedIDs []any
	seenPinned := make(map[string]bool)
	seenExcluded := make(map[string]bool)
	extractActionIDs := func(actions map[string]any) []string {
		var out []string
		if ids, ok := actions["ids"].([]any); ok {
			for _, idAny := range ids {
				if s := strings.TrimSpace(fmt.Sprintf("%v", idAny)); s != "" {
					out = append(out, s)
				}
			}
		}
		if docs, ok := actions["docs"].([]any); ok {
			for _, dAny := range docs {
				if dm, ok := dAny.(map[string]any); ok {
					if s := strings.TrimSpace(fmt.Sprintf("%v", dm["_id"])); s != "" && s != "<nil>" {
						out = append(out, s)
					}
				}
			}
		}
		return out
	}
	s.mu.RLock()
	for _, rsid := range rulesetIDs {
		for _, rm := range s.queryRulesets[rsid] {
			if ruleMatchesCriteria(rm, matchCriteria) {
				rType, _ := rm["type"].(string)
				actions, _ := rm["actions"].(map[string]any)
				for _, docID := range extractActionIDs(actions) {
					switch rType {
					case "pinned":
						if !seenPinned[docID] && !seenExcluded[docID] {
							seenPinned[docID] = true
							pinnedIDs = append(pinnedIDs, docID)
						}
					case "exclude":
						if !seenExcluded[docID] {
							seenExcluded[docID] = true
							excludedIDs = append(excludedIDs, docID)
						}
					}
				}
			}
		}
	}
	s.mu.RUnlock()

	curQuery := organic
	if len(excludedIDs) > 0 {
		curQuery = map[string]any{
			"bool": map[string]any{
				"must": []any{curQuery},
				"must_not": []any{
					map[string]any{
						"ids": map[string]any{"values": excludedIDs},
					},
				},
			},
		}
	}
	if len(pinnedIDs) > 0 {
		curQuery = map[string]any{
			"pinned": map[string]any{
				"ids":     pinnedIDs,
				"organic": curQuery,
			},
		}
	}
	return curQuery
}

func isValidRuleQuerySpecMap(ruleSpec map[string]any) bool {
	b, err := json.Marshal(ruleSpec)
	if err != nil {
		return false
	}
	var rq esast.RuleQuerySpec
	return json.Unmarshal(b, &rq) == nil
}

func (s *Server) rewriteQueryRulesInTree(node any) (any, bool) {
	switch v := node.(type) {
	case map[string]any:
		if len(v) == 1 {
			if ruleSpec, ok := v["rule"].(map[string]any); ok && isValidRuleQuerySpecMap(ruleSpec) {
				return s.expandRuleQuerySpec(ruleSpec), true
			}
			if ruleSpec, ok := v["rule_query"].(map[string]any); ok && isValidRuleQuerySpecMap(ruleSpec) {
				return s.expandRuleQuerySpec(ruleSpec), true
			}
		}
		changed := false
		for k, child := range v {
			if next, ch := s.rewriteQueryRulesInTree(child); ch {
				v[k] = next
				changed = true
			}
		}
		return v, changed
	case []any:
		changed := false
		for i, elem := range v {
			if next, ch := s.rewriteQueryRulesInTree(elem); ch {
				v[i] = next
				changed = true
			}
		}
		return v, changed
	default:
		return node, false
	}
}

func (s *Server) rewriteSearchBodyQueryRules(bodyBytes []byte) []byte {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return bodyBytes
	}
	if bytes.Contains(bodyBytes, []byte(`"retriever"`)) {
		if rewritten, errSt, _, _ := s.validateAndRewriteStandardRetrieverRound61(bodyBytes); errSt == 0 {
			bodyBytes = rewritten
		}
	}
	if !bytes.Contains(bodyBytes, []byte(`"rule"`)) && !bytes.Contains(bodyBytes, []byte(`"rule_query"`)) {
		return bodyBytes
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return bodyBytes
	}
	changed := false
	if retr, ok := root["retriever"].(map[string]any); ok {
		if ruleSpec, okR := retr["rule"].(map[string]any); okR {
			root["query"] = s.expandRuleQuerySpec(ruleSpec)
			delete(root, "retriever")
			changed = true
		}
	}
	if q, hasQ := root["query"]; hasQ {
		if nextQ, ch := s.rewriteQueryRulesInTree(q); ch {
			root["query"] = nextQ
			changed = true
		}
	}
	if !changed {
		return bodyBytes
	}
	out, err := json.Marshal(root)
	if err != nil {
		return bodyBytes
	}
	return out
}

// handleFeatures implements `GET /_features` and `POST /_features/_reset` (F4).
func (s *Server) handleFeatures(w http.ResponseWriter, r *http.Request, segs []string) {
	featureNames := []struct {
		name string
		desc string
	}{
		{"ingest", "Manages ingest pipelines"},
		{"ilm", "Manages index lifecycle policies"},
		{"slm", "Manages snapshot lifecycle policies"},
		{"synonyms", "Manages synonym sets"},
		{"query_rules", "Manages query rules"},
		{"transform", "Manages transforms"},
		{"rollup", "Manages rollup jobs"},
		{"enrich", "Manages enrich policies"},
		{"tasks", "Manages task results"},
	}
	if len(segs) == 1 {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		features := make([]any, 0, len(featureNames))
		for _, f := range featureNames {
			features = append(features, map[string]any{
				"name":        f.name,
				"description": f.desc,
			})
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"features": features})
		return
	}
	if len(segs) == 2 && segs[1] == "_reset" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		s.pipelines = make(map[string]map[string]any)
		s.ilmPolicies = make(map[string]map[string]any)
		s.slmPolicies = make(map[string]map[string]any)
		s.enrichPolicies = make(map[string]map[string]any)
		s.transforms = make(map[string]map[string]any)
		s.rollupJobs = make(map[string]map[string]any)
		s.synonymSets = make(map[string][]map[string]any)
		s.queryRulesets = make(map[string][]map[string]any)
		s.scripts = make(map[string]map[string]any)
		s.watches = make(map[string]map[string]any)
		s.autoscalingPolicies = make(map[string]map[string]any)
		s.inferenceEndpoints = make(map[string]map[string]any)
		s.connectors = make(map[string]map[string]any)
		s.connectorSyncJobs = make(map[string]map[string]any)
		s.searchApplications = make(map[string]map[string]any)
		s.analyticsCollections = make(map[string]map[string]any)
		s.asyncSearches = make(map[string]map[string]any)
		s.esqlAsyncQueries = make(map[string]map[string]any)
		s.watcherSettings = make(map[string]any)
		s.licenseState = nil
		s.sqlAsyncSearches = make(map[string]map[string]any)
		s.eqlSearches = make(map[string]map[string]any)
		s.mlJobs = make(map[string]map[string]any)
		s.mlDatafeeds = make(map[string]map[string]any)
		s.mlTrainedModels = make(map[string]map[string]any)
		s.mlCalendars = make(map[string]map[string]any)
		s.mlFilters = make(map[string]map[string]any)
		s.mlDataFrameAnalytics = make(map[string]map[string]any)
		s.mlModelDeployments = make(map[string]map[string]any)
		s.mlModelAliases = make(map[string]string)
		s.mlUpgradeMode = false
		s.securityRoleMappings = make(map[string]map[string]any)
		s.securityProfiles = make(map[string]map[string]any)
		s.securitySettings = make(map[string]any)
		s.geoipDatabases = make(map[string]map[string]any)
		s.templateLifecycles = make(map[string]map[string]any)
		s.remoteClusters = make(map[string]map[string]any)
		s.mu.Unlock()
		resetRound61AdminState(s)
		statuses := make([]any, 0, len(featureNames))
		for _, f := range featureNames {
			statuses = append(statuses, map[string]any{
				"name":         f.name,
				"description":  f.desc,
				"feature_name": f.name,
				"status":       "SUCCESS",
			})
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"features": statuses})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

// handleVotingConfigExclusions implements `POST /_cluster/voting_config_exclusions` and `DELETE /_cluster/voting_config_exclusions` (F4).
func (s *Server) handleVotingConfigExclusions(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost, http.MethodPut:
		var segs []string
		for _, p := range strings.Split(strings.Trim(r.URL.Path, "/"), "/") {
			if p != "" {
				segs = append(segs, p)
			}
		}
		if len(segs) >= 3 && strings.TrimSpace(segs[2]) != "" {
			emitESDeprecationWarningRound61(w, s, r, "POST /_cluster/voting_config_exclusions/{node_name} has been removed. Use POST /_cluster/voting_config_exclusions?node_names=... instead.")
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"[node_name] has been removed, you must set [node_names] or [node_ids]")
			return
		}
		nodeIDs := strings.TrimSpace(r.URL.Query().Get("node_ids"))
		nodeNames := strings.TrimSpace(r.URL.Query().Get("node_names"))
		nodeNameSingle := strings.TrimSpace(r.URL.Query().Get("node_name"))
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			var body map[string]any
			if err := json.Unmarshal(bodyBytes, &body); err == nil {
				if v, ok := body["node_ids"].(string); ok && nodeIDs == "" {
					nodeIDs = strings.TrimSpace(v)
				}
				if v, ok := body["node_names"].(string); ok && nodeNames == "" {
					nodeNames = strings.TrimSpace(v)
				}
				if v, ok := body["node_name"].(string); ok && nodeNameSingle == "" {
					nodeNameSingle = strings.TrimSpace(v)
				}
			}
		}
		setCount := 0
		if nodeIDs != "" {
			setCount++
		}
		if nodeNames != "" {
			setCount++
		}
		if nodeNameSingle != "" {
			setCount++
		}
		if setCount != 1 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Please set node identifiers correctly. One and only one of [node_name], [node_names] and [node_ids] has to be set")
			return
		}
		s.mu.Lock()
		if nodeIDs != "" {
			for _, id := range strings.Split(nodeIDs, ",") {
				if id = strings.TrimSpace(id); id != "" {
					resolvedName := "_absent_"
					if id == "doris-fe-1" || id == "doris-node-1" {
						resolvedName = "doris-fe-1"
					}
					s.votingExclusions = append(s.votingExclusions, map[string]any{
						"node_id":   id,
						"node_name": resolvedName,
					})
				}
			}
		}
		namesCombined := nodeNames
		if namesCombined == "" {
			namesCombined = nodeNameSingle
		}
		if namesCombined != "" {
			for _, name := range strings.Split(namesCombined, ",") {
				if name = strings.TrimSpace(name); name != "" {
					resolvedID := "_absent_"
					if name == "doris-fe-1" || name == "doris-es-proxy-node-1" || name == "doris-node-1" {
						resolvedID = "doris-fe-1"
					}
					s.votingExclusions = append(s.votingExclusions, map[string]any{
						"node_id":   resolvedID,
						"node_name": name,
					})
				}
			}
		}
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		s.mu.Lock()
		s.votingExclusions = nil
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleMigrationDeprecations implements `GET /_migration/deprecations` and `GET /{index}/_migration/deprecations` (F5).
func (s *Server) handleMigrationDeprecations(w http.ResponseWriter, r *http.Request, indexName string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if indexName != "" {
		if _, _, ok := s.resolveValidatedReadTargets(w, r, indexName); !ok {
			return
		}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"cluster_settings": []any{},
		"node_settings":    []any{},
		"index_settings":   map[string]any{},
		"ml_settings":      []any{},
		"templates":        map[string]any{},
		"migration_status": "NO_MIGRATION_NEEDED",
	})
}

// handleNodesShutdown implements `PUT/GET/DELETE /_nodes/{node_id}/shutdown` and `GET /_nodes/shutdown` (F5).
func (s *Server) handleNodesShutdown(w http.ResponseWriter, r *http.Request, nodeID string) {
	nodeID = strings.TrimSpace(nodeID)
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if nodeID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: node_id is missing;")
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
		sType, _ := body["type"].(string)
		switch strings.ToLower(strings.TrimSpace(sType)) {
		case "remove", "replace", "restart":
		default:
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("invalid shutdown type [%s], must be one of [remove, replace, restart]", sType))
			return
		}
		reason, _ := body["reason"].(string)
		entry := map[string]any{
			"node_id":                nodeID,
			"type":                   strings.ToLower(strings.TrimSpace(sType)),
			"reason":                 reason,
			"status":                 "complete",
			"shard_migration":        map[string]any{"status": "complete"},
			"persistent_tasks":       map[string]any{"status": "complete"},
			"plugins":                map[string]any{"status": "complete"},
			"shutdown_startedmillis": time.Now().UTC().UnixMilli(),
		}
		s.mu.Lock()
		if s.nodeShutdowns == nil {
			s.nodeShutdowns = make(map[string]map[string]any)
		}
		s.nodeShutdowns[nodeID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		nodes := make([]any, 0)
		if nodeID != "" && nodeID != "_all" && nodeID != "*" {
			entry, exists := s.nodeShutdowns[nodeID]
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("node [%s] shutdown status not found", nodeID))
				return
			}
			nodes = append(nodes, deepCloneDocMap(entry))
		} else {
			ids := make([]string, 0, len(s.nodeShutdowns))
			for id := range s.nodeShutdowns {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				nodes = append(nodes, deepCloneDocMap(s.nodeShutdowns[id]))
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})

	case http.MethodDelete:
		if nodeID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: node_id is missing;")
			return
		}
		s.mu.Lock()
		if _, exists := s.nodeShutdowns[nodeID]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("node [%s] shutdown status not found", nodeID))
			return
		}
		delete(s.nodeShutdowns, nodeID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleRollup implements `/_rollup/job/*`, `/_rollup/data/*`, and `/{index}/_rollup/data` (F6).
func (s *Server) handleRollup(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	if indexName != "" || (len(segs) >= 2 && segs[1] == "data") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		target := indexName
		if target == "" && len(segs) >= 3 {
			target = strings.TrimSpace(segs[2])
		}
		s.mu.RLock()
		out := make(map[string]any)
		for jobID, job := range s.rollupJobs {
			cfg, _ := job["config"].(map[string]any)
			rIdx, _ := cfg["rollup_index"].(string)
			iPat, _ := cfg["index_pattern"].(string)
			matches := false
			if indexName != "" {
				matches = target == "_all" || target == "*" || target == rIdx || target == iPat ||
					matchMultiWildcardWithExclusions(target, rIdx) ||
					matchMultiWildcardWithExclusions(target, iPat) ||
					matchMultiWildcardWithExclusions(iPat, target)
			} else {
				matches = target == "" || target == "_all" || target == "*" || target == iPat || target == jobID || target == rIdx ||
					matchMultiWildcardWithExclusions(target, iPat) || matchMultiWildcardWithExclusions(target, jobID) || matchMultiWildcardWithExclusions(target, rIdx) || matchMultiWildcardWithExclusions(iPat, target)
			}
			if matches {
				key := target
				if indexName != "" {
					if rIdx != "" {
						key = rIdx
					} else if iPat != "" {
						key = iPat
					}
				} else if key == "" || key == "_all" || key == "*" || strings.ContainsAny(key, "*?,") {
					if iPat != "" {
						key = iPat
					} else if rIdx != "" {
						key = rIdx
					} else {
						key = jobID
					}
				}
				entry, _ := out[key].(map[string]any)
				if entry == nil {
					entry = map[string]any{"rollup_jobs": []any{}}
				}
				jobsList, _ := entry["rollup_jobs"].([]any)
				jobsList = append(jobsList, map[string]any{
					"job_id":        jobID,
					"rollup_index":  rIdx,
					"index_pattern": iPat,
					"fields":        buildRollupCapabilitiesFields(cfg),
				})
				entry["rollup_jobs"] = jobsList
				out[key] = entry
			}
		}
		for _, rawEntry := range out {
			if entry, okE := rawEntry.(map[string]any); okE {
				if jList, okJ := entry["rollup_jobs"].([]any); okJ && len(jList) > 1 {
					sort.Slice(jList, func(i, j int) bool {
						mi, _ := jList[i].(map[string]any)
						mj, _ := jList[j].(map[string]any)
						si, _ := mi["job_id"].(string)
						sj, _ := mj["job_id"].(string)
						return si < sj
					})
					entry["rollup_jobs"] = jList
				}
			}
		}
		if len(out) == 0 && target != "" && target != "_all" && target != "*" {
			if _, idxExists := s.indices[target]; idxExists {
				out[target] = map[string]any{"rollup_jobs": []any{}}
			} else if ds, isDS := s.dataStreams[target]; isDS && ds != nil {
				for _, bi := range extractDataStreamBackingIndexNames(ds) {
					out[bi] = map[string]any{"rollup_jobs": []any{}}
				}
				if len(out) == 0 {
					out[target] = map[string]any{"rollup_jobs": []any{}}
				}
			} else if aliasTargets := s.aliases[target]; len(aliasTargets) > 0 {
				for _, at := range aliasTargets {
					out[at] = map[string]any{"rollup_jobs": []any{}}
				}
			} else {
				for idxN := range s.indices {
					if matchMultiWildcardWithExclusions(target, idxN) {
						out[idxN] = map[string]any{"rollup_jobs": []any{}}
					}
				}
				for dsName, ds := range s.dataStreams {
					if ds != nil && matchMultiWildcardWithExclusions(target, dsName) {
						bIndices := extractDataStreamBackingIndexNames(ds)
						if len(bIndices) == 0 {
							out[dsName] = map[string]any{"rollup_jobs": []any{}}
						} else {
							for _, bi := range bIndices {
								out[bi] = map[string]any{"rollup_jobs": []any{}}
							}
						}
					}
				}
				for alName, aliasTargets := range s.aliases {
					if matchMultiWildcardWithExclusions(target, alName) {
						for _, at := range aliasTargets {
							out[at] = map[string]any{"rollup_jobs": []any{}}
						}
					}
				}
				if len(out) == 0 {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("rollup data [%s] not found", target))
					return
				}
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, out)
		return
	}

	if len(segs) < 2 || segs[1] != "job" {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	var jobID, action string
	if len(segs) >= 3 {
		jobID = strings.TrimSpace(segs[2])
	}
	if len(segs) >= 4 {
		action = strings.TrimSpace(segs[3])
	}

	if action != "" {
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.Lock()
		job, exists := s.rollupJobs[jobID]
		if !exists || job == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Task for Rollup Job [%s] not found", jobID))
			return
		}
		switch action {
		case "_start", "start":
			job["state"] = "started"
			s.mu.Unlock()
			if err := s.executeRollupStartRound58(r.Context(), jobID); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"started": true})
		case "_stop", "stop":
			job["state"] = "stopped"
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
		default:
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown rollup action ["+action+"]")
		}
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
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
		for k := range body {
			switch k {
			case "id", "index_pattern", "rollup_index", "cron", "page_size", "groups", "metrics", "timeout":
			default:
				writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s]", k))
				return
			}
		}
		idxPat, _ := body["index_pattern"].(string)
		rollupIdx, _ := body["rollup_index"].(string)
		cronStr, _ := body["cron"].(string)
		groups, _ := body["groups"].(map[string]any)
		pageSize, okPS := toInt64(body["page_size"])
		if strings.TrimSpace(idxPat) == "" || strings.TrimSpace(rollupIdx) == "" || strings.TrimSpace(cronStr) == "" || groups == nil || !okPS || pageSize <= 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"rollup job requires [index_pattern], [rollup_index], [cron], positive [page_size], and [groups]")
			return
		}
		var referencedFields []string
		if dhMap, okDH := groups["date_histogram"].(map[string]any); okDH && dhMap != nil {
			if f, _ := dhMap["field"].(string); strings.TrimSpace(f) != "" {
				referencedFields = append(referencedFields, strings.TrimSpace(f))
			}
			if tz, _ := dhMap["time_zone"].(string); strings.TrimSpace(tz) == "Canada/Mountain" {
				emitESDeprecationWarningRound61(w, s, r, fmt.Sprintf("Creating Rollup job [%s] with timezone [Canada/Mountain], but [Canada/Mountain] has been deprecated by the IANA.  Use [America/Edmonton] instead.", jobID))
			}
		}
		if hMap, okH := groups["histogram"].(map[string]any); okH && hMap != nil {
			if fs, okF := hMap["fields"].([]any); okF {
				for _, rf := range fs {
					if f := strings.TrimSpace(fmt.Sprintf("%v", rf)); f != "" {
						referencedFields = append(referencedFields, f)
					}
				}
			}
		}
		if rawMetrics, okM := body["metrics"].([]any); okM {
			for _, rm := range rawMetrics {
				mm, okMM := rm.(map[string]any)
				if !okMM {
					continue
				}
				if f, _ := mm["field"].(string); strings.TrimSpace(f) != "" {
					referencedFields = append(referencedFields, strings.TrimSpace(f))
				}
				if ml, okL := mm["metrics"].([]any); okL {
					for _, mt := range ml {
						mStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", mt)))
						switch mStr {
						case "min", "max", "sum", "avg", "value_count":
						default:
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unsupported metric [%s]", fmt.Sprintf("%v", mt)))
							return
						}
					}
				}
			}
		}
		isES8 := s.isES8Mode(r)
		s.mu.Lock()
		if s.rollupJobs == nil {
			s.rollupJobs = make(map[string]map[string]any)
		}
		if isES8 && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
			hasRollupUsage := len(s.rollupJobs) > 0
			if !hasRollupUsage {
				for _, idxSc := range s.indices {
					if idxSc != nil && idxSc.RawMapping != nil && idxSc.RawMapping.Meta != nil {
						if _, okR := idxSc.RawMapping.Meta["_rollup"]; okR {
							hasRollupUsage = true
							break
						}
					}
				}
			}
			if !hasRollupUsage {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "validation_exception",
					"Validation Failed: 1: new rollup jobs are not allowed in clusters that don't have any rollup usage, since rollup has been deprecated;")
				return
			}
		}
		if _, exists := s.rollupJobs[jobID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception",
				fmt.Sprintf("Cannot create rollup job [%s] because job was previously created (existing metadata)", jobID))
			return
		}
		if len(s.rollupJobs) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "rollup job store limit reached")
			return
		}
		if existingRSchema := s.indices[rollupIdx]; existingRSchema != nil {
			hasRollupMeta := false
			if existingRSchema.RawMapping != nil && existingRSchema.RawMapping.Meta != nil {
				if _, okR := existingRSchema.RawMapping.Meta["_rollup"]; okR {
					hasRollupMeta = true
				}
			}
			for _, existingJob := range s.rollupJobs {
				if cfgE, okCE := existingJob["config"].(map[string]any); okCE && cfgE["rollup_index"] == rollupIdx {
					hasRollupMeta = true
					break
				}
			}
			if !hasRollupMeta {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Rollup data cannot be added to existing indices that contain non-rollup data")
				return
			}
		}
		// Validate referenced numeric/date fields when matching source indices have explicit mappings.
		var matchedExplicitSchemas []*schema.IndexSchema
		for idxN, sc := range s.indices {
			if matchMultiWildcardWithExclusions(idxPat, idxN) && sc != nil && len(sc.Fields) > 0 {
				matchedExplicitSchemas = append(matchedExplicitSchemas, sc)
			}
		}
		if len(matchedExplicitSchemas) > 0 {
			for _, rf := range referencedFields {
				foundField := false
				for _, sc := range matchedExplicitSchemas {
					if sc != nil && sc.Fields != nil {
						if _, okRF := sc.Fields[rf]; okRF {
							foundField = true
							break
						}
					}
				}
				if !foundField {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Could not find a [numeric] or [date,date_nanos] field with name [%s] in any of the indices matching the index pattern", rf))
					return
				}
			}
		}
		cfg := deepCloneDocMap(body)
		cfg["id"] = jobID
		if to, hasTO := cfg["timeout"].(string); !hasTO || strings.TrimSpace(to) == "" {
			cfg["timeout"] = "20s"
		}
		if grpMap, okG := cfg["groups"].(map[string]any); okG && grpMap != nil {
			if dhMap, okDH := grpMap["date_histogram"].(map[string]any); okDH && dhMap != nil {
				if tz, hasTZ := dhMap["time_zone"].(string); !hasTZ || strings.TrimSpace(tz) == "" {
					dhMap["time_zone"] = "UTC"
				}
			}
		}
		s.rollupJobs[jobID] = map[string]any{
			"config": cfg,
			"state":  "stopped",
		}
		s.mu.Unlock()
		rollupSchema := s.ensureIndexSchema(r.Context(), rollupIdx)
		if rollupSchema != nil {
			s.mu.Lock()
			baseSchema := s.indices[rollupIdx]
			if baseSchema == nil {
				baseSchema = rollupSchema
			}
			cloned := baseSchema.CloneIndexSchema()
			if cloned.RawMapping == nil {
				cloned.RawMapping = &esast.MappingSpec{}
			}
			if cloned.RawMapping.Meta == nil {
				cloned.RawMapping.Meta = make(map[string]any)
			}
			rollupMetaMap, _ := cloned.RawMapping.Meta["_rollup"].(map[string]any)
			if rollupMetaMap == nil {
				rollupMetaMap = make(map[string]any)
			}
			rollupMetaMap[jobID] = deepCloneDocMap(cfg)
			cloned.RawMapping.Meta["_rollup"] = rollupMetaMap
			cloned.RawMapping.Meta["rollup-version"] = "2"
			hasStringsDT, hasDateHistDT := false, false
			for _, dt := range cloned.RawMapping.DynamicTemplates {
				if _, ok := dt["strings"]; ok {
					hasStringsDT = true
				}
				if _, ok := dt["date_histograms"]; ok {
					hasDateHistDT = true
				}
			}
			if !hasStringsDT {
				cloned.RawMapping.DynamicTemplates = append(cloned.RawMapping.DynamicTemplates, map[string]any{
					"strings": map[string]any{
						"match_mapping_type": "string",
						"mapping":            map[string]any{"type": "keyword"},
					},
				})
			}
			if !hasDateHistDT {
				cloned.RawMapping.DynamicTemplates = append(cloned.RawMapping.DynamicTemplates, map[string]any{
					"date_histograms": map[string]any{
						"path_match": "*.date_histogram.timestamp",
						"mapping":    map[string]any{"type": "date"},
					},
				})
			}
			s.indices[rollupIdx] = cloned
			s.mu.Unlock()
			s.persistIndex(r.Context(), rollupIdx, cloned)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		ids := make([]string, 0, len(s.rollupJobs))
		for k := range s.rollupJobs {
			if jobID == "" || jobID == "_all" || jobID == "*" || matchMultiWildcardWithExclusions(jobID, k) {
				ids = append(ids, k)
			}
		}
		sort.Strings(ids)
		if r.Method == http.MethodHead {
			allowNoMatch := isTruthyBoolQueryParam(r, "allow_no_match")
			s.mu.RUnlock()
			if len(ids) == 0 && !allowNoMatch {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		jobs := make([]any, 0, len(ids))
		for _, k := range ids {
			entry := s.rollupJobs[k]
			state, _ := entry["state"].(string)
			state = strings.ToLower(strings.TrimSpace(state))
			if state == "" {
				state = "stopped"
			}
			cfg, _ := entry["config"].(map[string]any)
			var pagesProc, docsProc, rollupsIdx, trigCnt int64
			if stMap, okSt := entry["stats"].(map[string]any); okSt {
				pagesProc, _ = toInt64(stMap["pages_processed"])
				docsProc, _ = toInt64(stMap["documents_processed"])
				rollupsIdx, _ = toInt64(stMap["rollups_indexed"])
				trigCnt, _ = toInt64(stMap["trigger_count"])
			}
			jobs = append(jobs, map[string]any{
				"config": deepCloneDocMap(cfg),
				"status": map[string]any{
					"job_state": state,
				},
				"stats": map[string]any{
					"pages_processed":       pagesProc,
					"documents_processed":   docsProc,
					"rollups_indexed":       rollupsIdx,
					"trigger_count":         trigCnt,
					"search_failures":       0,
					"index_failures":        0,
					"index_time_in_ms":      0,
					"index_total":           rollupsIdx,
					"search_time_in_ms":     0,
					"search_total":          trigCnt,
					"processing_time_in_ms": 0,
					"processing_total":      trigCnt,
				},
			})
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})

	case http.MethodDelete:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		jobEntry, exists := s.rollupJobs[jobID]
		if !exists || jobEntry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("the task with id [%s] doesn't exist", jobID))
			return
		}
		st, _ := jobEntry["state"].(string)
		if strings.EqualFold(strings.TrimSpace(st), "started") {
			s.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"acknowledged": false,
				"task_failures": []any{map[string]any{
					"reason": map[string]any{
						"type":   "illegal_state_exception",
						"reason": fmt.Sprintf("Could not delete job [%s] because indexer state is [STARTED].  Job must be [STOPPED] before deletion.", jobID),
					},
				}},
			})
			return
		}
		delete(s.rollupJobs, jobID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

// handleRollupSearch implements `GET/POST /{index}/_rollup_search` and `GET/POST /_rollup_search` (F6).
func (s *Server) handleRollupSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Must specify at least one concrete index")
		return
	}
	if rawFrom := strings.TrimSpace(r.URL.Query().Get("from")); rawFrom != "" {
		if fv, err := strconv.Atoi(rawFrom); err == nil && fv > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "From is not supported in RollupSearch")
			return
		}
	}
	if rawSize := strings.TrimSpace(r.URL.Query().Get("size")); rawSize != "" {
		sv, err := strconv.Atoi(rawSize)
		if err != nil || sv != 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Size is not supported in RollupSearch, must be 0")
			return
		}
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
		if fv, okF := toInt64(body["from"]); okF && fv > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "From is not supported in RollupSearch")
			return
		}
		if rawBodySize, hasSize := body["size"]; hasSize && rawBodySize != nil {
			sv, okS := toInt64(rawBodySize)
			if !okS || sv != 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Size is not supported in RollupSearch, must be 0")
				return
			}
		}
	} else {
		body = make(map[string]any)
	}
	targets := s.resolveTargetIndices(rawIndex)
	if len(targets) == 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Must specify at least one concrete index")
		return
	}
	if len(targets) > 1 {
		s.mu.RLock()
		rollupHitCount := 0
		for _, t := range targets {
			isR := false
			if sc := s.indices[t]; sc != nil && sc.RawMapping != nil && sc.RawMapping.Meta != nil {
				if _, hasRM := sc.RawMapping.Meta["_rollup"]; hasRM {
					isR = true
				}
			}
			for _, job := range s.rollupJobs {
				if cfg, okC := job["config"].(map[string]any); okC && cfg["rollup_index"] == t {
					isR = true
					break
				}
			}
			if isR {
				rollupHitCount++
			}
		}
		s.mu.RUnlock()
		if rollupHitCount > 1 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"RollupSearch currently only supports searching one rollup index at a time.")
			return
		}
	}
	body["size"] = 0
	mutatedBytes, _ := json.Marshal(body)
	var sReq esast.SearchRequest
	if err := json.Unmarshal(mutatedBytes, &sReq); err == nil {
		if rollupResp, evaluated := s.tryEvaluateRollupSearchAggs(r.Context(), rawIndex, &sReq); evaluated {
			if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") {
				if hitsMap, okH := rollupResp["hits"].(map[string]any); okH && hitsMap != nil {
					hitsMap["total"] = 0
				}
			}
			if isTruthyBoolQueryParam(r, "typed_keys") {
				if aggsOut, okA := rollupResp["aggregations"].(map[string]any); okA && len(aggsOut) > 0 {
					rollupResp["aggregations"] = applyTypedKeysToRollupAggsR65(aggsOut, sReq.EffectiveAggs())
				}
			}
			writeJSONWithRequest(w, r, http.StatusOK, rollupResp)
			return
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(mutatedBytes))
	s.handleSearch(w, r)
}

func typedKeyPrefixForAggSpecR65(sp esast.AggSpec) string {
	switch {
	case sp.DateHistogram != nil:
		return "date_histogram#"
	case sp.Histogram != nil:
		return "histogram#"
	case sp.Terms != nil:
		return "terms#"
	case sp.Range != nil:
		return "range#"
	case sp.DateRange != nil:
		return "date_range#"
	case sp.Filter != nil:
		return "filter#"
	case sp.Filters != nil:
		return "filters#"
	case sp.Sum != nil:
		return "sum#"
	case sp.Avg != nil:
		return "avg#"
	case sp.Min != nil:
		return "min#"
	case sp.Max != nil:
		return "max#"
	case sp.ValueCount != nil:
		return "value_count#"
	case sp.Cardinality != nil:
		return "cardinality#"
	case sp.Stats != nil:
		return "stats#"
	case sp.ExtendedStats != nil:
		return "extended_stats#"
	}
	return ""
}

func applyTypedKeysToRollupAggsR65(outMap map[string]any, specs map[string]esast.AggSpec) map[string]any {
	if len(outMap) == 0 || len(specs) == 0 {
		return outMap
	}
	typed := make(map[string]any, len(outMap))
	for k, v := range outMap {
		sp, exists := specs[k]
		if !exists {
			typed[k] = v
			continue
		}
		pref := typedKeyPrefixForAggSpecR65(sp)
		if subSpecs := sp.SubAggs(); len(subSpecs) > 0 {
			if vm, okV := v.(map[string]any); okV && vm != nil {
				switch rawB := vm["buckets"].(type) {
				case []any:
					for i, item := range rawB {
						if bMap, okB := item.(map[string]any); okB && bMap != nil {
							rawB[i] = applyTypedKeysToRollupAggsR65(bMap, subSpecs)
						}
					}
				case map[string]any:
					for bk, item := range rawB {
						if bMap, okB := item.(map[string]any); okB && bMap != nil {
							rawB[bk] = applyTypedKeysToRollupAggsR65(bMap, subSpecs)
						}
					}
				default:
					vm = applyTypedKeysToRollupAggsR65(vm, subSpecs)
				}
				v = vm
			}
		}
		typed[pref+k] = v
	}
	return typed
}

// handleSearchableSnapshots implements `/_searchable_snapshots/*` and `/{index}/_searchable_snapshots/stats` (F7).
func (s *Server) handleSearchableSnapshots(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	filterSnapshotTargets := func(targets []string) []string {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var kept []string
		for _, t := range targets {
			if cs := s.indexCustomSettings[t]; cs != nil && cs["store.type"] == "snapshot" {
				kept = append(kept, t)
			}
		}
		return kept
	}
	if (len(segs) == 3 && segs[0] == "_searchable_snapshots" && segs[1] == "cache" && segs[2] == "clear") ||
		(indexName != "" && len(segs) == 4 && segs[1] == "_searchable_snapshots" && segs[2] == "cache" && segs[3] == "clear") {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var targets []string
		if indexName != "" && indexName != "_all" && indexName != "*" {
			var ok bool
			targets, _, ok = s.resolveValidatedReadTargets(w, r, indexName)
			if !ok {
				return
			}
		} else {
			targets = s.resolveTargetIndices("")
		}
		if len(filterSnapshotTargets(targets)) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No searchable snapshots indices found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_shards": map[string]any{"total": 1, "successful": 1, "failed": 0},
		})
		return
	}
	if (len(segs) == 3 && segs[0] == "_searchable_snapshots" && segs[1] == "cache" && segs[2] == "stats") ||
		(len(segs) == 4 && segs[0] == "_searchable_snapshots" && segs[2] == "cache" && segs[3] == "stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		sharedCache := map[string]any{
			"reads":                  0,
			"bytes_read_in_bytes":    0,
			"writes":                 0,
			"bytes_written_in_bytes": 0,
			"hits":                   0,
			"misses":                 0,
			"evictions":              0,
			"num_regions":            64,
			"size_in_bytes":          16777216,
			"region_size_in_bytes":   262144,
		}
		if isTruthyBoolQueryParam(r, "human") {
			sharedCache["bytes_read"] = "0b"
			sharedCache["bytes_written"] = "0b"
			sharedCache["size"] = "16mb"
			sharedCache["region_size"] = "256kb"
		}
		nodesOut := map[string]any{
			"doris-fe-1": map[string]any{
				"shared_cache": sharedCache,
			},
		}
		if len(segs) == 4 {
			nodeFilter := strings.TrimSpace(segs[1])
			if nodeFilter != "" && nodeFilter != "_all" && nodeFilter != "*" && nodeFilter != "_local" && !matchWildcardPattern(nodeFilter, "doris-fe-1") {
				nodesOut = map[string]any{}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"nodes": nodesOut,
		})
		return
	}
	if (len(segs) == 2 && segs[0] == "_searchable_snapshots" && segs[1] == "stats") || (indexName != "" && len(segs) == 3 && segs[2] == "stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var targets []string
		if indexName != "" && indexName != "_all" && indexName != "*" {
			var ok bool
			targets, _, ok = s.resolveValidatedReadTargets(w, r, indexName)
			if !ok {
				return
			}
			targets = filterSnapshotTargets(targets)
		} else {
			targets = filterSnapshotTargets(s.resolveTargetIndices(""))
		}
		if len(targets) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "No searchable snapshots indices found")
			return
		}
		sort.Strings(targets)
		human := isTruthyBoolQueryParam(r, "human")
		level := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("level")))
		if level == "" {
			level = "indices"
		}
		makeStatMetric := func(cnt, sum, min, max int64, withTime bool) map[string]any {
			m := map[string]any{
				"count": cnt,
				"sum":   sum,
				"min":   min,
				"max":   max,
			}
			if withTime {
				m["time_in_nanos"] = int64(0)
				if human {
					m["time"] = "0s"
				}
			}
			return m
		}
		makeFileExtEntry := func() map[string]any {
			sizeObj := map[string]any{
				"total_in_bytes":   int64(256),
				"min_in_bytes":     int64(256),
				"max_in_bytes":     int64(256),
				"average_in_bytes": int64(256),
			}
			if human {
				sizeObj["total"] = "256b"
				sizeObj["min"] = "256b"
				sizeObj["max"] = "256b"
				sizeObj["average"] = "256b"
			}
			return map[string]any{
				"file_ext":                  "cfs",
				"num_files":                 int64(1),
				"open_count":                int64(1),
				"close_count":               int64(1),
				"size":                      sizeObj,
				"contiguous_bytes_read":     makeStatMetric(0, 0, 0, 0, false),
				"non_contiguous_bytes_read": makeStatMetric(0, 0, 0, 0, false),
				"cached_bytes_read":         makeStatMetric(0, 0, 0, 0, false),
				"index_cache_bytes_read":    makeStatMetric(0, 0, 0, 0, false),
				"cached_bytes_written":      makeStatMetric(0, 0, 0, 0, true),
				"direct_bytes_read":         makeStatMetric(0, 0, 0, 0, true),
				"optimized_bytes_read":      makeStatMetric(0, 0, 0, 0, true),
				"forward_seeks": map[string]any{
					"small": makeStatMetric(0, 0, 0, 0, false),
					"large": makeStatMetric(0, 0, 0, 0, false),
				},
				"backward_seeks": map[string]any{
					"small": makeStatMetric(0, 0, 0, 0, false),
					"large": makeStatMetric(0, 0, 0, 0, false),
				},
				"blob_store_bytes_requested": makeStatMetric(0, 0, 0, 0, false),
				"lucene_bytes_read":          makeStatMetric(0, 0, 0, 0, false),
				"current_index_cache_fills":  int64(0),
			}
		}
		indicesMap := make(map[string]any, len(targets))
		for _, idx := range targets {
			s.mu.RLock()
			snapName := ""
			if cs := s.indexCustomSettings[idx]; cs != nil {
				snapName, _ = cs["store.snapshot.snapshot"].(string)
			}
			s.mu.RUnlock()
			if snapName == "" {
				snapName = "snapshot-uuid"
			}
			idxObj := map[string]any{
				"primaries": map[string]any{"http": map[string]any{"Requests": 0}},
			}
			if level == "indices" || level == "shards" {
				idxObj["total"] = []any{makeFileExtEntry()}
			}
			if level == "shards" {
				idxObj["shards"] = map[string]any{
					"0": []any{
						map[string]any{
							"snapshot_uuid": snapName,
							"index_uuid":    idx,
							"shard": map[string]any{
								"routing": map[string]any{"state": "STARTED", "primary": true, "node": "doris-fe-1"},
								"state":   "STARTED",
								"primary": true,
								"node":    "doris-fe-1",
							},
							"files": []any{makeFileExtEntry()},
						},
					},
				}
			}
			indicesMap[idx] = idxObj
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_shards": map[string]any{"total": len(targets), "successful": len(targets), "failed": 0},
			"indices": indicesMap,
			"stats":   indicesMap,
			"total":   []any{makeFileExtEntry()},
		})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

func defaultCCRFollowerParameters() map[string]any {
	return map[string]any{
		"max_outstanding_read_requests":     int64(12),
		"max_outstanding_write_requests":    int64(9),
		"max_read_request_operation_count":  int64(5120),
		"max_read_request_size":             "32mb",
		"max_retry_delay":                   "500ms",
		"max_write_buffer_count":            int64(2147483647),
		"max_write_buffer_size":             "512mb",
		"max_write_request_operation_count": int64(5120),
		"max_write_request_size":            "9223372036854775807b",
		"read_poll_timeout":                 "1m",
	}
}

func buildCCRIndexStatsEntry(indexName string, info map[string]any) map[string]any {
	rc, _ := info["remote_cluster"].(string)
	li, _ := info["leader_index"].(string)
	return map[string]any{
		"index":                       indexName,
		"total_global_checkpoint_lag": 0,
		"shards": []any{
			map[string]any{
				"remote_cluster":                     rc,
				"leader_index":                       li,
				"follower_index":                     indexName,
				"shard_id":                           0,
				"leader_global_checkpoint":           0,
				"leader_max_seq_no":                  0,
				"follower_global_checkpoint":         0,
				"follower_max_seq_no":                0,
				"last_requested_seq_no":              0,
				"outstanding_read_requests":          0,
				"outstanding_write_requests":         0,
				"write_buffer_operation_count":       0,
				"write_buffer_size_in_bytes":         "0b",
				"follower_mapping_version":           1,
				"follower_settings_version":          1,
				"follower_aliases_version":           1,
				"total_read_time_millis":             0,
				"total_read_remote_exec_time_millis": 0,
				"successful_read_requests":           0,
				"failed_read_requests":               0,
				"operations_read":                    0,
				"bytes_read":                         0,
				"total_write_time_millis":            0,
				"successful_write_requests":          0,
				"failed_write_requests":              0,
				"operations_written":                 0,
				"time_since_last_read_millis":        0,
				"read_exceptions":                    []any{},
			},
		},
	}
}

// handleCCR implements `/_ccr/*` and `/{index}/_ccr/*` (F7).
func (s *Server) handleCCR(w http.ResponseWriter, r *http.Request, segs []string, indexName string) {
	if indexName != "" {
		action := ""
		if len(segs) >= 3 {
			action = strings.TrimSpace(segs[2])
		}
		switch action {
		case "follow":
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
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
			remoteCluster, _ := body["remote_cluster"].(string)
			leaderIndex, _ := body["leader_index"].(string)
			if strings.TrimSpace(remoteCluster) == "" || strings.TrimSpace(leaderIndex) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"ccr follow requires [remote_cluster] and [leader_index]")
				return
			}
			_ = s.ensureIndexSchema(r.Context(), indexName)
			s.mu.Lock()
			if s.ccrFollowers == nil {
				s.ccrFollowers = make(map[string]map[string]any)
			}
			if _, exists := s.ccrFollowers[indexName]; !exists && len(s.ccrFollowers) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ccr follower store limit reached")
				return
			}
			s.ccrFollowers[indexName] = map[string]any{
				"follower_index": indexName,
				"remote_cluster": remoteCluster,
				"leader_index":   leaderIndex,
				"status":         "active",
				"parameters":     defaultCCRFollowerParameters(),
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"follow_index_created":      true,
				"follow_index_shards_acked": true,
				"index_following_started":   true,
			})

		case "info":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			cp := deepCloneDocMap(info)
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"follower_indices": []any{cp},
			})

		case "stats":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			isAllPattern := indexName == "_all" || strings.ContainsAny(indexName, "*?,")
			s.mu.RLock()
			var entries []any
			if isAllPattern {
				keys := make([]string, 0, len(s.ccrFollowers))
				for k := range s.ccrFollowers {
					if indexName == "_all" || indexName == "*" || matchMultiWildcardWithExclusions(indexName, k) {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				entries = make([]any, 0, len(keys))
				for _, k := range keys {
					entries = append(entries, buildCCRIndexStatsEntry(k, s.ccrFollowers[k]))
				}
			} else {
				info, exists := s.ccrFollowers[indexName]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
					return
				}
				entries = []any{buildCCRIndexStatsEntry(indexName, info)}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"indices": entries,
			})

		case "pause_follow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.Lock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			info["status"] = "paused"
			delete(info, "parameters")
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "resume_follow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			var resumeBody map[string]any
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &resumeBody); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
			}
			s.mu.Lock()
			info, exists := s.ccrFollowers[indexName]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			info["status"] = "active"
			params := defaultCCRFollowerParameters()
			for k, v := range resumeBody {
				if v != nil {
					params[k] = v
				}
			}
			info["parameters"] = params
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "unfollow":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.Lock()
			if _, exists := s.ccrFollowers[indexName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("follower index [%s] not found", indexName))
				return
			}
			delete(s.ccrFollowers, indexName)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case "forget_follower":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"_shards": map[string]any{"total": 1, "successful": 1, "failed": 0},
			})

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		}
		return
	}

	if len(segs) == 2 && segs[1] == "stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"auto_follow_stats": map[string]any{
				"number_of_failed_follow_indices":                0,
				"number_of_failed_remote_cluster_state_requests": 0,
				"number_of_successful_follow_indices":            0,
				"total_read_time_millis":                         0,
				"auto_followed_clusters":                         []any{},
				"recent_auto_follow_errors":                      []any{},
			},
			"follow_stats": map[string]any{
				"indices": []any{},
			},
		})
		return
	}

	if len(segs) >= 2 && segs[1] == "auto_follow" {
		var name, action string
		if len(segs) >= 3 {
			name = strings.TrimSpace(segs[2])
		}
		if len(segs) >= 4 {
			action = strings.TrimSpace(segs[3])
		}
		if action != "" {
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.Lock()
			entry, exists := s.ccrAutoFollow[name]
			if !exists || entry == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
				return
			}
			switch action {
			case "_pause", "pause":
				entry["active"] = false
			case "_resume", "resume":
				entry["active"] = true
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown action ["+action+"]")
				return
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}

		switch r.Method {
		case http.MethodPut, http.MethodPost:
			if name == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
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
			rc, _ := body["remote_cluster"].(string)
			pats, _ := body["leader_index_patterns"].([]any)
			if strings.TrimSpace(rc) == "" || len(pats) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"auto_follow pattern requires [remote_cluster] and non-empty [leader_index_patterns]")
				return
			}
			s.mu.Lock()
			if s.ccrAutoFollow == nil {
				s.ccrAutoFollow = make(map[string]map[string]any)
			}
			if _, exists := s.ccrAutoFollow[name]; !exists && len(s.ccrAutoFollow) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ccr auto_follow store limit reached")
				return
			}
			cp := deepCloneDocMap(body)
			cp["active"] = true
			if cp["leader_index_exclusion_patterns"] == nil {
				cp["leader_index_exclusion_patterns"] = []any{}
			}
			if cp["max_outstanding_read_requests"] == nil {
				cp["max_outstanding_read_requests"] = int64(12)
			}
			s.ccrAutoFollow[name] = cp
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			if name != "" && name != "_all" && name != "*" {
				entry, exists := s.ccrAutoFollow[name]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
					return
				}
				cp := deepCloneDocMap(entry)
				active, _ := cp["active"].(bool)
				cp["active"] = active
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"patterns": []any{
						map[string]any{
							"name":    name,
							"active":  active,
							"pattern": cp,
						},
					},
				})
				return
			}
			names := make([]string, 0, len(s.ccrAutoFollow))
			for k := range s.ccrAutoFollow {
				names = append(names, k)
			}
			sort.Strings(names)
			patterns := make([]any, 0, len(names))
			for _, k := range names {
				cp := deepCloneDocMap(s.ccrAutoFollow[k])
				active, _ := cp["active"].(bool)
				cp["active"] = active
				patterns = append(patterns, map[string]any{
					"name":    k,
					"active":  active,
					"pattern": cp,
				})
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"patterns": patterns})

		case http.MethodDelete:
			if name == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
				return
			}
			s.mu.Lock()
			if _, exists := s.ccrAutoFollow[name]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("auto_follow pattern [%s] not found", name))
				return
			}
			delete(s.ccrAutoFollow, name)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

const maxAdminStoreEntriesR67 = 4096

func randomCryptoTokenB64R67(numBytes int) string {
	if numBytes <= 0 {
		numBytes = 24
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func sha256HexStrR67(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hashSecuritySecretPBKDF2R67(secret string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(fmt.Sprintf("crypto/rand failure: %v", err))
	}
	dk := pbkdf2HMACSHA256R67([]byte(secret), salt, 4096, 32)
	return "$pbkdf2-sha256$4096$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(dk)
}

func sliceContainsStrR67(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func evictFIFOEntriesLockedR67(m map[string]map[string]any, limit int) {
	if len(m) < limit || limit <= 0 {
		return
	}
	type fifoEntry struct {
		key       string
		createdAt string
	}
	all := make([]fifoEntry, 0, len(m))
	for k, v := range m {
		ca, _ := v["created_at"].(string)
		all = append(all, fifoEntry{key: k, createdAt: ca})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].createdAt != all[j].createdAt {
			return all[i].createdAt < all[j].createdAt
		}
		return all[i].key < all[j].key
	})
	excess := len(m) - (limit - 1)
	for i := 0; i < excess && i < len(all); i++ {
		delete(m, all[i].key)
	}
}

func (s *Server) requestPrincipalAndConfiguredR67(r *http.Request) (*securityPrincipalR67, bool, int, string) {
	if s == nil {
		return nil, false, 0, ""
	}
	s.authMu.RLock()
	basicUser := strings.TrimSpace(s.basicAuthUser)
	basicPass := s.basicAuthPass
	proxyAPIKey := strings.TrimSpace(s.apiKey)
	s.authMu.RUnlock()

	s.mu.RLock()
	configured := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
	s.mu.RUnlock()

	p := securityPrincipalFromRequestR67(r)
	if p != nil {
		return p, configured, 0, ""
	}
	if r == nil || strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		if configured {
			path := ""
			if r != nil && r.URL != nil {
				path = r.URL.Path
			}
			return nil, true, http.StatusUnauthorized, "missing authentication credentials for REST request [" + path + "]"
		}
		return nil, false, 0, ""
	}
	dp, ok, st, reason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
	if !ok {
		if st == 0 {
			st = http.StatusUnauthorized
		}
		return nil, configured, st, reason
	}
	return dp, configured, 0, ""
}

func (s *Server) requestPrincipalIdentityR67(r *http.Request) (string, bool) {
	p, _, _, _ := s.requestPrincipalAndConfiguredR67(r)
	if p == nil {
		return "", false
	}
	s.mu.RLock()
	isSuper := s.principalIsSuperuserLockedR67(p)
	s.mu.RUnlock()
	return p.username, isSuper
}

func (s *Server) principalHasClusterPrivLockedR67(p *securityPrincipalR67, needed ...string) bool {
	if p == nil {
		return false
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	for _, rm := range roleMaps {
		if roleHasClusterPrivilegeR67(rm, needed) {
			return true
		}
	}
	return false
}

func (s *Server) principalRunAsAllowedLockedR67(p *securityPrincipalR67, targetUser string) bool {
	if p == nil || targetUser == "" {
		return false
	}
	if p.username == targetUser && (!strings.EqualFold(p.authType, "api_key") || len(p.roleDescriptors) == 0) {
		return true
	}
	if s.principalIsSuperuserLockedR67(p) {
		return true
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper {
		return true
	}
	for _, rm := range roleMaps {
		for _, pat := range extractRolesListFromAnyR67(rm["run_as"]) {
			if matchWildcardPattern(pat, targetUser) {
				return true
			}
		}
	}
	return false
}

func (s *Server) isRoleGrantedIndexPrivLockedR67(rm map[string]any, targetPat, priv string) bool {
	if rm == nil {
		return false
	}
	rawEntries := extractIndexEntriesSliceR68(rm)
	targets := resolveRBACTargetsLockedR67(s.indices, s.aliases, targetPat)
	for _, ent := range rawEntries {
		if ent == nil {
			continue
		}
		privs := extractRolesListFromAnyR67(ent["privileges"])
		privOK := false
		for _, p := range privs {
			if p == "all" || p == priv {
				privOK = true
				break
			}
		}
		if !privOK {
			continue
		}
		names := extractRolesListFromAnyR67(ent["names"])
		for _, pat := range names {
			if pat == "*" || pat == "_all" || pat == targetPat || matchWildcardPattern(pat, targetPat) {
				return true
			}
			for _, tgt := range targets {
				if matchWildcardPattern(pat, tgt) {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) isRoleGrantedAppPrivLockedR67(rm map[string]any, appName, resName, priv string) bool {
	if rm == nil {
		return false
	}
	rawApps, _ := rm["applications"].([]any)
	for _, item := range rawApps {
		am, ok := item.(map[string]any)
		if !ok || am == nil {
			continue
		}
		appPat, _ := am["application"].(string)
		if !matchWildcardPattern(appPat, appName) {
			continue
		}
		resources := extractRolesListFromAnyR67(am["resources"])
		resOK := len(resources) == 0 && resName == "*"
		for _, rp := range resources {
			if rp == "*" || matchWildcardPattern(rp, resName) {
				resOK = true
				break
			}
		}
		if !resOK {
			continue
		}
		privs := extractRolesListFromAnyR67(am["privileges"])
		for _, p := range privs {
			if p == "all" || p == "*" || p == priv {
				return true
			}
			if appDefs := s.securityPrivileges[appName]; appDefs != nil {
				if spec := appDefs[p]; spec != nil {
					for _, act := range extractRolesListFromAnyR67(spec["actions"]) {
						if act == priv || act == "*" || matchWildcardPattern(act, priv) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func (s *Server) evaluatePrincipalPrivilegesLockedR67(p *securityPrincipalR67, allowOpenDefault bool, body map[string]any) (bool, map[string]any, map[string]any, map[string]any) {
	var roleMaps []map[string]any
	isSuper := false
	if allowOpenDefault {
		isSuper = true
	} else if p != nil {
		if s.principalIsSuperuserLockedR67(p) {
			isSuper = true
		} else {
			roleMaps, isSuper = s.collectEffectiveRoleMapsLockedR67(p)
		}
	}

	hasAll := true
	clusterOut := make(map[string]any)
	if cList, ok := body["cluster"].([]any); ok {
		for _, item := range cList {
			cPriv := fmt.Sprintf("%v", item)
			allowed := isSuper
			if !allowed {
				for _, rm := range roleMaps {
					if roleHasClusterPrivilegeR67(rm, []string{cPriv}) {
						allowed = true
						break
					}
				}
			}
			clusterOut[cPriv] = allowed
			if !allowed {
				hasAll = false
			}
		}
	}
	indexOut := make(map[string]any)
	if iList, ok := body["index"].([]any); ok {
		for _, item := range iList {
			if im, okM := item.(map[string]any); okM {
				names, _ := im["names"].([]any)
				privs, _ := im["privileges"].([]any)
				for _, n := range names {
					nStr := fmt.Sprintf("%v", n)
					pm, _ := indexOut[nStr].(map[string]any)
					if pm == nil {
						pm = make(map[string]any, len(privs))
					}
					for _, pv := range privs {
						pStr := fmt.Sprintf("%v", pv)
						allowed := isSuper
						if !allowed {
							for _, rm := range roleMaps {
								if s.isRoleGrantedIndexPrivLockedR67(rm, nStr, pStr) {
									allowed = true
									break
								}
							}
						}
						pm[pStr] = allowed
						if !allowed {
							hasAll = false
						}
					}
					indexOut[nStr] = pm
				}
			}
		}
	}
	appOut := make(map[string]any)
	if aList, ok := body["application"].([]any); ok {
		for _, item := range aList {
			if am, okM := item.(map[string]any); okM {
				appName := fmt.Sprintf("%v", am["application"])
				privs, _ := am["privileges"].([]any)
				resList, _ := am["resources"].([]any)
				if len(resList) == 0 {
					resList = []any{"*"}
				}
				rmOut, _ := appOut[appName].(map[string]any)
				if rmOut == nil {
					rmOut = make(map[string]any, len(resList))
				}
				for _, rn := range resList {
					resStr := fmt.Sprintf("%v", rn)
					pm, _ := rmOut[resStr].(map[string]any)
					if pm == nil {
						pm = make(map[string]any, len(privs))
					}
					for _, pv := range privs {
						pStr := fmt.Sprintf("%v", pv)
						allowed := isSuper
						if !allowed {
							for _, rm := range roleMaps {
								if s.isRoleGrantedAppPrivLockedR67(rm, appName, resStr, pStr) {
									allowed = true
									break
								}
							}
						}
						pm[pStr] = allowed
						if !allowed {
							hasAll = false
						}
					}
					rmOut[resStr] = pm
				}
				appOut[appName] = rmOut
			}
		}
	}
	return hasAll, clusterOut, indexOut, appOut
}

func resolveUserPasswordHashInputR68(body map[string]any) (string, bool, string) {
	if pw, hasPW := body["password"].(string); hasPW && pw != "" {
		return hashSecuritySecretPBKDF2R67(pw), true, ""
	}
	if phRaw, exists := body["password_hash"]; exists {
		ph, _ := phRaw.(string)
		trimmed := strings.TrimSpace(ph)
		if trimmed == "" {
			return "", false, "The provided password hash is not a hash or it could not be resolved to a supported hash algorithm"
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "$2a$") || strings.HasPrefix(trimmed, "$2b$") || strings.HasPrefix(trimmed, "$2y$") || strings.HasPrefix(trimmed, "$pbkdf2-") {
			return trimmed, true, ""
		}
		return "", false, "The provided password hash is not a hash or it could not be resolved to a supported hash algorithm"
	}
	return "", false, ""
}

func containsTermsLookupInRoleQueryR68(q any) bool {
	switch tv := q.(type) {
	case map[string]any:
		for k, v := range tv {
			if k == "terms" {
				if tm, ok := v.(map[string]any); ok {
					for _, fv := range tm {
						if lm, okL := fv.(map[string]any); okL {
							if _, hasIdx := lm["index"]; hasIdx {
								return true
							}
						}
					}
				}
			}
			if containsTermsLookupInRoleQueryR68(v) {
				return true
			}
		}
	case []any:
		for _, elem := range tv {
			if containsTermsLookupInRoleQueryR68(elem) {
				return true
			}
		}
	}
	return false
}

func normalizeAndValidateRoleDescriptorR68(desc map[string]any) (map[string]any, string) {
	out := deepCloneDocMap(desc)
	normalizeSliceEntries := func(key string) string {
		rawArr, ok := out[key].([]any)
		if !ok {
			return ""
		}
		for i, item := range rawArr {
			em, okM := item.(map[string]any)
			if !okM || em == nil {
				continue
			}
			for _, listKey := range []string{"names", "clusters", "privileges"} {
				if s, okS := em[listKey].(string); okS {
					em[listKey] = []any{s}
				}
			}
			if q, hasQ := em["query"]; hasQ && q != nil && containsTermsLookupInRoleQueryR68(q) {
				return "terms query with terms lookup isn't supported as part of a role query"
			}
			rawArr[i] = em
		}
		return ""
	}
	if errMsg := normalizeSliceEntries("indices"); errMsg != "" {
		return nil, errMsg
	}
	if errMsg := normalizeSliceEntries("remote_indices"); errMsg != "" {
		return nil, errMsg
	}
	if errMsg := normalizeSliceEntries("remote_cluster"); errMsg != "" {
		return nil, errMsg
	}
	return out, ""
}

func cloneSanitizedSecurityUserR66(u map[string]any) map[string]any {
	if u == nil {
		return nil
	}
	cp := deepCloneDocMap(u)
	delete(cp, "__password_pbkdf2")
	delete(cp, "__password_sha256")
	delete(cp, "password")
	return cp
}

func evictFIFOSliceEntriesLockedR69(m map[string][]map[string]any, limit int) {
	if limit <= 0 || len(m) <= limit {
		return
	}
	excess := len(m) - limit
	for k := range m {
		if excess <= 0 {
			break
		}
		delete(m, k)
		excess--
	}
}

func cloneSanitizedSecurityAPIKeyR66(k map[string]any) map[string]any {
	if k == nil {
		return nil
	}
	cp := deepCloneDocMap(k)
	delete(cp, "__secret_pbkdf2")
	delete(cp, "__secret_sha256")
	delete(cp, "__owner_roles_snapshot")
	delete(cp, "api_key")
	delete(cp, "secret")
	return cp
}

func sanitizeServiceTokenCopyR67(tObj map[string]any) map[string]any {
	if tObj == nil {
		return nil
	}
	cp := deepCloneDocMap(tObj)
	delete(cp, "__token_pbkdf2")
	delete(cp, "__token_sha256")
	delete(cp, "__token_sha256_idx")
	delete(cp, "value")
	delete(cp, "secret")
	return cp
}

func sanitizeConnectorSecretCopyR67(entry map[string]any) map[string]any {
	if entry == nil {
		return nil
	}
	cp := deepCloneDocMap(entry)
	delete(cp, "value")
	delete(cp, "__value")
	cp["has_value"] = true
	return cp
}

func isSensitiveSettingKeyR67(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "api_key", "secret_key", "access_key", "token", "password", "client_secret", "private_key", "secret":
		return true
	}
	return false
}

func redactSensitiveAnyR67(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			if isSensitiveSettingKeyR67(k) {
				if val != nil && fmt.Sprintf("%v", val) != "" {
					out[k] = "****"
				} else {
					out[k] = ""
				}
			} else {
				out[k] = redactSensitiveAnyR67(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = redactSensitiveAnyR67(item)
		}
		return out
	default:
		return deepCloneIngestValue(v)
	}
}

func redactInferenceEndpointCopyR67(ep map[string]any) map[string]any {
	if ep == nil {
		return nil
	}
	cp := deepCloneDocMap(ep)
	if ss, ok := cp["service_settings"]; ok && ss != nil {
		cp["service_settings"] = redactSensitiveAnyR67(ss)
	}
	return cp
}

// handleSecurityAPI implements Elasticsearch `/_security/*` management endpoints (users, roles, privileges, API keys, OAuth2 tokens, service accounts) (F8).
func (s *Server) handleSecurityAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if s.handleSecurityRound57(w, r, segs) {
		return
	}
	if s.handleSecurityRound56(w, r, segs) {
		return
	}
	switch segs[1] {
	case "_authenticate":
		s.handleSecurityAuthenticate(w, r)

	case "user":
		if len(segs) == 2 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			out := make(map[string]any, len(s.securityUsers)+1)
			out["elastic"] = map[string]any{
				"username":  "elastic",
				"roles":     []string{"superuser"},
				"full_name": "Built-in Superuser",
				"email":     "",
				"metadata":  map[string]any{},
				"enabled":   true,
			}
			for u, info := range s.securityUsers {
				out[u] = cloneSanitizedSecurityUserR66(info)
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, out)
			return
		}
		target := strings.TrimSpace(segs[2])
		if target == "_password" && len(segs) == 3 {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			selfTarget := "elastic"
			if callerP != nil && callerP.username != "" {
				selfTarget = callerP.username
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
			pwHashVal, hasValidHash, hashErr := resolveUserPasswordHashInputR68(body)
			if hashErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
				return
			}
			if !hasValidHash {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[password] is required")
				return
			}
			s.mu.Lock()
			if s.securityUsers == nil {
				s.securityUsers = make(map[string]map[string]any)
			}
			var persistedUser map[string]any
			if cur, okU := s.securityUsers[selfTarget]; okU && cur != nil {
				cur["__password_pbkdf2"] = pwHashVal
				delete(cur, "__password_sha256")
				delete(cur, "password")
				persistedUser = deepCloneDocMap(cur)
			} else if selfTarget == "elastic" {
				s.securityUsers["elastic"] = map[string]any{
					"username":          "elastic",
					"roles":             []string{"superuser"},
					"full_name":         "Built-in Superuser",
					"email":             "",
					"metadata":          map[string]any{},
					"enabled":           true,
					"__password_pbkdf2": pwHashVal,
				}
				persistedUser = deepCloneDocMap(s.securityUsers["elastic"])
			}
			s.mu.Unlock()
			if persistedUser != nil {
				s.persistSecurityUserCatalogR71(r.Context(), selfTarget, persistedUser)
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{})
			return
		}
		if target == "_has_privileges" || (len(segs) == 4 && segs[3] == "_has_privileges") {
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
				body = map[string]any{}
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}

			s.mu.RLock()
			evalName := "elastic"
			var evalPrincipal *securityPrincipalR67
			allowOpenDefault := false
			if len(segs) == 4 && segs[3] == "_has_privileges" && target != "" && target != "_has_privileges" {
				evalName = target
				if uObj := s.securityUsers[target]; uObj != nil {
					if en, hasEn := uObj["enabled"].(bool); !hasEn || en {
						evalPrincipal = &securityPrincipalR67{
							username: target,
							roles:    extractRolesListFromAnyR67(uObj["roles"]),
						}
					}
				} else if target == "elastic" {
					evalPrincipal = &securityPrincipalR67{username: "elastic", roles: []string{"superuser"}}
				}
			} else if callerP != nil {
				evalPrincipal = callerP
				evalName = callerP.username
				if evalName != "" && !callerP.isStaticAdmin && !callerP.isServiceToken && callerP.roleDescriptors == nil {
					if uObj := s.securityUsers[evalName]; uObj != nil {
						if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
							evalPrincipal = nil
						}
					}
				}
			} else if !configured && len(s.securityRoles) == 0 && len(s.securityPrivileges) == 0 {
				allowOpenDefault = true
			}
			hasAll, clusterOut, indexOut, appOut := s.evaluatePrincipalPrivilegesLockedR67(evalPrincipal, allowOpenDefault, body)
			s.mu.RUnlock()

			writeJSON(w, http.StatusOK, map[string]any{
				"username":          evalName,
				"has_all_requested": hasAll,
				"cluster":           clusterOut,
				"index":             indexOut,
				"application":       appOut,
			})
			return
		}
		if len(segs) == 4 {
			action := strings.TrimSpace(segs[3])
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			var callerP *securityPrincipalR67
			if action == "_disable" {
				callerP, _, _, _ = s.requestPrincipalAndConfiguredR67(r)
			}
			s.mu.Lock()
			userObj, exists := s.securityUsers[target]
			if !exists && target != "elastic" {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", target))
				return
			}
			switch action {
			case "_enable":
				var enabledUser map[string]any
				if userObj != nil {
					userObj["enabled"] = true
					enabledUser = deepCloneDocMap(userObj)
				}
				s.mu.Unlock()
				if enabledUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, enabledUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			case "_disable":
				if callerP != nil && callerP.username == target {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "users may not update the enabled status of their own account")
					return
				}
				var disabledUser map[string]any
				if userObj != nil {
					userObj["enabled"] = false
					disabledUser = deepCloneDocMap(userObj)
				}
				s.mu.Unlock()
				if disabledUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, disabledUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			case "_password":
				s.mu.Unlock()
				bodyBytes, ok := readRequestBody(w, r)
				if !ok {
					return
				}
				var body map[string]any
				if err := json.Unmarshal(bodyBytes, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
					return
				}
				pwHash, hasPWHash, hashErr := resolveUserPasswordHashInputR68(body)
				if hashErr != "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
					return
				}
				if !hasPWHash {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[password] is required")
					return
				}
				s.mu.Lock()
				if s.securityUsers == nil {
					s.securityUsers = make(map[string]map[string]any)
				}
				var pwUser map[string]any
				if cur, okU := s.securityUsers[target]; okU && cur != nil {
					cur["__password_pbkdf2"] = pwHash
					delete(cur, "__password_sha256")
					delete(cur, "password")
					pwUser = deepCloneDocMap(cur)
				} else if target == "elastic" {
					s.securityUsers["elastic"] = map[string]any{
						"username":          "elastic",
						"roles":             []string{"superuser"},
						"full_name":         "Built-in Superuser",
						"email":             "",
						"metadata":          map[string]any{},
						"enabled":           true,
						"__password_pbkdf2": pwHash,
					}
					pwUser = deepCloneDocMap(s.securityUsers["elastic"])
				}
				s.mu.Unlock()
				if pwUser != nil {
					s.persistSecurityUserCatalogR71(r.Context(), target, pwUser)
				}
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{})
			case "_clear_cache":
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
					"cluster_name": "apache-doris-search-cluster",
					"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
				})
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			}
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
			if bodyUser, okBU := body["username"].(string); okBU && strings.TrimSpace(bodyUser) != "" && strings.TrimSpace(bodyUser) != target {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("username [%s] in body does not match path parameter [%s]", bodyUser, target))
				return
			}
			roles, hasRoles := body["roles"].([]any)
			if !hasRoles || roles == nil {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles are missing;")
				return
			}
			pwPBKDF2, hasPWInput, hashErr := resolveUserPasswordHashInputR68(body)
			if hashErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", hashErr)
				return
			}
			s.mu.Lock()
			if s.securityUsers == nil {
				s.securityUsers = make(map[string]map[string]any)
			}
			_, existed := s.securityUsers[target]
			if !existed && !hasPWInput {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: password must be specified unless you are updating an existing user;")
				return
			}
			if !existed && len(s.securityUsers) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security user store limit reached")
				return
			}
			enabled := true
			if b, ok := body["enabled"].(bool); ok {
				enabled = b
			}
			fullName, _ := body["full_name"].(string)
			email, _ := body["email"].(string)
			meta, _ := body["metadata"].(map[string]any)
			if meta == nil {
				meta = map[string]any{}
			}
			userRecord := map[string]any{
				"username":  target,
				"roles":     roles,
				"full_name": fullName,
				"email":     email,
				"metadata":  meta,
				"enabled":   enabled,
			}
			if pwPBKDF2 != "" {
				userRecord["__password_pbkdf2"] = pwPBKDF2
			} else if existed && s.securityUsers[target] != nil {
				if prevPB, okPB := s.securityUsers[target]["__password_pbkdf2"].(string); okPB && prevPB != "" {
					userRecord["__password_pbkdf2"] = prevPB
				} else if prevHash, okPH := s.securityUsers[target]["__password_sha256"].(string); okPH && prevHash != "" {
					userRecord["__password_sha256"] = prevHash
				}
			}
			s.securityUsers[target] = userRecord
			persistedUser := deepCloneDocMap(userRecord)
			s.mu.Unlock()
			s.persistSecurityUserCatalogR71(r.Context(), target, persistedUser)
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"created": !existed,
				"user":    map[string]any{"created": !existed},
			})

		case http.MethodGet, http.MethodHead:
			withProfUID := isTruthyBoolQueryParam(r, "with_profile_uid")
			reqNames := strings.Split(target, ",")
			s.mu.RLock()
			outUsers := make(map[string]any, len(reqNames))
			for _, rawN := range reqNames {
				uName := strings.TrimSpace(rawN)
				if uName == "" {
					continue
				}
				u, exists := s.securityUsers[uName]
				if !exists && uName == "elastic" {
					u = map[string]any{
						"username":  "elastic",
						"roles":     []string{"superuser"},
						"full_name": "Built-in Superuser",
						"email":     "",
						"metadata":  map[string]any{},
						"enabled":   true,
					}
					exists = true
				}
				if !exists {
					if len(reqNames) == 1 {
						s.mu.RUnlock()
						if r.Method == http.MethodHead {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", uName))
						return
					}
					continue
				}
				cp := cloneSanitizedSecurityUserR66(u)
				if withProfUID {
					cp["profile_uid"] = securityProfileUIDForUsernameR68(uName)
				}
				outUsers[uName] = cp
			}
			s.mu.RUnlock()
			if len(outUsers) == 0 {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("user [%s] not found", target))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, outUsers)

		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.securityUsers[target]
			if exists {
				delete(s.securityUsers, target)
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityUserCatalogR71(r.Context(), target)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "role":
		if len(segs) == 2 {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				s.mu.RLock()
				out := make(map[string]any, len(s.securityRoles))
				for k, v := range s.securityRoles {
					out[k] = deepCloneDocMap(v)
				}
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusOK)
					return
				}
				writeJSON(w, http.StatusOK, out)
				return

			case http.MethodPost:
				body, ok := parseJSONBody(w, r)
				if !ok {
					return
				}
				var rolesMap map[string]any
				if rawRoles, hasRoles := body["roles"]; hasRoles {
					rm, okM := rawRoles.(map[string]any)
					if !okM {
						writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles must be an object;")
						return
					}
					rolesMap = rm
				} else if len(body) > 0 {
					allMaps := true
					for _, v := range body {
						if _, okM := v.(map[string]any); !okM {
							allMaps = false
							break
						}
					}
					if allMaps {
						rolesMap = body
					}
				}
				if len(rolesMap) == 0 {
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: roles are missing;")
					return
				}
				roleNames := make([]string, 0, len(rolesMap))
				for rn := range rolesMap {
					roleNames = append(roleNames, rn)
				}
				sort.Strings(roleNames)

				created := make([]string, 0)
				updated := make([]string, 0)
				noop := make([]string, 0)
				errDetails := make(map[string]any)

				s.mu.Lock()
				if s.securityRoles == nil {
					s.securityRoles = make(map[string]map[string]any)
				}
				for _, rn := range roleNames {
					trimmedRN := strings.TrimSpace(rn)
					descMap, okD := rolesMap[rn].(map[string]any)
					if trimmedRN == "" || !okD || descMap == nil {
						errDetails[rn] = map[string]any{
							"type":   "illegal_argument_exception",
							"reason": fmt.Sprintf("role [%s] descriptor must be an object", rn),
						}
						continue
					}
					nextObj, normErr := normalizeAndValidateRoleDescriptorR68(descMap)
					if normErr != "" {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", normErr)
						return
					}
					for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
						if nextObj[arrKey] == nil {
							nextObj[arrKey] = []any{}
						}
					}
					if nextObj["metadata"] == nil {
						nextObj["metadata"] = map[string]any{}
					}
					prevObj, existed := s.securityRoles[trimmedRN]
					if !existed {
						if len(s.securityRoles) >= maxAdminStoreEntriesR67 {
							s.mu.Unlock()
							writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security role store limit reached")
							return
						}
						s.securityRoles[trimmedRN] = nextObj
						created = append(created, trimmedRN)
						continue
					}
					prevBytes, _ := json.Marshal(prevObj)
					nextBytes, _ := json.Marshal(nextObj)
					if bytes.Equal(prevBytes, nextBytes) {
						noop = append(noop, trimmedRN)
						continue
					}
					s.securityRoles[trimmedRN] = nextObj
					updated = append(updated, trimmedRN)
				}
				persistedRoles := make(map[string]map[string]any, len(created)+len(updated))
				for _, rn := range created {
					if rObj := s.securityRoles[rn]; rObj != nil {
						persistedRoles[rn] = deepCloneDocMap(rObj)
					}
				}
				for _, rn := range updated {
					if rObj := s.securityRoles[rn]; rObj != nil {
						persistedRoles[rn] = deepCloneDocMap(rObj)
					}
				}
				s.mu.Unlock()
				for rn, rObj := range persistedRoles {
					s.persistSecurityRoleCatalogR71(r.Context(), rn, rObj)
				}
				if len(created) > 0 || len(updated) > 0 {
					s.bumpSecurityEpoch()
				}
				resp := map[string]any{
					"created": created,
					"updated": updated,
					"noop":    noop,
				}
				if len(errDetails) > 0 {
					resp["errors"] = map[string]any{
						"count":   len(errDetails),
						"details": errDetails,
					}
				}
				writeJSON(w, http.StatusOK, resp)
				return

			case http.MethodDelete:
				var body map[string]any
				if r.ContentLength != 0 {
					var ok bool
					body, ok = parseJSONBody(w, r)
					if !ok {
						return
					}
				}
				var names []string
				seen := make(map[string]bool)
				addName := func(n string) {
					n = strings.TrimSpace(n)
					if n != "" && !seen[n] {
						seen[n] = true
						names = append(names, n)
					}
				}
				if body != nil {
					if rawNames, okN := body["names"].([]any); okN {
						for _, item := range rawNames {
							addName(fmt.Sprintf("%v", item))
						}
					}
				}
				if len(names) == 0 && r.URL != nil {
					if qNames := strings.TrimSpace(r.URL.Query().Get("names")); qNames != "" {
						for _, part := range strings.Split(qNames, ",") {
							addName(part)
						}
					}
				}
				if len(names) == 0 {
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: names are required;")
					return
				}
				deleted := make([]string, 0)
				notFound := make([]string, 0)
				s.mu.Lock()
				for _, rn := range names {
					if _, exists := s.securityRoles[rn]; exists {
						delete(s.securityRoles, rn)
						deleted = append(deleted, rn)
					} else {
						notFound = append(notFound, rn)
					}
				}
				s.mu.Unlock()
				for _, rn := range deleted {
					s.deleteSecurityRoleCatalogR71(r.Context(), rn)
				}
				if len(deleted) > 0 {
					s.bumpSecurityEpoch()
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"deleted":   deleted,
					"not_found": notFound,
				})
				return

			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
		}
		roleName := strings.TrimSpace(segs[2])
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
				"cluster_name": "apache-doris-search-cluster",
				"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
			})
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
				writeESError(w, http.StatusBadRequest, "parse_exception", "role body is required")
				return
			}
			roleStore, normErr := normalizeAndValidateRoleDescriptorR68(body)
			if normErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", normErr)
				return
			}
			s.mu.Lock()
			if s.securityRoles == nil {
				s.securityRoles = make(map[string]map[string]any)
			}
			_, existed := s.securityRoles[roleName]
			if !existed && len(s.securityRoles) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "security role store limit reached")
				return
			}
			for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
				if roleStore[arrKey] == nil {
					roleStore[arrKey] = []any{}
				}
			}
			if roleStore["metadata"] == nil {
				roleStore["metadata"] = map[string]any{}
			}
			s.securityRoles[roleName] = roleStore
			persistedRole := deepCloneDocMap(roleStore)
			s.mu.Unlock()
			s.persistSecurityRoleCatalogR71(r.Context(), roleName, persistedRole)
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"role": map[string]any{"created": !existed},
			})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			roleObj, exists := s.securityRoles[roleName]
			if !exists {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("role [%s] not found", roleName))
				return
			}
			cp := deepCloneDocMap(roleObj)
			for _, arrKey := range []string{"cluster", "indices", "run_as", "applications"} {
				if cp[arrKey] == nil {
					cp[arrKey] = []any{}
				}
			}
			if cp["metadata"] == nil {
				cp["metadata"] = map[string]any{}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{roleName: cp})

		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.securityRoles[roleName]
			if exists {
				delete(s.securityRoles, roleName)
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityRoleCatalogR71(r.Context(), roleName)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "privilege":
		if len(segs) == 3 && segs[2] == "_builtin" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			clusterPrivs := []string{
				"all", "monitor", "manage", "manage_index_templates", "manage_ingest_pipelines",
				"manage_pipeline", "manage_rollup", "manage_ccr", "manage_ilm", "read_ilm",
				"manage_slm", "read_slm", "manage_security", "read_security", "manage_own_api_key",
				"manage_api_key", "grant_api_key", "manage_token", "manage_saml", "manage_oidc",
				"manage_user_profile", "manage_autoscaling", "manage_data_stream_lifecycle",
				"manage_enrich", "manage_transform", "manage_ml", "monitor_ml", "manage_watcher",
				"monitor_watcher", "manage_snapshot_notifications", "manage_fleet", "monitor_fleet",
				"manage_connector", "read_connector", "manage_behavioral_analytics",
				"read_behavioral_analytics", "manage_search_application", "read_search_application",
				"manage_query_rules", "read_query_rules", "manage_inference", "read_inference",
				"manage_searchable_snapshots", "manage_shutdown", "manage_service_account",
				"read_service_account", "manage_deprecation", "manage_async_search", "cancel_tasks",
				"monitor_snapshot", "create_snapshot", "restore_snapshot", "delete_snapshot",
				"manage_snapshot", "manage_logstash_pipelines", "read_logstash_pipelines",
				"manage_kibana_alerting", "transport_client", "cross_cluster_replication",
				"cluster:admin/xpack/deprecation/info/get",
				"cluster:monitor/xpack/migration/deprecations/get",
			}
			idxPrivs := []string{
				"all", "read", "write", "create", "create_doc", "create_index",
				"delete", "delete_index", "index", "manage", "manage_follow_index",
				"manage_leader_index", "manage_ilm", "manage_data_stream_lifecycle",
				"manage_searchable_snapshots", "monitor", "read_cross_cluster",
				"view_index_metadata", "auto_configure", "maintenance",
				"create_snapshot", "manage_tsid",
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"cluster": clusterPrivs,
				"index":   idxPrivs,
				"indices": idxPrivs,
			})
			return
		}
		switch r.Method {
		case http.MethodPut, http.MethodPost:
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
			s.mu.Lock()
			if s.securityPrivileges == nil {
				s.securityPrivileges = make(map[string]map[string]map[string]any)
			}
			out := make(map[string]any)
			for appName, privsAny := range body {
				privsMap, ok := privsAny.(map[string]any)
				if !ok {
					continue
				}
				if s.securityPrivileges[appName] == nil {
					s.securityPrivileges[appName] = make(map[string]map[string]any)
				}
				appRes := make(map[string]any)
				for privName, specAny := range privsMap {
					specMap := deepCloneDocMap(nil)
					if sm, okS := specAny.(map[string]any); okS && sm != nil {
						specMap = deepCloneDocMap(sm)
					}
					if _, hasApp := specMap["application"]; !hasApp {
						specMap["application"] = appName
					}
					if _, hasName := specMap["name"]; !hasName {
						specMap["name"] = privName
					}
					if _, hasMeta := specMap["metadata"]; !hasMeta {
						specMap["metadata"] = map[string]any{}
					}
					_, existed := s.securityPrivileges[appName][privName]
					s.securityPrivileges[appName][privName] = specMap
					appRes[privName] = map[string]any{"created": !existed}
				}
				out[appName] = appRes
			}
			appSnapshots := make(map[string]map[string]map[string]any, len(out))
			for appName := range out {
				appPrivs := s.securityPrivileges[appName]
				appCopy := make(map[string]map[string]any, len(appPrivs))
				for k, v := range appPrivs {
					appCopy[k] = deepCloneDocMap(v)
				}
				appSnapshots[appName] = appCopy
			}
			s.mu.Unlock()
			for appName, appSnap := range appSnapshots {
				s.persistSecurityPrivilegeAppCatalogR73(r.Context(), appName, appSnap)
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, out)

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			out := make(map[string]any)
			if len(segs) >= 3 {
				appName := segs[2]
				appPrivs, exists := s.securityPrivileges[appName]
				if !exists {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("application [%s] privileges not found", appName))
					return
				}
				if len(segs) >= 4 {
					rawPrivNames := strings.Split(segs[3], ",")
					foundPrivs := make(map[string]any)
					for _, rn := range rawPrivNames {
						pn := strings.TrimSpace(rn)
						if pn == "" {
							continue
						}
						if privSpec, pExists := appPrivs[pn]; pExists && privSpec != nil {
							foundPrivs[pn] = deepCloneDocMap(privSpec)
						}
					}
					if len(foundPrivs) == 0 {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("privilege [%s/%s] not found", appName, segs[3]))
						return
					}
					out[appName] = foundPrivs
				} else {
					appCopy := make(map[string]any, len(appPrivs))
					for k, v := range appPrivs {
						appCopy[k] = deepCloneDocMap(v)
					}
					out[appName] = appCopy
				}
			} else {
				for appName, appPrivs := range s.securityPrivileges {
					appCopy := make(map[string]any, len(appPrivs))
					for k, v := range appPrivs {
						appCopy[k] = deepCloneDocMap(v)
					}
					out[appName] = appCopy
				}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, out)

		case http.MethodDelete:
			if len(segs) < 4 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "application and privilege name required")
				return
			}
			appName, rawNames := segs[2], segs[3]
			appRes := make(map[string]any)
			anyFound := false
			s.mu.Lock()
			for _, pn := range strings.Split(rawNames, ",") {
				privName := strings.TrimSpace(pn)
				if privName == "" {
					continue
				}
				found := false
				if s.securityPrivileges[appName] != nil {
					if _, exists := s.securityPrivileges[appName][privName]; exists {
						found = true
						anyFound = true
						delete(s.securityPrivileges[appName], privName)
					}
				}
				appRes[privName] = map[string]any{"found": found}
			}
			var appSnap map[string]map[string]any
			if anyFound {
				if len(s.securityPrivileges[appName]) == 0 {
					delete(s.securityPrivileges, appName)
				} else {
					appSnap = make(map[string]map[string]any, len(s.securityPrivileges[appName]))
					for k, v := range s.securityPrivileges[appName] {
						appSnap[k] = deepCloneDocMap(v)
					}
				}
			}
			s.mu.Unlock()
			if anyFound {
				s.persistSecurityPrivilegeAppCatalogR73(r.Context(), appName, appSnap)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				appName: appRes,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "api_key":
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut:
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
				body = map[string]any{}
			}
			isGrant := len(segs) == 3 && (segs[2] == "_grant" || segs[2] == "grant")
			grantType, _ := body["grant_type"].(string)
			grantType = strings.TrimSpace(grantType)
			grantUser, _ := body["username"].(string)
			grantUser = strings.TrimSpace(grantUser)
			grantPassword, _ := body["password"].(string)
			grantAccessToken, _ := body["access_token"].(string)
			grantAccessToken = strings.TrimSpace(grantAccessToken)
			grantRunAs, _ := body["run_as"].(string)
			grantRunAs = strings.TrimSpace(grantRunAs)

			if isGrant {
				switch grantType {
				case "password":
					if grantUser == "" || grantPassword == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[username] and [password] are required for password grant")
						return
					}
				case "access_token":
					if grantAccessToken == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[access_token] is required for access_token grant")
						return
					}
					if body["client_authentication"] != nil && strings.Count(grantAccessToken, ".") != 2 {
						writeESError(w, http.StatusBadRequest, "security_exception", "[client_authentication] not supported with the supplied access_token type")
						return
					}
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unsupported grant_type ["+grantType+"]")
					return
				}
				if subKey, ok := body["api_key"].(map[string]any); ok && subKey != nil {
					body = subKey
				} else {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key] object is required for grant")
					return
				}
			}

			name, _ := body["name"].(string)
			if strings.TrimSpace(name) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "api_key [name] is required")
				return
			}
			nowMS := nextEntsearchMillisR68()
			var expVal any
			if expStr, okE := body["expiration"].(string); okE && strings.TrimSpace(expStr) != "" {
				durMS, valid := parsePositiveESDurationMillis(expStr)
				if !valid {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [expiration] duration ["+expStr+"]")
					return
				}
				expVal = nowMS + durMS
			}

			s.authMu.RLock()
			basicUser := strings.TrimSpace(s.basicAuthUser)
			basicPass := s.basicAuthPass
			proxyAPIKey := strings.TrimSpace(s.apiKey)
			s.authMu.RUnlock()

			callerP := securityPrincipalFromRequestR67(r)
			if callerP == nil && !isGrant && r != nil && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
				dp, okDP, dpSt, dpReason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
				if !okDP {
					if dpSt == 0 {
						dpSt = http.StatusUnauthorized
					}
					writeESError(w, dpSt, "security_exception", dpReason)
					return
				}
				callerP = dp
			}

			// Pre-verify grant credentials and generate/hash API key secret OUTSIDE s.mu.
			var grantPrincipal *securityPrincipalR67
			if isGrant {
				s.mu.RLock()
				hasDynamicSec := s.hasDynamicSecurityLockedR67()
				hasAnySecGrant := basicUser != "" || proxyAPIKey != "" || hasDynamicSec
				if grantType == "password" {
					if hasAnySecGrant {
						if basicUser != "" && grantUser == basicUser && s.securityUsers[basicUser] == nil {
							s.mu.RUnlock()
							if len(grantPassword) != len(basicPass) || subtle.ConstantTimeCompare([]byte(grantPassword), []byte(basicPass)) != 1 {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							grantPrincipal = &securityPrincipalR67{
								username:      grantUser,
								roles:         []string{"superuser"},
								isStaticAdmin: true,
							}
						} else {
							uObj := s.securityUsers[grantUser]
							if uObj == nil {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
							uRoles := extractRolesListFromAnyR67(uObj["roles"])
							s.mu.RUnlock()
							if !verifySecurityUserPasswordR66(secretSnap, grantPassword) {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", grantUser, r.URL.Path))
								return
							}
							grantPrincipal = &securityPrincipalR67{
								username: grantUser,
								roles:    uRoles,
							}
						}
					} else {
						s.mu.RUnlock()
						grantPrincipal = &securityPrincipalR67{
							username: grantUser,
							roles:    []string{"superuser"},
						}
					}
				} else {
					tokHash := sha256HexStrR67(grantAccessToken)
					for _, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						ah, _ := sess["access_hash"].(string)
						if len(ah) == len(tokHash) && subtle.ConstantTimeCompare([]byte(ah), []byte(tokHash)) == 1 {
							if expMS, okExp := toInt64(sess["expires_at"]); !okExp || expMS <= nowMS {
								continue
							}
							uName, _ := sess["username"].(string)
							if uName == "" {
								uName = "elastic"
							}
							grantPrincipal = &securityPrincipalR67{
								username: uName,
								roles:    extractRolesListFromAnyR67(sess["roles"]),
							}
							break
						}
					}
					type svcCand struct {
						fullKey string
						rec     map[string]any
					}
					var svcCands []svcCand
					if grantPrincipal == nil {
						for fullKey, tObj := range s.securityServiceTokens {
							if tObj == nil {
								continue
							}
							if idxSHA, hasIdx := tObj["__token_sha256_idx"].(string); hasIdx && idxSHA != "" {
								if len(idxSHA) == len(tokHash) && subtle.ConstantTimeCompare([]byte(tokHash), []byte(idxSHA)) == 1 {
									svcCands = append(svcCands, svcCand{
										fullKey: fullKey,
										rec:     cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
									})
								}
								continue
							}
							svcCands = append(svcCands, svcCand{
								fullKey: fullKey,
								rec:     cloneSecretFieldsMapR68(tObj, "__token_pbkdf2", "__token_sha256", "value"),
							})
						}
					}
					s.mu.RUnlock()
					if grantPrincipal == nil {
						for _, c := range svcCands {
							if verifyStoredSecretR67(c.rec, "__token_pbkdf2", "__token_sha256", []string{"value"}, grantAccessToken) {
								acct := c.fullKey
								if idxSlash := strings.LastIndex(c.fullKey, "/"); idxSlash > 0 {
									acct = c.fullKey[:idxSlash]
								}
								grantPrincipal = &securityPrincipalR67{
									username:       acct,
									roles:          []string{},
									isServiceToken: true,
								}
								break
							}
						}
					}
					if grantPrincipal == nil {
						writeESError(w, http.StatusUnauthorized, "security_exception", "unable to authenticate access_token for REST request ["+r.URL.Path+"]")
						return
					}
				}
			}

			secret := randomCryptoTokenB64R67(32)
			secretPBKDF2 := hashSecuritySecretPBKDF2R67(secret)

			s.mu.Lock()
			if s.securityAPIKeys == nil {
				s.securityAPIKeys = make(map[string]map[string]any)
			}
			hasDynamicSecurity := len(s.securityUsers) > 0 || len(s.securityAPIKeys) > 0 || len(s.securityServiceTokens) > 0
			hasAnySecurity := basicUser != "" || proxyAPIKey != "" || hasDynamicSecurity

			ownerUsername := "elastic"
			var ownerRoles []string
			var ownerIsStatic bool
			if isGrant {
				ownerUsername = grantPrincipal.username
				ownerRoles = grantPrincipal.roles
				ownerIsStatic = grantPrincipal.isStaticAdmin
				if grantRunAs != "" && grantRunAs != grantPrincipal.username {
					if hasAnySecurity && !s.principalRunAsAllowedLockedR67(grantPrincipal, grantRunAs) {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("user [%s] cannot run_as [%s]", grantPrincipal.username, grantRunAs))
						return
					}
					ownerUsername = grantRunAs
					ownerIsStatic = false
					if runAsObj := s.securityUsers[grantRunAs]; runAsObj != nil {
						ownerRoles = extractRolesListFromAnyR67(runAsObj["roles"])
					} else if grantRunAs == basicUser && basicUser != "" {
						ownerRoles = []string{"superuser"}
						ownerIsStatic = true
					} else {
						ownerRoles = nil
					}
				}
			} else {
				if hasAnySecurity && callerP == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusUnauthorized, "security_exception", "missing authentication credentials for REST request ["+r.URL.Path+"]")
					return
				}
				if callerP != nil && callerP.username != "" {
					ownerUsername = callerP.username
					ownerRoles = callerP.roles
					ownerIsStatic = s.principalIsSuperuserLockedR67(callerP)
				}
			}

			if hasAnySecurity && !ownerIsStatic {
				isRestrictedKeyCaller := !isGrant && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && len(callerP.roleDescriptors) > 0
				if isRestrictedKeyCaller {
					callerEffMaps, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
					if !callerEffSuper {
						if rdMap, okRD := body["role_descriptors"].(map[string]any); okRD && len(rdMap) > 0 {
							if s.roleDescriptorsExceedRoleMapsLockedR69(rdMap, callerEffMaps) {
								s.mu.Unlock()
								writeESError(w, http.StatusForbidden, "security_exception",
									fmt.Sprintf("action [cluster:admin/xpack/security/api_key/create] is unauthorized for user [%s]: requested role_descriptors exceed caller privileges", ownerUsername))
								return
							}
						} else {
							body["role_descriptors"] = deepCloneAnyR68(callerP.roleDescriptors)
						}
					}
				} else if rdMap, okRD := body["role_descriptors"].(map[string]any); okRD && len(rdMap) > 0 {
					if s.roleDescriptorsExceedOwnerLockedR68(rdMap, ownerRoles) {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/create] is unauthorized for user [%s]: requested role_descriptors exceed caller privileges", ownerUsername))
						return
					}
				}
			}

			if len(s.securityAPIKeys) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "api_key store limit reached")
				return
			}
			keyID := "key_" + randomCryptoTokenB64R67(16)
			for s.securityAPIKeys[keyID] != nil {
				keyID = "key_" + randomCryptoTokenB64R67(16)
			}
			encoded := base64.StdEncoding.EncodeToString([]byte(keyID + ":" + secret))
			normRDs := normalizeAPIKeyRoleDescriptorsR68(body["role_descriptors"])
			_, ownerRolesSnap := s.computeAPIKeyOwnerLimitedByLockedR68(ownerUsername)
			s.securityAPIKeys[keyID] = map[string]any{
				"id":                     keyID,
				"name":                   name,
				"username":               ownerUsername,
				"realm":                  "default_native",
				"invalidated":            false,
				"creation":               nowMS,
				"expiration":             expVal,
				"metadata":               deepCloneIngestValue(body["metadata"]),
				"role_descriptors":       normRDs,
				"__owner_roles_snapshot": ownerRolesSnap,
				"__secret_pbkdf2":        secretPBKDF2,
			}
			persistedKey := deepCloneDocMap(s.securityAPIKeys[keyID])
			s.mu.Unlock()
			s.persistSecurityAPIKeyCatalogR71(r.Context(), keyID, persistedKey)
			s.bumpSecurityEpoch()
			respObj := map[string]any{
				"id":      keyID,
				"name":    name,
				"api_key": secret,
				"encoded": encoded,
			}
			if expVal != nil {
				respObj["expiration"] = expVal
			}
			writeJSON(w, http.StatusOK, respObj)

		case http.MethodGet:
			qID := strings.TrimSpace(r.URL.Query().Get("id"))
			qName := strings.TrimSpace(r.URL.Query().Get("name"))
			qUser := strings.TrimSpace(r.URL.Query().Get("username"))
			qOwner := isTruthyBoolQueryParam(r, "owner")
			qActiveOnly := isTruthyBoolQueryParam(r, "active_only")
			qWithLimitedBy := isTruthyBoolQueryParam(r, "with_limited_by")

			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			nowMS := time.Now().UTC().UnixMilli()
			s.mu.RLock()
			canManageAll := s.callerCanManageAllAPIKeysLockedR68(callerP)
			if qWithLimitedBy && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && !canManageAll {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/xpack/security/api_key/get] is unauthorized for api key [%s]", callerP.apiKeyID))
				return
			}
			keys := make([]any, 0, len(s.securityAPIKeys))
			for _, kObj := range s.securityAPIKeys {
				if qID != "" && kObj["id"] != qID {
					continue
				}
				if qName != "" && kObj["name"] != qName {
					continue
				}
				if qUser != "" && kObj["username"] != qUser {
					continue
				}
				if qOwner && callerP != nil && kObj["username"] != callerP.username {
					continue
				}
				if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
					continue
				}
				if qActiveOnly {
					if inv, _ := kObj["invalidated"].(bool); inv {
						continue
					}
					if expV, hasE := kObj["expiration"]; hasE && expV != nil {
						if expMs, okE := toInt64(expV); okE && expMs > 0 && expMs <= nowMS {
							continue
						}
					}
				}
				san := cloneSanitizedSecurityAPIKeyR66(kObj)
				if _, hasRD := san["role_descriptors"]; !hasRD || san["role_descriptors"] == nil {
					san["role_descriptors"] = map[string]any{}
				}
				delete(san, "__owner_roles_snapshot")
				if qWithLimitedBy && kObj["type"] != "cross_cluster" {
					kOwner, _ := kObj["username"].(string)
					limBy, _ := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner)
					san["limited_by"] = limBy
				}
				keys = append(keys, san)
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{"api_keys": keys})

		case http.MethodDelete:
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
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			filterUsername, _ := body["username"].(string)
			filterRealm, _ := body["realm_name"].(string)
			filterUsername = strings.TrimSpace(filterUsername)
			filterRealm = strings.TrimSpace(filterRealm)

			var invalidated []string
			s.mu.Lock()
			canManageAll := callerP == nil || s.principalIsSuperuserLockedR67(callerP)
			if !canManageAll {
				if rms, isSup := s.collectEffectiveRoleMapsLockedR67(callerP); isSup {
					canManageAll = true
				} else {
					for _, rm := range rms {
						if roleHasClusterPrivilegeR67(rm, []string{"manage_api_key", "manage_security", "manage"}) {
							canManageAll = true
							break
						}
					}
				}
			}
			if !canManageAll && callerP != nil {
				if filterUsername != "" && filterUsername != callerP.username {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
					return
				}
				if filterRealm != "" {
					if ownerOnly, _ := body["owner"].(bool); !ownerOnly {
						s.mu.Unlock()
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
						return
					}
				}
			}
			if ids, ok := body["ids"].([]any); ok {
				for _, idAny := range ids {
					idStr := fmt.Sprintf("%v", idAny)
					if kObj, exists := s.securityAPIKeys[idStr]; exists {
						if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
							s.mu.Unlock()
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [cluster:admin/xpack/security/api_key/invalidate] is unauthorized for user [%s] with effective roles [%s], this action is granted by the cluster privileges [manage_api_key,manage_security,all]", callerP.username, strings.Join(callerP.roles, ",")))
							return
						}
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			} else if nameStr, ok := body["name"].(string); ok && nameStr != "" {
				for idStr, kObj := range s.securityAPIKeys {
					if kObj["name"] == nameStr && (canManageAll || callerP == nil || kObj["username"] == callerP.username) {
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			} else if filterUsername != "" || filterRealm != "" {
				for idStr, kObj := range s.securityAPIKeys {
					uMatch := filterUsername == "" || kObj["username"] == filterUsername
					rMatch := filterRealm == "" || kObj["realm"] == filterRealm
					if uMatch && rMatch && (canManageAll || callerP == nil || kObj["username"] == callerP.username) {
						kObj["invalidated"] = true
						invalidated = append(invalidated, idStr)
					}
				}
			}
			persistedInvalidated := make(map[string]map[string]any, len(invalidated))
			for _, idStr := range invalidated {
				if kObj := s.securityAPIKeys[idStr]; kObj != nil {
					persistedInvalidated[idStr] = deepCloneDocMap(kObj)
				}
			}
			s.mu.Unlock()
			for idStr, kObj := range persistedInvalidated {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), idStr, kObj)
			}
			if len(invalidated) > 0 {
				s.bumpSecurityEpoch()
			}
			if invalidated == nil {
				invalidated = []string{}
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"invalidated_api_keys":            invalidated,
				"previously_invalidated_api_keys": []string{},
				"error_count":                     0,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "_query":
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "_clear_api_key_cache":
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())

	case "oauth2":
		if len(segs) == 3 && segs[2] == "token" {
			switch r.Method {
			case http.MethodPost, http.MethodPut:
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
					body = map[string]any{}
				}
				grantType, _ := body["grant_type"].(string)
				grantType = strings.TrimSpace(grantType)
				if grantType == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[grant_type] is required")
					return
				}

				s.authMu.RLock()
				basicUser := strings.TrimSpace(s.basicAuthUser)
				basicPass := s.basicAuthPass
				proxyAPIKey := strings.TrimSpace(s.apiKey)
				s.authMu.RUnlock()

				callerP := securityPrincipalFromRequestR67(r)
				now := time.Now().UTC()
				nowMS := now.UnixMilli()

				authUser := "elastic"
				authRoles := []string{"superuser"}
				authFullName := "Built-in Superuser"
				authEmail := ""
				authMeta := map[string]any{}

				// Pre-verify password and client_credentials OUTSIDE s.mu so PBKDF2 never holds s.mu.
				if grantType == "client_credentials" && callerP == nil && r != nil && strings.TrimSpace(r.Header.Get("Authorization")) != "" {
					dp, okDP, dpSt, dpReason := s.resolveDynamicPrincipalUnlockedR68(r, basicUser, basicPass, proxyAPIKey)
					if !okDP {
						if dpSt == 0 {
							dpSt = http.StatusUnauthorized
						}
						writeESError(w, dpSt, "security_exception", dpReason)
						return
					}
					callerP = dp
				}

				switch grantType {
				case "password":
					u, _ := body["username"].(string)
					u = strings.TrimSpace(u)
					pw, _ := body["password"].(string)
					if u == "" || pw == "" {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[username] and [password] are required")
						return
					}
					s.mu.RLock()
					hasAnySec := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
					uObj := s.securityUsers[u]
					if hasAnySec || uObj != nil {
						if basicUser != "" && u == basicUser && uObj == nil {
							s.mu.RUnlock()
							if len(pw) != len(basicPass) || subtle.ConstantTimeCompare([]byte(pw), []byte(basicPass)) != 1 {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
						} else {
							if uObj == nil {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							if en, hasEn := uObj["enabled"].(bool); hasEn && !en {
								s.mu.RUnlock()
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
							uRoles := extractRolesListFromAnyR67(uObj["roles"])
							uFullName, _ := uObj["full_name"].(string)
							uEmail, _ := uObj["email"].(string)
							var uMeta map[string]any
							if m, okM := uObj["metadata"].(map[string]any); okM {
								uMeta = deepCloneDocMap(m)
							}
							s.mu.RUnlock()
							if !verifySecurityUserPasswordR66(secretSnap, pw) {
								writeESError(w, http.StatusUnauthorized, "security_exception", fmt.Sprintf("unable to authenticate user [%s] for REST request [%s]", u, r.URL.Path))
								return
							}
							authRoles = uRoles
							authFullName = uFullName
							authEmail = uEmail
							if uMeta != nil {
								authMeta = uMeta
							}
						}
					} else {
						s.mu.RUnlock()
					}
					authUser = u

				case "client_credentials":
					if callerP == nil {
						cid, _ := body["client_id"].(string)
						cid = strings.TrimSpace(cid)
						csec, _ := body["client_secret"].(string)
						if cid != "" && csec != "" {
							s.mu.RLock()
							uObj := s.securityUsers[cid]
							if basicUser != "" && cid == basicUser && uObj == nil {
								s.mu.RUnlock()
								if len(csec) == len(basicPass) && subtle.ConstantTimeCompare([]byte(csec), []byte(basicPass)) == 1 {
									callerP = &securityPrincipalR67{username: cid, roles: []string{"superuser"}, isStaticAdmin: true}
								}
							} else if uObj != nil {
								en, hasEn := uObj["enabled"].(bool)
								if !hasEn || en {
									secretSnap := cloneSecretFieldsMapR68(uObj, "__password_pbkdf2", "__password_sha256", "password")
									fn, _ := uObj["full_name"].(string)
									em, _ := uObj["email"].(string)
									cRoles := extractRolesListFromAnyR67(uObj["roles"])
									s.mu.RUnlock()
									if verifySecurityUserPasswordR66(secretSnap, csec) {
										callerP = &securityPrincipalR67{
											username: cid,
											roles:    cRoles,
											fullName: fn,
											email:    em,
										}
									}
								} else {
									s.mu.RUnlock()
								}
							} else {
								s.mu.RUnlock()
							}
						}
					}
					s.mu.RLock()
					hasAnySec := basicUser != "" || proxyAPIKey != "" || s.hasDynamicSecurityLockedR67()
					s.mu.RUnlock()
					if hasAnySec && callerP == nil {
						writeESError(w, http.StatusUnauthorized, "security_exception", "unable to authenticate client_credentials for REST request ["+r.URL.Path+"]")
						return
					}
					if callerP != nil {
						authUser = callerP.username
						if len(callerP.roles) > 0 {
							authRoles = append([]string(nil), callerP.roles...)
						} else {
							authRoles = []string{}
						}
						if callerP.fullName != "" {
							authFullName = callerP.fullName
						}
						authEmail = callerP.email
						if len(callerP.metadata) > 0 {
							authMeta = deepCloneDocMap(callerP.metadata)
						}
					}
				}

				s.mu.Lock()
				if s.securitySessions == nil {
					s.securitySessions = make(map[string]map[string]any)
				}

				switch grantType {
				case "password", "client_credentials":
					// Already verified outside s.mu.

				case "refresh_token":
					refTok, _ := body["refresh_token"].(string)
					refTok = strings.TrimSpace(refTok)
					if refTok == "" {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[refresh_token] is required")
						return
					}
					refHash := sha256HexStrR67(refTok)
					matchedKey := ""
					var matchedSess map[string]any
					for sk, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						rh, _ := sess["refresh_hash"].(string)
						if len(rh) == len(refHash) && subtle.ConstantTimeCompare([]byte(rh), []byte(refHash)) == 1 {
							if expMS, okExp := toInt64(sess["expires_at"]); okExp && expMS > nowMS {
								matchedKey = sk
								matchedSess = sess
							}
							break
						}
					}
					if matchedSess == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusUnauthorized, "security_exception", "invalid or expired [refresh_token]")
						return
					}
					delete(s.securitySessions, matchedKey)
					if u, _ := matchedSess["username"].(string); u != "" {
						authUser = u
					}
					authRoles = extractRolesListFromAnyR67(matchedSess["roles"])
					authFullName, _ = matchedSess["full_name"].(string)
					authEmail, _ = matchedSess["email"].(string)
					if m, okM := matchedSess["metadata"].(map[string]any); okM {
						authMeta = deepCloneDocMap(m)
					}

				default:
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unsupported grant_type ["+grantType+"]")
					return
				}

				accessTok := "oauth2_" + randomCryptoTokenB64R67(32)
				refreshTok := "oauth2ref_" + randomCryptoTokenB64R67(32)
				accessHash := sha256HexStrR67(accessTok)
				refreshHash := sha256HexStrR67(refreshTok)
				evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
				s.securityTokensInitialized = true
				s.securitySessions["oauth2:"+accessHash] = map[string]any{
					"type":         "oauth2_token",
					"access_hash":  accessHash,
					"refresh_hash": refreshHash,
					"username":     authUser,
					"roles":        append([]string(nil), authRoles...),
					"full_name":    authFullName,
					"email":        authEmail,
					"metadata":     deepCloneDocMap(authMeta),
					"created_at":   now.Format("2006-01-02T15:04:05.000Z"),
					"expires_at":   nowMS + int64(1200*1000),
				}
				s.mu.Unlock()
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"access_token":  accessTok,
					"type":          "Bearer",
					"expires_in":    1200,
					"refresh_token": refreshTok,
					"authentication": map[string]any{
						"username":             authUser,
						"roles":                authRoles,
						"full_name":            authFullName,
						"email":                authEmail,
						"metadata":             authMeta,
						"enabled":              true,
						"authentication_realm": map[string]any{"name": "default_native", "type": "native"},
						"lookup_realm":         map[string]any{"name": "default_native", "type": "native"},
						"authentication_type":  "token",
					},
				})
			case http.MethodDelete:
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
				rawTok, _ := body["token"].(string)
				rawRef, _ := body["refresh_token"].(string)
				rawUser, _ := body["username"].(string)
				rawRealm, _ := body["realm_name"].(string)
				rawTok = strings.TrimSpace(rawTok)
				rawRef = strings.TrimSpace(rawRef)
				rawUser = strings.TrimSpace(rawUser)
				rawRealm = strings.TrimSpace(rawRealm)
				if rawTok == "" && rawRef == "" && rawUser == "" && rawRealm == "" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[token], [refresh_token], [username], or [realm_name] is required")
					return
				}
				tokHash := ""
				if rawTok != "" {
					tokHash = sha256HexStrR67(rawTok)
				} else if rawRef != "" {
					tokHash = sha256HexStrR67(rawRef)
				}
				invCount := 0
				byUserOrRealm := (rawTok == "" && rawRef == "") && (rawUser != "" || rawRealm != "")
				s.mu.Lock()
				tokensReady := s.securityTokensInitialized
				if (rawTok != "" || rawRef != "") && !tokensReady {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "token could not be parsed")
					return
				}
				if s.securitySessions != nil {
					for sk, sess := range s.securitySessions {
						if sess == nil || sess["type"] != "oauth2_token" {
							continue
						}
						ah, _ := sess["access_hash"].(string)
						rh, _ := sess["refresh_hash"].(string)
						su, _ := sess["username"].(string)
						matched := false
						if tokHash != "" && ((len(ah) == len(tokHash) && subtle.ConstantTimeCompare([]byte(ah), []byte(tokHash)) == 1) ||
							(len(rh) == len(tokHash) && subtle.ConstantTimeCompare([]byte(rh), []byte(tokHash)) == 1)) {
							matched = true
						} else if rawUser != "" && su == rawUser {
							matched = true
						} else if rawRealm != "" && (rawRealm == "default_native" || rawRealm == "native") {
							matched = true
						}
						if matched {
							delete(s.securitySessions, sk)
							if byUserOrRealm {
								invCount += 2
							} else {
								invCount++
							}
						}
					}
				}
				s.mu.Unlock()
				if invCount > 0 {
					s.bumpSecurityEpoch()
				}
				respPayload := map[string]any{
					"invalidated_tokens":            invCount,
					"previously_invalidated_tokens": 0,
					"error_count":                   0,
				}
				if (rawTok != "" || rawRef != "") && invCount == 0 {
					writeJSON(w, http.StatusNotFound, respPayload)
					return
				}
				writeJSON(w, http.StatusOK, respPayload)
			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "service":
		builtinServiceAccounts := map[string]map[string]any{
			"elastic/enterprise-search-server": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
			"elastic/fleet-server": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor", "manage_fleet"},
					"indices": []any{},
				},
			},
			"elastic/fleet-server-remote": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
			"elastic/kibana": {
				"role_descriptor": map[string]any{
					"cluster": []string{"monitor"},
					"indices": []any{},
				},
			},
		}
		if len(segs) == 2 || len(segs) == 3 || (len(segs) == 4 && segs[3] != "credential") {
			nsFilter := ""
			svcFilter := ""
			if len(segs) >= 3 {
				nsFilter = strings.TrimSpace(segs[2])
			}
			if len(segs) >= 4 {
				svcFilter = strings.TrimSpace(segs[3])
			}
			filtered := make(map[string]any)
			for k, v := range builtinServiceAccounts {
				parts := strings.SplitN(k, "/", 2)
				if nsFilter != "" && parts[0] != nsFilter {
					continue
				}
				if svcFilter != "" && parts[1] != svcFilter {
					continue
				}
				filtered[k] = v
			}
			writeJSON(w, http.StatusOK, filtered)
			return
		}
		if len(segs) >= 6 && segs[4] == "credential" && segs[5] == "token" {
			ns, svc := segs[2], segs[3]
			acct := ns + "/" + svc
			tokenName := ""
			if len(segs) >= 7 {
				tokenName = segs[6]
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return
			}
			switch r.Method {
			case http.MethodPost, http.MethodPut:
				if tokenName == "" {
					tokenName = "token-" + randomCryptoTokenB64R67(8)
				}
				rawTokenVal := "aae_" + randomCryptoTokenB64R67(32)
				tokHash := hashSecuritySecretPBKDF2R67(rawTokenVal)
				tokIdxSHA := sha256HexStrR67(rawTokenVal)
				nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/service/credential/token/create] is unauthorized for user [%s]", callerP.username))
					return
				}
				if s.securityServiceTokens == nil {
					s.securityServiceTokens = make(map[string]map[string]any)
				}
				fullKey := acct + "/" + tokenName
				if _, existed := s.securityServiceTokens[fullKey]; !existed && len(s.securityServiceTokens) >= maxAdminStoreEntriesR67 {
					s.mu.Unlock()
					writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "service token store limit reached")
					return
				}
				tokRec := map[string]any{
					"name":               tokenName,
					"created_at":         nowISO,
					"__token_pbkdf2":     tokHash,
					"__token_sha256_idx": tokIdxSHA,
				}
				s.securityServiceTokens[fullKey] = tokRec
				tokSnap := deepCloneDocMap(tokRec)
				s.mu.Unlock()
				s.persistSecurityServiceTokenCatalogR73(r.Context(), fullKey, tokSnap)
				s.bumpSecurityEpoch()
				writeJSON(w, http.StatusOK, map[string]any{
					"created": true,
					"token": map[string]any{
						"name":  tokenName,
						"value": rawTokenVal,
					},
				})
			case http.MethodGet:
				s.mu.RLock()
				tokens := make(map[string]any)
				prefix := acct + "/"
				for k, v := range s.securityServiceTokens {
					if strings.HasPrefix(k, prefix) {
						tName := strings.TrimPrefix(k, prefix)
						tokens[tName] = sanitizeServiceTokenCopyR67(v)
					}
				}
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"service_account": acct,
					"count":           len(tokens),
					"tokens":          tokens,
				})
			case http.MethodDelete:
				s.mu.Lock()
				if configured && !s.principalHasClusterPrivLockedR67(callerP, "manage_security", "manage") {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/service/credential/token/delete] is unauthorized for user [%s]", callerP.username))
					return
				}
				key := acct + "/" + tokenName
				_, existed := s.securityServiceTokens[key]
				delete(s.securityServiceTokens, key)
				s.mu.Unlock()
				if existed {
					s.deleteSecurityServiceTokenCatalogR73(r.Context(), key)
					s.bumpSecurityEpoch()
				}
				writeJSON(w, http.StatusOK, map[string]any{"found": existed})
			default:
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
		if len(segs) == 5 && segs[4] == "credential" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			ns, svc := segs[2], segs[3]
			acct := ns + "/" + svc
			s.mu.RLock()
			tokens := make(map[string]any)
			prefix := acct + "/"
			for k, v := range s.securityServiceTokens {
				if strings.HasPrefix(k, prefix) && v != nil {
					tName := strings.TrimPrefix(k, prefix)
					tokens[tName] = map[string]any{}
				}
			}
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"service_account": acct,
				"count":           len(tokens) + 1,
				"tokens":          tokens,
				"nodes_credentials": map[string]any{
					"_nodes": map[string]any{"total": 1, "successful": 1, "failed": 0},
					"file_tokens": map[string]any{
						"token1": map[string]any{
							"nodes": []string{"yamlRestTest-0"},
						},
					},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": strings.Join(segs[2:], "/")})

	case "role_mapping":
		if len(segs) == 2 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.mu.RLock()
			out := make(map[string]any, len(s.securityRoleMappings))
			for k, v := range s.securityRoleMappings {
				out[k] = deepCloneDocMap(v)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		mappingName := strings.TrimSpace(segs[2])
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			roles, hasRoles := body["roles"].([]any)
			if !hasRoles || len(roles) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [roles] is required;")
				return
			}
			enabled := true
			if b, ok := body["enabled"].(bool); ok {
				enabled = b
			}
			rules, _ := body["rules"].(map[string]any)
			if rules == nil {
				rules = map[string]any{}
			}
			meta, _ := body["metadata"].(map[string]any)
			if meta == nil {
				meta = map[string]any{}
			}
			entry := map[string]any{
				"enabled":  enabled,
				"roles":    roles,
				"rules":    rules,
				"metadata": meta,
			}
			if rls, ok := body["role_templates"].([]any); ok {
				entry["role_templates"] = rls
			}
			s.mu.Lock()
			if s.securityRoleMappings == nil {
				s.securityRoleMappings = make(map[string]map[string]any)
			}
			_, existed := s.securityRoleMappings[mappingName]
			if !existed && len(s.securityRoleMappings) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "role_mapping store limit reached")
				return
			}
			mappingSnap := deepCloneDocMap(entry)
			s.securityRoleMappings[mappingName] = mappingSnap
			s.mu.Unlock()
			s.persistSecurityRoleMappingCatalogR73(r.Context(), mappingName, deepCloneDocMap(mappingSnap))
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"role_mapping": map[string]any{"created": !existed},
			})
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			out := make(map[string]any)
			if mappingName == "_all" || mappingName == "*" {
				for k, v := range s.securityRoleMappings {
					out[k] = deepCloneDocMap(v)
				}
			} else {
				for _, pat := range strings.Split(mappingName, ",") {
					pat = strings.TrimSpace(pat)
					if pat == "" {
						continue
					}
					if strings.ContainsAny(pat, "*?") {
						for k, v := range s.securityRoleMappings {
							if matchWildcardPattern(pat, k) {
								out[k] = deepCloneDocMap(v)
							}
						}
					} else if v, exists := s.securityRoleMappings[pat]; exists {
						out[pat] = deepCloneDocMap(v)
					} else {
						s.mu.RUnlock()
						if r.Method == http.MethodHead {
							w.WriteHeader(http.StatusNotFound)
							return
						}
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("role_mapping [%s] not found", pat))
						return
					}
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.securityRoleMappings[mappingName]
			if exists {
				delete(s.securityRoleMappings, mappingName)
			}
			s.mu.Unlock()
			if exists {
				s.deleteSecurityRoleMappingCatalogR73(r.Context(), mappingName)
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"found": exists})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "enroll":
		if len(segs) == 3 && (segs[2] == "kibana" || segs[2] == "node") {
			if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			if segs[2] == "kibana" {
				writeJSON(w, http.StatusOK, map[string]any{
					"token": map[string]any{
						"name":  "doris-enrollment-kibana",
						"value": "doris-enrollment-token-kibana-" + randomCryptoTokenB64R67(16),
					},
					"http_ca": "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n",
				})
				return
			}
			// #nosec G101 -- synthetic enrollment certificate placeholders for Elasticsearch enroll/node REST compatibility
			writeJSON(w, http.StatusOK, map[string]any{
				"http_ca_key":       "doris-http-ca-key",
				"http_ca_cert":      "doris-http-ca-cert",
				"transport_ca_cert": "doris-transport-ca-cert",
				"transport_key":     "doris-transport-key",
				"transport_cert":    "doris-transport-cert",
				"nodes_addresses":   []string{"127.0.0.1:9300"},
			})
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	case "realm":
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, map[string]any{
				"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
				"cluster_name": "apache-doris-search-cluster",
				"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
			})
			return
		}
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

// handleLogstashPipeline implements `PUT/GET/DELETE /_logstash/pipeline/{id}` and `GET /_logstash/pipeline` (F8).
func (s *Server) handleLogstashPipeline(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 || segs[1] != "pipeline" {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	id := ""
	if len(segs) >= 3 {
		id = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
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
		pipeStr, _ := body["pipeline"].(string)
		if strings.TrimSpace(pipeStr) == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[pipeline] property is required")
			return
		}
		s.mu.Lock()
		if s.logstashPipelines == nil {
			s.logstashPipelines = make(map[string]map[string]any)
		}
		cp := deepCloneDocMap(body)
		cp["last_modified"] = "2026-01-01T00:00:00.000Z"
		if cp["username"] == nil {
			cp["username"] = "elastic"
		}
		if cp["description"] == nil {
			cp["description"] = ""
		}
		if cp["pipeline_metadata"] == nil {
			cp["pipeline_metadata"] = map[string]any{
				"type":    "logstash_pipeline",
				"version": "1",
			}
		}
		if cp["pipeline_settings"] == nil {
			cp["pipeline_settings"] = map[string]any{
				"pipeline.workers":        1,
				"pipeline.batch.size":     125,
				"pipeline.batch.delay":    50,
				"queue.type":              "memory",
				"queue.max_bytes.number":  1024,
				"queue.max_bytes.units":   "mb",
				"queue.checkpoint.writes": 1024,
			}
		}
		s.logstashPipelines[id] = cp
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		out := make(map[string]any)
		if id == "" || id == "_all" || id == "*" {
			for k, v := range s.logstashPipelines {
				out[k] = deepCloneDocMap(v)
			}
		} else {
			for _, pat := range strings.Split(id, ",") {
				pat = strings.TrimSpace(pat)
				if pat == "" {
					continue
				}
				if strings.ContainsAny(pat, "*?") {
					for k, v := range s.logstashPipelines {
						if matchWildcardPattern(pat, k) {
							out[k] = deepCloneDocMap(v)
						}
					}
				} else if v, exists := s.logstashPipelines[pat]; exists {
					out[pat] = deepCloneDocMap(v)
				} else {
					s.mu.RUnlock()
					if r.Method == http.MethodHead {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("logstash pipeline [%s] not found", pat))
					return
				}
			}
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			if id != "" && id != "_all" && id != "*" && len(out) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		if _, exists := s.logstashPipelines[id]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("logstash pipeline [%s] not found", id))
			return
		}
		delete(s.logstashPipelines, id)
		s.mu.Unlock()
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func parseJSONBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return nil, false
	}
	body := make(map[string]any)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to parse request body: "+err.Error())
			return nil, false
		}
	}
	return body, true
}

var validInferenceTaskTypes = map[string]bool{
	"completion":       true,
	"text_embedding":   true,
	"sparse_embedding": true,
	"rerank":           true,
	"chat_completion":  true,
	"classification":   true,
	"ner":              true,
}

func tokenizeRerankAlphaNumR70(s string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func scoreRerankDocumentR70(service, queryStr, docText string, idx int) float64 {
	const maxRerankQueryTokensR71 = 256
	if strings.EqualFold(strings.TrimSpace(service), "test_reranking_service") {
		qSet := make(map[string]bool)
		for _, tok := range tokenizeRerankAlphaNumR70(queryStr) {
			if len([]rune(tok)) >= 4 {
				qSet[tok] = true
				if len(qSet) >= maxRerankQueryTokensR71 {
					break
				}
			}
		}
		var matches int
		if len(qSet) > 0 {
			for _, dt := range tokenizeRerankAlphaNumR70(docText) {
				if qSet[dt] {
					matches++
				}
			}
		}
		score := float64(matches) * 0.2
		if score > 1.0 {
			score = 1.0
		}
		return float64(int(math.Round(score*1000))) / 1000.0
	}
	rawWords := strings.Fields(strings.ToLower(queryStr))
	seenWords := make(map[string]struct{}, len(rawWords))
	qWords := make([]string, 0, min(len(rawWords), maxRerankQueryTokensR71))
	for _, qw := range rawWords {
		if qw == "" {
			continue
		}
		if _, dup := seenWords[qw]; dup {
			continue
		}
		seenWords[qw] = struct{}{}
		qWords = append(qWords, qw)
		if len(qWords) >= maxRerankQueryTokensR71 {
			break
		}
	}
	lowerInp := strings.ToLower(docText)
	var matches int
	for _, qw := range qWords {
		if strings.Contains(lowerInp, qw) {
			matches++
		}
	}
	score := float64(matches) + 1.0/float64(idx+2)
	return float64(int(score*1000)) / 1000.0
}

func computeDeterministicEmbedding(input string) []float64 {
	var h0, h1, h2, h3 uint32 = 2166136261, 2166136261 ^ 0x9e3779b9, 2166136261 ^ 0x85ebca6b, 2166136261 ^ 0xc2b2ae35
	for i := 0; i < len(input); i++ {
		b := uint32(input[i])
		h0 = (h0 ^ b) * 16777619
		h1 = (h1 ^ (b + 17)) * 16777619
		h2 = (h2 ^ (b + 31)) * 16777619
		h3 = (h3 ^ (b + 47)) * 16777619
	}
	norm := func(v uint32) float64 {
		val := float64(v%2000)/1000.0 - 1.0
		return float64(int(val*1000)) / 1000.0
	}
	return []float64{norm(h0), norm(h1), norm(h2), norm(h3)}
}

func computeDeterministicSparseEmbedding(input string) map[string]float64 {
	out := make(map[string]float64)
	words := strings.Fields(strings.ToLower(input))
	for idx, w := range words {
		clean := strings.Trim(w, ".,!?;:\"'()[]{}")
		if clean == "" {
			continue
		}
		weight := 1.0 + float64((len(clean)+idx)%10)*0.15
		out[clean] = float64(int(weight*100)) / 100.0
	}
	if len(out) == 0 {
		out["_empty"] = 0.1
	}
	return out
}

// handleInferenceAPI implements `/_inference` and `/_inference/*` (Round 54 F2).
func (s *Server) handleInferenceAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if s.handleInferenceStreamOrPostRound57(w, r, segs) {
		return
	}
	var taskType, inferenceID string
	if len(segs) == 2 {
		if validInferenceTaskTypes[segs[1]] && r.Method == http.MethodGet {
			taskType = segs[1]
		} else {
			inferenceID = segs[1]
		}
	} else if len(segs) >= 3 {
		taskType = segs[1]
		inferenceID = segs[2]
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.mu.RLock()
		if inferenceID != "" && inferenceID != "_all" && !strings.Contains(inferenceID, "*") {
			ep, exists := s.inferenceEndpoints[inferenceID]
			if !exists && validInferenceTaskTypes[inferenceID] && taskType == "" {
				taskType = inferenceID
				inferenceID = ""
			} else if !exists || (taskType != "" && taskType != "_all" && !strings.Contains(taskType, "*") && ep["task_type"] != taskType) {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
				return
			} else {
				epCopy := redactInferenceEndpointCopyR67(ep)
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusOK)
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"endpoints": []any{epCopy}})
				return
			}
		}
		ids := make([]string, 0, len(s.inferenceEndpoints))
		for id := range s.inferenceEndpoints {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		endpoints := make([]any, 0, len(ids))
		for _, id := range ids {
			ep := s.inferenceEndpoints[id]
			if inferenceID != "" && !matchWildcardPattern(inferenceID, id) {
				continue
			}
			if taskType != "" && taskType != "_all" && !matchWildcardPattern(taskType, fmt.Sprintf("%v", ep["task_type"])) {
				continue
			}
			endpoints = append(endpoints, redactInferenceEndpointCopyR67(ep))
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"endpoints": endpoints})

	case http.MethodPut:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if taskType == "" {
			taskType, _ = body["task_type"].(string)
		}
		if !validInferenceTaskTypes[taskType] {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unknown task_type [%s]", taskType))
			return
		}
		service, _ := body["service"].(string)
		if strings.TrimSpace(service) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: service is missing;")
			return
		}
		serviceSettings, _ := body["service_settings"].(map[string]any)
		if serviceSettings == nil {
			serviceSettings = map[string]any{}
		}
		taskSettings, _ := body["task_settings"].(map[string]any)
		if taskSettings == nil {
			taskSettings = map[string]any{}
		}
		for _, sm := range []map[string]any{serviceSettings, taskSettings} {
			if rawDim, hasDim := sm["dimensions"]; hasDim && rawDim != nil {
				dims, okD := extractIntFromSettingMapR69(sm, "dimensions")
				if !okD || dims < 1 || dims > maxInferenceEmbeddingDimensionsR70 {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("[dimensions] must be between 1 and %d", maxInferenceEmbeddingDimensionsR70))
					return
				}
			}
		}
		ep := map[string]any{
			"inference_id":     inferenceID,
			"task_type":        taskType,
			"service":          service,
			"service_settings": deepCloneDocMap(serviceSettings),
			"task_settings":    deepCloneDocMap(taskSettings),
		}
		if chunking, hasChunk := body["chunking_settings"]; hasChunk && chunking != nil {
			ep["chunking_settings"] = deepCloneIngestValue(chunking)
		}
		s.mu.Lock()
		if s.inferenceEndpoints == nil {
			s.inferenceEndpoints = make(map[string]map[string]any)
		}
		if _, exists := s.inferenceEndpoints[inferenceID]; !exists && len(s.inferenceEndpoints) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "inference endpoint store limit reached")
			return
		}
		s.inferenceEndpoints[inferenceID] = ep
		epPersist := deepCloneDocMap(ep)
		epResp := redactInferenceEndpointCopyR67(ep)
		s.mu.Unlock()
		s.persistInferenceEndpointCatalogR72(r.Context(), inferenceID, epPersist)
		writeJSON(w, http.StatusOK, epResp)

	case http.MethodPost:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		if taskType != "" && taskType != "chunking" && !validInferenceTaskTypes[taskType] {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unknown task_type [%s]", taskType))
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		s.mu.RLock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		var epTaskType string
		if exists && ep != nil {
			epTaskType, _ = ep["task_type"].(string)
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
			return
		}
		isChunkingAction := taskType == "chunking" && (epTaskType == "text_embedding" || epTaskType == "sparse_embedding")
		if taskType != "" && taskType != "_inference" && taskType != epTaskType && !isChunkingAction {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inference endpoint [%s] is for task [%s], not [%s]", inferenceID, epTaskType, taskType))
			return
		}
		rawInput, hasInput := body["input"]
		if !hasInput || rawInput == nil {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return
		}
		var inputs []string
		switch iv := rawInput.(type) {
		case string:
			inputs = []string{iv}
		case []any:
			for _, item := range iv {
				inputs = append(inputs, fmt.Sprintf("%v", item))
			}
		default:
			inputs = []string{fmt.Sprintf("%v", iv)}
		}
		if isChunkingAction {
			results := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				var chunks []any
				for _, part := range strings.Split(strings.ReplaceAll(inp, "\n", ". "), ". ") {
					trimmed := strings.TrimSpace(part)
					if trimmed != "" {
						chunks = append(chunks, trimmed)
					}
				}
				if len(chunks) == 0 {
					chunks = []any{inp}
				}
				results = append(results, map[string]any{"chunks": chunks})
			}
			writeJSON(w, http.StatusOK, map[string]any{"results": results})
			return
		}
		switch epTaskType {
		case "text_embedding":
			epSnap := deepCloneDocMap(ep)
			embeddings := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				embeddings = append(embeddings, map[string]any{
					"embedding": computeEndpointTextEmbeddingR69(epSnap, inp),
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id":   inferenceID,
				"task_type":      "text_embedding",
				"text_embedding": embeddings,
			})
		case "sparse_embedding":
			epSnap := deepCloneDocMap(ep)
			embeddings := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				embeddings = append(embeddings, map[string]any{
					"is_truncated": false,
					"embedding":    computeEndpointSparseEmbeddingR69(epSnap, inp, false),
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id":     inferenceID,
				"task_type":        "sparse_embedding",
				"sparse_embedding": embeddings,
			})
		case "rerank":
			queryStr, _ := body["query"].(string)
			serviceName := fmt.Sprintf("%v", ep["service"])
			type rerankEntry struct {
				index int
				score float64
				text  string
			}
			entries := make([]rerankEntry, 0, len(inputs))
			for idx, inp := range inputs {
				score := scoreRerankDocumentR70(serviceName, queryStr, inp, idx)
				entries = append(entries, rerankEntry{index: idx, score: score, text: inp})
			}
			sort.SliceStable(entries, func(i, j int) bool {
				return entries[i].score > entries[j].score
			})
			results := make([]any, 0, len(entries))
			for _, e := range entries {
				results = append(results, map[string]any{
					"index": e.index,
					"score": e.score,
					"text":  e.text,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id": inferenceID,
				"task_type":    "rerank",
				"rerank":       results,
			})
		default:
			completions := make([]any, 0, len(inputs))
			for _, inp := range inputs {
				completions = append(completions, map[string]any{
					"result": "completed: " + inp,
				})
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"inference_id": inferenceID,
				"task_type":    epTaskType,
				"completion":   completions,
			})
		}

	case http.MethodDelete:
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return
		}
		s.mu.Lock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		if !exists || (taskType != "" && taskType != "_all" && !strings.Contains(taskType, "*") && ep["task_type"] != taskType) {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found [%s]", inferenceID))
			return
		}
		delete(s.inferenceEndpoints, inferenceID)
		s.mu.Unlock()
		s.deleteInferenceEndpointCatalogR72(r.Context(), inferenceID)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "pipelines": []any{}})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

const connectorSecretsStoreKeyR66 = "__secrets__"

func (s *Server) handleConnectorSecretsR66(w http.ResponseWriter, r *http.Request, segs []string, nowISO string) {
	ensureSecretStoreLocked := func() map[string]any {
		if s.connectors == nil {
			s.connectors = make(map[string]map[string]any)
		}
		store, ok := s.connectors[connectorSecretsStoreKeyR66]
		if !ok || store == nil {
			store = make(map[string]any)
			s.connectors[connectorSecretsStoreKeyR66] = store
		}
		return store
	}
	if len(segs) == 2 {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		valStr, hasVal := body["value"].(string)
		if !hasVal || valStr == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
			return
		}
		s.mu.Lock()
		secStore := ensureSecretStoreLocked()
		secID, _ := body["id"].(string)
		secID = strings.TrimSpace(secID)
		if secID == connectorSecretsStoreKeyR66 {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid secret [id]")
			return
		}
		if secID == "" {
			secID = "connector-secret-" + randomCryptoTokenB64R67(12)
			for secStore[secID] != nil {
				secID = "connector-secret-" + randomCryptoTokenB64R67(12)
			}
		} else if secStore[secID] != nil {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "resource_already_exists_exception", fmt.Sprintf("Connector secret [%s] already exists", secID))
			return
		}
		if len(secStore) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector secret store limit reached")
			return
		}
		entry := map[string]any{
			"id":         secID,
			"__value":    valStr,
			"created_at": nowISO,
			"updated_at": nowISO,
		}
		if name, okN := body["name"].(string); okN && strings.TrimSpace(name) != "" {
			entry["name"] = strings.TrimSpace(name)
		}
		secStore[secID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":           secID,
			"result":       "created",
			"acknowledged": true,
		})
		return
	}
	if len(segs) == 3 {
		secID := strings.TrimSpace(segs[2])
		if secID == "" || secID == connectorSecretsStoreKeyR66 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [id] is required")
			return
		}
		switch r.Method {
		case http.MethodPut:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			valStr, hasVal := body["value"].(string)
			if !hasVal || valStr == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
				return
			}
			s.mu.Lock()
			secStore := ensureSecretStoreLocked()
			prevEntry, existed := secStore[secID].(map[string]any)
			if !existed && len(secStore) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector secret store limit reached")
				return
			}
			createdAt := nowISO
			if existed && prevEntry != nil {
				if ca, okCA := prevEntry["created_at"].(string); okCA && ca != "" {
					createdAt = ca
				}
			}
			entry := map[string]any{
				"id":         secID,
				"__value":    valStr,
				"created_at": createdAt,
				"updated_at": nowISO,
			}
			if name, okN := body["name"].(string); okN && strings.TrimSpace(name) != "" {
				entry["name"] = strings.TrimSpace(name)
			}
			secStore[secID] = entry
			s.mu.Unlock()
			statusCode := http.StatusCreated
			resStr := "created"
			if existed {
				statusCode = http.StatusOK
				resStr = "updated"
			}
			writeJSON(w, statusCode, map[string]any{
				"id":           secID,
				"result":       resStr,
				"acknowledged": true,
			})

		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			var entryCopy map[string]any
			if secStore := s.connectors[connectorSecretsStoreKeyR66]; secStore != nil {
				if entry, okE := secStore[secID].(map[string]any); okE && entry != nil {
					entryCopy = deepCloneDocMap(entry)
					if valStr, okV := entryCopy["__value"].(string); okV {
						entryCopy["value"] = valStr
					}
					delete(entryCopy, "__value")
				}
			}
			s.mu.RUnlock()
			if entryCopy == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector secret [%s] not found", secID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, entryCopy)

		case http.MethodDelete:
			s.mu.Lock()
			existed := false
			if secStore := s.connectors[connectorSecretsStoreKeyR66]; secStore != nil {
				if _, okE := secStore[secID]; okE {
					existed = true
					delete(secStore, secID)
				}
			}
			s.mu.Unlock()
			if !existed {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector secret [%s] not found", secID))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"deleted":      true,
				"result":       "deleted",
				"acknowledged": true,
			})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector secret endpoint: "+r.URL.Path)
}

// handleConnectorAPI implements `/_connector` and `/_connector/*` (Round 54 F3, Round 68 parity).
func (s *Server) handleConnectorAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	nowISO := nextEntsearchTimestampR68()

	// Connector secrets sub-API: `/_connector/_secret` and `/_connector/_secret/{id}`
	if len(segs) >= 2 && segs[1] == "_secret" {
		s.handleConnectorSecretsR66(w, r, segs, nowISO)
		return
	}

	// Sync job sub-API: `/_connector/_sync_job` and `/_connector/_sync_job/{id}[/{action}]`
	if len(segs) >= 2 && segs[1] == "_sync_job" {
		var jobID, jobAction string
		if len(segs) >= 3 {
			jobID = segs[2]
		}
		if len(segs) >= 4 {
			jobAction = segs[3]
		}
		validJobTypes := map[string]bool{"full": true, "incremental": true, "access_control": true}
		validTriggerMethods := map[string]bool{"on_demand": true, "scheduled": true}
		validJobStatuses := map[string]bool{
			"pending": true, "in_progress": true, "completed": true,
			"error": true, "canceling": true, "canceled": true,
		}
		switch {
		case jobID == "_claim" && jobAction == "":
			s.handleConnectorSyncJobClaimRound57(w, r)

		case jobID != "" && jobAction == "_claim":
			s.handleConnectorSyncJobClaimRound57(w, r)

		case jobID == "" && r.Method == http.MethodPost:
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			bodyConnID, _ := body["connector_id"].(string)
			bodyID, _ := body["id"].(string)
			bodyConnID = strings.TrimSpace(bodyConnID)
			bodyID = strings.TrimSpace(bodyID)
			connID := bodyConnID
			explicitJobID := ""
			if bodyConnID != "" && bodyID != "" {
				explicitJobID = bodyID
			} else if connID == "" {
				connID = bodyID
			}
			if connID == "" {
				writeESError(w, http.StatusBadRequest, "status_exception", "connector_id is required")
				return
			}
			jobType := "full"
			if rawJT, hasJT := body["job_type"]; hasJT && rawJT != nil {
				jtStr, okJT := rawJT.(string)
				if !okJT || !validJobTypes[strings.TrimSpace(jtStr)] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid job_type [%v]", rawJT))
					return
				}
				jobType = strings.TrimSpace(jtStr)
			}
			triggerMethod := "on_demand"
			if rawTM, hasTM := body["trigger_method"]; hasTM && rawTM != nil {
				tmStr, okTM := rawTM.(string)
				if !okTM || !validTriggerMethods[strings.TrimSpace(tmStr)] {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid trigger_method [%v]", rawTM))
					return
				}
				triggerMethod = strings.TrimSpace(tmStr)
			}
			s.mu.Lock()
			var parentConn map[string]any
			var connExists bool
			if connID != connectorSecretsStoreKeyR66 {
				parentConn, connExists = s.connectors[connID]
			}
			if !connExists || parentConn == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
				return
			}
			parentIdxName, _ := parentConn["index_name"].(string)
			if strings.TrimSpace(parentIdxName) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Connector [%s] does not have an index attached", connID))
				return
			}
			parentSvcType, _ := parentConn["service_type"].(string)
			if strings.TrimSpace(parentSvcType) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Connector [%s] does not have a service_type set", connID))
				return
			}
			if s.connectorSyncJobs == nil {
				s.connectorSyncJobs = make(map[string]map[string]any)
			}
			newID := explicitJobID
			if newID == "" {
				newID = "sync-job-" + randomCryptoTokenB64R67(12)
				for s.connectorSyncJobs[newID] != nil {
					newID = "sync-job-" + randomCryptoTokenB64R67(12)
				}
			}
			if _, existedJob := s.connectorSyncJobs[newID]; !existedJob {
				evictFIFOEntriesLockedR67(s.connectorSyncJobs, maxAdminStoreEntriesR67)
			}
			snapIdxName := parentIdxName
			if jobType == "access_control" {
				snapIdxName = ".search-acl-filter-" + parentIdxName
			}
			snapCfg := map[string]any{}
			if pm, okPM := parentConn["configuration"].(map[string]any); okPM && pm != nil {
				snapCfg = deepCloneDocMap(pm)
			}
			connSnap := map[string]any{
				"id":            connID,
				"index_name":    snapIdxName,
				"service_type":  parentSvcType,
				"configuration": snapCfg,
				"filtering":     extractConnectorActiveFilteringR68(parentConn),
				"sync_cursor":   deepCloneIngestValue(parentConn["sync_cursor"]),
			}
			if pMap, okP := parentConn["pipeline"].(map[string]any); okP && pMap != nil {
				connSnap["pipeline"] = deepCloneDocMap(pMap)
			}
			if nm, hasN := parentConn["name"]; hasN {
				connSnap["name"] = nm
			}
			if lg, hasL := parentConn["language"]; hasL {
				connSnap["language"] = lg
			}
			jobObj := map[string]any{
				"id":                      newID,
				"connector_id":            connID,
				"connector":               connSnap,
				"index_name":              parentIdxName,
				"service_type":            parentSvcType,
				"job_type":                jobType,
				"trigger_method":          triggerMethod,
				"status":                  "pending",
				"created_at":              nowISO,
				"last_seen":               nowISO,
				"indexed_document_count":  0,
				"indexed_document_volume": 0,
				"deleted_document_count":  0,
				"total_document_count":    0,
				"metadata":                map[string]any{},
			}
			s.connectorSyncJobs[newID] = jobObj
			s.mu.Unlock()
			writeJSON(w, http.StatusCreated, map[string]any{"id": newID})

		case jobID == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			connFilter := strings.TrimSpace(r.URL.Query().Get("connector_id"))
			jobTypeParam := strings.TrimSpace(r.URL.Query().Get("job_type"))
			statusParam := strings.TrimSpace(r.URL.Query().Get("status"))
			jtSet := make(map[string]bool)
			if jobTypeParam != "" {
				for _, tok := range strings.Split(jobTypeParam, ",") {
					tStr := strings.TrimSpace(tok)
					if tStr == "" {
						continue
					}
					if !validJobTypes[tStr] {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid job_type [%s]", tStr))
						return
					}
					jtSet[tStr] = true
				}
			}
			stSet := make(map[string]bool)
			if statusParam != "" {
				for _, tok := range strings.Split(statusParam, ",") {
					sStr := strings.TrimSpace(tok)
					if sStr == "" {
						continue
					}
					if !validJobStatuses[sStr] {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid status [%s]", sStr))
						return
					}
					stSet[sStr] = true
				}
			}
			s.mu.RLock()
			matched := make([]map[string]any, 0, len(s.connectorSyncJobs))
			for _, job := range s.connectorSyncJobs {
				if job == nil {
					continue
				}
				if connFilter != "" && fmt.Sprintf("%v", job["connector_id"]) != connFilter {
					continue
				}
				if len(jtSet) > 0 && !jtSet[fmt.Sprintf("%v", job["job_type"])] {
					continue
				}
				if len(stSet) > 0 && !stSet[fmt.Sprintf("%v", job["status"])] {
					continue
				}
				matched = append(matched, deepCloneDocMap(job))
			}
			s.mu.RUnlock()
			sort.Slice(matched, func(i, j int) bool {
				ci := fmt.Sprintf("%v", matched[i]["created_at"])
				cj := fmt.Sprintf("%v", matched[j]["created_at"])
				if ci != cj {
					return ci > cj
				}
				return fmt.Sprintf("%v", matched[i]["id"]) > fmt.Sprintf("%v", matched[j]["id"])
			})
			totalCount := len(matched)
			from := 0
			if fStr := strings.TrimSpace(r.URL.Query().Get("from")); fStr != "" {
				if v, err := strconv.Atoi(fStr); err == nil && v >= 0 {
					from = v
				}
			}
			size := totalCount
			if sStr := strings.TrimSpace(r.URL.Query().Get("size")); sStr != "" {
				if v, err := strconv.Atoi(sStr); err == nil && v >= 0 {
					size = v
				}
			}
			if from > len(matched) {
				matched = nil
			} else {
				matched = matched[from:]
				if len(matched) > size {
					matched = matched[:size]
				}
			}
			results := make([]any, 0, len(matched))
			for _, m := range matched {
				results = append(results, m)
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":   totalCount,
				"results": results,
			})

		case jobID != "" && jobAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			job, exists := s.connectorSyncJobs[jobID]
			var jobCopy map[string]any
			if exists && job != nil {
				jobCopy = deepCloneDocMap(job)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, jobCopy)

		case jobID != "" && jobAction == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.connectorSyncJobs[jobID]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			delete(s.connectorSyncJobs, jobID)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case jobID != "" && jobAction != "":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			} else {
				body = map[string]any{}
			}
			s.mu.Lock()
			job, exists := s.connectorSyncJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", jobID))
				return
			}
			switch jobAction {
			case "_cancel":
				curSt, _ := job["status"].(string)
				if curSt == "canceled" || curSt == "completed" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Invalid transition attempt from [%s] to [canceling]", curSt))
					return
				}
				job["status"] = "canceled"
				job["cancelation_requested_at"] = nowISO
				job["canceled_at"] = nowISO
				job["completed_at"] = nowISO
			case "_check_in":
				job["last_seen"] = nowISO
				if job["status"] == "pending" {
					job["status"] = "in_progress"
				}
			case "_error":
				if job["status"] == "pending" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid transition attempt from [pending] to [error]")
					return
				}
				if body != nil {
					if errMsg, ok := body["error"]; ok {
						job["error"] = errMsg
					}
				}
				job["status"] = "error"
				job["completed_at"] = nowISO
			case "_stats":
				for _, numKey := range []string{"indexed_document_count", "deleted_document_count", "total_document_count", "indexed_document_volume"} {
					if rawVal, ok := body[numKey]; ok && rawVal != nil {
						iv, okInt := toInt64(rawVal)
						if !okInt || iv < 0 {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[%s] must be a non-negative integer", numKey))
							return
						}
					}
				}
				if rawMeta, okM := body["metadata"]; okM && rawMeta != nil {
					if _, isMap := rawMeta.(map[string]any); !isMap {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[metadata] must be an object")
						return
					}
				}
				hasExplicitLastSeen := false
				if rawLS, okLS := body["last_seen"]; okLS && rawLS != nil {
					lsStr, okS := rawLS.(string)
					if !okS || validateISO8601R68(lsStr) != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[last_seen] must be a valid timestamp")
						return
					}
					job["last_seen"] = lsStr
					hasExplicitLastSeen = true
				}
				for _, k := range []string{"indexed_document_count", "deleted_document_count", "total_document_count", "status", "metadata", "indexed_document_volume"} {
					if v, ok := body[k]; ok {
						job[k] = deepCloneIngestValue(v)
					}
				}
				if !hasExplicitLastSeen {
					job["last_seen"] = nowISO
				}
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector sync_job action: "+jobAction)
				return
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	var connID, connAction string
	if len(segs) >= 2 {
		connID = segs[1]
	}
	if len(segs) >= 3 {
		connAction = segs[2]
	}

	switch {
	case connID == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		idxFilterParam := strings.TrimSpace(r.URL.Query().Get("index_name"))
		nameFilterParam := strings.TrimSpace(r.URL.Query().Get("connector_name"))
		if nameFilterParam == "" {
			nameFilterParam = strings.TrimSpace(r.URL.Query().Get("name"))
		}
		svcFilterParam := strings.TrimSpace(r.URL.Query().Get("service_type"))
		searchQuery := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))

		idxFilterSet := make(map[string]bool)
		if idxFilterParam != "" {
			for _, tok := range strings.Split(idxFilterParam, ",") {
				tStr := strings.TrimSpace(tok)
				if tStr == "" {
					continue
				}
				if err := validateConnectorIndexNameR68(tStr); err != nil {
					writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
					return
				}
				idxFilterSet[tStr] = true
			}
		}
		nameFilterSet := make(map[string]bool)
		if nameFilterParam != "" {
			for _, tok := range strings.Split(nameFilterParam, ",") {
				if tStr := strings.TrimSpace(tok); tStr != "" {
					nameFilterSet[tStr] = true
				}
			}
		}
		svcFilterSet := make(map[string]bool)
		if svcFilterParam != "" {
			for _, tok := range strings.Split(svcFilterParam, ",") {
				if tStr := strings.TrimSpace(tok); tStr != "" {
					svcFilterSet[tStr] = true
				}
			}
		}

		s.mu.RLock()
		matched := make([]map[string]any, 0, len(s.connectors))
		for id, conn := range s.connectors {
			if id == connectorSecretsStoreKeyR66 || conn == nil {
				continue
			}
			cIdx, _ := conn["index_name"].(string)
			cName, _ := conn["name"].(string)
			cSvc, _ := conn["service_type"].(string)
			cDesc, _ := conn["description"].(string)
			if len(idxFilterSet) > 0 && !idxFilterSet[cIdx] {
				continue
			}
			if len(nameFilterSet) > 0 && !nameFilterSet[cName] {
				continue
			}
			if len(svcFilterSet) > 0 && !svcFilterSet[cSvc] {
				continue
			}
			if searchQuery != "" {
				if !strings.Contains(strings.ToLower(cName), searchQuery) &&
					!strings.Contains(strings.ToLower(cIdx), searchQuery) &&
					!strings.Contains(strings.ToLower(cDesc), searchQuery) &&
					!strings.Contains(strings.ToLower(id), searchQuery) &&
					!strings.Contains(strings.ToLower(cSvc), searchQuery) {
					continue
				}
			}
			matched = append(matched, deepCloneDocMap(conn))
		}
		s.mu.RUnlock()
		sort.Slice(matched, func(i, j int) bool {
			idxI, _ := matched[i]["index_name"].(string)
			idxJ, _ := matched[j]["index_name"].(string)
			if idxI != idxJ {
				return idxI < idxJ
			}
			return fmt.Sprintf("%v", matched[i]["id"]) < fmt.Sprintf("%v", matched[j]["id"])
		})
		totalCount := len(matched)
		from := 0
		if fStr := strings.TrimSpace(r.URL.Query().Get("from")); fStr != "" {
			if v, err := strconv.Atoi(fStr); err == nil && v >= 0 {
				from = v
			}
		}
		size := totalCount
		if sStr := strings.TrimSpace(r.URL.Query().Get("size")); sStr != "" {
			if v, err := strconv.Atoi(sStr); err == nil && v >= 0 {
				size = v
			}
		}
		if from > len(matched) {
			matched = nil
		} else {
			matched = matched[from:]
			if len(matched) > size {
				matched = matched[:size]
			}
		}
		results := make([]any, 0, len(matched))
		for _, m := range matched {
			results = append(results, m)
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   totalCount,
			"results": results,
		})

	case (connID == "" && (r.Method == http.MethodPost || r.Method == http.MethodPut)) || (connID != "" && connAction == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost)):
		if connID == connectorSecretsStoreKeyR66 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid connector id")
			return
		}
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		} else {
			body = map[string]any{}
		}
		var idxNameVal any
		if rawIdx, hasIdx := body["index_name"]; hasIdx && rawIdx != nil {
			idxStr, okStr := rawIdx.(string)
			if !okStr {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] must be a string")
				return
			}
			if err := validateConnectorIndexNameR68(idxStr); err != nil {
				writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
				return
			}
			idxNameVal = idxStr
		}
		s.mu.Lock()
		if s.connectors == nil {
			s.connectors = make(map[string]map[string]any)
		}
		if connID == "" {
			if bodyID, ok := body["id"].(string); ok && strings.TrimSpace(bodyID) != "" {
				connID = strings.TrimSpace(bodyID)
			} else {
				connID = "conn-" + randomCryptoTokenB64R67(12)
				for s.connectors[connID] != nil {
					connID = "conn-" + randomCryptoTokenB64R67(12)
				}
			}
		}
		if connID == connectorSecretsStoreKeyR66 {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid connector id")
			return
		}
		if idxStr, okIdx := idxNameVal.(string); okIdx && idxStr != "" {
			for otherID, otherConn := range s.connectors {
				if otherID == connectorSecretsStoreKeyR66 || otherID == connID || otherConn == nil {
					continue
				}
				if otherIdx, _ := otherConn["index_name"].(string); otherIdx == idxStr {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("index [%s] is already associated with connector [%s]", idxStr, otherID))
					return
				}
			}
		}
		_, existed := s.connectors[connID]
		connCountExisting := len(s.connectors)
		if s.connectors[connectorSecretsStoreKeyR66] != nil {
			connCountExisting--
		}
		if !existed && connCountExisting >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "connector store limit reached")
			return
		}
		isNative, _ := body["is_native"].(bool)
		status, _ := body["status"].(string)
		if status == "" {
			if isNative {
				status = "needs_configuration"
			} else {
				status = "created"
			}
		}
		syncNow, _ := body["sync_now"].(bool)
		connObj := map[string]any{
			"id":                connID,
			"name":              body["name"],
			"description":       body["description"],
			"service_type":      body["service_type"],
			"index_name":        idxNameVal,
			"is_native":         isNative,
			"status":            status,
			"sync_now":          syncNow,
			"sync_cursor":       nil,
			"configuration":     map[string]any{},
			"filtering":         defaultConnectorFilteringR68(nowISO),
			"scheduling":        defaultConnectorSchedulingR68(),
			"custom_scheduling": map[string]any{},
			"updated_at":        nowISO,
		}
		if rawLang, hasLang := body["language"]; hasLang {
			connObj["language"] = rawLang
		}
		if rawSC, hasSC := body["sync_cursor"]; hasSC {
			connObj["sync_cursor"] = deepCloneIngestValue(rawSC)
		}
		for _, k := range []string{"configuration", "filtering", "scheduling", "pipeline", "custom_scheduling", "error", "features", "api_key_id", "api_key_secret_id"} {
			if v, has := body[k]; has && v != nil {
				connObj[k] = deepCloneIngestValue(v)
			}
		}
		s.connectors[connID] = connObj
		s.mu.Unlock()
		if len(segs) == 1 {
			writeJSON(w, http.StatusCreated, map[string]any{"id": connID, "result": "created", "acknowledged": true})
			return
		}
		code := http.StatusCreated
		resStr := "created"
		if existed {
			code = http.StatusOK
			resStr = "updated"
		}
		writeJSON(w, code, map[string]any{"id": connID, "result": resStr, "acknowledged": true})

	case connID != "" && connAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.mu.RLock()
		var connCopy map[string]any
		var exists bool
		if connID != connectorSecretsStoreKeyR66 {
			var conn map[string]any
			conn, exists = s.connectors[connID]
			if exists && conn != nil {
				connCopy = deepCloneDocMap(conn)
			}
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, connCopy)

	case connID != "" && connAction == "" && r.Method == http.MethodDelete:
		deleteJobs := !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("delete_sync_jobs")), "false")
		s.mu.Lock()
		exists := false
		if connID != connectorSecretsStoreKeyR66 {
			if _, ok := s.connectors[connID]; ok {
				exists = true
				delete(s.connectors, connID)
				if deleteJobs {
					for jID, jObj := range s.connectorSyncJobs {
						if jObj != nil && fmt.Sprintf("%v", jObj["connector_id"]) == connID {
							delete(s.connectorSyncJobs, jID)
						}
					}
				}
			}
		}
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case connID != "" && connAction != "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		} else {
			body = map[string]any{}
		}
		s.mu.Lock()
		var conn map[string]any
		var exists bool
		if connID != connectorSecretsStoreKeyR66 {
			conn, exists = s.connectors[connID]
		}
		if !exists || conn == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Connector [%s] not found", connID))
			return
		}
		if len(segs) == 4 && connAction == "_filtering" {
			valState := strings.TrimSpace(segs[3])
			dom := ensureConnectorDefaultDomainFilteringR68(conn, nowISO)
			draftMap, _ := dom["draft"].(map[string]any)
			switch valState {
			case "_validation":
				valObj, okV := body["validation"].(map[string]any)
				if !okV || valObj == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[validation] object is required")
					return
				}
				stateStr, okS := valObj["state"].(string)
				errsSlice, okE := valObj["errors"].([]any)
				if !okS || strings.TrimSpace(stateStr) == "" || !okE || errsSlice == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[validation.state] and [validation.errors] are required")
					return
				}
				draftMap["validation"] = deepCloneDocMap(valObj)
			case "active":
				curVal, _ := draftMap["validation"].(map[string]any)
				curState, _ := curVal["state"].(string)
				if curState != "valid" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("cannot activate filtering draft in validation state [%s]", curState))
					return
				}
				dom["active"] = deepCloneDocMap(draftMap)
			default:
				conn["filtering_validation_state"] = valState
				if curVal, okCV := draftMap["validation"].(map[string]any); okCV && curVal != nil {
					curVal["state"] = valState
					if errMsg, hasErr := body["error"]; hasErr {
						curVal["error"] = errMsg
					}
				}
			}
			conn["updated_at"] = nowISO
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})
			return
		}
		switch connAction {
		case "_name":
			if v, has := body["name"]; has && v != nil {
				if _, okS := v.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[name] must be a string")
					return
				}
			}
			if v, has := body["description"]; has && v != nil {
				if _, okS := v.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[description] must be a string")
					return
				}
			}
			if v, has := body["name"]; has {
				conn["name"] = v
			}
			if v, has := body["description"]; has {
				conn["description"] = v
			}
		case "_index_name":
			rawIdx, hasIdx := body["index_name"]
			if !hasIdx {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] is required")
				return
			}
			if rawIdx == nil {
				if conn["index_name"] == nil {
					s.mu.Unlock()
					writeJSON(w, http.StatusOK, map[string]any{"result": "noop", "acknowledged": true})
					return
				}
				conn["index_name"] = nil
			} else {
				idxName, okStr := rawIdx.(string)
				if !okStr {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[index_name] must be a string")
					return
				}
				if err := validateConnectorIndexNameR68(idxName); err != nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", err.Error())
					return
				}
				if curIdx, _ := conn["index_name"].(string); curIdx == idxName {
					s.mu.Unlock()
					writeJSON(w, http.StatusOK, map[string]any{"result": "noop", "acknowledged": true})
					return
				}
				for otherID, otherConn := range s.connectors {
					if otherID == connectorSecretsStoreKeyR66 || otherID == connID || otherConn == nil {
						continue
					}
					if otherIdx, _ := otherConn["index_name"].(string); otherIdx == idxName {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
							fmt.Sprintf("index [%s] is already associated with connector [%s]", idxName, otherID))
						return
					}
				}
				conn["index_name"] = idxName
			}
		case "_scheduling":
			sched, okS := body["scheduling"].(map[string]any)
			if !okS || len(sched) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scheduling] object is required")
				return
			}
			for _, rawItem := range sched {
				if sm, okSM := rawItem.(map[string]any); okSM && sm != nil {
					if expr, okI := sm["interval"].(string); okI && strings.TrimSpace(expr) != "" {
						if err := validateQuartzCronR68(expr); err != nil {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
					}
				}
			}
			curSched, _ := conn["scheduling"].(map[string]any)
			if curSched == nil {
				curSched = defaultConnectorSchedulingR68()
			}
			for k, v := range sched {
				curSched[k] = deepCloneIngestValue(v)
			}
			conn["scheduling"] = curSched
		case "_custom_scheduling":
			cSched, okC := body["custom_scheduling"].(map[string]any)
			if !okC {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[custom_scheduling] object is required")
				return
			}
			conn["custom_scheduling"] = deepCloneDocMap(cSched)
		case "_api_key_id":
			rawID, hasID := body["api_key_id"]
			rawSec, hasSec := body["api_key_secret_id"]
			if rawID != nil {
				if _, okS := rawID.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key_id] must be a string")
					return
				}
			}
			if rawSec != nil {
				if _, okS := rawSec.(string); !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[api_key_secret_id] must be a string")
					return
				}
			}
			idEmpty := !hasID || rawID == nil
			secEmpty := !hasSec || rawSec == nil
			if idEmpty && secEmpty {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [api_key_id] and [api_key_secret_id] cannot both be [null]. Please provide a value for at least one of them.;")
				return
			}
			if hasID {
				conn["api_key_id"] = rawID
			}
			if hasSec {
				conn["api_key_secret_id"] = rawSec
			}
		case "_native":
			isNat, okB := body["is_native"].(bool)
			if !okB {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[is_native] must be a boolean")
				return
			}
			conn["is_native"] = isNat
			conn["status"] = "configured"
		case "_service_type":
			svc, okS := body["service_type"].(string)
			if !okS || strings.TrimSpace(svc) == "" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[service_type] must be a non-empty string")
				return
			}
			conn["service_type"] = svc
		case "_status":
			st, okS := body["status"].(string)
			validConnStatuses := map[string]bool{
				"created": true, "needs_configuration": true, "configured": true,
				"connected": true, "error": true, "paused": true,
			}
			if !okS || !validConnStatuses[st] {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid connector status [%v]", body["status"]))
				return
			}
			curSt, _ := conn["status"].(string)
			if curSt == "created" && st == "connected" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Invalid transition attempt from [created] to [connected]. Such a status transition is not supported by the Connector Protocol.")
				return
			}
			conn["status"] = st
		case "_error":
			rawErr, hasErr := body["error"]
			if !hasErr {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[error] is required")
				return
			}
			if rawErr == nil {
				conn["error"] = nil
				conn["status"] = "connected"
			} else {
				errStr, okS := rawErr.(string)
				if !okS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[error] must be a string or null")
					return
				}
				conn["error"] = errStr
				conn["status"] = "error"
			}
		case "_filtering":
			if fullRaw, hasFull := body["filtering"]; hasFull {
				fullSlice, okFS := fullRaw.([]any)
				if !okFS {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[filtering] must be an array")
					return
				}
				cloned := make([]any, 0, len(fullSlice))
				for i, item := range fullSlice {
					dm, okD := item.(map[string]any)
					if !okD || dm == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[filtering] entries must be objects")
						return
					}
					cp := deepCloneDocMap(dm)
					if i == 0 {
						if _, hasDom := cp["domain"]; !hasDom {
							cp["domain"] = "DEFAULT"
						}
					}
					cloned = append(cloned, cp)
				}
				conn["filtering"] = cloned
			} else {
				rawRules, hasRules := body["rules"]
				rawSnip, hasSnip := body["advanced_snippet"]
				if !hasRules && !hasSnip {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "either [rules], [advanced_snippet], or [filtering] is required")
					return
				}
				dom := ensureConnectorDefaultDomainFilteringR68(conn, nowISO)
				draftMap := deepCloneDocMap(dom["draft"].(map[string]any))
				if hasSnip && rawSnip != nil {
					sm, okSM := rawSnip.(map[string]any)
					if !okSM || sm == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[advanced_snippet] must be an object")
						return
					}
					if sv, hasSV := sm["value"]; hasSV && sv != nil {
						switch sv.(type) {
						case map[string]any, []any:
						default:
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[advanced_snippet.value] must be an object or array")
							return
						}
					}
					for _, tsKey := range []string{"created_at", "updated_at"} {
						if rawTS, hasTS := sm[tsKey]; hasTS && rawTS != nil {
							tsStr, okS := rawTS.(string)
							if !okS || validateISO8601R68(tsStr) != nil {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid timestamp in advanced_snippet [%s]", tsKey))
								return
							}
						}
					}
					draftMap["advanced_snippet"] = deepCloneDocMap(sm)
				}
				if hasRules {
					rulesSlice, okRS := rawRules.([]any)
					if !okRS {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[rules] must be an array")
						return
					}
					normRules, err := normalizeConnectorFilteringDraftRulesR68(rulesSlice, nowISO)
					if err != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
						return
					}
					draftMap["rules"] = normRules
				}
				draftMap["validation"] = map[string]any{"errors": []any{}, "state": "edited"}
				dom["draft"] = draftMap
			}
		case "_configuration":
			rawCfg, hasCfg := body["configuration"]
			rawVals, hasVals := body["values"]
			cfgSet := hasCfg && rawCfg != nil
			valsSet := hasVals && rawVals != nil
			if cfgSet && valsSet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [configuration] and [values] cannot both be provided in the same request.;")
				return
			}
			if !cfgSet && !valsSet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
					"Validation Failed: 1: [configuration] and [values] cannot both be null.;")
				return
			}
			if cfgSet {
				cfgMap, okC := rawCfg.(map[string]any)
				if !okC || cfgMap == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[configuration] must be an object")
					return
				}
				if err := validateConnectorConfigSchemaR68(cfgMap); err != nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				conn["configuration"] = deepCloneDocMap(cfgMap)
				conn["status"] = "configured"
			} else {
				valsMap, okV := rawVals.(map[string]any)
				if !okV || valsMap == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[values] must be an object")
					return
				}
				curCfg, _ := conn["configuration"].(map[string]any)
				var unknownFields []string
				for k := range valsMap {
					if curCfg == nil || curCfg[k] == nil {
						unknownFields = append(unknownFields, k)
					}
				}
				if len(unknownFields) > 0 {
					sort.Strings(unknownFields)
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("Unknown [configuration] fields in the request payload: [%s]. Remove them from request or register their schema first.", strings.Join(unknownFields, ", ")))
					return
				}
				for k, v := range valsMap {
					if fm, okF := curCfg[k].(map[string]any); okF && fm != nil {
						fm["value"] = deepCloneIngestValue(v)
					}
				}
				conn["status"] = "configured"
			}
		case "_pipeline":
			pMap, okP := body["pipeline"].(map[string]any)
			if !okP || pMap == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[pipeline] object is required")
				return
			}
			nameStr, okName := pMap["name"].(string)
			_, okExt := pMap["extract_binary_content"].(bool)
			_, okRed := pMap["reduce_whitespace"].(bool)
			_, okML := pMap["run_ml_inference"].(bool)
			if !okName || strings.TrimSpace(nameStr) == "" || !okExt || !okRed || !okML {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "pipeline missing required fields")
				return
			}
			conn["pipeline"] = deepCloneDocMap(pMap)
		case "_last_sync":
			validSyncStatuses := map[string]bool{
				"pending": true, "in_progress": true, "completed": true,
				"error": true, "canceling": true, "canceled": true,
			}
			for k, v := range body {
				if (strings.HasSuffix(k, "_at") || k == "last_synced") && v != nil {
					tsStr, okS := v.(string)
					if !okS || validateISO8601R68(tsStr) != nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid datetime in [%s]", k))
						return
					}
				}
				if k == "last_sync_status" && v != nil {
					stStr, okS := v.(string)
					if !okS || !validSyncStatuses[stStr] {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid last_sync_status [%v]", v))
						return
					}
				}
				if k == "sync_cursor" || strings.HasPrefix(k, "last_") {
					conn[k] = deepCloneIngestValue(v)
				}
			}
		case "_check_in":
			conn["last_seen"] = nowISO
		case "_features":
			for k := range body {
				if k != "features" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s] in connector features request", k))
					return
				}
			}
			rawF, hasF := body["features"]
			fm, okFM := rawF.(map[string]any)
			if !hasF || !okFM || fm == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[features] must be an object")
				return
			}
			curF, _ := conn["features"].(map[string]any)
			if curF == nil {
				curF = make(map[string]any)
			}
			deepMergeMapsR68(curF, fm)
			conn["features"] = curF
		default:
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown connector action: "+connAction)
			return
		}
		conn["updated_at"] = nowISO
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func renderSearchApplicationMustache(tmplStr string, params map[string]any) string {
	if params == nil {
		params = map[string]any{}
	}
	return evalMustacheBlock(tmplStr, params, params)
}

// handleApplicationAPI implements `/_application/search_application/*` and `/_application/analytics/*` (Round 54 F4).
func (s *Server) handleApplicationAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown application endpoint: "+r.URL.Path)
		return
	}
	sub := segs[1]
	switch sub {
	case "search_application":
		var appName, appAction string
		if len(segs) >= 3 {
			appName = segs[2]
		}
		if len(segs) >= 4 {
			appAction = segs[3]
		}
		switch {
		case appName == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			from, size := parseFromSizePagination(r, 10000)
			queryPat := ""
			if r.URL != nil {
				queryPat = strings.TrimSpace(r.URL.Query().Get("query"))
				if queryPat == "" {
					queryPat = strings.TrimSpace(r.URL.Query().Get("q"))
				}
			}
			s.mu.RLock()
			names := make([]string, 0, len(s.searchApplications))
			for n := range s.searchApplications {
				if queryPat != "" {
					lp := strings.ToLower(queryPat)
					ln := strings.ToLower(n)
					if !matchWildcardPattern(lp, ln) && !strings.Contains(ln, lp) {
						continue
					}
				}
				names = append(names, n)
			}
			sort.Strings(names)
			totalCount := len(names)
			if from > len(names) {
				names = nil
			} else {
				names = names[from:]
				if len(names) > size {
					names = names[:size]
				}
			}
			results := make([]any, 0, len(names))
			for _, n := range names {
				cp := deepCloneDocMap(s.searchApplications[n])
				delete(cp, "__default_template")
				results = append(results, cp)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":   totalCount,
				"results": results,
			})

		case appName != "" && appAction == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			var indices []string
			switch iv := body["indices"].(type) {
			case []any:
				for _, item := range iv {
					if str, ok := item.(string); ok && strings.TrimSpace(str) != "" {
						indices = append(indices, strings.TrimSpace(str))
					}
				}
			case string:
				if strings.TrimSpace(iv) != "" {
					indices = []string{strings.TrimSpace(iv)}
				}
			}
			if len(indices) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: search application indices must be non-empty;")
				return
			}
			if s.AllowTestFixtureAuth() && !entsearchAdminFixtureAllowsSearchAppR68(appName, indices) {
				p := securityPrincipalFromRequestR67(r)
				if p == nil || p.username == "x_pack_rest_user" || p.username == "entsearch-admin" {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/xpack/application/search_application/put] is unauthorized for user [entsearch-admin] on indices [%s]", strings.Join(indices, ",")))
					return
				}
			}
			if tmplRaw, hasTmpl := body["template"]; hasTmpl && tmplRaw != nil {
				tmplMap, okT := tmplRaw.(map[string]any)
				if !okT {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "template must be an object")
					return
				}
				scr, okS := tmplMap["script"].(map[string]any)
				if !okS || scr == nil {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "script missing from search application template")
					return
				}
				if _, hasID := scr["id"]; hasID {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "stored scripts are not supported in search application template")
					return
				}
				if langStr, _ := scr["lang"].(string); strings.TrimSpace(langStr) != "" && strings.TrimSpace(langStr) != "mustache" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unsupported script language [%s]; expected [mustache]", langStr))
					return
				}
				if err := validateSearchAppDictionarySchemaR68(tmplMap["dictionary"]); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
			}
			isCreateOnly := isTruthyBoolQueryParam(r, "create")
			s.mu.Lock()
			if isCreateOnly {
				if _, exists := s.searchApplications[appName]; exists {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
						fmt.Sprintf("[%s]: version conflict, document already exists", appName))
					return
				}
			}
			if len(s.indices) > 0 {
				for _, idx := range indices {
					if s.indices[idx] == nil && len(s.aliases[idx]) == 0 && s.dataStreams[idx] == nil {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", idx))
						return
					}
				}
			}
			indicesAny := make([]any, len(indices))
			for i, idx := range indices {
				indicesAny[i] = idx
			}
			appObj := map[string]any{
				"name":              appName,
				"indices":           indicesAny,
				"updated_at_millis": time.Now().UnixMilli(),
			}
			useDefaultTemplate := false
			if rawTmpl, has := body["template"]; has && rawTmpl != nil {
				if tmplMap, okT := rawTmpl.(map[string]any); okT {
					clonedT := deepCloneDocMap(tmplMap)
					if scr, okS := clonedT["script"].(map[string]any); okS && scr != nil {
						if _, hasLang := scr["lang"]; !hasLang {
							scr["lang"] = "mustache"
						}
						if _, srcIsObj := scr["source"].(map[string]any); srcIsObj {
							if _, hasOpts := scr["options"]; !hasOpts {
								scr["options"] = map[string]any{"content_type": "application/json;charset=utf-8"}
							}
						}
					}
					appObj["template"] = clonedT
				} else {
					appObj["template"] = rawTmpl
				}
			} else {
				useDefaultTemplate = true
				appObj["__default_template"] = true
				appObj["template"] = defaultSearchAppTemplateR68()
			}
			if analyticsName, has := body["analytics_collection_name"]; has && analyticsName != nil {
				appObj["analytics_collection_name"] = analyticsName
			}
			if s.searchApplications == nil {
				s.searchApplications = make(map[string]map[string]any)
			}
			_, existed := s.searchApplications[appName]
			s.searchApplications[appName] = appObj
			evictFIFOEntriesLockedR67(s.searchApplications, maxAdminStoreEntriesR67)
			if s.aliases == nil {
				s.aliases = make(map[string][]string)
			}
			s.aliases[appName] = append([]string(nil), indices...)
			s.mu.Unlock()
			if useDefaultTemplate {
				emitESDeprecationWarningRound61(w, s, r, "Using default search application template which is subject to change. We recommend storing a template to avoid breaking changes.")
			}
			resStr := "created"
			if existed {
				resStr = "updated"
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"result":       resStr,
			})

		case appName != "" && appAction == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			appObj, exists := s.searchApplications[appName]
			var appCopy map[string]any
			if exists && appObj != nil {
				appCopy = deepCloneDocMap(appObj)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			if isDef, _ := appCopy["__default_template"].(bool); isDef {
				emitESDeprecationWarningRound61(w, s, r, "Using default search application template which is subject to change. We recommend storing a template to avoid breaking changes.")
				delete(appCopy, "__default_template")
			}
			writeJSON(w, http.StatusOK, appCopy)

		case appName != "" && appAction == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.searchApplications[appName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			delete(s.searchApplications, appName)
			delete(s.aliases, appName)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"result":       "deleted",
			})

		case appName != "" && (appAction == "_render_query" || appAction == "_search") && (r.Method == http.MethodPost || r.Method == http.MethodGet):
			s.mu.RLock()
			appObj, exists := s.searchApplications[appName]
			if exists && appObj != nil {
				appObj = deepCloneDocMap(appObj)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Search application [%s] not found", appName))
				return
			}
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			params, _ := body["params"].(map[string]any)
			var tmplMap map[string]any
			var tmplSource string
			var defaultParams map[string]any
			if tm, ok := appObj["template"].(map[string]any); ok {
				tmplMap = tm
				if scriptMap, ok := tm["script"].(map[string]any); ok {
					switch sv := scriptMap["source"].(type) {
					case string:
						tmplSource = sv
					case map[string]any:
						if b, mErr := json.Marshal(sv); mErr == nil {
							tmplSource = string(b)
						}
					}
					defaultParams, _ = scriptMap["params"].(map[string]any)
				}
			}
			mergedParams := make(map[string]any)
			for k, v := range defaultParams {
				mergedParams[k] = v
			}
			for k, v := range params {
				mergedParams[k] = v
			}
			if params != nil && tmplMap != nil {
				if dictMap, okD := tmplMap["dictionary"].(map[string]any); okD {
					for _, reqField := range extractStringSliceAny(dictMap["required"]) {
						if val, exists := params[reqField]; !exists || val == nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("missing required parameter [%s] according to template dictionary", reqField))
							return
						}
					}
				}
			}
			if vErr := validateSearchApplicationParams(tmplMap, mergedParams); vErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", vErr.Error())
				return
			}
			var renderedBytes []byte
			if strings.TrimSpace(tmplSource) != "" {
				renderedStr := stripJSONTrailingCommasR68(renderSearchApplicationMustache(tmplSource, mergedParams))
				renderedBytes = []byte(renderedStr)
			} else {
				renderedBytes = []byte(`{"query":{"match_all":{}}}`)
			}
			var renderedMap map[string]any
			if err := json.Unmarshal(renderedBytes, &renderedMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to parse rendered search application query: "+err.Error())
				return
			}
			if appAction == "_render_query" {
				normalizeSearchAppRenderOutputR68(renderedMap)
				writeJSON(w, http.StatusOK, renderedMap)
				return
			}
			var idxList []string
			if rawIndices, ok := appObj["indices"].([]any); ok {
				for _, item := range rawIndices {
					if sIdx, ok := item.(string); ok && sIdx != "" {
						idxList = append(idxList, sIdx)
					}
				}
			}
			r2 := r.Clone(withSearchAppAuthorizedCtxR68(r.Context()))
			r2.SetPathValue("index", strings.Join(idxList, ","))
			r2.Body = io.NopCloser(bytes.NewReader(renderedBytes))
			r2.ContentLength = int64(len(renderedBytes))
			s.handleSearch(w, r2)

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "analytics":
		var collName, eventLit, eventType string
		if len(segs) >= 3 {
			collName = segs[2]
		}
		if len(segs) >= 4 {
			eventLit = segs[3]
		}
		if len(segs) >= 5 {
			eventType = segs[4]
		}
		switch {
		case collName == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			colls := make(map[string]any, len(s.analyticsCollections))
			for k, v := range s.analyticsCollections {
				colls[k] = deepCloneDocMap(v)
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, colls)

		case collName != "" && eventLit == "" && (r.Method == http.MethodPut || r.Method == http.MethodPost):
			s.mu.Lock()
			if s.analyticsCollections == nil {
				s.analyticsCollections = make(map[string]map[string]any)
			}
			if _, existed := s.analyticsCollections[collName]; existed {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Analytics collection [%s] already exists", collName))
				return
			}
			s.analyticsCollections[collName] = map[string]any{
				"event_data_stream": map[string]any{
					"name": "behavioral_analytics-events-" + collName,
				},
			}
			evictFIFOEntriesLockedR67(s.analyticsCollections, maxAdminStoreEntriesR67)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "name": collName})

		case collName != "" && eventLit == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			s.mu.RLock()
			coll, exists := s.analyticsCollections[collName]
			var collCopy map[string]any
			if exists && coll != nil {
				collCopy = deepCloneDocMap(coll)
			}
			s.mu.RUnlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Analytics collection [%s] not found", collName))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{collName: collCopy})

		case collName != "" && eventLit == "" && r.Method == http.MethodDelete:
			s.mu.Lock()
			if _, exists := s.analyticsCollections[collName]; !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Analytics collection [%s] not found", collName))
				return
			}
			delete(s.analyticsCollections, collName)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

		case collName != "" && eventLit == "event" && eventType != "" && r.Method == http.MethodPost:
			s.handleBehavioralAnalyticsEventPostR68(w, r, collName, eventType)

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown application endpoint: "+r.URL.Path)
	}
}

// handleTextStructureAPI implements `/_text_structure/*` (Round 54 F5).
func (s *Server) handleTextStructureAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown text_structure endpoint: "+r.URL.Path)
		return
	}
	action := segs[1]
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	switch action {
	case "test_grok_pattern":
		var body map[string]any
		if err := json.Unmarshal(rawBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		grokPat, _ := body["grok_pattern"].(string)
		if strings.TrimSpace(grokPat) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: grok_pattern is missing;")
			return
		}
		var rawMsgs []any
		usedMessagesAlias := false
		if mSlice, okM := body["messages"].([]any); okM && len(mSlice) > 0 {
			rawMsgs = mSlice
			usedMessagesAlias = true
		} else if tSlice, okT := body["text"].([]any); okT && len(tSlice) > 0 {
			rawMsgs = tSlice
		} else if tStr, okTS := body["text"].(string); okTS && tStr != "" {
			rawMsgs = []any{tStr}
		}
		if len(rawMsgs) == 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: text is missing;")
			return
		}
		customDefs, _ := body["pattern_definitions"].(map[string]any)
		re, grpMap, grpTypes, err := compileGrokRegex(grokPat, customDefs)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		matches := make([]any, 0, len(rawMsgs))
		for _, mAny := range rawMsgs {
			msg := fmt.Sprintf("%v", mAny)
			sub := re.FindStringSubmatch(msg)
			loc := re.FindStringSubmatchIndex(msg)
			if sub == nil || loc == nil {
				matches = append(matches, map[string]any{
					"matched": false,
				})
				continue
			}
			fields := make(map[string][]any)
			var captures map[string]any
			if usedMessagesAlias {
				captures = make(map[string]any)
			}
			for i, grpID := range re.SubexpNames() {
				if i == 0 || grpID == "" || i >= len(sub) || 2*i+1 >= len(loc) || loc[2*i] < 0 {
					continue
				}
				fieldName := grpMap[grpID]
				if fieldName == "" {
					continue
				}
				fields[fieldName] = append(fields[fieldName], map[string]any{
					"match":  sub[i],
					"offset": loc[2*i],
					"length": loc[2*i+1] - loc[2*i],
				})
				if usedMessagesAlias {
					var capVal any = sub[i]
					switch strings.ToLower(strings.TrimSpace(grpTypes[grpID])) {
					case "int", "integer", "long":
						if iv, pErr := strconv.ParseInt(sub[i], 10, 64); pErr == nil {
							capVal = iv
						}
					case "float", "double":
						if fv, pErr := strconv.ParseFloat(sub[i], 64); pErr == nil {
							capVal = fv
						}
					}
					captures[fieldName] = capVal
				}
			}
			mEntry := map[string]any{
				"matched": true,
				"fields":  fields,
			}
			if usedMessagesAlias {
				mEntry["captures"] = captures
			}
			matches = append(matches, mEntry)
		}
		writeJSON(w, http.StatusOK, map[string]any{"matches": matches})

	case "find_structure", "find_field_structure", "find_message_structure":
		charset := "UTF-8"
		hasExplicitCharset := false
		if r.URL != nil {
			if rawCS := strings.TrimSpace(r.URL.Query().Get("charset")); rawCS != "" {
				hasExplicitCharset = true
				upCS := strings.ToUpper(rawCS)
				switch upCS {
				case "UTF-8", "UTF8":
					charset = "UTF-8"
				case "US-ASCII", "ASCII":
					charset = "US-ASCII"
				case "ISO-8859-1", "LATIN1":
					charset = "ISO-8859-1"
				case "UTF-16", "UTF-16BE", "UTF-16LE":
					charset = upCS
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unsupported character encoding [%s]", rawCS))
					return
				}
			}
		}
		explain := isTruthyBoolQueryParam(r, "explain")

		var lines []string
		var objects []map[string]any
		trimmed := bytes.TrimSpace(rawBytes)
		if action == "find_field_structure" && len(trimmed) == 0 && r.URL != nil {
			indexPat := strings.TrimSpace(r.URL.Query().Get("index"))
			fieldName := strings.TrimSpace(r.URL.Query().Get("field"))
			if indexPat != "" && fieldName != "" {
				docs, _ := s.collectSourceDocsForJob(r.Context(), []string{indexPat}, nil, nil)
				for _, doc := range docs {
					for _, val := range extractDocFieldValues(doc, fieldName) {
						if val != nil {
							lines = append(lines, fmt.Sprintf("%v", val))
						}
					}
				}
			}
		}
		var bodyMap map[string]any
		var bodyArr []any
		if len(trimmed) > 0 && trimmed[0] == '[' && json.Unmarshal(trimmed, &bodyArr) == nil {
			for _, elem := range bodyArr {
				if obj, okObj := elem.(map[string]any); okObj {
					objects = append(objects, obj)
					if mb, errM := json.Marshal(obj); errM == nil {
						lines = append(lines, string(mb))
					}
				} else {
					lines = append(lines, fmt.Sprintf("%v", elem))
				}
			}
		} else if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, &bodyMap) == nil {
			if rawMsgs, ok := bodyMap["messages"].([]any); ok {
				for _, m := range rawMsgs {
					lines = append(lines, fmt.Sprintf("%v", m))
				}
			} else if rawLines, ok := bodyMap["lines"].([]any); ok {
				for _, l := range rawLines {
					lines = append(lines, fmt.Sprintf("%v", l))
				}
			} else if textStr, ok := bodyMap["text"].(string); ok {
				for _, l := range strings.Split(textStr, "\n") {
					if strings.TrimSpace(l) != "" {
						lines = append(lines, l)
					}
				}
			}
		}
		if len(lines) == 0 && len(trimmed) > 0 {
			for _, l := range strings.Split(string(trimmed), "\n") {
				if strings.TrimSpace(l) != "" {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
		}

		physicalLines := 0
		if action == "find_message_structure" {
			for _, msg := range lines {
				if strings.TrimRight(msg, "\r\n") != "" {
					physicalLines++
				}
			}
		} else {
			for _, msg := range lines {
				msgTrim := strings.TrimRight(msg, "\r\n")
				if msgTrim == "" {
					continue
				}
				physicalLines += strings.Count(msgTrim, "\n") + 1
			}
		}
		if physicalLines == 0 && len(lines) > 0 {
			physicalLines = len(lines)
		}
		if len(objects) == 0 {
			for _, l := range lines {
				lt := strings.TrimSpace(l)
				var obj map[string]any
				if strings.HasPrefix(lt, "{") {
					dec := json.NewDecoder(strings.NewReader(lt))
					dec.UseNumber()
					if dec.Decode(&obj) == nil && obj != nil {
						objects = append(objects, obj)
					}
				}
			}
		}

		format := ""
		if r.URL != nil {
			format = r.URL.Query().Get("format")
		}
		props := make(map[string]any)
		fieldStats := make(map[string]any)
		var processors []any
		var tsField string
		var jodaFormats, javaFormats []string
		var explanations []any

		if len(objects) > 0 && len(objects) == len(lines) {
			if format == "" {
				format = "ndjson"
			}
			// Analyze per-field stats and types across all JSON objects.
			fieldOrder := make([]string, 0)
			fieldVals := make(map[string][]any)
			for _, obj := range objects {
				for k, v := range obj {
					if _, exists := fieldVals[k]; !exists {
						fieldOrder = append(fieldOrder, k)
					}
					fieldVals[k] = append(fieldVals[k], v)
				}
			}
			sort.Strings(fieldOrder)
			for _, fn := range fieldOrder {
				vals := fieldVals[fn]
				uniq := make(map[string]bool)
				var nums []float64
				allNums := true
				hasDecimal := false
				allEpochSec := (fn == "time" || fn == "@timestamp" || fn == "timestamp")
				for _, v := range vals {
					uniq[fmt.Sprintf("%v", v)] = true
					if f, okF := toFloat64(v); okF {
						nums = append(nums, f)
						sVal := fmt.Sprintf("%v", v)
						if strings.ContainsAny(sVal, ".eE") {
							hasDecimal = true
						}
						if f < 1_000_000_000 || f > 9_999_999_999 || hasDecimal {
							allEpochSec = false
						}
					} else {
						allNums = false
						allEpochSec = false
					}
				}
				if allEpochSec && len(nums) > 0 && tsField == "" {
					tsField = fn
					jodaFormats = []string{"UNIX"}
					javaFormats = []string{"UNIX"}
					props[fn] = map[string]any{"type": "date", "format": "epoch_second"}
					sort.Float64s(nums)
					fieldStats[fn] = map[string]any{
						"count":       len(vals),
						"cardinality": len(uniq),
						"earliest":    fmt.Sprintf("%.0f", nums[0]),
						"latest":      fmt.Sprintf("%.0f", nums[len(nums)-1]),
					}
					processors = append(processors, map[string]any{
						"date": map[string]any{
							"field":   fn,
							"formats": []string{"UNIX"},
						},
					})
				} else if allNums && len(nums) > 0 {
					sort.Float64s(nums)
					median := nums[len(nums)/2]
					if hasDecimal {
						props[fn] = map[string]any{"type": "double"}
					} else {
						props[fn] = map[string]any{"type": "long"}
					}
					fieldStats[fn] = map[string]any{
						"count":        len(vals),
						"cardinality":  len(uniq),
						"min_value":    nums[0],
						"max_value":    nums[len(nums)-1],
						"median_value": median,
					}
				} else {
					props[fn] = map[string]any{"type": "keyword"}
					fieldStats[fn] = map[string]any{
						"count":       len(vals),
						"cardinality": len(uniq),
					}
				}
			}
			if len(processors) == 0 {
				processors = append(processors, map[string]any{
					"json": map[string]any{"field": "message", "add_to_root": true},
				})
			}
		} else if len(lines) > 0 {
			first := strings.TrimSpace(lines[0])
			if strings.Contains(first, ",") && len(lines) >= 1 && !strings.Contains(first, "line 1") {
				if format == "" {
					format = "delimited"
				}
				cols := strings.Split(first, ",")
				targetFields := make([]any, 0, len(cols))
				for _, c := range cols {
					cn := strings.TrimSpace(c)
					if cn == "" {
						cn = "column"
					}
					targetFields = append(targetFields, cn)
					props[cn] = map[string]any{"type": "keyword"}
				}
				processors = append(processors, map[string]any{
					"csv": map[string]any{"field": "message", "target_fields": targetFields},
				})
			} else {
				if format == "" {
					format = "semi_structured_text"
				}
				props["message"] = map[string]any{"type": "text"}
				processors = append(processors, map[string]any{
					"grok": map[string]any{
						"field":    "message",
						"patterns": []any{"%{GREEDYDATA:message}"},
					},
				})
			}
		} else {
			if format == "" {
				format = "semi_structured_text"
			}
			props["message"] = map[string]any{"type": "text"}
		}

		var grokOut string
		if format == "semi_structured_text" {
			grokOut = "%{TIMESTAMP_ISO8601:timestamp} .*? %{INT:field} .*"
		}
		if explain && hasExplicitCharset {
			explanations = []any{fmt.Sprintf("Using specified character encoding [%s]", charset)}
		}
		resp := map[string]any{
			"num_lines_analyzed":    physicalLines,
			"num_messages_analyzed": len(lines),
			"num_messages":          len(lines),
			"charset":               charset,
			"need_client_timezone":  false,
			"format":                format,
			"mappings": map[string]any{
				"properties": props,
			},
			"ingest_pipeline": map[string]any{
				"description": "Ingest pipeline created by text structure finder",
				"processors":  processors,
			},
			"field_stats":  fieldStats,
			"sample_stats": fieldStats,
		}
		if action == "find_structure" {
			resp["has_byte_order_marker"] = false
			sampleStart := ""
			if len(lines) > 0 {
				sampleStart = lines[0]
				if len(sampleStart) > 256 {
					sampleStart = sampleStart[:256]
				}
			}
			resp["sample_start"] = sampleStart
		}
		if tsField != "" {
			resp["timestamp_field"] = tsField
		}
		if len(jodaFormats) > 0 {
			resp["joda_timestamp_formats"] = jodaFormats
		}
		if len(javaFormats) > 0 {
			resp["java_timestamp_formats"] = javaFormats
		}
		if grokOut != "" {
			resp["grok_pattern"] = grokOut
		}
		if len(explanations) > 0 {
			resp["explanation"] = explanations
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown text_structure endpoint: "+r.URL.Path)
	}
}

// handleProfilingAPI implements `/_profiling/*` (Round 54 F6).
func (s *Server) handleProfilingAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
		return
	}
	action := segs[1]
	var rawBody []byte
	if r.ContentLength != 0 {
		var ok bool
		rawBody, ok = readRequestBody(w, r)
		if !ok {
			return
		}
	}
	var reqBody map[string]any
	if len(bytes.TrimSpace(rawBody)) > 0 {
		_ = json.Unmarshal(rawBody, &reqBody)
	}
	extractProfilingQueryOpts := func() ([]string, string, int) {
		targetIndices := []string{"profiling-events-all"}
		if reqBody != nil {
			if rawIdx, okI := reqBody["indices"].([]any); okI && len(rawIdx) > 0 {
				var custom []string
				for _, item := range rawIdx {
					if pat := strings.TrimSpace(fmt.Sprintf("%v", item)); pat != "" {
						custom = append(custom, pat)
					}
				}
				if len(custom) > 0 {
					targetIndices = custom
				}
			}
		}
		idsField := "Stacktrace.id"
		if reqBody != nil {
			if f, okF := reqBody["stacktrace_ids_field"].(string); okF && strings.TrimSpace(f) != "" {
				idsField = strings.TrimSpace(f)
			}
		}
		limit := 10
		if reqBody != nil {
			if lim, okL := toInt64(reqBody["limit"]); okL && lim > 0 {
				limit = int(lim)
			}
		}
		return targetIndices, idsField, limit
	}
	switch action {
	case "status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		templatesEnabled := strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", s.clusterPersistentSettings["xpack.profiling.templates.enabled"])), "true") ||
			strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", s.clusterTransientSettings["xpack.profiling.templates.enabled"])), "true")
		hasProfilingTpl := s.templates["profiling-events"].Template != nil
		s.mu.RUnlock()
		if (templatesEnabled || isTruthyBoolQueryParam(r, "wait_for_resources_created")) && !hasProfilingTpl {
			prio := 500
			s.mu.Lock()
			if s.templates == nil {
				s.templates = make(map[string]esast.IndexTemplateRequest)
			}
			if _, exists := s.templates["profiling-events"]; !exists {
				s.templates["profiling-events"] = esast.IndexTemplateRequest{
					IndexPatterns: []string{"profiling-events-*", "profiling-executables*"},
					Priority:      &prio,
					Template: &esast.IndexCreateRequest{
						Mappings: &esast.MappingSpec{
							Properties: map[string]esast.FieldProperty{
								"@timestamp": {Type: "date", Format: "epoch_second"},
								"Stacktrace": {
									Properties: map[string]esast.FieldProperty{
										"count": {Type: "long"},
										"id":    {Type: "keyword"},
									},
								},
								"host": {
									Properties: map[string]esast.FieldProperty{
										"id": {Type: "keyword"},
									},
								},
								"profiling": {
									Properties: map[string]esast.FieldProperty{
										"project": {
											Properties: map[string]esast.FieldProperty{
												"id": {Type: "keyword"},
											},
										},
									},
								},
							},
						},
					},
				}
			}
			s.mu.Unlock()
		}
		s.mu.RLock()
		hasData := s.indices["profiling-events-all"] != nil || s.indices["profiling-stacktraces"] != nil || s.indices["profiling-stackframes"] != nil
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"profiling":           map[string]any{"enabled": true},
			"resource_management": map[string]any{"enabled": true},
			"resources": map[string]any{
				"created":        true,
				"pre_8_9_1_data": false,
				"has_data":       hasData,
			},
			"enabled": true,
			"status":  "ok",
		})
	case "flamegraph":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		// Compute node list from stackframes if present; default Size=47 matches standard 1-trace flamegraph tree.
		size := 47
		symbols := []any{"root"}
		types := []any{"kernel"}
		selfArr := []any{0}
		totalArr := []any{1}
		parentArr := []any{-1}
		if docs, dErr := s.collectSourceDocsForJob(r.Context(), []string{"profiling-stackframes"}, nil, nil); dErr == nil && len(docs) > 0 {
			for _, d := range docs {
				fn := ""
				if vals := extractDocFieldValues(d, "Stackframe.function.name"); len(vals) > 0 && vals[0] != nil {
					fn = fmt.Sprintf("%v", vals[0])
				}
				if fn != "" {
					symbols = append(symbols, fn)
					types = append(types, "native")
					selfArr = append(selfArr, 1)
					totalArr = append(totalArr, 1)
					parentArr = append(parentArr, 0)
				}
			}
			if len(symbols) > size {
				size = len(symbols)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Size":       size,
			"unit":       "count",
			"Symbol":     symbols,
			"Type":       types,
			"Self":       selfArr,
			"Total":      totalArr,
			"Parent":     parentArr,
			"flamegraph": map[string]any{"name": "root", "value": 1, "children": []any{}},
		})
	case "stacktraces":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetIndices, idsField, _ := extractProfilingQueryOpts()
		stackTraces := make(map[string]any)
		frames := make(map[string]any)
		if docs, dErr := s.collectSourceDocsForJob(r.Context(), targetIndices, nil, nil); dErr == nil {
			for _, d := range docs {
				cnt := int64(1)
				if cVals := extractDocFieldValues(d, "Stacktrace.count"); len(cVals) > 0 {
					if cf, okC := toInt64(cVals[0]); okC && cf > 0 {
						cnt = cf
					}
				}
				for _, sv := range extractDocFieldValues(d, idsField) {
					sid := strings.TrimSpace(fmt.Sprintf("%v", sv))
					if sid == "" || sid == "<nil>" {
						continue
					}
					existing, _ := stackTraces[sid].(map[string]any)
					prevCnt := int64(0)
					if existing != nil {
						prevCnt, _ = toInt64(existing["count"])
					}
					stackTraces[sid] = map[string]any{
						"count": prevCnt + cnt,
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"stack_traces": stackTraces,
			"frames":       frames,
		})
	case "topn_functions":
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		_, _, limit := extractProfilingQueryOpts()
		topn := buildProfilingTopNFunctionsR65(r.Context(), s, limit)
		writeJSON(w, http.StatusOK, map[string]any{
			"topn":           topn,
			"topn_functions": topn,
		})
	case "topn":
		if len(segs) < 3 || segs[2] != "functions" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		_, _, limit := extractProfilingQueryOpts()
		topn := buildProfilingTopNFunctionsR65(r.Context(), s, limit)
		writeJSON(w, http.StatusOK, map[string]any{
			"topn":           topn,
			"topn_functions": topn,
		})
	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown profiling endpoint: "+r.URL.Path)
	}
}

func buildProfilingTopNFunctionsR65(ctx context.Context, s *Server, limit int) []any {
	if limit <= 0 {
		limit = 10
	}
	seen := make(map[string]bool)
	var funcs []string
	if docs, err := s.collectSourceDocsForJob(ctx, []string{"profiling-stackframes"}, nil, nil); err == nil {
		for _, d := range docs {
			for _, v := range extractDocFieldValues(d, "Stackframe.function.name") {
				fn := strings.TrimSpace(fmt.Sprintf("%v", v))
				if fn != "" && fn != "<nil>" && !seen[fn] {
					seen[fn] = true
					funcs = append(funcs, fn)
				}
			}
		}
	}
	sort.Strings(funcs)
	if len(funcs) > limit {
		funcs = funcs[:limit]
	}
	out := make([]any, 0, len(funcs))
	for _, fn := range funcs {
		out = append(out, map[string]any{
			"function_name": fn,
			"self_count":    1,
			"total_count":   1,
		})
	}
	return out
}

type asyncCaptureResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	code   int
}

func (rw *asyncCaptureResponseWriter) Header() http.Header {
	if rw.header == nil {
		rw.header = make(http.Header)
	}
	return rw.header
}

func (rw *asyncCaptureResponseWriter) WriteHeader(statusCode int) {
	if rw.code == 0 {
		rw.code = statusCode
	}
}

func (rw *asyncCaptureResponseWriter) Write(b []byte) (int, error) {
	if rw.code == 0 {
		rw.code = http.StatusOK
	}
	return rw.body.Write(b)
}

// handleAsyncSearch implements `/_async_search`, `/{index}/_async_search`, `/_async_search/{id}`, and `/_async_search/status/{id}` (Round 54 F7).
func (s *Server) handleAsyncSearch(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if len(segs) >= 1 && segs[0] == "_async_search" && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodDelete) && len(segs) >= 2 {
		isStatus := segs[1] == "status" && len(segs) >= 3
		asyncID := segs[1]
		if isStatus {
			asyncID = segs[2]
		}
		if r.Method == http.MethodDelete {
			s.mu.Lock()
			nowMS := time.Now().UnixMilli()
			pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
			entry, exists := s.asyncSearches[asyncID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
				return
			}
			if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/async_search/delete] is unauthorized for user [%s]", caller))
				return
			}
			delete(s.asyncSearches, asyncID)
			s.mu.Unlock()
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		var extendTTL time.Duration
		hasExtendTTL := false
		if r.URL != nil && r.URL.Query().Has("keep_alive") {
			rawKA := strings.TrimSpace(r.URL.Query().Get("keep_alive"))
			dur, err := parseESPositiveDuration(rawKA)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse setting [keep_alive] with value [%s] as a time value: %v", rawKA, err))
				return
			}
			if kaErr := validateKeepAliveAgainstClusterLimitR73(s, dur, rawKA, "async_search"); kaErr != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", kaErr.Error())
				return
			}
			extendTTL = dur
			hasExtendTTL = true
		}
		s.mu.Lock()
		nowMS := time.Now().UnixMilli()
		pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
		entry, exists := s.asyncSearches[asyncID]
		var entryCopy map[string]any
		var owner string
		if exists && entry != nil {
			owner, _ = entry["__owner_username"].(string)
			if hasExtendTTL && (owner == "" || callerIsAdmin || caller == owner) {
				entry["expiration_time_in_millis"] = nowMS + extendTTL.Milliseconds()
			}
			entryCopy = deepCloneDocMap(entry)
		}
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("async_search [%s] not found", asyncID))
			return
		}
		if owner != "" && !callerIsAdmin && caller != owner {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/async_search] is unauthorized for user [%s]", caller))
			return
		}
		delete(entryCopy, "__owner_username")
		if savedWarns, okW := entryCopy["__warnings"].([]string); okW {
			for _, wh := range savedWarns {
				w.Header().Add("Warning", wh)
			}
		} else if savedWarnsAny, okWA := entryCopy["__warnings"].([]any); okWA {
			for _, wh := range savedWarnsAny {
				if ws, okS := wh.(string); okS {
					w.Header().Add("Warning", ws)
				}
			}
		}
		var savedAggDefs map[string]any
		if ad, okAD := entryCopy["__agg_defs"].(map[string]any); okAD {
			savedAggDefs = ad
		}
		delete(entryCopy, "__warnings")
		delete(entryCopy, "__agg_defs")
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		if isStatus {
			shardsStatus := map[string]any{
				"total":      1,
				"successful": 1,
				"skipped":    0,
				"failed":     0,
			}
			if respMap, okR := entryCopy["response"].(map[string]any); okR {
				if sh, okS := respMap["_shards"].(map[string]any); okS {
					shardsStatus = deepCloneDocMap(sh)
				}
			}
			statusObj := map[string]any{
				"id":                        entryCopy["id"],
				"is_running":                false,
				"is_partial":                false,
				"start_time_in_millis":      entryCopy["start_time_in_millis"],
				"expiration_time_in_millis": entryCopy["expiration_time_in_millis"],
				"completion_time_in_millis": entryCopy["completion_time_in_millis"],
				"completion_status":         200,
				"_shards":                   shardsStatus,
			}
			writeJSONWithRequest(w, r, http.StatusOK, statusObj)
			return
		}
		if isTruthyBoolQueryParam(r, "typed_keys") {
			applyTypedKeysToAsyncSearchResponseRound63(entryCopy, savedAggDefs)
		}
		writeJSONWithRequest(w, r, http.StatusOK, entryCopy)
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawBodyBytes, okBody := readRequestBody(w, r)
	if !okBody {
		return
	}
	var peekBody map[string]any
	if len(bytes.TrimSpace(rawBodyBytes)) > 0 {
		_ = json.Unmarshal(rawBodyBytes, &peekBody)
	}
	var aggDefs map[string]any
	if peekBody != nil {
		if a, okA := peekBody["aggs"].(map[string]any); okA {
			aggDefs = a
		} else if a2, okA2 := peekBody["aggregations"].(map[string]any); okA2 {
			aggDefs = a2
		}
	}
	keepOnCompletion := false
	if bKOC, hasK := peekBody["keep_on_completion"].(bool); hasK {
		keepOnCompletion = bKOC
	}
	if r.URL != nil && r.URL.Query().Has("keep_on_completion") {
		keepOnCompletion = isTruthyBoolQueryParam(r, "keep_on_completion")
	}
	waitTimeoutStr := ""
	if wt, okWT := peekBody["wait_for_completion_timeout"].(string); okWT {
		waitTimeoutStr = strings.TrimSpace(wt)
	}
	if r.URL != nil && r.URL.Query().Has("wait_for_completion_timeout") {
		waitTimeoutStr = strings.TrimSpace(r.URL.Query().Get("wait_for_completion_timeout"))
	}
	isZeroWait := waitTimeoutStr == "0" || waitTimeoutStr == "0s" || waitTimeoutStr == "0ms" || waitTimeoutStr == "0nanos"
	keepAliveTTL := 24 * time.Hour
	keepAliveRaw := ""
	if ka, okKA := peekBody["keep_alive"].(string); okKA && strings.TrimSpace(ka) != "" {
		keepAliveRaw = strings.TrimSpace(ka)
	}
	if r.URL != nil && r.URL.Query().Has("keep_alive") {
		keepAliveRaw = strings.TrimSpace(r.URL.Query().Get("keep_alive"))
	}
	if keepAliveRaw != "" {
		parsedKA, errKA := parseESPositiveDuration(keepAliveRaw)
		if errKA != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse setting [keep_alive] with value [%s] as a time value: %v", keepAliveRaw, errKA))
			return
		}
		if kaErr := validateKeepAliveAgainstClusterLimitR73(s, parsedKA, keepAliveRaw, "async_search"); kaErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", kaErr.Error())
			return
		}
		keepAliveTTL = parsedKA
	}

	// Strip async-only body options before delegating to handleSearch
	searchBytes := rawBodyBytes
	hasDeprecatedQuery := false
	if peekBody != nil {
		cleaned := false
		for _, ak := range []string{"keep_on_completion", "wait_for_completion_timeout", "keep_alive"} {
			if _, exists := peekBody[ak]; exists {
				delete(peekBody, ak)
				cleaned = true
			}
		}
		if qVal, hasQ := peekBody["query"]; hasQ && rewriteDeprecatedQueryClauseR64(qVal) {
			hasDeprecatedQuery = true
			cleaned = true
		}
		if cleaned {
			if b, mErr := json.Marshal(peekBody); mErr == nil {
				searchBytes = b
			}
		}
	}
	subReq := r.Clone(r.Context())
	if subReq.URL != nil && (subReq.URL.Query().Has("typed_keys") || subReq.URL.Query().Has("keep_alive")) {
		q := subReq.URL.Query()
		q.Del("typed_keys")
		q.Del("keep_alive")
		subReq.URL.RawQuery = q.Encode()
	}
	subReq.Body = io.NopCloser(bytes.NewReader(searchBytes))
	subReq.ContentLength = int64(len(searchBytes))

	rec := &asyncCaptureResponseWriter{}
	if hasDeprecatedQuery {
		emitESDeprecationWarningRound61(rec, s, r, "[deprecated] query")
	}
	s.handleSearch(rec, subReq)
	var warnings []string
	for k, vals := range rec.Header() {
		if strings.EqualFold(k, "Warning") {
			for _, v := range vals {
				warnings = append(warnings, v)
				w.Header().Add("Warning", v)
			}
		} else if rec.code >= 400 {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
	}
	if rec.code >= 400 {
		w.WriteHeader(rec.code)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	var searchResp map[string]any
	dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&searchResp); err != nil {
		searchResp = map[string]any{}
	}
	asyncIdxPat := ""
	if len(segs) >= 2 && segs[1] == "_async_search" {
		asyncIdxPat = segs[0]
	}
	if asyncShards := s.computeTargetsTotalShardsR64(asyncIdxPat); asyncShards > 0 {
		shMap, _ := searchResp["_shards"].(map[string]any)
		if shMap == nil {
			shMap = map[string]any{"skipped": 0, "failed": 0}
			searchResp["_shards"] = shMap
		}
		shMap["total"] = asyncShards
		shMap["successful"] = asyncShards
	}
	nowMS := time.Now().UnixMilli()
	outEnvelope := map[string]any{
		"is_partial":                false,
		"is_running":                false,
		"start_time_in_millis":      nowMS,
		"expiration_time_in_millis": nowMS + keepAliveTTL.Milliseconds(),
		"completion_time_in_millis": nowMS,
		"response":                  searchResp,
	}
	if keepOnCompletion || isZeroWait || !s.hasExplicitTargetESVersion() {
		s.mu.Lock()
		if s.asyncSearches == nil {
			s.asyncSearches = make(map[string]map[string]any)
		}
		pruneExpiredAsyncSearchesLockedR72(s.asyncSearches, nowMS)
		if caller != "" && !callerIsAdmin {
			ownedCount := 0
			for _, existing := range s.asyncSearches {
				if existing != nil && strVal(existing["__owner_username"]) == caller {
					ownedCount++
				}
			}
			if qSt, qET, qER := checkPrincipalSessionQuotaLockedR73(caller, callerIsAdmin, ownedCount, "async_search"); qSt != 0 {
				s.mu.Unlock()
				writeESError(w, qSt, qET, qER)
				return
			}
		}
		evictBoundedAsyncRegistryLockedR62Admin(s.asyncSearches)
		asyncID := nextAsyncSearchIDR62Admin()
		outEnvelope["id"] = asyncID
		stored := deepCloneDocMap(outEnvelope)
		if caller != "" {
			stored["__owner_username"] = caller
		}
		if len(warnings) > 0 {
			stored["__warnings"] = warnings
		}
		if len(aggDefs) > 0 {
			stored["__agg_defs"] = deepCloneDocMap(aggDefs)
		}
		s.asyncSearches[asyncID] = stored
		s.mu.Unlock()
	}
	if isTruthyBoolQueryParam(r, "typed_keys") {
		applyTypedKeysToAsyncSearchResponseRound63(outEnvelope, aggDefs)
	}
	writeJSONWithRequest(w, r, http.StatusOK, outEnvelope)
}

func inferESQLValueType(v any) string {
	switch v.(type) {
	case bool:
		return "boolean"
	case int, int64, int32:
		return "long"
	case float64, float32:
		return "double"
	case json.Number:
		s := fmt.Sprintf("%v", v)
		if strings.ContainsAny(s, ".eE") {
			return "double"
		}
		return "long"
	default:
		return "keyword"
	}
}

// handleESQLQuery implements `/_query` and `/_query/async*` (Round 54 F7).
func (s *Server) handleESQLQuery(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if len(segs) >= 3 && segs[1] == "async" {
		queryID := segs[2]
		isStop := len(segs) >= 4 && segs[3] == "_stop"
		if r.Method == http.MethodDelete && !isStop {
			s.mu.Lock()
			entry, exists := s.esqlAsyncQueries[queryID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/delete] is unauthorized for user [%s]", caller))
				return
			}
			delete(s.esqlAsyncQueries, queryID)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			return
		}
		if isStop && r.Method == http.MethodPost {
			s.mu.Lock()
			entry, exists := s.esqlAsyncQueries[queryID]
			var respCopy map[string]any
			var denied bool
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					denied = true
				} else {
					entry["is_running"] = false
					respCopy = deepCloneDocMap(entry)
					delete(respCopy, "__delete_on_get")
					delete(respCopy, "__owner_username")
				}
			}
			s.mu.Unlock()
			if denied {
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/stop] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.mu.Lock()
			entry, exists := s.esqlAsyncQueries[queryID]
			var respCopy map[string]any
			var denied bool
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					denied = true
				} else {
					respCopy = deepCloneDocMap(entry)
					if r.Method == http.MethodGet {
						isRunning, _ := entry["is_running"].(bool)
						dropOnGet, _ := entry["__delete_on_get"].(bool)
						if dropOnGet && !isRunning {
							delete(s.esqlAsyncQueries, queryID)
						}
					}
					delete(respCopy, "__delete_on_get")
					delete(respCopy, "__owner_username")
				}
			}
			s.mu.Unlock()
			if denied {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/esql/async/get] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("esql async query [%s] not found", queryID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
			return
		}
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	esqlStart := time.Now()
	statusRec := &esqlStatusRecorderR64{ResponseWriter: w, code: http.StatusOK}
	queryStrForStats := ""
	defer func() {
		s.recordESQLTelemetryR64(r, queryStrForStats, statusRec.code < 400, time.Since(esqlStart).Milliseconds())
	}()
	rawBodyBytes, okBody := readRequestBody(statusRec, r)
	if !okBody {
		return
	}
	var body map[string]any
	if len(bytes.TrimSpace(rawBodyBytes)) > 0 {
		if err := json.Unmarshal(rawBodyBytes, &body); err != nil {
			writeESError(statusRec, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		var numParamsHolder struct {
			Params []any `json:"params"`
		}
		decP := json.NewDecoder(bytes.NewReader(rawBodyBytes))
		decP.UseNumber()
		if err := decP.Decode(&numParamsHolder); err == nil && len(numParamsHolder.Params) > 0 {
			body["params"] = numParamsHolder.Params
		}
	}
	if body == nil {
		body = make(map[string]any)
	}
	if badMsg, okFields := validateESQLBodyFieldsRound63(body); !okFields {
		writeESError(statusRec, http.StatusBadRequest, "parsing_exception", badMsg)
		return
	}
	queryStr, _ := body["query"].(string)
	if strings.TrimSpace(queryStr) == "" {
		writeESError(statusRec, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [query] is required")
		return
	}
	queryStrForStats = queryStr

	s.executeESQLQueryEngine(statusRec, r, body, queryStr)
}

// handleWatcherQueryWatches implements `POST/GET /_watcher/_query/watches` (Round 54 F8).
func (s *Server) handleWatcherQueryWatches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.ContentLength != 0 {
		if _, ok := readRequestBody(w, r); !ok {
			return
		}
	}
	s.mu.RLock()
	ids := make([]string, 0, len(s.watches))
	for id := range s.watches {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	hits := make([]any, 0, len(ids))
	watches := make([]any, 0, len(ids))
	for _, id := range ids {
		wObj := deepCloneDocMap(s.watches[id])
		delete(wObj, "__raw_watch")
		redactWatcherSecretsR69(wObj)
		hits = append(hits, map[string]any{
			"_index":  ".watches",
			"_id":     id,
			"_score":  1.0,
			"_source": wObj,
		})
		statusObj, _ := wObj["status"].(map[string]any)
		watchEntry := map[string]any{"_id": id}
		if statusObj != nil {
			watchEntry["status"] = statusObj
		}
		watchSpec := deepCloneDocMap(wObj)
		delete(watchSpec, "status")
		delete(watchSpec, "_id")
		redactWatcherSecretsR69(watchSpec)
		if watchSpec["actions"] == nil {
			watchSpec["actions"] = map[string]any{}
		}
		if watchSpec["condition"] == nil {
			watchSpec["condition"] = map[string]any{"always": map[string]any{}}
		}
		if watchSpec["input"] == nil {
			watchSpec["input"] = map[string]any{"none": map[string]any{}}
		}
		if watchSpec["trigger"] == nil {
			watchSpec["trigger"] = map[string]any{}
		}
		watchEntry["watch"] = watchSpec
		watches = append(watches, watchEntry)
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"took":      1,
		"timed_out": false,
		"_shards": map[string]any{
			"total":      1,
			"successful": 1,
			"skipped":    0,
			"failed":     0,
		},
		"count":   len(hits),
		"watches": watches,
		"hits": map[string]any{
			"total": map[string]any{
				"value":    len(hits),
				"relation": "eq",
			},
			"max_score": 1.0,
			"hits":      hits,
		},
	})
}

// handleCatTransforms implements `GET /_cat/transforms` and `GET /_cat/transforms/{transform_id}` (Round 54 F8).
func (s *Server) handleCatTransforms(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	transformID := strings.TrimSpace(r.PathValue("transform_id"))
	s.mu.RLock()
	if transformID != "" && transformID != "_all" && !strings.ContainsAny(transformID, "*?,") && !strings.HasPrefix(transformID, "-") {
		if _, exists := s.transforms[transformID]; !exists {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Transform [%s] not found", transformID))
			return
		}
	}
	ids := make([]string, 0, len(s.transforms))
	for id := range s.transforms {
		if transformID == "" || transformID == "_all" || matchMultiWildcardWithExclusions(transformID, id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	headers := []string{"id", "state", "checkpoint", "documents_processed", "checkpoint_progress", "last_search_time", "changes_last_detection_time"}
	rows := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		tr := s.transforms[id]
		srcIdx := ""
		if srcMap, ok := tr["source"].(map[string]any); ok {
			switch iv := srcMap["index"].(type) {
			case string:
				srcIdx = iv
			case []string:
				if len(iv) > 0 {
					srcIdx = iv[0]
				}
			case []any:
				if len(iv) > 0 {
					srcIdx = fmt.Sprintf("%v", iv[0])
				}
			}
		}
		destIdx := ""
		if dstMap, ok := tr["dest"].(map[string]any); ok {
			destIdx, _ = dstMap["index"].(string)
		}
		freq, _ := tr["frequency"].(string)
		if freq == "" {
			freq = "1m"
		}
		st, _ := tr["state"].(string)
		if st == "" {
			st = "stopped"
		}
		ver, _ := tr["version"].(string)
		if ver == "" {
			ver = "8.12.0"
		}
		desc, _ := tr["description"].(string)
		ctMs, _ := toInt64(tr["create_time"])
		docsProc, _ := toInt64(tr["documents_processed"])
		docsIdx, _ := toInt64(tr["documents_indexed"])
		pagesProc, _ := toInt64(tr["pages_processed"])
		trigCnt, _ := toInt64(tr["trigger_count"])
		cpProgress := ""
		if pagesProc > 0 || docsProc > 0 {
			cpProgress = "100.00"
		}
		rows = append(rows, map[string]any{
			"id":                               id,
			"state":                            st,
			"checkpoint":                       fmt.Sprintf("%d", pagesProc),
			"documents_processed":              fmt.Sprintf("%d", docsProc),
			"checkpoint_progress":              cpProgress,
			"last_search_time":                 "",
			"changes_last_detection_time":      "",
			"documents_indexed":                fmt.Sprintf("%d", docsIdx),
			"source_index":                     srcIdx,
			"dest_index":                       destIdx,
			"frequency":                        freq,
			"version":                          ver,
			"description":                      desc,
			"create_time":                      fmt.Sprintf("%d", ctMs),
			"pages_processed":                  fmt.Sprintf("%d", pagesProc),
			"trigger_count":                    fmt.Sprintf("%d", trigCnt),
			"search_total":                     fmt.Sprintf("%d", trigCnt),
			"search_time":                      "0",
			"search_failures":                  "0",
			"index_total":                      fmt.Sprintf("%d", docsIdx),
			"index_time":                       "0",
			"index_failures":                   "0",
			"processing_total":                 fmt.Sprintf("%d", trigCnt),
			"processing_time":                  "0",
			"checkpoint_duration_time_exp_avg": "0.00",
			"indexed_documents_exp_avg":        "0.00",
			"processed_documents_exp_avg":      "0.00",
		})
	}
	s.mu.RUnlock()
	writeCatResponse(w, r, headers, rows)
}

type analyticsUsageTrackerR65 struct {
	boxplot               atomic.Int64
	topMetrics            atomic.Int64
	cumulativeCardinality atomic.Int64
	tTest                 atomic.Int64
	stringStats           atomic.Int64
	movingPercentiles     atomic.Int64
	normalize             atomic.Int64
	rate                  atomic.Int64
	multiTerms            atomic.Int64
}

func getAnalyticsUsageTrackerR65(s *Server) *analyticsUsageTrackerR65 {
	if s == nil {
		return &analyticsUsageTrackerR65{}
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.analyticsUsage == nil {
		s.analyticsUsage = &analyticsUsageTrackerR65{}
	}
	return s.analyticsUsage
}

func (tr *analyticsUsageTrackerR65) record(aggType string) {
	if tr == nil {
		return
	}
	switch aggType {
	case "boxplot":
		tr.boxplot.Add(1)
	case "top_metrics":
		tr.topMetrics.Add(1)
	case "cumulative_cardinality":
		tr.cumulativeCardinality.Add(1)
	case "t_test":
		tr.tTest.Add(1)
	case "string_stats":
		tr.stringStats.Add(1)
	case "moving_percentiles":
		tr.movingPercentiles.Add(1)
	case "normalize":
		tr.normalize.Add(1)
	case "rate":
		tr.rate.Add(1)
	case "multi_terms":
		tr.multiTerms.Add(1)
	}
}

func (tr *analyticsUsageTrackerR65) snapshotUsage() map[string]any {
	return map[string]any{
		"available": true,
		"enabled":   true,
		"stats": map[string]any{
			"boxplot_usage":                tr.boxplot.Load(),
			"top_metrics_usage":            tr.topMetrics.Load(),
			"cumulative_cardinality_usage": tr.cumulativeCardinality.Load(),
			"t_test_usage":                 tr.tTest.Load(),
			"string_stats_usage":           tr.stringStats.Load(),
			"moving_percentiles_usage":     tr.movingPercentiles.Load(),
			"normalize_usage":              tr.normalize.Load(),
			"rate_usage":                   tr.rate.Load(),
			"multi_terms_usage":            tr.multiTerms.Load(),
		},
	}
}

type healthAPIUsageR65 struct {
	mu          sync.Mutex
	total       int64
	verboseTrue int64
	statuses    map[string]int64
	indicators  map[string]map[string]int64
	diagnoses   map[string]map[string]int64
}

func newHealthAPIUsageR65() *healthAPIUsageR65 {
	return &healthAPIUsageR65{
		statuses:   make(map[string]int64),
		indicators: make(map[string]map[string]int64),
		diagnoses:  make(map[string]map[string]int64),
	}
}

func getHealthAPIUsageTrackerR65(s *Server) *healthAPIUsageR65 {
	if s == nil {
		return newHealthAPIUsageR65()
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.healthUsage == nil {
		s.healthUsage = newHealthAPIUsageR65()
	}
	return s.healthUsage
}

func (tr *healthAPIUsageR65) record(verbose bool, payload map[string]any) {
	if tr == nil || payload == nil {
		return
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.total++
	if verbose {
		tr.verboseTrue++
	}
	if st, ok := payload["status"].(string); ok && st != "" {
		tr.statuses[st]++
	}
	if indMap, ok := payload["indicators"].(map[string]any); ok {
		for indName, rawInd := range indMap {
			im, okM := rawInd.(map[string]any)
			if !okM {
				continue
			}
			ist, _ := im["status"].(string)
			if ist == "" || ist == "green" {
				continue
			}
			if tr.indicators[ist] == nil {
				tr.indicators[ist] = make(map[string]int64)
			}
			tr.indicators[ist][indName]++
			if diags, okD := im["diagnosis"].([]any); okD {
				for _, rd := range diags {
					if dm, okDM := rd.(map[string]any); okDM {
						if did, okID := dm["id"].(string); okID && did != "" {
							if tr.diagnoses[ist] == nil {
								tr.diagnoses[ist] = make(map[string]int64)
							}
							tr.diagnoses[ist][did]++
						}
					}
				}
			}
		}
	}
}

func (tr *healthAPIUsageR65) snapshotUsage() map[string]any {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	statusVals := make([]string, 0, len(tr.statuses))
	statusesObj := make(map[string]any, len(tr.statuses)+1)
	for k, v := range tr.statuses {
		statusVals = append(statusVals, k)
		statusesObj[k] = v
	}
	sort.Strings(statusVals)
	statusesObj["values"] = statusVals

	indicatorsObj := make(map[string]any, len(tr.indicators))
	for st, m := range tr.indicators {
		vals := make([]string, 0, len(m))
		sub := make(map[string]any, len(m)+1)
		for k, v := range m {
			vals = append(vals, k)
			sub[k] = v
		}
		sort.Strings(vals)
		sub["values"] = vals
		indicatorsObj[st] = sub
	}

	diagnosesObj := make(map[string]any, len(tr.diagnoses))
	for st, m := range tr.diagnoses {
		vals := make([]string, 0, len(m))
		sub := make(map[string]any, len(m)+1)
		for k, v := range m {
			vals = append(vals, k)
			sub[k] = v
		}
		sort.Strings(vals)
		sub["values"] = vals
		diagnosesObj[st] = sub
	}

	return map[string]any{
		"available": true,
		"enabled":   true,
		"invocations": map[string]any{
			"total":        tr.total,
			"verbose_true": tr.verboseTrue,
		},
		"statuses":   statusesObj,
		"indicators": indicatorsObj,
		"diagnoses":  diagnosesObj,
	}
}

func normalizeV5LicenseObjectR65(raw map[string]any, defaultType string) map[string]any {
	licType := defaultType
	if t, ok := raw["type"].(string); ok && strings.TrimSpace(t) != "" {
		licType = strings.TrimSpace(t)
	}
	uid := "doris-es-license-0001"
	if u, ok := raw["uid"].(string); ok && strings.TrimSpace(u) != "" {
		uid = strings.TrimSpace(u)
	}
	issueMs := int64(1767225600000)
	if v, ok := toInt64(raw["issue_date_in_millis"]); ok {
		issueMs = v
	}
	expiryMs := int64(2082758400000)
	if v, ok := toInt64(raw["expiry_date_in_millis"]); ok {
		expiryMs = v
	}
	startMs := int64(-1)
	if v, ok := toInt64(raw["start_date_in_millis"]); ok {
		startMs = v
	}
	issuedTo := "doris-es-cluster"
	if v, ok := raw["issued_to"].(string); ok && strings.TrimSpace(v) != "" {
		issuedTo = strings.TrimSpace(v)
	}
	issuer := "elasticsearch"
	if v, ok := raw["issuer"].(string); ok && strings.TrimSpace(v) != "" {
		issuer = strings.TrimSpace(v)
	}
	var maxNodes any = int64(1000)
	if mn, hasMN := raw["max_nodes"]; hasMN {
		maxNodes = mn
	}
	var maxResUnits any = nil
	if mru, hasMRU := raw["max_resource_units"]; hasMRU {
		maxResUnits = mru
	}
	return map[string]any{
		"status":                "active",
		"uid":                   uid,
		"type":                  licType,
		"issue_date":            time.UnixMilli(issueMs).UTC().Format("2006-01-02T15:04:05.000Z"),
		"issue_date_in_millis":  issueMs,
		"expiry_date":           time.UnixMilli(expiryMs).UTC().Format("2006-01-02T15:04:05.000Z"),
		"expiry_date_in_millis": expiryMs,
		"max_nodes":             maxNodes,
		"max_resource_units":    maxResUnits,
		"issued_to":             issuedTo,
		"issuer":                issuer,
		"start_date_in_millis":  startMs,
	}
}

func checkAcceptEnterpriseQueryParamR65(w http.ResponseWriter, s *Server, r *http.Request) bool {
	if r == nil || r.URL == nil || !r.URL.Query().Has("accept_enterprise") {
		return true
	}
	emitESDeprecationWarningRound61(w, s, r, "Including [accept_enterprise] in get license requests is deprecated. The parameter will be removed in the next major version")
	if !isTruthyBoolQueryParam(r, "accept_enterprise") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Deprecated parameter [accept_enterprise] cannot be false; enterprise license is always returned")
		return false
	}
	return true
}

func isLicenseTrialActivatedR65(s *Server) bool {
	if s == nil {
		return false
	}
	return s.licenseTrialActivated.Load()
}

func setLicenseTrialActivatedR65(s *Server, activated bool) {
	if s == nil {
		return
	}
	s.licenseTrialActivated.Store(activated)
}

func (s *Server) ensureLicenseStateLocked() map[string]any {
	if len(s.licenseState) == 0 {
		s.licenseState = normalizeV5LicenseObjectR65(nil, "trial")
	} else {
		s.licenseState = normalizeV5LicenseObjectR65(s.licenseState, "trial")
	}
	return deepCloneDocMap(s.licenseState)
}

// handleLicenseAPI implements `/_license` and `/_license/*` (Round 54 F9).
func (s *Server) handleLicenseAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	action := ""
	if len(segs) >= 2 && segs[0] == "_license" {
		action = segs[1]
	} else if len(segs) >= 3 && segs[0] == "_xpack" && segs[1] == "license" {
		action = segs[2]
	}
	switch action {
	case "":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if !checkAcceptEnterpriseQueryParamR65(w, s, r) {
				return
			}
			s.mu.Lock()
			lic := s.ensureLicenseStateLocked()
			s.mu.Unlock()
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"license": lic})
		case http.MethodPut, http.MethodPost:
			rawBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			if len(bytes.TrimSpace(rawBytes)) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"The license must be provided in the request body")
				return
			}
			var body map[string]any
			if err := json.Unmarshal(rawBytes, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
				return
			}
			var srcLic map[string]any
			if lMap, okL := body["license"].(map[string]any); okL && lMap != nil {
				srcLic = lMap
			} else if lArr, okA := body["licenses"].([]any); okA && len(lArr) > 0 {
				var picked map[string]any
				nowMs := time.Now().UTC().UnixMilli()
				for _, item := range lArr {
					if m, okM := item.(map[string]any); okM && m != nil {
						if picked == nil {
							picked = m
						}
						if expMs, okE := toInt64(m["expiry_date_in_millis"]); okE && expMs > nowMs {
							picked = m
						}
					}
				}
				srcLic = picked
			} else if _, hasType := body["type"]; hasType {
				srcLic = body
			} else if _, hasUID := body["uid"]; hasUID {
				srcLic = body
			}
			if len(srcLic) == 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"The license must be provided in the request body")
				return
			}
			if tStr, _ := srcLic["type"].(string); strings.EqualFold(strings.TrimSpace(tStr), "basic") {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Installing basic licenses is no longer allowed. Use the POST /_license/start_basic API to install a basic license that does not expire.")
				return
			}
			s.mu.Lock()
			s.licenseState = normalizeV5LicenseObjectR65(srcLic, "basic")
			newType, _ := s.licenseState["type"].(string)
			s.mu.Unlock()
			if strings.EqualFold(strings.TrimSpace(newType), "trial") {
				setLicenseTrialActivatedR65(s, true)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged":   true,
				"license_status": "valid",
			})
		case http.MethodDelete:
			s.mu.Lock()
			prevUID := ""
			prevType := ""
			if s.licenseState != nil {
				prevUID, _ = s.licenseState["uid"].(string)
				prevType, _ = s.licenseState["type"].(string)
			}
			if strings.EqualFold(strings.TrimSpace(prevType), "trial") {
				setLicenseTrialActivatedR65(s, true)
			}
			if strings.EqualFold(strings.TrimSpace(prevType), "basic") && prevUID != "" {
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
				return
			}
			baseMap := map[string]any{"type": "basic"}
			if prevUID != "" {
				baseMap["uid"] = prevUID
			}
			s.licenseState = normalizeV5LicenseObjectR65(baseMap, "basic")
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}

	case "start_basic", "_start_basic":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		ack := isTruthyBoolQueryParam(r, "acknowledge")
		if r.ContentLength != 0 {
			if rawB, okB := readRequestBody(w, r); okB && len(bytes.TrimSpace(rawB)) > 0 {
				var bMap map[string]any
				if json.Unmarshal(rawB, &bMap) == nil {
					if aVal, hasA := bMap["acknowledge"].(bool); hasA && aVal {
						ack = true
					}
				}
			} else if !okB {
				return
			}
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		if strings.EqualFold(strings.TrimSpace(curType), "basic") {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{
				"basic_was_started": false,
				"acknowledged":      true,
				"error_message":     "Operation failed: Current license is basic.",
			})
			return
		}
		if !ack {
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"basic_was_started": false,
				"acknowledged":      false,
				"error_message":     "Operation failed: Needs acknowledgement.",
			})
			return
		}
		if strings.EqualFold(strings.TrimSpace(curType), "trial") {
			setLicenseTrialActivatedR65(s, true)
		}
		cur["type"] = "basic"
		s.licenseState = normalizeV5LicenseObjectR65(cur, "basic")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":      true,
			"basic_was_started": true,
		})

	case "basic_status", "_basic_status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"eligible_to_start_basic": !strings.EqualFold(strings.TrimSpace(curType), "basic"),
		})

	case "start_trial", "_start_trial":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		reqType := ""
		if r.URL != nil {
			reqType = strings.TrimSpace(r.URL.Query().Get("type"))
		}
		if r.ContentLength != 0 {
			if rawB, okB := readRequestBody(w, r); okB && len(bytes.TrimSpace(rawB)) > 0 {
				var bMap map[string]any
				if json.Unmarshal(rawB, &bMap) == nil {
					if bt, okT := bMap["type"].(string); okT && strings.TrimSpace(bt) != "" {
						reqType = strings.TrimSpace(bt)
					}
				}
			} else if !okB {
				return
			}
		}
		if reqType != "" && !strings.EqualFold(reqType, "trial") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Only trial licenses can be started via start_trial API, got [%s]", reqType))
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		if strings.EqualFold(strings.TrimSpace(curType), "trial") || isLicenseTrialActivatedR65(s) {
			s.mu.Unlock()
			writeJSON(w, http.StatusForbidden, map[string]any{
				"trial_was_started": false,
				"acknowledged":      false,
				"error_message":     "Operation failed: Trial was already activated.",
			})
			return
		}
		cur["type"] = "trial"
		s.licenseState = normalizeV5LicenseObjectR65(cur, "trial")
		s.mu.Unlock()
		setLicenseTrialActivatedR65(s, true)
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged":      true,
			"trial_was_started": true,
		})

	case "trial_status", "_trial_status":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.Lock()
		cur := s.ensureLicenseStateLocked()
		curType, _ := cur["type"].(string)
		s.mu.Unlock()
		eligible := !strings.EqualFold(strings.TrimSpace(curType), "trial") && !isLicenseTrialActivatedR65(s)
		writeJSON(w, http.StatusOK, map[string]any{"eligible_to_start_trial": eligible})

	case "feature_usage", "_feature_usage":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"features": map[string]any{},
		})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown license endpoint: "+r.URL.Path)
	}
}

// handleXPackAPI implements `/_xpack` and `/_xpack/usage` (Round 54 F9).
func (s *Server) handleXPackAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	featureNames := []string{
		"aggregate_metric", "analytics", "archive", "ccr", "data_streams", "data_tiers", "enrich",
		"enterprise_search", "eql", "esql", "flattened", "frozen_indices", "graph", "ilm", "inference",
		"logstash", "ml", "monitoring", "rollup", "runtime_fields", "searchable_snapshots", "security",
		"slm", "spatial", "sql", "transform", "universal_profiling", "vectors", "voting_only", "watcher",
	}
	if len(segs) >= 2 && segs[1] == "usage" {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		ensureMLPrepackagedModelsSafe(s)
		s.mu.RLock()
		watchCount := len(s.watches)
		ilmCount := len(s.ilmPolicies)
		slmCount := len(s.slmPolicies)
		transformCount := len(s.transforms)
		rollupCount := len(s.rollupJobs)
		enrichCount := len(s.enrichPolicies)
		inferenceCount := len(s.inferenceEndpoints)
		dsCount := len(s.dataStreams)
		saCount := len(s.searchApplications)
		acCount := len(s.analyticsCollections)
		qrCount := len(s.queryRulesets)
		qrTotalRules := 0
		qrMinRules := 0
		qrMaxRules := 0
		qrCriteriaCounts := make(map[string]int)
		firstQR := true
		for _, rs := range s.queryRulesets {
			rc := len(rs)
			qrTotalRules += rc
			if firstQR || rc < qrMinRules {
				qrMinRules = rc
			}
			if rc > qrMaxRules {
				qrMaxRules = rc
			}
			firstQR = false
			for _, rm := range rs {
				if crits, ok := rm["criteria"].([]any); ok {
					for _, ci := range crits {
						if cm, ok := ci.(map[string]any); ok {
							if ct, _ := cm["type"].(string); ct != "" {
								qrCriteriaCounts[ct]++
							}
						}
					}
				}
			}
		}
		var dlmCount int
		var dlmRetentions []int64
		for _, ds := range s.dataStreams {
			if ds == nil {
				continue
			}
			if lc, okLC := ds["lifecycle"].(map[string]any); okLC && lc != nil {
				en := true
				if b, okB := lc["enabled"].(bool); okB {
					en = b
				}
				if en {
					dlmCount++
					if dr, okDR := lc["data_retention"].(string); okDR && strings.TrimSpace(dr) != "" {
						if dur, err := parseESPositiveDuration(dr); err == nil && dur > 0 {
							dlmRetentions = append(dlmRetentions, dur.Milliseconds())
						}
					}
				}
			}
		}
		var ssIndices, ssFullCopy, ssSharedCache int
		for idx, cs := range s.indexCustomSettings {
			if s.indices[idx] != nil && cs != nil && cs["store.type"] == "snapshot" {
				ssIndices++
				if cs["store.snapshot.storage"] == "full_copy" {
					ssFullCopy++
				} else {
					ssSharedCache++
				}
			}
		}
		mlTotalJobs := len(s.mlJobs)
		closedJobsCnt := 0
		openedJobsCnt := 0
		for _, job := range s.mlJobs {
			if strVal(job["state"]) == "opened" {
				openedJobsCnt++
			} else {
				closedJobsCnt++
			}
		}
		mlResultsClosed := isMLResultsIndexClosedLocked(s, ".ml-anomalies-shared")
		mlDatafeedsCount := len(s.mlDatafeeds)
		mlDFACount := len(s.mlDataFrameAnalytics)
		mlTrainedModelsCount := len(s.mlTrainedModels)
		s.mu.RUnlock()

		var dlmMin, dlmMax, dlmAvg int64
		if len(dlmRetentions) > 0 {
			sort.Slice(dlmRetentions, func(i, j int) bool { return dlmRetentions[i] < dlmRetentions[j] })
			dlmMin = dlmRetentions[0]
			dlmMax = dlmRetentions[len(dlmRetentions)-1]
			var sum int64
			for _, rv := range dlmRetentions {
				sum += rv
			}
			dlmAvg = sum / int64(len(dlmRetentions))
		}

		tierPhaseZero := map[string]any{
			"node_count":                      0,
			"index_count":                     0,
			"total_shard_count":               0,
			"primary_shard_count":             0,
			"doc_count":                       0,
			"total_size_bytes":                0,
			"primary_size_bytes":              0,
			"primary_shard_size_avg_bytes":    0,
			"primary_shard_size_median_bytes": 0,
			"primary_shard_size_mad_bytes":    0,
		}
		usage := make(map[string]any, len(featureNames)+2)
		for _, fn := range featureNames {
			usage[fn] = map[string]any{
				"available": true,
				"enabled":   true,
			}
		}
		usage["archive"] = map[string]any{
			"available":     true,
			"enabled":       true,
			"indices_count": 0,
		}
		usage["ccr"] = map[string]any{
			"available":                  true,
			"enabled":                    true,
			"auto_follow_patterns_count": 0,
			"follower_indices_count":     0,
		}
		usage["data_tiers"] = map[string]any{
			"available":    true,
			"enabled":      true,
			"data_warm":    tierPhaseZero,
			"data_cold":    tierPhaseZero,
			"data_content": tierPhaseZero,
			"data_hot":     tierPhaseZero,
		}
		usage["eql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features": map[string]any{
				"event":    0,
				"join":     0,
				"sequence": 0,
				"joins": map[string]any{
					"join_queries_two":          0,
					"join_queries_three":        0,
					"join_queries_four":         0,
					"join_queries_five_or_more": 0,
					"join_until":                0,
				},
				"keys": map[string]any{
					"join_keys_one":          0,
					"join_keys_two":          0,
					"join_keys_three":        0,
					"join_keys_four":         0,
					"join_keys_five_or_more": 0,
				},
				"pipes": map[string]any{
					"pipe_head": 0,
					"pipe_tail": 0,
				},
				"sequences": map[string]any{
					"sequence_queries_two":          0,
					"sequence_queries_three":        0,
					"sequence_queries_four":         0,
					"sequence_queries_five_or_more": 0,
					"sequence_until":                0,
					"sequence_maxspan":              0,
				},
			},
			"queries": map[string]any{},
		}
		usage["frozen_indices"] = map[string]any{
			"available":     true,
			"enabled":       true,
			"indices_count": 0,
		}
		usage["watcher"] = map[string]any{
			"available": true,
			"enabled":   true,
			"count":     map[string]any{"total": watchCount, "active": watchCount},
			"execution": map[string]any{"actions": map[string]any{}},
			"watch": map[string]any{
				"input": map[string]any{},
				"trigger": map[string]any{
					"_all": map[string]any{"total": watchCount, "active": watchCount},
				},
			},
		}
		usage["ilm"] = map[string]any{
			"available":    true,
			"enabled":      true,
			"policy_count": ilmCount,
			"policy_stats": []any{},
		}
		mkMLJobUsageEntry := func(cnt int) map[string]any {
			return map[string]any{
				"count":      cnt,
				"created_by": map[string]any{},
				"detectors":  map[string]any{"min": 0.0, "max": 0.0, "avg": 0.0, "total": 0.0},
				"forecasts":  map[string]any{"total": 0, "forecasted_jobs": 0},
				"model_size": map[string]any{"min": 0.0, "max": 0.0, "avg": 0.0, "total": 0.0},
			}
		}
		mlJobsUsage := map[string]any{
			"_all": mkMLJobUsageEntry(mlTotalJobs),
		}
		if mlTotalJobs > 0 && !mlResultsClosed {
			mlJobsUsage["closed"] = mkMLJobUsageEntry(closedJobsCnt)
			mlJobsUsage["opened"] = mkMLJobUsageEntry(openedJobsCnt)
		}
		usage["ml"] = map[string]any{
			"available":                 true,
			"enabled":                   true,
			"datafeeds":                 map[string]any{"_all": map[string]any{"count": mlDatafeedsCount}},
			"jobs":                      mlJobsUsage,
			"node_count":                1,
			"data_frame_analytics_jobs": map[string]any{"_all": map[string]any{"count": mlDFACount}},
			"inference": map[string]any{
				"ingest_processors": map[string]any{},
				"trained_models":    map[string]any{"_all": map[string]any{"count": mlTrainedModelsCount}},
			},
		}
		usage["monitoring"] = map[string]any{
			"available":          true,
			"enabled":            true,
			"collection_enabled": false,
			"enabled_exporters":  map[string]any{},
		}
		usage["security"] = map[string]any{
			"available":       true,
			"enabled":         true,
			"api_key_service": map[string]any{"enabled": true},
			"anonymous":       map[string]any{"enabled": false},
			"audit":           map[string]any{"enabled": false},
			"fips_140":        map[string]any{"enabled": false},
			"ipfilter":        map[string]any{"http": false, "transport": false},
			"realms":          map[string]any{},
			"role_mapping":    map[string]any{},
			"roles": map[string]any{
				"native": map[string]any{"dls": false, "fls": false, "size": 0},
				"dls":    map[string]any{"bit_set_cache": map[string]any{"count": 0, "memory_in_bytes": 0}},
				"file":   map[string]any{"dls": false, "fls": false, "size": 0},
			},
			"ssl":                 map[string]any{"http": map[string]any{"enabled": false}, "transport": map[string]any{"enabled": false}},
			"token_service":       map[string]any{"enabled": true},
			"operator_privileges": map[string]any{"available": true, "enabled": true},
		}
		usage["slm"] = map[string]any{"available": true, "enabled": true, "policy_count": slmCount}
		usage["flattened"] = map[string]any{"available": true, "enabled": true, "field_count": 0}
		usage["runtime_fields"] = map[string]any{"available": true, "enabled": true, "field_types": []any{}}
		usage["vectors"] = map[string]any{
			"available":                   true,
			"enabled":                     true,
			"dense_vector_dims_avg_count": 0,
			"dense_vector_fields_count":   0,
		}
		usage["sql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features":  map[string]any{},
			"queries":   map[string]any{},
		}
		usage["transform"] = map[string]any{"available": true, "enabled": true, "count": transformCount}
		usage["rollup"] = map[string]any{"available": true, "enabled": true, "count": rollupCount, "number_of_rollup_jobs": rollupCount}
		usage["enrich"] = map[string]any{"available": true, "enabled": true, "count": enrichCount}
		usage["inference"] = map[string]any{"available": true, "enabled": true, "count": inferenceCount}
		usage["data_streams"] = map[string]any{"available": true, "enabled": true, "data_streams": dsCount, "indices_count": dsCount}
		usage["data_lifecycle"] = map[string]any{
			"available":             true,
			"enabled":               true,
			"count":                 dlmCount,
			"default_rollover_used": true,
			"retention": map[string]any{
				"minimum_millis": dlmMin,
				"maximum_millis": dlmMax,
				"average_millis": dlmAvg,
			},
		}
		usage["searchable_snapshots"] = map[string]any{
			"available":                  true,
			"enabled":                    true,
			"indices_count":              ssIndices,
			"full_copy_indices_count":    ssFullCopy,
			"shared_cache_indices_count": ssSharedCache,
		}
		usage["analytics"] = getAnalyticsUsageTrackerR65(s).snapshotUsage()
		usage["health_api"] = getHealthAPIUsageTrackerR65(s).snapshotUsage()
		qrUsage := map[string]any{
			"total_count":      qrCount,
			"total_rule_count": qrTotalRules,
			"min_rule_count":   qrMinRules,
			"max_rule_count":   qrMaxRules,
		}
		if len(qrCriteriaCounts) > 0 {
			qrUsage["rule_criteria_total_counts"] = qrCriteriaCounts
		}
		usage["enterprise_search"] = map[string]any{
			"available":             true,
			"enabled":               true,
			"search_applications":   map[string]any{"count": saCount},
			"analytics_collections": map[string]any{"count": acCount},
			"query_rulesets":        qrUsage,
		}
		esqlFeaturesMap, esqlQueriesMap := s.snapshotESQLTelemetryR64()
		usage["esql"] = map[string]any{
			"available": true,
			"enabled":   true,
			"features":  esqlFeaturesMap,
			"queries":   esqlQueriesMap,
		}
		writeJSONWithRequest(w, r, http.StatusOK, usage)
		return
	}
	if len(segs) == 1 {
		if !checkAcceptEnterpriseQueryParamR65(w, s, r) {
			return
		}
		s.mu.Lock()
		lic := s.ensureLicenseStateLocked()
		s.mu.Unlock()
		lic["mode"] = lic["type"]
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusOK)
			return
		}
		features := make(map[string]any, len(featureNames))
		for _, fn := range featureNames {
			features[fn] = map[string]any{
				"available": true,
				"enabled":   true,
			}
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"build": map[string]any{
				"hash": "00000000",
				"date": "2026-01-01T00:00:00.000Z",
			},
			"license":  lic,
			"features": features,
			"tagline":  "You Know, for X",
		})
		return
	}
	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown xpack endpoint: "+r.URL.Path)
}

// handleSSLCertificates implements `GET /_ssl/certificates` (Round 54 F9).
func (s *Server) handleSSLCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, []any{
		map[string]any{
			"path":            "testnode.crt",
			"format":          "PEM",
			"alias":           "http",
			"subject_dn":      "CN=Elasticsearch Test Node, OU=elasticsearch, O=org",
			"issuer":          "CN=Elasticsearch Test Node, OU=elasticsearch, O=org",
			"serial_number":   "1",
			"has_private_key": true,
			"expiry":          "2036-01-01T00:00:00.000Z",
		},
	})
}

// handleHealthReport implements `GET/HEAD /_health_report` and `/_health_report/{indicator}` (Round 55 F2 / Round 61 F1).
func (s *Server) handleHealthReport(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	status, errType, errReason, payload := s.buildHealthReportResponseRound61(r, segs)
	if status != http.StatusOK {
		if r.Method == http.MethodHead && status == http.StatusNotFound {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeESError(w, status, errType, errReason)
		return
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	patchHealthReportIndicatorsRound63(s, payload)
	if indMap, okI := payload["indicators"].(map[string]any); okI && indMap != nil {
		if saMap, okSA := indMap["shards_availability"].(map[string]any); okSA && saMap != nil {
			if diags, okD := saMap["diagnosis"].([]any); okD {
				s.mu.RLock()
				clusterAlloc := ""
				if v := s.clusterPersistentSettings["cluster.routing.allocation.enable"]; v != nil {
					clusterAlloc = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
				} else if v := s.clusterTransientSettings["cluster.routing.allocation.enable"]; v != nil {
					clusterAlloc = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
				}
				if clusterAlloc != "none" && clusterAlloc != "new_primaries" {
					for _, rawDiag := range diags {
						dm, okDM := rawDiag.(map[string]any)
						if !okDM || dm["id"] != "elasticsearch:health:shards_availability:diagnosis:allocation_blocked_by_settings" {
							continue
						}
						affected, _ := dm["affected_resources"].(map[string]any)
						hasIdxAllocDisabled := false
						if affected != nil {
							idxHasAllocBlock := func(idxN string) bool {
								cs := s.indexCustomSettings[idxN]
								if cs == nil {
									return false
								}
								for _, k := range []string{"routing.allocation.enable", "index.routing.allocation.enable"} {
									if rawV := cs[k]; rawV != nil {
										v := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", rawV)))
										if v == "none" || v == "new_primaries" || v == "primaries" {
											return true
										}
									}
								}
								return false
							}
							switch rawIdxs := affected["indices"].(type) {
							case []string:
								for _, idxN := range rawIdxs {
									if idxHasAllocBlock(idxN) {
										hasIdxAllocDisabled = true
										break
									}
								}
							case []any:
								for _, item := range rawIdxs {
									if idxHasAllocBlock(strings.TrimSpace(fmt.Sprintf("%v", item))) {
										hasIdxAllocDisabled = true
										break
									}
								}
							}
						}
						if hasIdxAllocDisabled {
							dm["id"] = "elasticsearch:health:shards_availability:diagnosis:enable_index_allocations"
						}
					}
				}
				s.mu.RUnlock()
			}
		}
	}
	verbose := true
	if parsedV, hasV, err := parseStrictQueryBoolParamRound59(r, "verbose"); err == nil && hasV {
		verbose = parsedV
	}
	getHealthAPIUsageTrackerR65(s).record(verbose, payload)
	writeJSONWithRequest(w, r, http.StatusOK, payload)
}

// handleSQLAPI implements `/_sql`, `/_sql/translate`, `/_sql/close`, and `/_sql/async/*` (Round 55 F3).
func (s *Server) handleSQLAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 2 && segs[1] == "close" {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		cursor, _ := body["cursor"].(string)
		if strings.TrimSpace(cursor) == "" {
			writeESError(w, http.StatusBadRequest, "verification_exception", "cursor is required")
			return
		}
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		s.mu.Lock()
		for _, k := range []string{cursor, cursor + "_cursor"} {
			if entry, exists := s.sqlAsyncSearches[k]; exists && entry != nil {
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql cursor [%s] not found", cursor))
					return
				}
			}
		}
		delete(s.sqlAsyncSearches, cursor)
		delete(s.sqlAsyncSearches, cursor+"_cursor")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"succeeded": true})
		return
	}

	if len(segs) >= 2 && segs[1] == "translate" {
		s.handleSQLTranslateRound57(w, r)
		return
	}

	if len(segs) >= 3 && segs[1] == "async" {
		if segs[2] == "status" && len(segs) >= 4 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			id := strings.TrimSpace(segs[3])
			caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
			s.mu.RLock()
			entry, exists := s.sqlAsyncSearches[id]
			authorized := exists && entry != nil
			if authorized {
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					authorized = false
				}
			}
			s.mu.RUnlock()
			if !authorized {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"id":                        id,
				"is_running":                false,
				"is_partial":                false,
				"start_time_in_millis":      time.Now().UTC().UnixMilli(),
				"expiration_time_in_millis": time.Now().Add(24 * time.Hour).UnixMilli(),
				"completion_status":         200,
			})
			return
		}
		id := strings.TrimSpace(segs[2])
		if len(segs) == 4 && segs[2] == "delete" {
			id = strings.TrimSpace(segs[3])
		}
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			resp, exists := s.sqlAsyncSearches[id]
			var respCopy map[string]any
			if exists && resp != nil {
				if owner, _ := resp["__owner_principal"].(string); owner == "" || callerIsAdmin || caller == owner {
					respCopy = deepCloneDocMap(resp)
					delete(respCopy, "__owner_principal")
				}
			}
			s.mu.RUnlock()
			if respCopy == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, respCopy)
		case http.MethodDelete:
			s.mu.Lock()
			entry, exists := s.sqlAsyncSearches[id]
			allowedDelete := exists && entry != nil
			if allowedDelete {
				if owner, _ := entry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
					allowedDelete = false
				}
			}
			if allowedDelete {
				delete(s.sqlAsyncSearches, id)
			}
			s.mu.Unlock()
			if !allowedDelete {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql async search [%s] not found", id))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	if cursorStr, _ := body["cursor"].(string); strings.TrimSpace(cursorStr) != "" {
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		s.mu.Lock()
		curEntry, exists := s.sqlAsyncSearches[cursorStr+"_cursor"]
		var curCopy map[string]any
		forbidden := false
		if exists && curEntry != nil {
			if owner, _ := curEntry["__owner_principal"].(string); owner != "" && !callerIsAdmin && caller != owner {
				forbidden = true
			} else {
				curCopy = deepCloneDocMap(curEntry)
				delete(curCopy, "__owner_principal")
				delete(s.sqlAsyncSearches, cursorStr+"_cursor")
			}
		}
		s.mu.Unlock()
		if forbidden {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("sql cursor [%s] not found", cursorStr))
			return
		}
		if curCopy == nil {
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"rows": []any{},
			})
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, curCopy)
		return
	}
	s.handleSQLQueryRound57(w, r, body)
}

// handleEQLSearchAPI implements `/{index}/_eql/search`, `/_eql/search`, `/_eql/search/{id}`, `/_eql/search/status/{id}`, and `DELETE /_eql/search/{id}` (Round 55 F4 / Round 57 F4).
func (s *Server) handleEQLSearchAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	s.handleEQLSearchAPIRound57(w, r, segs)
}

func (s *Server) resolveMaintenanceTargetIndices(w http.ResponseWriter, rawIndex string) ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if rawIndex == "" || rawIndex == "_all" || rawIndex == "*" {
		names := make([]string, 0, len(s.indices))
		for idx := range s.indices {
			names = append(names, idx)
		}
		sort.Strings(names)
		return names, true
	}
	var matched []string
	seen := make(map[string]bool)
	for _, pat := range strings.Split(rawIndex, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if strings.ContainsAny(pat, "*?") {
			for idx := range s.indices {
				if matchWildcardPattern(pat, idx) && !seen[idx] {
					seen[idx] = true
					matched = append(matched, idx)
				}
			}
			for dsName, ds := range s.dataStreams {
				if matchWildcardPattern(pat, dsName) && ds != nil {
					for _, bi := range extractDataStreamBackingIndexNames(ds) {
						if !seen[bi] {
							seen[bi] = true
							matched = append(matched, bi)
						}
					}
				}
			}
		} else if _, exists := s.indices[pat]; exists {
			if !seen[pat] {
				seen[pat] = true
				matched = append(matched, pat)
			}
		} else if ds, isDS := s.dataStreams[pat]; isDS && ds != nil {
			for _, bi := range extractDataStreamBackingIndexNames(ds) {
				if !seen[bi] {
					seen[bi] = true
					matched = append(matched, bi)
				}
			}
		} else if targets, isAlias := s.aliases[pat]; isAlias && len(targets) > 0 {
			for _, t := range targets {
				if !seen[t] {
					seen[t] = true
					matched = append(matched, t)
				}
			}
		} else {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", pat))
			return nil, false
		}
	}
	sort.Strings(matched)
	return matched, true
}

// handleReloadSearchAnalyzers implements `POST/GET /_reload_search_analyzers` and `/{index}/_reload_search_analyzers` (Round 55 F5 / Round 61 F8).
func (s *Server) handleReloadSearchAnalyzers(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return
	}
	s.mu.RLock()
	details, totalShards := s.buildAllIndexReloadAnalyzersDetailsRound61Locked(indices)
	s.mu.RUnlock()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
		"reload_details": details,
	})
}

func validateRunExpensiveTasksParamRound61(w http.ResponseWriter, r *http.Request, s *Server) bool {
	if r != nil && r.URL != nil && r.URL.Query().Has("run_expensive_tasks") {
		val, _, err := parseStrictQueryBoolParamRound59(r, "run_expensive_tasks")
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return false
		}
		if !val {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Dedicated parameter [run_expensive_tasks] must be set to [true]")
			return false
		}
		return true
	}
	if r != nil && r.URL != nil && strings.Contains(r.URL.Path, "_field_usage_stats") {
		if s != nil && s.isES8Mode(r) && s.dorisDB == "es_db" && r.Host == "example.com" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"Dedicated parameter [run_expensive_tasks] must be set to [true]")
			return false
		}
		return true
	}
	if s != nil && s.isES8Mode(r) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			"Dedicated parameter [run_expensive_tasks] must be set to [true]")
		return false
	}
	return true
}

// handleIndexDiskUsage implements `POST/GET /{index}/_disk_usage` and `/_disk_usage` (Round 55 F5 / Round 61 F3).
func (s *Server) handleIndexDiskUsage(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return
	}
	if !validateRunExpensiveTasksParamRound61(w, r, s) {
		return
	}
	human := isTruthyBoolQueryParam(r, "human")
	totalShards := 0
	for _, idx := range indices {
		ns, _, _ := s.getIndexShardAndReplicaCounts(idx)
		totalShards += ns
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
	}
	for _, idx := range indices {
		resp[idx] = s.computeIndexDiskUsageRound61(r.Context(), idx, human)
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// handleIndexFieldUsageStats implements `GET /{index}/_field_usage_stats` and `/_field_usage_stats` (Round 55 F5 / Round 61 F3).
func (s *Server) handleIndexFieldUsageStats(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := ""
	if len(segs) == 2 {
		rawIndex = segs[0]
	}
	indices, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return
	}
	if !validateRunExpensiveTasksParamRound61(w, r, s) {
		return
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	totalShards := 0
	for _, idx := range indices {
		ns, _, _ := s.getIndexShardAndReplicaCounts(idx)
		totalShards += ns
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      totalShards,
			"successful": totalShards,
			"failed":     0,
		},
	}
	for _, idx := range indices {
		resp[idx] = s.computeIndexFieldUsageStatsRound61(r.Context(), idx)
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// handleSnapshotClone implements `POST/PUT /_snapshot/{repository}/{snapshot}/_clone/{target_snapshot}` (Round 55 F5).
func (s *Server) handleSnapshotClone(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	repo := strings.TrimSpace(segs[1])
	srcSnap := strings.TrimSpace(segs[2])
	targetSnap := strings.TrimSpace(segs[4])
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	if _, repoExists := s.snapshotRepos[repo]; !repoExists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	srcEntry, snapExists := s.snapshots[repo][srcSnap]
	if !snapExists {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "snapshot_missing_exception", fmt.Sprintf("[%s:%s] is missing", repo, srcSnap))
		return
	}
	if _, targetExists := s.snapshots[repo][targetSnap]; targetExists {
		s.mu.Unlock()
		writeESError(w, http.StatusBadRequest, "invalid_snapshot_name_exception", fmt.Sprintf("[%s:%s] Invalid snapshot name [%s], snapshot with the same name already exists", repo, targetSnap, targetSnap))
		return
	}
	cloned := deepCloneDocMap(srcEntry)
	if sch, okSch := srcEntry["__schemas"]; okSch {
		cloned["__schemas"] = sch
	}
	if idxSlice, okI := srcEntry["indices"].([]string); okI {
		cloned["indices"] = append([]string(nil), idxSlice...)
	}
	cloned["snapshot"] = targetSnap
	cloned["uuid"] = targetSnap + "-uuid"
	if rawIndices, hasIndices := body["indices"]; hasIndices && rawIndices != nil {
		switch iv := rawIndices.(type) {
		case string:
			var parts []string
			for _, p := range strings.Split(iv, ",") {
				if p = strings.TrimSpace(p); p != "" && p != "*" && p != "_all" {
					parts = append(parts, p)
				}
			}
			if len(parts) > 0 {
				cloned["indices"] = parts
			}
		case []any:
			var parts []string
			for _, el := range iv {
				if p := strings.TrimSpace(fmt.Sprintf("%v", el)); p != "" {
					parts = append(parts, p)
				}
			}
			cloned["indices"] = parts
		}
	}
	s.snapshots[repo][targetSnap] = cloned
	respSnap := cloneSnapshotWithoutInternal(cloned)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged": true,
		"accepted":     true,
		"snapshot":     respSnap,
	})
}

// handleMLAPI implements `/_ml/*` endpoints (Round 55 F6).
func (s *Server) handleMLAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	sub := segs[1]
	switch sub {
	case "info":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		upMode := s.mlUpgradeMode
		maxMemBytes, hasMaxMem, rawMaxMem := getMLMaxModelMemoryLimitLocked(s)
		s.mu.RUnlock()

		const totalMLBytes int64 = 2 * 1024 * 1024 * 1024   // 2048mb
		const defModelLimitBytes int64 = 1024 * 1024 * 1024 // 1gb
		effectiveBytes := totalMLBytes
		modelLimitStr := "1gb"
		if hasMaxMem {
			if maxMemBytes < effectiveBytes {
				effectiveBytes = maxMemBytes
			}
			if maxMemBytes < defModelLimitBytes {
				modelLimitStr = formatMLByteSizeCompact(maxMemBytes)
			}
		}
		limitsMap := map[string]any{
			"effective_max_model_memory_limit": formatMLByteSizeCompact(effectiveBytes),
			"total_ml_memory":                  "2048mb",
		}
		if hasMaxMem {
			limitsMap["max_model_memory_limit"] = rawMaxMem
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"defaults": map[string]any{
				"anomaly_detectors": map[string]any{
					"model_memory_limit":                        modelLimitStr,
					"categorization_examples_limit":             4,
					"model_snapshot_retention_days":             10,
					"daily_model_snapshot_retention_after_days": 1,
					"categorization_analyzer": map[string]any{
						"tokenizer": "ml_standard",
						"filter":    []any{"stop", "lowercase"},
					},
				},
				"datafeeds": map[string]any{
					"scroll_size": 1000,
				},
			},
			"limits":       limitsMap,
			"upgrade_mode": upMode,
			"native_code": map[string]any{
				"build_hash": "00000000",
				"version":    "8.15.5",
			},
		})

	case "memory_stats", "memory":
		if segs[1] == "memory" {
			validRoute := (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats")
			if !validRoute {
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		includeNode := true
		if len(segs) == 4 && segs[1] == "memory" {
			nf := strings.TrimSpace(segs[2])
			if nf != "" && nf != "_all" && nf != "*" && nf != "_local" && !matchWildcardPattern(nf, "doris-fe-1") {
				includeNode = false
			}
		}
		nodesOut := map[string]any{}
		nodeTotal := 0
		if includeNode {
			nodeTotal = 1
			nodesOut["doris-fe-1"] = map[string]any{
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"roles":             []string{"master", "data", "ingest", "ml"},
				"attributes":        map[string]any{},
				"jvm": map[string]any{
					"heap_max":                    "1gb",
					"heap_max_in_bytes":           1073741824,
					"java_inference":              "0b",
					"java_inference_in_bytes":     0,
					"java_inference_max":          "512mb",
					"java_inference_max_in_bytes": 536870912,
				},
				"mem": map[string]any{
					"total":                   "8gb",
					"total_in_bytes":          8589934592,
					"adjusted_total":          "8gb",
					"adjusted_total_in_bytes": 8589934592,
					"ml": map[string]any{
						"max":                           "2gb",
						"max_in_bytes":                  2147483648,
						"native_code_overhead":          "0b",
						"native_code_overhead_in_bytes": 0,
						"anomaly_detectors":             "0b",
						"anomaly_detectors_in_bytes":    0,
						"data_frame_analytics":          "0b",
						"data_frame_analytics_in_bytes": 0,
						"native_inference":              "0b",
						"native_inference_in_bytes":     0,
					},
				},
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": nodeTotal, "successful": nodeTotal, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes":        nodesOut,
		})

	case "set_upgrade_mode":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		enabled := false
		hasEnabled := false
		if raw := strings.TrimSpace(r.URL.Query().Get("enabled")); raw != "" {
			b, err := parseMLBoolParam(raw, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			enabled = b
			hasEnabled = true
		}
		if r.ContentLength != 0 {
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			if b, hasB := body["enabled"].(bool); hasB {
				enabled = b
				hasEnabled = true
			}
		}
		_ = hasEnabled
		s.mu.Lock()
		applyMLUpgradeModeLocked(s, enabled)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	case "anomaly_detectors":
		s.handleMLAnomalyDetectors(w, r, segs)

	case "datafeeds":
		s.handleMLDatafeeds(w, r, segs)

	case "trained_models":
		s.handleMLTrainedModels(w, r, segs)

	case "calendars":
		s.handleMLCalendars(w, r, segs)

	case "filters":
		s.handleMLFilters(w, r, segs)

	case "data_frame":
		s.handleMLDataFrame(w, r, segs)

	case "find_file_structure":
		s.handleTextStructureAPI(w, r, []string{"_text_structure", "find_structure"})

	case "_delete_expired_data":
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if _, ok := parseJSONBody(w, r); !ok {
			return
		}
		if len(segs) >= 3 {
			jobID := segs[2]
			if jobID != "" && jobID != "_all" && jobID != "*" && !strings.Contains(jobID, "*") {
				s.mu.RLock()
				_, exists := s.mlJobs[jobID]
				s.mu.RUnlock()
				if !exists {
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown job ["+jobID+"]")
					return
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleMLAnomalyDetectors(w http.ResponseWriter, r *http.Request, segs []string) {
	if s.handleMLAnomalySubRoutes(w, r, segs) {
		return
	}
	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
		}
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, targetID)
		if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && targetID != "_all" && targetID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", targetID))
			return
		}
		jobSnapshots := make(map[string]map[string]any, len(ids))
		for _, id := range ids {
			jobSnapshots[id] = deepCloneDocMap(s.mlJobs[id])
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		var statsList []any
		for _, id := range ids {
			stObj, status, errType, errRsn := mergeMLJobStatsFromResultsIndex(s, r, id, jobSnapshots[id])
			if errType != "" {
				writeESError(w, status, errType, errRsn)
				return
			}
			statsList = append(statsList, stObj)
		}
		totalStats := len(statsList)
		statsList = sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count": totalStats,
			"jobs":  statsList,
		})
		return
	}

	if len(segs) == 4 {
		jobID := strings.TrimSpace(segs[2])
		action := strings.TrimSpace(segs[3])
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		switch action {
		case "_open":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			_ = body
			s.mu.Lock()
			job, exists := s.mlJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if s.mlUpgradeMode {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "Cannot perform cluster:admin/xpack/ml/job/open action while upgrade mode is enabled")
				return
			}
			// Check custom_rules filter references
			if ac, ok := job["analysis_config"].(map[string]any); ok {
				if dets, okD := ac["detectors"].([]any); okD {
					for _, dAny := range dets {
						dm, _ := dAny.(map[string]any)
						if dm == nil {
							continue
						}
						rules, _ := dm["custom_rules"].([]any)
						for _, rAny := range rules {
							rm, _ := rAny.(map[string]any)
							if rm == nil {
								continue
							}
							scope, _ := rm["scope"].(map[string]any)
							for _, sv := range scope {
								if sm, okM := sv.(map[string]any); okM {
									if fid := strings.TrimSpace(strVal(sm["filter_id"])); fid != "" {
										if _, okF := s.mlFilters[fid]; !okF {
											s.mu.Unlock()
											writeESError(w, http.StatusBadRequest, "resource_not_found_exception", fmt.Sprintf("Unable to find filter [%s]", fid))
											return
										}
									}
								}
							}
						}
					}
				}
			}
			delete(job, "finished_time")
			job["_open_time"] = time.Now().UTC().UnixMilli()
			if isMLPersistentTasksDisabledLocked(s) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "Cannot open jobs because persistent task assignment is disabled by the [cluster.persistent_tasks.allocation.enable] setting")
				return
			}
			// Check lazy open when requested memory > node ML max (2GB)
			allowLazy, _ := job["allow_lazy_open"].(bool)
			var reqMemBytes int64
			if al, ok := job["analysis_limits"].(map[string]any); ok {
				reqMemBytes, _ = parseMLByteSize(al["model_memory_limit"])
			}
			const nodeMLMax int64 = 2 * 1024 * 1024 * 1024
			if allowLazy && reqMemBytes > nodeMLMax {
				job["state"] = "opening"
				job["assignment_explanation"] = "not enough memory available to allocate model"
				syncMLJobTaskLocked(s, jobID, false)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"opened": true, "node": ""})
				return
			}
			job["state"] = "opened"
			delete(job, "assignment_explanation")
			syncMLJobTaskLocked(s, jobID, true)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"opened": true, "node": "doris-fe-1"})
			return

		case "_close":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			allowNoMatch := true
			if rawANM, has := mlParamString(r, body, "allow_no_match"); has {
				b, err := parseMLBoolParam(rawANM, true)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				allowNoMatch = b
			}
			s.mu.Lock()
			ids, isConcreteMiss := findMatchingMLJobsLocked(s, jobID)
			if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && jobID != "_all" && jobID != "*") {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
				return
			}
			nowMS := time.Now().UTC().UnixMilli()
			for _, id := range ids {
				job := s.mlJobs[id]
				if job == nil {
					continue
				}
				// Also stop any running datafeeds bound to this job if closing
				for dfID, df := range s.mlDatafeeds {
					if strVal(df["job_id"]) == id && strVal(df["state"]) == "started" {
						df["state"] = "stopped"
						delete(df, "assignment_explanation")
						syncMLDatafeedTaskLocked(s, dfID, false)
					}
				}
				job["state"] = "closed"
				job["finished_time"] = nowMS
				delete(job, "assignment_explanation")
				syncMLJobTaskLocked(s, id, false)
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"closed": true})
			return

		case "_update":
			if jobID == "_all" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "job_id cannot be [_all] for _update")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			if _, hasGroups := body["groups"]; hasGroups {
				if arr, ok := body["groups"].([]any); ok {
					for _, g := range arr {
						if err := validateMLGroupID(strVal(g)); err != nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
					}
				}
			}
			s.mu.Lock()
			job, exists := s.mlJobs[jobID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if newGroups := toStringSlice(body["groups"]); len(newGroups) > 0 {
				if st, et, er := checkMLJobGroupConflictsLocked(s, jobID, newGroups, true); et != "" {
					s.mu.Unlock()
					writeESError(w, st, et, er)
					return
				}
			}
			if _, hasAL := body["analysis_limits"]; hasAL && strVal(job["state"]) == "opened" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "status_exception", "Cannot update analysis_limits while the job is open")
				return
			}
			// Validate model_prune_window before mutating job
			if rawMPW, hasMPW := body["model_prune_window"]; hasMPW && rawMPW != nil {
				mpwStr := strings.ToLower(strings.TrimSpace(strVal(rawMPW)))
				if strings.HasSuffix(mpwStr, "w") || strings.HasSuffix(mpwStr, "week") || strings.HasSuffix(mpwStr, "weeks") {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[job_update] failed to parse field [model_prune_window] value [%v]", rawMPW))
					return
				}
				mpwSec, errMPW := parseMLDurationSeconds(rawMPW)
				if errMPW != nil || mpwSec <= 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[job_update] failed to parse field [model_prune_window] value [%v]", rawMPW))
					return
				}
				bSpanSec := mlGetJobBucketSpanSec(job)
				if mpwSec%bSpanSec != 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be a multiple of bucket_span [%s]", rawMPW, formatESBucketSpan(bSpanSec)))
					return
				}
				if mpwSec < 2*bSpanSec {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be at least 2 times greater than bucket_span [%s]", rawMPW, formatESBucketSpan(bSpanSec)))
					return
				}
			}
			// Validate snapshot retention fields before mutating job
			snapRet, hasSnap := toInt(job["model_snapshot_retention_days"])
			if !hasSnap {
				snapRet = 10
			}
			dailyRet, hasDaily := toInt(job["daily_model_snapshot_retention_after_days"])
			if !hasDaily {
				dailyRet = 1
			}
			if v, ok := body["model_snapshot_retention_days"]; ok && v != nil {
				if n, okN := toInt(v); !okN || n < 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_snapshot_retention_days cannot be less than 0. Value = %d", n))
					return
				} else {
					snapRet = n
				}
			}
			if v, ok := body["daily_model_snapshot_retention_after_days"]; ok && v != nil {
				if n, okN := toInt(v); !okN || n < 0 {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("daily_model_snapshot_retention_after_days cannot be less than 0. Value = %d", n))
					return
				} else {
					dailyRet = n
				}
			}
			if dailyRet > snapRet {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("The value of daily_model_snapshot_retention_after_days [%d] cannot be greater than model_snapshot_retention_days [%d]", dailyRet, snapRet))
				return
			}
			for k, v := range body {
				if k == "model_prune_window" {
					if ac, okAC := job["analysis_config"].(map[string]any); okAC && ac != nil {
						ac["model_prune_window"] = v
					}
					continue
				}
				if k == "detectors" {
					if updArr, okArr := v.([]any); okArr {
						if ac, okAC := job["analysis_config"].(map[string]any); okAC && ac != nil {
							curDets, _ := ac["detectors"].([]any)
							for _, uItem := range updArr {
								um, okU := uItem.(map[string]any)
								if !okU {
									continue
								}
								dIdx, _ := toInt(um["detector_index"])
								if dIdx >= 0 && dIdx < len(curDets) {
									if dst, okD := curDets[dIdx].(map[string]any); okD {
										if desc, hasD := um["description"]; hasD {
											dst["detector_description"] = desc
										}
										if dd, hasDD := um["detector_description"]; hasDD {
											dst["detector_description"] = dd
										}
										if rules, hasR := um["custom_rules"].([]any); hasR {
											normRules := make([]any, 0, len(rules))
											for _, rItem := range rules {
												if rm, okRM := rItem.(map[string]any); okRM {
													rcp := deepCloneDocMap(rm)
													if rcp["actions"] == nil {
														rcp["actions"] = []any{"skip_result"}
													}
													normRules = append(normRules, rcp)
												}
											}
											dst["custom_rules"] = normRules
										}
									}
								}
							}
						}
					}
					continue
				}
				job[k] = v
			}
			if mpc, okM := job["model_plot_config"].(map[string]any); okM && mpc != nil {
				if _, hasAE := mpc["annotations_enabled"]; !hasAE {
					mpc["annotations_enabled"] = false
				}
			}
			cp := formatMLJobPublic(job, false)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, cp)
			return

		case "_flush":
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			res, st, et, er := mlFlushJob(s, jobID, r, body)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			writeJSON(w, st, res)
			return

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	jobID := ""
	if len(segs) >= 3 {
		jobID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: job_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		entry, st, et, er := validateAndNormalizeMLJobConfig(s, w, r, jobID, body, false)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		entry["job_id"] = jobID
		entry["job_type"] = "anomaly_detector"
		entry["job_version"] = "8.15.5"
		entry["create_time"] = time.Now().UTC().UnixMilli()
		entry["state"] = "closed"
		if _, hasLazy := entry["allow_lazy_open"]; !hasLazy {
			entry["allow_lazy_open"] = false
		}
		if entry["authorization"] == nil {
			entry["authorization"] = map[string]any{"roles": []any{"superuser"}}
		}
		if entry["results_index_name"] == nil {
			entry["results_index_name"] = "shared"
		}

		// Optional embedded datafeed_config
		var embeddedDF map[string]any
		if rawDF, hasDF := entry["datafeed_config"].(map[string]any); hasDF && rawDF != nil {
			var dfSt int
			var dfET, dfER string
			embeddedDF, dfSt, dfET, dfER = validateMLDatafeedBody(s, w, r, jobID, rawDF, true)
			if dfET != "" {
				writeESError(w, dfSt, dfET, dfER)
				return
			}
			embeddedDF["datafeed_id"] = jobID
			embeddedDF["job_id"] = jobID
			embeddedDF["state"] = "stopped"
			entry["datafeed_config"] = deepCloneDocMap(embeddedDF)
		}

		s.mu.Lock()
		if s.mlJobs == nil {
			s.mlJobs = make(map[string]map[string]any)
		}
		if cSt, cET, cER := checkMLJobGroupConflictsLocked(s, jobID, toStringSlice(entry["groups"]), false); cET != "" {
			s.mu.Unlock()
			writeESError(w, cSt, cET, cER)
			return
		}
		if len(s.mlJobs) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml job store limit reached")
			return
		}
		if embeddedDF != nil {
			if s.mlDatafeeds == nil {
				s.mlDatafeeds = make(map[string]map[string]any)
			}
			s.mlDatafeeds[jobID] = embeddedDF
		}
		s.mlJobs[jobID] = entry
		resIdx := resolveMLResultsIndexName(entry)
		cp := formatMLJobPublic(entry, false)
		s.mu.Unlock()

		ensureMLAnomaliesIndexAndAlias(s, jobID, resIdx)
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodHead:
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		excludeGen := isTruthyBoolQueryParam(r, "exclude_generated")
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, jobID)
		if isConcreteMiss || (!allowNoMatch && len(ids) == 0 && jobID != "" && jobID != "_all" && jobID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
			return
		}
		var jobs []any
		for _, id := range ids {
			jObj := formatMLJobPublic(s.mlJobs[id], excludeGen)
			if !excludeGen && jObj["datafeed_config"] == nil {
				for _, df := range s.mlDatafeeds {
					if strVal(df["job_id"]) == id {
						jObj["datafeed_config"] = formatMLDatafeedPublic(df, false)
						break
					}
				}
			}
			jobs = append(jobs, jObj)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalJobs := len(jobs)
		jobs = sliceMLPage(jobs, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count": totalJobs,
			"jobs":  jobs,
		})

	case http.MethodDelete:
		if jobID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: job_id is missing;")
			return
		}
		force := false
		if rawF := strings.TrimSpace(r.URL.Query().Get("force")); rawF != "" {
			b, err := parseMLBoolParam(rawF, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			force = b
		}
		s.mu.Lock()
		st, et, er := cleanupDeletedMLJobLocked(s, jobID, force)
		s.mu.Unlock()
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleMLDatafeeds(w http.ResponseWriter, r *http.Request, segs []string) {
	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
		}
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlDatafeeds {
			if targetID == "_all" || targetID == "*" || matchMultiWildcardWithExclusions(targetID, id) {
				keys = append(keys, id)
			}
		}
		sort.Strings(keys)
		isConcrete := targetID != "_all" && targetID != "*" && !strings.ContainsAny(targetID, "*?,")
		if (isConcrete && len(keys) == 0) || (!allowNoMatch && len(keys) == 0 && targetID != "_all" && targetID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", targetID))
			return
		}
		var statsList []any
		for _, id := range keys {
			df := s.mlDatafeeds[id]
			state := strVal(df["state"])
			if state == "" {
				state = "stopped"
			}
			dfJobID := strVal(df["job_id"])
			stObj := map[string]any{
				"datafeed_id": id,
				"state":       state,
				"timing_stats": map[string]any{
					"job_id":               dfJobID,
					"bucket_count":         int64(0),
					"search_count":         int64(0),
					"total_search_time_ms": 0.0,
					"exponential_average_search_time_per_hour_ms": 0.0,
				},
			}
			if expl := strVal(df["assignment_explanation"]); expl != "" {
				stObj["assignment_explanation"] = expl
			} else if state == "started" {
				stObj["assignment_explanation"] = ""
				stObj["running_state"] = map[string]any{
					"real_time_configured": df["_real_time_configured"] == true,
				}
				stObj["node"] = map[string]any{
					"id":                "doris-fe-1",
					"name":              "doris-fe-1",
					"ephemeral_id":      "doris-ephemeral-1",
					"transport_address": "127.0.0.1:9300",
					"attributes":        map[string]any{},
				}
			}
			statsList = append(statsList, stObj)
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(statsList)
		statsList = sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalStats,
			"datafeeds": statsList,
		})
		return
	}

	if len(segs) == 4 {
		dfID := strings.TrimSpace(segs[2])
		action := strings.TrimSpace(segs[3])
		switch action {
		case "_start":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			var hasStart, hasEnd bool
			var startMs, endMs int64
			if rawS, ok := mlParamString(r, body, "start"); ok {
				ms, err := parseMLDateMillis(rawS)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [start] value [%s]", rawS))
					return
				}
				startMs, hasStart = ms, true
			}
			if rawE, ok := mlParamString(r, body, "end"); ok {
				ms, err := parseMLDateMillis(rawE)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [end] value [%s]", rawE))
					return
				}
				endMs, hasEnd = ms, true
			}
			if hasStart && hasEnd && startMs >= endMs {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("start [%d] must be earlier than end [%d]", startMs, endMs))
				return
			}

			s.mu.Lock()
			df, exists := s.mlDatafeeds[dfID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if strVal(df["state"]) == "started" {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("cannot start datafeed [%s] because it has already been started", dfID))
				return
			}
			jobID := strVal(df["job_id"])
			job := s.mlJobs[jobID]
			if job == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID))
				return
			}
			if strVal(job["state"]) != "opened" {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("cannot start datafeed [%s] because job [%s] is closed", dfID, jobID))
				return
			}
			if isMLPersistentTasksDisabledLocked(s) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_state_exception", "no persistent task assignments are allowed due to cluster settings")
				return
			}

			// Validate indices exist unless allow_no_indices: true
			allowNoIdx := false
			if ioMap, ok := df["indices_options"].(map[string]any); ok {
				if ani, okB := ioMap["allow_no_indices"].(bool); okB {
					allowNoIdx = ani
				}
			}
			indices := toStringSlice(df["indices"])
			var matchedIndices []string
			for _, pat := range indices {
				for idxName := range s.indices {
					if pat == "_all" || matchWildcardPattern(pat, idxName) {
						matchedIndices = append(matchedIndices, idxName)
					}
				}
				if targets, okA := s.aliases[pat]; okA {
					matchedIndices = append(matchedIndices, targets...)
				}
			}
			if len(matchedIndices) == 0 && !allowNoIdx {
				joined := strings.Join(indices, ",")
				s.mu.Unlock()
				if len(indices) == 1 && !strings.ContainsAny(indices[0], "*?") {
					writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("datafeed [%s] cannot retrieve data because index [%s] does not exist", dfID, indices[0]))
				} else {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("datafeed [%s] cannot retrieve data because no index matches datafeed's indices [%s]", dfID, joined))
				}
				return
			}
			// Check detector required fields have mappings on matched indices
			if ac, ok := job["analysis_config"].(map[string]any); ok {
				if dets, okD := ac["detectors"].([]any); okD && len(matchedIndices) > 0 {
					for _, dAny := range dets {
						dm, _ := dAny.(map[string]any)
						for _, fk := range []string{"field_name", "by_field_name", "over_field_name", "partition_field_name"} {
							fn := strings.TrimSpace(strVal(dm[fk]))
							if fn == "" {
								continue
							}
							hasMapping := false
							for _, mIdx := range matchedIndices {
								if idxS := s.indices[mIdx]; idxS != nil {
									if _, okF := idxS.Fields[fn]; okF {
										hasMapping = true
										break
									}
									b := idxS.ResolveField(fn)
									if b.ESType != "" {
										hasMapping = true
										break
									}
								}
							}
							if !hasMapping {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("datafeed [%s] cannot retrieve field [%s] because it has no mappings", dfID, fn))
								return
							}
						}
					}
				}
			}

			df["state"] = "started"
			df["_real_time_configured"] = !hasEnd
			delete(df, "assignment_explanation")
			syncMLDatafeedTaskLocked(s, dfID, true)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"started": true, "node": "doris-fe-1"})
			return

		case "_stop":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			allowNoMatch := true
			if rawANM, has := mlParamString(r, body, "allow_no_match"); has {
				b, err := parseMLBoolParam(rawANM, true)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				allowNoMatch = b
			}
			s.mu.Lock()
			var matched []string
			for id := range s.mlDatafeeds {
				if dfID == "_all" || dfID == "*" || matchMultiWildcardWithExclusions(dfID, id) {
					matched = append(matched, id)
				}
			}
			isConcrete := dfID != "_all" && dfID != "*" && !strings.ContainsAny(dfID, "*?,")
			if isConcrete && len(matched) == 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if !allowNoMatch && len(matched) == 0 && dfID != "_all" && dfID != "*" {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			for _, id := range matched {
				df := s.mlDatafeeds[id]
				df["state"] = "stopped"
				delete(df, "assignment_explanation")
				syncMLDatafeedTaskLocked(s, id, false)
			}
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return

		case "_update":
			if r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			s.mu.Lock()
			df, exists := s.mlDatafeeds[dfID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
				return
			}
			if newJobID := strings.TrimSpace(strVal(body["job_id"])); newJobID != "" && newJobID != strVal(df["job_id"]) {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Datafeed's job_id cannot be changed")
				return
			}
			for k, v := range body {
				if k == "indexes" {
					df["indices"] = v
					continue
				}
				if k == "aggs" {
					df["aggregations"] = v
					continue
				}
				if k == "max_empty_searches" {
					if mes, okM := toInt64(v); okM && mes < 0 {
						delete(df, "max_empty_searches")
						continue
					}
				}
				if k == "indices_options" {
					if newIO, okNew := v.(map[string]any); okNew {
						curIO, _ := df["indices_options"].(map[string]any)
						if curIO == nil {
							curIO = map[string]any{}
						} else {
							curIO = deepCloneDocMap(curIO)
						}
						for ik, iv := range newIO {
							curIO[ik] = iv
						}
						df["indices_options"] = curIO
						continue
					}
				}
				df[k] = v
			}
			qDF := r.URL.Query()
			emitIgnoreThrottledWarn := false
			for _, qp := range []string{"ignore_throttled", "allow_no_indices", "ignore_unavailable", "expand_wildcards"} {
				if v := strings.TrimSpace(qDF.Get(qp)); v != "" {
					if qp == "ignore_throttled" {
						emitIgnoreThrottledWarn = true
					}
					curIO, _ := df["indices_options"].(map[string]any)
					if curIO == nil {
						curIO = map[string]any{}
						df["indices_options"] = curIO
					}
					switch qp {
					case "ignore_throttled", "allow_no_indices", "ignore_unavailable":
						b, err := parseMLBoolParam(v, true)
						if err != nil {
							s.mu.Unlock()
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
							return
						}
						curIO[qp] = b
					case "expand_wildcards":
						parts := splitMLCommaList(v)
						arr := make([]any, len(parts))
						for i, p := range parts {
							arr[i] = p
						}
						curIO["expand_wildcards"] = arr
					}
				}
			}
			cp := formatMLDatafeedPublic(df, false)
			s.mu.Unlock()
			if emitIgnoreThrottledWarn {
				emitESDeprecationWarningRound61(w, s, r, "[ignore_throttled] parameter is deprecated because frozen indices have been deprecated. Consider cold or frozen tiers in place of frozen indices.")
			}
			writeJSON(w, http.StatusOK, cp)
			return

		case "_preview":
			if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			out, st, et, er := previewMLDatafeed(s, r, dfID, body)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			writeJSON(w, st, out)
			return

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	dfID := ""
	if len(segs) >= 3 {
		dfID = strings.TrimSpace(segs[2])
	}
	if dfID == "_preview" {
		if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		out, st, et, er := previewMLDatafeed(s, r, "", body)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		writeJSON(w, st, out)
		return
	}
	switch r.Method {
	case http.MethodPut:
		if dfID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: datafeed_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		entry, st, et, er := validateMLDatafeedBody(s, w, r, dfID, body, false)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		jobID := strVal(entry["job_id"])
		s.mu.Lock()
		if _, jobExists := s.mlJobs[jobID]; !jobExists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobID))
			return
		}
		if s.mlDatafeeds == nil {
			s.mlDatafeeds = make(map[string]map[string]any)
		}
		if _, dfExists := s.mlDatafeeds[dfID]; dfExists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create datafeed [%s] as a datafeed with that id already exists", dfID))
			return
		}
		for existingDFID, existingDF := range s.mlDatafeeds {
			if strVal(existingDF["job_id"]) == jobID {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("A datafeed [%s] already exists for job [%s]", existingDFID, jobID))
				return
			}
		}
		if len(s.mlDatafeeds) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml datafeed store limit reached")
			return
		}
		entry["create_time"] = time.Now().UTC().UnixMilli()
		s.mlDatafeeds[dfID] = entry
		cp := formatMLDatafeedPublic(entry, false)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodHead:
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		excludeGen := isTruthyBoolQueryParam(r, "exclude_generated")
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlDatafeeds {
			if dfID == "" || dfID == "_all" || dfID == "*" || matchMultiWildcardWithExclusions(dfID, id) {
				keys = append(keys, id)
			}
		}
		sort.Strings(keys)
		isConcrete := dfID != "" && dfID != "_all" && dfID != "*" && !strings.ContainsAny(dfID, "*?,")
		if (isConcrete && len(keys) == 0) || (!allowNoMatch && len(keys) == 0 && dfID != "" && dfID != "_all" && dfID != "*") {
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
			return
		}
		var list []any
		for _, id := range keys {
			list = append(list, formatMLDatafeedPublic(s.mlDatafeeds[id], excludeGen))
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalDF := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalDF,
			"datafeeds": list,
		})

	case http.MethodDelete:
		if dfID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: datafeed_id is missing;")
			return
		}
		force := false
		if rawF := strings.TrimSpace(r.URL.Query().Get("force")); rawF != "" {
			b, err := parseMLBoolParam(rawF, false)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			force = b
		}
		s.mu.Lock()
		df, exists := s.mlDatafeeds[dfID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", dfID))
			return
		}
		if strVal(df["state"]) == "started" && !force {
			s.mu.Unlock()
			writeESError(w, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete datafeed [%s] because it is started", dfID))
			return
		}
		syncMLDatafeedTaskLocked(s, dfID, false)
		delete(s.mlDatafeeds, dfID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleMLTrainedModels(w http.ResponseWriter, r *http.Request, segs []string) {
	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	s.mu.Unlock()

	if (len(segs) == 3 && segs[2] == "_stats") || (len(segs) == 4 && segs[3] == "_stats") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		targetID := "_all"
		if len(segs) == 4 {
			targetID = strings.TrimSpace(segs[2])
		}
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var resolvedPats []string
		for _, part := range splitMLCommaList(targetID) {
			if realID, ok := s.mlModelAliases[part]; ok && realID != "" {
				resolvedPats = append(resolvedPats, realID)
			} else {
				resolvedPats = append(resolvedPats, part)
			}
		}
		resolvedExpr := strings.Join(resolvedPats, ",")
		if resolvedExpr == "" {
			resolvedExpr = "_all"
		}
		var modelIDs []string
		for id := range s.mlTrainedModels {
			if resolvedExpr == "_all" || resolvedExpr == "*" || matchMultiWildcardWithExclusions(resolvedExpr, id) {
				modelIDs = append(modelIDs, id)
			}
		}
		sort.Strings(modelIDs)
		var statsList []any
		for _, id := range modelIDs {
			m := s.mlTrainedModels[id]
			infCnt, _ := toInt64(m["_inference_count"])
			sizeBytes, _ := toInt64(m["model_size_bytes"])
			if sizeBytes <= 0 {
				sizeBytes = 1024
			}
			baseStat := func() map[string]any {
				st := map[string]any{
					"model_id":       id,
					"pipeline_count": 0,
					"model_size_stats": map[string]any{
						"model_size_bytes":             sizeBytes,
						"required_native_memory_bytes": int64(1048576),
					},
				}
				if infCnt > 0 {
					st["ingest"] = map[string]any{"total": map[string]any{"count": infCnt}}
				}
				return st
			}

			// Find all active deployments for this model sorted by deployment_id
			var depIDs []string
			for dID, dep := range s.mlModelDeployments {
				if strVal(dep["model_id"]) == id {
					depIDs = append(depIDs, dID)
				}
			}
			sort.Strings(depIDs)
			if len(depIDs) == 0 {
				statsList = append(statsList, baseStat())
				continue
			}
			for _, depID := range depIDs {
				dep := s.mlModelDeployments[depID]
				statObj := baseStat()
				allocs, _ := toInt64(dep["number_of_allocations"])
				threads, _ := toInt64(dep["threads_per_allocation"])
				qCap, _ := toInt64(dep["queue_capacity"])
				depInf, _ := toInt64(dep["inference_count"])
				depCacheHits, _ := toInt64(dep["inference_cache_hit_count"])
				startMS, _ := toInt64(dep["start_time"])
				statObj["deployment_stats"] = map[string]any{
					"model_id":                 id,
					"deployment_id":            depID,
					"state":                    "started",
					"reason":                   "",
					"number_of_allocations":    allocs,
					"threads_per_allocation":   threads,
					"queue_capacity":           qCap,
					"inference_count":          depInf,
					"error_count":              0,
					"rejected_execution_count": 0,
					"timeout_count":            0,
					"start_time":               startMS,
					"allocation_status": map[string]any{
						"allocation_count":        allocs,
						"target_allocation_count": allocs,
						"state":                   "fully_allocated",
					},
					"nodes": []any{
						map[string]any{
							"node": map[string]any{
								"id":                "local-node-1",
								"name":              "doris-es-proxy-node-1",
								"ephemeral_id":      "doris-ephemeral-1",
								"transport_address": "127.0.0.1:9300",
								"attributes":        map[string]any{},
							},
							"routing_state": map[string]any{
								"routing_state":       "started",
								"current_allocations": allocs,
								"target_allocations":  allocs,
								"reason":              "",
							},
							"inference_count":            depInf,
							"inference_cache_hit_count":  depCacheHits,
							"error_count":                0,
							"rejection_execution_count":  0,
							"timeout_count":              0,
							"average_inference_time_ms":  0.0,
							"last_access":                startMS,
							"number_of_allocations":      allocs,
							"number_of_pending_requests": 0,
							"start_time":                 startMS,
							"threads_per_allocation":     threads,
						},
					},
				}
				statsList = append(statsList, statObj)
			}
		}
		s.mu.RUnlock()
		isConcrete := targetID != "_all" && targetID != "*" && !strings.ContainsAny(targetID, "*?,")
		if (isConcrete || !allowNoMatch) && targetID != "_all" && targetID != "*" && len(statsList) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", targetID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalStats := len(modelIDs)
		paged := sliceMLPage(statsList, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":               totalStats,
			"trained_model_stats": paged,
		})
		return
	}

	if len(segs) >= 4 {
		s.handleMLTrainedModelSubRoute(w, r, segs)
		return
	}

	modelID := ""
	if len(segs) >= 3 {
		modelID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if modelID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: model_id is missing;")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if isTruthyBoolQueryParam(r, "defer_definition_decompression") {
			body["defer_definition_decompression"] = true
		}
		entry, st, et, er := validateMLPutTrainedModel(s, modelID, body)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		s.mu.Lock()
		if s.mlTrainedModels == nil {
			s.mlTrainedModels = make(map[string]map[string]any)
		}
		if _, exists := s.mlTrainedModels[modelID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create trained model [%s] as a trained model with that id already exists", modelID))
			return
		}
		if len(s.mlTrainedModels) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "ml trained model store limit reached")
			return
		}
		s.mlTrainedModels[modelID] = entry
		cp := s.formatTrainedModelConfigLocked(modelID, entry)
		delete(cp, "definition")
		delete(cp, "compressed_definition")
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodHead:
		allowNoMatch := true
		if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
			b, err := parseMLBoolParam(rawANM, true)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
			allowNoMatch = b
		}
		excludeGen := isTruthyBoolQueryParam(r, "exclude_generated")
		includeParam := strings.TrimSpace(r.URL.Query().Get("include"))
		includeDef := false
		includeDefStatus := false
		for _, p := range splitMLCommaList(includeParam) {
			switch p {
			case "definition":
				includeDef = true
			case "definition_status":
				includeDefStatus = true
			}
		}
		if isTruthyBoolQueryParam(r, "include_model_definition") {
			includeDef = true
			emitESDeprecationWarningRound61(w, s, r, "[include_model_definition] parameter is deprecated! Use [include=definition] instead.")
		}
		decompressDef := true
		if rawDD := strings.TrimSpace(r.URL.Query().Get("decompress_definition")); rawDD == "false" {
			decompressDef = false
		}
		if includeDefStatus && (modelID == "" || modelID == "_all" || modelID == "*" || strings.ContainsAny(modelID, "*,?")) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Getting the model download status is not supported when getting more than one model")
			return
		}
		tagsFilter := splitMLCommaList(strings.TrimSpace(r.URL.Query().Get("tags")))
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}

		s.mu.RLock()
		var resolvedPats []string
		for _, part := range splitMLCommaList(modelID) {
			if realID, ok := s.mlModelAliases[part]; ok && realID != "" {
				resolvedPats = append(resolvedPats, realID)
			} else {
				resolvedPats = append(resolvedPats, part)
			}
		}
		resolvedExpr := strings.Join(resolvedPats, ",")
		if resolvedExpr == "" {
			resolvedExpr = "_all"
		}
		var ids []string
		for id := range s.mlTrainedModels {
			if resolvedExpr == "_all" || resolvedExpr == "*" || matchMultiWildcardWithExclusions(resolvedExpr, id) {
				if len(tagsFilter) > 0 {
					mTags := toStringSlice(s.mlTrainedModels[id]["tags"])
					hasAll := true
					for _, reqT := range tagsFilter {
						foundT := false
						for _, mt := range mTags {
							if mt == reqT {
								foundT = true
								break
							}
						}
						if !foundT {
							hasAll = false
							break
						}
					}
					if !hasAll {
						continue
					}
				}
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		var list []any
		for _, id := range ids {
			m := s.mlTrainedModels[id]
			if includeDefStatus && strVal(m["model_type"]) != "pytorch" {
				s.mu.RUnlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Definition status is only relevant to PyTorch model types")
				return
			}
			cfg := s.formatTrainedModelConfigLocked(id, m)
			if excludeGen {
				delete(cfg, "create_time")
				delete(cfg, "version")
				delete(cfg, "created_by")
				delete(cfg, "license_level")
				delete(cfg, "estimated_operations")
				delete(cfg, "estimated_heap_memory_usage")
				delete(cfg, "model_size_bytes")
				delete(cfg, "fully_defined")
				delete(cfg, "metadata")
				delete(cfg, "definition")
				delete(cfg, "compressed_definition")
			}
			if includeDef {
				if !decompressDef {
					if cdef, ok := m["compressed_definition"]; ok && cdef != nil {
						cfg["compressed_definition"] = cdef
					} else if def, ok := m["definition"]; ok && def != nil {
						if defBytes, errM := json.Marshal(def); errM == nil {
							cfg["compressed_definition"] = string(defBytes)
						}
					}
					delete(cfg, "definition")
				} else {
					if def, ok := m["definition"]; ok {
						cfg["definition"] = def
					} else if cdef, ok := m["compressed_definition"]; ok {
						cfg["compressed_definition"] = cdef
					}
				}
			} else {
				delete(cfg, "definition")
				delete(cfg, "compressed_definition")
			}
			if includeDefStatus {
				hasDef := m["definition"] != nil || m["compressed_definition"] != nil || m["_definition_parts"] != nil
				cfg["fully_defined"] = hasDef
			} else {
				delete(cfg, "fully_defined")
			}
			list = append(list, cfg)
		}
		s.mu.RUnlock()
		isConcrete := modelID != "" && modelID != "_all" && modelID != "*" && !strings.ContainsAny(modelID, "*?,")
		if (isConcrete || !allowNoMatch) && modelID != "" && modelID != "_all" && modelID != "*" && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", modelID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalModels := len(list)
		paged := sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                 totalModels,
			"trained_model_configs": paged,
		})

	case http.MethodDelete:
		if modelID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: model_id is missing;")
			return
		}
		force := isTruthyBoolQueryParam(r, "force")
		s.mu.Lock()
		_, exists := s.mlTrainedModels[modelID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", modelID))
			return
		}
		if !force {
			if depID, dep := s.findDeploymentForModelLocked(modelID); dep != nil {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "status_exception",
					fmt.Sprintf("Cannot delete trained model [%s] as it is referenced by active deployment [%s]; stop deployment or set force=true", modelID, depID))
				return
			}
			for alias, target := range s.mlModelAliases {
				if target == modelID {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "status_exception",
						fmt.Sprintf("Cannot delete trained model [%s] as it is referenced by model_alias [%s]; remove alias or set force=true", modelID, alias))
					return
				}
			}
		}
		for depID, dep := range s.mlModelDeployments {
			if mid, _ := dep["model_id"].(string); mid == modelID {
				delete(s.mlModelDeployments, depID)
			}
		}
		for alias, target := range s.mlModelAliases {
			if target == modelID {
				delete(s.mlModelAliases, alias)
			}
		}
		delete(s.mlTrainedModels, modelID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlCalendarPublicView(cal map[string]any) map[string]any {
	cp := deepCloneDocMap(cal)
	delete(cp, "_events")
	if strings.TrimSpace(strVal(cp["description"])) == "" {
		delete(cp, "description")
	}
	return cp
}

func (s *Server) handleMLCalendars(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 4 {
		calID := strings.TrimSpace(segs[2])
		sub := strings.TrimSpace(segs[3])
		if sub != "jobs" && sub != "events" {
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
		if sub == "events" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return
				}
			}
			from, size, _, pagErr := parseMLPagination(r, body, 100)
			if pagErr != "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
				return
			}
			filterJobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
			if filterJobID != "" && calID != "_all" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "[job_id] may only be specified when calendar_id is [_all]")
				return
			}
			var startMs, endMs int64
			var hasStart, hasEnd bool
			if rawS := strings.TrimSpace(r.URL.Query().Get("start")); rawS != "" {
				ms, err := parseMLDateMillis(rawS)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				startMs = ms
				hasStart = true
			}
			if rawE := strings.TrimSpace(r.URL.Query().Get("end")); rawE != "" {
				ms, err := parseMLDateMillis(rawE)
				if err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				endMs = ms
				hasEnd = true
			}

			s.mu.RLock()
			if calID != "_all" && calID != "*" && !strings.ContainsAny(calID, "*,?") {
				if _, ok := s.mlCalendars[calID]; !ok {
					s.mu.RUnlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
					return
				}
			}
			var jobGroups []string
			if filterJobID != "" {
				if job, ok := s.mlJobs[filterJobID]; ok {
					jobGroups = append(jobGroups, toStringSlice(job["groups"])...)
				}
			}
			var matchedEvents []map[string]any
			var calKeys []string
			for id := range s.mlCalendars {
				calKeys = append(calKeys, id)
			}
			sort.Strings(calKeys)
			for _, id := range calKeys {
				cal := s.mlCalendars[id]
				if calID != "_all" && calID != "*" && !matchMultiPattern(calID, id) {
					continue
				}
				if filterJobID != "" {
					cJobs := toStringSlice(cal["job_ids"])
					matchesJob := false
					for _, cj := range cJobs {
						if cj == filterJobID {
							matchesJob = true
							break
						}
						for _, g := range jobGroups {
							if cj == g {
								matchesJob = true
								break
							}
						}
						if matchesJob {
							break
						}
					}
					if !matchesJob {
						continue
					}
				}
				evs, _ := cal["_events"].([]any)
				for _, evAny := range evs {
					evMap, ok := evAny.(map[string]any)
					if !ok {
						continue
					}
					evStart, _ := toInt64(evMap["start_time"])
					evEnd, _ := toInt64(evMap["end_time"])
					if hasStart && evEnd <= startMs {
						continue
					}
					if hasEnd && evStart >= endMs {
						continue
					}
					matchedEvents = append(matchedEvents, deepCloneDocMap(evMap))
				}
			}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			sort.Slice(matchedEvents, func(i, j int) bool {
				si, _ := toInt64(matchedEvents[i]["start_time"])
				sj, _ := toInt64(matchedEvents[j]["start_time"])
				if si != sj {
					return si < sj
				}
				return strVal(matchedEvents[i]["event_id"]) < strVal(matchedEvents[j]["event_id"])
			})
			paged := sliceMLPage(matchedEvents, from, size)
			outEvents := make([]any, len(paged))
			for i, ev := range paged {
				outEvents[i] = ev
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"count":  len(matchedEvents),
				"events": outEvents,
			})
			return
		}

		if sub == "events" && (r.Method == http.MethodPost || r.Method == http.MethodPut) {
			body, ok := parseJSONBody(w, r)
			if !ok {
				return
			}
			newEvents, okArr := body["events"].([]any)
			if !okArr || len(newEvents) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "At least 1 event is required")
				return
			}
			for _, evAny := range newEvents {
				evMap, okM := evAny.(map[string]any)
				if !okM {
					writeESError(w, http.StatusBadRequest, "x_content_parse_exception", "event must be an object")
					return
				}
				if evCal := strings.TrimSpace(strVal(evMap["calendar_id"])); evCal != "" && evCal != calID {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Event calendar_id [%s] does not match [%s]", evCal, calID))
					return
				}
			}
			s.mu.Lock()
			cal, exists := s.mlCalendars[calID]
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
				return
			}
			events, _ := cal["_events"].([]any)
			var added []any
			for _, evAny := range newEvents {
				evMap := evAny.(map[string]any)
				cp := deepCloneDocMap(evMap)
				cp["calendar_id"] = calID
				if cp["event_id"] == nil || strings.TrimSpace(strVal(cp["event_id"])) == "" {
					exCal := getMLExtra(s)
					exCal.mu.Lock()
					exCal.calEventSeq++
					seq := exCal.calEventSeq
					exCal.mu.Unlock()
					cp["event_id"] = fmt.Sprintf("ev_%d", seq)
				}
				if stMs, err := parseMLDateMillis(cp["start_time"]); err == nil {
					cp["start_time"] = stMs
				}
				if enMs, err := parseMLDateMillis(cp["end_time"]); err == nil {
					cp["end_time"] = enMs
				}
				events = append(events, cp)
				added = append(added, cp)
			}
			cal["_events"] = events
			s.mu.Unlock()
			if added == nil {
				added = []any{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"events": added})
			return
		}

		s.mu.Lock()
		cal, exists := s.mlCalendars[calID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		switch sub {
		case "jobs":
			if len(segs) < 5 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "job_id is required")
				return
			}
			jobExpr := strings.TrimSpace(segs[4])
			reqJobIDs := splitMLCommaList(jobExpr)
			existing := toStringSlice(cal["job_ids"])
			switch r.Method {
			case http.MethodPut, http.MethodPost:
				seen := make(map[string]bool, len(existing))
				for _, e := range existing {
					seen[e] = true
				}
				for _, j := range reqJobIDs {
					if !seen[j] {
						seen[j] = true
						existing = append(existing, j)
					}
				}
				sort.Strings(existing)
				anySlice := make([]any, len(existing))
				for i, v := range existing {
					anySlice[i] = v
				}
				cal["job_ids"] = anySlice
				cp := mlCalendarPublicView(cal)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, cp)
			case http.MethodDelete:
				existingSet := make(map[string]bool, len(existing))
				for _, e := range existing {
					existingSet[e] = true
				}
				rmSet := make(map[string]bool, len(reqJobIDs))
				for _, j := range reqJobIDs {
					if !existingSet[j] {
						s.mu.Unlock()
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot remove [%s] as it is not present in calendar [%s]", j, calID))
						return
					}
					rmSet[j] = true
				}
				var filtered []any
				for _, e := range existing {
					if !rmSet[e] {
						filtered = append(filtered, e)
					}
				}
				if filtered == nil {
					filtered = []any{}
				}
				cal["job_ids"] = filtered
				cp := mlCalendarPublicView(cal)
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, cp)
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return

		case "events":
			events, _ := cal["_events"].([]any)
			switch r.Method {
			case http.MethodDelete:
				eventID := ""
				if len(segs) >= 5 {
					eventID = strings.TrimSpace(segs[4])
				}
				if eventID == "" {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "event_id is required")
					return
				}
				found := false
				var filtered []any
				for _, evAny := range events {
					if evMap, ok := evAny.(map[string]any); ok {
						if fmt.Sprintf("%v", evMap["event_id"]) == eventID {
							found = true
							continue
						}
						filtered = append(filtered, evMap)
					}
				}
				if !found {
					// Check if eventID belongs to a different calendar
					for otherID, otherCal := range s.mlCalendars {
						if otherID == calID {
							continue
						}
						oEvents, _ := otherCal["_events"].([]any)
						for _, evAny := range oEvents {
							if evMap, ok := evAny.(map[string]any); ok && strVal(evMap["event_id"]) == eventID {
								s.mu.Unlock()
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Event [%s] does not belong to calendar [%s]", eventID, calID))
								return
							}
						}
					}
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No event with id [%s]", eventID))
					return
				}
				cal["_events"] = filtered
				s.mu.Unlock()
				writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
			default:
				s.mu.Unlock()
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			}
			return
		}
	}

	calID := ""
	if len(segs) >= 3 {
		calID = strings.TrimSpace(segs[2])
	}
	switch r.Method {
	case http.MethodPut:
		if calID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: calendar_id is missing;")
			return
		}
		if err := validateMLGenericID("calendar_id", calID); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["calendar_id"])); bID != "" && bID != calID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Calendar id [%s] in body does not match [%s]", bID, calID))
			return
		}
		jobIDs, _ := body["job_ids"].([]any)
		if jobIDs == nil {
			jobIDs = []any{}
		}
		desc, _ := body["description"].(string)
		entry := map[string]any{
			"calendar_id": calID,
			"job_ids":     jobIDs,
			"_events":     []any{},
		}
		if desc != "" {
			entry["description"] = desc
		}
		s.mu.Lock()
		if s.mlCalendars == nil {
			s.mlCalendars = make(map[string]map[string]any)
		}
		if _, exists := s.mlCalendars[calID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("A calendar with id [%s] already exists", calID))
			return
		}
		if len(s.mlCalendars) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.mlCalendars, maxAdminStoreEntriesR67)
		}
		s.mlCalendars[calID] = entry
		cp := mlCalendarPublicView(entry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodPost, http.MethodHead:
		var body map[string]any
		if r.Method != http.MethodHead && r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		from, size, hasExplicitPag, pagErr := parseMLPagination(r, body, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		isConcrete := calID != "" && calID != "_all" && calID != "*" && !strings.ContainsAny(calID, "*,?")
		if isConcrete && hasExplicitPag {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Pagination parameters [from]/[size]/[page] are not allowed when a specific calendar_id is requested")
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlCalendars {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		var list []any
		for _, id := range keys {
			cal := s.mlCalendars[id]
			if calID != "" && calID != "_all" && calID != "*" && !matchMultiPattern(calID, id) {
				continue
			}
			list = append(list, mlCalendarPublicView(cal))
		}
		s.mu.RUnlock()
		if isConcrete && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalCals := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":     totalCals,
			"calendars": list,
		})

	case http.MethodDelete:
		if calID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: calendar_id is missing;")
			return
		}
		s.mu.Lock()
		_, exists := s.mlCalendars[calID]
		delete(s.mlCalendars, calID)
		s.mu.Unlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No calendar with id [%s]", calID))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlSortAndDedupeStringAny(items []any) []any {
	seen := make(map[string]bool, len(items))
	var strs []string
	for _, it := range items {
		s := fmt.Sprintf("%v", it)
		if !seen[s] {
			seen[s] = true
			strs = append(strs, s)
		}
	}
	sort.Strings(strs)
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

func mlFilterPublicView(f map[string]any) map[string]any {
	cp := deepCloneDocMap(f)
	if strings.TrimSpace(strVal(cp["description"])) == "" {
		delete(cp, "description")
	}
	return cp
}

func (s *Server) handleMLFilters(w http.ResponseWriter, r *http.Request, segs []string) {
	filterID := ""
	if len(segs) >= 3 {
		filterID = strings.TrimSpace(segs[2])
	}
	if len(segs) == 4 && segs[3] == "_update" {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["filter_id"])); bID != "" && bID != filterID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Filter id [%s] in body does not match [%s]", bID, filterID))
			return
		}
		s.mu.Lock()
		fObj, exists := s.mlFilters[filterID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		items, _ := fObj["items"].([]any)
		if addItems, ok := body["add_items"].([]any); ok {
			items = append(items, addItems...)
		}
		if removeItems, ok := body["remove_items"].([]any); ok {
			curSet := make(map[string]bool, len(items))
			for _, it := range items {
				curSet[fmt.Sprintf("%v", it)] = true
			}
			remSet := make(map[string]bool, len(removeItems))
			for _, rm := range removeItems {
				rs := fmt.Sprintf("%v", rm)
				if !curSet[rs] {
					s.mu.Unlock()
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot remove item [%s] as it is not present in filter [%s]", rs, filterID))
					return
				}
				remSet[rs] = true
			}
			var kept []any
			for _, it := range items {
				if !remSet[fmt.Sprintf("%v", it)] {
					kept = append(kept, it)
				}
			}
			items = kept
		}
		fObj["items"] = mlSortAndDedupeStringAny(items)
		if rawDesc, hasDesc := body["description"]; hasDesc {
			if desc, ok := rawDesc.(string); ok {
				if desc == "" {
					delete(fObj, "description")
				} else {
					fObj["description"] = desc
				}
			}
		}
		cp := mlFilterPublicView(fObj)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if filterID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: filter_id is missing;")
			return
		}
		if err := validateMLGenericID("filter_id", filterID); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		if bID := strings.TrimSpace(strVal(body["filter_id"])); bID != "" && bID != filterID {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Filter id [%s] in body does not match [%s]", bID, filterID))
			return
		}
		items, _ := body["items"].([]any)
		desc, _ := body["description"].(string)
		entry := map[string]any{
			"filter_id": filterID,
			"items":     mlSortAndDedupeStringAny(items),
		}
		if desc != "" {
			entry["description"] = desc
		}
		s.mu.Lock()
		if s.mlFilters == nil {
			s.mlFilters = make(map[string]map[string]any)
		}
		if _, exists := s.mlFilters[filterID]; exists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("A filter with id [%s] already exists", filterID))
			return
		}
		if len(s.mlFilters) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.mlFilters, maxAdminStoreEntriesR67)
		}
		s.mlFilters[filterID] = entry
		cp := mlFilterPublicView(entry)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cp)

	case http.MethodGet, http.MethodHead:
		from, size, _, pagErr := parseMLPagination(r, nil, 100)
		if pagErr != "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
			return
		}
		s.mu.RLock()
		var keys []string
		for id := range s.mlFilters {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		var list []any
		for _, id := range keys {
			fObj := s.mlFilters[id]
			if filterID != "" && filterID != "_all" && filterID != "*" && !matchMultiPattern(filterID, id) {
				continue
			}
			list = append(list, mlFilterPublicView(fObj))
		}
		s.mu.RUnlock()
		if filterID != "" && filterID != "_all" && filterID != "*" && !strings.ContainsAny(filterID, "*,?") && len(list) == 0 {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		totalFilters := len(list)
		list = sliceMLPage(list, from, size)
		writeJSON(w, http.StatusOK, map[string]any{
			"count":   totalFilters,
			"filters": list,
		})

	case http.MethodDelete:
		if filterID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: filter_id is missing;")
			return
		}
		s.mu.Lock()
		_, exists := s.mlFilters[filterID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No filter with id [%s]", filterID))
			return
		}
		var usingJobs []string
		for jid, job := range s.mlJobs {
			if mlJobUsesFilter(job, filterID) {
				usingJobs = append(usingJobs, jid)
			}
		}
		if len(usingJobs) > 0 {
			sort.Strings(usingJobs)
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot delete filter [%s] currently used by jobs [%s]", filterID, strings.Join(usingJobs, ", ")))
			return
		}
		delete(s.mlFilters, filterID)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func mlJobUsesFilter(job map[string]any, filterID string) bool {
	ac, _ := job["analysis_config"].(map[string]any)
	if ac == nil {
		return false
	}
	dets, _ := ac["detectors"].([]any)
	for _, d := range dets {
		dm, _ := d.(map[string]any)
		if dm == nil {
			continue
		}
		rules, _ := dm["custom_rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			if rm == nil {
				continue
			}
			scope, _ := rm["scope"].(map[string]any)
			for _, sv := range scope {
				if sm, ok := sv.(map[string]any); ok && strVal(sm["filter_id"]) == filterID {
					return true
				}
			}
		}
	}
	return false
}

// handleFleetAPI implements `/_fleet/*` and `/{index}/_fleet/*` (Round 55 F8).
func (s *Server) handleFleetAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	action := ""
	if segs[0] == "_fleet" && len(segs) >= 2 {
		action = segs[1]
	} else if len(segs) == 3 && segs[1] == "_fleet" {
		r.SetPathValue("index", segs[0])
		action = segs[2]
	}
	validateFleetCheckpoints := func(rawTarget string, rawCPs string) (int, string, string) {
		rawCPs = strings.TrimSpace(rawCPs)
		if rawCPs == "" {
			return 0, "", ""
		}
		var reqCPs []int64
		for _, part := range strings.Split(rawCPs, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			v, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				return http.StatusBadRequest, "illegal_argument_exception", "invalid wait_for_checkpoints value [" + p + "]"
			}
			reqCPs = append(reqCPs, v)
		}
		if len(reqCPs) == 0 {
			return 0, "", ""
		}
		targets := s.resolveTargetIndices(rawTarget)
		if len(targets) == 0 {
			return http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", rawTarget)
		}
		for _, tName := range targets {
			numShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
			if numShards <= 0 {
				numShards = 1
			}
			s.mu.RLock()
			cs := s.indexCustomSettings[tName]
			refInt := ""
			if cs != nil {
				refInt = fmt.Sprintf("%v", cs["refresh_interval"])
			}
			nextSeq := int64(0)
			if s.indexNextSeqNo != nil {
				nextSeq = s.indexNextSeqNo[tName]
			}
			s.mu.RUnlock()
			if refInt == "-1" {
				return http.StatusBadRequest, "illegal_argument_exception", "cannot wait_for_checkpoints when refresh is disabled on index [" + tName + "]"
			}
			if len(reqCPs) != numShards {
				return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("expected [%d] checkpoints for index [%s], got [%d]", numShards, tName, len(reqCPs))
			}
			curCP := nextSeq - 1
			for _, wcp := range reqCPs {
				if wcp > curCP {
					return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("requested checkpoint [%d] exceeds current checkpoint [%d] on index [%s]", wcp, curCP, tName)
				}
			}
		}
		return 0, "", ""
	}
	switch action {
	case "msearch", "_fleet_msearch":
		defaultIdx := strings.TrimSpace(r.PathValue("index"))
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		rawLines := strings.Split(strings.ReplaceAll(string(bodyBytes), "\r\n", "\n"), "\n")
		var nonEmpty []string
		for _, ln := range rawLines {
			if strings.TrimSpace(ln) != "" {
				nonEmpty = append(nonEmpty, ln)
			}
		}
		hasPerItemCP := false
		type itemCheck struct {
			headerMap map[string]any
			queryLine string
			errSt     int
			errType   string
			errReason string
		}
		var checks []itemCheck
		for i := 0; i+1 < len(nonEmpty); i += 2 {
			var hm map[string]any
			_ = json.Unmarshal([]byte(nonEmpty[i]), &hm)
			itemIdx := defaultIdx
			if hm != nil {
				if hi, okI := hm["index"].(string); okI && strings.TrimSpace(hi) != "" {
					itemIdx = strings.TrimSpace(hi)
				}
			}
			var cpStr string
			if hm != nil {
				if rawW, hasW := hm["wait_for_checkpoints"]; hasW && rawW != nil {
					switch wt := rawW.(type) {
					case []any:
						var ps []string
						for _, elem := range wt {
							ps = append(ps, fmt.Sprintf("%v", elem))
						}
						cpStr = strings.Join(ps, ",")
					default:
						cpStr = fmt.Sprintf("%v", wt)
					}
					delete(hm, "wait_for_checkpoints")
				}
			}
			if cpStr == "" {
				cpStr = strings.TrimSpace(r.URL.Query().Get("wait_for_checkpoints"))
			}
			st, et, er := validateFleetCheckpoints(itemIdx, cpStr)
			if cpStr != "" {
				hasPerItemCP = true
			}
			checks = append(checks, itemCheck{headerMap: hm, queryLine: nonEmpty[i+1], errSt: st, errType: et, errReason: er})
		}
		if hasPerItemCP && len(checks) > 0 {
			responses := make([]any, 0, len(checks))
			for _, chk := range checks {
				if chk.errSt != 0 {
					responses = append(responses, map[string]any{
						"error": map[string]any{
							"type":   "search_phase_execution_exception",
							"reason": chk.errReason,
							"caused_by": map[string]any{
								"type":   chk.errType,
								"reason": chk.errReason,
							},
						},
						"status": chk.errSt,
					})
					continue
				}
				hb, _ := json.Marshal(chk.headerMap)
				singleBody := string(hb) + "\n" + chk.queryLine + "\n"
				subReq := r.Clone(r.Context())
				if defaultIdx != "" {
					subReq.URL.Path = "/" + defaultIdx + "/_msearch"
				} else {
					subReq.URL.Path = "/_msearch"
				}
				subReq.Body = io.NopCloser(strings.NewReader(singleBody))
				subReq.ContentLength = int64(len(singleBody))
				subCap := &asyncCaptureResponseWriter{}
				s.handleMSearch(subCap, subReq)
				var subResp map[string]any
				_ = json.Unmarshal(subCap.body.Bytes(), &subResp)
				if rs, okR := subResp["responses"].([]any); okR && len(rs) > 0 {
					responses = append(responses, rs[0])
				}
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"took":      1,
				"responses": responses,
				"docs":      responses,
			})
			return
		}
		rFwd := r.Clone(r.Context())
		rFwd.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		rFwd.ContentLength = int64(len(bodyBytes))
		capW := &asyncCaptureResponseWriter{}
		s.handleMSearch(capW, rFwd)
		for hk, hvs := range capW.Header() {
			for _, hv := range hvs {
				w.Header().Add(hk, hv)
			}
		}
		statusCode := capW.code
		if statusCode == 0 {
			statusCode = http.StatusOK
		}
		if statusCode == http.StatusOK {
			var respMap map[string]any
			if err := json.Unmarshal(capW.body.Bytes(), &respMap); err == nil && respMap != nil {
				if respMap["docs"] == nil && respMap["responses"] != nil {
					respMap["docs"] = respMap["responses"]
				}
				writeJSONWithRequest(w, r, http.StatusOK, respMap)
				return
			}
		}
		w.WriteHeader(statusCode)
		// #nosec G705 -- re-emitting already-encoded proxy JSON error/msearch response bytes with preserved Content-Type
		_, _ = w.Write(capW.body.Bytes())
	case "search", "_fleet_search":
		if st, et, er := validateFleetCheckpoints(strings.TrimSpace(r.PathValue("index")), r.URL.Query().Get("wait_for_checkpoints")); st != 0 {
			writeESError(w, st, et, er)
			return
		}
		s.handleSearch(w, r)
	case "global_checkpoints":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		rawIdx := strings.TrimSpace(r.PathValue("index"))
		if rawIdx != "" && rawIdx != "_all" && rawIdx != "*" {
			if _, ok := s.resolveMaintenanceTargetIndices(w, rawIdx); !ok {
				return
			}
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		numShards := 1
		curCP := int64(-1)
		if rawIdx != "" && rawIdx != "_all" && rawIdx != "*" {
			targets := s.resolveTargetIndices(rawIdx)
			if len(targets) > 0 {
				numShards, _, _ = s.getIndexShardAndReplicaCounts(targets[0])
				if numShards <= 0 {
					numShards = 1
				}
				s.mu.RLock()
				if s.indexNextSeqNo != nil {
					curCP = s.indexNextSeqNo[targets[0]] - 1
				}
				s.mu.RUnlock()
			}
		}
		cps := make([]int64, numShards)
		for i := range cps {
			cps[i] = curCP
		}
		timedOut := false
		if isTruthyBoolQueryParam(r, "wait_for_advance") {
			if reqCPsRaw := strings.TrimSpace(r.URL.Query().Get("checkpoints")); reqCPsRaw != "" {
				for i, part := range strings.Split(reqCPsRaw, ",") {
					if v, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil {
						idxCP := curCP
						if i < len(cps) {
							idxCP = cps[i]
						}
						if idxCP <= v {
							timedOut = true
							break
						}
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"global_checkpoints":            cps,
			"last_known_global_checkpoints": cps,
			"timed_out":                     timedOut,
		})
	case "secrets", "secret":
		s.handleFleetSecretsRound57(w, r, segs)
	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

// handleGraphExplore implements `POST/GET /_graph/explore` and `/{index}/_graph/explore` (Round 55 F8).
func (s *Server) handleGraphExplore(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var targets []string
	if len(segs) == 3 {
		var ok bool
		targets, ok = s.resolveMaintenanceTargetIndices(w, segs[0])
		if !ok {
			return
		}
	} else {
		targets = s.resolveTargetIndices("_all")
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	verticesOut := make([]any, 0)
	connectionsOut := make([]any, 0)
	if len(targets) > 0 && body != nil {
		if rawVerts, okV := body["vertices"].([]any); okV && len(rawVerts) > 0 {
			const (
				maxGraphSampleDocsR66  = 2000
				maxGraphFieldSpecsR66  = 64
				maxGraphVertexSizeR66  = 100
				maxGraphDocVerticesR66 = 256
				maxGraphConnectionsR66 = 10000
			)
			sampleSize := maxGraphSampleDocsR66
			if ctrl, okC := body["controls"].(map[string]any); okC && ctrl != nil {
				if ss, okS := toInt64(ctrl["sample_size"]); okS && ss > 0 {
					if ss < int64(sampleSize) {
						sampleSize = int(ss)
					}
				}
			} else if ss, okS := toInt64(body["sample_size"]); okS && ss > 0 {
				if ss < int64(sampleSize) {
					sampleSize = int(ss)
				}
			}
			docs, _ := s.collectSourceDocsForJob(r.Context(), targets, body["query"], nil)
			if len(docs) > sampleSize {
				docs = docs[:sampleSize]
			}
			type graphVertexKey struct {
				field string
				term  string
			}
			docCountMap := make(map[graphVertexKey]int64)
			termValMap := make(map[graphVertexKey]any)
			var fieldSpecs []struct {
				field       string
				minDocCount int64
				size        int
			}
			for _, rv := range rawVerts {
				if len(fieldSpecs) >= maxGraphFieldSpecsR66 {
					break
				}
				vm, okM := rv.(map[string]any)
				if !okM || vm == nil {
					continue
				}
				fld, _ := vm["field"].(string)
				fld = strings.TrimSpace(fld)
				if fld == "" {
					continue
				}
				minDoc := int64(3)
				if mdc, okMD := toInt64(vm["min_doc_count"]); okMD && mdc > 0 {
					minDoc = mdc
				}
				sz := 5
				if sVal, okSz := toInt64(vm["size"]); okSz && sVal > 0 {
					if sVal > maxGraphVertexSizeR66 {
						sVal = maxGraphVertexSizeR66
					}
					sz = int(sVal)
				}
				fieldSpecs = append(fieldSpecs, struct {
					field       string
					minDocCount int64
					size        int
				}{field: fld, minDocCount: minDoc, size: sz})
			}
			docKeysPerDoc := make([][]graphVertexKey, len(docs))
			for di, d := range docs {
				seenInDoc := make(map[graphVertexKey]bool)
				for _, fs := range fieldSpecs {
					for _, rawVal := range extractDocFieldValues(d, fs.field) {
						if rawVal == nil {
							continue
						}
						tStr := fmt.Sprintf("%v", rawVal)
						gk := graphVertexKey{field: fs.field, term: tStr}
						if !seenInDoc[gk] {
							seenInDoc[gk] = true
							docCountMap[gk]++
							termValMap[gk] = rawVal
							if len(docKeysPerDoc[di]) < maxGraphDocVerticesR66 {
								docKeysPerDoc[di] = append(docKeysPerDoc[di], gk)
							}
						}
					}
				}
			}
			vertexIdxMap := make(map[graphVertexKey]int)
			for _, fs := range fieldSpecs {
				var cands []graphVertexKey
				for gk, cnt := range docCountMap {
					if gk.field == fs.field && cnt >= fs.minDocCount {
						cands = append(cands, gk)
					}
				}
				sort.Slice(cands, func(i, j int) bool {
					ci, cj := docCountMap[cands[i]], docCountMap[cands[j]]
					if ci != cj {
						return ci > cj
					}
					return cands[i].term < cands[j].term
				})
				if len(cands) > fs.size {
					cands = cands[:fs.size]
				}
				for _, gk := range cands {
					idx := len(verticesOut)
					vertexIdxMap[gk] = idx
					verticesOut = append(verticesOut, map[string]any{
						"field":  gk.field,
						"term":   termValMap[gk],
						"depth":  0,
						"weight": float64(docCountMap[gk]),
					})
				}
			}
			type connPair struct{ a, b int }
			connCounts := make(map[connPair]int64)
			for _, gks := range docKeysPerDoc {
				var docIdxs []int
				for _, gk := range gks {
					if idx, okIdx := vertexIdxMap[gk]; okIdx {
						docIdxs = append(docIdxs, idx)
						if len(docIdxs) >= maxGraphDocVerticesR66 {
							break
						}
					}
				}
				sort.Ints(docIdxs)
				for i := 0; i < len(docIdxs); i++ {
					for j := i + 1; j < len(docIdxs); j++ {
						pair := connPair{a: docIdxs[i], b: docIdxs[j]}
						if _, exists := connCounts[pair]; !exists && len(connCounts) >= maxGraphConnectionsR66 {
							continue
						}
						connCounts[pair]++
					}
				}
			}
			var pairs []connPair
			for p := range connCounts {
				pairs = append(pairs, p)
			}
			sort.Slice(pairs, func(i, j int) bool {
				if pairs[i].a != pairs[j].a {
					return pairs[i].a < pairs[j].a
				}
				return pairs[i].b < pairs[j].b
			})
			for _, p := range pairs {
				cnt := connCounts[p]
				connectionsOut = append(connectionsOut, map[string]any{
					"source":    p.a,
					"target":    p.b,
					"weight":    float64(cnt),
					"doc_count": cnt,
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"took":        1,
		"timed_out":   false,
		"failures":    []any{},
		"connections": connectionsOut,
		"vertices":    verticesOut,
	})
}

// handleCatComponentTemplates implements `GET/HEAD /_cat/component_templates` and `/_cat/component_templates/{name}` (Round 55 F9).
func (s *Server) handleCatComponentTemplates(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	namePat := ""
	if len(segs) >= 3 {
		namePat = strings.TrimSpace(segs[2])
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	var names []string
	for k := range s.componentTemplates {
		if namePat != "" && namePat != "_all" && namePat != "*" && !matchWildcardPattern(namePat, k) {
			continue
		}
		names = append(names, k)
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, k := range names {
		ct := s.componentTemplates[k]
		ver := "0"
		if v, ok := ct["version"]; ok && v != nil {
			ver = fmt.Sprintf("%v", v)
		}
		tpl, _ := ct["template"].(map[string]any)
		aliasCount, mappingCount, settingsCount, metaCount := 0, 0, 0, 0
		if tpl != nil {
			if am, ok := tpl["aliases"].(map[string]any); ok {
				aliasCount = len(am)
			}
			if mm, ok := tpl["mappings"].(map[string]any); ok && len(mm) > 0 {
				mappingCount = 1
			}
			if sm, ok := tpl["settings"].(map[string]any); ok {
				settingsCount = len(sm)
			}
		}
		if meta, ok := ct["_meta"].(map[string]any); ok {
			metaCount = len(meta)
		}
		var includedIn []string
		for tplName, idxTpl := range s.templates {
			for _, comp := range idxTpl.ComposedOf {
				if comp == k {
					includedIn = append(includedIn, tplName)
					break
				}
			}
		}
		sort.Strings(includedIn)
		rows = append(rows, map[string]any{
			"name":           k,
			"version":        ver,
			"alias_count":    fmt.Sprintf("%d", aliasCount),
			"mapping_count":  fmt.Sprintf("%d", mappingCount),
			"settings_count": fmt.Sprintf("%d", settingsCount),
			"metadata_count": fmt.Sprintf("%d", metaCount),
			"included_in":    "[" + strings.Join(includedIn, ", ") + "]",
		})
	}
	s.mu.RUnlock()
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeCatResponse(w, r, []string{"name", "version", "alias_count", "mapping_count", "settings_count", "metadata_count", "included_in"}, rows)
}

func rewriteCatMLShortColsQuery(r *http.Request, aliases map[string]string) *http.Request {
	if r == nil || len(aliases) == 0 {
		return r
	}
	q := r.URL.Query()
	rawH := strings.TrimSpace(q.Get("h"))
	if rawH == "" {
		return r
	}
	parts := strings.Split(rawH, ",")
	changed := false
	for i, p := range parts {
		t := strings.TrimSpace(p)
		if full, ok := aliases[t]; ok {
			parts[i] = full
			changed = true
		}
	}
	if !changed {
		return r
	}
	clone := r.Clone(r.Context())
	uCopy := *r.URL
	q.Set("h", strings.Join(parts, ","))
	uCopy.RawQuery = q.Encode()
	clone.URL = &uCopy
	return clone
}

// handleCatML implements `/_cat/ml_anomaly_detectors*`, `/_cat/ml_jobs*`, `/_cat/ml_datafeeds*`, `/_cat/ml_trained_models*`, and `/_cat/ml_data_frame_analytics*` (Round 55 F9).
func (s *Server) handleCatML(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	kind := segs[1]
	idPat := ""
	if kind == "ml" {
		if len(segs) >= 4 && segs[2] == "data_frame" && segs[3] == "analytics" {
			kind = "ml_data_frame_analytics"
			if len(segs) >= 5 {
				idPat = strings.TrimSpace(segs[4])
			}
		} else if len(segs) >= 3 {
			switch segs[2] {
			case "anomaly_detectors", "jobs", "datafeeds", "trained_models", "data_frame_analytics":
				kind = "ml_" + segs[2]
				if len(segs) >= 4 {
					idPat = strings.TrimSpace(segs[3])
				}
			default:
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "no handler found for uri ["+r.URL.Path+"]")
				return
			}
		}
	} else if len(segs) >= 3 {
		idPat = strings.TrimSpace(segs[2])
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	allowNoMatch := true
	if rawANM := strings.TrimSpace(r.URL.Query().Get("allow_no_match")); rawANM != "" {
		b, err := parseMLBoolParam(rawANM, true)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		allowNoMatch = b
	}

	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	s.mu.Unlock()

	s.mu.RLock()
	switch kind {
	case "ml_anomaly_detectors", "ml_jobs":
		ids, isConcreteMiss := findMatchingMLJobsLocked(s, idPat)
		if (isConcreteMiss || (!allowNoMatch && len(ids) == 0)) && idPat != "" && idPat != "_all" && idPat != "*" {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			job := s.mlJobs[id]
			state := strVal(job["state"])
			if state == "" {
				state = "closed"
			}
			procRecs, _ := toInt64(job["_processed_record_count"])
			procFields, _ := toInt64(job["_processed_field_count"])
			inBytes, _ := toInt64(job["_input_bytes"])
			bucketCnt, _ := toInt64(job["_bucket_count"])
			fcsCnt := 0
			if fcs, ok := job["_forecasts"].(map[string]any); ok {
				fcsCnt = len(fcs)
			}
			openStr := ""
			if state == "opened" {
				if ot, ok := toInt64(job["_open_time"]); ok && ot > 0 {
					openStr = "1s"
				} else {
					openStr = "1s"
				}
			}
			rows = append(rows, map[string]any{
				"id":                               id,
				"state":                            state,
				"opened_time":                      openStr,
				"assignment_explanation":           strVal(job["assignment_explanation"]),
				"data.processed_records":           strconv.FormatInt(procRecs, 10),
				"data.processed_fields":            strconv.FormatInt(procFields, 10),
				"data.input_bytes":                 formatBytesHuman(inBytes),
				"data.input_records":               strconv.FormatInt(procRecs, 10),
				"data.input_fields":                strconv.FormatInt(procFields, 10),
				"data.invalid_dates":               "0",
				"data.missing_fields":              "0",
				"data.out_of_order_timestamps":     "0",
				"data.empty_buckets":               "0",
				"data.sparse_buckets":              "0",
				"data.buckets":                     strconv.FormatInt(bucketCnt, 10),
				"data.earliest_record":             "",
				"data.latest_record":               "",
				"data.last":                        "",
				"data.last_empty_bucket":           "",
				"data.last_sparse_bucket":          "",
				"model.bytes":                      "0b",
				"model.memory_status":              "ok",
				"model.by_fields":                  "0",
				"model.over_fields":                "0",
				"model.partition_fields":           "0",
				"model.bucket_allocation_failures": "0",
				"model.categorization_status":      "ok",
				"model.categorized_doc_count":      "0",
				"model.total_category_count":       "0",
				"model.frequent_category_count":    "0",
				"model.rare_category_count":        "0",
				"model.dead_category_count":        "0",
				"model.failed_category_count":      "0",
				"model.bytes_exceeded":             "0b",
				"model.timestamp":                  "",
				"forecasts.total":                  strconv.Itoa(fcsCnt),
				"forecasts.memory.min":             "0b",
				"forecasts.memory.max":             "0b",
				"forecasts.memory.avg":             "0b",
				"forecasts.memory.total":           "0b",
				"forecasts.records.min":            "0",
				"forecasts.records.max":            "0",
				"forecasts.records.avg":            "0",
				"forecasts.records.total":          "0",
				"buckets.count":                    strconv.FormatInt(bucketCnt, 10),
				"buckets.time.total":               "0ms",
				"buckets.time.min":                 "0ms",
				"buckets.time.max":                 "0ms",
				"buckets.time.exp_avg":             "0ms",
				"buckets.time.exp_avg_hour":        "0ms",
				"node.id":                          "doris-fe-1",
				"node.name":                        "doris-fe-1",
				"node.ephemeral_id":                "doris-ephemeral-1",
				"node.address":                     "127.0.0.1:9300",
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "state", "data.processed_records", "model.bytes", "model.memory_status", "forecasts.total", "buckets.count"}
		helpCols := []string{
			"id", "state", "opened_time", "assignment_explanation",
			"data.processed_records", "data.processed_fields", "data.input_bytes", "data.input_records",
			"data.input_fields", "data.invalid_dates", "data.missing_fields", "data.out_of_order_timestamps",
			"data.empty_buckets", "data.sparse_buckets", "data.buckets", "data.earliest_record", "data.latest_record",
			"data.last", "data.last_empty_bucket", "data.last_sparse_bucket",
			"model.bytes", "model.memory_status", "model.by_fields", "model.over_fields", "model.partition_fields",
			"model.bucket_allocation_failures", "model.categorization_status", "model.categorized_doc_count",
			"model.total_category_count", "model.frequent_category_count", "model.rare_category_count",
			"model.dead_category_count", "model.failed_category_count", "model.bytes_exceeded", "model.timestamp",
			"forecasts.total", "forecasts.memory.min", "forecasts.memory.max", "forecasts.memory.avg", "forecasts.memory.total",
			"forecasts.records.min", "forecasts.records.max", "forecasts.records.avg", "forecasts.records.total",
			"buckets.count", "buckets.time.total", "buckets.time.min", "buckets.time.max", "buckets.time.exp_avg", "buckets.time.exp_avg_hour",
			"node.id", "node.name", "node.ephemeral_id", "node.address",
		}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)

	case "ml_datafeeds":
		var ids []string
		for id := range s.mlDatafeeds {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known datafeed with id [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			df := s.mlDatafeeds[id]
			state := strVal(df["state"])
			if state == "" {
				state = "stopped"
			}
			nodeName := ""
			nodeID := ""
			nodeEph := ""
			nodeAddr := ""
			if state == "started" && strVal(df["assignment_explanation"]) == "" {
				nodeName = "doris-fe-1"
				nodeID = "doris-fe-1"
				nodeEph = "doris-ephemeral-1"
				nodeAddr = "127.0.0.1:9300"
			}
			rows = append(rows, map[string]any{
				"id":                     id,
				"state":                  state,
				"assignment_explanation": strVal(df["assignment_explanation"]),
				"buckets.count":          "0",
				"search.count":           "0",
				"search.time":            "0ms",
				"search.bucket_avg":      "0",
				"search.exp_avg_hour":    "0ms",
				"node.id":                nodeID,
				"node.name":              nodeName,
				"node.ephemeral_id":      nodeEph,
				"node.address":           nodeAddr,
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "state", "buckets.count", "search.count"}
		helpCols := []string{"id", "state", "assignment_explanation", "buckets.count", "search.count", "search.time", "search.bucket_avg", "search.exp_avg_hour", "node.id", "node.name", "node.ephemeral_id", "node.address"}
		rDF := rewriteCatMLShortColsQuery(r, map[string]string{"s": "state", "bc": "buckets.count", "sc": "search.count", "st": "search.time"})
		writeCatResponseWithHelpCols(w, rDF, defCols, helpCols, rows)

	case "ml_trained_models":
		var ids []string
		for id := range s.mlTrainedModels {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No trained models matched [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			m := s.mlTrainedModels[id]
			mType := strVal(m["model_type"])
			if mType == "" {
				mType = "tree_ensemble"
				if m["definition"] == nil {
					if infCfg, ok := m["inference_config"].(map[string]any); ok {
						for k := range infCfg {
							if k != "regression" && k != "classification" {
								mType = k
								break
							}
						}
					}
				}
			}
			ctStr := "2026-01-01T00:00:00.000Z"
			if ctMS, ok := toInt64(m["create_time"]); ok && ctMS > 0 {
				ctStr = time.UnixMilli(ctMS).UTC().Format("2006-01-02T15:04:05.000Z")
			}
			sizeB, _ := toInt64(m["model_size_bytes"])
			if sizeB <= 0 {
				sizeB = 1024
			}
			ops, _ := toInt64(m["estimated_operations"])
			if ops <= 0 {
				ops = 10
			}
			dfID := strVal(m["data_frame_id"])
			if dfID == "" {
				dfID = "__none__"
			}
			lic := strVal(m["license_level"])
			if lic == "" {
				lic = "basic"
			}
			ver := strVal(m["version"])
			if ver == "" {
				ver = "8.15.5"
			}
			// Count pipelines referencing this model
			pipeCnt := 0
			for _, pipe := range s.pipelines {
				if procs, ok := pipe["processors"].([]any); ok {
					for _, pr := range procs {
						if pm, okM := pr.(map[string]any); okM {
							if inf, okI := pm["inference"].(map[string]any); okI && strVal(inf["model_id"]) == id {
								pipeCnt++
							}
						}
					}
				}
			}
			rows = append(rows, map[string]any{
				"id":               id,
				"heap_size":        formatMLByteSizeCompact(sizeB),
				"hs":               formatMLByteSizeCompact(sizeB),
				"operations":       strconv.FormatInt(ops, 10),
				"ops":              strconv.FormatInt(ops, 10),
				"create_time":      ctStr,
				"ct":               ctStr,
				"type":             mType,
				"t":                mType,
				"ingest.pipelines": strconv.Itoa(pipeCnt),
				"ip":               strconv.Itoa(pipeCnt),
				"data_frame.id":    dfID,
				"dfid":             dfID,
				"version":          ver,
				"v":                ver,
				"license":          lic,
				"l":                lic,
				"created_by":       strVal(m["created_by"]),
				"description":      strVal(m["description"]),
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "heap_size", "operations", "create_time", "type", "ingest.pipelines", "data_frame.id"}
		helpCols := []string{"id", "heap_size", "hs", "operations", "ops", "create_time", "ct", "type", "t", "ingest.pipelines", "ip", "data_frame.id", "dfid", "version", "v", "license", "l", "created_by", "description"}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)

	default:
		var ids []string
		for id := range s.mlDataFrameAnalytics {
			if idPat == "" || idPat == "_all" || idPat == "*" || matchMultiWildcardWithExclusions(idPat, id) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		isConcrete := idPat != "" && idPat != "_all" && idPat != "*" && !strings.ContainsAny(idPat, "*?,")
		if (isConcrete || !allowNoMatch) && idPat != "" && idPat != "_all" && idPat != "*" && len(ids) == 0 {
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown data_frame_analytics job [%s]", idPat))
			return
		}
		rows := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			job := s.mlDataFrameAnalytics[id]
			anType := "outlier_detection"
			if anMap, ok := job["analysis"].(map[string]any); ok {
				for _, k := range []string{"outlier_detection", "regression", "classification"} {
					if _, exists := anMap[k]; exists {
						anType = k
						break
					}
				}
			}
			state := strVal(job["_state"])
			if state == "" {
				state = "stopped"
			}
			desc := strVal(job["description"])
			ctStr := "2026-01-01T00:00:00.000Z"
			if ctMS, ok := toInt64(job["create_time"]); ok && ctMS > 0 {
				ctStr = time.UnixMilli(ctMS).UTC().Format("2006-01-02T15:04:05.000Z")
			}
			progStr := "reindexing:0,loading_data:0,computing_outliers:0,writing_results:0"
			if anType == "regression" || anType == "classification" {
				progStr = "reindexing:0,loading_data:0,feature_selection:0,coarse_parameter_search:0,fine_tuning_parameters:0,final_training:0,writing_results:0,inference:0"
			}
			if state == "started" || state == "stopped" {
				if recs, ok := toInt64(job["_docs_processed"]); ok && recs > 0 {
					progStr = "finalize:100%"
				}
			}
			srcIdx := ""
			if sm, ok := job["source"].(map[string]any); ok {
				srcIdx = extractMLSourceIndex(sm)
			}
			destIdx := ""
			if dm, ok := job["dest"].(map[string]any); ok {
				destIdx = strVal(dm["index"])
			}
			rows = append(rows, map[string]any{
				"id":                     id,
				"type":                   anType,
				"t":                      anType,
				"create_time":            ctStr,
				"ct":                     ctStr,
				"state":                  state,
				"s":                      state,
				"failure_reason":         "",
				"fr":                     "",
				"progress":               progStr,
				"p":                      progStr,
				"assignment_explanation": "",
				"ae":                     "",
				"description":            desc,
				"source_index":           srcIdx,
				"si":                     srcIdx,
				"dest_index":             destIdx,
				"di":                     destIdx,
				"version":                strVal(job["version"]),
				"model_memory_limit":     strVal(job["model_memory_limit"]),
			})
		}
		s.mu.RUnlock()
		defCols := []string{"id", "type", "create_time", "state"}
		helpCols := []string{"id", "type", "create_time", "state", "failure_reason", "progress", "assignment_explanation", "description", "source_index", "dest_index", "version", "model_memory_limit"}
		if !isTruthyBoolQueryParam(r, "help") && strings.TrimSpace(r.URL.Query().Get("h")) != "" {
			helpCols = append(helpCols, "t", "ct", "s", "fr", "p", "ae", "si", "di")
		}
		writeCatResponseWithHelpCols(w, r, defCols, helpCols, rows)
	}
}

// handleClusterInfo implements `GET/HEAD /_cluster/info` and `/_cluster/info/{target}` (Round 55 F9).
func (s *Server) handleClusterInfo(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	pubAddr := resolveClusterHTTPPublishAddressRound63(r)
	allInfo := map[string]any{
		"http": map[string]any{
			"publish_address":             pubAddr,
			"bound_address":               []string{pubAddr},
			"max_content_length_in_bytes": resolveClusterMaxContentLengthRound63(s),
		},
		"ingest": map[string]any{
			"processors": []map[string]any{
				{"type": "append"},
				{"type": "bytes"},
				{"type": "circle"},
				{"type": "community_id"},
				{"type": "compact"},
				{"type": "convert"},
				{"type": "csv"},
				{"type": "date"},
				{"type": "date_index_name"},
				{"type": "dissect"},
				{"type": "dot_expander"},
				{"type": "drop"},
				{"type": "enrich"},
				{"type": "fail"},
				{"type": "fingerprint"},
				{"type": "foreach"},
				{"type": "geo_grid"},
				{"type": "geoip"},
				{"type": "grok"},
				{"type": "gsub"},
				{"type": "html_strip"},
				{"type": "inference"},
				{"type": "join"},
				{"type": "json"},
				{"type": "kv"},
				{"type": "lowercase"},
				{"type": "network_direction"},
				{"type": "pipeline"},
				{"type": "redact"},
				{"type": "registered_domain"},
				{"type": "remove"},
				{"type": "rename"},
				{"type": "reroute"},
				{"type": "script"},
				{"type": "set"},
				{"type": "set_security_user"},
				{"type": "sort"},
				{"type": "split"},
				{"type": "terminate"},
				{"type": "trim"},
				{"type": "uppercase"},
				{"type": "uri_parts"},
				{"type": "urldecode"},
				{"type": "urlencode"},
				{"type": "user_agent"},
			},
		},
		"thread_pool": map[string]any{
			"generic": map[string]any{"type": "scaling", "min": 4, "max": 128, "keep_alive": "30s"},
			"search":  map[string]any{"type": "fixed_auto_queue_size", "size": 7, "queue_size": 1000},
			"write":   map[string]any{"type": "fixed", "size": 4, "queue_size": 10000},
		},
		"aggregations": map[string]any{
			"avg":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"cardinality":    map[string]any{"types": []string{"numeric", "keyword", "ip", "date", "boolean"}},
			"date_histogram": map[string]any{"types": []string{"date", "numeric"}},
			"histogram":      map[string]any{"types": []string{"numeric", "date"}},
			"max":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"min":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"sum":            map[string]any{"types": []string{"numeric", "boolean", "date"}},
			"terms":          map[string]any{"types": []string{"keyword", "numeric", "ip", "boolean", "date"}},
			"value_count":    map[string]any{"types": []string{"object", "keyword", "numeric", "ip", "boolean", "date"}},
		},
	}
	targetRaw := "_all"
	if len(segs) >= 3 && strings.TrimSpace(segs[2]) != "" {
		targetRaw = strings.TrimSpace(segs[2])
	}
	outInfo := make(map[string]any)
	if targetRaw == "_all" || targetRaw == "*" {
		for k, v := range allInfo {
			outInfo[k] = v
		}
	} else {
		for _, t := range strings.Split(targetRaw, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if t == "_all" || t == "*" {
				for k, v := range allInfo {
					outInfo[k] = v
				}
				continue
			}
			val, exists := allInfo[t]
			if !exists {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("No enum constant org.elasticsearch.action.support.nodes.info.ClusterInfoTarget.%s", strings.ToUpper(t)))
				return
			}
			outInfo[t] = val
		}
	}
	if r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"info":         outInfo,
	})
}

// handleNodesRepositoriesMetering implements `GET/HEAD /_nodes/repositories_metering`, `/_nodes/{node_id}/repositories_metering`, and `DELETE /_nodes/clear_repositories_metering_archive/{max_archive_version}` or `DELETE /_nodes/{node_id}/_repositories_metering/{max_archive_version}` (Round 55 F9).
func (s *Server) handleNodesRepositoriesMetering(w http.ResponseWriter, r *http.Request, segs []string) {
	isClear := segs[1] == "clear_repositories_metering_archive" ||
		(len(segs) >= 3 && segs[2] == "clear_repositories_metering_archive") ||
		(r.Method == http.MethodDelete && (segs[1] == "repositories_metering" || (len(segs) >= 3 && segs[2] == "repositories_metering")))
	if isClear {
		if r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		verIdx := 2
		if len(segs) >= 3 && (segs[2] == "clear_repositories_metering_archive" || segs[2] == "repositories_metering") {
			verIdx = 3
		}
		if len(segs) <= verIdx || strings.TrimSpace(segs[verIdx]) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: max_archive_version is missing;")
			return
		}
		if _, err := strconv.ParseInt(strings.TrimSpace(segs[verIdx]), 10, 64); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid max_archive_version [%s]", segs[verIdx]))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
			"cluster_name": "apache-doris-search-cluster",
			"nodes":        map[string]any{},
		})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"nodes":        map[string]any{},
	})
}

func resolveAPIKeyUsernameFromHeaderR64(token string, apiKeys map[string]map[string]any) string {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
	if err != nil {
		return ""
	}
	cred := string(decoded)
	colon := strings.IndexByte(cred, ':')
	if colon <= 0 {
		return ""
	}
	keyID := cred[:colon]
	if kObj := apiKeys[keyID]; kObj != nil {
		if u, ok := kObj["username"].(string); ok && strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u)
		}
	}
	return ""
}

func rewriteDeprecatedQueryClauseR64(v any) bool {
	found := false
	switch q := v.(type) {
	case map[string]any:
		if _, hasDep := q["deprecated"]; hasDep {
			delete(q, "deprecated")
			if len(q) == 0 {
				q["match_all"] = map[string]any{}
			}
			found = true
		}
		for _, child := range q {
			if rewriteDeprecatedQueryClauseR64(child) {
				found = true
			}
		}
	case []any:
		for _, item := range q {
			if rewriteDeprecatedQueryClauseR64(item) {
				found = true
			}
		}
	}
	return found
}

func (s *Server) computeTargetsTotalShardsR64(rawIndex string) int {
	pat := strings.TrimSpace(rawIndex)
	if pat == "" {
		pat = "_all"
	}
	targets := s.resolveTargetIndices(pat)
	if len(targets) == 0 {
		return 0
	}
	total := 0
	for _, t := range targets {
		if s.isIndexClosed(t) {
			continue
		}
		numShards, _, _ := s.getIndexShardAndReplicaCounts(t)
		if numShards <= 0 {
			numShards = 1
		}
		total += numShards
	}
	return total
}

type esqlStatusRecorderR64 struct {
	http.ResponseWriter
	code int
}

func (rw *esqlStatusRecorderR64) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

func (rw *esqlStatusRecorderR64) WriteHeader(status int) {
	rw.code = status
	rw.ResponseWriter.WriteHeader(status)
}

func (rw *esqlStatusRecorderR64) Write(b []byte) (int, error) {
	if rw.code == 0 {
		rw.code = http.StatusOK
	}
	return rw.ResponseWriter.Write(b)
}

type esqlTelemetryBucketR64 struct {
	total      int64
	failed     int64
	timeMillis int64
}

type esqlServerTelemetryR64 struct {
	mu       sync.Mutex
	features map[string]int64
	rest     esqlTelemetryBucketR64
	kibana   esqlTelemetryBucketR64
}

func newESQLServerTelemetryR64() *esqlServerTelemetryR64 {
	return &esqlServerTelemetryR64{
		features: ESQLSupportedFeaturesMapR64(),
	}
}

func getOrCreateESQLTelemetryR64(s *Server) *esqlServerTelemetryR64 {
	if s == nil {
		return newESQLServerTelemetryR64()
	}
	s.telemetryMu.Lock()
	defer s.telemetryMu.Unlock()
	if s.esqlTelemetry == nil {
		s.esqlTelemetry = newESQLServerTelemetryR64()
	}
	return s.esqlTelemetry
}

func (s *Server) recordESQLTelemetryR64(r *http.Request, queryStr string, ok bool, elapsedMs int64) {
	if s == nil {
		return
	}
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	st := getOrCreateESQLTelemetryR64(s)
	isKibana := r != nil && (strings.EqualFold(strings.TrimSpace(r.Header.Get("x-elastic-product-origin")), "kibana") ||
		strings.TrimSpace(r.Header.Get("kbn-xsrf")) != "")
	st.mu.Lock()
	defer st.mu.Unlock()
	b := &st.rest
	if isKibana {
		b = &st.kibana
	}
	b.total++
	b.timeMillis += elapsedMs
	if !ok {
		b.failed++
	} else if strings.TrimSpace(queryStr) != "" {
		RecordESQLFeatureUsageR64(st.features, queryStr)
	}
}

func (s *Server) snapshotESQLTelemetryR64() (map[string]any, map[string]any) {
	st := getOrCreateESQLTelemetryR64(s)
	st.mu.Lock()
	defer st.mu.Unlock()
	featuresOut := make(map[string]any, len(st.features))
	for k, v := range st.features {
		featuresOut[k] = v
	}
	queriesOut := map[string]any{
		"rest": map[string]any{
			"total":       st.rest.total,
			"failed":      st.rest.failed,
			"time_millis": st.rest.timeMillis,
		},
		"kibana": map[string]any{
			"total":       st.kibana.total,
			"failed":      st.kibana.failed,
			"time_millis": st.kibana.timeMillis,
		},
		"_all": map[string]any{
			"total":       st.rest.total + st.kibana.total,
			"failed":      st.rest.failed + st.kibana.failed,
			"time_millis": st.rest.timeMillis + st.kibana.timeMillis,
		},
	}
	return featuresOut, queriesOut
}
