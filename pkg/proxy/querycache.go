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
	"container/list"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

const (
	defaultShardRequestCacheMaxEntriesR63    = 512
	defaultShardRequestCacheMaxBytesR63      = 64 << 20 // 64 MiB total payload budget
	defaultShardRequestCacheMaxEntryBytesR63 = 1 << 20  // 1 MiB per-entry payload cap
	defaultShardRequestCacheTTLR69           = 60 * time.Second
)

type shardRequestCacheEntryR63 struct {
	payload        []byte
	unindexedField []string
	targets        []string
	expiresAtNs    int64
}

type shardRequestCacheStoreR63 struct {
	mu              sync.RWMutex
	invalidationGen atomic.Uint64
	entries         map[string]shardRequestCacheEntryR63
	lruList         *list.List
	lruIndex        map[string]*list.Element
	maxSize         int
	maxBytes        int64
	maxEntryBytes   int64
	ttl             time.Duration
	totalBytes      int64
	hitsByIdx       map[string]*atomic.Int64
	missesByIdx     map[string]int64
	evictionsByIdx  map[string]int64
	bytesByIdx      map[string]int64
}

func newShardRequestCacheStoreR63() *shardRequestCacheStoreR63 {
	return &shardRequestCacheStoreR63{
		entries:        make(map[string]shardRequestCacheEntryR63),
		lruList:        list.New(),
		lruIndex:       make(map[string]*list.Element),
		maxSize:        defaultShardRequestCacheMaxEntriesR63,
		maxBytes:       defaultShardRequestCacheMaxBytesR63,
		maxEntryBytes:  defaultShardRequestCacheMaxEntryBytesR63,
		hitsByIdx:      make(map[string]*atomic.Int64),
		missesByIdx:    make(map[string]int64),
		evictionsByIdx: make(map[string]int64),
		bytesByIdx:     make(map[string]int64),
	}
}

func (s *Server) getOrCreateShardRequestCacheR63() *shardRequestCacheStoreR63 {
	if s == nil {
		return nil
	}
	s.shardReqCacheOnce.Do(func() {
		if s.shardReqCache == nil {
			s.shardReqCache = newShardRequestCacheStoreR63()
		}
	})
	return s.shardReqCache
}

func (s *Server) invalidateShardRequestCacheR63() {
	if s == nil || s.shardReqCache == nil {
		return
	}
	st := s.shardReqCache
	st.mu.Lock()
	st.invalidationGen.Add(1)
	clear(st.entries)
	if st.lruList != nil {
		st.lruList.Init()
	}
	clear(st.lruIndex)
	st.totalBytes = 0
	clear(st.bytesByIdx)
	st.mu.Unlock()
}

func (s *Server) cleanupShardRequestCacheR63() {
	if s == nil || s.shardReqCache == nil {
		return
	}
	st := s.shardReqCache
	st.mu.Lock()
	st.invalidationGen.Add(1)
	clear(st.entries)
	if st.lruList != nil {
		st.lruList.Init()
	}
	clear(st.lruIndex)
	st.totalBytes = 0
	clear(st.hitsByIdx)
	clear(st.missesByIdx)
	clear(st.evictionsByIdx)
	clear(st.bytesByIdx)
	st.mu.Unlock()
}

// isShardRequestCacheEnabledForSearchR63 implements Elasticsearch's shard request cache eligibility rules:
//   - Explicit `?request_cache=true` enables caching (even when `size > 0`); `?request_cache=false` disables it.
//   - Index setting `index.requests.cache.enable: false` disables it unless overridden by `?request_cache=true`.
//   - When `?request_cache` is omitted, ES enables the shard request cache by default when `size == 0`
//     (aggregation / count-only searches) and the query does not use `scroll`, `profile`, `pit`, `now`, or `random_score`.
func (s *Server) isShardRequestCacheEnabledForSearchR63(
	httpReq *http.Request,
	targets []string,
	req *esast.SearchRequest,
	rawSearchBody []byte,
	aliasHasNow bool,
	bypassCache bool,
) bool {
	if s == nil || httpReq == nil || req == nil || len(targets) == 0 || aliasHasNow || bypassCache {
		return false
	}
	if httpReq != nil && httpReq.URL != nil {
		q := httpReq.URL.Query()
		if q.Has("scroll") {
			return false
		}
		if q.Has("request_cache") {
			rawRC := strings.TrimSpace(q.Get("request_cache"))
			if strings.EqualFold(rawRC, "false") || rawRC == "0" {
				return false
			}
			if strings.EqualFold(rawRC, "true") || rawRC == "1" {
				return !searchBodyIsNonDeterministicForCacheR63(req, rawSearchBody)
			}
		}
	}

	// Default when `?request_cache` query param is not set: enabled only for `size == 0`
	if req.Size == nil || *req.Size != 0 {
		return false
	}

	// Respect `index.requests.cache.enable` setting across target indices (flat or nested map)
	s.mu.RLock()
	for _, t := range targets {
		if cs := s.indexCustomSettings[t]; len(cs) > 0 {
			if rawV, ok := lookupRawIndexSettingPresenceR62Admin(cs, "requests.cache.enable"); ok && rawV != nil {
				if en, okB := parseOptionalBoolAny(rawV); okB && !en {
					s.mu.RUnlock()
					return false
				}
			}
			for _, k := range []string{"index.requests.cache.enable", "requests.cache.enable"} {
				if v, ok := cs[k]; ok && v != nil {
					if en, okB := parseOptionalBoolAny(v); okB && !en {
						s.mu.RUnlock()
						return false
					}
				}
			}
		}
	}
	s.mu.RUnlock()

	return !searchBodyIsNonDeterministicForCacheR63(req, rawSearchBody)
}

func searchBodyIsNonDeterministicForCacheR63(req *esast.SearchRequest, rawBody []byte) bool {
	if containsNowDateMath(req, rawBody) {
		return true
	}
	if req != nil && (queryHasRandomScoreR63(req.Query) || queryHasRandomScoreR63(req.PostFilter)) {
		return true
	}
	if len(rawBody) > 0 && bytesContainsFoldASCII(rawBody, "random_score") {
		return true
	}
	return false
}

func bytesContainsFoldASCII(haystack []byte, lowerNeedle string) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if len(haystack) < n {
		return false
	}
	first := lowerNeedle[0]
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			cj := haystack[i+j]
			if cj >= 'A' && cj <= 'Z' {
				cj += 'a' - 'A'
			}
			if cj != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func queryHasRandomScoreR63(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.RandomScore != nil {
			return true
		}
		for _, fn := range q.FunctionScore.Functions {
			if fn.RandomScore != nil || queryHasRandomScoreR63(fn.Filter) {
				return true
			}
		}
		if queryHasRandomScoreR63(q.FunctionScore.Query) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryHasRandomScoreR63(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryHasRandomScoreR63(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryHasRandomScoreR63(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryHasRandomScoreR63(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryHasRandomScoreR63(&q.ConstantScore.Filter) {
		return true
	}
	return false
}

func (s *Server) buildShardRequestCacheKeyWithAuthR71(
	httpReq *http.Request,
	precomputedAuthDigest string,
	cacheTargets []string,
	targets []string,
	req *esast.SearchRequest,
	rawBody []byte,
) string {
	var authHex string
	if precomputedAuthDigest == "" {
		authHex = s.computeAuthPrincipalDigestHexR80(httpReq)
	}
	h := sha256.New()
	sortedTargets := append([]string(nil), cacheTargets...)
	sort.Strings(sortedTargets)
	for _, ct := range sortedTargets {
		_, _ = h.Write([]byte(ct))
		_, _ = h.Write([]byte{0})
	}

	// Bind key to live schema content + write sequence numbers + unrefreshed pending counts + auth/principal identity
	// so any mapping update (`PUT /_mapping`, dynamic promotion), document mutation, or security/credential change
	// automatically isolates/busts the cache, without depending on `*schema.IndexSchema` pointer identity.
	s.mu.RLock()
	for _, t := range targets {
		sc := s.indices[t]
		seq := s.indexNextSeqNo[t]
		unrefCount := 0
		if byShard := s.unrefreshedDocs[t]; len(byShard) > 0 {
			for _, m := range byShard {
				unrefCount += len(m)
			}
		}
		fieldsCount := 0
		var mappingDigest string
		if sc != nil {
			fieldsCount = len(sc.Fields)
			mappingDigest = sc.MappingHash
			if mappingDigest == "" && sc.RawMapping != nil {
				if rawMapBytes, mErr := json.Marshal(sc.RawMapping); mErr == nil {
					mappingDigest = string(rawMapBytes)
				}
			}
		}
		_, _ = fmt.Fprintf(h, "idx=%s|fc=%d|seq=%d|ur=%d|", t, fieldsCount, seq, unrefCount)
		_, _ = h.Write([]byte(mappingDigest))
		if saAuthorized := isSearchAppAuthorizedCtxR68(httpReq); saAuthorized {
			_, _ = fmt.Fprintf(h, "sa=%t|sapp=%s|", saAuthorized, searchAppNameFromAuthorizedRequestR76(httpReq))
		}
		_, _ = h.Write([]byte{';'})
	}
	if precomputedAuthDigest != "" {
		_, _ = h.Write([]byte("authDigest="))
		_, _ = h.Write([]byte(precomputedAuthDigest))
		if saAuthorized := isSearchAppAuthorizedCtxR68(httpReq); saAuthorized {
			_, _ = fmt.Fprintf(h, "sa=%t|sapp=%s|", saAuthorized, searchAppNameFromAuthorizedRequestR76(httpReq))
		}
		_, _ = h.Write([]byte{';'})
	} else {
		_, _ = h.Write([]byte("authHex="))
		_, _ = h.Write([]byte(authHex))
		if saAuthorized := isSearchAppAuthorizedCtxR68(httpReq); saAuthorized {
			_, _ = fmt.Fprintf(h, "sa=%t|sapp=%s|", saAuthorized, searchAppNameFromAuthorizedRequestR76(httpReq))
		}
		_, _ = h.Write([]byte{';'})
	}
	s.mu.RUnlock()

	if httpReq != nil && httpReq.URL != nil {
		q := httpReq.URL.Query()
		for _, k := range []string{"q", "df", "analyzer", "default_operator", "lenient", "routing"} {
			if vals, has := q[k]; has {
				_, _ = fmt.Fprintf(h, "qp:%s=%s;", k, strings.Join(vals, "\x1f"))
			}
		}
		if precomputedAuthDigest == "" {
			if rsp := formatResponseShapingQueryParamsForCacheR67(q); rsp != "" {
				_, _ = h.Write([]byte(rsp))
			}
		}
	}
	trimmedBody := bytes.TrimSpace(rawBody)
	if len(trimmedBody) > 0 {
		_, _ = h.Write(trimmedBody)
		_, _ = h.Write([]byte{0})
	}
	if req != nil {
		if b, err := json.Marshal(req); err == nil {
			_, _ = h.Write(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Server) appendUserAndRolesToCacheKeyLockedR65(h hash.Hash, label, username string) {
	u := strings.TrimSpace(username)
	if u == "" {
		return
	}
	_, _ = fmt.Fprintf(h, "%s=%s|", label, u)
	uObj, okU := s.securityUsers[u]
	if !okU || uObj == nil {
		return
	}
	if ub, err := json.Marshal(uObj); err == nil {
		_, _ = h.Write(ub)
		_, _ = h.Write([]byte{'|'})
	}
	var roleNames []string
	switch rv := uObj["roles"].(type) {
	case []string:
		roleNames = append(roleNames, rv...)
	case []any:
		for _, item := range rv {
			if rs, ok := item.(string); ok && strings.TrimSpace(rs) != "" {
				roleNames = append(roleNames, strings.TrimSpace(rs))
			}
		}
	}
	sort.Strings(roleNames)
	for _, rn := range roleNames {
		if rObj, okR := s.securityRoles[rn]; okR && rObj != nil {
			if rb, err := json.Marshal(rObj); err == nil {
				_, _ = fmt.Fprintf(h, "role:%s=", rn)
				_, _ = h.Write(rb)
				_, _ = h.Write([]byte{'|'})
			}
		}
	}
}

func decodeAuthCacheTokenB64R67(token string) ([]byte, error) {
	if decoded, err := base64.StdEncoding.DecodeString(token); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(token)
}

func (s *Server) appendAuthPrincipalToCacheKeyLockedR65(h hash.Hash, httpReq *http.Request) {
	_, _ = fmt.Fprintf(h, "se=%d|", s.SecurityEpoch())
	if httpReq == nil {
		_, _ = h.Write([]byte("auth:nil;"))
		return
	}
	authHdr := strings.TrimSpace(httpReq.Header.Get("Authorization"))
	runAs := strings.TrimSpace(httpReq.Header.Get("es-security-runas-user"))
	ctxPrincipal := securityPrincipalFromRequestR67(httpReq)
	if authHdr == "" && runAs == "" && ctxPrincipal == nil {
		_, _ = h.Write([]byte("auth:anon;"))
		return
	}
	if ctxPrincipal != nil {
		_, _ = fmt.Fprintf(h, "ctxp:u=%s|t=%s|k=%s|sa=%t|st=%t|hrd=%t|",
			ctxPrincipal.username, ctxPrincipal.authType, ctxPrincipal.apiKeyID,
			ctxPrincipal.isStaticAdmin, ctxPrincipal.isServiceToken, ctxPrincipal.hasRoleDescriptors)
		sortedRoles := append([]string(nil), ctxPrincipal.roles...)
		sort.Strings(sortedRoles)
		for _, rn := range sortedRoles {
			_, _ = fmt.Fprintf(h, "cr:%s|", rn)
			if rObj, okR := s.securityRoles[rn]; okR && rObj != nil {
				if rb, err := json.Marshal(rObj); err == nil {
					_, _ = h.Write(rb)
					_, _ = h.Write([]byte{'|'})
				}
			}
		}
		if len(ctxPrincipal.roleDescriptors) > 0 {
			if rdb, err := json.Marshal(ctxPrincipal.roleDescriptors); err == nil {
				_, _ = h.Write(rdb)
				_, _ = h.Write([]byte{'|'})
			}
		}
		s.appendUserAndRolesToCacheKeyLockedR65(h, "ctxuser", ctxPrincipal.username)
	}
	if authHdr != "" || runAs != "" {
		credSum := sha256.Sum256([]byte(authHdr + "\x00" + runAs))
		_, _ = fmt.Fprintf(h, "auth:%x|", credSum[:])
	}
	if authHdr != "" {
		parts := strings.SplitN(authHdr, " ", 2)
		if len(parts) == 2 {
			scheme := strings.ToLower(strings.TrimSpace(parts[0]))
			token := strings.TrimSpace(parts[1])
			switch scheme {
			case "basic":
				if decoded, err := decodeAuthCacheTokenB64R67(token); err == nil {
					cred := string(decoded)
					if colon := strings.IndexByte(cred, ':'); colon >= 0 {
						s.appendUserAndRolesToCacheKeyLockedR65(h, "user", cred[:colon])
					}
				}
			case "apikey":
				if decoded, err := decodeAuthCacheTokenB64R67(token); err == nil {
					cred := string(decoded)
					if colon := strings.IndexByte(cred, ':'); colon > 0 {
						keyID := cred[:colon]
						_, _ = fmt.Fprintf(h, "apikey=%s|", keyID)
						if kObj := s.securityAPIKeys[keyID]; kObj != nil {
							if kb, err := json.Marshal(kObj); err == nil {
								_, _ = h.Write(kb)
								_, _ = h.Write([]byte{'|'})
							}
							if owner, ok := kObj["username"].(string); ok {
								s.appendUserAndRolesToCacheKeyLockedR65(h, "keyuser", owner)
							}
						}
					}
				}
			}
		}
	}
	if runAs != "" {
		s.appendUserAndRolesToCacheKeyLockedR65(h, "runas", runAs)
	}
	if saAuthorized := isSearchAppAuthorizedCtxR68(httpReq); saAuthorized {
		_, _ = fmt.Fprintf(h, "sa=%t|sapp=%s|", saAuthorized, searchAppNameFromAuthorizedRequestR76(httpReq))
	}
	_, _ = h.Write([]byte{';'})
}

func (s *Server) computeAuthPrincipalDigestHexR80(httpReq *http.Request) string {
	if s == nil {
		return ""
	}
	var memoKey string
	canMemo := true
	if httpReq == nil {
		memoKey = "nil"
	} else {
		authHdr := strings.TrimSpace(httpReq.Header.Get("Authorization"))
		runAs := strings.TrimSpace(httpReq.Header.Get("es-security-runas-user"))
		ctxPrincipal := securityPrincipalFromRequestR67(httpReq)
		if ctxPrincipal == nil {
			memoKey = "hdr:" + authHdr + "\x00" + runAs + "\x00" + searchAppNameFromAuthorizedRequestR76(httpReq)
			if isSearchAppAuthorizedCtxR68(httpReq) {
				memoKey += "|sa"
			}
		} else if ctxPrincipal.hasRoleDescriptors || len(ctxPrincipal.roleDescriptors) > 0 {
			canMemo = false
		} else {
			memoKey = fmt.Sprintf("ctx:%s\x00%s\x00%s\x00%s\x00%t\x00%t\x00%s\x00%s\x00%t\x00%s",
				authHdr, runAs, ctxPrincipal.username, ctxPrincipal.authType,
				ctxPrincipal.isStaticAdmin, ctxPrincipal.isServiceToken,
				strings.Join(ctxPrincipal.roles, "\x1f"), ctxPrincipal.apiKeyID,
				isSearchAppAuthorizedCtxR68(httpReq), searchAppNameFromAuthorizedRequestR76(httpReq))
		}
	}
	if canMemo {
		epSnap := s.SecurityEpoch()
		s.queryAuthDigestMu.RLock()
		if s.queryAuthDigestEpoch == epSnap && s.queryAuthDigestMap != nil {
			if cached, ok := s.queryAuthDigestMap[memoKey]; ok {
				s.queryAuthDigestMu.RUnlock()
				return cached
			}
		}
		s.queryAuthDigestMu.RUnlock()
	}
	h := sha256.New()
	s.mu.RLock()
	ep := s.SecurityEpoch()
	s.appendAuthPrincipalToCacheKeyLockedR65(h, httpReq)
	s.mu.RUnlock()
	digest := hex.EncodeToString(h.Sum(nil))
	if canMemo {
		s.queryAuthDigestMu.Lock()
		if ep >= s.queryAuthDigestEpoch {
			if ep > s.queryAuthDigestEpoch || s.queryAuthDigestMap == nil || len(s.queryAuthDigestMap) >= 1024 {
				s.queryAuthDigestEpoch = ep
				s.queryAuthDigestMap = make(map[string]string, 32)
			}
			s.queryAuthDigestMap[memoKey] = digest
		}
		s.queryAuthDigestMu.Unlock()
	}
	return digest
}

func (s *Server) buildQueryCacheAuthScopeR66(httpReq *http.Request) string {
	if s == nil {
		return ""
	}
	principalHex := s.computeAuthPrincipalDigestHexR80(httpReq)
	if httpReq != nil && httpReq.URL != nil {
		if rsp := formatResponseShapingQueryParamsForCacheR67(httpReq.URL.Query()); rsp != "" {
			h := sha256.New()
			_, _ = h.Write([]byte(principalHex))
			_, _ = h.Write([]byte{'|'})
			_, _ = h.Write([]byte(rsp))
			return hex.EncodeToString(h.Sum(nil))
		}
	}
	return principalHex
}

func (st *shardRequestCacheStoreR63) ensureLRULocked() {
	if st.lruList == nil {
		st.lruList = list.New()
	}
	if st.lruIndex == nil {
		st.lruIndex = make(map[string]*list.Element)
	}
}

func (st *shardRequestCacheStoreR63) removeFromOrderLocked(key string) {
	if elem, ok := st.lruIndex[key]; ok {
		if st.lruList != nil {
			st.lruList.Remove(elem)
		}
		delete(st.lruIndex, key)
	}
}

func (st *shardRequestCacheStoreR63) touchOrderLocked(key string) {
	st.ensureLRULocked()
	if elem, ok := st.lruIndex[key]; ok {
		st.lruList.MoveToBack(elem)
		return
	}
	st.lruIndex[key] = st.lruList.PushBack(key)
}

func (s *Server) lookupShardRequestCacheRawR63(key string) ([]byte, []string, bool) {
	return s.lookupAndRecordShardRequestCacheRawR77(key, nil)
}

func (s *Server) lookupAndRecordShardRequestCacheRawR77(key string, targets []string) ([]byte, []string, bool) {
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil || key == "" {
		return nil, nil, false
	}
	nowNs := time.Now().UnixNano()
	st.mu.RLock()
	entry, ok := st.entries[key]
	if !ok || len(entry.payload) == 0 {
		st.mu.RUnlock()
		return nil, nil, false
	}
	if entry.expiresAtNs > 0 && nowNs > entry.expiresAtNs {
		st.mu.RUnlock()
		st.mu.Lock()
		if e2, still := st.entries[key]; still && e2.expiresAtNs > 0 && time.Now().UnixNano() > e2.expiresAtNs {
			st.removeFromOrderLocked(key)
			evBytes := int64(len(e2.payload))
			st.totalBytes -= evBytes
			if st.totalBytes < 0 {
				st.totalBytes = 0
			}
			for _, et := range e2.targets {
				st.evictionsByIdx[et]++
				st.bytesByIdx[et] -= evBytes
				if st.bytesByIdx[et] < 0 {
					st.bytesByIdx[et] = 0
				}
			}
			delete(st.entries, key)
		}
		st.mu.Unlock()
		return nil, nil, false
	}
	payload := entry.payload
	var unindexed []string
	if len(entry.unindexedField) > 0 {
		unindexed = append([]string(nil), entry.unindexedField...)
	}
	needTouch := st.lruList != nil && st.lruList.Len() > 1 && st.lruIndex[key] != nil && st.lruIndex[key] != st.lruList.Back()
	var missingHits []string
	for _, t := range targets {
		if t == "" {
			continue
		}
		if c := st.hitsByIdx[t]; c != nil {
			c.Add(1)
		} else {
			missingHits = append(missingHits, t)
		}
	}
	st.mu.RUnlock()
	if needTouch || len(missingHits) > 0 {
		st.mu.Lock()
		if needTouch {
			if _, still := st.entries[key]; still {
				st.touchOrderLocked(key)
			}
		}
		for _, t := range missingHits {
			c := st.hitsByIdx[t]
			if c == nil {
				c = &atomic.Int64{}
				st.hitsByIdx[t] = c
			}
			c.Add(1)
		}
		st.mu.Unlock()
	}
	return payload, unindexed, true
}

func (s *Server) shardRequestCacheGenR84() uint64 {
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil {
		return 0
	}
	return st.invalidationGen.Load()
}

func (s *Server) storeRawAndRecordShardRequestCacheMissWithGenR84(key string, targets []string, encoded []byte, unindexed []string, startGen uint64) {
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil || key == "" || len(encoded) == 0 {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.invalidationGen.Load() != startGen {
		return
	}
	s.storeRawAndRecordShardRequestCacheMissLockedR84(st, key, targets, encoded, unindexed)
}

func (s *Server) storeRawAndRecordShardRequestCacheMissR71(key string, targets []string, encoded []byte, unindexed []string) {
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil || key == "" || len(encoded) == 0 {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	s.storeRawAndRecordShardRequestCacheMissLockedR84(st, key, targets, encoded, unindexed)
}

func (s *Server) storeRawAndRecordShardRequestCacheMissLockedR84(st *shardRequestCacheStoreR63, key string, targets []string, encoded []byte, unindexed []string) {
	for _, t := range targets {
		if t != "" {
			st.missesByIdx[t]++
		}
	}
	if prev, exists := st.entries[key]; exists {
		prevBytes := int64(len(prev.payload))
		st.totalBytes -= prevBytes
		if st.totalBytes < 0 {
			st.totalBytes = 0
		}
		for _, pt := range prev.targets {
			st.bytesByIdx[pt] -= prevBytes
			if st.bytesByIdx[pt] < 0 {
				st.bytesByIdx[pt] = 0
			}
		}
		delete(st.entries, key)
		st.removeFromOrderLocked(key)
	}

	entryBytes := int64(len(encoded))
	if (st.maxEntryBytes > 0 && entryBytes > st.maxEntryBytes) ||
		(st.maxBytes > 0 && entryBytes > st.maxBytes) {
		return
	}

	st.ensureLRULocked()
	for st.lruList.Len() > 0 &&
		((st.maxSize > 0 && st.lruList.Len() >= st.maxSize) ||
			(st.maxBytes > 0 && st.totalBytes+entryBytes > st.maxBytes)) {
		front := st.lruList.Front()
		if front == nil {
			break
		}
		evictKey, _ := front.Value.(string)
		st.lruList.Remove(front)
		delete(st.lruIndex, evictKey)
		if evicted, hadEv := st.entries[evictKey]; hadEv {
			evBytes := int64(len(evicted.payload))
			st.totalBytes -= evBytes
			if st.totalBytes < 0 {
				st.totalBytes = 0
			}
			for _, et := range evicted.targets {
				st.evictionsByIdx[et]++
				st.bytesByIdx[et] -= evBytes
				if st.bytesByIdx[et] < 0 {
					st.bytesByIdx[et] = 0
				}
			}
			delete(st.entries, evictKey)
		}
	}

	st.touchOrderLocked(key)
	st.totalBytes += entryBytes
	cpTargets := append([]string(nil), targets...)
	for _, t := range cpTargets {
		if t != "" {
			st.bytesByIdx[t] += entryBytes
		}
	}
	ttl := st.ttl
	if ttl <= 0 {
		ttl = defaultShardRequestCacheTTLR69
	}
	st.entries[key] = shardRequestCacheEntryR63{
		payload:        encoded,
		unindexedField: append([]string(nil), unindexed...),
		targets:        cpTargets,
		expiresAtNs:    time.Now().Add(ttl).UnixNano(),
	}
}

func (s *Server) storeAndRecordShardRequestCacheMissR63(key string, targets []string, resp map[string]any, unindexed []string) {
	if s == nil || key == "" || resp == nil {
		return
	}
	encoded, err := json.Marshal(resp)
	if err != nil {
		return
	}
	s.storeRawAndRecordShardRequestCacheMissR71(key, targets, encoded, unindexed)
}

func (s *Server) clearShardRequestCacheEntriesR63(targets []string) {
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.invalidationGen.Add(1)
	if len(targets) == 0 {
		for _, entry := range st.entries {
			for _, et := range entry.targets {
				st.evictionsByIdx[et]++
			}
		}
		clear(st.entries)
		if st.lruList != nil {
			st.lruList.Init()
		}
		clear(st.lruIndex)
		st.totalBytes = 0
		clear(st.bytesByIdx)
		return
	}
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		if t != "" {
			targetSet[t] = true
		}
	}
	if st.lruList != nil {
		for elem := st.lruList.Front(); elem != nil; {
			next := elem.Next()
			k, _ := elem.Value.(string)
			entry, ok := st.entries[k]
			if !ok {
				st.lruList.Remove(elem)
				delete(st.lruIndex, k)
				elem = next
				continue
			}
			matched := false
			for _, et := range entry.targets {
				baseTarget := et
				if nul := strings.IndexByte(et, '\x00'); nul >= 0 {
					baseTarget = et[:nul]
				}
				if targetSet[et] || (baseTarget != "" && targetSet[baseTarget]) {
					matched = true
					break
				}
			}
			if matched {
				entryBytes := int64(len(entry.payload))
				st.totalBytes -= entryBytes
				if st.totalBytes < 0 {
					st.totalBytes = 0
				}
				for _, et := range entry.targets {
					st.evictionsByIdx[et]++
					st.bytesByIdx[et] -= entryBytes
					if st.bytesByIdx[et] < 0 {
						st.bytesByIdx[et] = 0
					}
				}
				delete(st.entries, k)
				st.lruList.Remove(elem)
				delete(st.lruIndex, k)
			}
			elem = next
		}
	}
	for t := range targetSet {
		if _, ok := st.bytesByIdx[t]; ok {
			st.bytesByIdx[t] = 0
		}
	}
}

func (s *Server) purgeShardRequestCacheIndicesR63(targets []string) {
	if len(targets) == 0 {
		return
	}
	s.clearShardRequestCacheEntriesR63(targets)
	st := s.getOrCreateShardRequestCacheR63()
	if st == nil {
		return
	}
	st.mu.Lock()
	for _, t := range targets {
		delete(st.hitsByIdx, t)
		delete(st.missesByIdx, t)
		delete(st.evictionsByIdx, t)
		delete(st.bytesByIdx, t)
	}
	st.mu.Unlock()
}

func (s *Server) getShardRequestCacheStatsR63(indexName string) (hits, misses, evictions, memBytes int64) {
	if s == nil || indexName == "" || s.shardReqCache == nil {
		return 0, 0, 0, 0
	}
	st := s.shardReqCache
	st.mu.RLock()
	if c := st.hitsByIdx[indexName]; c != nil {
		hits = c.Load()
	}
	misses = st.missesByIdx[indexName]
	evictions = st.evictionsByIdx[indexName]
	memBytes = st.bytesByIdx[indexName]
	st.mu.RUnlock()
	return hits, misses, evictions, memBytes
}
