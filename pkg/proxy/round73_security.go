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
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

const (
	maxHybridQueryDepthR73            = 16
	maxHybridQueryChildrenR73         = 64
	maxHybridQueryTotalNodesR73       = 256
	maxRetrieverTotalNodesR73         = 256
	maxESQLStagesR73                  = 128
	maxESQLWhereParserDepthR73        = 64
	maxActiveSessionsPerPrincipalR73  = 256
	defaultMaxSearchKeepAliveTTLR73   = 24 * time.Hour
	maxMLResultsIndexNameSuffixLenR73 = 128
)

// withSubSearchMetaR73 clones any outer search execution metadata on ctx with
// raw shard-cache byte bypass disabled so internal sub-searches (hybrid, linear,
// RRF, rerankers, ML) never short-circuit to nil maps or corrupt the outer
// HTTP response payload.
func withSubSearchMetaR73(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	meta := searchExecMetaFromCtxR61Search(ctx)
	if meta == nil {
		return ctx
	}
	cp := *meta
	cp.allowRawCacheJSON = false
	cp.cachedRawJSON = nil
	cp.errPayload = nil
	return withSearchExecMetaR61Search(ctx, &cp)
}

func validateHybridQueryDepthAndFanoutR73(q *esast.Query) error {
	if q == nil {
		return nil
	}
	totalNodes := 0
	var walk func(cur *esast.Query, depth int) error
	walk = func(cur *esast.Query, depth int) error {
		if cur == nil {
			return nil
		}
		if depth > maxHybridQueryDepthR73 {
			return fmt.Errorf("query nesting depth exceeds maximum allowed [%d]", maxHybridQueryDepthR73)
		}
		totalNodes++
		if totalNodes > maxHybridQueryTotalNodesR73 {
			return fmt.Errorf("query node count exceeds maximum allowed [%d]", maxHybridQueryTotalNodesR73)
		}
		walkSlice := func(qs esast.QuerySlice) error {
			if len(qs) > maxHybridQueryChildrenR73 {
				return fmt.Errorf("query clause count exceeds maximum allowed [%d]", maxHybridQueryChildrenR73)
			}
			for i := range qs {
				if err := walk(&qs[i], depth+1); err != nil {
					return err
				}
			}
			return nil
		}
		if cur.Hybrid != nil {
			if err := walkSlice(cur.Hybrid.Queries); err != nil {
				return err
			}
			if cur.Hybrid.Filter != nil {
				if err := walk(cur.Hybrid.Filter, depth+1); err != nil {
					return err
				}
			}
		}
		if cur.Bool != nil {
			if err := walkSlice(cur.Bool.Must); err != nil {
				return err
			}
			if err := walkSlice(cur.Bool.Filter); err != nil {
				return err
			}
			if err := walkSlice(cur.Bool.Should); err != nil {
				return err
			}
			if err := walkSlice(cur.Bool.MustNot); err != nil {
				return err
			}
		}
		if cur.DisMax != nil {
			if err := walkSlice(cur.DisMax.Queries); err != nil {
				return err
			}
		}
		if cur.Boosting != nil {
			if err := walk(&cur.Boosting.Positive, depth+1); err != nil {
				return err
			}
			if err := walk(&cur.Boosting.Negative, depth+1); err != nil {
				return err
			}
		}
		if cur.ConstantScore != nil {
			if err := walk(&cur.ConstantScore.Filter, depth+1); err != nil {
				return err
			}
		}
		if cur.FunctionScore != nil {
			if err := walk(cur.FunctionScore.Query, depth+1); err != nil {
				return err
			}
			if len(cur.FunctionScore.Functions) > maxHybridQueryChildrenR73 {
				return fmt.Errorf("query clause count exceeds maximum allowed [%d]", maxHybridQueryChildrenR73)
			}
			for i := range cur.FunctionScore.Functions {
				if err := walk(cur.FunctionScore.Functions[i].Filter, depth+1); err != nil {
					return err
				}
			}
		}
		if cur.Pinned != nil && cur.Pinned.Organic != nil {
			if err := walk(cur.Pinned.Organic, depth+1); err != nil {
				return err
			}
		}
		if cur.Nested != nil {
			if err := walk(&cur.Nested.Query, depth+1); err != nil {
				return err
			}
		}
		if cur.HasChild != nil {
			if err := walk(&cur.HasChild.Query, depth+1); err != nil {
				return err
			}
		}
		if cur.HasParent != nil {
			if err := walk(&cur.HasParent.Query, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(q, 1)
}

func validateESQLParamScalarR73(val any) error {
	if m, ok := val.(map[string]any); ok && len(m) == 1 {
		for _, mv := range m {
			val = mv
		}
	}
	switch v := val.(type) {
	case nil, string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return nil
	case json.Number:
		s := strings.TrimSpace(v.String())
		if s == "" {
			return fmt.Errorf("empty numeric parameter")
		}
		if f, err := strconvParseFloatStrictR73(s); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("invalid numeric parameter [%s]", s)
		}
		return nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("non-finite numeric parameter")
		}
		return nil
	case float32:
		f64 := float64(v)
		if math.IsNaN(f64) || math.IsInf(f64, 0) {
			return fmt.Errorf("non-finite numeric parameter")
		}
		return nil
	default:
		return fmt.Errorf("ES|QL parameter must be a scalar value, got [%T]", val)
	}
}

func strconvParseFloatStrictR73(s string) (float64, error) {
	var f float64
	if err := json.Unmarshal([]byte(s), &f); err != nil {
		return 0, err
	}
	return f, nil
}

func validateESQLParamsR73(params []any) error {
	for i, p := range params {
		if err := validateESQLParamScalarR73(p); err != nil {
			return fmt.Errorf("invalid ES|QL parameter at index [%d]: %w", i, err)
		}
	}
	return nil
}

func nextCryptoAsyncIDR73(prefix string) string {
	return prefix + randomCryptoTokenB64R67(24)
}

func maxKeepAliveTTLForServerR73(s *Server) time.Duration {
	maxKeepAlive := defaultMaxSearchKeepAliveTTLR73
	if s == nil {
		return maxKeepAlive
	}
	s.mu.RLock()
	if rawMax, ok := s.getClusterSettingStringLocked("search.max_keep_alive"); ok && strings.TrimSpace(rawMax) != "" {
		if parsedMax, err := parseESPositiveDuration(rawMax); err == nil && parsedMax > 0 {
			maxKeepAlive = parsedMax
		}
	}
	s.mu.RUnlock()
	return maxKeepAlive
}

func validateKeepAliveAgainstClusterLimitR73(s *Server, ttl time.Duration, rawKA, label string) error {
	if ttl <= 0 {
		return nil
	}
	maxKA := maxKeepAliveTTLForServerR73(s)
	if ttl > maxKA {
		return fmt.Errorf("keep alive for %s (%s) exceeds cluster [search.max_keep_alive] limit (%s)",
			label, rawKA, formatESDurationR61Admin(maxKA))
	}
	return nil
}

func checkPrincipalSessionQuotaLockedR73(caller string, isAdmin bool, activeForPrincipal int, kind string) (int, string, string) {
	if isAdmin || caller == "" {
		return 0, "", ""
	}
	if activeForPrincipal >= maxActiveSessionsPerPrincipalR73 {
		return http.StatusTooManyRequests, "es_rejected_execution_exception",
			fmt.Sprintf("principal [%s] exceeded maximum active %s contexts (%d)", caller, kind, maxActiveSessionsPerPrincipalR73)
	}
	return 0, "", ""
}

func validateMLResultsIndexNameR73(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "shared" {
		return nil
	}
	if len(trimmed) > maxMLResultsIndexNameSuffixLenR73 {
		return fmt.Errorf("invalid [results_index_name] length [%d] exceeds maximum [%d]", len(trimmed), maxMLResultsIndexNameSuffixLenR73)
	}
	if trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
		return fmt.Errorf("invalid [results_index_name] [%s]: must not contain path traversal segments", raw)
	}
	if strings.ContainsAny(trimmed, `\/,*?"<>| #`) {
		return fmt.Errorf("invalid [results_index_name] [%s]: contains disallowed characters", raw)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return fmt.Errorf("invalid [results_index_name]: contains control characters")
		}
	}
	if strings.HasPrefix(trimmed, ".") && !strings.HasPrefix(trimmed, ".ml-anomalies-") {
		return fmt.Errorf("invalid [results_index_name] [%s]: hidden index must start with [.ml-anomalies-]", raw)
	}
	if trimmed != strings.ToLower(trimmed) {
		return fmt.Errorf("invalid [results_index_name] [%s]: must be lowercase", raw)
	}
	if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "_") || strings.HasPrefix(trimmed, "+") {
		return fmt.Errorf("invalid [results_index_name] [%s]: must not start with '-', '_', or '+'", raw)
	}
	return nil
}

func (s *Server) effectiveFLSRulesForTargetsR73(r *http.Request, targets []string, rawTarget string) map[string]flsRuleR68 {
	if s == nil || r == nil || len(targets) == 0 {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.effectiveFLSRulesLockedR82(r, targets, rawTarget)
}

func (s *Server) effectiveFLSRulesLockedR82(r *http.Request, targets []string, rawTarget string) map[string]flsRuleR68 {
	if s == nil || r == nil || len(targets) == 0 {
		return nil
	}
	p := securityPrincipalFromRequestR67(r)
	if p == nil || p.isStaticAdmin {
		return nil
	}
	if s.principalIsSuperuserLockedR67(p) {
		return nil
	}
	roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(p)
	if isSuper || len(roleMaps) == 0 {
		return nil
	}
	rulesByIdx := s.resolveFLSRulesByTargetForRawLockedR71(roleMaps, targets, rawTarget)
	if len(rulesByIdx) == 0 {
		return nil
	}
	return rulesByIdx
}

func sanitizeESQLBoundScalarFallbackR73(val any) string {
	if val == nil {
		return "null"
	}
	return "null"
}
