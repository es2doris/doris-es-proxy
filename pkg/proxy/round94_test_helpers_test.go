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
	"net/netip"
	"net/url"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func buildQueryCacheKeyWithAuthAndParams(
	targets []string,
	req *esast.SearchRequest,
	authScope string,
	securityEpoch uint64,
	urlParams url.Values,
) (string, bool) {
	if req == nil || req.PIT != nil {
		return "", false
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return "", false
	}
	var afSuffix string
	checkBytes := reqBytes
	if req.AliasFilter != nil {
		afBytes, err := json.Marshal(req.AliasFilter)
		if err != nil {
			return "", false
		}
		afSuffix = "\x00af:" + string(afBytes)
		checkBytes = append(append([]byte(nil), reqBytes...), afBytes...)
	}
	if containsNowDateMath(req, checkBytes) {
		return "", false
	}
	var rtSuffix string
	if strings.TrimSpace(req.Routing) != "" {
		rtSuffix = "\x00rt:" + strings.TrimSpace(req.Routing)
	}
	var authSuffix string
	if authScope != "" {
		authSuffix = "\x00auth:" + authScope
	}
	var epochSuffix string
	if securityEpoch > 0 {
		epochSuffix = fmt.Sprintf("\x00se:%d", securityEpoch)
	}
	var qpSuffix string
	if qp := formatResponseShapingQueryParamsForCacheR67(urlParams); qp != "" {
		qpSuffix = "\x00qp:" + qp
	}
	return strings.Join(targets, ",") + "\x00" + string(reqBytes) + afSuffix + rtSuffix + authSuffix + epochSuffix + qpSuffix, true
}

func (s *Server) setRemoteReindexLookupNetIPForTestRound62(fn func(ctx context.Context, network, host string) ([]netip.Addr, error)) {
	if s == nil {
		return
	}
	cfg := s.getOrCreateRemoteReindexSecurityConfigRound62()
	cfg.mu.Lock()
	cfg.lookupNetIP = fn
	cfg.mu.Unlock()
}
