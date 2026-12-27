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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound94_Security_TermsEnumRestrictedIndexAndFLS(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAllowTestFixtureAuth(true)

	do := func(user, pass, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Bootstrap admin + limited reader role with FLS grant ["pub"].
	if rec := do("", "", http.MethodPut, "/_security/user/admin", `{"password":"admin-pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "admin-pw", http.MethodPut, "/_security/role/pub_reader", `{"indices":[{"names":["public_idx"],"privileges":["read"],"field_security":{"grant":["pub"]}}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create pub_reader role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "admin-pw", http.MethodPut, "/_security/user/reader", `{"password":"reader-pw","roles":["pub_reader"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create reader user failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", "admin-pw", http.MethodPut, "/public_idx/_doc/1?refresh=true", `{"pub":"ok-val","secret":"top-secret"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed public_idx failed: %d %s", rec.Code, rec.Body.String())
	}

	// _terms_enum on restricted .security index must never disclose terms or existence for non-superuser.
	if rec := do("reader", "reader-pw", http.MethodPost, "/.security-7/_terms_enum", `{"field":"username","string":"a"}`); rec.Code == http.StatusForbidden {
		// Denied explicitly — OK.
	} else if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), `"terms":[]`) && strings.Contains(rec.Body.String(), `"total":0`) {
		// Zero-oracle empty response — OK.
	} else {
		t.Fatalf("expected 403 or zero-oracle empty response for .security-7/_terms_enum, got %d %s", rec.Code, rec.Body.String())
	}
	// _terms_enum on disallowed FLS field must be denied or return no secret terms.
	if rec := do("reader", "reader-pw", http.MethodPost, "/public_idx/_terms_enum", `{"field":"secret","string":"t"}`); rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "top-secret") {
		t.Fatalf("FLS leak via _terms_enum on secret field: %s", rec.Body.String())
	}
	// Allowed FLS field works.
	if rec := do("reader", "reader-pw", http.MethodPost, "/public_idx/_terms_enum", `{"field":"pub","string":"o"}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ok-val") {
		t.Fatalf("expected allowed _terms_enum on pub, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound94_Security_FLSAggNeutralizationClearsScriptsAndMissing(t *testing.T) {
	t.Parallel()
	termsSpec := neutralizeAggSpecForFLSR77(esast.AggSpec{
		Terms: &esast.TermsAggSpec{
			Field:   "secret",
			Missing: "leaked",
			Script:  &esast.ScriptSpec{Source: "doc['secret'].value"},
		},
	})
	if termsSpec.Terms.Script != nil || termsSpec.Terms.Missing != nil {
		t.Fatalf("expected script and missing cleared on neutralized terms agg, got %+v", termsSpec.Terms)
	}
	autoDateSpec := neutralizeAggSpecForFLSR77(esast.AggSpec{
		AutoDateHistogram: &esast.AutoDateHistogramAggSpec{
			Field:   "secret_ts",
			Missing: "2024-01-01",
		},
	})
	if autoDateSpec.AutoDateHistogram.Missing != nil {
		t.Fatalf("expected missing cleared on neutralized auto_date_histogram agg, got %+v", autoDateSpec.AutoDateHistogram)
	}
	rangeSpec := neutralizeAggSpecForFLSR77(esast.AggSpec{
		Range: &esast.RangeAggSpec{
			Field:   "secret_num",
			Missing: 0,
			Script:  &esast.ScriptSpec{Source: "doc['secret_num'].value"},
		},
	})
	if rangeSpec.Range.Script != nil || rangeSpec.Range.Missing != nil {
		t.Fatalf("expected script and missing cleared on neutralized range agg, got %+v", rangeSpec.Range)
	}
}

func TestRound94_Security_WatcherNormalizationAndWildcardAndAlias403(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAllowTestFixtureAuth(true)

	do := func(user, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, "pw")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := do("", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/role/only_a", `{"cluster":["monitor"],"indices":[{"names":["idx_a"],"privileges":["read"]}]}`); rec.Code != http.StatusOK {
		t.Fatalf("create only_a role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/user/limited", `{"password":"pw","roles":["only_a"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create limited user failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/idx_a/_doc/1?refresh=true", `{"k":"a"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed idx_a failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/idx_b/_doc/1?refresh=true", `{"k":"b"}`); rec.Code != http.StatusCreated {
		t.Fatalf("seed idx_b failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/idx_b/_alias/alias_secret", `{}`); rec.Code != http.StatusOK {
		t.Fatalf("alias failed: %d %s", rec.Code, rec.Body.String())
	}

	// Alias 403 on _explain must not leak backing index name idx_b.
	if rec := do("limited", http.MethodGet, "/alias_secret/_explain/1", `{"query":{"match_all":{}}}`); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "idx_b") {
		t.Fatalf("expected 403 without idx_b leak on alias _explain, got %d %s", rec.Code, rec.Body.String())
	}
	// _xpack/watcher writes should require manage_watcher/manage privilege (403 for monitor-only limited user).
	if rec := do("limited", http.MethodPut, "/_xpack/watcher/watch/w1", `{"trigger":{"schedule":{"interval":"1m"}}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for PUT /_xpack/watcher/watch/w1, got %d %s", rec.Code, rec.Body.String())
	}
	// Wildcard search must return only idx_a results, never idx_b.
	rec := do("limited", http.MethodPost, "/idx_*/_search", `{"query":{"match_all":{}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("wildcard search failed: %d %s", rec.Code, rec.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal wildcard search: %v", err)
	}
	if strings.Contains(rec.Body.String(), `"idx_b"`) {
		t.Fatalf("wildcard search leaked idx_b: %s", rec.Body.String())
	}
}

func TestRound94_Security_CrossClusterAPIKeyOwnershipAndRESTReject(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetAllowTestFixtureAuth(true)

	do := func(user, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if user != "" {
			req.SetBasicAuth(user, "pw")
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := do("", http.MethodPut, "/_security/user/admin", `{"password":"pw","roles":["superuser"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/role/monitor_only", `{"cluster":["monitor"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create monitor_only role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/user/mon_u", `{"password":"pw","roles":["monitor_only"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create mon_u failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/role/sec_only", `{"cluster":["manage_security"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create sec_only role failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("admin", http.MethodPut, "/_security/user/sec_only_u", `{"password":"pw","roles":["sec_only"]}`); rec.Code != http.StatusOK {
		t.Fatalf("create sec_only_u failed: %d %s", rec.Code, rec.Body.String())
	}

	// (a) Non-manage_security caller must get 403 creating a cross_cluster API key.
	if rec := do("mon_u", http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"deny1","access":{"search":[{"names":["*"]}]}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-manage_security CC api_key create, got %d %s", rec.Code, rec.Body.String())
	}

	// Admin creates a valid CC key.
	recCC := do("admin", http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc_admin","access":{"search":[{"names":["pub"]}]}}`)
	if recCC.Code != http.StatusOK {
		t.Fatalf("admin CC api_key create failed: %d %s", recCC.Code, recCC.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(recCC.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal CC api_key response: %v", err)
	}
	ccID, _ := parsed["id"].(string)
	encoded, _ := parsed["encoded"].(string)
	if ccID == "" || encoded == "" {
		t.Fatalf("missing CC api_key id/encoded: %s", recCC.Body.String())
	}

	// (b) Non-superuser manage_security caller must get uniform 404 updating another user's CC API key (no 403/404 oracle).
	if rec := do("sec_only_u", http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"access":{"search":[{"names":["*"]}]}}`); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-owner CC api_key update, got %d %s", rec.Code, rec.Body.String())
	}

	// (c) Authenticating to a REST endpoint with a cross_cluster API key must return 401.
	reqAuth := httptest.NewRequest(http.MethodGet, "/_security/_authenticate", nil)
	reqAuth.Header.Set("Authorization", "ApiKey "+encoded)
	recAuth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 authenticating REST endpoint with cross_cluster API key, got %d %s", recAuth.Code, recAuth.Body.String())
	}
}
