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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerCovRBACR69(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_cov_rbac_r69", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPCovRBACR69(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func basicHdrCovRBACR69(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func TestRound69CovRBAC_AggSpecReferencedFieldsAndFLS(t *testing.T) {
	t.Parallel()
	fullSpec := esast.AggSpec{
		Terms:                  &esast.TermsAggSpec{Field: "f_terms"},
		CountedTerms:           &esast.TermsAggSpec{Field: "f_counted"},
		MultiTerms:             &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "f_mt1"}, {Field: "f_mt2"}}},
		RareTerms:              &esast.RareTermsAggSpec{Field: "f_rare"},
		SignificantTerms:       &esast.TermsAggSpec{Field: "f_sig_terms"},
		SignificantText:        &esast.TermsAggSpec{Field: "f_sig_text"},
		DateHistogram:          &esast.DateHistogramAggSpec{Field: "f_date_hist"},
		AutoDateHistogram:      &esast.AutoDateHistogramAggSpec{Field: "f_auto_date"},
		VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Field: "f_var_hist"},
		Histogram:              &esast.HistogramAggSpec{Field: "f_hist"},
		Range:                  &esast.RangeAggSpec{Field: "f_range"},
		DateRange:              &esast.RangeAggSpec{Field: "f_date_range"},
		IPRange:                &esast.RangeAggSpec{Field: "f_ip_range"},
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"c1": {Terms: &esast.TermsAggSpec{Field: "f_comp_terms"}}},
			},
		},
		Missing:                 &esast.ExistsQuery{Field: "f_missing"},
		Cardinality:             &esast.MetricAggSpec{Field: "f_card"},
		ValueCount:              &esast.MetricAggSpec{Field: "f_vc"},
		Avg:                     &esast.MetricAggSpec{Field: "f_avg"},
		WeightedAvg:             &esast.WeightedAvgAggSpec{Value: esast.WeightedAvgFieldSpec{Field: "f_wa_val"}, Weight: esast.WeightedAvgFieldSpec{Field: "f_wa_wt"}},
		Sum:                     &esast.MetricAggSpec{Field: "f_sum"},
		Min:                     &esast.MetricAggSpec{Field: "f_min"},
		Max:                     &esast.MetricAggSpec{Field: "f_max"},
		MedianAbsoluteDeviation: &esast.MetricAggSpec{Field: "f_mad"},
		Stats:                   &esast.MetricAggSpec{Field: "f_stats"},
		ExtendedStats:           &esast.MetricAggSpec{Field: "f_estats"},
		MatrixStats:             &esast.MatrixStatsAggSpec{Fields: []string{"f_mat1", "f_mat2"}},
		TTest:                   &esast.TTestAggSpec{A: esast.TTestSampleSpec{Field: "f_tt_a"}, B: esast.TTestSampleSpec{Field: "f_tt_b"}},
		StringStats:             &esast.MetricAggSpec{Field: "f_str_stats"},
		Boxplot:                 &esast.MetricAggSpec{Field: "f_boxplot"},
		Percentiles:             &esast.PercentilesAggSpec{Field: "f_pct"},
		PercentileRanks:         &esast.PercentileRanksAggSpec{Field: "f_pct_ranks"},
		TopMetrics:              &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "f_tm"}}},
		Rate:                    &esast.RateAggSpec{Field: "f_rate"},
		GeoBounds:               &esast.GeoBoundsAggSpec{Field: "f_gb"},
		GeoCentroid:             &esast.MetricAggSpec{Field: "f_gc"},
		CartesianBounds:         &esast.GeoBoundsAggSpec{Field: "f_cb"},
		CartesianCentroid:       &esast.MetricAggSpec{Field: "f_cc"},
		GeoDistance:             &esast.GeoDistanceAggSpec{Field: "f_gd"},
		GeohashGrid:             &esast.GeoGridAggSpec{Field: "f_ghg"},
		GeotileGrid:             &esast.GeoGridAggSpec{Field: "f_gtg"},
	}
	gotFields := aggSpecReferencedFieldsR69(fullSpec)
	if len(gotFields) != 44 {
		t.Fatalf("expected 44 referenced fields, got %d: %v", len(gotFields), gotFields)
	}

	// filterValueByFLSR69: map, []any (nested []any, map, scalar), []map[string]any, scalar default
	grants := []string{"pub", "obj.ok", "arr.ok", "nest.sub"}
	excepts := []string{"secret", "obj.secret"}

	if _, keep := filterValueByFLSR69("x", "secret", grants, excepts); keep {
		t.Fatalf("expected excepted field dropped")
	}
	if _, keep := filterValueByFLSR69("x", "other", grants, excepts); keep {
		t.Fatalf("expected ungranted scalar dropped")
	}
	if val, keep := filterValueByFLSR69("x", "pub", grants, excepts); !keep || val != "x" {
		t.Fatalf("expected granted scalar kept, got %v %v", val, keep)
	}
	if _, keep := filterValueByFLSR69(map[string]any{"secret": "1"}, "obj", grants, excepts); keep {
		t.Fatalf("expected empty filtered submap dropped")
	}
	if val, keep := filterValueByFLSR69(map[string]any{"ok": "1", "secret": "2"}, "obj", grants, excepts); !keep {
		t.Fatalf("expected partial submap kept, got %v", val)
	}
	arrInput := []any{
		map[string]any{"ok": "yes", "bad": "no"},
		[]any{"v1", "v2"},
		"scalar",
	}
	if val, keep := filterValueByFLSR69(arrInput, "arr", grants, excepts); !keep {
		t.Fatalf("expected []any kept when submap has allowed key, got %v", val)
	}
	if val, keep := filterValueByFLSR69([]any{[]any{"v1"}, "s"}, "pub", grants, excepts); !keep || len(val.([]any)) != 2 {
		t.Fatalf("expected []any under allowed field kept, got %v %v", val, keep)
	}
	if _, keep := filterValueByFLSR69([]any{"s"}, "denied", grants, excepts); keep {
		t.Fatalf("expected denied []any scalar dropped")
	}
	if _, keep := filterValueByFLSR69([]map[string]any{{"bad": "no"}}, "arr", grants, excepts); keep {
		t.Fatalf("expected empty []map[string]any dropped")
	}
	if val, keep := filterValueByFLSR69([]map[string]any{{"ok": "yes"}}, "arr", grants, excepts); !keep || len(val.([]any)) != 1 {
		t.Fatalf("expected non-empty []map[string]any kept, got %v", val)
	}

	// redactAggsWithSpecsR69 & zeroOutFLSDeniedAggNodeR69
	rules := map[string]flsRuleR68{
		"idx1": {hasGrant: true, grants: []string{"public", "group"}, excepts: []string{"secret"}},
	}
	aggSpecs := map[string]esast.AggSpec{
		"denied_terms": {Terms: &esast.TermsAggSpec{Field: "secret"}},
		"denied_map_buckets": {
			DateRange: &esast.RangeAggSpec{Field: "secret"},
		},
		"denied_metric": {Stats: &esast.MetricAggSpec{Field: "ungranted"}},
		"ok_slice_map": {
			Terms: &esast.TermsAggSpec{Field: "group"},
			Aggregations: map[string]esast.AggSpec{
				"sub_denied": {Avg: &esast.MetricAggSpec{Field: "secret"}},
			},
		},
		"ok_any_buckets": {
			Terms: &esast.TermsAggSpec{Field: "group"},
			Aggregations: map[string]esast.AggSpec{
				"sub_denied": {Min: &esast.MetricAggSpec{Field: "secret"}},
			},
		},
		"ok_map_buckets": {
			Filters: &esast.FiltersAggSpec{},
			Aggregations: map[string]esast.AggSpec{
				"sub_denied": {Max: &esast.MetricAggSpec{Field: "secret"}},
			},
		},
	}
	aggsOut := map[string]any{
		"denied_terms": map[string]any{
			"buckets":                     []any{map[string]any{"key": "a", "doc_count": 3}},
			"sum_other_doc_count":         5,
			"doc_count_error_upper_bound": 2,
		},
		"denied_map_buckets": map[string]any{
			"buckets": map[string]any{"b1": map[string]any{"doc_count": 1}},
		},
		"denied_metric": map[string]any{
			"value":           12.3,
			"min":             1.0,
			"max":             2.0,
			"avg":             1.5,
			"sum":             3.0,
			"count":           2,
			"values":          map[string]any{"50.0": 1.5},
			"top":             []any{"a"},
			"results":         []any{"r"},
			"value_as_string": "12.3",
			"min_as_string":   "1",
			"max_as_string":   "2",
			"avg_as_string":   "1.5",
			"sum_as_string":   "3",
			"bounds":          map[string]any{},
			"location":        map[string]any{},
		},
		"ok_slice_map": map[string]any{
			"buckets": []map[string]any{
				{"key": "g1", "sub_denied": map[string]any{"value": 99.0}},
			},
			"sub_denied": map[string]any{"value": 88.0},
		},
		"ok_any_buckets": map[string]any{
			"buckets": []any{
				map[string]any{"key": "g2", "sub_denied": map[string]any{"value": 42.0}},
			},
		},
		"ok_map_buckets": map[string]any{
			"buckets": map[string]any{
				"k1": map[string]any{"sub_denied": map[string]any{"value": 7.0}},
			},
		},
	}
	zeroOutFLSDeniedAggNodeR69(nil)
	redactAggsWithSpecsR69(aggsOut, aggSpecs, []string{"other_idx"}, rules)
	if len(aggsOut["denied_terms"].(map[string]any)["buckets"].([]any)) != 0 {
		t.Fatalf("expected denied_terms buckets cleared")
	}
	if len(aggsOut["denied_map_buckets"].(map[string]any)["buckets"].(map[string]any)) != 0 {
		t.Fatalf("expected denied_map_buckets cleared")
	}
	if aggsOut["denied_metric"].(map[string]any)["value"] != nil {
		t.Fatalf("expected denied_metric value nil")
	}
	if aggsOut["ok_slice_map"].(map[string]any)["buckets"].([]map[string]any)[0]["sub_denied"].(map[string]any)["value"] != nil {
		t.Fatalf("expected nested []map subagg redacted")
	}
	if aggsOut["ok_any_buckets"].(map[string]any)["buckets"].([]any)[0].(map[string]any)["sub_denied"].(map[string]any)["value"] != nil {
		t.Fatalf("expected nested []any subagg redacted")
	}
	if aggsOut["ok_map_buckets"].(map[string]any)["buckets"].(map[string]any)["k1"].(map[string]any)["sub_denied"].(map[string]any)["value"] != nil {
		t.Fatalf("expected nested map subagg redacted")
	}
	if aggFieldDeniedByFLSRulesR69("_id", []string{"idx1"}, rules) {
		t.Fatalf("expected _id metadata field not denied")
	}
}

func TestRound69CovRBAC_RoleAppPrivsAndSchemaUnmapped(t *testing.T) {
	t.Parallel()
	if roleCanManageAppPrivilegesR69(nil, []string{"app1"}) {
		t.Fatalf("expected false for nil role")
	}
	if roleCanManageAppPrivilegesR69(map[string]any{}, nil) {
		t.Fatalf("expected false for empty apps")
	}
	if roleCanManageAppPrivilegesR69(map[string]any{"global": map[string]any{}}, []string{"app1"}) {
		t.Fatalf("expected false when no application manage pats")
	}
	appRole := map[string]any{
		"global": map[string]any{
			"application": map[string]any{
				"manage": map[string]any{
					"applications": []any{"kibana-*", "svc-?"},
				},
			},
		},
	}
	if !roleCanManageAppPrivilegesR69(appRole, []string{"kibana-dev", "svc-1"}) {
		t.Fatalf("expected matching apps allowed")
	}
	if roleCanManageAppPrivilegesR69(appRole, []string{"kibana-dev", "other"}) {
		t.Fatalf("expected non-matching app denied")
	}

	// schemaHasFieldPathR69 & docMapIntroducesUnmappedFieldsR69 & docIntroducesUnmappedFieldsR69
	if schemaHasFieldPathR69(nil, "a") {
		t.Fatalf("expected false for nil schema")
	}
	scNoRaw := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{"known": {ESFieldPath: "known"}},
	}
	if !schemaHasFieldPathR69(scNoRaw, "known") || schemaHasFieldPathR69(scNoRaw, "missing") {
		t.Fatalf("unexpected schemaHasFieldPathR69 without RawMapping")
	}
	sc := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{"top": {ESFieldPath: "top"}},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"user": {
					Type: "object",
					Properties: map[string]esast.FieldProperty{
						"name": {Type: "keyword"},
					},
				},
			},
		},
	}
	if !schemaHasFieldPathR69(sc, "user.name") {
		t.Fatalf("expected user.name found in RawMapping")
	}
	if schemaHasFieldPathR69(sc, "user.name.sub") || schemaHasFieldPathR69(sc, "user.missing") || schemaHasFieldPathR69(sc, "absent.field") {
		t.Fatalf("expected missing nested paths false")
	}
	if docMapIntroducesUnmappedFieldsR69(sc, "", map[string]any{"_meta": 1, "top": "v", "user": map[string]any{"name": "alice"}}) {
		t.Fatalf("expected fully mapped doc false")
	}
	if !docMapIntroducesUnmappedFieldsR69(sc, "", map[string]any{"user": map[string]any{"extra": 1}}) {
		t.Fatalf("expected unmapped nested field true")
	}

	s, _ := newServerCovRBACR69(t)
	s.mu.Lock()
	s.indices["mapped_idx"] = sc
	s.mu.Unlock()
	if s.docIntroducesUnmappedFieldsR69("", []byte(`{"x":1}`)) || s.docIntroducesUnmappedFieldsR69("missing", []byte(`{"x":1}`)) {
		t.Fatalf("expected empty/missing idx false")
	}
	if s.docIntroducesUnmappedFieldsR69("mapped_idx", []byte(`{bad`)) {
		t.Fatalf("expected invalid json false")
	}
	if s.docIntroducesUnmappedFieldsR69("mapped_idx", []byte(`{"top":"ok"}`)) {
		t.Fatalf("expected mapped doc false")
	}
	if !s.docIntroducesUnmappedFieldsR69("mapped_idx", []byte(`{"new_field":"boom"}`)) {
		t.Fatalf("expected unmapped doc true")
	}
}

func TestRound69CovRBAC_DynamicRBACRoutesAndTargetsStatus(t *testing.T) {
	t.Parallel()
	s, h := newServerCovRBACR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovRBACR69("elastic", "adminpass")

	mustAdmin := func(method, path, body string) {
		st, _, raw := doHTTPCovRBACR69(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
	}
	mustAdmin(http.MethodPut, "/cov_idx_a", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPut, "/cov_idx_b", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"cov_idx_a","alias":"cov_al_a"}}]}`)
	mustAdmin(http.MethodPut, "/_index_template/cov_ds_tpl", `{"index_patterns":["cov_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	mustAdmin(http.MethodPut, "/_data_stream/cov_ds1", ``)

	s.mu.Lock()
	s.searchApplications["sa_cov"] = map[string]any{"indices": []any{"cov_idx_a"}}
	s.securityRoles["app_mgr"] = map[string]any{
		"global": map[string]any{"application": map[string]any{"manage": map[string]any{"applications": []any{"my_app*"}}}},
	}
	s.securityRoles["grant_ak"] = map[string]any{"cluster": []any{"grant_api_key"}}
	s.securityRoles["own_ak"] = map[string]any{"cluster": []any{"manage_own_api_key"}}
	s.securityRoles["read_sec"] = map[string]any{"cluster": []any{"read_security"}}
	s.securityRoles["ds_meta"] = map[string]any{"indices": []any{map[string]any{"names": []any{"cov_ds*"}, "privileges": []any{"view_index_metadata"}}}}
	s.securityRoles["ds_del"] = map[string]any{"indices": []any{map[string]any{"names": []any{"cov_ds*"}, "privileges": []any{"delete_index"}}}}
	s.securityRoles["ds_create"] = map[string]any{"indices": []any{map[string]any{"names": []any{"cov_ds*"}, "privileges": []any{"create_index"}}}}
	s.securityRoles["ilm_read"] = map[string]any{"cluster": []any{"read_ilm", "read_slm", "monitor_ml", "monitor_watcher", "read_ccr", "monitor_rollup", "monitor_transform", "read_connector_secrets"}}
	s.securityRoles["ilm_write"] = map[string]any{"cluster": []any{"manage_ilm", "manage_slm", "manage_ingest_pipelines", "manage_index_templates", "manage_ml", "manage_inference", "manage_watcher", "manage_ccr", "manage_fleet", "manage_fleet_secrets", "manage_rollup", "manage_autoscaling", "manage_enrich", "manage_transform", "manage_snapshot", "manage_security", "write_connector_secrets", "manage_query_rules", "post_behavioral_analytics_event", "manage_search_application"}}
	s.securityRoles["sa_reader"] = map[string]any{"indices": []any{map[string]any{"names": []any{"sa_cov", "cov_al_a"}, "privileges": []any{"read"}}}}
	s.securityRoles["plain_mon"] = map[string]any{"cluster": []any{"monitor"}}
	s.mu.Unlock()

	cases := []struct {
		method string
		path   string
		body   string
		p      *securityPrincipalR67
		want   bool
	}{
		// _security/privilege via URL and body + app_mgr
		{http.MethodGet, "/_security/privilege/my_app1", "", &securityPrincipalR67{username: "u1", roles: []string{"app_mgr"}}, true},
		{http.MethodPut, "/_security/privilege", `{"my_app1":{"actions":["read"]}}`, &securityPrincipalR67{username: "u1", roles: []string{"app_mgr"}}, true},
		{http.MethodPut, "/_security/privilege", `{"other_app":{"actions":["read"]}}`, &securityPrincipalR67{username: "u1", roles: []string{"app_mgr"}}, false},
		{http.MethodGet, "/_security/privilege/other_app", "", &securityPrincipalR67{username: "u1", roles: []string{"read_sec"}}, true},
		// api_key paths
		{http.MethodPost, "/_security/api_key/grant", `{}`, &securityPrincipalR67{username: "u1", roles: []string{"grant_ak"}}, true},
		{http.MethodPost, "/_security/api_key/grant", `{}`, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}, false},
		{http.MethodDelete, "/_security/api_key", `{}`, &securityPrincipalR67{username: "u1", roles: []string{"own_ak"}}, true},
		{http.MethodGet, "/_security/_query/api_key", ``, &securityPrincipalR67{username: "u1", roles: []string{"read_sec"}}, true},
		{http.MethodDelete, "/_security/api_key", ``, &securityPrincipalR67{username: "u1", roles: []string{"read_sec"}}, false},
		{http.MethodGet, "/_security/api_key", ``, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}, false},
		{http.MethodPost, "/_security/_query/api_key", `{}`, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}, false},
		// service token delete user
		{http.MethodDelete, "/_security/user/bob", ``, &securityPrincipalR67{username: "svc", roles: []string{"plain_mon"}, isServiceToken: true}, false},
		// _data_stream
		{http.MethodGet, "/_data_stream/cov_ds1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ds_meta"}}, true},
		{http.MethodDelete, "/_data_stream/cov_ds1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ds_meta"}}, false},
		{http.MethodDelete, "/_data_stream/cov_ds1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ds_del"}}, true},
		{http.MethodPut, "/_data_stream/cov_ds2", ``, &securityPrincipalR67{username: "u1", roles: []string{"ds_create"}}, true},
		{http.MethodPut, "/_data_stream/other_ds", ``, &securityPrincipalR67{username: "u1", roles: []string{"ds_create"}}, false},
		// _ilm, _slm, _ml, _inference, _watcher, _ccr, _rollup, _transform, _fleet, _connector, _enrich, _autoscaling, _snapshot, _license, _ssl, _dangling
		{http.MethodGet, "/_ilm/policy", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_ilm/policy/p1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, false},
		{http.MethodPut, "/_ilm/policy/p1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_slm/policy", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_slm/policy/s1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPut, "/_ingest/pipeline/p1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPut, "/_index_template/t1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_ml/anomaly_detectors", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_ml/anomaly_detectors/d1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_inference/m1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_inference/m1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_watcher/watch/w1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_watcher/watch/w1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_ccr/stats", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPost, "/_ccr/auto_follow/p1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_rollup/job/r1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_rollup/job/r1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_transform/tr1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_transform/tr1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_fleet/secrets/s1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, false},
		{http.MethodPost, "/_fleet/secrets/s1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_fleet/agent_policies", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_connector/_secret/s1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, true},
		{http.MethodPut, "/_connector/_secret/s1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPost, "/_connector/c1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_read"}}, false},
		{http.MethodPut, "/_query_rules/ruleset1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPost, "/_application/analytics/c1/event/click", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_application/analytics/c1", ``, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}, false},
		{http.MethodPut, "/_application/search_application/sa_cov", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPost, "/_application/search_application/sa_cov/_search", ``, &securityPrincipalR67{username: "u1", roles: []string{"sa_reader"}}, true},
		{http.MethodPost, "/_application/search_application/sa_other/_search", ``, &securityPrincipalR67{username: "u1", roles: []string{"sa_reader"}, authType: "api_key", apiKeyID: "ak1"}, false},
		{http.MethodPut, "/_autoscaling/policy/a1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPut, "/_enrich/policy/e1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPut, "/_snapshot/repo1", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPost, "/_license", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodGet, "/_ssl/certificates", ``, &securityPrincipalR67{username: "u1", roles: []string{"ilm_write"}}, true},
		{http.MethodPost, "/_dangling/u1", ``, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}, false},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if got := s.checkDynamicRBACR67(rec, req, tc.p); got != tc.want {
			t.Fatalf("%s %s roles=%v: expected %v, got %v (body=%s)", tc.method, tc.path, tc.p.roles, tc.want, got, rec.Body.String())
		}
	}

	// filterAuthorizedTargetsStatusR68 & callerAuthorizedForTargetLockedR69
	reqAnon := httptest.NewRequest(http.MethodGet, "/cov_idx_a/_search", nil)
	if _, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqAnon, "cov_idx_a", []string{"cov_idx_a"}, []string{"read"}); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 when auth configured and unauthenticated, got %d", st)
	}
	reqSA := reqAnon.WithContext(withSearchAppAuthorizedCtxR68(reqAnon.Context()))
	if tgts, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqSA, "cov_idx_a", []string{"cov_idx_a"}, []string{"read"}); st != 0 || len(tgts) != 1 {
		t.Fatalf("expected searchAppAuthorized bypass, got st=%d tgts=%v", st, tgts)
	}
	reqReader := reqAnon.WithContext(context.WithValue(reqAnon.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "u1", roles: []string{"sa_reader"}}))
	if tgts, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqReader, "cov_al_a", []string{"cov_idx_a"}, []string{"read"}); st != 0 || len(tgts) != 1 {
		t.Fatalf("expected alias authorized target allowed, got st=%d", st)
	}
	if _, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqReader, "cov_idx_b", []string{"cov_idx_b"}, []string{"read"}); st != http.StatusForbidden {
		t.Fatalf("expected explicit unauthorized target 403, got %d", st)
	}
	reqPlain := reqAnon.WithContext(context.WithValue(reqAnon.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "u1", roles: []string{"plain_mon"}}))
	if _, st, _, _ := s.filterAuthorizedTargetsStatusR68(reqPlain, "cov_*", []string{"cov_idx_a"}, []string{"read"}); st != http.StatusForbidden {
		t.Fatalf("expected wildcard with no index entry 403, got %d", st)
	}
}

func TestRound69CovRBAC_ReindexBranchesConflictsAndRemote(t *testing.T) {
	t.Parallel()
	s, h := newServerCovRBACR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpass"
	s.authMu.Unlock()
	adminHdr := basicHdrCovRBACR69("elastic", "adminpass")
	mustAdmin := func(method, path, body string) map[string]any {
		st, parsed, raw := doHTTPCovRBACR69(t, h, method, path, body, adminHdr)
		if st >= 400 {
			t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
		}
		return parsed
	}

	mustAdmin(http.MethodPut, "/rx_src1", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdmin(http.MethodPut, "/rx_src2", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdmin(http.MethodPut, "/rx_dst", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdmin(http.MethodPut, "/rx_dst_filtered", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdmin(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"rx_dst_filtered","alias":"rx_dst_al","filter":{"term":{"tag":"keep"}}}}]}`)
	mustAdmin(http.MethodPut, "/_ingest/pipeline/rx_pipe", `{"processors":[{"set":{"field":"piped","value":true}}]}`)
	mustAdmin(http.MethodPut, "/_ingest/pipeline/rx_drop", `{"processors":[{"drop":{"if":"ctx.tag == 'dropme'"}}]}`)
	mustAdmin(http.MethodPut, "/_ingest/pipeline/rx_reroute", `{"processors":[{"set":{"field":"_index","value":"rx_dst"}},{"set":{"field":"_id","value":"rerouted-1"}}]}`)

	mustAdmin(http.MethodPut, "/rx_src1/_doc/1?routing=r1", `{"tag":"keep","n":10,"msg":"a"}`)
	mustAdmin(http.MethodPut, "/rx_src1/_doc/2?routing=r2", `{"tag":"dropme","n":20,"msg":"b"}`)
	mustAdmin(http.MethodPut, "/rx_src2/_doc/3", `{"tag":"keep","n":5,"msg":"c"}`)
	mustAdmin(http.MethodPut, "/rx_dst/_doc/1", `{"tag":"old","n":1,"msg":"old"}`)
	mustAdmin(http.MethodPut, "/rx_dst_filtered/_doc/1", `{"tag":"other","n":1}`)
	mustAdmin(http.MethodPost, "/_refresh", "")

	// Validation & error branches
	badCases := []struct {
		method, path, body string
		wantStatus         int
	}{
		{http.MethodGet, "/_reindex", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_reindex", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":"rx_dst"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"conflicts":"bad"}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","op_type":"bad"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","version_type":"bad"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","routing":"invalid"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"max_docs":1,"slices":3}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"script":{"source":"int x = ;"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"script":{"id":"missing_script"}}`, http.StatusNotFound},
		{http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"BAD_NAME"}}`, http.StatusBadRequest},
	}
	for _, tc := range badCases {
		st, _, raw := doHTTPCovRBACR69(t, h, tc.method, tc.path, tc.body, adminHdr)
		if st != tc.wantStatus {
			t.Fatalf("%s %s body=%s: expected %d, got %d (%s)", tc.method, tc.path, tc.body, tc.wantStatus, st, raw)
		}
	}

	// Global sort across multiple source indices + max_docs + size + scroll_size + script noop/delete/reroute + pipeline
	res := mustAdmin(http.MethodPost, "/_reindex?max_docs=3&scroll_size=2", `{
		"source":{"index":["rx_src1","rx_src2"],"sort":[{"n":"desc"}],"_source":["tag","n"]},
		"dest":{"index":"rx_dst","pipeline":"rx_pipe","routing":"discard"},
		"script":{"source":"if (ctx._source.tag == 'dropme') { ctx.op = 'noop'; } else { ctx._source.n = ctx._source.n + 1; }"}
	}`)
	if int(res["noops"].(float64)) < 1 || int(res["created"].(float64)+res["updated"].(float64)) < 1 {
		t.Fatalf("unexpected reindex result: %v", res)
	}

	// Pipeline drop + reroute + slices=auto
	mustAdmin(http.MethodPost, "/_reindex?slices=auto", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","pipeline":"rx_drop"}}`)
	mustAdmin(http.MethodPost, "/_reindex", `{"source":{"index":"rx_src2","routing":["r1","r2"]},"dest":{"index":"rx_dst","pipeline":"rx_reroute","routing":"=custom"}}`)
	mustAdmin(http.MethodPost, "/_reindex", `{"source":{"index":"rx_src2"},"dest":{"index":"rx_dst","pipeline":"rx_reroute"}}`)

	// Script delete and ctx._id = "" auto-id + script ctx._index redirect
	mustAdmin(http.MethodPost, "/_reindex", `{
		"source":{"index":"rx_src1","query":{"term":{"_id":"1"}}},
		"dest":{"index":"rx_dst"},
		"script":{"source":"ctx.op = 'delete';"}
	}`)
	mustAdmin(http.MethodPost, "/_reindex", `{
		"source":{"index":"rx_src1","query":{"term":{"_id":"1"}}},
		"dest":{"index":"rx_dst"},
		"script":{"source":"ctx._id = ''; ctx._index = 'rx_dst';"}
	}`)

	// Conflict on op_type=create (abort -> 409, proceed -> 200)
	st, _, _ := doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src2"},"dest":{"index":"rx_dst","op_type":"create"}}`, adminHdr)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 conflict on create, got %d", st)
	}
	procRes := mustAdmin(http.MethodPost, "/_reindex?conflicts=proceed", `{"source":{"index":"rx_src2"},"dest":{"index":"rx_dst","op_type":"create"}}`)
	if int(procRes["version_conflicts"].(float64)) < 1 {
		t.Fatalf("expected version_conflicts >= 1, got %v", procRes)
	}

	// Alias filter conflict (abort and proceed)
	st, _, _ = doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1","query":{"term":{"_id":"2"}}},"dest":{"index":"rx_dst_al"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on dest alias filter mismatch, got %d", st)
	}
	mustAdmin(http.MethodPost, "/_reindex?conflicts=proceed", `{"source":{"index":"rx_src1","query":{"term":{"_id":"2"}}},"dest":{"index":"rx_dst_al"}}`)
	// Delete via alias filter conflict
	st, _, _ = doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1","query":{"term":{"_id":"1"}}},"dest":{"index":"rx_dst_al"},"script":{"source":"ctx.op='delete';"}}`, adminHdr)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on delete alias partition mismatch, got %d", st)
	}

	// External version_type conflict against existing and deleted tombstone
	mustAdmin(http.MethodPut, "/rx_dst/_doc/3?version=99&version_type=external", `{"tag":"v99"}`)
	st, _, _ = doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src2","query":{"term":{"_id":"3"}}},"dest":{"index":"rx_dst","version_type":"external"}}`, adminHdr)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on external version conflict, got %d", st)
	}
	mustAdmin(http.MethodPost, "/_reindex?conflicts=proceed", `{"source":{"index":"rx_src2","query":{"term":{"_id":"3"}}},"dest":{"index":"rx_dst","version_type":"external_gte"}}`)

	// Closed index & data stream dest without create
	mustAdmin(http.MethodPut, "/_index_template/rx_ds_tpl", `{"index_patterns":["rx_ds*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	mustAdmin(http.MethodPut, "/_data_stream/rx_ds", ``)
	st, _, _ = doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_ds"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex to data_stream without op_type=create, got %d", st)
	}
	mustAdmin(http.MethodPost, "/rx_dst/_close", ``)
	st, _, _ = doHTTPCovRBACR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex to closed dest, got %d", st)
	}
	mustAdmin(http.MethodPost, "/rx_dst/_open", ``)

	// Remote reindex via mock HTTP remote server
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/_search") && !strings.Contains(r.URL.Path, "scroll"):
			_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"total":{"value":1},"hits":[{"_index":"rem_idx","_id":"rem1","_version":1,"_source":{"tag":"rem","n":42}}]}}`))
		case strings.Contains(r.URL.Path, "/_search/scroll"):
			if r.Method == http.MethodDelete {
				_, _ = w.Write([]byte(`{"succeeded":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"_scroll_id":"sc1","hits":{"hits":[]}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer remoteSrv.Close()
	s.SetRemoteReindexWhitelistForTest(strings.TrimPrefix(remoteSrv.URL, "http://"))
	s.SetRemoteReindexAllowPrivateIPs(true)
	t.Cleanup(func() { s.SetRemoteReindexAllowPrivateIPs(false) })
	remRes := mustAdmin(http.MethodPost, "/_reindex", `{"source":{"remote":{"host":"`+remoteSrv.URL+`"},"index":"rem_idx"},"dest":{"index":"rx_dst"}}`)
	if int(remRes["created"].(float64)+remRes["updated"].(float64)) != 1 {
		t.Fatalf("expected remote reindex to copy 1 doc, got %v", remRes)
	}
}
