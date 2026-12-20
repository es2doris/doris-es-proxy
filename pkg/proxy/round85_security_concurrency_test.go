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
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound85_Security_AggScriptsAndIntervalsFLS(t *testing.T) {
	t.Parallel()

	// P0-1: aggSpecHasDirectDocScriptR77 covers multi_terms, composite.sources, range,
	// date_range, auto_date_histogram, variable_width_histogram, diversified_sampler, rate.
	cases := []struct {
		name string
		spec esast.AggSpec
	}{
		{"multi_terms", esast.AggSpec{MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Script: map[string]any{"source": "doc['secret'].value"}}}}}},
		{"composite", esast.AggSpec{Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"s": {Terms: &esast.TermsAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}}}}}},
		{"range", esast.AggSpec{Range: &esast.RangeAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
		{"date_range", esast.AggSpec{DateRange: &esast.RangeAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
		{"auto_date_histogram", esast.AggSpec{AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
		{"variable_width_histogram", esast.AggSpec{VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
		{"diversified_sampler", esast.AggSpec{DiversifiedSampler: &esast.SamplerAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
		{"rate", esast.AggSpec{Rate: &esast.RateAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}}},
	}
	for _, tc := range cases {
		if !aggSpecHasDirectDocScriptR77(tc.spec) {
			t.Fatalf("expected aggSpecHasDirectDocScriptR77=true for %s", tc.name)
		}
		aggsOut := map[string]any{
			tc.name: map[string]any{"buckets": []any{map[string]any{"key": "leaked"}}, "value": 42.0},
		}
		redactAggsWithSpecsR69(aggsOut, map[string]esast.AggSpec{tc.name: tc.spec}, []string{"idx"}, map[string]flsRuleR68{
			"idx": {hasGrant: true, grants: []string{"public"}},
		})
		node := aggsOut[tc.name].(map[string]any)
		if node["value"] != nil {
			t.Fatalf("expected value nil/redacted for scripted agg %s under FLS, got %#v", tc.name, node)
		}
		if buckets, okB := node["buckets"].([]any); okB && len(buckets) != 0 {
			t.Fatalf("expected buckets emptied for scripted agg %s under FLS, got %#v", tc.name, node)
		}
	}

	// P0-2: intervals filter scripts are unconditionally denied when FLS is active.
	activeFLS := flsRuleR68{hasGrant: true, grants: []string{"public"}}
	ir := &esast.IntervalsRule{
		Match: &esast.IntervalsMatch{
			Query: "hello",
			Filter: &esast.IntervalsFilter{
				Script: &esast.ScriptSpec{Source: "doc.get('secret').value == 'x'"},
			},
		},
	}
	if flsRuleAllowsIntervalsRuleR84(ir, activeFLS) {
		t.Fatal("expected intervals filter script denied under active FLS")
	}
	if flsAllowsScriptSourceR84("doc['secret'].value", activeFLS) {
		t.Fatal("expected flsAllowsScriptSourceR84=false under active FLS")
	}
	if !flsRuleAllowsIntervalsRuleR84(ir, flsRuleR68{}) {
		t.Fatal("expected intervals filter script allowed when FLS is inactive")
	}
}

func TestRound85_Security_APIKeyRestrictedIndicesAndIntersection(t *testing.T) {
	t.Parallel()
	srv, _, _ := setupR82SecServer(t)
	srv.mu.Lock()
	srv.indices["app-1"] = &schema.IndexSchema{IndexName: "app-1", DorisTable: "app_1"}
	srv.indices[".security-7"] = &schema.IndexSchema{IndexName: ".security-7", DorisTable: "sec_7"}
	srv.mu.Unlock()

	ownerRoles := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []string{"*"},
					"privileges":               []string{"read"},
					"allow_restricted_indices": false,
					"field_security":           map[string]any{"grant": []string{"public"}},
				},
			},
		},
	}
	reqDescs := map[string]any{
		"child": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []string{"*"},
					"privileges":               []string{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	srv.mu.RLock()
	exceeds := srv.roleDescriptorsExceedRoleMapsLockedR69(reqDescs, ownerRoles)
	narrowed := srv.intersectRoleDescriptorMapWithMapsLockedR85(reqDescs, ownerRoles)
	srv.mu.RUnlock()
	if !exceeds {
		t.Fatal("expected allow_restricted_indices:true request to exceed owner with allow_restricted_indices:false")
	}
	childMap, ok := narrowed["child"].(map[string]any)
	if !ok {
		t.Fatalf("expected child descriptor key preserved, got %#v", narrowed)
	}
	idxEntries := childMap["indices"].([]any)
	ent := idxEntries[0].(map[string]any)
	if ar, hasAR := ent["allow_restricted_indices"].(bool); !hasAR || ar {
		t.Fatalf("expected allow_restricted_indices=false preserved, got %#v", ent)
	}
	if ent["field_security"] == nil {
		t.Fatalf("expected owner field_security preserved in intersection, got %#v", ent)
	}
}

func TestRound85_Security_TasksCommaRBACHealthReportAndStoreCaps(t *testing.T) {
	t.Parallel()
	srv, h, adm := setupR82SecServer(t)
	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, adm)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}
	mustOK(http.MethodPut, "/idx-a", `{"mappings":{"properties":{"host":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/idx-b", `{"mappings":{"properties":{"secret_b":{"type":"keyword"}}}}`)
	mustOK(http.MethodPut, "/_security/role/reader_a", `{"indices":[{"names":["idx-a"],"privileges":["read","manage"]}]}`)
	mustOK(http.MethodPut, "/_security/user/alice", `{"password":"AlicePass1!","roles":["reader_a"]}`)
	mustOK(http.MethodPut, "/_security/user/bob", `{"password":"BobPass1!","roles":["reader_a"]}`)
	aliceAuth := basicHdrR81("alice", "AlicePass1!")

	srv.mu.Lock()
	srv.ccrFollowers["idx-a"] = map[string]any{"follower_index": "idx-a", "status": "active"}
	srv.ccrFollowers["idx-b"] = map[string]any{"follower_index": "idx-b", "status": "active"}
	srv.mu.Unlock()

	reg := srv.getTaskRegistry()
	reg.mu.Lock()
	reg.tasks["node:1"] = &taskEntry{id: 1, action: "a", description: "alice task", ownerUsername: "alice", completed: true, response: map[string]any{"ok": true}}
	reg.tasks["node:2"] = &taskEntry{id: 2, action: "b", description: "bob task", ownerUsername: "bob", completed: true, response: map[string]any{"secret": "bob-only"}}
	reg.mu.Unlock()

	aliceReq := httptest.NewRequest(http.MethodPost, "/.tasks/_search", nil)
	aliceReq = aliceReq.WithContext(reqWithSecurityPrincipalR72(aliceReq.Context(), &securityPrincipalR67{username: "alice", roles: []string{"reader_a"}}))
	hits := srv.synthesizeTasksIndexHitsR62Search(aliceReq)
	if len(hits) != 1 || hits[0].ID != "node:1" {
		t.Fatalf("expected alice to see only own task, got %+v", hits)
	}

	// P1-2: comma-split RBAC denies idx-a,idx-b when caller only has idx-a.
	srv.mu.RLock()
	rm := []map[string]any{srv.securityRoles["reader_a"]}
	allowBoth := srv.roleMapsAllowAllCommaTargetsLockedR85(rm, "idx-a,idx-b", []string{"manage"})
	allowOne := srv.roleMapsAllowAllCommaTargetsLockedR85(rm, "idx-a,-excluded", []string{"manage"})
	allowNone := srv.roleMapsAllowAllCommaTargetsLockedR85(rm, "-only-excluded", []string{"manage"})
	srv.mu.RUnlock()
	if allowBoth {
		t.Fatal("expected comma target idx-a,idx-b denied")
	}
	if !allowOne {
		t.Fatal("expected comma target idx-a,-excluded allowed")
	}
	if allowNone {
		t.Fatal("expected exclusion-only target denied")
	}

	// P2-1: GET /_health_report requires cluster monitor/manage.
	if st, _, body := doR81SecReq(t, h, http.MethodGet, "/_health_report", "", aliceAuth); st != http.StatusForbidden {
		t.Fatalf("expected 403 for index-only user on GET /_health_report, got %d %s", st, body)
	}

	// P1-4: applyIngestGsubReplacement iterative zero-width + byte cap.
	reZero := regexp.MustCompile(`^|$`)
	out, err := applyIngestGsubReplacement(reZero, "abc", "|")
	if err != nil || out != "|abc|" {
		t.Fatalf("expected |abc|, got %q err=%v", out, err)
	}
	reA := regexp.MustCompile(`a`)
	if _, err := applyIngestGsubReplacement(reA, strings.Repeat("a", 5000), strings.Repeat("x", 1000)); err == nil {
		t.Fatal("expected byte cap error on oversized gsub output")
	}

	// P2-3: EQL validateEQLQueryColumnsRound63 omits unauthorized index fields.
	eqlAst := &eqlQueryAST{single: eqlStageSpec{category: "any", where: &eqlFieldExpr{name: "secret_b"}}}
	if err := validateEQLQueryColumnsRound63(srv, context.Background(), aliceReq, "idx-b", `any where secret_b == "x"`, eqlAst, nil); err != nil {
		t.Fatalf("expected nil (no field oracle) for unauthorized target, got %v", err)
	}

	// P2-4: populateMissingTokenCountValuesFromBackendR63 skips FLS-denied token_count fields.
	docMap := map[string]any{}
	tcSc := &schema.IndexSchema{
		IndexName:       "idx-a",
		DorisTable:      "idx_a",
		SyntheticSource: true,
		Fields: map[string]schema.FieldBinding{
			"secret_tc": {ESType: "token_count", ColumnName: "col_secret_tc"},
		},
	}
	srv.populateMissingTokenCountValuesFromBackendR63(tcSc, "1", docMap, "idx-a", []string{"idx-a"}, map[string]flsRuleR68{
		"idx-a": {hasGrant: true, grants: []string{"public"}},
	})
	if _, leaked := docMap["__shredded_fields"]; leaked {
		t.Fatalf("expected FLS-denied token_count skipped, got %#v", docMap)
	}

	// P2-5: PUT /_rollup/job/{id} denies before creating job or inspecting target schema.
	if stRollup, _, body := doR81SecReq(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"idx-b","rollup_index":"idx-a","cron":"0 * * * * ?","page_size":100,"groups":{"terms":{"fields":["secret_b"]}}}`, aliceAuth); stRollup != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized rollup source, got %d %s", stRollup, body)
	}
	srv.mu.RLock()
	_, created := srv.rollupJobs["rj1"]
	srv.mu.RUnlock()
	if created {
		t.Fatal("expected rollup job not created on RBAC denial")
	}

	// P2-6: Admin store caps reject new entries beyond maxAdminStoreEntriesR67.
	srv.mu.Lock()
	srv.logstashPipelines = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.autoscalingPolicies = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.queryRulesets = make(map[string][]map[string]any, maxAdminStoreEntriesR67)
	srv.migrationSystemFeatures = make(map[string]bool, maxAdminStoreEntriesR67)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("e_%d", i)
		srv.logstashPipelines[k] = map[string]any{}
		srv.autoscalingPolicies[k] = map[string]any{}
		srv.queryRulesets[k] = []map[string]any{}
		srv.migrationSystemFeatures[k] = true
	}
	srv.mu.Unlock()

	if code, _, body := doR81SecReq(t, h, http.MethodPut, "/_logstash/pipeline/overflow_r85", `{"pipeline":"input {}"}`, adm); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on logstashPipelines cap, got %d %s", code, body)
	}
	if code, _, body := doR81SecReq(t, h, http.MethodPut, "/_autoscaling/policy/overflow_r85", `{"roles":["data"]}`, adm); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on autoscalingPolicies cap, got %d %s", code, body)
	}
	if code, _, body := doR81SecReq(t, h, http.MethodPut, "/_query_rules/overflow_r85/_rule/r1", `{"type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["x"]}],"actions":{"ids":["1"]}}`, adm); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on queryRulesets cap, got %d %s", code, body)
	}
	if code, _, body := doR81SecReq(t, h, http.MethodPost, "/_migration/system_features", `{"feature_name":"overflow_r85"}`, adm); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on migrationSystemFeatures cap, got %d %s", code, body)
	}
}
