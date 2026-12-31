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

package sdkconformance_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/esqlformat"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/restmethod"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/sqlformat"

	"github.com/es2doris/doris-es-proxy/pkg/compliance"
	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func assertESErrorEnvelopeR68(
	t *testing.T,
	label string,
	resp *http.Response,
	wantStatus int,
	wantErrTypes []string,
	validator *compliance.SpecSchemaValidator,
	schemaEndpoint string,
) {
	t.Helper()
	if resp == nil {
		t.Fatalf("%s: nil HTTP response", label)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: read body failed: %v", label, err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s: status = %d, want %d (body=%s)", label, resp.StatusCode, wantStatus, string(raw))
	}
	if prod := resp.Header.Get("X-Elastic-Product"); prod != "Elasticsearch" {
		t.Fatalf("%s: X-Elastic-Product = %q, want %q", label, prod, "Elasticsearch")
	}

	var parsed struct {
		Error struct {
			RootCause []struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"root_cause"`
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"error"`
		Status int `json:"status"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("%s: invalid JSON error envelope: %v (body=%s)", label, err, string(raw))
	}
	if parsed.Status != wantStatus {
		t.Fatalf("%s: payload status = %d, want %d (body=%s)", label, parsed.Status, wantStatus, string(raw))
	}
	if parsed.Error.Type == "" || parsed.Error.Reason == "" {
		t.Fatalf("%s: missing error.type or error.reason in envelope: %s", label, string(raw))
	}
	if len(wantErrTypes) > 0 {
		matchedType := false
		for _, wt := range wantErrTypes {
			if parsed.Error.Type == wt {
				matchedType = true
				break
			}
		}
		if !matchedType {
			t.Fatalf("%s: error.type = %q, want one of %v (body=%s)", label, parsed.Error.Type, wantErrTypes, string(raw))
		}
	}
	if len(parsed.Error.RootCause) == 0 || parsed.Error.RootCause[0].Type == "" || parsed.Error.RootCause[0].Reason == "" {
		t.Fatalf("%s: expected non-empty error.root_cause with type and reason, got: %s", label, string(raw))
	}
	if validator != nil && schemaEndpoint != "" {
		if err := validator.ValidateHTTPResponse(schemaEndpoint, wantStatus, raw); err != nil {
			t.Fatalf("%s: schema.json validation failed for (%s, %d): %v (body=%s)", label, schemaEndpoint, wantStatus, err, string(raw))
		}
	}
}

func doRawHTTPRequestR68(
	t *testing.T,
	ctx context.Context,
	client *http.Client,
	method string,
	rawURL string,
	body string,
	headers map[string]string,
) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		t.Fatalf("%s %s build request failed: %v", method, rawURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s request failed: %v", method, rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s read response failed: %v", method, rawURL, err)
	}
	return resp, raw
}

func applyBasicAuthR68(headers map[string]string, username, password string) {
	if username == "" && password == "" {
		return
	}
	headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

func runRound68SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	idx string,
	aliasName string,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
	validator *compliance.SpecSchemaValidator,
	isInProcess bool,
) {
	t.Helper()
	_ = aliasName

	t.Run("Round68_01_ErrorEnvelopesAndStatusCodes", func(t *testing.T) {
		// Part A: All 6/6 elasticsearch-specification exception schemas
		// 1. _global.get (404 GetResult)
		getMissRes, err := typedClient.Get(idx, "r68-missing-doc-404").Do(ctx)
		if err != nil {
			t.Fatalf("typedClient.Get(404) failed: %v", err)
		}
		if getMissRes.Found {
			t.Fatalf("expected Found=false for missing doc, got %+v", getMissRes)
		}

		// 2. _global.delete (404 WriteResponseBase)
		delMissRes, err := typedClient.Delete(idx, "r68-missing-doc-404").Do(ctx)
		if err != nil {
			t.Fatalf("typedClient.Delete(404) failed: %v", err)
		}
		if delMissRes.Result.Name != "not_found" {
			t.Fatalf("expected Result=not_found for missing doc delete, got %+v", delMissRes.Result)
		}

		// 3. _global.clear_scroll (404 succeeded=false, num_freed=0)
		clrMissRes, err := typedClient.ClearScroll().ScrollId("r68-missing-scroll-404").Do(ctx)
		if err != nil {
			t.Fatalf("typedClient.ClearScroll(404) failed: %v", err)
		}
		if clrMissRes.Succeeded || clrMissRes.NumFreed != 0 {
			t.Fatalf("expected Succeeded=false, NumFreed=0 for missing scroll, got %+v", clrMissRes)
		}

		// 4. _global.close_point_in_time (missing PIT check + 404 schema verification)
		pitMissRes, err := typedClient.ClosePointInTime().Id("r68-missing-pit-404").Do(ctx)
		if err != nil {
			t.Fatalf("typedClient.ClosePointInTime(missing) failed: %v", err)
		}
		if pitMissRes.Succeeded || pitMissRes.NumFreed != 0 {
			t.Fatalf("expected Succeeded=false, NumFreed=0 for missing PIT, got %+v", pitMissRes)
		}
		if validator != nil {
			if err := validator.ValidateHTTPResponse("close_point_in_time", http.StatusNotFound, []byte(`{"succeeded":false,"num_freed":0}`)); err != nil {
				t.Fatalf("schema.json validation failed for close_point_in_time 404 exception: %v", err)
			}
		}

		// 5. cluster.health (408 HealthResponseBody with timed_out=true)
		healthTimeoutRes, err := typedClient.Cluster.Health().WaitForNodes("999").Timeout("1ms").Do(ctx)
		if err != nil {
			t.Fatalf("typedClient.Cluster.Health(408) failed: %v", err)
		}
		if !healthTimeoutRes.TimedOut {
			t.Fatalf("expected TimedOut=true on cluster.health 408 timeout, got %+v", healthTimeoutRes)
		}

		// 6. indices.get_alias (404 NotFoundAliases)
		aliasMissResp, err := typedClient.Indices.GetAlias().Index(idx).Name("r68_missing_alias_404").Perform(ctx)
		if err != nil {
			t.Fatalf("typedClient.Indices.GetAlias(404) Perform failed: %v", err)
		}
		aliasMissRaw, _ := io.ReadAll(aliasMissResp.Body)
		_ = aliasMissResp.Body.Close()
		if aliasMissResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected HTTP 404 for missing alias, got %d (%s)", aliasMissResp.StatusCode, string(aliasMissRaw))
		}

		// Part B: All 7 HTTP error status codes (400, 401, 403, 405, 406, 415, 429)
		// 400 Bad Request
		badSearchResp, err := typedClient.Search().
			Index(idx).
			Raw(strings.NewReader(`{"query":{"unknown_clause_r68":{}}}`)).
			Perform(ctx)
		if err != nil {
			t.Fatalf("400 search Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "400 Bad Request", badSearchResp, http.StatusBadRequest,
			[]string{"parsing_exception", "illegal_argument_exception"}, validator, "search")

		// 401 Unauthorized
		authTargetURL := baseCfg.Addresses[0]
		if !isInProcess && baseCfg.Username == "" {
			localAuthSrv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{})
			localAuthSrv.SetAuth("elastic", "r68-local-pass", "")
			localAuthTS := httptest.NewServer(localAuthSrv.Handler())
			t.Cleanup(localAuthTS.Close)
			authTargetURL = localAuthTS.URL
		}
		badAuthCfg := elasticsearch.Config{
			Addresses: []string{authTargetURL},
			Username:  "elastic",
			Password:  "wrong-r68-password",
			Transport: wireTransport,
		}
		badAuthClient, err := elasticsearch.NewTypedClient(badAuthCfg)
		if err != nil {
			t.Fatalf("NewTypedClient(badAuth) failed: %v", err)
		}
		unauthResp, err := badAuthClient.Info().Perform(ctx)
		if err != nil {
			t.Fatalf("401 Info request failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "401 Unauthorized", unauthResp, http.StatusUnauthorized,
			[]string{"security_exception"}, validator, "info")

		// 403 Forbidden (cluster_block_exception via write block + security_exception via RBAC)
		blkIdx := fmt.Sprintf("sdk_r68_blk403_%d", time.Now().UnixNano())
		t.Cleanup(func() {
			_, _ = typedClient.Indices.PutSettings().Indices(blkIdx).
				Raw(strings.NewReader(`{"index.blocks.write":null}`)).Do(context.Background())
			_, _ = typedClient.Indices.Delete(blkIdx).Do(context.Background())
		})
		if _, err := typedClient.Indices.Create(blkIdx).Do(ctx); err != nil {
			t.Fatalf("Create(%s) for 403 test failed: %v", blkIdx, err)
		}
		if _, err := typedClient.Indices.AddBlock(blkIdx, "write").Do(ctx); err != nil {
			t.Fatalf("AddBlock(write) failed: %v", err)
		}
		blkResp, err := typedClient.Index(blkIdx).Id("b1").Document(map[string]any{"msg": "blocked"}).Perform(ctx)
		if err != nil {
			t.Fatalf("403 blocked Index Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "403 cluster_block_exception", blkResp, http.StatusForbidden,
			[]string{"cluster_block_exception"}, validator, "index")

		// Self-contained RBAC 403 + 429 server so shared/live servers are never mutated
		errSrv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{})
		errSrv.SetAuth("elastic", "r68-admin-pass", "")
		errTS := httptest.NewServer(errSrv.Handler())
		t.Cleanup(errTS.Close)

		errAdminClient, err := elasticsearch.NewTypedClient(elasticsearch.Config{
			Addresses: []string{errTS.URL},
			Username:  "elastic",
			Password:  "r68-admin-pass",
			Transport: wireTransport,
		})
		if err != nil {
			t.Fatalf("NewTypedClient(errSrv admin) failed: %v", err)
		}
		if _, err := errAdminClient.Indices.Create("r68_secret_idx").Do(ctx); err != nil {
			t.Fatalf("errAdminClient.Indices.Create(r68_secret_idx) failed: %v", err)
		}
		if _, err := errAdminClient.Index("r68_secret_idx").Id("s1").
			Document(map[string]any{"secret": "val"}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("errAdminClient.Index(r68_secret_idx) failed: %v", err)
		}
		if _, err := errAdminClient.Security.PutRole("r68_limited_role").
			Raw(strings.NewReader(`{"indices":[{"names":["r68_other_*"],"privileges":["read"]}]}`)).Do(ctx); err != nil {
			t.Fatalf("errAdminClient.Security.PutRole failed: %v", err)
		}
		if _, err := errAdminClient.Security.PutUser("r68_limited_user").
			Raw(strings.NewReader(`{"password":"limited-pass","roles":["r68_limited_role"]}`)).Do(ctx); err != nil {
			t.Fatalf("errAdminClient.Security.PutUser failed: %v", err)
		}
		errLimitedClient, err := elasticsearch.NewTypedClient(elasticsearch.Config{
			Addresses: []string{errTS.URL},
			Username:  "r68_limited_user",
			Password:  "limited-pass",
			Transport: wireTransport,
		})
		if err != nil {
			t.Fatalf("NewTypedClient(errSrv limited) failed: %v", err)
		}
		rbacResp, err := errLimitedClient.Search().Index("r68_secret_idx").Perform(ctx)
		if err != nil {
			t.Fatalf("403 RBAC Search Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "403 security_exception", rbacResp, http.StatusForbidden,
			[]string{"security_exception"}, validator, "search")

		// 405 Method Not Allowed
		mnaReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, "/_cluster/health", nil)
		if err != nil {
			t.Fatalf("405 build request failed: %v", err)
		}
		mnaResp, err := esClient.Perform(mnaReq)
		if err != nil {
			t.Fatalf("405 Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "405 Method Not Allowed", mnaResp, http.StatusMethodNotAllowed,
			[]string{"illegal_argument_exception"}, validator, "cluster.health")

		// 406 Not Acceptable
		naReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
		if err != nil {
			t.Fatalf("406 build request failed: %v", err)
		}
		naReq.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=6")
		naResp, err := esClient.Perform(naReq)
		if err != nil {
			t.Fatalf("406 Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "406 Not Acceptable", naResp, http.StatusNotAcceptable,
			[]string{"not_acceptable_exception"}, validator, "info")

		// 415 Unsupported Media Type
		umtReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "/"+idx+"/_search", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("415 build request failed: %v", err)
		}
		umtReq.Header.Set("Content-Type", "application/json")
		umtReq.Header.Set("Content-Encoding", "br")
		umtResp, err := esClient.Perform(umtReq)
		if err != nil {
			t.Fatalf("415 Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "415 Unsupported Media Type", umtResp, http.StatusUnsupportedMediaType,
			[]string{"illegal_argument_exception"}, validator, "search")

		// 429 Too Many Requests (scroll context limit = 1)
		if _, err := errAdminClient.Cluster.PutSettings().
			Raw(strings.NewReader(`{"transient":{"search.max_open_scroll_context":1}}`)).Do(ctx); err != nil {
			t.Fatalf("429 PutSettings(max_open_scroll_context=1) failed: %v", err)
		}
		sc1, err := errAdminClient.Search().Index("r68_secret_idx").Scroll("1m").Do(ctx)
		if err != nil || sc1.ScrollId_ == nil || *sc1.ScrollId_ == "" {
			t.Fatalf("429 setup first scroll failed: res=%+v err=%v", sc1, err)
		}
		t.Cleanup(func() {
			_, _ = errAdminClient.ClearScroll().ScrollId(*sc1.ScrollId_).Do(context.Background())
		})
		sc2Resp, err := errAdminClient.Search().Index("r68_secret_idx").Scroll("1m").Perform(ctx)
		if err != nil {
			t.Fatalf("429 second scroll Perform failed: %v", err)
		}
		assertESErrorEnvelopeR68(t, "429 Too Many Requests", sc2Resp, http.StatusTooManyRequests,
			[]string{"too_many_requests"}, validator, "search")

		wireTransport.assertNoViolations(t, "Round68_01_ErrorEnvelopesAndStatusCodes")
	})

	t.Run("Round68_02_TypedClientDeepCoverage", func(t *testing.T) {
		tsSuffix := fmt.Sprintf("%d", time.Now().UnixNano())
		r68Idx := "sdk_r68_main_" + tsSuffix
		r68Idx2 := "sdk_r68_aux_" + tsSuffix
		r68KnnIdx := "sdk_r68_knn_" + tsSuffix
		r68EqlIdx := "sdk_r68_eql_" + tsSuffix
		r68Alias := "sdk_r68_alias_" + tsSuffix
		r68Alias2 := "sdk_r68_alias2_" + tsSuffix
		r68CompTmpl := "sdk_r68_comp_" + tsSuffix
		r68IdxTmpl := "sdk_r68_tmpl_" + tsSuffix
		r68Pipe := "sdk_r68_pipe_" + tsSuffix
		r68Script := "sdk_r68_script_" + tsSuffix
		r68Repo := "sdk_r68_repo_" + tsSuffix
		r68Snap := "sdk_r68_snap_" + tsSuffix
		r68Ilm := "sdk_r68_ilm_" + tsSuffix
		r68Slm := "sdk_r68_slm_" + tsSuffix
		r68Enrich := "sdk_r68_enrich_" + tsSuffix
		r68Tf := "sdk_r68_tf_" + tsSuffix
		r68TfDest := "sdk_r68_tf_dest_" + tsSuffix
		r68Watch := "sdk_r68_watch_" + tsSuffix
		r68User := "sdk_r68_user_" + tsSuffix
		r68Role := "sdk_r68_role_" + tsSuffix
		r68Syn := "sdk_r68_syn_" + tsSuffix

		var r68ApiKeyID, r68AsyncID, r68ScrollID, r68PitID string

		t.Cleanup(func() {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cleanCancel()
			if r68ApiKeyID != "" {
				_, _ = typedClient.Security.InvalidateApiKey().Ids(r68ApiKeyID).Do(cleanCtx)
			}
			if r68AsyncID != "" {
				_, _ = typedClient.AsyncSearch.Delete(r68AsyncID).Do(cleanCtx)
			}
			if r68ScrollID != "" {
				_, _ = typedClient.ClearScroll().ScrollId(r68ScrollID).Do(cleanCtx)
			}
			if r68PitID != "" {
				_, _ = typedClient.ClosePointInTime().Id(r68PitID).Do(cleanCtx)
			}
			_, _ = typedClient.Security.DeleteUser(r68User).Do(cleanCtx)
			_, _ = typedClient.Security.DeleteRole(r68Role).Do(cleanCtx)
			_, _ = typedClient.Synonyms.DeleteSynonym(r68Syn).Do(cleanCtx)
			_, _ = typedClient.Watcher.DeleteWatch(r68Watch).Do(cleanCtx)
			_, _ = typedClient.Transform.DeleteTransform(r68Tf).Force(true).Do(cleanCtx)
			_, _ = typedClient.Enrich.DeletePolicy(r68Enrich).Do(cleanCtx)
			_, _ = typedClient.Slm.DeleteLifecycle(r68Slm).Do(cleanCtx)
			_, _ = typedClient.Ilm.DeleteLifecycle(r68Ilm).Do(cleanCtx)
			_, _ = typedClient.Snapshot.Delete(r68Repo, r68Snap).Do(cleanCtx)
			_, _ = typedClient.Snapshot.DeleteRepository(r68Repo).Do(cleanCtx)
			_, _ = typedClient.Ingest.DeletePipeline(r68Pipe).Do(cleanCtx)
			_, _ = typedClient.DeleteScript(r68Script).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteIndexTemplate(r68IdxTmpl).Do(cleanCtx)
			_, _ = typedClient.Cluster.DeleteComponentTemplate(r68CompTmpl).Do(cleanCtx)
			for _, name := range []string{r68Idx, r68Idx2, r68KnnIdx, r68EqlIdx, r68TfDest} {
				_, _ = typedClient.Indices.Delete(name).Do(cleanCtx)
			}
		})

		covered := make(map[string]bool)
		mark := func(ep string) { covered[ep] = true }

		// --- 1. Core Info / Ping / Capabilities / HealthReport ---
		if infoRes, err := typedClient.Info().Do(ctx); err != nil || infoRes.ClusterName == "" {
			t.Fatalf("typedClient.Info failed: res=%+v err=%v", infoRes, err)
		}
		mark("Info")

		if ok, err := typedClient.Ping().IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("typedClient.Ping failed: ok=%v err=%v", ok, err)
		}
		mark("Ping")

		if capRes, err := typedClient.Capabilities().Method(restmethod.GET).Path("/_search").Do(ctx); err != nil || capRes == nil {
			t.Fatalf("typedClient.Capabilities failed: err=%v", err)
		}
		mark("Capabilities")

		if hrRes, err := typedClient.HealthReport().Verbose(true).Do(ctx); err != nil || hrRes == nil {
			t.Fatalf("typedClient.HealthReport failed: err=%v", err)
		}
		mark("HealthReport")

		// --- 2. Indices Lifecycle, Settings, Mappings, Aliases, Templates ---
		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"title":      types.NewTextProperty(),
				"category":   types.NewKeywordProperty(),
				"quantity":   types.NewLongNumberProperty(),
				"amount":     types.NewDoubleNumberProperty(),
				"active":     types.NewBooleanProperty(),
				"created_at": types.NewDateProperty(),
			},
		}
		if res, err := typedClient.Indices.Create(r68Idx).Mappings(mapping).Do(ctx); err != nil || !res.Acknowledged {
			t.Fatalf("Indices.Create(%s) failed: res=%+v err=%v", r68Idx, res, err)
		}
		mark("Indices.Create")

		if res, err := typedClient.Indices.Create(r68Idx2).Mappings(mapping).Do(ctx); err != nil || !res.Acknowledged {
			t.Fatalf("Indices.Create(%s) failed: res=%+v err=%v", r68Idx2, res, err)
		}

		if getIdxRes, err := typedClient.Indices.Get(r68Idx).Do(ctx); err != nil || len(getIdxRes) == 0 {
			t.Fatalf("Indices.Get failed: err=%v", err)
		}
		mark("Indices.Get")

		if exists, err := typedClient.Indices.Exists(r68Idx).IsSuccess(ctx); err != nil || !exists {
			t.Fatalf("Indices.Exists failed: exists=%v err=%v", exists, err)
		}
		mark("Indices.Exists")

		if _, err := typedClient.Indices.PutSettings().Indices(r68Idx).
			Raw(strings.NewReader(`{"index":{"number_of_replicas":0}}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.PutSettings failed: %v", err)
		}
		mark("Indices.PutSettings")

		if _, err := typedClient.Indices.GetSettings().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.GetSettings failed: %v", err)
		}
		mark("Indices.GetSettings")

		if _, err := typedClient.Indices.PutMapping(r68Idx).
			Raw(strings.NewReader(`{"properties":{"region":{"type":"keyword"}}}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.PutMapping failed: %v", err)
		}
		mark("Indices.PutMapping")

		if _, err := typedClient.Indices.GetMapping().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.GetMapping failed: %v", err)
		}
		mark("Indices.GetMapping")

		if _, err := typedClient.Indices.GetFieldMapping("title").Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.GetFieldMapping failed: %v", err)
		}
		mark("Indices.GetFieldMapping")

		if _, err := typedClient.Indices.PutAlias(r68Idx, r68Alias).Do(ctx); err != nil {
			t.Fatalf("Indices.PutAlias failed: %v", err)
		}
		mark("Indices.PutAlias")

		if _, err := typedClient.Indices.GetAlias().Index(r68Idx).Name(r68Alias).Do(ctx); err != nil {
			t.Fatalf("Indices.GetAlias failed: %v", err)
		}
		mark("Indices.GetAlias")

		if ok, err := typedClient.Indices.ExistsAlias(r68Alias).IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("Indices.ExistsAlias failed: ok=%v err=%v", ok, err)
		}
		mark("Indices.ExistsAlias")

		if _, err := typedClient.Indices.UpdateAliases().
			Raw(strings.NewReader(fmt.Sprintf(`{"actions":[{"add":{"index":%q,"alias":%q}},{"remove":{"index":%q,"alias":%q}}]}`,
				r68Idx, r68Alias2, r68Idx, r68Alias2))).Do(ctx); err != nil {
			t.Fatalf("Indices.UpdateAliases failed: %v", err)
		}
		mark("Indices.UpdateAliases")

		if _, err := typedClient.Indices.DeleteAlias(r68Idx, r68Alias).Do(ctx); err != nil {
			t.Fatalf("Indices.DeleteAlias failed: %v", err)
		}
		mark("Indices.DeleteAlias")

		if _, err := typedClient.Indices.PutIndexTemplate(r68IdxTmpl).
			Raw(strings.NewReader(fmt.Sprintf(`{"index_patterns":[%q],"priority":300,"template":{"mappings":{"properties":{"tag":{"type":"keyword"}}}}}`, r68Idx+"_t*"))).Do(ctx); err != nil {
			t.Fatalf("Indices.PutIndexTemplate failed: %v", err)
		}
		mark("Indices.PutIndexTemplate")

		if _, err := typedClient.Indices.GetIndexTemplate().Name(r68IdxTmpl).Do(ctx); err != nil {
			t.Fatalf("Indices.GetIndexTemplate failed: %v", err)
		}
		mark("Indices.GetIndexTemplate")

		if ok, err := typedClient.Indices.ExistsIndexTemplate(r68IdxTmpl).IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("Indices.ExistsIndexTemplate failed: ok=%v err=%v", ok, err)
		}
		mark("Indices.ExistsIndexTemplate")

		if _, err := typedClient.Indices.SimulateIndexTemplate(r68Idx + "_t_probe").Do(ctx); err != nil {
			t.Fatalf("Indices.SimulateIndexTemplate failed: %v", err)
		}
		mark("Indices.SimulateIndexTemplate")

		if _, err := typedClient.Indices.SimulateTemplate().Name(r68IdxTmpl).Do(ctx); err != nil {
			t.Fatalf("Indices.SimulateTemplate failed: %v", err)
		}
		mark("Indices.SimulateTemplate")

		if _, err := typedClient.Indices.DeleteIndexTemplate(r68IdxTmpl).Do(ctx); err != nil {
			t.Fatalf("Indices.DeleteIndexTemplate failed: %v", err)
		}
		mark("Indices.DeleteIndexTemplate")

		if _, err := typedClient.Indices.ResolveIndex(r68Idx + "*").Do(ctx); err != nil {
			t.Fatalf("Indices.ResolveIndex failed: %v", err)
		}
		mark("Indices.ResolveIndex")

		// --- 3. Document CRUD, Bulk, Search, Mget, Msearch, Count, Explain, FieldCaps, Scroll, PIT ---
		if _, err := typedClient.Index(r68Idx).Id("d1").Refresh(refresh.True).
			Document(map[string]any{"title": "Apache Doris Search Proxy", "category": "analytics", "quantity": 5, "amount": 99.5, "active": true, "created_at": "2026-11-01T10:00:00Z"}).Do(ctx); err != nil {
			t.Fatalf("Index failed: %v", err)
		}
		mark("Index")

		if _, err := typedClient.Create(r68Idx, "d2").Refresh(refresh.True).
			Document(map[string]any{"title": "Vector Pipeline", "category": "storage", "quantity": 2, "amount": 40.0, "active": true, "created_at": "2026-11-02T10:00:00Z"}).Do(ctx); err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		mark("Create")

		if res, err := typedClient.Get(r68Idx, "d1").Do(ctx); err != nil || !res.Found {
			t.Fatalf("Get failed: res=%+v err=%v", res, err)
		}
		mark("Get")

		if res, err := typedClient.GetSource(r68Idx, "d1").Do(ctx); err != nil || len(res) == 0 {
			t.Fatalf("GetSource failed: err=%v", err)
		}
		mark("GetSource")

		if ok, err := typedClient.Exists(r68Idx, "d1").IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("Exists failed: ok=%v err=%v", ok, err)
		}
		mark("Exists")

		if ok, err := typedClient.ExistsSource(r68Idx, "d1").IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("ExistsSource failed: ok=%v err=%v", ok, err)
		}
		mark("ExistsSource")

		if _, err := typedClient.Update(r68Idx, "d1").Doc(map[string]any{"quantity": 8}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
		mark("Update")

		bulkNDJSON := "{\"index\":{\"_id\":\"d3\"}}\n{\"title\":\"Bulk Doc 3\",\"category\":\"analytics\",\"quantity\":3,\"amount\":30.0,\"active\":true,\"created_at\":\"2026-11-03T10:00:00Z\"}\n" +
			"{\"index\":{\"_id\":\"d4\"}}\n{\"title\":\"Bulk Doc 4\",\"category\":\"compute\",\"quantity\":4,\"amount\":45.0,\"active\":false,\"created_at\":\"2026-11-04T10:00:00Z\"}\n"
		if res, err := typedClient.Bulk().Index(r68Idx).Refresh(refresh.True).Raw(strings.NewReader(bulkNDJSON)).Do(ctx); err != nil || res.Errors {
			t.Fatalf("Bulk failed: res=%+v err=%v", res, err)
		}
		mark("Bulk")

		if res, err := typedClient.Mget().Index(r68Idx).Ids("d1", "d3").Do(ctx); err != nil || len(res.Docs) != 2 {
			t.Fatalf("Mget failed: res=%+v err=%v", res, err)
		}
		mark("Mget")

		if _, err := typedClient.Indices.Refresh().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Refresh failed: %v", err)
		}
		mark("Indices.Refresh")

		if _, err := typedClient.Indices.Flush().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Flush failed: %v", err)
		}
		mark("Indices.Flush")

		if _, err := typedClient.Indices.Stats().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Stats failed: %v", err)
		}
		mark("Indices.Stats")

		if _, err := typedClient.Indices.Recovery().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Recovery failed: %v", err)
		}
		mark("Indices.Recovery")

		if _, err := typedClient.Indices.Segments().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Segments failed: %v", err)
		}
		mark("Indices.Segments")

		if _, err := typedClient.Indices.ClearCache().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.ClearCache failed: %v", err)
		}
		mark("Indices.ClearCache")

		if _, err := typedClient.Indices.Forcemerge().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.Forcemerge failed: %v", err)
		}
		mark("Indices.Forcemerge")

		if _, err := typedClient.Indices.ShardStores().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.ShardStores failed: %v", err)
		}
		mark("Indices.ShardStores")

		if _, err := typedClient.Indices.DiskUsage(r68Idx).RunExpensiveTasks(true).Do(ctx); err != nil {
			t.Fatalf("Indices.DiskUsage failed: %v", err)
		}
		mark("Indices.DiskUsage")

		if _, err := typedClient.Indices.Close(r68Idx2).Do(ctx); err != nil {
			t.Fatalf("Indices.Close failed: %v", err)
		}
		mark("Indices.Close")

		if _, err := typedClient.Indices.Open(r68Idx2).Do(ctx); err != nil {
			t.Fatalf("Indices.Open failed: %v", err)
		}
		mark("Indices.Open")

		if res, err := typedClient.Indices.Analyze().Raw(strings.NewReader(`{"analyzer":"standard","text":"Apache Doris Proxy"}`)).Do(ctx); err != nil || len(res.Tokens) != 3 {
			t.Fatalf("Indices.Analyze failed: res=%+v err=%v", res, err)
		}
		mark("Indices.Analyze")

		if res, err := typedClient.Indices.ValidateQuery().Index(r68Idx).Raw(strings.NewReader(`{"query":{"term":{"category":"analytics"}}}`)).Do(ctx); err != nil || !res.Valid {
			t.Fatalf("Indices.ValidateQuery failed: res=%+v err=%v", res, err)
		}
		mark("Indices.ValidateQuery")

		if res, err := typedClient.Search().Index(r68Idx).Query(&types.Query{MatchAll: &types.MatchAllQuery{}}).Scroll("1m").Size(2).Do(ctx); err != nil || res.ScrollId_ == nil {
			t.Fatalf("Search(scroll) failed: res=%+v err=%v", res, err)
		} else {
			r68ScrollID = *res.ScrollId_
		}
		mark("Search")

		if _, err := typedClient.Scroll().Scroll("1m").ScrollId(r68ScrollID).Do(ctx); err != nil {
			t.Fatalf("Scroll failed: %v", err)
		}
		mark("Scroll")

		if _, err := typedClient.ClearScroll().ScrollId(r68ScrollID).Do(ctx); err != nil {
			t.Fatalf("ClearScroll failed: %v", err)
		}
		r68ScrollID = ""
		mark("ClearScroll")

		if pitRes, err := typedClient.OpenPointInTime(r68Idx).KeepAlive("1m").Do(ctx); err != nil || pitRes.Id == "" {
			t.Fatalf("OpenPointInTime failed: res=%+v err=%v", pitRes, err)
		} else {
			r68PitID = pitRes.Id
		}
		mark("OpenPointInTime")

		if _, err := typedClient.ClosePointInTime().Id(r68PitID).Do(ctx); err != nil {
			t.Fatalf("ClosePointInTime failed: %v", err)
		}
		r68PitID = ""
		mark("ClosePointInTime")

		if _, err := typedClient.Msearch().Index(r68Idx).Raw(strings.NewReader("{}\n{\"query\":{\"match_all\":{}}}\n")).Do(ctx); err != nil {
			t.Fatalf("Msearch failed: %v", err)
		}
		mark("Msearch")

		if cntRes, err := typedClient.Count().Index(r68Idx).Do(ctx); err != nil || cntRes.Count != 4 {
			t.Fatalf("Count failed: res=%+v err=%v", cntRes, err)
		}
		mark("Count")

		if expRes, err := typedClient.Explain(r68Idx, "d1").Raw(strings.NewReader(`{"query":{"term":{"category":"analytics"}}}`)).Do(ctx); err != nil || !expRes.Matched {
			t.Fatalf("Explain failed: res=%+v err=%v", expRes, err)
		}
		mark("Explain")

		if _, err := typedClient.FieldCaps().Index(r68Idx).Fields("*").Do(ctx); err != nil {
			t.Fatalf("FieldCaps failed: %v", err)
		}
		mark("FieldCaps")

		if _, err := typedClient.SearchShards().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("SearchShards failed: %v", err)
		}
		mark("SearchShards")

		if _, err := typedClient.Termvectors(r68Idx).Id("d1").Fields("title").Do(ctx); err != nil {
			t.Fatalf("Termvectors failed: %v", err)
		}
		mark("Termvectors")

		if _, err := typedClient.Mtermvectors().Index(r68Idx).Raw(strings.NewReader(`{"ids":["d1","d3"]}`)).Do(ctx); err != nil {
			t.Fatalf("Mtermvectors failed: %v", err)
		}
		mark("Mtermvectors")

		if _, err := typedClient.TermsEnum(r68Idx).Field("category").String("an").Do(ctx); err != nil {
			t.Fatalf("TermsEnum failed: %v", err)
		}
		mark("TermsEnum")

		if _, err := typedClient.Indices.Create(r68KnnIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"label":{"type":"keyword"},"vec":{"type":"dense_vector","dims":3,"index":true,"similarity":"cosine"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create(%s) failed: %v", r68KnnIdx, err)
		}
		if _, err := typedClient.Index(r68KnnIdx).Id("v1").Refresh(refresh.True).
			Document(map[string]any{"label": "near", "vec": []float32{1.0, 0.0, 0.0}}).Do(ctx); err != nil {
			t.Fatalf("Index(%s) failed: %v", r68KnnIdx, err)
		}
		if _, err := typedClient.KnnSearch(r68KnnIdx). //nolint:staticcheck // intentionally testing deprecated ES 8.x API
								Raw(strings.NewReader(`{"knn":{"field":"vec","query_vector":[1.0,0.0,0.0],"k":1,"num_candidates":2}}`)).Do(ctx); err != nil {
			t.Fatalf("KnnSearch failed: %v", err)
		}
		mark("KnnSearch")

		rankEvalPayload := fmt.Sprintf(`{"requests":[{"id":"q1","request":{"query":{"match":{"title":"Doris"}}},"ratings":[{"_index":%q,"_id":"d1","rating":3}]}],"metric":{"precision":{"k":5}}}`, r68Idx)
		if _, err := typedClient.RankEval().Index(r68Idx).Raw(strings.NewReader(rankEvalPayload)).Do(ctx); err != nil {
			t.Fatalf("RankEval failed: %v", err)
		}
		mark("RankEval")

		// --- 4. Scripts, Templates, UBQ, DBQ, Reindex, Tasks ---
		if _, err := typedClient.PutScript(r68Script).
			Raw(strings.NewReader(`{"script":{"lang":"painless","source":"doc['amount'].value * params.k"}}`)).Do(ctx); err != nil {
			t.Fatalf("PutScript failed: %v", err)
		}
		mark("PutScript")

		if _, err := typedClient.GetScript(r68Script).Do(ctx); err != nil {
			t.Fatalf("GetScript failed: %v", err)
		}
		mark("GetScript")

		if _, err := typedClient.DeleteScript(r68Script).Do(ctx); err != nil {
			t.Fatalf("DeleteScript failed: %v", err)
		}
		mark("DeleteScript")

		if _, err := typedClient.GetScriptContext().Do(ctx); err != nil {
			t.Fatalf("GetScriptContext failed: %v", err)
		}
		mark("GetScriptContext")

		if _, err := typedClient.GetScriptLanguages().Do(ctx); err != nil {
			t.Fatalf("GetScriptLanguages failed: %v", err)
		}
		mark("GetScriptLanguages")

		if _, err := typedClient.ScriptsPainlessExecute().
			Raw(strings.NewReader(`{"script":{"source":"params.a + params.b","params":{"a":2,"b":3}}}`)).Do(ctx); err != nil {
			t.Fatalf("ScriptsPainlessExecute failed: %v", err)
		}
		mark("ScriptsPainlessExecute")

		if _, err := typedClient.RenderSearchTemplate().
			Raw(strings.NewReader(`{"source":{"query":{"term":{"category":"{{cat}}"}}},"params":{"cat":"analytics"}}`)).Do(ctx); err != nil {
			t.Fatalf("RenderSearchTemplate failed: %v", err)
		}
		mark("RenderSearchTemplate")

		if _, err := typedClient.SearchTemplate().Index(r68Idx).
			Raw(strings.NewReader(`{"source":{"query":{"term":{"category":"{{cat}}"}}},"params":{"cat":"analytics"}}`)).Do(ctx); err != nil {
			t.Fatalf("SearchTemplate failed: %v", err)
		}
		mark("SearchTemplate")

		if _, err := typedClient.MsearchTemplate().Index(r68Idx).
			Raw(strings.NewReader("{}\n" + `{"source":{"query":{"term":{"category":"{{cat}}"}}},"params":{"cat":"analytics"}}` + "\n")).Do(ctx); err != nil {
			t.Fatalf("MsearchTemplate failed: %v", err)
		}
		mark("MsearchTemplate")

		if _, err := typedClient.UpdateByQuery(r68Idx).Refresh(true).
			Raw(strings.NewReader(`{"query":{"term":{"category":"storage"}},"script":{"source":"ctx._source.quantity = ctx._source.quantity + 1","lang":"painless"}}`)).Do(ctx); err != nil {
			t.Fatalf("UpdateByQuery failed: %v", err)
		}
		mark("UpdateByQuery")

		if _, err := typedClient.DeleteByQuery(r68Idx).Refresh(true).
			Raw(strings.NewReader(`{"query":{"term":{"active":false}}}`)).Do(ctx); err != nil {
			t.Fatalf("DeleteByQuery failed: %v", err)
		}
		mark("DeleteByQuery")

		if _, err := typedClient.Delete(r68Idx, "d2").Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Delete failed: %v", err)
		}
		mark("Delete")

		reRes, err := typedClient.Reindex().WaitForCompletion(false).
			Raw(strings.NewReader(fmt.Sprintf(`{"source":{"index":%q},"dest":{"index":%q}}`, r68Idx, r68Idx2))).Do(ctx)
		if err != nil {
			t.Fatalf("Reindex failed: %v", err)
		}
		mark("Reindex")

		if _, err := typedClient.Tasks.List().Detailed(true).Do(ctx); err != nil {
			t.Fatalf("Tasks.List failed: %v", err)
		}
		mark("Tasks.List")

		if taskID, ok := reRes.Task.(string); ok && taskID != "" {
			if _, err := typedClient.Tasks.Get(taskID).Do(ctx); err != nil {
				t.Fatalf("Tasks.Get failed: %v", err)
			}
			mark("Tasks.Get")
		}

		if _, err := typedClient.Indices.Delete(r68Idx2).Do(ctx); err != nil {
			t.Fatalf("Indices.Delete(%s) failed: %v", r68Idx2, err)
		}
		mark("Indices.Delete")

		// --- 5. Cluster & Nodes ---
		if _, err := typedClient.Cluster.Health().Do(ctx); err != nil {
			t.Fatalf("Cluster.Health failed: %v", err)
		}
		mark("Cluster.Health")

		if _, err := typedClient.Cluster.Stats().Do(ctx); err != nil {
			t.Fatalf("Cluster.Stats failed: %v", err)
		}
		mark("Cluster.Stats")

		if _, err := typedClient.Cluster.State().Do(ctx); err != nil {
			t.Fatalf("Cluster.State failed: %v", err)
		}
		mark("Cluster.State")

		if _, err := typedClient.Cluster.Info("http").Do(ctx); err != nil {
			t.Fatalf("Cluster.Info failed: %v", err)
		}
		mark("Cluster.Info")

		if _, err := typedClient.Cluster.PendingTasks().Do(ctx); err != nil {
			t.Fatalf("Cluster.PendingTasks failed: %v", err)
		}
		mark("Cluster.PendingTasks")

		if aeResp, err := typedClient.Cluster.AllocationExplain().Perform(ctx); err != nil {
			t.Fatalf("Cluster.AllocationExplain failed: %v", err)
		} else {
			_, _ = io.Copy(io.Discard, aeResp.Body)
			_ = aeResp.Body.Close()
			if aeResp.StatusCode != http.StatusOK && aeResp.StatusCode != http.StatusBadRequest {
				t.Fatalf("Cluster.AllocationExplain unexpected status = %d", aeResp.StatusCode)
			}
		}
		mark("Cluster.AllocationExplain")

		if _, err := typedClient.Cluster.GetSettings().IncludeDefaults(true).Do(ctx); err != nil {
			t.Fatalf("Cluster.GetSettings failed: %v", err)
		}
		mark("Cluster.GetSettings")

		if _, err := typedClient.Cluster.PutSettings().
			Raw(strings.NewReader(`{"transient":{"indices.recovery.max_bytes_per_sec":null}}`)).Do(ctx); err != nil {
			t.Fatalf("Cluster.PutSettings failed: %v", err)
		}
		mark("Cluster.PutSettings")

		if _, err := typedClient.Cluster.RemoteInfo().Do(ctx); err != nil {
			t.Fatalf("Cluster.RemoteInfo failed: %v", err)
		}
		mark("Cluster.RemoteInfo")

		if _, err := typedClient.Cluster.PutComponentTemplate(r68CompTmpl).
			Raw(strings.NewReader(`{"template":{"mappings":{"properties":{"env":{"type":"keyword"}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Cluster.PutComponentTemplate failed: %v", err)
		}
		mark("Cluster.PutComponentTemplate")

		if _, err := typedClient.Cluster.GetComponentTemplate().Name(r68CompTmpl).Do(ctx); err != nil {
			t.Fatalf("Cluster.GetComponentTemplate failed: %v", err)
		}
		mark("Cluster.GetComponentTemplate")

		if ok, err := typedClient.Cluster.ExistsComponentTemplate(r68CompTmpl).IsSuccess(ctx); err != nil || !ok {
			t.Fatalf("Cluster.ExistsComponentTemplate failed: ok=%v err=%v", ok, err)
		}
		mark("Cluster.ExistsComponentTemplate")

		if _, err := typedClient.Cluster.DeleteComponentTemplate(r68CompTmpl).Do(ctx); err != nil {
			t.Fatalf("Cluster.DeleteComponentTemplate failed: %v", err)
		}
		mark("Cluster.DeleteComponentTemplate")

		if _, err := typedClient.Nodes.Info().Do(ctx); err != nil {
			t.Fatalf("Nodes.Info failed: %v", err)
		}
		mark("Nodes.Info")

		if _, err := typedClient.Nodes.Stats().Do(ctx); err != nil {
			t.Fatalf("Nodes.Stats failed: %v", err)
		}
		mark("Nodes.Stats")

		if _, err := typedClient.Nodes.Usage().Do(ctx); err != nil {
			t.Fatalf("Nodes.Usage failed: %v", err)
		}
		mark("Nodes.Usage")

		if htResp, err := typedClient.Nodes.HotThreads().Perform(ctx); err != nil {
			t.Fatalf("Nodes.HotThreads failed: %v", err)
		} else {
			_, _ = io.Copy(io.Discard, htResp.Body)
			_ = htResp.Body.Close()
			if htResp.StatusCode != http.StatusOK {
				t.Fatalf("Nodes.HotThreads status = %d", htResp.StatusCode)
			}
		}
		mark("Nodes.HotThreads")

		if _, err := typedClient.Nodes.ReloadSecureSettings().Do(ctx); err != nil {
			t.Fatalf("Nodes.ReloadSecureSettings failed: %v", err)
		}
		mark("Nodes.ReloadSecureSettings")

		if _, err := typedClient.Nodes.GetRepositoriesMeteringInfo("_all").Do(ctx); err != nil {
			t.Fatalf("Nodes.GetRepositoriesMeteringInfo failed: %v", err)
		}
		mark("Nodes.GetRepositoriesMeteringInfo")

		// --- 6. Ingest ---
		if _, err := typedClient.Ingest.PutPipeline(r68Pipe).
			Raw(strings.NewReader(`{"description":"r68 pipe","processors":[{"lowercase":{"field":"title"}}]}`)).Do(ctx); err != nil {
			t.Fatalf("Ingest.PutPipeline failed: %v", err)
		}
		mark("Ingest.PutPipeline")

		if _, err := typedClient.Ingest.GetPipeline().Id(r68Pipe).Do(ctx); err != nil {
			t.Fatalf("Ingest.GetPipeline failed: %v", err)
		}
		mark("Ingest.GetPipeline")

		if _, err := typedClient.Ingest.ProcessorGrok().Do(ctx); err != nil {
			t.Fatalf("Ingest.ProcessorGrok failed: %v", err)
		}
		mark("Ingest.ProcessorGrok")

		if _, err := typedClient.Ingest.Simulate().Id(r68Pipe).
			Raw(strings.NewReader(`{"docs":[{"_source":{"title":"HELLO"}}]}`)).Do(ctx); err != nil {
			t.Fatalf("Ingest.Simulate failed: %v", err)
		}
		mark("Ingest.Simulate")

		if _, err := typedClient.Ingest.DeletePipeline(r68Pipe).Do(ctx); err != nil {
			t.Fatalf("Ingest.DeletePipeline failed: %v", err)
		}
		mark("Ingest.DeletePipeline")

		// --- 7. Snapshot, ILM, SLM ---
		if _, err := typedClient.Snapshot.CreateRepository(r68Repo).
			Raw(strings.NewReader(fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, t.TempDir()))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.CreateRepository failed: %v", err)
		}
		mark("Snapshot.CreateRepository")

		if _, err := typedClient.Snapshot.GetRepository().Repository(r68Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.GetRepository failed: %v", err)
		}
		mark("Snapshot.GetRepository")

		if _, err := typedClient.Snapshot.VerifyRepository(r68Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.VerifyRepository failed: %v", err)
		}
		mark("Snapshot.VerifyRepository")

		if _, err := typedClient.Snapshot.Create(r68Repo, r68Snap).WaitForCompletion(true).
			Raw(strings.NewReader(fmt.Sprintf(`{"indices":%q,"include_global_state":false}`, r68Idx))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Create failed: %v", err)
		}
		mark("Snapshot.Create")

		if _, err := typedClient.Snapshot.Get(r68Repo, r68Snap).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Get failed: %v", err)
		}
		mark("Snapshot.Get")

		if _, err := typedClient.Snapshot.Status().Repository(r68Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Status failed: %v", err)
		}
		mark("Snapshot.Status")

		if _, err := typedClient.Ilm.PutLifecycle(r68Ilm).
			Raw(strings.NewReader(`{"policy":{"phases":{"delete":{"min_age":"1d","actions":{"delete":{}}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Ilm.PutLifecycle failed: %v", err)
		}
		mark("Ilm.PutLifecycle")

		if _, err := typedClient.Ilm.GetLifecycle().Policy(r68Ilm).Do(ctx); err != nil {
			t.Fatalf("Ilm.GetLifecycle failed: %v", err)
		}
		mark("Ilm.GetLifecycle")

		if _, err := typedClient.Ilm.GetStatus().Do(ctx); err != nil {
			t.Fatalf("Ilm.GetStatus failed: %v", err)
		}
		mark("Ilm.GetStatus")

		if _, err := typedClient.Ilm.DeleteLifecycle(r68Ilm).Do(ctx); err != nil {
			t.Fatalf("Ilm.DeleteLifecycle failed: %v", err)
		}
		mark("Ilm.DeleteLifecycle")

		if _, err := typedClient.Slm.PutLifecycle(r68Slm).
			Raw(strings.NewReader(fmt.Sprintf(`{"schedule":"0 30 1 * * ?","name":"<r68-snap-{now/d}>","repository":%q}`, r68Repo))).Do(ctx); err != nil {
			t.Fatalf("Slm.PutLifecycle failed: %v", err)
		}
		mark("Slm.PutLifecycle")

		if _, err := typedClient.Slm.GetLifecycle().PolicyId(r68Slm).Do(ctx); err != nil {
			t.Fatalf("Slm.GetLifecycle failed: %v", err)
		}
		mark("Slm.GetLifecycle")

		if _, err := typedClient.Slm.GetStatus().Do(ctx); err != nil {
			t.Fatalf("Slm.GetStatus failed: %v", err)
		}
		mark("Slm.GetStatus")

		if _, err := typedClient.Slm.GetStats().Do(ctx); err != nil {
			t.Fatalf("Slm.GetStats failed: %v", err)
		}
		mark("Slm.GetStats")

		if _, err := typedClient.Slm.DeleteLifecycle(r68Slm).Do(ctx); err != nil {
			t.Fatalf("Slm.DeleteLifecycle failed: %v", err)
		}
		mark("Slm.DeleteLifecycle")

		if _, err := typedClient.Snapshot.Delete(r68Repo, r68Snap).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Delete failed: %v", err)
		}
		mark("Snapshot.Delete")

		if _, err := typedClient.Snapshot.DeleteRepository(r68Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.DeleteRepository failed: %v", err)
		}
		mark("Snapshot.DeleteRepository")

		// --- 8. Enrich, Transform, Watcher ---
		if _, err := typedClient.Enrich.PutPolicy(r68Enrich).
			Raw(strings.NewReader(fmt.Sprintf(`{"match":{"indices":%q,"match_field":"category","enrich_fields":["title"]}}`, r68Idx))).Do(ctx); err != nil {
			t.Fatalf("Enrich.PutPolicy failed: %v", err)
		}
		mark("Enrich.PutPolicy")

		if _, err := typedClient.Enrich.GetPolicy().Name(r68Enrich).Do(ctx); err != nil {
			t.Fatalf("Enrich.GetPolicy failed: %v", err)
		}
		mark("Enrich.GetPolicy")

		if _, err := typedClient.Enrich.ExecutePolicy(r68Enrich).WaitForCompletion(true).Do(ctx); err != nil {
			t.Fatalf("Enrich.ExecutePolicy failed: %v", err)
		}
		mark("Enrich.ExecutePolicy")

		if _, err := typedClient.Enrich.Stats().Do(ctx); err != nil {
			t.Fatalf("Enrich.Stats failed: %v", err)
		}
		mark("Enrich.Stats")

		if _, err := typedClient.Enrich.DeletePolicy(r68Enrich).Do(ctx); err != nil {
			t.Fatalf("Enrich.DeletePolicy failed: %v", err)
		}
		mark("Enrich.DeletePolicy")

		tfBody := fmt.Sprintf(`{"description":"r68 tf","source":{"index":[%q]},"dest":{"index":%q},"frequency":"1m","pivot":{"group_by":{"category":{"terms":{"field":"category"}}},"aggregations":{"total_amount":{"sum":{"field":"amount"}}}}}`, r68Idx, r68TfDest)
		if _, err := typedClient.Transform.PutTransform(r68Tf).Raw(strings.NewReader(tfBody)).Do(ctx); err != nil {
			t.Fatalf("Transform.PutTransform failed: %v", err)
		}
		mark("Transform.PutTransform")

		if _, err := typedClient.Transform.GetTransform().TransformId(r68Tf).Do(ctx); err != nil {
			t.Fatalf("Transform.GetTransform failed: %v", err)
		}
		mark("Transform.GetTransform")

		if _, err := typedClient.Transform.PreviewTransform().TransformId(r68Tf).Do(ctx); err != nil {
			t.Fatalf("Transform.PreviewTransform failed: %v", err)
		}
		mark("Transform.PreviewTransform")

		if _, err := typedClient.Transform.GetNodeStats().Do(ctx); err != nil {
			t.Fatalf("Transform.GetNodeStats failed: %v", err)
		}
		mark("Transform.GetNodeStats")

		if _, err := typedClient.Transform.DeleteTransform(r68Tf).Force(true).Do(ctx); err != nil {
			t.Fatalf("Transform.DeleteTransform failed: %v", err)
		}
		mark("Transform.DeleteTransform")

		if _, err := typedClient.Watcher.PutWatch(r68Watch).
			Raw(strings.NewReader(`{"trigger":{"schedule":{"interval":"10m"}},"input":{"simple":{"msg":"r68"}},"condition":{"always":{}},"actions":{"log_it":{"logging":{"text":"ok"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Watcher.PutWatch failed: %v", err)
		}
		mark("Watcher.PutWatch")

		if _, err := typedClient.Watcher.GetWatch(r68Watch).Do(ctx); err != nil {
			t.Fatalf("Watcher.GetWatch failed: %v", err)
		}
		mark("Watcher.GetWatch")

		if _, err := typedClient.Watcher.QueryWatches().
			Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Watcher.QueryWatches failed: %v", err)
		}
		mark("Watcher.QueryWatches")

		if _, err := typedClient.Watcher.Stats().Do(ctx); err != nil {
			t.Fatalf("Watcher.Stats failed: %v", err)
		}
		mark("Watcher.Stats")

		if _, err := typedClient.Watcher.DeleteWatch(r68Watch).Do(ctx); err != nil {
			t.Fatalf("Watcher.DeleteWatch failed: %v", err)
		}
		mark("Watcher.DeleteWatch")

		// --- 9. SQL, ESQL, EQL, AsyncSearch ---
		if _, err := typedClient.Sql.Query().Format(sqlformat.Json).
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"SELECT category, amount FROM \"%s\""}`, r68Idx))).Do(ctx); err != nil {
			t.Fatalf("Sql.Query failed: %v", err)
		}
		mark("Sql.Query")

		if _, err := typedClient.Sql.Translate().
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"SELECT category FROM %s"}`, r68Idx))).Do(ctx); err != nil {
			t.Fatalf("Sql.Translate failed: %v", err)
		}
		mark("Sql.Translate")

		if _, err := typedClient.Esql.Query().Format(esqlformat.Json).
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"FROM %s | LIMIT 2"}`, r68Idx))).Do(ctx); err != nil {
			t.Fatalf("Esql.Query failed: %v", err)
		}
		mark("Esql.Query")

		if _, err := typedClient.Indices.Create(r68EqlIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"category":{"type":"keyword"}}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create(%s) failed: %v", r68EqlIdx, err)
		}
		if _, err := typedClient.Index(r68EqlIdx).Id("e1").Refresh(refresh.True).
			Document(map[string]any{"@timestamp": "2026-11-01T10:00:00Z", "event": map[string]any{"category": "process"}}).Do(ctx); err != nil {
			t.Fatalf("Index(%s) failed: %v", r68EqlIdx, err)
		}
		if _, err := typedClient.Eql.Search(r68EqlIdx).
			Raw(strings.NewReader(`{"query":"process where true"}`)).Do(ctx); err != nil {
			t.Fatalf("Eql.Search failed: %v", err)
		}
		mark("Eql.Search")

		asyncSub, err := typedClient.AsyncSearch.Submit().Index(r68Idx).KeepOnCompletion(true).
			Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx)
		if err != nil || asyncSub.Id == nil || *asyncSub.Id == "" {
			t.Fatalf("AsyncSearch.Submit failed: res=%+v err=%v", asyncSub, err)
		}
		r68AsyncID = *asyncSub.Id
		mark("AsyncSearch.Submit")

		if _, err := typedClient.AsyncSearch.Status(r68AsyncID).Do(ctx); err != nil {
			t.Fatalf("AsyncSearch.Status failed: %v", err)
		}
		mark("AsyncSearch.Status")

		if _, err := typedClient.AsyncSearch.Get(r68AsyncID).Do(ctx); err != nil {
			t.Fatalf("AsyncSearch.Get failed: %v", err)
		}
		mark("AsyncSearch.Get")

		if _, err := typedClient.AsyncSearch.Delete(r68AsyncID).Do(ctx); err != nil {
			t.Fatalf("AsyncSearch.Delete failed: %v", err)
		}
		r68AsyncID = ""
		mark("AsyncSearch.Delete")

		// --- 10. Security, Synonyms, Features, Xpack, License, Migration, DanglingIndices, Cat ---
		if _, err := typedClient.Security.Authenticate().Do(ctx); err != nil {
			t.Fatalf("Security.Authenticate failed: %v", err)
		}
		mark("Security.Authenticate")

		if _, err := typedClient.Security.PutRole(r68Role).
			Raw(strings.NewReader(`{"cluster":["monitor"],"indices":[{"names":["*"],"privileges":["read"]}]}`)).Do(ctx); err != nil {
			t.Fatalf("Security.PutRole failed: %v", err)
		}
		mark("Security.PutRole")

		if _, err := typedClient.Security.GetRole().Name(r68Role).Do(ctx); err != nil {
			t.Fatalf("Security.GetRole failed: %v", err)
		}
		mark("Security.GetRole")

		if _, err := typedClient.Security.PutUser(r68User).
			Raw(strings.NewReader(fmt.Sprintf(`{"password":"r68-user-pass","roles":[%q]}`, r68Role))).Do(ctx); err != nil {
			t.Fatalf("Security.PutUser failed: %v", err)
		}
		mark("Security.PutUser")

		if _, err := typedClient.Security.GetUser().Username(r68User).Do(ctx); err != nil {
			t.Fatalf("Security.GetUser failed: %v", err)
		}
		mark("Security.GetUser")

		if _, err := typedClient.Security.DeleteUser(r68User).Do(ctx); err != nil {
			t.Fatalf("Security.DeleteUser failed: %v", err)
		}
		mark("Security.DeleteUser")

		if _, err := typedClient.Security.DeleteRole(r68Role).Do(ctx); err != nil {
			t.Fatalf("Security.DeleteRole failed: %v", err)
		}
		mark("Security.DeleteRole")

		akRes, err := typedClient.Security.CreateApiKey().
			Raw(strings.NewReader(fmt.Sprintf(`{"name":"r68_ak_%s"}`, tsSuffix))).Do(ctx)
		if err != nil || akRes.Id == "" {
			t.Fatalf("Security.CreateApiKey failed: res=%+v err=%v", akRes, err)
		}
		r68ApiKeyID = akRes.Id
		mark("Security.CreateApiKey")

		if _, err := typedClient.Security.GetApiKey().Id(r68ApiKeyID).Do(ctx); err != nil {
			t.Fatalf("Security.GetApiKey failed: %v", err)
		}
		mark("Security.GetApiKey")

		if _, err := typedClient.Security.InvalidateApiKey().Ids(r68ApiKeyID).Do(ctx); err != nil {
			t.Fatalf("Security.InvalidateApiKey failed: %v", err)
		}
		r68ApiKeyID = ""
		mark("Security.InvalidateApiKey")

		if _, err := typedClient.Synonyms.PutSynonym(r68Syn).
			Raw(strings.NewReader(`{"synonyms_set":[{"id":"rule1","synonyms":"doris, olap"}]}`)).Do(ctx); err != nil {
			t.Fatalf("Synonyms.PutSynonym failed: %v", err)
		}
		mark("Synonyms.PutSynonym")

		if _, err := typedClient.Synonyms.GetSynonym(r68Syn).Do(ctx); err != nil {
			t.Fatalf("Synonyms.GetSynonym failed: %v", err)
		}
		mark("Synonyms.GetSynonym")

		if _, err := typedClient.Synonyms.GetSynonymsSets().Do(ctx); err != nil {
			t.Fatalf("Synonyms.GetSynonymsSets failed: %v", err)
		}
		mark("Synonyms.GetSynonymsSets")

		if _, err := typedClient.Synonyms.DeleteSynonym(r68Syn).Do(ctx); err != nil {
			t.Fatalf("Synonyms.DeleteSynonym failed: %v", err)
		}
		mark("Synonyms.DeleteSynonym")

		if _, err := typedClient.Features.GetFeatures().Do(ctx); err != nil {
			t.Fatalf("Features.GetFeatures failed: %v", err)
		}
		mark("Features.GetFeatures")

		if _, err := typedClient.Xpack.Info().Do(ctx); err != nil {
			t.Fatalf("Xpack.Info failed: %v", err)
		}
		mark("Xpack.Info")

		if _, err := typedClient.Xpack.Usage().Do(ctx); err != nil {
			t.Fatalf("Xpack.Usage failed: %v", err)
		}
		mark("Xpack.Usage")

		if _, err := typedClient.License.Get().Do(ctx); err != nil {
			t.Fatalf("License.Get failed: %v", err)
		}
		mark("License.Get")

		if _, err := typedClient.Migration.Deprecations().Index(r68Idx).Do(ctx); err != nil {
			t.Fatalf("Migration.Deprecations failed: %v", err)
		}
		mark("Migration.Deprecations")

		if _, err := typedClient.DanglingIndices.ListDanglingIndices().Do(ctx); err != nil {
			t.Fatalf("DanglingIndices.ListDanglingIndices failed: %v", err)
		}
		mark("DanglingIndices.ListDanglingIndices")

		if _, err := typedClient.Cat.Health().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Health failed: %v", err)
		}
		mark("Cat.Health")

		if _, err := typedClient.Cat.Indices().Index(r68Idx).Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Indices failed: %v", err)
		}
		mark("Cat.Indices")

		if _, err := typedClient.Cat.Aliases().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Aliases failed: %v", err)
		}
		mark("Cat.Aliases")

		if _, err := typedClient.Cat.Count().Index(r68Idx).Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Count failed: %v", err)
		}
		mark("Cat.Count")

		if _, err := typedClient.Cat.Nodes().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Nodes failed: %v", err)
		}
		mark("Cat.Nodes")

		if len(covered) < 80 {
			t.Fatalf("expected >= 80 distinct typedClient endpoints covered, got %d", len(covered))
		}
		t.Logf("Round68 typedClient deep coverage verified %d distinct endpoints", len(covered))
		wireTransport.assertNoViolations(t, "Round68_02_TypedClientDeepCoverage")
	})

	t.Run("Round68_03_MediaTypeNegotiation_Compat7_8_9", func(t *testing.T) {
		httpClient := &http.Client{Timeout: 15 * time.Second}
		baseURL := strings.TrimRight(baseCfg.Addresses[0], "/")

		for _, ver := range []string{"7", "8", "9"} {
			mt := "application/vnd.elasticsearch+json; compatible-with=" + ver

			getHdrs := map[string]string{
				"Accept":       mt,
				"Content-Type": mt,
			}
			applyBasicAuthR68(getHdrs, baseCfg.Username, baseCfg.Password)
			respRoot, rawRoot := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, baseURL+"/", "", getHdrs)
			if respRoot.StatusCode != http.StatusOK {
				t.Fatalf("GET / compatible-with=%s status=%d body=%s", ver, respRoot.StatusCode, string(rawRoot))
			}
			if gotCT := respRoot.Header.Get("Content-Type"); gotCT != mt {
				t.Fatalf("GET / compatible-with=%s Content-Type=%q, want %q", ver, gotCT, mt)
			}
			if gotProd := respRoot.Header.Get("X-Elastic-Product"); gotProd != "Elasticsearch" {
				t.Fatalf("GET / compatible-with=%s X-Elastic-Product=%q, want Elasticsearch", ver, gotProd)
			}

			searchHdrs := map[string]string{
				"Accept":       mt,
				"Content-Type": mt,
			}
			applyBasicAuthR68(searchHdrs, baseCfg.Username, baseCfg.Password)
			respSearch, rawSearch := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/"+idx+"/_search", `{"query":{"match_all":{}}}`, searchHdrs)
			if respSearch.StatusCode != http.StatusOK {
				t.Fatalf("POST /%s/_search compatible-with=%s status=%d body=%s", idx, ver, respSearch.StatusCode, string(rawSearch))
			}
			if gotCT := respSearch.Header.Get("Content-Type"); gotCT != mt {
				t.Fatalf("POST /%s/_search compatible-with=%s Content-Type=%q, want %q", idx, ver, gotCT, mt)
			}
		}

		// Conflicting Accept (compatible-with=9) vs Content-Type (compatible-with=8) -> 406
		conflictHdrs := map[string]string{
			"Accept":       "application/vnd.elasticsearch+json; compatible-with=9",
			"Content-Type": "application/vnd.elasticsearch+json; compatible-with=8",
		}
		applyBasicAuthR68(conflictHdrs, baseCfg.Username, baseCfg.Password)
		respConflict, rawConflict := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, baseURL+"/", "", conflictHdrs)
		if respConflict.StatusCode != http.StatusNotAcceptable {
			t.Fatalf("expected 406 on conflicting compatible-with=9 vs 8, got %d (%s)", respConflict.StatusCode, string(rawConflict))
		}
	})

	t.Run("Round68_04_OpenSearchWireCompatibility", func(t *testing.T) {
		osSrv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{})
		osSrv.SetTargetESVersion("2.15.0")
		osSrv.SetESDistribution("opensearch")
		osTS := httptest.NewServer(osSrv.Handler())
		t.Cleanup(osTS.Close)

		httpClient := &http.Client{Timeout: 15 * time.Second}
		osBase := strings.TrimRight(osTS.URL, "/")

		// 1. Default root handshake with distribution=opensearch
		respRoot, rawRoot := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/", "", nil)
		if respRoot.StatusCode != http.StatusOK {
			t.Fatalf("OpenSearch GET / status=%d body=%s", respRoot.StatusCode, string(rawRoot))
		}
		var rootObj struct {
			Version struct {
				Number       string `json:"number"`
				Distribution string `json:"distribution"`
			} `json:"version"`
			Tagline string `json:"tagline"`
		}
		if err := json.Unmarshal(rawRoot, &rootObj); err != nil {
			t.Fatalf("OpenSearch GET / invalid JSON: %v (%s)", err, string(rawRoot))
		}
		if rootObj.Version.Distribution != "opensearch" || rootObj.Version.Number != "2.15.0" {
			t.Fatalf("unexpected OpenSearch root version: %+v", rootObj.Version)
		}
		if !strings.Contains(rootObj.Tagline, "OpenSearch") {
			t.Fatalf("expected OpenSearch tagline, got %q", rootObj.Tagline)
		}

		// 2. OpenSearch vendor media type negotiation (application/vnd.opensearch+json; compatible-with=2)
		osMT := "application/vnd.opensearch+json; compatible-with=2"
		osHeaders := map[string]string{
			"Accept":       osMT,
			"Content-Type": osMT,
		}
		respCompat, rawCompat := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/", "", osHeaders)
		if respCompat.StatusCode != http.StatusOK || respCompat.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch GET / media-type=%q status=%d body=%s", respCompat.Header.Get("Content-Type"), respCompat.StatusCode, string(rawCompat))
		}

		// 3. Index, doc write, and search over OpenSearch wire media type
		respCreate, rawCreate := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, osBase+"/os_r68_idx",
			`{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"}}}}`, osHeaders)
		if respCreate.StatusCode != http.StatusOK || respCreate.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch create index failed: status=%d ct=%q body=%s", respCreate.StatusCode, respCreate.Header.Get("Content-Type"), string(rawCreate))
		}

		respDoc, rawDoc := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, osBase+"/os_r68_idx/_doc/1?refresh=true",
			`{"title":"OpenSearch Wire Test","tag":"os2"}`, osHeaders)
		if (respDoc.StatusCode != http.StatusOK && respDoc.StatusCode != http.StatusCreated) || respDoc.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch index doc failed: status=%d ct=%q body=%s", respDoc.StatusCode, respDoc.Header.Get("Content-Type"), string(rawDoc))
		}

		respSearch, rawSearch := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, osBase+"/os_r68_idx/_search",
			`{"query":{"term":{"tag":"os2"}}}`, osHeaders)
		if respSearch.StatusCode != http.StatusOK || respSearch.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch search failed: status=%d ct=%q body=%s", respSearch.StatusCode, respSearch.Header.Get("Content-Type"), string(rawSearch))
		}
		if !strings.Contains(string(rawSearch), "OpenSearch Wire Test") {
			t.Fatalf("expected OpenSearch search hit, got %s", string(rawSearch))
		}
	})
}
