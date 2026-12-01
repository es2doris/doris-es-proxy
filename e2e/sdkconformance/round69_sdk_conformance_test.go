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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/esutil"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/operationtype"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"

	"github.com/es2doris/doris-es-proxy/pkg/compliance"
	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound69SDKConformanceSubtests(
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
	_ = validator
	_ = isInProcess

	t.Run("Round69_01_TypedClient250PlusCoverage", func(t *testing.T) {
		covered := make(map[string]bool)
		mark := func(name string) {
			covered[name] = true
		}

		sfx := fmt.Sprintf("%d", time.Now().UnixNano())
		r69Idx := "r69_tc_idx_" + sfx
		r69CloneIdx := "r69_tc_clone_" + sfx
		r69SplitIdx := "r69_tc_split_" + sfx
		r69ShrinkIdx := "r69_tc_shrink_" + sfx
		r69RollAlias := "r69_tc_roll_alias_" + sfx
		r69RollInit := "r69_tc_roll-000001-" + sfx
		r69RollNext := "r69_tc_roll-000002-" + sfx
		r69DSTpl := "r69_ds_tpl_" + sfx
		r69DSName := "logs-r69sdk" + sfx + "-default"
		r69DLCName := "r69_dlc_" + sfx
		r69Repo := "r69_repo_" + sfx
		r69Snap := "r69_snap_" + sfx
		r69Slm := "r69_slm_" + sfx
		r69Ilm := "r69_ilm_" + sfx
		r69ConnID := "r69-conn-" + sfx
		r69ConnIdx := "r69-conn-idx-" + sfx
		r69App := "r69_app_" + sfx
		r69BA := "r69_ba_" + sfx
		r69Ruleset := "r69_rs_" + sfx
		r69ASPolicy := "r69_as_" + sfx
		r69Watch := "r69_watch_" + sfx
		r69GeoIP := "r69_geoip_" + sfx
		r69Logstash := "r69_ls_" + sfx
		r69SynSet := "r69_syn_" + sfx
		r69Tf := "r69_tf_" + sfx
		r69TfDest := "r69_tf_dest_" + sfx
		r69Role := "r69_role_" + sfx
		r69User := "r69_user_" + sfx
		r69RoleMap := "r69_rm_" + sfx
		r69PrivApp := "r69_priv_app_" + sfx
		r69AutoFollow := "r69_ccr_af_" + sfx
		var r69ConnAutoID, r69SecretID, r69SyncJobID, r69FleetSecretID string

		t.Cleanup(func() {
			for _, id := range []string{r69ConnID, r69ConnAutoID} {
				if id != "" {
					_, _ = typedClient.Connector.Delete(id).DeleteSyncJobs(true).Do(ctx)
				}
			}
			if r69SecretID != "" {
				_, _ = typedClient.Connector.SecretDelete(r69SecretID).Do(ctx)
			}
			if r69SyncJobID != "" {
				_, _ = typedClient.Connector.SyncJobDelete(r69SyncJobID).Do(ctx)
			}
			if r69FleetSecretID != "" {
				_, _ = typedClient.Fleet.DeleteSecret(r69FleetSecretID).Do(ctx)
			}
			_, _ = typedClient.SearchApplication.Delete(r69App).Do(ctx)
			_, _ = typedClient.SearchApplication.DeleteBehavioralAnalytics(r69BA).Do(ctx)
			_, _ = typedClient.QueryRules.DeleteRuleset(r69Ruleset).Do(ctx)
			_, _ = typedClient.Autoscaling.DeleteAutoscalingPolicy(r69ASPolicy).Do(ctx)
			_, _ = typedClient.Watcher.DeleteWatch(r69Watch).Do(ctx)
			_, _ = typedClient.Transform.DeleteTransform(r69Tf).Force(true).Do(ctx)
			_, _ = typedClient.Logstash.DeletePipeline(r69Logstash).Do(ctx)
			_, _ = typedClient.Ingest.DeleteGeoipDatabase(r69GeoIP).Do(ctx)
			_, _ = typedClient.Synonyms.DeleteSynonym(r69SynSet).Do(ctx)
			_, _ = typedClient.Shutdown.DeleteNode("doris-fe-1").Do(ctx)
			_, _ = typedClient.Ccr.DeleteAutoFollowPattern(r69AutoFollow).Do(ctx)
			_, _ = typedClient.Slm.DeleteLifecycle(r69Slm).Do(ctx)
			_, _ = typedClient.Snapshot.Delete(r69Repo, r69Snap).Do(ctx)
			_, _ = typedClient.Snapshot.DeleteRepository(r69Repo).Do(ctx)
			_, _ = typedClient.Ilm.DeleteLifecycle(r69Ilm).Do(ctx)
			_, _ = typedClient.Indices.DeleteDataLifecycle(r69DLCName).Do(ctx)
			_, _ = typedClient.Indices.DeleteDataStream(r69DSName).Do(ctx)
			_, _ = typedClient.Indices.DeleteIndexTemplate(r69DSTpl).Do(ctx)
			_, _ = typedClient.Security.DeleteRoleMapping(r69RoleMap).Do(ctx)
			_, _ = typedClient.Security.DeletePrivileges(r69PrivApp, "read").Do(ctx)
			_, _ = typedClient.Security.DeleteUser(r69User).Do(ctx)
			_, _ = typedClient.Security.DeleteRole(r69Role).Do(ctx)
			for _, name := range []string{r69Idx, r69CloneIdx, r69SplitIdx, r69ShrinkIdx, r69RollInit, r69RollNext, r69TfDest} {
				_, _ = typedClient.Indices.Delete(name).Do(ctx)
			}
		})

		// Seed dedicated index and docs for downstream Cat / Indices / Transform checks.
		if _, err := typedClient.Indices.Create(r69Idx).
			Raw(strings.NewReader(`{"settings":{"number_of_shards":2},"mappings":{"properties":{"title":{"type":"text"},"category":{"type":"keyword"},"amount":{"type":"double"},"@timestamp":{"type":"date"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r69Idx, err)
		}
		if _, err := typedClient.Index(r69Idx).Id("d1").Refresh(refresh.True).
			Document(map[string]any{"title": "doris olap proxy", "category": "olap", "amount": 12.5, "@timestamp": "2026-11-29T10:00:00Z"}).Do(ctx); err != nil {
			t.Fatalf("Index(%s) d1 failed: %v", r69Idx, err)
		}

		// --- 1. Cat APIs (21 uncovered endpoints) ---
		if _, err := typedClient.Cat.Allocation().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Allocation failed: %v", err)
		}
		mark("Cat.Allocation")

		if _, err := typedClient.Cat.ComponentTemplates().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.ComponentTemplates failed: %v", err)
		}
		mark("Cat.ComponentTemplates")

		if _, err := typedClient.Cat.Fielddata().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Fielddata failed: %v", err)
		}
		mark("Cat.Fielddata")

		if catHelpResp, err := typedClient.Cat.Help().Perform(ctx); err != nil {
			t.Fatalf("Cat.Help failed: %v", err)
		} else {
			_, _ = io.Copy(io.Discard, catHelpResp.Body)
			_ = catHelpResp.Body.Close()
			if catHelpResp.StatusCode != http.StatusOK {
				t.Fatalf("Cat.Help status = %d", catHelpResp.StatusCode)
			}
		}
		mark("Cat.Help")

		if _, err := typedClient.Cat.Master().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Master failed: %v", err)
		}
		mark("Cat.Master")

		if _, err := typedClient.Cat.Nodeattrs().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Nodeattrs failed: %v", err)
		}
		mark("Cat.Nodeattrs")

		if _, err := typedClient.Cat.PendingTasks().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.PendingTasks failed: %v", err)
		}
		mark("Cat.PendingTasks")

		if _, err := typedClient.Cat.Plugins().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Plugins failed: %v", err)
		}
		mark("Cat.Plugins")

		if _, err := typedClient.Cat.Recovery().Index(r69Idx).Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Recovery failed: %v", err)
		}
		mark("Cat.Recovery")

		if _, err := typedClient.Cat.Repositories().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Repositories failed: %v", err)
		}
		mark("Cat.Repositories")

		if _, err := typedClient.Cat.Segments().Index(r69Idx).Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Segments failed: %v", err)
		}
		mark("Cat.Segments")

		if _, err := typedClient.Cat.Shards().Index(r69Idx).Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Shards failed: %v", err)
		}
		mark("Cat.Shards")

		if _, err := typedClient.Cat.Snapshots().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Snapshots failed: %v", err)
		}
		mark("Cat.Snapshots")

		if _, err := typedClient.Cat.Tasks().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Tasks failed: %v", err)
		}
		mark("Cat.Tasks")

		if _, err := typedClient.Cat.Templates().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Templates failed: %v", err)
		}
		mark("Cat.Templates")

		if _, err := typedClient.Cat.ThreadPool().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.ThreadPool failed: %v", err)
		}
		mark("Cat.ThreadPool")

		if _, err := typedClient.Cat.Transforms().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.Transforms failed: %v", err)
		}
		mark("Cat.Transforms")

		if _, err := typedClient.Cat.MlJobs().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.MlJobs failed: %v", err)
		}
		mark("Cat.MlJobs")

		if _, err := typedClient.Cat.MlDatafeeds().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.MlDatafeeds failed: %v", err)
		}
		mark("Cat.MlDatafeeds")

		if _, err := typedClient.Cat.MlTrainedModels().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.MlTrainedModels failed: %v", err)
		}
		mark("Cat.MlTrainedModels")

		if _, err := typedClient.Cat.MlDataFrameAnalytics().Format("json").Do(ctx); err != nil {
			t.Fatalf("Cat.MlDataFrameAnalytics failed: %v", err)
		}
		mark("Cat.MlDataFrameAnalytics")

		// --- 2. Cluster, Features, License, Migration, Ssl, Profiling ---
		if ok, err := typedClient.Cluster.PostVotingConfigExclusions().NodeNames("doris-fe-1").Do(ctx); err != nil || !ok {
			t.Fatalf("Cluster.PostVotingConfigExclusions failed: ok=%v err=%v", ok, err)
		}
		mark("Cluster.PostVotingConfigExclusions")

		if ok, err := typedClient.Cluster.DeleteVotingConfigExclusions().Do(ctx); err != nil || !ok {
			t.Fatalf("Cluster.DeleteVotingConfigExclusions failed: ok=%v err=%v", ok, err)
		}
		mark("Cluster.DeleteVotingConfigExclusions")

		if _, err := typedClient.Cluster.Reroute().DryRun(true).Do(ctx); err != nil {
			t.Fatalf("Cluster.Reroute failed: %v", err)
		}
		mark("Cluster.Reroute")

		if _, err := typedClient.Features.ResetFeatures().Do(ctx); err != nil {
			t.Fatalf("Features.ResetFeatures failed: %v", err)
		}
		mark("Features.ResetFeatures")

		if _, err := typedClient.License.GetBasicStatus().Do(ctx); err != nil {
			t.Fatalf("License.GetBasicStatus failed: %v", err)
		}
		mark("License.GetBasicStatus")

		if _, err := typedClient.License.GetTrialStatus().Do(ctx); err != nil {
			t.Fatalf("License.GetTrialStatus failed: %v", err)
		}
		mark("License.GetTrialStatus")

		if _, err := typedClient.Migration.GetFeatureUpgradeStatus().Do(ctx); err != nil {
			t.Fatalf("Migration.GetFeatureUpgradeStatus failed: %v", err)
		}
		mark("Migration.GetFeatureUpgradeStatus")

		if _, err := typedClient.Ssl.Certificates().Do(ctx); err != nil {
			t.Fatalf("Ssl.Certificates failed: %v", err)
		}
		mark("Ssl.Certificates")

		if _, err := typedClient.Profiling.Status().Do(ctx); err != nil {
			t.Fatalf("Profiling.Status failed: %v", err)
		}
		mark("Profiling.Status")

		// --- 3. Indices (Data streams, Data lifecycle, Stats/Resolve/Rollover/Clone/Split/Shrink) ---
		if _, err := typedClient.Indices.PutIndexTemplate(r69DSTpl).
			Raw(strings.NewReader(fmt.Sprintf(`{"index_patterns":[%q],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}}`, r69DSName))).Do(ctx); err != nil {
			t.Fatalf("Indices.PutIndexTemplate failed: %v", err)
		}
		if _, err := typedClient.Indices.CreateDataStream(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.CreateDataStream failed: %v", err)
		}
		mark("Indices.CreateDataStream")

		if _, err := typedClient.Indices.GetDataStream().Name(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.GetDataStream failed: %v", err)
		}
		mark("Indices.GetDataStream")

		if _, err := typedClient.Indices.DataStreamsStats().Name(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.DataStreamsStats failed: %v", err)
		}
		mark("Indices.DataStreamsStats")

		if _, err := typedClient.Indices.PutDataLifecycle(r69DSName).
			Raw(strings.NewReader(`{"data_retention":"7d"}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.PutDataLifecycle failed: %v", err)
		}
		mark("Indices.PutDataLifecycle")

		if _, err := typedClient.Indices.GetDataLifecycle(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.GetDataLifecycle failed: %v", err)
		}
		mark("Indices.GetDataLifecycle")

		if _, err := typedClient.Indices.ExplainDataLifecycle(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.ExplainDataLifecycle failed: %v", err)
		}
		mark("Indices.ExplainDataLifecycle")

		if _, err := typedClient.Indices.DeleteDataLifecycle(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.DeleteDataLifecycle failed: %v", err)
		}
		mark("Indices.DeleteDataLifecycle")

		_ = r69DLCName
		if _, err := typedClient.Indices.DeleteDataStream(r69DSName).Do(ctx); err != nil {
			t.Fatalf("Indices.DeleteDataStream failed: %v", err)
		}
		mark("Indices.DeleteDataStream")
		_, _ = typedClient.Indices.DeleteIndexTemplate(r69DSTpl).Do(ctx)

		if _, err := typedClient.Indices.FieldUsageStats(r69Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.FieldUsageStats failed: %v", err)
		}
		mark("Indices.FieldUsageStats")

		if _, err := typedClient.Indices.ReloadSearchAnalyzers(r69Idx).Do(ctx); err != nil {
			t.Fatalf("Indices.ReloadSearchAnalyzers failed: %v", err)
		}
		mark("Indices.ReloadSearchAnalyzers")

		if _, err := typedClient.Indices.ResolveCluster().Do(ctx); err != nil {
			t.Fatalf("Indices.ResolveCluster failed: %v", err)
		}
		mark("Indices.ResolveCluster")

		if _, err := typedClient.Indices.Create(r69RollInit).
			Raw(strings.NewReader(fmt.Sprintf(`{"aliases":{%q:{"is_write_index":true}}}`, r69RollAlias))).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(rollover init) failed: %v", err)
		}
		if _, err := typedClient.Indices.Rollover(r69RollAlias).NewIndex(r69RollNext).Do(ctx); err != nil {
			t.Fatalf("Indices.Rollover failed: %v", err)
		}
		mark("Indices.Rollover")

		if _, err := typedClient.Indices.Clone(r69Idx, r69CloneIdx).Do(ctx); err != nil {
			t.Fatalf("Indices.Clone failed: %v", err)
		}
		mark("Indices.Clone")

		if _, err := typedClient.Indices.Split(r69Idx, r69SplitIdx).Do(ctx); err != nil {
			t.Fatalf("Indices.Split failed: %v", err)
		}
		mark("Indices.Split")

		if _, err := typedClient.Indices.Shrink(r69SplitIdx, r69ShrinkIdx).Do(ctx); err != nil {
			t.Fatalf("Indices.Shrink failed: %v", err)
		}
		mark("Indices.Shrink")

		// --- 4. Connector & SyncJobs (26 endpoints) ---
		if _, err := typedClient.Connector.Put().ConnectorId(r69ConnID).
			Raw(strings.NewReader(fmt.Sprintf(`{"index_name":%q,"name":"r69-conn","language":"en","is_native":false,"service_type":"custom"}`, r69ConnIdx))).Do(ctx); err != nil {
			t.Fatalf("Connector.Put failed: %v", err)
		}
		mark("Connector.Put")

		connPostRes, err := typedClient.Connector.Post().
			Raw(strings.NewReader(`{"name":"r69-auto-conn","language":"en","is_native":false,"service_type":"custom"}`)).Do(ctx)
		if err != nil || connPostRes.Id == "" {
			t.Fatalf("Connector.Post failed: res=%+v err=%v", connPostRes, err)
		}
		r69ConnAutoID = connPostRes.Id
		mark("Connector.Post")

		if _, err := typedClient.Connector.Get(r69ConnID).Do(ctx); err != nil {
			t.Fatalf("Connector.Get failed: %v", err)
		}
		mark("Connector.Get")

		if _, err := typedClient.Connector.List().Do(ctx); err != nil {
			t.Fatalf("Connector.List failed: %v", err)
		}
		mark("Connector.List")

		if _, err := typedClient.Connector.CheckIn(r69ConnID).Do(ctx); err != nil {
			t.Fatalf("Connector.CheckIn failed: %v", err)
		}
		mark("Connector.CheckIn")

		if _, err := typedClient.Connector.UpdateName(r69ConnID).
			Raw(strings.NewReader(`{"name":"r69-conn-renamed","description":"updated name"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateName failed: %v", err)
		}
		mark("Connector.UpdateName")

		if _, err := typedClient.Connector.UpdateNative(r69ConnID).
			Raw(strings.NewReader(`{"is_native":true}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateNative failed: %v", err)
		}
		mark("Connector.UpdateNative")

		if _, err := typedClient.Connector.UpdateServiceType(r69ConnID).
			Raw(strings.NewReader(`{"service_type":"s3"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateServiceType failed: %v", err)
		}
		mark("Connector.UpdateServiceType")

		if _, err := typedClient.Connector.UpdateStatus(r69ConnID).
			Raw(strings.NewReader(`{"status":"connected"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateStatus failed: %v", err)
		}
		mark("Connector.UpdateStatus")

		if _, err := typedClient.Connector.UpdateError(r69ConnID).
			Raw(strings.NewReader(`{"error":null}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateError failed: %v", err)
		}
		mark("Connector.UpdateError")

		if _, err := typedClient.Connector.UpdateFeatures(r69ConnID).
			Raw(strings.NewReader(`{"features":{"sync_rules":{"basic":{"enabled":true}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateFeatures failed: %v", err)
		}
		mark("Connector.UpdateFeatures")

		if _, err := typedClient.Connector.UpdateConfiguration(r69ConnID).
			Raw(strings.NewReader(`{"configuration":{"host":{"default_value":"localhost","depends_on":[],"display":"textbox","label":"Host","options":[],"required":false,"sensitive":false,"type":"str","value":"localhost"}}}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateConfiguration failed: %v", err)
		}
		mark("Connector.UpdateConfiguration")

		if _, err := typedClient.Connector.UpdateScheduling(r69ConnID).
			Raw(strings.NewReader(`{"scheduling":{"full":{"enabled":true,"interval":"0 0 * * * ?"}}}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateScheduling failed: %v", err)
		}
		mark("Connector.UpdateScheduling")

		if _, err := typedClient.Connector.UpdatePipeline(r69ConnID).
			Raw(strings.NewReader(`{"pipeline":{"name":"ent-search-generic-ingestion","extract_binary_content":false,"reduce_whitespace":false,"run_ml_inference":false}}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdatePipeline failed: %v", err)
		}
		mark("Connector.UpdatePipeline")

		if _, err := typedClient.Connector.UpdateIndexName(r69ConnID).
			Raw(strings.NewReader(fmt.Sprintf(`{"index_name":"%s-v2"}`, r69ConnIdx))).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateIndexName failed: %v", err)
		}
		mark("Connector.UpdateIndexName")

		if _, err := typedClient.Connector.UpdateFiltering(r69ConnID).
			Raw(strings.NewReader(`{"rules":[{"policy":"include","rule":"regex","field":"title","value":".*"}]}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateFiltering failed: %v", err)
		}
		mark("Connector.UpdateFiltering")

		if _, err := typedClient.Connector.UpdateFilteringValidation(r69ConnID).
			Raw(strings.NewReader(`{"validation":{"state":"valid","errors":[]}}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateFilteringValidation failed: %v", err)
		}
		mark("Connector.UpdateFilteringValidation")

		if _, err := typedClient.Connector.UpdateActiveFiltering(r69ConnID).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateActiveFiltering failed: %v", err)
		}
		mark("Connector.UpdateActiveFiltering")

		if _, err := typedClient.Connector.UpdateApiKeyId(r69ConnID).
			Raw(strings.NewReader(`{"api_key_id":"ak-1","api_key_secret_id":"sec-1"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.UpdateApiKeyId failed: %v", err)
		}
		mark("Connector.UpdateApiKeyId")

		if _, err := typedClient.Connector.LastSync(r69ConnID).
			Raw(strings.NewReader(`{"last_sync_status":"completed","last_indexed_document_count":5}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.LastSync failed: %v", err)
		}
		mark("Connector.LastSync")

		secPost, err := typedClient.Connector.SecretPost().
			Raw(strings.NewReader(`{"value":"top-secret-r69"}`)).Do(ctx)
		if err != nil || secPost.Id == "" {
			t.Fatalf("Connector.SecretPost failed: res=%+v err=%v", secPost, err)
		}
		r69SecretID = secPost.Id
		mark("Connector.SecretPost")

		if _, err := typedClient.Connector.SecretPut(r69SecretID).
			Raw(strings.NewReader(`{"value":"updated-secret-r69"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.SecretPut failed: %v", err)
		}
		mark("Connector.SecretPut")

		if _, err := typedClient.Connector.SecretGet(r69SecretID).Do(ctx); err != nil {
			t.Fatalf("Connector.SecretGet failed: %v", err)
		}
		mark("Connector.SecretGet")

		if _, err := typedClient.Connector.SecretDelete(r69SecretID).Do(ctx); err != nil {
			t.Fatalf("Connector.SecretDelete failed: %v", err)
		}
		r69SecretID = ""
		mark("Connector.SecretDelete")

		jobPost, err := typedClient.Connector.SyncJobPost().
			Raw(strings.NewReader(fmt.Sprintf(`{"connector_id":%q,"job_type":"full","trigger_method":"on_demand"}`, r69ConnID))).Do(ctx)
		if err != nil || jobPost.Id == "" {
			t.Fatalf("Connector.SyncJobPost failed: res=%+v err=%v", jobPost, err)
		}
		r69SyncJobID = jobPost.Id
		mark("Connector.SyncJobPost")

		if _, err := typedClient.Connector.SyncJobGet(r69SyncJobID).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobGet failed: %v", err)
		}
		mark("Connector.SyncJobGet")

		if _, err := typedClient.Connector.SyncJobList().ConnectorId(r69ConnID).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobList failed: %v", err)
		}
		mark("Connector.SyncJobList")

		if _, err := typedClient.Connector.SyncJobClaim(r69SyncJobID).
			Raw(strings.NewReader(`{"worker_hostname":"worker-r69"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobClaim failed: %v", err)
		}
		mark("Connector.SyncJobClaim")

		if _, err := typedClient.Connector.SyncJobCheckIn(r69SyncJobID).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobCheckIn failed: %v", err)
		}
		mark("Connector.SyncJobCheckIn")

		if _, err := typedClient.Connector.SyncJobUpdateStats(r69SyncJobID).
			Raw(strings.NewReader(`{"indexed_document_count":3}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobUpdateStats failed: %v", err)
		}
		mark("Connector.SyncJobUpdateStats")

		if _, err := typedClient.Connector.SyncJobError(r69SyncJobID).
			Raw(strings.NewReader(`{"error":"transient error test"}`)).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobError failed: %v", err)
		}
		mark("Connector.SyncJobError")

		if _, err := typedClient.Connector.SyncJobCancel(r69SyncJobID).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobCancel failed: %v", err)
		}
		mark("Connector.SyncJobCancel")

		if _, err := typedClient.Connector.SyncJobDelete(r69SyncJobID).Do(ctx); err != nil {
			t.Fatalf("Connector.SyncJobDelete failed: %v", err)
		}
		r69SyncJobID = ""
		mark("Connector.SyncJobDelete")

		if _, err := typedClient.Connector.Delete(r69ConnID).DeleteSyncJobs(true).Do(ctx); err != nil {
			t.Fatalf("Connector.Delete failed: %v", err)
		}
		mark("Connector.Delete")
		_, _ = typedClient.Connector.Delete(r69ConnAutoID).DeleteSyncJobs(true).Do(ctx)
		r69ConnAutoID = ""

		// --- 5. SearchApplication, QueryRules, Autoscaling ---
		appPayload := fmt.Sprintf(`{"indices":[%q],"template":{"script":{"source":"{\"query\":{\"match\":{\"title\":\"{{q}}\"}}}","params":{"q":"doris"}}}}`, r69Idx)
		if _, err := typedClient.SearchApplication.Put(r69App).Raw(strings.NewReader(appPayload)).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.Put failed: %v", err)
		}
		mark("SearchApplication.Put")

		if _, err := typedClient.SearchApplication.Get(r69App).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.Get failed: %v", err)
		}
		mark("SearchApplication.Get")

		if _, err := typedClient.SearchApplication.List().Do(ctx); err != nil {
			t.Fatalf("SearchApplication.List failed: %v", err)
		}
		mark("SearchApplication.List")

		if _, err := typedClient.SearchApplication.RenderQuery(r69App).
			Raw(strings.NewReader(`{"params":{"q":"doris"}}`)).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.RenderQuery failed: %v", err)
		}
		mark("SearchApplication.RenderQuery")

		if _, err := typedClient.SearchApplication.Search(r69App).
			Raw(strings.NewReader(`{"params":{"q":"doris"}}`)).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.Search failed: %v", err)
		}
		mark("SearchApplication.Search")

		if _, err := typedClient.SearchApplication.Delete(r69App).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.Delete failed: %v", err)
		}
		mark("SearchApplication.Delete")

		if _, err := typedClient.SearchApplication.PutBehavioralAnalytics(r69BA).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.PutBehavioralAnalytics failed: %v", err)
		}
		mark("SearchApplication.PutBehavioralAnalytics")

		if _, err := typedClient.SearchApplication.GetBehavioralAnalytics().Name(r69BA).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.GetBehavioralAnalytics failed: %v", err)
		}
		mark("SearchApplication.GetBehavioralAnalytics")

		if _, err := typedClient.SearchApplication.PostBehavioralAnalyticsEvent(r69BA, "page_view").
			Raw(strings.NewReader(`{"session":{"id":"s1"},"user":{"id":"u1"},"page":{"url":"https://example.org/r69"}}`)).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.PostBehavioralAnalyticsEvent failed: %v", err)
		}
		mark("SearchApplication.PostBehavioralAnalyticsEvent")

		if _, err := typedClient.SearchApplication.DeleteBehavioralAnalytics(r69BA).Do(ctx); err != nil {
			t.Fatalf("SearchApplication.DeleteBehavioralAnalytics failed: %v", err)
		}
		mark("SearchApplication.DeleteBehavioralAnalytics")

		rsPayload := `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["doris"]}],"actions":{"ids":["d1"]}}]}`
		if _, err := typedClient.QueryRules.PutRuleset(r69Ruleset).Raw(strings.NewReader(rsPayload)).Do(ctx); err != nil {
			t.Fatalf("QueryRules.PutRuleset failed: %v", err)
		}
		mark("QueryRules.PutRuleset")

		if _, err := typedClient.QueryRules.GetRuleset(r69Ruleset).Do(ctx); err != nil {
			t.Fatalf("QueryRules.GetRuleset failed: %v", err)
		}
		mark("QueryRules.GetRuleset")

		if _, err := typedClient.QueryRules.ListRulesets().Do(ctx); err != nil {
			t.Fatalf("QueryRules.ListRulesets failed: %v", err)
		}
		mark("QueryRules.ListRulesets")

		if _, err := typedClient.QueryRules.PutRule(r69Ruleset, "r2").
			Raw(strings.NewReader(`{"type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["olap"]}],"actions":{"ids":["d1"]}}`)).Do(ctx); err != nil {
			t.Fatalf("QueryRules.PutRule failed: %v", err)
		}
		mark("QueryRules.PutRule")

		if _, err := typedClient.QueryRules.GetRule(r69Ruleset, "r2").Do(ctx); err != nil {
			t.Fatalf("QueryRules.GetRule failed: %v", err)
		}
		mark("QueryRules.GetRule")

		if _, err := typedClient.QueryRules.DeleteRule(r69Ruleset, "r2").Do(ctx); err != nil {
			t.Fatalf("QueryRules.DeleteRule failed: %v", err)
		}
		mark("QueryRules.DeleteRule")

		if _, err := typedClient.QueryRules.DeleteRuleset(r69Ruleset).Do(ctx); err != nil {
			t.Fatalf("QueryRules.DeleteRuleset failed: %v", err)
		}
		mark("QueryRules.DeleteRuleset")

		if _, err := typedClient.Autoscaling.PutAutoscalingPolicy(r69ASPolicy).
			Raw(strings.NewReader(`{"roles":["data_content"],"deciders":{"fixed":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Autoscaling.PutAutoscalingPolicy failed: %v", err)
		}
		mark("Autoscaling.PutAutoscalingPolicy")

		if _, err := typedClient.Autoscaling.GetAutoscalingPolicy(r69ASPolicy).Do(ctx); err != nil {
			t.Fatalf("Autoscaling.GetAutoscalingPolicy failed: %v", err)
		}
		mark("Autoscaling.GetAutoscalingPolicy")

		if _, err := typedClient.Autoscaling.GetAutoscalingCapacity().Do(ctx); err != nil {
			t.Fatalf("Autoscaling.GetAutoscalingCapacity failed: %v", err)
		}
		mark("Autoscaling.GetAutoscalingCapacity")

		if _, err := typedClient.Autoscaling.DeleteAutoscalingPolicy(r69ASPolicy).Do(ctx); err != nil {
			t.Fatalf("Autoscaling.DeleteAutoscalingPolicy failed: %v", err)
		}
		mark("Autoscaling.DeleteAutoscalingPolicy")

		// --- 6. Watcher, ILM, SLM, Snapshot, SearchableSnapshots, Transform ---
		if _, err := typedClient.Watcher.PutWatch(r69Watch).
			Raw(strings.NewReader(`{"trigger":{"schedule":{"interval":"10m"}},"input":{"simple":{"msg":"r69"}},"condition":{"always":{}},"actions":{"log_it":{"logging":{"text":"ok"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Watcher.PutWatch failed: %v", err)
		}
		if _, err := typedClient.Watcher.ExecuteWatch().Id(r69Watch).
			Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Watcher.ExecuteWatch failed: %v", err)
		}
		mark("Watcher.ExecuteWatch")

		if _, err := typedClient.Watcher.AckWatch(r69Watch).ActionId("log_it").Do(ctx); err != nil {
			t.Fatalf("Watcher.AckWatch failed: %v", err)
		}
		mark("Watcher.AckWatch")

		if _, err := typedClient.Watcher.DeactivateWatch(r69Watch).Do(ctx); err != nil {
			t.Fatalf("Watcher.DeactivateWatch failed: %v", err)
		}
		mark("Watcher.DeactivateWatch")

		if _, err := typedClient.Watcher.ActivateWatch(r69Watch).Do(ctx); err != nil {
			t.Fatalf("Watcher.ActivateWatch failed: %v", err)
		}
		mark("Watcher.ActivateWatch")

		if _, err := typedClient.Watcher.GetSettings().Do(ctx); err != nil {
			t.Fatalf("Watcher.GetSettings failed: %v", err)
		}
		mark("Watcher.GetSettings")

		if _, err := typedClient.Watcher.UpdateSettings().
			Raw(strings.NewReader(`{"index.auto_expand_replicas":"0-1"}`)).Do(ctx); err != nil {
			t.Fatalf("Watcher.UpdateSettings failed: %v", err)
		}
		mark("Watcher.UpdateSettings")

		if _, err := typedClient.Watcher.Stop().Do(ctx); err != nil {
			t.Fatalf("Watcher.Stop failed: %v", err)
		}
		mark("Watcher.Stop")

		if _, err := typedClient.Watcher.Start().Do(ctx); err != nil {
			t.Fatalf("Watcher.Start failed: %v", err)
		}
		mark("Watcher.Start")
		_, _ = typedClient.Watcher.DeleteWatch(r69Watch).Do(ctx)

		if _, err := typedClient.Ilm.PutLifecycle(r69Ilm).
			Raw(strings.NewReader(`{"policy":{"phases":{"delete":{"min_age":"1d","actions":{"delete":{}}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Ilm.PutLifecycle failed: %v", err)
		}
		if _, err := typedClient.Ilm.ExplainLifecycle(r69Idx).Do(ctx); err != nil {
			t.Fatalf("Ilm.ExplainLifecycle failed: %v", err)
		}
		mark("Ilm.ExplainLifecycle")

		if _, err := typedClient.Ilm.RemovePolicy(r69Idx).Do(ctx); err != nil {
			t.Fatalf("Ilm.RemovePolicy failed: %v", err)
		}
		mark("Ilm.RemovePolicy")

		if _, err := typedClient.Ilm.Stop().Do(ctx); err != nil {
			t.Fatalf("Ilm.Stop failed: %v", err)
		}
		mark("Ilm.Stop")

		if _, err := typedClient.Ilm.Start().Do(ctx); err != nil {
			t.Fatalf("Ilm.Start failed: %v", err)
		}
		mark("Ilm.Start")
		_, _ = typedClient.Ilm.DeleteLifecycle(r69Ilm).Do(ctx)

		if _, err := typedClient.Snapshot.CreateRepository(r69Repo).
			Raw(strings.NewReader(fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, t.TempDir()))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.CreateRepository(r69) failed: %v", err)
		}
		if _, err := typedClient.Snapshot.Create(r69Repo, r69Snap).WaitForCompletion(true).
			Raw(strings.NewReader(fmt.Sprintf(`{"indices":%q,"include_global_state":false}`, r69Idx))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Create(r69) failed: %v", err)
		}
		if _, err := typedClient.Snapshot.CleanupRepository(r69Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.CleanupRepository failed: %v", err)
		}
		mark("Snapshot.CleanupRepository")

		if _, err := typedClient.Snapshot.RepositoryAnalyze(r69Repo).Do(ctx); err != nil {
			t.Fatalf("Snapshot.RepositoryAnalyze failed: %v", err)
		}
		mark("Snapshot.RepositoryAnalyze")

		if _, err := typedClient.Slm.PutLifecycle(r69Slm).
			Raw(strings.NewReader(fmt.Sprintf(`{"schedule":"0 30 1 * * ?","name":"<r69-snap-{now/d}>","repository":%q}`, r69Repo))).Do(ctx); err != nil {
			t.Fatalf("Slm.PutLifecycle failed: %v", err)
		}
		if _, err := typedClient.Slm.ExecuteLifecycle(r69Slm).Do(ctx); err != nil {
			t.Fatalf("Slm.ExecuteLifecycle failed: %v", err)
		}
		mark("Slm.ExecuteLifecycle")

		if _, err := typedClient.Slm.ExecuteRetention().Do(ctx); err != nil {
			t.Fatalf("Slm.ExecuteRetention failed: %v", err)
		}
		mark("Slm.ExecuteRetention")

		if _, err := typedClient.Slm.Stop().Do(ctx); err != nil {
			t.Fatalf("Slm.Stop failed: %v", err)
		}
		mark("Slm.Stop")

		if _, err := typedClient.Slm.Start().Do(ctx); err != nil {
			t.Fatalf("Slm.Start failed: %v", err)
		}
		mark("Slm.Start")

		r69SnapMounted := "r69_snap_mounted_" + sfx
		if _, err := typedClient.SearchableSnapshots.Mount(r69Repo, r69Snap).Storage("shared_cache").WaitForCompletion(true).
			Raw(strings.NewReader(fmt.Sprintf(`{"index":%q,"renamed_index":%q}`, r69Idx, r69SnapMounted))).Do(ctx); err != nil {
			t.Fatalf("SearchableSnapshots.Mount failed: %v", err)
		}
		mark("SearchableSnapshots.Mount")

		if _, err := typedClient.SearchableSnapshots.CacheStats().Do(ctx); err != nil {
			t.Fatalf("SearchableSnapshots.CacheStats failed: %v", err)
		}
		mark("SearchableSnapshots.CacheStats")

		if _, err := typedClient.SearchableSnapshots.Stats().Do(ctx); err != nil {
			t.Fatalf("SearchableSnapshots.Stats failed: %v", err)
		}
		mark("SearchableSnapshots.Stats")

		if _, err := typedClient.SearchableSnapshots.ClearCache().Index(r69SnapMounted).Do(ctx); err != nil {
			t.Fatalf("SearchableSnapshots.ClearCache failed: %v", err)
		}
		mark("SearchableSnapshots.ClearCache")
		_, _ = typedClient.Indices.Delete(r69SnapMounted).Do(ctx)

		_, _ = typedClient.Slm.DeleteLifecycle(r69Slm).Do(ctx)
		_, _ = typedClient.Snapshot.Delete(r69Repo, r69Snap).Do(ctx)
		_, _ = typedClient.Snapshot.DeleteRepository(r69Repo).Do(ctx)

		tfBody := fmt.Sprintf(`{"source":{"index":[%q]},"dest":{"index":%q},"pivot":{"group_by":{"category":{"terms":{"field":"category"}}},"aggregations":{"sum_amt":{"sum":{"field":"amount"}}}}}`, r69Idx, r69TfDest)
		if _, err := typedClient.Transform.PutTransform(r69Tf).Raw(strings.NewReader(tfBody)).Do(ctx); err != nil {
			t.Fatalf("Transform.PutTransform failed: %v", err)
		}
		if _, err := typedClient.Transform.StartTransform(r69Tf).Do(ctx); err != nil {
			t.Fatalf("Transform.StartTransform failed: %v", err)
		}
		mark("Transform.StartTransform")

		if _, err := typedClient.Transform.GetTransformStats(r69Tf).Do(ctx); err != nil {
			t.Fatalf("Transform.GetTransformStats failed: %v", err)
		}
		mark("Transform.GetTransformStats")

		if _, err := typedClient.Transform.StopTransform(r69Tf).Do(ctx); err != nil {
			t.Fatalf("Transform.StopTransform failed: %v", err)
		}
		mark("Transform.StopTransform")

		if _, err := typedClient.Transform.ResetTransform(r69Tf).Force(true).Do(ctx); err != nil {
			t.Fatalf("Transform.ResetTransform failed: %v", err)
		}
		mark("Transform.ResetTransform")
		_, _ = typedClient.Transform.DeleteTransform(r69Tf).Force(true).Do(ctx)

		// --- 7. Ingest GeoIP, Logstash, Shutdown, Synonyms, Fleet, CCR, TextStructure ---
		if _, err := typedClient.Ingest.PutGeoipDatabase(r69GeoIP).
			Raw(strings.NewReader(`{"name":"GeoLite2-City.mmdb"}`)).Do(ctx); err != nil {
			t.Fatalf("Ingest.PutGeoipDatabase failed: %v", err)
		}
		mark("Ingest.PutGeoipDatabase")

		if _, err := typedClient.Ingest.GetGeoipDatabase().Id(r69GeoIP).Do(ctx); err != nil {
			t.Fatalf("Ingest.GetGeoipDatabase failed: %v", err)
		}
		mark("Ingest.GetGeoipDatabase")

		if _, err := typedClient.Ingest.GeoIpStats().Do(ctx); err != nil {
			t.Fatalf("Ingest.GeoIpStats failed: %v", err)
		}
		mark("Ingest.GeoIpStats")

		if _, err := typedClient.Ingest.DeleteGeoipDatabase(r69GeoIP).Do(ctx); err != nil {
			t.Fatalf("Ingest.DeleteGeoipDatabase failed: %v", err)
		}
		mark("Ingest.DeleteGeoipDatabase")

		lsResp, err := typedClient.Logstash.PutPipeline(r69Logstash).
			Raw(strings.NewReader(`{"pipeline":"input { beats { port => 5044 } }","description":"r69 ls"}`)).Perform(ctx)
		if err != nil {
			t.Fatalf("Logstash.PutPipeline failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, lsResp.Body)
		_ = lsResp.Body.Close()
		if lsResp.StatusCode != http.StatusOK && lsResp.StatusCode != http.StatusCreated {
			t.Fatalf("Logstash.PutPipeline status = %d", lsResp.StatusCode)
		}
		mark("Logstash.PutPipeline")

		if _, err := typedClient.Logstash.GetPipeline().Id(r69Logstash).Do(ctx); err != nil {
			t.Fatalf("Logstash.GetPipeline failed: %v", err)
		}
		mark("Logstash.GetPipeline")

		if ok, err := typedClient.Logstash.DeletePipeline(r69Logstash).Do(ctx); err != nil || !ok {
			t.Fatalf("Logstash.DeletePipeline failed: ok=%v err=%v", ok, err)
		}
		mark("Logstash.DeletePipeline")

		if _, err := typedClient.Shutdown.PutNode("doris-fe-1").
			Raw(strings.NewReader(`{"type":"restart","reason":"r69 sdk test"}`)).Do(ctx); err != nil {
			t.Fatalf("Shutdown.PutNode failed: %v", err)
		}
		mark("Shutdown.PutNode")

		if _, err := typedClient.Shutdown.GetNode().NodeId("doris-fe-1").Do(ctx); err != nil {
			t.Fatalf("Shutdown.GetNode failed: %v", err)
		}
		mark("Shutdown.GetNode")

		if _, err := typedClient.Shutdown.DeleteNode("doris-fe-1").Do(ctx); err != nil {
			t.Fatalf("Shutdown.DeleteNode failed: %v", err)
		}
		mark("Shutdown.DeleteNode")

		if _, err := typedClient.Synonyms.PutSynonym(r69SynSet).
			Raw(strings.NewReader(`{"synonyms_set":[{"id":"rule0","synonyms":"doris, olap"}]}`)).Do(ctx); err != nil {
			t.Fatalf("Synonyms.PutSynonym failed: %v", err)
		}
		if _, err := typedClient.Synonyms.PutSynonymRule(r69SynSet, "rule1").
			Raw(strings.NewReader(`{"synonyms":"search, query"}`)).Do(ctx); err != nil {
			t.Fatalf("Synonyms.PutSynonymRule failed: %v", err)
		}
		mark("Synonyms.PutSynonymRule")

		if _, err := typedClient.Synonyms.GetSynonymRule(r69SynSet, "rule1").Do(ctx); err != nil {
			t.Fatalf("Synonyms.GetSynonymRule failed: %v", err)
		}
		mark("Synonyms.GetSynonymRule")

		if _, err := typedClient.Synonyms.DeleteSynonymRule(r69SynSet, "rule1").Do(ctx); err != nil {
			t.Fatalf("Synonyms.DeleteSynonymRule failed: %v", err)
		}
		mark("Synonyms.DeleteSynonymRule")
		_, _ = typedClient.Synonyms.DeleteSynonym(r69SynSet).Do(ctx)

		fleetPost, err := typedClient.Fleet.PostSecret().
			Raw(strings.NewReader(`{"value":"fleet-secret-r69"}`)).Do(ctx)
		if err != nil || fleetPost.Id == "" {
			t.Fatalf("Fleet.PostSecret failed: res=%+v err=%v", fleetPost, err)
		}
		r69FleetSecretID = fleetPost.Id
		mark("Fleet.PostSecret")

		if _, err := typedClient.Fleet.GetSecret(r69FleetSecretID).Do(ctx); err != nil {
			t.Fatalf("Fleet.GetSecret failed: %v", err)
		}
		mark("Fleet.GetSecret")

		if _, err := typedClient.Fleet.DeleteSecret(r69FleetSecretID).Do(ctx); err != nil {
			t.Fatalf("Fleet.DeleteSecret failed: %v", err)
		}
		r69FleetSecretID = ""
		mark("Fleet.DeleteSecret")

		if _, err := typedClient.Ccr.Stats().Do(ctx); err != nil {
			t.Fatalf("Ccr.Stats failed: %v", err)
		}
		mark("Ccr.Stats")

		if _, err := typedClient.Ccr.PutAutoFollowPattern(r69AutoFollow).
			Raw(strings.NewReader(`{"remote_cluster":"remote-r69","leader_index_patterns":["logs-*"]}`)).Do(ctx); err != nil {
			t.Fatalf("Ccr.PutAutoFollowPattern failed: %v", err)
		}
		mark("Ccr.PutAutoFollowPattern")

		if _, err := typedClient.Ccr.GetAutoFollowPattern().Name(r69AutoFollow).Do(ctx); err != nil {
			t.Fatalf("Ccr.GetAutoFollowPattern failed: %v", err)
		}
		mark("Ccr.GetAutoFollowPattern")

		if _, err := typedClient.Ccr.PauseAutoFollowPattern(r69AutoFollow).Do(ctx); err != nil {
			t.Fatalf("Ccr.PauseAutoFollowPattern failed: %v", err)
		}
		mark("Ccr.PauseAutoFollowPattern")

		if _, err := typedClient.Ccr.ResumeAutoFollowPattern(r69AutoFollow).Do(ctx); err != nil {
			t.Fatalf("Ccr.ResumeAutoFollowPattern failed: %v", err)
		}
		mark("Ccr.ResumeAutoFollowPattern")

		if _, err := typedClient.Ccr.DeleteAutoFollowPattern(r69AutoFollow).Do(ctx); err != nil {
			t.Fatalf("Ccr.DeleteAutoFollowPattern failed: %v", err)
		}
		mark("Ccr.DeleteAutoFollowPattern")

		if _, err := typedClient.TextStructure.FindStructure().
			Raw(strings.NewReader("2026-11-29T10:00:00Z INFO ok\n2026-11-29T10:00:01Z WARN slow\n")).Do(ctx); err != nil {
			t.Fatalf("TextStructure.FindStructure failed: %v", err)
		}
		mark("TextStructure.FindStructure")

		if _, err := typedClient.TextStructure.TestGrokPattern().
			Raw(strings.NewReader(`{"grok_pattern":"%{WORD:lvl} %{GREEDYDATA:msg}","text":["INFO hello"]}`)).Do(ctx); err != nil {
			t.Fatalf("TextStructure.TestGrokPattern failed: %v", err)
		}
		mark("TextStructure.TestGrokPattern")

		// --- 8. Security extended endpoints (18 endpoints) ---
		if _, err := typedClient.Security.GetBuiltinPrivileges().Do(ctx); err != nil {
			t.Fatalf("Security.GetBuiltinPrivileges failed: %v", err)
		}
		mark("Security.GetBuiltinPrivileges")

		if _, err := typedClient.Security.GetSettings().Do(ctx); err != nil {
			t.Fatalf("Security.GetSettings failed: %v", err)
		}
		mark("Security.GetSettings")

		if _, err := typedClient.Security.GetServiceAccounts().Do(ctx); err != nil {
			t.Fatalf("Security.GetServiceAccounts failed: %v", err)
		}
		mark("Security.GetServiceAccounts")

		if _, err := typedClient.Security.GetUserPrivileges().Do(ctx); err != nil {
			t.Fatalf("Security.GetUserPrivileges failed: %v", err)
		}
		mark("Security.GetUserPrivileges")

		if _, err := typedClient.Security.HasPrivileges().
			Raw(strings.NewReader(`{"cluster":["monitor"]}`)).Do(ctx); err != nil {
			t.Fatalf("Security.HasPrivileges failed: %v", err)
		}
		mark("Security.HasPrivileges")

		if _, err := typedClient.Security.QueryApiKeys().
			Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.QueryApiKeys failed: %v", err)
		}
		mark("Security.QueryApiKeys")

		if _, err := typedClient.Security.QueryRole().
			Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.QueryRole failed: %v", err)
		}
		mark("Security.QueryRole")

		if _, err := typedClient.Security.QueryUser().
			Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.QueryUser failed: %v", err)
		}
		mark("Security.QueryUser")

		if _, err := typedClient.Security.PutRole(r69Role).
			Raw(strings.NewReader(`{"cluster":["monitor"],"indices":[{"names":["*"],"privileges":["read"]}]}`)).Do(ctx); err != nil {
			t.Fatalf("Security.PutRole failed: %v", err)
		}
		if _, err := typedClient.Security.PutUser(r69User).
			Raw(strings.NewReader(fmt.Sprintf(`{"password":"r69-pass-1","roles":[%q]}`, r69Role))).Do(ctx); err != nil {
			t.Fatalf("Security.PutUser failed: %v", err)
		}

		if _, err := typedClient.Security.DisableUser(r69User).Do(ctx); err != nil {
			t.Fatalf("Security.DisableUser failed: %v", err)
		}
		mark("Security.DisableUser")

		if _, err := typedClient.Security.EnableUser(r69User).Do(ctx); err != nil {
			t.Fatalf("Security.EnableUser failed: %v", err)
		}
		mark("Security.EnableUser")

		if _, err := typedClient.Security.ChangePassword().Username(r69User).
			Raw(strings.NewReader(`{"password":"r69-pass-2"}`)).Do(ctx); err != nil {
			t.Fatalf("Security.ChangePassword failed: %v", err)
		}
		mark("Security.ChangePassword")

		if _, err := typedClient.Security.ClearCachedRoles(r69Role).Do(ctx); err != nil {
			t.Fatalf("Security.ClearCachedRoles failed: %v", err)
		}
		mark("Security.ClearCachedRoles")

		if _, err := typedClient.Security.ClearCachedRealms("default").Do(ctx); err != nil {
			t.Fatalf("Security.ClearCachedRealms failed: %v", err)
		}
		mark("Security.ClearCachedRealms")

		if _, err := typedClient.Security.PutRoleMapping(r69RoleMap).
			Raw(strings.NewReader(fmt.Sprintf(`{"roles":[%q],"enabled":true,"rules":{"field":{"username":"alice"}}}`, r69Role))).Do(ctx); err != nil {
			t.Fatalf("Security.PutRoleMapping failed: %v", err)
		}
		mark("Security.PutRoleMapping")

		if _, err := typedClient.Security.GetRoleMapping().Name(r69RoleMap).Do(ctx); err != nil {
			t.Fatalf("Security.GetRoleMapping failed: %v", err)
		}
		mark("Security.GetRoleMapping")

		if _, err := typedClient.Security.DeleteRoleMapping(r69RoleMap).Do(ctx); err != nil {
			t.Fatalf("Security.DeleteRoleMapping failed: %v", err)
		}
		mark("Security.DeleteRoleMapping")

		if _, err := typedClient.Security.ClearCachedPrivileges(r69PrivApp).Do(ctx); err != nil {
			t.Fatalf("Security.ClearCachedPrivileges failed: %v", err)
		}
		mark("Security.ClearCachedPrivileges")

		if _, err := typedClient.Security.PutPrivileges().
			Raw(strings.NewReader(fmt.Sprintf(`{%q:{"read":{"actions":["data:read/*"]}}}`, r69PrivApp))).Do(ctx); err != nil {
			t.Fatalf("Security.PutPrivileges failed: %v", err)
		}
		mark("Security.PutPrivileges")

		if _, err := typedClient.Security.GetPrivileges().Application(r69PrivApp).Name("read").Do(ctx); err != nil {
			t.Fatalf("Security.GetPrivileges failed: %v", err)
		}
		mark("Security.GetPrivileges")

		if _, err := typedClient.Security.DeletePrivileges(r69PrivApp, "read").Do(ctx); err != nil {
			t.Fatalf("Security.DeletePrivileges failed: %v", err)
		}
		mark("Security.DeletePrivileges")

		if len(covered) < 95 {
			t.Fatalf("expected >= 95 distinct new typedClient endpoints in Round69, got %d (%v)", len(covered), covered)
		}
		t.Logf("Round69_01_TypedClient250PlusCoverage verified %d additional distinct TypedClient endpoints", len(covered))
		wireTransport.assertNoViolations(t, "Round69_01_TypedClient250PlusCoverage")
	})

	t.Run("Round69_02_MixedMultiErrorBulkAndConcurrentBulkIndexer", func(t *testing.T) {
		r69BulkIdx := fmt.Sprintf("r69_bulk_%d", time.Now().UnixNano())
		t.Cleanup(func() {
			_, _ = typedClient.Indices.Delete(r69BulkIdx).Do(ctx)
		})

		if _, err := typedClient.Indices.Create(r69BulkIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"title":{"type":"text"},"qty":{"type":"integer"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r69BulkIdx, err)
		}

		// 1. Mixed multi-error _bulk batch: 201 create, 409 conflict, 404 update, 404 delete, 201 index, 200 update
		mixedNDJSON := strings.Join([]string{
			fmt.Sprintf(`{"index":{"_index":%q,"_id":"ok-1"}}`, r69BulkIdx),
			`{"title":"item one","qty":10}`,
			fmt.Sprintf(`{"create":{"_index":%q,"_id":"ok-1"}}`, r69BulkIdx),
			`{"title":"dup conflict","qty":99}`,
			fmt.Sprintf(`{"update":{"_index":%q,"_id":"missing-99"}}`, r69BulkIdx),
			`{"doc":{"qty":5}}`,
			fmt.Sprintf(`{"delete":{"_index":%q,"_id":"missing-del"}}`, r69BulkIdx),
			fmt.Sprintf(`{"index":{"_index":%q,"_id":"ok-2"}}`, r69BulkIdx),
			`{"title":"item two","qty":20}`,
			fmt.Sprintf(`{"update":{"_index":%q,"_id":"ok-2"}}`, r69BulkIdx),
			`{"doc":{"qty":42}}`,
		}, "\n") + "\n"

		bulkRes, err := typedClient.Bulk().Refresh(refresh.True).
			Raw(strings.NewReader(mixedNDJSON)).Do(ctx)
		if err != nil {
			t.Fatalf("mixed typedClient.Bulk failed: %v", err)
		}
		if !bulkRes.Errors || len(bulkRes.Items) != 6 {
			t.Fatalf("expected Errors=true and 6 items, got errors=%v items=%d", bulkRes.Errors, len(bulkRes.Items))
		}
		if st := bulkRes.Items[0][operationtype.Index].Status; st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("item[0] expected 201/200, got %+v", bulkRes.Items[0][operationtype.Index])
		}
		if st := bulkRes.Items[1][operationtype.Create].Status; st != http.StatusConflict {
			t.Fatalf("item[1] expected 409 conflict, got %+v", bulkRes.Items[1][operationtype.Create])
		}
		if st := bulkRes.Items[2][operationtype.Update].Status; st != http.StatusNotFound {
			t.Fatalf("item[2] expected 404 update missing, got %+v", bulkRes.Items[2][operationtype.Update])
		}
		if st := bulkRes.Items[3][operationtype.Delete].Status; st != http.StatusNotFound {
			t.Fatalf("item[3] expected 404 delete not_found, got %+v", bulkRes.Items[3][operationtype.Delete])
		}
		if st := bulkRes.Items[4][operationtype.Index].Status; st != http.StatusCreated && st != http.StatusOK {
			t.Fatalf("item[4] expected 201/200, got %+v", bulkRes.Items[4][operationtype.Index])
		}
		if st := bulkRes.Items[5][operationtype.Update].Status; st != http.StatusOK {
			t.Fatalf("item[5] expected 200 update, got %+v", bulkRes.Items[5][operationtype.Update])
		}

		// Confirm ok-2 updated qty == 42 via Get.
		g2, err := typedClient.Get(r69BulkIdx, "ok-2").Do(ctx)
		if err != nil || !g2.Found {
			t.Fatalf("Get(ok-2) failed: res=%+v err=%v", g2, err)
		}
		if !strings.Contains(string(g2.Source_), `"qty":42`) {
			t.Fatalf("expected ok-2 qty=42, got %s", string(g2.Source_))
		}

		// 2. Concurrent esutil.BulkIndexer (4 workers x 25 docs + 4 intentional create conflicts = 104 ops).
		var onFailCount atomic.Int64
		bi, err := esutil.NewBulkIndexer(esutil.BulkIndexerConfig{
			Client:     esClient,
			Index:      r69BulkIdx,
			NumWorkers: 4,
			FlushBytes: 2048,
			Refresh:    "true",
		})
		if err != nil {
			t.Fatalf("esutil.NewBulkIndexer failed: %v", err)
		}

		var wg sync.WaitGroup
		var addErrMu sync.Mutex
		var addErrs []error
		for w := 0; w < 4; w++ {
			workerID := w
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 25; i++ {
					docID := fmt.Sprintf("bi-w%d-d%d", workerID, i)
					payload := fmt.Sprintf(`{"title":"worker %d doc %d","qty":%d}`, workerID, i, workerID*100+i)
					if addErr := bi.Add(ctx, esutil.BulkIndexerItem{
						Action:     "index",
						DocumentID: docID,
						Body:       strings.NewReader(payload),
					}); addErr != nil {
						addErrMu.Lock()
						addErrs = append(addErrs, addErr)
						addErrMu.Unlock()
					}
				}
				// Intentional create duplicate against existing "ok-1" to exercise OnFailure per worker.
				if addErr := bi.Add(ctx, esutil.BulkIndexerItem{
					Action:     "create",
					DocumentID: "ok-1",
					Body:       strings.NewReader(`{"title":"dup conflict","qty":1}`),
					OnFailure: func(_ context.Context, _ esutil.BulkIndexerItem, _ esutil.BulkIndexerResponseItem, _ error) {
						onFailCount.Add(1)
					},
				}); addErr != nil {
					addErrMu.Lock()
					addErrs = append(addErrs, addErr)
					addErrMu.Unlock()
				}
			}()
		}
		wg.Wait()
		if closeErr := bi.Close(ctx); closeErr != nil {
			t.Fatalf("bi.Close failed: %v", closeErr)
		}
		if len(addErrs) > 0 {
			t.Fatalf("BulkIndexer Add errors: %v", addErrs)
		}
		stats := bi.Stats()
		if stats.NumFlushed != 100 || stats.NumFailed != 4 || onFailCount.Load() != 4 {
			t.Fatalf("unexpected BulkIndexer stats: %+v onFailCount=%d", stats, onFailCount.Load())
		}

		cntRes, err := typedClient.Count().Index(r69BulkIdx).Do(ctx)
		if err != nil || cntRes.Count != 102 {
			t.Fatalf("expected live Count==102 (2 mixed + 100 BulkIndexer), got %+v err=%v", cntRes, err)
		}
		wireTransport.assertNoViolations(t, "Round69_02_MixedMultiErrorBulkAndConcurrentBulkIndexer")
	})

	t.Run("Round69_03_EcosystemWireWorkflows_KibanaFilebeatLogstashFluentBit", func(t *testing.T) {
		httpClient := &http.Client{Timeout: 15 * time.Second}
		baseURL := strings.TrimRight(baseCfg.Addresses[0], "/")
		sfx := fmt.Sprintf("%d", time.Now().UnixNano())

		hdrs := func(ct string) map[string]string {
			m := map[string]string{"Accept": "application/json"}
			if ct != "" {
				m["Content-Type"] = ct
			}
			applyBasicAuthR68(m, baseCfg.Username, baseCfg.Password)
			return m
		}

		fbComp := "r69_fb_comp_" + sfx
		fbTpl := "r69_fb_tpl_" + sfx
		fbIlm := "r69_fb_ilm_" + sfx
		fbDS := "logs-r69fb" + sfx + "-default"
		lsPipe := "r69_ls_pipe_" + sfx
		lsIdx := "r69_ls_idx_" + sfx
		fbIdx := "r69_fb_idx_" + sfx

		t.Cleanup(func() {
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/_data_stream/"+fbDS, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/_index_template/"+fbTpl, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/_component_template/"+fbComp, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/_ilm/policy/"+fbIlm, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/_ingest/pipeline/"+lsPipe, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/"+lsIdx, "", hdrs(""))
			_, _ = doRawHTTPRequestR68(t, ctx, httpClient, http.MethodDelete, baseURL+"/"+fbIdx, "", hdrs(""))
		})

		// 1. Kibana startup & dashboard wire sequence
		for _, path := range []string{"/", "/_xpack", "/_cluster/health"} {
			resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, baseURL+path, "", hdrs(""))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("Kibana startup GET %s failed: status=%d body=%s", path, resp.StatusCode, string(raw))
			}
		}
		respRes, rawRes := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, baseURL+"/_resolve/index/.kibana*", "", hdrs(""))
		if respRes.StatusCode != http.StatusOK || !strings.Contains(string(rawRes), `"indices"`) {
			t.Fatalf("Kibana _resolve/index failed: status=%d body=%s", respRes.StatusCode, string(rawRes))
		}
		respFC, rawFC := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/_field_caps?fields=*", "", hdrs("application/json"))
		if respFC.StatusCode != http.StatusOK || !strings.Contains(string(rawFC), `"fields"`) {
			t.Fatalf("Kibana _field_caps failed: status=%d body=%s", respFC.StatusCode, string(rawFC))
		}
		msNDJSON := fmt.Sprintf("{\"index\":%q}\n{\"query\":{\"match_all\":{}},\"size\":1}\n", idx)
		respMS, rawMS := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/_msearch", msNDJSON, hdrs("application/x-ndjson"))
		if respMS.StatusCode != http.StatusOK || !strings.Contains(string(rawMS), `"responses"`) {
			t.Fatalf("Kibana _msearch failed: status=%d body=%s", respMS.StatusCode, string(rawMS))
		}

		// 2. Filebeat / Elastic Agent ILM + component/index templates + data stream create bulk
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, baseURL+"/_ilm/policy/"+fbIlm,
			`{"policy":{"phases":{"hot":{"actions":{}},"delete":{"min_age":"30d","actions":{"delete":{}}}}}}`, hdrs("application/json")); resp.StatusCode != http.StatusOK {
			t.Fatalf("Filebeat ILM policy failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, baseURL+"/_component_template/"+fbComp,
			`{"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"service":{"properties":{"name":{"type":"keyword"}}}}}}}`, hdrs("application/json")); resp.StatusCode != http.StatusOK {
			t.Fatalf("Filebeat component template failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, baseURL+"/_index_template/"+fbTpl,
			fmt.Sprintf(`{"index_patterns":[%q],"data_stream":{},"composed_of":[%q]}`, fbDS, fbComp), hdrs("application/json")); resp.StatusCode != http.StatusOK {
			t.Fatalf("Filebeat index template failed: %d %s", resp.StatusCode, string(raw))
		}
		fbBulk := fmt.Sprintf("{\"create\":{\"_index\":%q}}\n{\"@timestamp\":\"2026-11-29T12:00:00Z\",\"service\":{\"name\":\"auth-api\"},\"message\":\"beat ok\"}\n", fbDS)
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/_bulk?refresh=true", fbBulk, hdrs("application/x-ndjson")); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"errors":true`) {
			t.Fatalf("Filebeat data stream _bulk failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/"+fbDS+"/_search",
			`{"query":{"term":{"service.name":"auth-api"}}}`, hdrs("application/json")); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"auth-api"`) {
			t.Fatalf("Filebeat data stream search failed: %d %s", resp.StatusCode, string(raw))
		}

		// 3. Logstash ES output plugin: handshake + ingest pipeline + NDJSON bulk + doc verify
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, baseURL+"/_ingest/pipeline/"+lsPipe,
			`{"description":"logstash enrich","processors":[{"set":{"field":"ingested_by","value":"logstash"}}]}`, hdrs("application/json")); resp.StatusCode != http.StatusOK {
			t.Fatalf("Logstash pipeline create failed: %d %s", resp.StatusCode, string(raw))
		}
		lsBulk := fmt.Sprintf("{\"index\":{\"_index\":%q,\"_id\":\"ls-1\"}}\n{\"@timestamp\":\"2026-11-29T12:01:00Z\",\"host\":\"edge-01\"}\n", lsIdx)
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/_bulk?pipeline="+lsPipe+"&refresh=true", lsBulk, hdrs("application/x-ndjson")); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"errors":true`) {
			t.Fatalf("Logstash bulk failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, baseURL+"/"+lsIdx+"/_doc/ls-1", "", hdrs("")); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"ingested_by":"logstash"`) {
			t.Fatalf("Logstash doc missing pipeline field: %d %s", resp.StatusCode, string(raw))
		}

		// 4. FluentBit out_es workflow: Trace_Error style bulk NDJSON + range search
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, baseURL+"/"+fbIdx,
			`{"mappings":{"properties":{"@timestamp":{"type":"date"},"log":{"type":"text"},"kubernetes":{"properties":{"namespace":{"type":"keyword"}}}}}}`, hdrs("application/json")); resp.StatusCode != http.StatusOK {
			t.Fatalf("FluentBit create index failed: %d %s", resp.StatusCode, string(raw))
		}
		fluentBulk := fmt.Sprintf("{\"index\":{\"_index\":%q}}\n{\"@timestamp\":\"2026-11-29T12:02:00Z\",\"log\":\"pod started\",\"kubernetes\":{\"namespace\":\"prod\"}}\n", fbIdx)
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/_bulk?refresh=true", fluentBulk, hdrs("application/x-ndjson")); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"errors":true`) {
			t.Fatalf("FluentBit _bulk failed: %d %s", resp.StatusCode, string(raw))
		}
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, baseURL+"/"+fbIdx+"/_search",
			`{"query":{"range":{"@timestamp":{"gte":"2026-11-29T12:00:00Z"}}}}`, hdrs("application/json")); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"pod started"`) {
			t.Fatalf("FluentBit range search failed: %d %s", resp.StatusCode, string(raw))
		}
	})

	t.Run("Round69_04_OpenSearchV2WireParity", func(t *testing.T) {
		osSrv := proxy.NewServer("es_os2_r69", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{})
		osSrv.SetTargetESVersion("2.17.0")
		osSrv.SetESDistribution("opensearch")
		osTS := httptest.NewServer(osSrv.Handler())
		t.Cleanup(osTS.Close)

		httpClient := &http.Client{Timeout: 15 * time.Second}
		osBase := strings.TrimRight(osTS.URL, "/")
		osMT := "application/vnd.opensearch+json; compatible-with=2"
		osHdrs := map[string]string{
			"Accept":       osMT,
			"Content-Type": osMT,
		}

		// 1. Handshake
		respRoot, rawRoot := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/", "", osHdrs)
		if respRoot.StatusCode != http.StatusOK || respRoot.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch GET / failed: status=%d ct=%q body=%s", respRoot.StatusCode, respRoot.Header.Get("Content-Type"), string(rawRoot))
		}
		var root struct {
			Version struct {
				Number       string `json:"number"`
				Distribution string `json:"distribution"`
			} `json:"version"`
			Tagline string `json:"tagline"`
		}
		if err := json.Unmarshal(rawRoot, &root); err != nil {
			t.Fatalf("OpenSearch root JSON decode failed: %v", err)
		}
		if root.Version.Distribution != "opensearch" || root.Version.Number != "2.17.0" || !strings.Contains(root.Tagline, "OpenSearch") {
			t.Fatalf("unexpected OpenSearch root identity: %+v tagline=%q", root.Version, root.Tagline)
		}

		// 2. Index create + NDJSON _bulk + bool/terms agg _search + _mget + _count + _cat/indices + 404
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPut, osBase+"/os2_orders",
			`{"mappings":{"properties":{"category":{"type":"keyword"},"title":{"type":"text"},"qty":{"type":"integer"}}}}`, osHdrs); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch PUT index failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}

		bulkHdrs := map[string]string{
			"Accept":       osMT,
			"Content-Type": "application/x-ndjson",
		}
		osBulk := strings.Join([]string{
			`{"index":{"_index":"os2_orders","_id":"1"}}`,
			`{"category":"books","title":"OpenSearch Handbook","qty":3}`,
			`{"index":{"_index":"os2_orders","_id":"2"}}`,
			`{"category":"books","title":"Doris Internals","qty":5}`,
		}, "\n") + "\n"
		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, osBase+"/_bulk?refresh=true", osBulk, bulkHdrs); resp.StatusCode != http.StatusOK || strings.Contains(string(raw), `"errors":true`) || resp.Header.Get("Content-Type") != osMT {
			t.Fatalf("OpenSearch _bulk failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}

		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, osBase+"/os2_orders/_search",
			`{"query":{"bool":{"must":[{"term":{"category":"books"}}]}},"aggs":{"cats":{"terms":{"field":"category"}}}}`, osHdrs); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != osMT || !strings.Contains(string(raw), `"OpenSearch Handbook"`) || !strings.Contains(string(raw), `"aggregations"`) {
			t.Fatalf("OpenSearch _search failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}

		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodPost, osBase+"/os2_orders/_mget",
			`{"ids":["1","2"]}`, osHdrs); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != osMT || !strings.Contains(string(raw), `"docs"`) {
			t.Fatalf("OpenSearch _mget failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}

		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/os2_orders/_count", "", osHdrs); resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != osMT || !strings.Contains(string(raw), `"count":2`) {
			t.Fatalf("OpenSearch _count failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}

		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/_cat/indices?format=json", "", map[string]string{"Accept": osMT}); resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "os2_orders") {
			t.Fatalf("OpenSearch _cat/indices failed: status=%d body=%s", resp.StatusCode, string(raw))
		}

		if resp, raw := doRawHTTPRequestR68(t, ctx, httpClient, http.MethodGet, osBase+"/os2_missing_idx/_search", "", osHdrs); resp.StatusCode != http.StatusNotFound || resp.Header.Get("Content-Type") != osMT || !strings.Contains(string(raw), "index_not_found_exception") {
			t.Fatalf("OpenSearch missing index 404 failed: status=%d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(raw))
		}
	})
}
