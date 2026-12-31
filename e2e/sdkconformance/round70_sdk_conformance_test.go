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
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/esqlformat"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/sqlformat"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound70SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	idx string,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round70_01_TypedClientNonMLRemainingCoverage", func(t *testing.T) {
		covered := make(map[string]bool)
		mark := func(name string) {
			covered[name] = true
		}

		sfx := fmt.Sprintf("%d", time.Now().UnixNano())
		r70CcrPat := "r70_ccr_af_" + sfx
		r70CcrIdx := "r70_ccr_follow_" + sfx
		r70ReSrc := "r70_re_src_" + sfx
		r70ReDst := "r70_re_dst_" + sfx
		r70MvtIdx := "r70_mvt_" + sfx
		r70EqlIdx := "r70_eql_" + sfx
		r70IlmPol := "r70_ilm_" + sfx
		r70IlmIdx := "r70_ilm_idx_" + sfx
		r70BlkIdx := "r70_blk_" + sfx
		r70LegTpl := "r70_leg_tpl_" + sfx
		r70TsSrc := "r70_ts_src_" + sfx
		r70TsDst := "r70_ts_dst_" + sfx
		r70MigIdx1 := "r70_mig_1_" + sfx
		r70MigIdx2 := "r70_mig_2_" + sfx
		r70MigStream := "r70_mig_ds_" + sfx
		r70MigTpl := "r70_mig_tpl_" + sfx
		r70DsTpl := "r70_ds_tpl_" + sfx
		r70DsName := "logs-r70sdk" + sfx + "-default"
		r70InfID := "r70_inf_" + sfx
		r70RuSrc := "r70_ru_src_" + sfx
		r70RuDst := "r70_ru_dst_" + sfx
		r70RuSeed := "r70-rollup-seed-" + sfx
		r70RuID := "r70_ru_" + sfx
		r70Repo := "r70_repo_" + sfx
		r70SnapSrc := "r70_snap_src_" + sfx
		r70Snap := "r70_snap_" + sfx
		r70SnapClone := "r70_snap_clone_" + sfx
		r70TfID := "r70_tf_" + sfx
		r70TfSrc := "r70_tf_src_" + sfx
		r70TfDst := "r70_tf_dst_" + sfx
		r70User := "r70_user_" + sfx
		r70BRoleA := "r70_brole_a_" + sfx
		r70BRoleB := "r70_brole_b_" + sfx
		r70SvcTok := "r70_svctok_" + sfx
		r70ProfUser := "r70_prof_" + sfx

		var r70AkID, r70GrantAkID, r70CcAkID string
		var r70SnapResIdx string

		t.Cleanup(func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = typedClient.Ccr.Unfollow(r70CcrIdx).Do(cleanCtx)
			_, _ = typedClient.Ccr.DeleteAutoFollowPattern(r70CcrPat).Do(cleanCtx)
			_, _ = typedClient.Rollup.StopJob(r70RuID).Do(cleanCtx)   //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			_, _ = typedClient.Rollup.DeleteJob(r70RuID).Do(cleanCtx) //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			_, _ = typedClient.Transform.DeleteTransform(r70TfID).Force(true).Do(cleanCtx)
			_, _ = typedClient.Inference.Delete(r70InfID).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteDataStream(r70DsName).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteDataStream(r70MigStream).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteIndexTemplate(r70MigTpl).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteIndexTemplate(r70DsTpl).Do(cleanCtx)
			_, _ = typedClient.Indices.DeleteTemplate(r70LegTpl).Do(cleanCtx) //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			_, _ = typedClient.Indices.PutSettings().Indices(r70BlkIdx).
				Raw(strings.NewReader(`{"index.blocks.write":null}`)).Do(cleanCtx)
			_, _ = typedClient.Snapshot.Delete(r70Repo, r70SnapClone).Do(cleanCtx)
			_, _ = typedClient.Snapshot.Delete(r70Repo, r70Snap).Do(cleanCtx)
			_, _ = typedClient.Snapshot.DeleteRepository(r70Repo).Do(cleanCtx)
			_, _ = typedClient.Ilm.DeleteLifecycle(r70IlmPol).Do(cleanCtx)
			_, _ = typedClient.Security.DeleteServiceToken("elastic", "fleet-server", r70SvcTok).Do(cleanCtx)
			for _, id := range []string{r70AkID, r70GrantAkID, r70CcAkID} {
				if id != "" {
					_, _ = typedClient.Security.InvalidateApiKey().Raw(strings.NewReader(fmt.Sprintf(`{"ids":[%q]}`, id))).Do(cleanCtx)
				}
			}
			_, _ = typedClient.Security.BulkDeleteRole().Raw(strings.NewReader(fmt.Sprintf(`{"names":[%q,%q]}`, r70BRoleA, r70BRoleB))).Do(cleanCtx)
			_, _ = typedClient.Security.DeleteUser(r70User).Do(cleanCtx)
			for _, ix := range []string{
				r70CcrIdx, r70ReSrc, r70ReDst, r70MvtIdx, r70EqlIdx, r70IlmIdx, r70BlkIdx,
				r70TsSrc, r70TsDst, r70MigIdx1, r70MigIdx2, r70RuSrc, r70RuDst, r70RuSeed,
				r70SnapSrc, r70SnapResIdx, r70TfSrc, r70TfDst,
			} {
				if ix != "" {
					_, _ = typedClient.Indices.Delete(ix).Do(cleanCtx)
				}
			}
		})

		// 1. CCR (7): Follow, FollowInfo, FollowStats, PauseFollow, ResumeFollow, Unfollow, ForgetFollower
		_, _ = typedClient.Ccr.DeleteAutoFollowPattern(r70CcrPat).Do(ctx)
		if _, err := typedClient.Ccr.Follow(r70CcrIdx).
			Raw(strings.NewReader(fmt.Sprintf(`{"remote_cluster":"rc1","leader_index":%q}`, idx))).Do(ctx); err != nil {
			t.Fatalf("Ccr.Follow failed: %v", err)
		}
		mark("Ccr.Follow")
		if _, err := typedClient.Ccr.FollowInfo(r70CcrIdx).Do(ctx); err != nil {
			t.Fatalf("Ccr.FollowInfo failed: %v", err)
		}
		mark("Ccr.FollowInfo")
		if _, err := typedClient.Ccr.FollowStats(r70CcrIdx).Do(ctx); err != nil {
			t.Fatalf("Ccr.FollowStats failed: %v", err)
		}
		mark("Ccr.FollowStats")
		if _, err := typedClient.Ccr.PauseFollow(r70CcrIdx).Do(ctx); err != nil {
			t.Fatalf("Ccr.PauseFollow failed: %v", err)
		}
		mark("Ccr.PauseFollow")
		if _, err := typedClient.Ccr.ResumeFollow(r70CcrIdx).Do(ctx); err != nil {
			t.Fatalf("Ccr.ResumeFollow failed: %v", err)
		}
		mark("Ccr.ResumeFollow")
		if _, err := typedClient.Ccr.Unfollow(r70CcrIdx).Do(ctx); err != nil {
			t.Fatalf("Ccr.Unfollow failed: %v", err)
		}
		mark("Ccr.Unfollow")
		if _, err := typedClient.Ccr.ForgetFollower(r70CcrIdx).
			Raw(strings.NewReader(fmt.Sprintf(`{"follower_index":%q,"follower_index_uuid":"r70-uuid-1","leader_remote_cluster":"rc1","leader_index":%q}`, r70CcrIdx, idx))).Do(ctx); err != nil {
			t.Fatalf("Ccr.ForgetFollower failed: %v", err)
		}
		mark("Ccr.ForgetFollower")

		// 2. DanglingIndices (2): ImportDanglingIndex, DeleteDanglingIndex (404 expected via Perform)
		impResp, err := typedClient.DanglingIndices.ImportDanglingIndex("r70-missing-dangling-uuid").AcceptDataLoss(true).Perform(ctx)
		if err != nil {
			t.Fatalf("DanglingIndices.ImportDanglingIndex Perform failed: %v", err)
		}
		_, _ = io.ReadAll(impResp.Body)
		_ = impResp.Body.Close()
		if impResp.StatusCode != http.StatusNotFound {
			t.Fatalf("DanglingIndices.ImportDanglingIndex status = %d, want 404", impResp.StatusCode)
		}
		mark("DanglingIndices.ImportDanglingIndex")

		delDangResp, err := typedClient.DanglingIndices.DeleteDanglingIndex("r70-missing-dangling-uuid").AcceptDataLoss(true).Perform(ctx)
		if err != nil {
			t.Fatalf("DanglingIndices.DeleteDanglingIndex Perform failed: %v", err)
		}
		_, _ = io.ReadAll(delDangResp.Body)
		_ = delDangResp.Body.Close()
		if delDangResp.StatusCode != http.StatusNotFound {
			t.Fatalf("DanglingIndices.DeleteDanglingIndex status = %d, want 404", delDangResp.StatusCode)
		}
		mark("DanglingIndices.DeleteDanglingIndex")

		// 3. Core rethrottle & SearchMvt & Tasks.Cancel (5)
		for _, nm := range []string{r70ReSrc, r70ReDst} {
			if _, err := typedClient.Indices.Create(nm).Raw(strings.NewReader(`{"mappings":{"properties":{"name":{"type":"keyword"}}}}`)).Do(ctx); err != nil {
				t.Fatalf("Create %s failed: %v", nm, err)
			}
		}
		if _, err := typedClient.Create(r70ReSrc, "1").Document(map[string]any{"name": "a"}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create %s/1 failed: %v", r70ReSrc, err)
		}
		reRes, err := typedClient.Reindex().WaitForCompletion(false).
			Raw(strings.NewReader(fmt.Sprintf(`{"source":{"index":%q},"dest":{"index":%q}}`, r70ReSrc, r70ReDst))).Do(ctx)
		if err != nil || reRes.Task == nil || fmt.Sprintf("%v", reRes.Task) == "" {
			t.Fatalf("Reindex async failed: res=%+v err=%v", reRes, err)
		}
		reTaskID := fmt.Sprintf("%v", reRes.Task)
		if _, err := typedClient.ReindexRethrottle(reTaskID).RequestsPerSecond("250").Do(ctx); err != nil {
			t.Fatalf("ReindexRethrottle failed: %v", err)
		}
		mark("ReindexRethrottle")
		if _, err := typedClient.UpdateByQueryRethrottle(reTaskID).RequestsPerSecond("50").Do(ctx); err != nil {
			t.Fatalf("UpdateByQueryRethrottle failed: %v", err)
		}
		mark("UpdateByQueryRethrottle")
		if _, err := typedClient.DeleteByQueryRethrottle(reTaskID).RequestsPerSecond("-1").Do(ctx); err != nil {
			t.Fatalf("DeleteByQueryRethrottle failed: %v", err)
		}
		mark("DeleteByQueryRethrottle")
		if _, err := typedClient.Tasks.Cancel().Actions("*reindex").Do(ctx); err != nil {
			t.Fatalf("Tasks.Cancel failed: %v", err)
		}
		mark("Tasks.Cancel")

		if _, err := typedClient.Indices.Create(r70MvtIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"loc":{"type":"geo_point"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70MvtIdx, err)
		}
		if _, err := typedClient.Index(r70MvtIdx).Id("m1").
			Document(map[string]any{"loc": map[string]any{"lat": 37.7749, "lon": -122.4194}}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Index mvt doc failed: %v", err)
		}
		mvtResp, err := typedClient.SearchMvt(r70MvtIdx, "loc", "0", "0", "0").
			Header("Accept", "application/vnd.mapbox-vector-tile").
			Perform(ctx)
		if err != nil {
			t.Fatalf("SearchMvt Perform failed: %v", err)
		}
		_, _ = io.ReadAll(mvtResp.Body)
		_ = mvtResp.Body.Close()
		if mvtResp.StatusCode != http.StatusOK {
			t.Fatalf("SearchMvt status = %d, want 200", mvtResp.StatusCode)
		}
		mark("SearchMvt")

		// 4. Eql (3): Get, GetStatus, Delete
		if _, err := typedClient.Indices.Create(r70EqlIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"category":{"type":"keyword"}}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70EqlIdx, err)
		}
		if _, err := typedClient.Create(r70EqlIdx, "1").
			Document(map[string]any{"@timestamp": "2026-11-01T00:00:00Z", "event": map[string]any{"category": "process"}}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create eql doc failed: %v", err)
		}
		eqlRes, err := typedClient.Eql.Search(r70EqlIdx).KeepOnCompletion(true).
			Raw(strings.NewReader(`{"query":"process where true"}`)).Do(ctx)
		if err != nil || eqlRes.Id == nil || *eqlRes.Id == "" {
			t.Fatalf("Eql.Search(keep_on_completion) failed: res=%+v err=%v", eqlRes, err)
		}
		eqlID := *eqlRes.Id
		if _, err := typedClient.Eql.GetStatus(eqlID).Do(ctx); err != nil {
			t.Fatalf("Eql.GetStatus failed: %v", err)
		}
		mark("Eql.GetStatus")
		if _, err := typedClient.Eql.Get(eqlID).Do(ctx); err != nil {
			t.Fatalf("Eql.Get failed: %v", err)
		}
		mark("Eql.Get")
		if _, err := typedClient.Eql.Delete(eqlID).Do(ctx); err != nil {
			t.Fatalf("Eql.Delete failed: %v", err)
		}
		mark("Eql.Delete")

		// 5. Esql (2): AsyncQuery, AsyncQueryGet
		esqlRaw, err := typedClient.Esql.AsyncQuery().Format(esqlformat.Json).
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"FROM %s | LIMIT 2"}`, idx))).Do(ctx)
		if err != nil {
			t.Fatalf("Esql.AsyncQuery failed: %v", err)
		}
		var esqlParsed struct {
			ID string `json:"id"`
		}
		if uErr := json.Unmarshal(esqlRaw, &esqlParsed); uErr != nil || esqlParsed.ID == "" {
			t.Fatalf("Esql.AsyncQuery unexpected body %s: %v", string(esqlRaw), uErr)
		}
		mark("Esql.AsyncQuery")
		if _, err := typedClient.Esql.AsyncQueryGet(esqlParsed.ID).Do(ctx); err != nil {
			t.Fatalf("Esql.AsyncQueryGet failed: %v", err)
		}
		mark("Esql.AsyncQueryGet")

		// 6. Fleet (3) + Graph (1)
		if _, err := typedClient.Fleet.Search(idx).Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Fleet.Search failed: %v", err)
		}
		mark("Fleet.Search")
		if _, err := typedClient.Fleet.Msearch().Index(idx).Raw(strings.NewReader("{}\n{\"query\":{\"match_all\":{}}}\n")).Do(ctx); err != nil {
			t.Fatalf("Fleet.Msearch failed: %v", err)
		}
		mark("Fleet.Msearch")
		if _, err := typedClient.Fleet.GlobalCheckpoints(idx).Do(ctx); err != nil {
			t.Fatalf("Fleet.GlobalCheckpoints failed: %v", err)
		}
		mark("Fleet.GlobalCheckpoints")

		if _, err := typedClient.Graph.Explore(idx).Raw(strings.NewReader(`{"query":{"match_all":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Graph.Explore failed: %v", err)
		}
		mark("Graph.Explore")

		// 7. ILM (3): MoveToStep, Retry, MigrateToDataTiers
		if _, err := typedClient.Ilm.PutLifecycle(r70IlmPol).
			Raw(strings.NewReader(`{"policy":{"phases":{"hot":{"actions":{}},"warm":{"min_age":"1d","actions":{}}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Ilm.PutLifecycle failed: %v", err)
		}
		if _, err := typedClient.Indices.Create(r70IlmIdx).
			Raw(strings.NewReader(fmt.Sprintf(`{"settings":{"index.lifecycle.name":%q}}`, r70IlmPol))).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70IlmIdx, err)
		}
		if _, err := typedClient.Ilm.MoveToStep(r70IlmIdx).
			Raw(strings.NewReader(`{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"hot","action":"error","name":"ERROR"}}`)).Do(ctx); err != nil {
			t.Fatalf("Ilm.MoveToStep failed: %v", err)
		}
		mark("Ilm.MoveToStep")
		if _, err := typedClient.Ilm.Retry(r70IlmIdx).Do(ctx); err != nil {
			t.Fatalf("Ilm.Retry failed: %v", err)
		}
		mark("Ilm.Retry")
		if _, err := typedClient.Ilm.MigrateToDataTiers().DryRun(true).Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Ilm.MigrateToDataTiers failed: %v", err)
		}
		mark("Ilm.MigrateToDataTiers")

		// 8. Indices (10): AddBlock, PutTemplate, ExistsTemplate, GetTemplate, DeleteTemplate, Downsample, Unfreeze, MigrateToDataStream, ModifyDataStream, PromoteDataStream
		if _, err := typedClient.Indices.Create(r70BlkIdx).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70BlkIdx, err)
		}
		if _, err := typedClient.Indices.AddBlock(r70BlkIdx, "write").Do(ctx); err != nil {
			t.Fatalf("Indices.AddBlock failed: %v", err)
		}
		mark("Indices.AddBlock")
		if _, err := typedClient.Indices.Unfreeze(r70BlkIdx).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Indices.Unfreeze failed: %v", err)
		}
		mark("Indices.Unfreeze")

		if _, err := typedClient.Indices.PutTemplate(r70LegTpl). //nolint:staticcheck // intentionally testing deprecated ES 8.x API
										Raw(strings.NewReader(`{"index_patterns":["r70-leg-*"],"settings":{"number_of_shards":1}}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.PutTemplate failed: %v", err)
		}
		mark("Indices.PutTemplate")
		if okTpl, err := typedClient.Indices.ExistsTemplate(r70LegTpl).IsSuccess(ctx); err != nil || !okTpl {
			t.Fatalf("Indices.ExistsTemplate failed: ok=%v err=%v", okTpl, err)
		}
		mark("Indices.ExistsTemplate")
		if _, err := typedClient.Indices.GetTemplate().Name(r70LegTpl).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Indices.GetTemplate failed: %v", err)
		}
		mark("Indices.GetTemplate")
		if _, err := typedClient.Indices.DeleteTemplate(r70LegTpl).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Indices.DeleteTemplate failed: %v", err)
		}
		mark("Indices.DeleteTemplate")

		if _, err := typedClient.Indices.Create(r70TsSrc).Raw(strings.NewReader(`{
			"settings": {
				"index.mode": "time_series",
				"index.routing_path": ["service"],
				"index.time_series.start_time": "2026-11-01T00:00:00Z",
				"index.time_series.end_time": "2026-11-02T00:00:00Z"
			},
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"service": {"type": "keyword", "time_series_dimension": true},
					"cpu": {"type": "double", "time_series_metric": "gauge"}
				}
			}
		}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70TsSrc, err)
		}
		if _, err := typedClient.Index(r70TsSrc).Document(map[string]any{
			"@timestamp": "2026-11-01T10:15:00Z", "service": "api", "cpu": 42.5,
		}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Index ts doc failed: %v", err)
		}
		if _, err := typedClient.Indices.Downsample(r70TsSrc, r70TsDst).Raw(strings.NewReader(`{"fixed_interval":"1h"}`)).Do(ctx); err != nil {
			t.Fatalf("Indices.Downsample failed: %v", err)
		}
		mark("Indices.Downsample")

		if _, err := typedClient.Indices.PutIndexTemplate(r70MigTpl).Raw(strings.NewReader(fmt.Sprintf(`{
			"index_patterns": [%q],
			"data_stream": {},
			"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}}}}
		}`, r70MigStream))).Do(ctx); err != nil {
			t.Fatalf("PutIndexTemplate for migrate_to_data_stream failed: %v", err)
		}
		for _, nm := range []string{r70MigIdx1, r70MigIdx2} {
			if _, err := typedClient.Indices.Create(nm).
				Raw(strings.NewReader(`{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)).Do(ctx); err != nil {
				t.Fatalf("Create %s failed: %v", nm, err)
			}
		}
		if _, err := typedClient.Indices.UpdateAliases().Raw(strings.NewReader(fmt.Sprintf(`{
			"actions": [
				{"add": {"index": %q, "alias": %q, "is_write_index": false}},
				{"add": {"index": %q, "alias": %q, "is_write_index": true}}
			]
		}`, r70MigIdx1, r70MigStream, r70MigIdx2, r70MigStream))).Do(ctx); err != nil {
			t.Fatalf("UpdateAliases for migrate_to_data_stream failed: %v", err)
		}
		if _, err := typedClient.Indices.MigrateToDataStream(r70MigStream).Do(ctx); err != nil {
			t.Fatalf("Indices.MigrateToDataStream failed: %v", err)
		}
		mark("Indices.MigrateToDataStream")

		if _, err := typedClient.Indices.PutIndexTemplate(r70DsTpl).Raw(strings.NewReader(fmt.Sprintf(`{
			"index_patterns": ["logs-r70sdk%s*"],
			"data_stream": {},
			"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
		}`, sfx))).Do(ctx); err != nil {
			t.Fatalf("PutIndexTemplate ds failed: %v", err)
		}
		if _, err := typedClient.Indices.CreateDataStream(r70DsName).Do(ctx); err != nil {
			t.Fatalf("CreateDataStream failed: %v", err)
		}
		if _, err := typedClient.Index(r70DsName).Document(map[string]any{"@timestamp": "2026-01-01T00:00:00Z", "msg": "hi"}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Index ds failed: %v", err)
		}
		if _, err := typedClient.Indices.Rollover(r70DsName).Do(ctx); err != nil {
			t.Fatalf("Rollover ds failed: %v", err)
		}
		dsGet, err := typedClient.Indices.GetDataStream().Name(r70DsName).Do(ctx)
		if err != nil || len(dsGet.DataStreams) == 0 || len(dsGet.DataStreams[0].Indices) < 2 {
			t.Fatalf("GetDataStream failed: res=%+v err=%v", dsGet, err)
		}
		firstBacking := dsGet.DataStreams[0].Indices[0].IndexName
		if _, err := typedClient.Indices.ModifyDataStream().
			Raw(strings.NewReader(fmt.Sprintf(`{"actions":[{"remove_backing_index":{"data_stream":%q,"index":%q}}]}`, r70DsName, firstBacking))).Do(ctx); err != nil {
			t.Fatalf("Indices.ModifyDataStream failed: %v", err)
		}
		mark("Indices.ModifyDataStream")
		if _, err := typedClient.Indices.PromoteDataStream(r70DsName).Do(ctx); err != nil {
			t.Fatalf("Indices.PromoteDataStream failed: %v", err)
		}
		mark("Indices.PromoteDataStream")

		// 9. Inference (4): Put, Get, Inference, Delete
		if _, err := typedClient.Inference.Put(r70InfID).TaskType("text_embedding").
			Raw(strings.NewReader(`{"service":"elasticsearch","service_settings":{"model_id":".elser_model_2"}}`)).Do(ctx); err != nil {
			t.Fatalf("Inference.Put failed: %v", err)
		}
		mark("Inference.Put")
		if _, err := typedClient.Inference.Get().InferenceId(r70InfID).Do(ctx); err != nil {
			t.Fatalf("Inference.Get failed: %v", err)
		}
		mark("Inference.Get")
		if _, err := typedClient.Inference.Inference(r70InfID).TaskType("text_embedding").
			Raw(strings.NewReader(`{"input":"doris search proxy inference test"}`)).Do(ctx); err != nil {
			t.Fatalf("Inference.Inference failed: %v", err)
		}
		mark("Inference.Inference")
		if _, err := typedClient.Inference.Delete(r70InfID).Do(ctx); err != nil {
			t.Fatalf("Inference.Delete failed: %v", err)
		}
		mark("Inference.Delete")

		// 10. License (4): Post, PostStartBasic, PostStartTrial, Delete (isolated server so trial state starts clean)
		licSrv := proxy.NewServer("es_r70_lic", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{})
		licTS := httptest.NewServer(licSrv.Handler())
		defer licTS.Close()
		licClient, err := elasticsearch.NewTypedClient(elasticsearch.Config{
			Addresses: []string{licTS.URL},
			Transport: wireTransport,
		})
		if err != nil {
			t.Fatalf("NewTypedClient(licSrv) failed: %v", err)
		}
		if _, err := licClient.License.Post().Acknowledge(true).Raw(strings.NewReader(`{
			"licenses": [{
				"uid": "r70-lic-1",
				"type": "platinum",
				"issue_date_in_millis": 1700000000000,
				"expiry_date_in_millis": 4102444800000,
				"max_nodes": 1,
				"issued_to": "doris-es-proxy",
				"issuer": "elasticsearch",
				"signature": "sig"
			}]
		}`)).Do(ctx); err != nil {
			t.Fatalf("License.Post failed: %v", err)
		}
		mark("License.Post")
		if _, err := licClient.License.PostStartBasic().Acknowledge(true).Do(ctx); err != nil {
			t.Fatalf("License.PostStartBasic failed: %v", err)
		}
		mark("License.PostStartBasic")
		if _, err := licClient.License.PostStartTrial().Acknowledge(true).Do(ctx); err != nil {
			t.Fatalf("License.PostStartTrial failed: %v", err)
		}
		mark("License.PostStartTrial")
		if _, err := licClient.License.Delete().Do(ctx); err != nil {
			t.Fatalf("License.Delete failed: %v", err)
		}
		mark("License.Delete")

		// 11. Migration (1), Monitoring (1), Nodes (1)
		if _, err := typedClient.Migration.PostFeatureUpgrade().Do(ctx); err != nil {
			t.Fatalf("Migration.PostFeatureUpgrade failed: %v", err)
		}
		mark("Migration.PostFeatureUpgrade")

		if _, err := typedClient.Monitoring.Bulk().SystemId("beats").SystemApiVersion("8.15.5").Interval("10s").
			Raw(strings.NewReader("{\"index\":{\"_index\":\"_data\"}}\n{\"cluster_uuid\":\"r70-mon\"}\n")).Do(ctx); err != nil {
			t.Fatalf("Monitoring.Bulk failed: %v", err)
		}
		mark("Monitoring.Bulk")

		if _, err := typedClient.Nodes.ClearRepositoriesMeteringArchive("_all", "5").Do(ctx); err != nil {
			t.Fatalf("Nodes.ClearRepositoriesMeteringArchive failed: %v", err)
		}
		mark("Nodes.ClearRepositoriesMeteringArchive")

		// 12. Profiling (3): Stacktraces, Flamegraph, TopnFunctions
		if _, err := typedClient.Profiling.Stacktraces().Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Profiling.Stacktraces failed: %v", err)
		}
		mark("Profiling.Stacktraces")
		if _, err := typedClient.Profiling.Flamegraph().Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Profiling.Flamegraph failed: %v", err)
		}
		mark("Profiling.Flamegraph")
		if _, err := typedClient.Profiling.TopnFunctions().Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Profiling.TopnFunctions failed: %v", err)
		}
		mark("Profiling.TopnFunctions")

		// 13. Rollup (8): PutJob, GetJobs, StartJob, GetRollupCaps, GetRollupIndexCaps, RollupSearch, StopJob, DeleteJob
		if _, err := typedClient.Indices.Create(r70RuSeed).Raw(strings.NewReader(`{"mappings":{"_meta":{"_rollup":{"ver":1}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70RuSeed, err)
		}
		if _, err := typedClient.Indices.Create(r70RuSrc).
			Raw(strings.NewReader(`{"mappings":{"properties":{"@timestamp":{"type":"date"},"category":{"type":"keyword"},"amount":{"type":"double"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70RuSrc, err)
		}
		if _, err := typedClient.Create(r70RuSrc, "1").
			Document(map[string]any{"@timestamp": "2026-11-01T10:15:00Z", "category": "analytics", "amount": 100.0}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create rollup doc failed: %v", err)
		}
		ruBody := fmt.Sprintf(`{
			"index_pattern": %q,
			"rollup_index": %q,
			"cron": "0 */5 * * * ?",
			"page_size": 100,
			"groups": {
				"date_histogram": {"field": "@timestamp", "fixed_interval": "1h"},
				"terms": {"fields": ["category"]}
			},
			"metrics": [{"field": "amount", "metrics": ["sum", "min", "max", "avg", "value_count"]}]
		}`, r70RuSrc, r70RuDst)
		if _, err := typedClient.Rollup.PutJob(r70RuID).Raw(strings.NewReader(ruBody)).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.PutJob failed: %v", err)
		}
		mark("Rollup.PutJob")
		if _, err := typedClient.Rollup.GetJobs().Id(r70RuID).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.GetJobs failed: %v", err)
		}
		mark("Rollup.GetJobs")
		if _, err := typedClient.Rollup.StartJob(r70RuID).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.StartJob failed: %v", err)
		}
		mark("Rollup.StartJob")
		if _, err := typedClient.Rollup.GetRollupCaps().Id(r70RuSrc).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.GetRollupCaps failed: %v", err)
		}
		mark("Rollup.GetRollupCaps")
		if _, err := typedClient.Rollup.GetRollupIndexCaps(r70RuDst).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.GetRollupIndexCaps failed: %v", err)
		}
		mark("Rollup.GetRollupIndexCaps")
		if _, err := typedClient.Rollup.RollupSearch(r70RuDst).Raw(strings.NewReader(`{"size":0,"aggs":{"by_cat":{"terms":{"field":"category"}}}}`)).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.RollupSearch failed: %v", err)
		}
		mark("Rollup.RollupSearch")
		if _, err := typedClient.Rollup.StopJob(r70RuID).WaitForCompletion(true).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.StopJob failed: %v", err)
		}
		mark("Rollup.StopJob")
		if _, err := typedClient.Rollup.DeleteJob(r70RuID).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Rollup.DeleteJob failed: %v", err)
		}
		mark("Rollup.DeleteJob")

		// 14. Simulate (1), Snapshot (2: Clone, Restore)
		if _, err := typedClient.Simulate.Ingest().
			Raw(strings.NewReader(fmt.Sprintf(`{"docs":[{"_index":%q,"_source":{"title":"sim ingest doc"}}]}`, idx))).Do(ctx); err != nil {
			t.Fatalf("Simulate.Ingest failed: %v", err)
		}
		mark("Simulate.Ingest")

		if _, err := typedClient.Indices.Create(r70SnapSrc).Raw(strings.NewReader(`{"mappings":{"properties":{"title":{"type":"text"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70SnapSrc, err)
		}
		if _, err := typedClient.Create(r70SnapSrc, "1").Document(map[string]any{"title": "snap"}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create snap doc failed: %v", err)
		}
		if _, err := typedClient.Snapshot.CreateRepository(r70Repo).
			Raw(strings.NewReader(fmt.Sprintf(`{"type":"fs","settings":{"location":%q}}`, t.TempDir()))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.CreateRepository failed: %v", err)
		}
		if _, err := typedClient.Snapshot.Create(r70Repo, r70Snap).WaitForCompletion(true).
			Raw(strings.NewReader(fmt.Sprintf(`{"indices":%q,"include_global_state":false}`, r70SnapSrc))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Create failed: %v", err)
		}
		if _, err := typedClient.Snapshot.Clone(r70Repo, r70Snap, r70SnapClone).
			Raw(strings.NewReader(fmt.Sprintf(`{"indices":%q}`, r70SnapSrc))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Clone failed: %v", err)
		}
		mark("Snapshot.Clone")
		r70SnapResIdx = "r70_restored_" + sfx
		if _, err := typedClient.Snapshot.Restore(r70Repo, r70Snap).WaitForCompletion(true).
			Raw(strings.NewReader(fmt.Sprintf(`{"indices":%q,"rename_pattern":".+","rename_replacement":%q}`, r70SnapSrc, r70SnapResIdx))).Do(ctx); err != nil {
			t.Fatalf("Snapshot.Restore failed: %v", err)
		}
		mark("Snapshot.Restore")

		// 15. Sql (4): ClearCursor, GetAsync, GetAsyncStatus, DeleteAsync
		sqlCurRes, err := typedClient.Sql.Query().Format(sqlformat.Json).
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"SELECT title FROM \"%s\"","fetch_size":1}`, idx))).Do(ctx)
		if err != nil {
			t.Fatalf("Sql.Query(fetch_size=1) failed: %v", err)
		}
		if sqlCurRes.Cursor != nil && *sqlCurRes.Cursor != "" {
			if _, err := typedClient.Sql.ClearCursor().Raw(strings.NewReader(fmt.Sprintf(`{"cursor":%q}`, *sqlCurRes.Cursor))).Do(ctx); err != nil {
				t.Fatalf("Sql.ClearCursor failed: %v", err)
			}
			mark("Sql.ClearCursor")
		} else {
			if _, err := typedClient.Sql.ClearCursor().Raw(strings.NewReader(`{"cursor":"missing-cursor"}`)).Do(ctx); err != nil {
				t.Fatalf("Sql.ClearCursor failed: %v", err)
			}
			mark("Sql.ClearCursor")
		}
		sqlAsyncRes, err := typedClient.Sql.Query().Format(sqlformat.Json).
			Raw(strings.NewReader(fmt.Sprintf(`{"query":"SELECT title FROM \"%s\"","wait_for_completion_timeout":"10s"}`, idx))).Do(ctx)
		if err != nil || sqlAsyncRes.Id == nil || *sqlAsyncRes.Id == "" {
			t.Fatalf("Sql.Query(async) failed: res=%+v err=%v", sqlAsyncRes, err)
		}
		sqlAsyncID := *sqlAsyncRes.Id
		if _, err := typedClient.Sql.GetAsync(sqlAsyncID).Do(ctx); err != nil {
			t.Fatalf("Sql.GetAsync failed: %v", err)
		}
		mark("Sql.GetAsync")
		if _, err := typedClient.Sql.GetAsyncStatus(sqlAsyncID).Do(ctx); err != nil {
			t.Fatalf("Sql.GetAsyncStatus failed: %v", err)
		}
		mark("Sql.GetAsyncStatus")
		if _, err := typedClient.Sql.DeleteAsync(sqlAsyncID).Do(ctx); err != nil {
			t.Fatalf("Sql.DeleteAsync failed: %v", err)
		}
		mark("Sql.DeleteAsync")

		// 16. TextStructure (2) & Transform (3)
		if _, err := typedClient.TextStructure.FindFieldStructure().Index(idx).Field("title").Do(ctx); err != nil {
			t.Fatalf("TextStructure.FindFieldStructure failed: %v", err)
		}
		mark("TextStructure.FindFieldStructure")
		if _, err := typedClient.TextStructure.FindMessageStructure().
			Raw(strings.NewReader(`{"messages":["2026-11-01 INFO service started","2026-11-01 INFO request completed"]}`)).Do(ctx); err != nil {
			t.Fatalf("TextStructure.FindMessageStructure failed: %v", err)
		}
		mark("TextStructure.FindMessageStructure")

		if _, err := typedClient.Indices.Create(r70TfSrc).Raw(strings.NewReader(`{"mappings":{"properties":{"category":{"type":"keyword"},"amount":{"type":"double"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", r70TfSrc, err)
		}
		if _, err := typedClient.Create(r70TfSrc, "1").Document(map[string]any{"category": "analytics", "amount": 42.5}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create tf doc failed: %v", err)
		}
		tfBody := fmt.Sprintf(`{
			"description": "r70 transform",
			"source": {"index": [%q]},
			"dest": {"index": %q},
			"frequency": "1m",
			"settings": {"max_page_search_size": 500},
			"pivot": {"group_by": {"category": {"terms": {"field": "category"}}}, "aggregations": {"total_amount": {"sum": {"field": "amount"}}}}
		}`, r70TfSrc, r70TfDst)
		if _, err := typedClient.Transform.PutTransform(r70TfID).Raw(strings.NewReader(tfBody)).Do(ctx); err != nil {
			t.Fatalf("Transform.PutTransform failed: %v", err)
		}
		if _, err := typedClient.Transform.UpdateTransform(r70TfID).Raw(strings.NewReader(`{"description":"r70 updated"}`)).Do(ctx); err != nil {
			t.Fatalf("Transform.UpdateTransform failed: %v", err)
		}
		mark("Transform.UpdateTransform")
		if _, err := typedClient.Transform.StartTransform(r70TfID).Do(ctx); err != nil {
			t.Fatalf("Transform.StartTransform failed: %v", err)
		}
		if _, err := typedClient.Transform.ScheduleNowTransform(r70TfID).Do(ctx); err != nil {
			t.Fatalf("Transform.ScheduleNowTransform failed: %v", err)
		}
		mark("Transform.ScheduleNowTransform")
		if _, err := typedClient.Transform.UpgradeTransforms().Do(ctx); err != nil {
			t.Fatalf("Transform.UpgradeTransforms failed: %v", err)
		}
		mark("Transform.UpgradeTransforms")
		_, _ = typedClient.Transform.StopTransform(r70TfID).WaitForCompletion(true).Do(ctx)
		_, _ = typedClient.Transform.DeleteTransform(r70TfID).Do(ctx)

		// 17. Security remaining (33 endpoints)
		if _, err := typedClient.Security.PutUser(r70User).
			Raw(strings.NewReader(`{"password":"r70-password-1","roles":["viewer"],"full_name":"R70 User","email":"r70@example.com"}`)).Do(ctx); err != nil {
			t.Fatalf("Security.PutUser failed: %v", err)
		}
		if _, err := typedClient.Security.BulkPutRole().
			Raw(strings.NewReader(fmt.Sprintf(`{"roles":{%q:{"cluster":["monitor"]},%q:{"cluster":["all"]}}}`, r70BRoleA, r70BRoleB))).Do(ctx); err != nil {
			t.Fatalf("Security.BulkPutRole failed: %v", err)
		}
		mark("Security.BulkPutRole")
		if _, err := typedClient.Security.BulkDeleteRole().
			Raw(strings.NewReader(fmt.Sprintf(`{"names":[%q,%q]}`, r70BRoleA, r70BRoleB))).Do(ctx); err != nil {
			t.Fatalf("Security.BulkDeleteRole failed: %v", err)
		}
		mark("Security.BulkDeleteRole")

		akRes, err := typedClient.Security.CreateApiKey().Raw(strings.NewReader(fmt.Sprintf(`{"name":"r70_ak_%s"}`, sfx))).Do(ctx)
		if err != nil || akRes.Id == "" {
			t.Fatalf("Security.CreateApiKey failed: res=%+v err=%v", akRes, err)
		}
		r70AkID = akRes.Id
		if _, err := typedClient.Security.UpdateApiKey(r70AkID).Raw(strings.NewReader(`{"metadata":{"env":"r70"}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.UpdateApiKey failed: %v", err)
		}
		mark("Security.UpdateApiKey")
		if _, err := typedClient.Security.BulkUpdateApiKeys().Raw(strings.NewReader(fmt.Sprintf(`{"ids":[%q],"metadata":{"env":"r70-bulk"}}`, r70AkID))).Do(ctx); err != nil {
			t.Fatalf("Security.BulkUpdateApiKeys failed: %v", err)
		}
		mark("Security.BulkUpdateApiKeys")
		if _, err := typedClient.Security.ClearApiKeyCache(r70AkID).Do(ctx); err != nil {
			t.Fatalf("Security.ClearApiKeyCache failed: %v", err)
		}
		mark("Security.ClearApiKeyCache")
		_, _ = typedClient.Security.InvalidateApiKey().Raw(strings.NewReader(fmt.Sprintf(`{"ids":[%q]}`, r70AkID))).Do(ctx)
		r70AkID = ""

		grantRes, err := typedClient.Security.GrantApiKey().
			Raw(strings.NewReader(fmt.Sprintf(`{"grant_type":"password","username":%q,"password":"r70-password-1","api_key":{"name":"r70_granted_%s"}}`, r70User, sfx))).Do(ctx)
		if err != nil || grantRes.Id == "" {
			t.Fatalf("Security.GrantApiKey failed: res=%+v err=%v", grantRes, err)
		}
		r70GrantAkID = grantRes.Id
		mark("Security.GrantApiKey")

		ccRes, err := typedClient.Security.CreateCrossClusterApiKey().
			Raw(strings.NewReader(fmt.Sprintf(`{"name":"r70_cck_%s","access":{"search":[{"names":["*"]}]}}`, sfx))).Do(ctx)
		if err != nil || ccRes.Id == "" {
			t.Fatalf("Security.CreateCrossClusterApiKey failed: res=%+v err=%v", ccRes, err)
		}
		r70CcAkID = ccRes.Id
		mark("Security.CreateCrossClusterApiKey")
		if _, err := typedClient.Security.UpdateCrossClusterApiKey(r70CcAkID).Raw(strings.NewReader(`{"metadata":{"env":"cc-upd"}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.UpdateCrossClusterApiKey failed: %v", err)
		}
		mark("Security.UpdateCrossClusterApiKey")

		tokRes, err := typedClient.Security.GetToken().Raw(strings.NewReader(`{"grant_type":"client_credentials"}`)).Do(ctx)
		if err != nil || tokRes.AccessToken == "" {
			t.Fatalf("Security.GetToken failed: res=%+v err=%v", tokRes, err)
		}
		mark("Security.GetToken")
		if _, err := typedClient.Security.InvalidateToken().Raw(strings.NewReader(fmt.Sprintf(`{"token":%q}`, tokRes.AccessToken))).Do(ctx); err != nil {
			t.Fatalf("Security.InvalidateToken failed: %v", err)
		}
		mark("Security.InvalidateToken")

		if _, err := typedClient.Security.CreateServiceToken("elastic", "fleet-server").Name(r70SvcTok).Do(ctx); err != nil {
			t.Fatalf("Security.CreateServiceToken failed: %v", err)
		}
		mark("Security.CreateServiceToken")
		if _, err := typedClient.Security.GetServiceCredentials("elastic", "fleet-server").Do(ctx); err != nil {
			t.Fatalf("Security.GetServiceCredentials failed: %v", err)
		}
		mark("Security.GetServiceCredentials")
		if _, err := typedClient.Security.ClearCachedServiceTokens("elastic", "fleet-server", r70SvcTok).Do(ctx); err != nil {
			t.Fatalf("Security.ClearCachedServiceTokens failed: %v", err)
		}
		mark("Security.ClearCachedServiceTokens")
		if _, err := typedClient.Security.DeleteServiceToken("elastic", "fleet-server", r70SvcTok).Do(ctx); err != nil {
			t.Fatalf("Security.DeleteServiceToken failed: %v", err)
		}
		mark("Security.DeleteServiceToken")

		if _, err := typedClient.Security.EnrollKibana().Do(ctx); err != nil {
			t.Fatalf("Security.EnrollKibana failed: %v", err)
		}
		mark("Security.EnrollKibana")
		if _, err := typedClient.Security.EnrollNode().Do(ctx); err != nil {
			t.Fatalf("Security.EnrollNode failed: %v", err)
		}
		mark("Security.EnrollNode")

		profRes, err := typedClient.Security.ActivateUserProfile().
			Raw(strings.NewReader(fmt.Sprintf(`{"grant":{"user":{"username":%q,"roles":["analyst"]}}}`, r70ProfUser))).Do(ctx)
		if err != nil || profRes.Uid == "" {
			t.Fatalf("Security.ActivateUserProfile failed: res=%+v err=%v", profRes, err)
		}
		profUID := profRes.Uid
		mark("Security.ActivateUserProfile")
		if _, err := typedClient.Security.GetUserProfile(profUID).Do(ctx); err != nil {
			t.Fatalf("Security.GetUserProfile failed: %v", err)
		}
		mark("Security.GetUserProfile")
		if _, err := typedClient.Security.UpdateUserProfileData(profUID).
			Raw(strings.NewReader(`{"labels":{"team":"search"},"data":{"theme":"dark"}}`)).Do(ctx); err != nil {
			t.Fatalf("Security.UpdateUserProfileData failed: %v", err)
		}
		mark("Security.UpdateUserProfileData")
		if _, err := typedClient.Security.DisableUserProfile(profUID).Do(ctx); err != nil {
			t.Fatalf("Security.DisableUserProfile failed: %v", err)
		}
		mark("Security.DisableUserProfile")
		if _, err := typedClient.Security.EnableUserProfile(profUID).Do(ctx); err != nil {
			t.Fatalf("Security.EnableUserProfile failed: %v", err)
		}
		mark("Security.EnableUserProfile")
		if _, err := typedClient.Security.HasPrivilegesUserProfile().
			Raw(strings.NewReader(fmt.Sprintf(`{"uids":[%q],"privileges":{"cluster":["monitor"]}}`, profUID))).Do(ctx); err != nil {
			t.Fatalf("Security.HasPrivilegesUserProfile failed: %v", err)
		}
		mark("Security.HasPrivilegesUserProfile")
		if _, err := typedClient.Security.SuggestUserProfiles().
			Raw(strings.NewReader(fmt.Sprintf(`{"hint":{"text":%q,"labels":{"team":"search"}},"size":5}`, r70ProfUser))).Do(ctx); err != nil {
			t.Fatalf("Security.SuggestUserProfiles failed: %v", err)
		}
		mark("Security.SuggestUserProfiles")

		if _, err := typedClient.Security.UpdateSettings().Raw(strings.NewReader(`{"tokens.max_age":"1h"}`)).Do(ctx); err != nil {
			t.Fatalf("Security.UpdateSettings failed: %v", err)
		}
		mark("Security.UpdateSettings")

		oidcPrep, err := typedClient.Security.OidcPrepareAuthentication().Raw(strings.NewReader(`{"realm":"oidc1"}`)).Do(ctx)
		if err != nil {
			t.Fatalf("Security.OidcPrepareAuthentication failed: %v", err)
		}
		mark("Security.OidcPrepareAuthentication")
		oidcAuth, err := typedClient.Security.OidcAuthenticate().
			Raw(strings.NewReader(fmt.Sprintf(`{"redirect_uri":"https://app.example/cb?code=abc","state":%q}`, oidcPrep.State))).Do(ctx)
		if err != nil {
			t.Fatalf("Security.OidcAuthenticate failed: %v", err)
		}
		mark("Security.OidcAuthenticate")
		if _, err := typedClient.Security.OidcLogout().Raw(strings.NewReader(fmt.Sprintf(`{"token":%q}`, oidcAuth.AccessToken))).Do(ctx); err != nil {
			t.Fatalf("Security.OidcLogout failed: %v", err)
		}
		mark("Security.OidcLogout")

		if _, err := typedClient.Security.SamlPrepareAuthentication().Raw(strings.NewReader(`{"realm":"saml1"}`)).Do(ctx); err != nil {
			t.Fatalf("Security.SamlPrepareAuthentication failed: %v", err)
		}
		mark("Security.SamlPrepareAuthentication")
		samlAuth, err := typedClient.Security.SamlAuthenticate().Raw(strings.NewReader(`{"content":"PHNhbWw+","ids":["req1"]}`)).Do(ctx)
		if err != nil {
			t.Fatalf("Security.SamlAuthenticate failed: %v", err)
		}
		mark("Security.SamlAuthenticate")
		if _, err := typedClient.Security.SamlInvalidate().Raw(strings.NewReader(`{"query_string":"SAMLRequest=xyz"}`)).Do(ctx); err != nil {
			t.Fatalf("Security.SamlInvalidate failed: %v", err)
		}
		mark("Security.SamlInvalidate")
		if _, err := typedClient.Security.SamlLogout().Raw(strings.NewReader(fmt.Sprintf(`{"token":%q}`, samlAuth.AccessToken))).Do(ctx); err != nil {
			t.Fatalf("Security.SamlLogout failed: %v", err)
		}
		mark("Security.SamlLogout")
		samlCompResp, err := typedClient.Security.SamlCompleteLogout().Raw(strings.NewReader(`{}`)).Perform(ctx)
		if err != nil {
			t.Fatalf("Security.SamlCompleteLogout Perform failed: %v", err)
		}
		_, _ = io.ReadAll(samlCompResp.Body)
		_ = samlCompResp.Body.Close()
		if samlCompResp.StatusCode != http.StatusOK {
			t.Fatalf("Security.SamlCompleteLogout status = %d, want 200", samlCompResp.StatusCode)
		}
		mark("Security.SamlCompleteLogout")
		if _, err := typedClient.Security.SamlServiceProviderMetadata("saml1").Do(ctx); err != nil {
			t.Fatalf("Security.SamlServiceProviderMetadata failed: %v", err)
		}
		mark("Security.SamlServiceProviderMetadata")

		if len(covered) != 103 {
			t.Fatalf("expected 103 non-ML TypedClient endpoints covered in Round70_01, got %d (%v)", len(covered), covered)
		}
		t.Logf("Round70_01_TypedClientNonMLRemainingCoverage verified %d distinct TypedClient endpoints", len(covered))
		wireTransport.assertNoViolations(t, "Round70_01_TypedClientNonMLRemainingCoverage")
	})

	t.Run("Round70_02_TypedClientMLFullCoverage", func(t *testing.T) {
		covered := make(map[string]bool)
		mark := func(name string) {
			covered[name] = true
		}

		sfx := fmt.Sprintf("%d", time.Now().UnixNano())
		jobID := "r70_ml_job_" + sfx
		dfJobID := "r70_ml_df_job_" + sfx
		dfID := "r70_ml_df_" + sfx
		calID := "r70_ml_cal_" + sfx
		fltID := "r70_ml_flt_" + sfx
		mdlID := "r70_ml_mdl_" + sfx
		mdlAlias := "r70_ml_" + sfx + "_alias"
		dfaID := "r70_ml_dfa_" + sfx
		dfaSrcIdx := "r70_ml_dfa_src_" + sfx
		dfaDstIdx := "r70_ml_dfa_dst_" + sfx

		t.Cleanup(func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = typedClient.Ml.StopDataFrameAnalytics(dfaID).Force(true).AllowNoMatch(true).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteDataFrameAnalytics(dfaID).Force(true).Do(cleanCtx)
			_, _ = typedClient.Ml.StopTrainedModelDeployment(mdlID).AllowNoMatch(true).Force(true).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteTrainedModelAlias(mdlID, mdlAlias).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteTrainedModel(mdlID).Force(true).Do(cleanCtx)
			_, _ = typedClient.Ml.StopDatafeed(dfID).AllowNoMatch(true).Force(true).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteDatafeed(dfID).Force(true).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteCalendar(calID).Do(cleanCtx)
			_, _ = typedClient.Ml.DeleteFilter(fltID).Do(cleanCtx)
			for _, jid := range []string{jobID, dfJobID} {
				_, _ = typedClient.Ml.CloseJob(jid).Force(true).AllowNoMatch(true).Do(cleanCtx)
				_, _ = typedClient.Ml.DeleteJob(jid).Force(true).Do(cleanCtx)
			}
			for _, ix := range []string{dfaSrcIdx, dfaDstIdx} {
				_, _ = typedClient.Indices.Delete(ix).Do(cleanCtx)
			}
		})

		// 1. Cluster ML info, memory, validation, upgrade mode (6)
		if _, err := typedClient.Ml.Info().Do(ctx); err != nil {
			t.Fatalf("Ml.Info failed: %v", err)
		}
		mark("Ml.Info")
		if _, err := typedClient.Ml.GetMemoryStats().Do(ctx); err != nil {
			t.Fatalf("Ml.GetMemoryStats failed: %v", err)
		}
		mark("Ml.GetMemoryStats")
		if _, err := typedClient.Ml.EstimateModelMemory().
			Raw(strings.NewReader(`{"analysis_config":{"detectors":[{"function":"count"}]}}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.EstimateModelMemory failed: %v", err)
		}
		mark("Ml.EstimateModelMemory")
		if _, err := typedClient.Ml.Validate().
			Raw(strings.NewReader(`{"analysis_config":{"detectors":[{"function":"count"}]}}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.Validate failed: %v", err)
		}
		mark("Ml.Validate")
		if _, err := typedClient.Ml.ValidateDetector().Raw(strings.NewReader(`{"function":"count"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.ValidateDetector failed: %v", err)
		}
		mark("Ml.ValidateDetector")
		if _, err := typedClient.Ml.SetUpgradeMode().Enabled(false).Do(ctx); err != nil {
			t.Fatalf("Ml.SetUpgradeMode failed: %v", err)
		}
		mark("Ml.SetUpgradeMode")

		// 2. Anomaly detector job, results, forecast, snapshots lifecycle (23)
		if _, err := typedClient.Ml.PutJob(jobID).
			Raw(strings.NewReader(`{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp","time_format":"epoch_ms"}}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutJob failed: %v", err)
		}
		mark("Ml.PutJob")
		if _, err := typedClient.Ml.GetJobs().JobId(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetJobs failed: %v", err)
		}
		mark("Ml.GetJobs")
		if _, err := typedClient.Ml.GetJobStats().JobId(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetJobStats failed: %v", err)
		}
		mark("Ml.GetJobStats")
		if _, err := typedClient.Ml.UpdateJob(jobID).Raw(strings.NewReader(`{"description":"r70 updated job"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateJob failed: %v", err)
		}
		mark("Ml.UpdateJob")
		if _, err := typedClient.Ml.OpenJob(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.OpenJob failed: %v", err)
		}
		mark("Ml.OpenJob")
		if _, err := typedClient.Ml.PostData(jobID).Raw(strings.NewReader(`{"@timestamp":1700000000000,"value":42}`)).Do(ctx); err != nil { //nolint:staticcheck // intentionally testing deprecated ES 8.x API
			t.Fatalf("Ml.PostData failed: %v", err)
		}
		mark("Ml.PostData")
		if _, err := typedClient.Ml.FlushJob(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.FlushJob failed: %v", err)
		}
		mark("Ml.FlushJob")

		if _, err := typedClient.Ml.GetBuckets(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetBuckets failed: %v", err)
		}
		mark("Ml.GetBuckets")
		if _, err := typedClient.Ml.GetOverallBuckets(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetOverallBuckets failed: %v", err)
		}
		mark("Ml.GetOverallBuckets")
		if _, err := typedClient.Ml.GetRecords(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetRecords failed: %v", err)
		}
		mark("Ml.GetRecords")
		if _, err := typedClient.Ml.GetCategories(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetCategories failed: %v", err)
		}
		mark("Ml.GetCategories")
		if _, err := typedClient.Ml.GetInfluencers(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetInfluencers failed: %v", err)
		}
		mark("Ml.GetInfluencers")

		fcRes, err := typedClient.Ml.Forecast(jobID).Raw(strings.NewReader(`{}`)).Do(ctx)
		if err != nil || fcRes.ForecastId == "" {
			t.Fatalf("Ml.Forecast failed: res=%+v err=%v", fcRes, err)
		}
		mark("Ml.Forecast")
		if _, err := typedClient.Ml.DeleteForecast(jobID).ForecastId(fcRes.ForecastId).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteForecast failed: %v", err)
		}
		mark("Ml.DeleteForecast")

		if _, err := typedClient.Ml.GetModelSnapshots(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetModelSnapshots failed: %v", err)
		}
		mark("Ml.GetModelSnapshots")
		if _, err := typedClient.Ml.UpdateModelSnapshot(jobID, "1").Raw(strings.NewReader(`{"description":"r70 snap","retain":true}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateModelSnapshot failed: %v", err)
		}
		mark("Ml.UpdateModelSnapshot")
		if _, err := typedClient.Ml.UpgradeJobSnapshot(jobID, "1").Do(ctx); err != nil {
			t.Fatalf("Ml.UpgradeJobSnapshot failed: %v", err)
		}
		mark("Ml.UpgradeJobSnapshot")
		if _, err := typedClient.Ml.GetModelSnapshotUpgradeStats(jobID, "1").Do(ctx); err != nil {
			t.Fatalf("Ml.GetModelSnapshotUpgradeStats failed: %v", err)
		}
		mark("Ml.GetModelSnapshotUpgradeStats")
		if _, err := typedClient.Ml.RevertModelSnapshot(jobID, "1").Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.RevertModelSnapshot failed: %v", err)
		}
		mark("Ml.RevertModelSnapshot")
		if _, err := typedClient.Ml.DeleteModelSnapshot(jobID, "1").Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteModelSnapshot failed: %v", err)
		}
		mark("Ml.DeleteModelSnapshot")

		if _, err := typedClient.Ml.CloseJob(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.CloseJob failed: %v", err)
		}
		mark("Ml.CloseJob")
		if _, err := typedClient.Ml.ResetJob(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.ResetJob failed: %v", err)
		}
		mark("Ml.ResetJob")
		if _, err := typedClient.Ml.DeleteExpiredData().JobId(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteExpiredData failed: %v", err)
		}
		mark("Ml.DeleteExpiredData")
		if _, err := typedClient.Ml.DeleteJob(jobID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteJob failed: %v", err)
		}
		mark("Ml.DeleteJob")

		// 3. Datafeeds lifecycle (7)
		if _, err := typedClient.Ml.PutJob(dfJobID).
			Raw(strings.NewReader(`{"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},"data_description":{"time_field":"created_at"}}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutJob(df) failed: %v", err)
		}
		if _, err := typedClient.Ml.PutDatafeed(dfID).Raw(strings.NewReader(fmt.Sprintf(`{"job_id":%q,"indices":[%q]}`, dfJobID, idx))).Do(ctx); err != nil {
			t.Fatalf("Ml.PutDatafeed failed: %v", err)
		}
		mark("Ml.PutDatafeed")
		if _, err := typedClient.Ml.GetDatafeeds().DatafeedId(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetDatafeeds failed: %v", err)
		}
		mark("Ml.GetDatafeeds")
		if _, err := typedClient.Ml.GetDatafeedStats().DatafeedId(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetDatafeedStats failed: %v", err)
		}
		mark("Ml.GetDatafeedStats")
		if _, err := typedClient.Ml.PreviewDatafeed().DatafeedId(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.PreviewDatafeed failed: %v", err)
		}
		mark("Ml.PreviewDatafeed")
		if _, err := typedClient.Ml.OpenJob(dfJobID).Do(ctx); err != nil {
			t.Fatalf("Ml.OpenJob(df) failed: %v", err)
		}
		if _, err := typedClient.Ml.StartDatafeed(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.StartDatafeed failed: %v", err)
		}
		mark("Ml.StartDatafeed")
		if _, err := typedClient.Ml.UpdateDatafeed(dfID).Raw(strings.NewReader(`{"scroll_size":500}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateDatafeed failed: %v", err)
		}
		mark("Ml.UpdateDatafeed")
		if _, err := typedClient.Ml.StopDatafeed(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.StopDatafeed failed: %v", err)
		}
		mark("Ml.StopDatafeed")
		if _, err := typedClient.Ml.DeleteDatafeed(dfID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteDatafeed failed: %v", err)
		}
		mark("Ml.DeleteDatafeed")
		if _, err := typedClient.Ml.CloseJob(dfJobID).Do(ctx); err != nil {
			t.Fatalf("Ml.CloseJob(df) failed: %v", err)
		}

		// 4. Calendars & Filters lifecycle (12)
		if _, err := typedClient.Ml.PutCalendar(calID).Raw(strings.NewReader(`{"description":"r70 calendar"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutCalendar failed: %v", err)
		}
		mark("Ml.PutCalendar")
		if _, err := typedClient.Ml.GetCalendars().CalendarId(calID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetCalendars failed: %v", err)
		}
		mark("Ml.GetCalendars")
		if _, err := typedClient.Ml.PutCalendarJob(calID, dfJobID).Do(ctx); err != nil {
			t.Fatalf("Ml.PutCalendarJob failed: %v", err)
		}
		mark("Ml.PutCalendarJob")
		evRes, err := typedClient.Ml.PostCalendarEvents(calID).
			Raw(strings.NewReader(`{"events":[{"description":"maint","start_time":1700000000000,"end_time":1700003600000}]}`)).Do(ctx)
		if err != nil || len(evRes.Events) == 0 || evRes.Events[0].EventId == nil || *evRes.Events[0].EventId == "" {
			t.Fatalf("Ml.PostCalendarEvents failed: res=%+v err=%v", evRes, err)
		}
		evID := *evRes.Events[0].EventId
		mark("Ml.PostCalendarEvents")
		if _, err := typedClient.Ml.GetCalendarEvents(calID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetCalendarEvents failed: %v", err)
		}
		mark("Ml.GetCalendarEvents")
		if _, err := typedClient.Ml.DeleteCalendarEvent(calID, evID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteCalendarEvent failed: %v", err)
		}
		mark("Ml.DeleteCalendarEvent")
		if _, err := typedClient.Ml.DeleteCalendarJob(calID, dfJobID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteCalendarJob failed: %v", err)
		}
		mark("Ml.DeleteCalendarJob")
		if _, err := typedClient.Ml.DeleteCalendar(calID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteCalendar failed: %v", err)
		}
		mark("Ml.DeleteCalendar")
		_, _ = typedClient.Ml.DeleteJob(dfJobID).Do(ctx)

		if _, err := typedClient.Ml.PutFilter(fltID).Raw(strings.NewReader(`{"items":["10.0.0.1"],"description":"r70 flt"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutFilter failed: %v", err)
		}
		mark("Ml.PutFilter")
		if _, err := typedClient.Ml.GetFilters().FilterId(fltID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetFilters failed: %v", err)
		}
		mark("Ml.GetFilters")
		if _, err := typedClient.Ml.UpdateFilter(fltID).Raw(strings.NewReader(`{"add_items":["10.0.0.2"],"description":"r70 flt updated"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateFilter failed: %v", err)
		}
		mark("Ml.UpdateFilter")
		if _, err := typedClient.Ml.DeleteFilter(fltID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteFilter failed: %v", err)
		}
		mark("Ml.DeleteFilter")

		// 5. Trained models, aliases & deployments (13)
		if _, err := typedClient.Ml.PutTrainedModel(mdlID).
			Raw(strings.NewReader(`{"input":{"field_names":["title"]},"inference_config":{"text_embedding":{}}}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutTrainedModel failed: %v", err)
		}
		mark("Ml.PutTrainedModel")
		if _, err := typedClient.Ml.GetTrainedModels().ModelId(mdlID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetTrainedModels failed: %v", err)
		}
		mark("Ml.GetTrainedModels")
		if _, err := typedClient.Ml.PutTrainedModelDefinitionPart(mdlID, "0").Raw(strings.NewReader(`{"definition":"part0"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutTrainedModelDefinitionPart failed: %v", err)
		}
		mark("Ml.PutTrainedModelDefinitionPart")
		if _, err := typedClient.Ml.PutTrainedModelVocabulary(mdlID).Raw(strings.NewReader(`{"vocabulary":["hello","world"]}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.PutTrainedModelVocabulary failed: %v", err)
		}
		mark("Ml.PutTrainedModelVocabulary")
		if _, err := typedClient.Ml.PutTrainedModelAlias(mdlID, mdlAlias).Do(ctx); err != nil {
			t.Fatalf("Ml.PutTrainedModelAlias failed: %v", err)
		}
		mark("Ml.PutTrainedModelAlias")
		if _, err := typedClient.Ml.StartTrainedModelDeployment(mdlID).Raw(strings.NewReader(`{}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.StartTrainedModelDeployment failed: %v", err)
		}
		mark("Ml.StartTrainedModelDeployment")
		if _, err := typedClient.Ml.UpdateTrainedModelDeployment(mdlID).Raw(strings.NewReader(`{"number_of_allocations":2}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateTrainedModelDeployment failed: %v", err)
		}
		mark("Ml.UpdateTrainedModelDeployment")
		if _, err := typedClient.Ml.GetTrainedModelsStats().ModelId(mdlID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetTrainedModelsStats failed: %v", err)
		}
		mark("Ml.GetTrainedModelsStats")
		// Note: go-elasticsearch/v8 codegen unmarshals InferenceResponseResult.PredictedValue as [][]ScalarValue
		// for 1D text_embedding floats; use Perform to validate status 200 and schema.json wire conformance.
		infResp, err := typedClient.Ml.InferTrainedModel(mdlID).Raw(strings.NewReader(`{"docs":[{"title":"doris search"}]}`)).Perform(ctx)
		if err != nil {
			t.Fatalf("Ml.InferTrainedModel Perform failed: %v", err)
		}
		_, _ = io.ReadAll(infResp.Body)
		_ = infResp.Body.Close()
		if infResp.StatusCode != http.StatusOK {
			t.Fatalf("Ml.InferTrainedModel status = %d, want 200", infResp.StatusCode)
		}
		mark("Ml.InferTrainedModel")
		if _, err := typedClient.Ml.ClearTrainedModelDeploymentCache(mdlID).Do(ctx); err != nil {
			t.Fatalf("Ml.ClearTrainedModelDeploymentCache failed: %v", err)
		}
		mark("Ml.ClearTrainedModelDeploymentCache")
		if _, err := typedClient.Ml.StopTrainedModelDeployment(mdlID).Do(ctx); err != nil {
			t.Fatalf("Ml.StopTrainedModelDeployment failed: %v", err)
		}
		mark("Ml.StopTrainedModelDeployment")
		if _, err := typedClient.Ml.DeleteTrainedModelAlias(mdlID, mdlAlias).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteTrainedModelAlias failed: %v", err)
		}
		mark("Ml.DeleteTrainedModelAlias")
		if _, err := typedClient.Ml.DeleteTrainedModel(mdlID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteTrainedModel failed: %v", err)
		}
		mark("Ml.DeleteTrainedModel")

		// 6. Data frame analytics & evaluation (10)
		if _, err := typedClient.Indices.Create(dfaSrcIdx).
			Raw(strings.NewReader(`{"mappings":{"properties":{"actual":{"type":"double"},"predicted":{"type":"double"},"feature":{"type":"double"}}}}`)).Do(ctx); err != nil {
			t.Fatalf("Create %s failed: %v", dfaSrcIdx, err)
		}
		if _, err := typedClient.Create(dfaSrcIdx, "1").
			Document(map[string]any{"actual": 10.0, "predicted": 9.5, "feature": 1.0}).Refresh(refresh.True).Do(ctx); err != nil {
			t.Fatalf("Create dfa doc failed: %v", err)
		}
		if _, err := typedClient.Ml.PutDataFrameAnalytics(dfaID).
			Raw(strings.NewReader(fmt.Sprintf(`{"source":{"index":[%q]},"dest":{"index":%q},"analysis":{"regression":{"dependent_variable":"actual"}}}`, dfaSrcIdx, dfaDstIdx))).Do(ctx); err != nil {
			t.Fatalf("Ml.PutDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.PutDataFrameAnalytics")
		if _, err := typedClient.Ml.GetDataFrameAnalytics().Id(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.GetDataFrameAnalytics")
		if _, err := typedClient.Ml.GetDataFrameAnalyticsStats().Id(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.GetDataFrameAnalyticsStats failed: %v", err)
		}
		mark("Ml.GetDataFrameAnalyticsStats")
		if _, err := typedClient.Ml.ExplainDataFrameAnalytics().Id(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.ExplainDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.ExplainDataFrameAnalytics")
		if _, err := typedClient.Ml.PreviewDataFrameAnalytics().Id(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.PreviewDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.PreviewDataFrameAnalytics")
		if _, err := typedClient.Ml.UpdateDataFrameAnalytics(dfaID).Raw(strings.NewReader(`{"description":"r70 updated dfa"}`)).Do(ctx); err != nil {
			t.Fatalf("Ml.UpdateDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.UpdateDataFrameAnalytics")
		if _, err := typedClient.Ml.StartDataFrameAnalytics(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.StartDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.StartDataFrameAnalytics")
		if _, err := typedClient.Ml.StopDataFrameAnalytics(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.StopDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.StopDataFrameAnalytics")
		if _, err := typedClient.Ml.DeleteDataFrameAnalytics(dfaID).Do(ctx); err != nil {
			t.Fatalf("Ml.DeleteDataFrameAnalytics failed: %v", err)
		}
		mark("Ml.DeleteDataFrameAnalytics")
		if _, err := typedClient.Ml.EvaluateDataFrame().
			Raw(strings.NewReader(fmt.Sprintf(`{"index":%q,"evaluation":{"regression":{"actual_field":"actual","predicted_field":"predicted"}}}`, dfaSrcIdx))).Do(ctx); err != nil {
			t.Fatalf("Ml.EvaluateDataFrame failed: %v", err)
		}
		mark("Ml.EvaluateDataFrame")

		if len(covered) != 73 {
			t.Fatalf("expected 73 ML TypedClient endpoints covered in Round70_02, got %d (%v)", len(covered), covered)
		}
		t.Logf("Round70_02_TypedClientMLFullCoverage verified %d distinct TypedClient endpoints", len(covered))
		wireTransport.assertNoViolations(t, "Round70_02_TypedClientMLFullCoverage")
	})

	_ = types.NewTextProperty()
}
