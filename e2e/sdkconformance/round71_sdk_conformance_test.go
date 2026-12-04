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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/core/search"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/sortorder"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound71SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	_ string,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round71_01_TypedStateTransitions_OptimisticConcurrency_And_Delete", func(t *testing.T) {
		r71Idx := fmt.Sprintf("r71-sdk-state-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r71Idx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"title":    types.NewTextProperty(),
				"category": types.NewKeywordProperty(),
				"rank":     types.NewIntegerNumberProperty(),
			},
		}
		createRes, err := typedClient.Indices.Create(r71Idx).Mappings(mapping).Do(ctx)
		if err != nil || !createRes.Acknowledged {
			t.Fatalf("TypedClient Indices.Create(%s) failed: res=%+v err=%v", r71Idx, createRes, err)
		}

		// 1. Index -> Get
		doc := map[string]any{"title": "Initial Document", "category": "alpha", "rank": 10}
		idxRes, err := typedClient.Index(r71Idx).Id("doc-1").Document(doc).Refresh(refresh.True).Do(ctx)
		if err != nil || idxRes.Version_ != 1 {
			t.Fatalf("TypedClient Index failed: res=%+v err=%v", idxRes, err)
		}
		getRes, err := typedClient.Get(r71Idx, "doc-1").Do(ctx)
		if err != nil || !getRes.Found || getRes.SeqNo_ == nil || getRes.PrimaryTerm_ == nil {
			t.Fatalf("TypedClient Get failed: res=%+v err=%v", getRes, err)
		}
		seq0 := strconv.FormatInt(*getRes.SeqNo_, 10)
		term0 := strconv.FormatInt(*getRes.PrimaryTerm_, 10)

		// 2. Typed Update -> assert version & seq_no increment
		updRes, err := typedClient.Update(r71Idx, "doc-1").
			Doc(map[string]any{"title": "Updated Document", "rank": 20}).
			IfSeqNo(seq0).
			IfPrimaryTerm(term0).
			Refresh(refresh.True).
			Do(ctx)
		if err != nil || updRes.Version_ <= idxRes.Version_ {
			t.Fatalf("TypedClient CAS Update failed: res=%+v err=%v", updRes, err)
		}
		getAfter, err := typedClient.Get(r71Idx, "doc-1").Do(ctx)
		if err != nil || !getAfter.Found || getAfter.SeqNo_ == nil || *getAfter.SeqNo_ <= *getRes.SeqNo_ {
			t.Fatalf("expected _seq_no increment after Update, before=%v after=%+v err=%v", *getRes.SeqNo_, getAfter, err)
		}

		// 3. Stale IfSeqNo update fails (409)
		_, err = typedClient.Update(r71Idx, "doc-1").
			Doc(map[string]any{"rank": 99}).
			IfSeqNo(seq0).
			IfPrimaryTerm(term0).
			Do(ctx)
		if err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("expected 409 error on stale IfSeqNo Update, got %v", err)
		}

		// 4. Delete -> Get Found==false (404)
		delRes, err := typedClient.Delete(r71Idx, "doc-1").Refresh(refresh.True).Do(ctx)
		if err != nil || delRes.Id_ != "doc-1" {
			t.Fatalf("TypedClient Delete failed: res=%+v err=%v", delRes, err)
		}
		existsAfter, err := typedClient.Exists(r71Idx, "doc-1").IsSuccess(ctx)
		if err != nil || existsAfter {
			t.Fatalf("expected doc-1 Exists==false after Delete, got exists=%v err=%v", existsAfter, err)
		}

		wireTransport.assertNoViolations(t, "Round71_01_TypedStateTransitions_OptimisticConcurrency_And_Delete")
	})

	t.Run("Round71_02_TypedBulk_SearchAggs_And_PITPagination", func(t *testing.T) {
		r71BulkIdx := fmt.Sprintf("r71-sdk-bulk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r71BulkIdx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"kind":  types.NewKeywordProperty(),
				"score": types.NewIntegerNumberProperty(),
			},
		}
		if _, err := typedClient.Indices.Create(r71BulkIdx).Mappings(mapping).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r71BulkIdx, err)
		}

		// Typed Bulk with CreateOp, UpdateOp, DeleteOp (0 .Raw) + typed Search & Terms agg + PIT
		bulkReq := typedClient.Bulk().Index(r71BulkIdx).Refresh(refresh.True)
		for _, item := range []struct {
			id    string
			kind  string
			score int
		}{
			{"b1", "core", 30},
			{"b2", "core", 10},
			{"b3", "plugin", 20},
			{"b4", "ephemeral", 5},
		} {
			if err := bulkReq.CreateOp(types.CreateOperation{Id_: strPtr(item.id)}, map[string]any{"kind": item.kind, "score": item.score}); err != nil {
				t.Fatalf("CreateOp %s failed: %v", item.id, err)
			}
		}
		if bulkRes, err := bulkReq.Do(ctx); err != nil || bulkRes.Errors {
			t.Fatalf("Typed Bulk create failed: res=%+v err=%v", bulkRes, err)
		}

		mutBulk := typedClient.Bulk().Index(r71BulkIdx).Refresh(refresh.True)
		if err := mutBulk.UpdateOp(types.UpdateOperation{Id_: strPtr("b2")}, nil, &types.UpdateAction{Doc: json.RawMessage(`{"score":15}`)}); err != nil {
			t.Fatalf("UpdateOp b2 failed: %v", err)
		}
		if err := mutBulk.DeleteOp(types.DeleteOperation{Id_: strPtr("b4")}); err != nil {
			t.Fatalf("DeleteOp b4 failed: %v", err)
		}
		if mutRes, err := mutBulk.Do(ctx); err != nil || mutRes.Errors || len(mutRes.Items) != 2 {
			t.Fatalf("Typed Bulk update+delete failed: res=%+v err=%v", mutRes, err)
		}

		sRes, err := typedClient.Search().
			Index(r71BulkIdx).
			Request(&search.Request{
				Query: &types.Query{MatchAll: &types.MatchAllQuery{}},
				Aggregations: map[string]types.Aggregations{
					"by_kind": {
						Terms: &types.TermsAggregation{
							Field: strPtr("kind"),
						},
					},
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("Typed Search with Terms agg failed: %v", err)
		}
		if len(sRes.Hits.Hits) != 3 {
			t.Fatalf("expected 3 active docs after create/update/delete, got %d", len(sRes.Hits.Hits))
		}
		if sRes.Aggregations["by_kind"] == nil {
			t.Fatalf("expected non-nil by_kind aggregation")
		}

		// PIT + SearchAfter typed pagination
		pitRes, err := typedClient.OpenPointInTime(r71BulkIdx).KeepAlive("1m").Do(ctx)
		if err != nil || pitRes.Id == "" {
			t.Fatalf("OpenPointInTime failed: res=%+v err=%v", pitRes, err)
		}
		p1, err := typedClient.Search().Request(&search.Request{
			Size: intPtr(2),
			Pit:  &types.PointInTimeReference{Id: pitRes.Id},
			Sort: []types.SortCombinations{
				types.SortOptions{
					SortOptions: map[string]types.FieldSort{
						"score": {Order: &sortorder.Asc},
					},
				},
			},
		}).Do(ctx)
		if err != nil || len(p1.Hits.Hits) != 2 {
			t.Fatalf("PIT page1 failed: %v", err)
		}
		p2, err := typedClient.Search().Request(&search.Request{
			Size:        intPtr(2),
			Pit:         &types.PointInTimeReference{Id: pitRes.Id},
			SearchAfter: p1.Hits.Hits[1].Sort,
			Sort: []types.SortCombinations{
				types.SortOptions{
					SortOptions: map[string]types.FieldSort{
						"score": {Order: &sortorder.Asc},
					},
				},
			},
		}).Do(ctx)
		if err != nil || len(p2.Hits.Hits) != 1 || *p2.Hits.Hits[0].Id_ != "b1" {
			t.Fatalf("PIT page2 failed: hits=%+v err=%v", p2.Hits.Hits, err)
		}
		closeRes, err := typedClient.ClosePointInTime().Id(pitRes.Id).Do(ctx)
		if err != nil || !closeRes.Succeeded {
			t.Fatalf("ClosePointInTime failed: res=%+v err=%v", closeRes, err)
		}

		wireTransport.assertNoViolations(t, "Round71_02_TypedBulk_SearchAggs_And_PITPagination")
	})

	t.Run("Round71_03_ES9_And_OpenSearch3_WireHeaderConformance", func(t *testing.T) {
		srv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		srv.SetAllowTestFixtureAuth(true)
		ts := httptest.NewServer(srv.Handler())
		defer func() {
			ts.Close()
			_ = srv.Close(context.Background())
		}()

		httpClient := &http.Client{Timeout: 10 * time.Second}
		req9, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/", nil)
		req9.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=9")
		resp9, err := httpClient.Do(req9)
		if err != nil {
			t.Fatalf("ES 9 handshake req failed: %v", err)
		}
		body9, _ := io.ReadAll(resp9.Body)
		_ = resp9.Body.Close()
		var hs9 map[string]any
		_ = json.Unmarshal(body9, &hs9)
		ver9, _ := hs9["version"].(map[string]any)
		if resp9.StatusCode != http.StatusOK || ver9["number"] != "9.0.0" || ver9["lucene_version"] != "10.1.0" ||
			!strings.Contains(resp9.Header.Get("Content-Type"), "compatible-with=9") {
			t.Fatalf("unexpected ES 9 wire handshake: status=%d ct=%q ver=%#v", resp9.StatusCode, resp9.Header.Get("Content-Type"), ver9)
		}

		srv.SetESDistribution("opensearch")
		srv.SetTargetESVersion("3.0.0")
		reqOS, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/", nil)
		reqOS.Header.Set("Accept", "application/vnd.opensearch+json; compatible-with=3")
		respOS, err := httpClient.Do(reqOS)
		if err != nil {
			t.Fatalf("OpenSearch 3 handshake req failed: %v", err)
		}
		bodyOS, _ := io.ReadAll(respOS.Body)
		_ = respOS.Body.Close()
		var hsOS map[string]any
		_ = json.Unmarshal(bodyOS, &hsOS)
		verOS, _ := hsOS["version"].(map[string]any)
		if respOS.StatusCode != http.StatusOK || verOS["distribution"] != "opensearch" ||
			verOS["lucene_version"] != "10.1.0" || respOS.Header.Get("X-Elastic-Product") != "" {
			t.Fatalf("unexpected OpenSearch 3 wire handshake: status=%d hdr=%v ver=%#v", respOS.StatusCode, respOS.Header, verOS)
		}
	})
}
