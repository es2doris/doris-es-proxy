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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzBM25WhereExtractorAndCacheKey(f *testing.F) {
	f.Add("SELECT `_id` FROM `db`.`t` WHERE (`__DORIS_DELETE_SIGN__` = 0) AND (`f__tenant` = 'acme') ORDER BY `_score` DESC LIMIT 10", "es_db", "articles", "f__title", "hello world", false)
	f.Add("SELECT * FROM (SELECT 1 WHERE x=1) `sub` WHERE `msg` = 'WHERE ORDER BY' LIMIT 5", "db2", "tbl2", "`f__body`", "don't stop", true)
	f.Add("", "", "", "", "", false)

	f.Fuzz(func(t *testing.T, sqlStr, db, table, field, termsStr string, caseSensitive bool) {
		pred := extractOuterWherePredicateR67(sqlStr)
		_ = normalizeBM25ModeR67(sqlStr)

		terms := strings.Fields(termsStr)
		reqs := dedupAndCapBM25ReqsR67([]transpiler.BM25QueryRequirement{
			{Field: field, ColExpr: "`" + strings.ReplaceAll(field, "`", "") + "`", CaseSensitive: caseSensitive, Terms: terms},
			{Field: field, ColExpr: "`" + strings.ReplaceAll(field, "`", "") + "`", CaseSensitive: !caseSensitive, Terms: terms},
		}, maxBM25TermsR67)

		totalTerms := 0
		for _, r := range reqs {
			totalTerms += len(r.Terms)
		}
		if totalTerms > maxBM25TermsR67 {
			t.Fatalf("dedupAndCapBM25ReqsR67 exceeded cap %d: got %d", maxBM25TermsR67, totalTerms)
		}

		k1 := buildBM25CacheKeyR67(db, table, pred, reqs)
		k2 := buildBM25CacheKeyR67(db, table, pred, reqs)
		if k1 != k2 {
			t.Fatalf("non-deterministic BM25 cache key")
		}
		_ = buildApproxBM25StatsR67(reqs, int64(len(sqlStr)))
	})
}

func FuzzCatalogSyncerDeltaParser(f *testing.F) {
	f.Add("index", "orders", `{"properties":{"title":{"type":"text"},"price":{"type":"double"}}}`, int64(1700000000000))
	f.Add("index", "dead_idx", "__DELETED__", int64(1700000000000000))
	f.Add("alias", "orders_alias", `{"targets":["orders"],"meta":{"orders":{"routing":"r1"}}}`, int64(12345))
	f.Add("template", "logs_tpl", `{"index_patterns":["logs-*"],"template":{"mappings":{"properties":{"msg":{"type":"keyword"}}}}}`, int64(0))
	f.Add("index_seq_state", "orders", `{"next_seq_no":42}`, int64(-1))
	f.Add("unknown_type", "x", "{bad json", int64(999))

	f.Fuzz(func(t *testing.T, entityType, entityKey, payloadJSON string, epoch int64) {
		if len(entityKey) > 512 {
			entityKey = entityKey[:512]
		}
		if entityKey == "" {
			entityKey = "idx_fuzz"
		}
		mb := NewMemoryBackend(false)
		srv := NewServer("es_fuzz", mb, transpiler.TranspilerOptions{})
		defer func() { _ = srv.Close(context.Background()) }()

		_ = mb.UpsertCatalogEntry(context.Background(), "es_fuzz", CatalogEntry{
			EntityType:     entityType,
			EntityKey:      entityKey,
			PayloadJSON:    payloadJSON,
			UpdatedEpochMs: epoch,
		})
		_ = compileCatalogIndexDeltaR67("es_fuzz", CatalogEntry{
			EntityType:     entityType,
			EntityKey:      entityKey,
			PayloadJSON:    payloadJSON,
			UpdatedEpochMs: epoch,
		})
		now := time.Now()
		if age := catalogEpochAgeMsR68(now, epoch); age < 0 {
			t.Fatalf("catalogEpochAgeMsR68 returned negative age %d for epoch=%d", age, epoch)
		}
		_ = catalogTombstoneCutoffEpochR68(now, 5*time.Minute, epoch)
		if err := srv.catalogSyncer.Sync(context.Background()); err != nil {
			t.Fatalf("catalogSyncer.Sync returned unexpected error for type=%q key=%q: %v", entityType, entityKey, err)
		}
	})
}

func FuzzObservabilityPromAndSQLCommentSanitizers(f *testing.F) {
	f.Add("GET", "/_cluster/health", "req-1\r\nEvil: 1", "00-abc-def-01/*comment*/;DROP", "opq\"\\id", 200)
	f.Add("PROPFIND\r\n", "/_wp-admin/login.php", "\x00\x1f\x7fabc", "tp", "op\n\r\t", 404)
	f.Add("", "/my_idx/_search", strings.Repeat("x", 300), "", "", 503)

	f.Fuzz(func(t *testing.T, method, rawPath, reqID, traceparent, opaqueID string, status int) {
		normMethod := normalizePromMethodLabelR68(method)
		switch normMethod {
		case "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "OTHER":
		default:
			t.Fatalf("unexpected method label %q", normMethod)
		}

		route := normalizePromRouteLabelR67(rawPath)
		escaped := escapePromLabelValueR67(route + reqID)
		for _, r := range escaped {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
				t.Fatalf("control rune %U survived escapePromLabelValueR67 in %q", r, escaped)
			}
		}

		sReqID := sanitizeRequestIDR67(reqID)
		if len(sReqID) > maxSanitizedRequestIDBytes {
			t.Fatalf("sanitizeRequestIDR67 exceeded cap: %d", len(sReqID))
		}

		ctx := WithTraceMeta(context.Background(), TraceMeta{
			Traceparent: traceparent,
			OpaqueID:    opaqueID,
			RequestID:   reqID,
		})
		outSQL := prependSQLTraceComment(ctx, "SELECT 1")
		if strings.HasPrefix(outSQL, "/* ") {
			endIdx := strings.Index(outSQL, " */ ")
			if endIdx < 0 {
				t.Fatalf("malformed SQL trace comment: %q", outSQL)
			}
			inner := outSQL[3:endIdx]
			if strings.Contains(inner, "*/") || strings.Contains(inner, "/*") || strings.ContainsAny(inner, ";'\"\r\n") {
				t.Fatalf("unsafe SQL trace comment body: %q", inner)
			}
		}

		m := newProxyMetricsR67()
		m.RecordHTTPRequest(method, rawPath, status, time.Millisecond)
	})
}

func FuzzDDLAndSQLBackendRewriters(f *testing.F) {
	f.Add(
		"SELECT `_id`, `_version`, `_source`, 1.0 AS `_score` FROM `es_db`.`orders` WHERE `__DORIS_DELETE_SIGN__` = 0 AND array_exists(_x -> CAST(_x AS INT) > 0, `f__arr`) AND `k` = 'a\\x1fb'",
		"root:pw@tcp(127.0.0.1:9030)/es_db?multiStatements=true&charset=utf8mb4",
		"orders.2026/01?bad=1",
		true,
		true,
	)
	f.Add(
		"(SELECT `_id`, `_version`, `_source`, 1.0 AS `_score` FROM `t1`) UNION ALL (SELECT `_id`, `_version`, `_source`, 1.0 AS `_score` FROM `t2`)",
		"mysql://invalid",
		strings.Repeat("x.", 100),
		false,
		true,
	)

	f.Fuzz(func(t *testing.T, querySQL, dsn, tableName string, includeRawDoc, includeRouting bool) {
		norm := NormalizeDorisSQL(querySQL)
		_, _ = injectHitsSelectColumns(norm, includeRawDoc, includeRouting)

		cleanDSN := ApplyDSNAuth(dsn, "u1", "p1")
		if strings.Contains(strings.ToLower(cleanDSN), "multistatements=true") {
			t.Fatalf("ApplyDSNAuth failed to strip multiStatements=true: %q", cleanDSN)
		}

		lbl := buildStreamLoadBatchLabelR68(tableName)
		if len(lbl) == 0 || len(lbl) > 128 {
			t.Fatalf("buildStreamLoadBatchLabelR68 invalid len %d (%q)", len(lbl), lbl)
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			if (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' && ch != '-' {
				t.Fatalf("invalid byte %q in batch label %q", ch, lbl)
			}
		}
	})
}
