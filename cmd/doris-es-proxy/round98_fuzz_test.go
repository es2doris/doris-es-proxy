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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound98_MigrateSchemaOutDirAndCommonDDLFlags(f *testing.F) {
	f.Add("00_create_database", "tag.location.hot:2", true, false, "hnsw", "duplicate")
	f.Add("logs-v1", "  tag.location.ssd:3  ", false, true, "off", "unique")
	f.Add("00-create-database", "", true, true, "ivf", "duplicate")
	f.Add("my.index", "tag.location.a:1\"bad\\\r\n", false, false, "auto", "")
	f.Add("idx_safe", "", false, true, "invalid", "bogus")

	var payload atomic.Value
	payload.Store([]byte(`{}`))
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload.Load().([]byte))
	}))
	defer esSrv.Close()

	f.Fuzz(func(t *testing.T, idxName, replAlloc string, bucketsAuto, storeRowCol bool, annMode, keyModel string) {
		if len(idxName) > 128 || len(replAlloc) > 128 || len(annMode) > 32 || len(keyModel) > 32 {
			return
		}

		// 1. Common DDL flag registration & option resolution must never panic and must normalize allocation / explicit store_row_column.
		fs := flag.NewFlagSet("fuzz-r98", flag.ContinueOnError)
		fs.SetOutput(&bytes.Buffer{})
		ddlFlags := registerCommonDDLFlags(fs)
		args := []string{
			"--doris-replication-allocation=" + replAlloc,
			"--doris-vector-ann=" + annMode,
			"--doris-table-key-model=" + keyModel,
		}
		if bucketsAuto {
			args = append(args, "--doris-buckets-auto=true")
		}
		if storeRowCol {
			args = append(args, "--doris-store-row-column=true")
		} else {
			args = append(args, "--doris-store-row-column=false")
		}
		if err := fs.Parse(args); err == nil {
			opts, _, _, buildErr := ddlFlags.buildDDLOptions(false)
			if buildErr == nil {
				if opts.ReplicationAllocation != strings.TrimSpace(replAlloc) {
					t.Fatalf("ReplicationAllocation = %q, want trimmed %q", opts.ReplicationAllocation, strings.TrimSpace(replAlloc))
				}
				if opts.BucketsAuto != bucketsAuto {
					t.Fatalf("BucketsAuto = %v, want %v", opts.BucketsAuto, bucketsAuto)
				}
				if opts.StoreRowColumn == nil || *opts.StoreRowColumn != storeRowCol {
					t.Fatalf("StoreRowColumn = %v, want %v", opts.StoreRowColumn, storeRowCol)
				}
			}
		}

		// 2. migrate-schema --out-dir must never overwrite 00_create_database.sql or emit files outside outDir.
		if idxName == "" || strings.HasPrefix(idxName, ".") || !utf8.ValidString(idxName) {
			return
		}
		body, err := json.Marshal(map[string]any{
			idxName: map[string]any{
				"mappings": map[string]any{
					"properties": map[string]any{
						"title": map[string]any{"type": "text"},
					},
				},
			},
		})
		if err != nil {
			return
		}
		payload.Store(body)

		outDir := t.TempDir()
		var out, errBuf bytes.Buffer
		migErr := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{
			"--es-url=" + esSrv.URL,
			"--out-dir=" + outDir,
		}, &out, &errBuf)
		sanitized := schema.SanitizeDorisIdentifier(idxName) + ".sql"
		if sanitized == "00_create_database.sql" {
			if migErr == nil {
				t.Fatalf("idxName=%q sanitized to 00_create_database.sql without error", idxName)
			}
			return
		}
		if migErr == nil {
			dbPath := filepath.Join(outDir, "00_create_database.sql")
			dbContent, readErr := os.ReadFile(dbPath)
			if readErr != nil {
				t.Fatalf("expected 00_create_database.sql for idxName=%q, err=%v", idxName, readErr)
			}
			if !strings.Contains(string(dbContent), "CREATE DATABASE IF NOT EXISTS") {
				t.Fatalf("00_create_database.sql corrupted for idxName=%q: %s", idxName, string(dbContent))
			}
		}
	})
}
