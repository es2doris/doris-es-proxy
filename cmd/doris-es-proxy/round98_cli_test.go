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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRound98_CommonDDLFlagsParity(t *testing.T) {
	mappingJSON := `{"properties":{"title":{"type":"text"}}}`
	queryJSON := `{"query":{"match_all":{}}}`

	t.Run("ddl subcommand supports replication-allocation buckets-auto and store-row-column", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := runDDLSubcommandErr([]string{
			"--index=r98_ddl",
			"--doris-replication-allocation=tag.location.hot:2",
			"--doris-buckets-auto=true",
			"--doris-store-row-column=false",
		}, strings.NewReader(mappingJSON), &out, &errBuf)
		if err != nil {
			t.Fatalf("ddl failed: %v stderr=%s", err, errBuf.String())
		}
		ddl := out.String()
		for _, want := range []string{
			`"replication_allocation" = "tag.location.hot:2"`,
			"BUCKETS AUTO",
			`"store_row_column" = "false"`,
		} {
			if !strings.Contains(ddl, want) {
				t.Fatalf("ddl output missing %q:\n%s", want, ddl)
			}
		}
	})

	t.Run("ddl subcommand respects env vars for shared flags", func(t *testing.T) {
		t.Setenv("DORIS_REPLICATION_ALLOCATION", "tag.location.ssd:3")
		t.Setenv("DORIS_BUCKETS_AUTO", "true")
		t.Setenv("DORIS_STORE_ROW_COLUMN", "false")
		var out, errBuf bytes.Buffer
		err := runDDLSubcommandErr([]string{"--index=r98_env"}, strings.NewReader(mappingJSON), &out, &errBuf)
		if err != nil {
			t.Fatalf("ddl with env failed: %v stderr=%s", err, errBuf.String())
		}
		ddl := out.String()
		for _, want := range []string{
			`"replication_allocation" = "tag.location.ssd:3"`,
			"BUCKETS AUTO",
			`"store_row_column" = "false"`,
		} {
			if !strings.Contains(ddl, want) {
				t.Fatalf("ddl env output missing %q:\n%s", want, ddl)
			}
		}
	})

	t.Run("transpile subcommand emits shared DDL flags in json output", func(t *testing.T) {
		mapPath := filepath.Join(t.TempDir(), "map.json")
		if err := os.WriteFile(mapPath, []byte(mappingJSON), 0o600); err != nil {
			t.Fatalf("write mapping: %v", err)
		}
		var out, errBuf bytes.Buffer
		err := runTranspileSubcommandErr([]string{
			"--index=r98_tr",
			"--mapping=" + mapPath,
			"--format=json",
			"--doris-replication-allocation=tag.location.cold:1",
			"--doris-buckets-auto=true",
			"--doris-store-row-column=false",
		}, strings.NewReader(queryJSON), &out, &errBuf)
		if err != nil {
			t.Fatalf("transpile failed: %v stderr=%s", err, errBuf.String())
		}
		var parsed struct {
			CreateTableDDL string `json:"create_table_ddl"`
		}
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid transpile JSON: %v\n%s", err, out.String())
		}
		for _, want := range []string{
			`"replication_allocation" = "tag.location.cold:1"`,
			"BUCKETS AUTO",
			`"store_row_column" = "false"`,
		} {
			if !strings.Contains(parsed.CreateTableDDL, want) {
				t.Fatalf("transpile DDL missing %q:\n%s", want, parsed.CreateTableDDL)
			}
		}
	})

	t.Run("migrate-schema subcommand emits shared DDL flags", func(t *testing.T) {
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"r98_mig":{"mappings":{"properties":{"title":{"type":"text"}}}}}`))
		}))
		defer esSrv.Close()

		var out, errBuf bytes.Buffer
		err := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{
			"--es-url=" + esSrv.URL,
			"--doris-replication-allocation=tag.location.nvme:2",
			"--doris-buckets-auto=true",
			"--doris-store-row-column=false",
		}, &out, &errBuf)
		if err != nil {
			t.Fatalf("migrate-schema failed: %v stderr=%s", err, errBuf.String())
		}
		ddl := out.String()
		for _, want := range []string{
			`"replication_allocation" = "tag.location.nvme:2"`,
			"BUCKETS AUTO",
			`"store_row_column" = "false"`,
		} {
			if !strings.Contains(ddl, want) {
				t.Fatalf("migrate-schema DDL missing %q:\n%s", want, ddl)
			}
		}
	})

	t.Run("serve subcommand resolves shared DDL flags via cliDDLFlags", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var logBuf bytes.Buffer
		err := runServerErr(ctx, []string{
			"--listen=127.0.0.1:0",
			"--doris-db=r98_serve_db",
			"--in-memory",
			"--doris-replication-allocation=tag.location.ssd:2",
			"--doris-buckets-auto=true",
			"--doris-store-row-column=false",
		}, &logBuf, func(s *http.Server, _, _ string) error {
			defer cancel()
			putReq := httptest.NewRequest(http.MethodPut, "/r98_idx", strings.NewReader(`{"mappings":{"properties":{"title":{"type":"text"}}}}`))
			putReq.Header.Set("Content-Type", "application/json")
			putRec := httptest.NewRecorder()
			s.Handler.ServeHTTP(putRec, putReq)
			if putRec.Code >= 300 {
				return fmt.Errorf("PUT /r98_idx status=%d body=%s", putRec.Code, putRec.Body.String())
			}
			ddlReq := httptest.NewRequest(http.MethodGet, "/r98_idx/_doris/ddl?format=txt", nil)
			ddlRec := httptest.NewRecorder()
			s.Handler.ServeHTTP(ddlRec, ddlReq)
			if ddlRec.Code != http.StatusOK {
				return fmt.Errorf("GET /r98_idx/_doris/ddl status=%d body=%s", ddlRec.Code, ddlRec.Body.String())
			}
			ddl := ddlRec.Body.String()
			for _, want := range []string{
				`"replication_allocation" = "tag.location.ssd:2"`,
				"BUCKETS AUTO",
				`"store_row_column" = "false"`,
			} {
				if !strings.Contains(ddl, want) {
					return fmt.Errorf("serve DDL missing %q:\n%s", want, ddl)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("runServerErr failed: %v", err)
		}
	})
}

func TestRound98_MigrateSchemaRejectsReservedDatabaseDDLCollision(t *testing.T) {
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"00_create_database":{"mappings":{"properties":{"title":{"type":"text"}}}}}`))
	}))
	defer esSrv.Close()

	outDir := t.TempDir()
	var out, errBuf bytes.Buffer
	err := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{
		"--es-url=" + esSrv.URL,
		"--out-dir=" + outDir,
	}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "00_create_database.sql") || !strings.Contains(err.Error(), "<reserved database DDL>") {
		t.Fatalf("expected reserved database DDL collision error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outDir, "00_create_database.sql")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected 00_create_database.sql not to be written on collision, statErr=%v", statErr)
	}
}
