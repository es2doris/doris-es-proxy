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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRound77_MixedCaseDorisDBMigrateSchemaAndDoctor(t *testing.T) {
	t.Parallel()

	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"orders":{"mappings":{"properties":{"id":{"type":"keyword"}}}}}`))
	}))
	defer esSrv.Close()

	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "out")
	var stdout, stderr bytes.Buffer
	if err := runMigrateSchemaSubcommandErr([]string{
		"--es-url", esSrv.URL,
		"--db", "ProdES",
		"--out-dir", outDir,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("runMigrateSchemaSubcommandErr failed: %v (stderr=%s)", err, stderr.String())
	}
	dbSQLBytes, err := os.ReadFile(filepath.Join(outDir, "00_create_database.sql"))
	if err != nil {
		t.Fatalf("read 00_create_database.sql: %v", err)
	}
	if !strings.Contains(string(dbSQLBytes), "CREATE DATABASE IF NOT EXISTS `ProdES`;") {
		t.Fatalf("expected mixed-case ProdES database in DDL, got:\n%s", string(dbSQLBytes))
	}
	tblSQLBytes, err := os.ReadFile(filepath.Join(outDir, "orders.sql"))
	if err != nil {
		t.Fatalf("read orders.sql: %v", err)
	}
	if !strings.Contains(string(tblSQLBytes), "`ProdES`.`orders`") {
		t.Fatalf("expected table DDL to match `ProdES`.`orders`, got:\n%s", string(tblSQLBytes))
	}
}
