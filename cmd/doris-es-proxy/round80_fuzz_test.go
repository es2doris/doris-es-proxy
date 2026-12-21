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
	"io"
	"strings"
	"testing"
)

func FuzzRound80CLIRedactAndFlagParsing(f *testing.F) {
	f.Add("user:s3cr3t@tcp(127.0.0.1:9030)/es_proxy", "http://admin:p@ss@127.0.0.1:8030/api", "4.1.0-rc01", `{"properties":{"title":{"type":"text"},"vec":{"type":"dense_vector","dims":4}}}`, "duplicate", uint8(0))
	f.Add("no_creds_dsn", "https://example.com:8443/path?token=abc", "3.0.4", `{"mappings":{"properties":{"id":{"type":"keyword"}}}}`, "unique", uint8(1))
	f.Add("", "://bad[url", "doris-4.1.2-release", `{invalid`, "auto", uint8(2))

	f.Fuzz(func(t *testing.T, dsn, rawURL, ver, mappingJSON, keyModel string, allowMask uint8) {
		if len(dsn) > 1024 || len(rawURL) > 1024 || len(ver) > 256 || len(mappingJSON) > 4096 || len(keyModel) > 64 {
			return
		}
		rd := redactDSN(dsn)
		if strings.Contains(dsn, ":s3cr3t@") && strings.Contains(rd, "s3cr3t") {
			t.Fatalf("redactDSN leaked password in %q -> %q", dsn, rd)
		}
		ru := redactURLCredentials(rawURL)
		if strings.Contains(rawURL, "://admin:p@ss@") && strings.Contains(ru, "p@ss") {
			t.Fatalf("redactURLCredentials leaked password in %q -> %q", rawURL, ru)
		}
		_, _, _, _ = parseDorisSemver(ver)
		_ = dorisSupportsUniqueKeyANN(ver)
		_, _ = normalizeBM25ModeCLI(keyModel)
		_, _ = normalizeDorisTableKeyModelCLI(keyModel)
		_, _ = normalizeAutoPartitionIntervalCLI(keyModel)
		_, _ = normalizeESDistributionCLI(keyModel)
		_, _ = normalizeBESchemeCLI(keyModel)
		_, _, _, _, _ = resolveVectorANNConfig(keyModel, allowMask%2 == 0, keyModel)
		_ = splitCommaTrimmedCLI(dsn)
		_, _ = parseMappingJSON([]byte(mappingJSON))

		if allowMask%4 == 0 && len(mappingJSON) <= 1024 {
			var out, errBuf bytes.Buffer
			_ = runTranspileSubcommandErr([]string{"--index", "logs", "--query", dsn}, strings.NewReader(""), &out, &errBuf)
			_ = runDDLSubcommandErr([]string{"--index", "logs"}, strings.NewReader(mappingJSON), &out, io.Discard)
		}
	})
}
