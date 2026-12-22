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
	"strings"
	"testing"
)

func FuzzRound90_DorisSemverAndCLIDDLOptionParsers(f *testing.F) {
	f.Add("İİİdoris 4.1.3", "mysql://root:supersecret@127.0.0.1:9030/db", "https://user:pass@fe:8030")
	f.Add("5.7.99 Doris version doris-4.1.3-rc01", "root:pw@tcp(fe:9030)/es_db?timeout=5s", "http://fe:8030")
	f.Add("ſDoris 3.0.2", "", "://invalid")
	f.Add("8.0.32\r\nDoris", "user:s3cr3t@tcp(h:9030)/db", "https://tok:hidden@h:443/path")

	f.Fuzz(func(t *testing.T, verStr, dsn, rawURL string) {
		if len(verStr) > 128 || len(dsn) > 256 || len(rawURL) > 256 {
			return
		}
		maj, min, pat, ok := parseDorisSemver(verStr)
		if ok && (maj < 0 || min < 0 || pat < 0) {
			t.Fatalf("negative semver components for %q: %d.%d.%d", verStr, maj, min, pat)
		}
		_ = dorisSupportsUniqueKeyANN(verStr)
		redDSN := redactDSN(dsn)
		if strings.ContainsAny(redDSN, "\r\n") && !strings.ContainsAny(dsn, "\r\n") {
			t.Fatalf("redactDSN injected newline for %q", dsn)
		}
		if strings.Contains(dsn, ":supersecret@") && strings.Contains(redDSN, "supersecret") {
			t.Fatalf("redactDSN leaked password for %q: %q", dsn, redDSN)
		}
		redURL := redactURLCredentials(rawURL)
		if strings.Contains(rawURL, ":pass@") && strings.Contains(redURL, "pass@") {
			t.Fatalf("redactURLCredentials leaked password for %q: %q", rawURL, redURL)
		}
		_, _, _, _, _ = resolveVectorANNConfig("auto", false, verStr)
	})
}
