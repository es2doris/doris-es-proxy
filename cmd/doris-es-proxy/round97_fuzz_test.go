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
	"net/url"
	"strings"
	"testing"
)

func FuzzRound97_DoctorFEHTTPAndMigrateSchemaURLParsers(f *testing.F) {
	f.Add("http://127.0.0.1:8030", "http://127.0.0.1:9200", "logs-*", "root", "pw")
	f.Add("http://user:secret\r\n@127.0.0.1:8030,https://fe2:8443", "ftp://es.local:9200", "_all", "", "")
	f.Add("   ", "http://", "my-index", "u", "p")
	f.Add("http://[::1", "://bad", "a.b", "admin", "s3cr3t")
	f.Add("ftp://fe1:8030", "https://user:pass@es.local:9200/", "idx", "", "")

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	f.Fuzz(func(t *testing.T, feEndpoints, esURL, indexPattern, user, pass string) {
		if len(feEndpoints) > 256 || len(esURL) > 256 || len(indexPattern) > 128 || len(user) > 64 || len(pass) > 64 {
			return
		}

		// Redaction must never emit raw CR/LF characters.
		if redacted := redactURLCredentials(feEndpoints); strings.ContainsAny(redacted, "\r\n") {
			t.Fatalf("redactURLCredentials(%q) leaked CR/LF: %q", feEndpoints, redacted)
		}
		if redacted := redactURLCredentials(esURL); strings.ContainsAny(redacted, "\r\n") {
			t.Fatalf("redactURLCredentials(%q) leaked CR/LF: %q", esURL, redacted)
		}

		// Use a canceled context so valid URLs never hit the network during fuzzing.
		_, feErr := checkDoctorFEHTTP(canceledCtx, feEndpoints, user, pass)
		if feErr == nil {
			t.Fatalf("expected error from checkDoctorFEHTTP with canceled context for %q", feEndpoints)
		}

		var out, errBuf bytes.Buffer
		migErr := runMigrateSchemaSubcommandCtxErr(canceledCtx, []string{
			"--es-url=" + esURL,
			"--index=" + indexPattern,
		}, &out, &errBuf)
		if migErr == nil {
			t.Fatalf("expected error from runMigrateSchemaSubcommandCtxErr with canceled context for %q", esURL)
		}

		trimmedES := strings.TrimSpace(esURL)
		parsed, pErr := url.Parse(trimmedES)
		invalidES := pErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == ""
		if invalidES && !strings.Contains(migErr.Error(), "invalid --es-url") {
			t.Fatalf("esURL=%q: expected invalid --es-url error, got %v", esURL, migErr)
		}
	})
}
