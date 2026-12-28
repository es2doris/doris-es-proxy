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
	"net/http"
	"strings"
	"testing"
)

func FuzzRound96_CLISubcommandDispatchAndRedactDSNCRLF(f *testing.F) {
	f.Add("doctro", "--in-memory", "user:secret\r\n@tcp(127.0.0.1:9030)/", "htps", "yaml")
	f.Add("serve", "--bad-flag", "root:pw@tcp(127.0.0.1:9030)/", "http", "json")
	f.Add("healthcheck", "--listen=:0", "u:p@tcp(127.0.0.1:9030)/?a=1\nb=2", "https", "sql")
	f.Add("version", "", "no-at-sign\r\nline2", "", "SQL")

	noopListen := func(*http.Server, string, string) error { return http.ErrServerClosed }

	f.Fuzz(func(t *testing.T, subcmd, extraFlag, dsn, beScheme, format string) {
		if len(subcmd) > 64 || len(extraFlag) > 64 || len(dsn) > 256 || len(beScheme) > 32 || len(format) > 32 {
			return
		}
		redacted := redactDSN(dsn)
		if strings.ContainsAny(redacted, "\r\n") {
			t.Fatalf("redactDSN(%q) leaked CR/LF: %q", dsn, redacted)
		}
		if atIdx := strings.LastIndexByte(dsn, '@'); atIdx > 0 {
			before := strings.NewReplacer("\r", "", "\n", "").Replace(dsn[:atIdx])
			if colonIdx := strings.IndexByte(before, ':'); colonIdx >= 0 && colonIdx+1 < len(before) {
				pw := before[colonIdx+1:]
				if len(pw) >= 4 && strings.Contains(redacted, pw) {
					t.Fatalf("redactDSN(%q) leaked password %q in %q", dsn, pw, redacted)
				}
			}
		}

		var out, errBuf bytes.Buffer
		// Unknown non-flag subcommands must never silently start the server.
		if subcmd != "" && !strings.HasPrefix(subcmd, "-") && subcmd != "serve" &&
			subcmd != "version" && subcmd != "transpile" && subcmd != "ddl" &&
			subcmd != "doctor" && subcmd != "probe" && subcmd != "migrate-schema" && subcmd != "sleep" {
			err := runCLI(context.Background(), []string{subcmd, extraFlag}, strings.NewReader("{}"), &out, &errBuf, noopListen)
			if err == nil {
				t.Fatalf("expected unknown subcommand %q to return error", subcmd)
			}
		}

		normFmt := strings.ToLower(strings.TrimSpace(format))
		if normFmt != "" && normFmt != "sql" && normFmt != "json" {
			out.Reset()
			errBuf.Reset()
			if err := runCLI(context.Background(), []string{"transpile", "--format=" + format}, strings.NewReader("{}"), &out, &errBuf, noopListen); err == nil {
				t.Fatalf("expected invalid transpile --format=%q to return error", format)
			}
		}

		normBE := strings.ToLower(strings.TrimSpace(beScheme))
		if normBE != "" && normBE != "http" && normBE != "https" {
			out.Reset()
			errBuf.Reset()
			if err := runCLI(context.Background(), []string{"doctor", "--doris-be-scheme=" + beScheme}, strings.NewReader(""), &out, &errBuf, noopListen); err == nil {
				t.Fatalf("expected invalid doctor --doris-be-scheme=%q to return error", beScheme)
			}
		}
	})
}
