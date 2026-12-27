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
	"net/url"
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
		if at := strings.LastIndexByte(redDSN, '@'); at >= 0 && strings.Contains(dsn, ":supersecret@") && strings.Contains(redDSN[:at], "supersecret") {
			t.Fatalf("redactDSN leaked password for %q: %q", dsn, redDSN)
		}
		redURL := redactURLCredentials(rawURL)
		if strings.ContainsAny(redURL, "\r\n") && !strings.ContainsAny(rawURL, "\r\n") {
			t.Fatalf("redactURLCredentials injected newline for %q", rawURL)
		}
		checkSingleURL := func(origPart, redPart string) {
			u, err := url.Parse(strings.TrimSpace(origPart))
			if err == nil && u.Scheme != "" && u.Host != "" {
				if u.User != nil {
					if _, hasOrigPw := u.User.Password(); hasOrigPw {
						ru, rErr := url.Parse(strings.TrimSpace(redPart))
						if rErr != nil {
							t.Fatalf("redactURLCredentials produced unparseable URL for %q: %q (%v)", origPart, redPart, rErr)
						}
						if ru.User != nil {
							if _, hasRedPw := ru.User.Password(); hasRedPw {
								t.Fatalf("redactURLCredentials leaked password for %q: %q", origPart, redPart)
							}
						}
					}
				}
				return
			}
			if at := strings.LastIndexByte(redPart, '@'); at >= 0 && strings.Contains(origPart, ":pass@") && strings.Contains(redPart[:at], "pass") {
				t.Fatalf("redactURLCredentials leaked password for %q: %q", origPart, redPart)
			}
		}
		origParts := strings.Split(rawURL, ",")
		redParts := strings.Split(redURL, ",")
		if len(origParts) > 1 && len(origParts) == len(redParts) {
			allHaveScheme := true
			for _, p := range origParts {
				if !strings.Contains(p, "://") {
					allHaveScheme = false
					break
				}
			}
			if allHaveScheme {
				for i := range origParts {
					checkSingleURL(origParts[i], redParts[i])
				}
			} else {
				checkSingleURL(rawURL, redURL)
			}
		} else {
			checkSingleURL(rawURL, redURL)
		}
		_, _, _, _, _ = resolveVectorANNConfig("auto", false, verStr)
	})
}
