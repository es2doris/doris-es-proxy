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
	"io"
	"testing"
	"time"
)

func FuzzRound88_ProbeEnvURLAndMigrateSchemaParsers(f *testing.F) {
	f.Add("json", "info", "5s", "http://127.0.0.1:1")
	f.Add("text", "debug", "100ms", "https://example.invalid:9200")
	f.Add("badfmt", "trace", "not-a-dur", "://bad-url")
	f.Add("", "warn", "-1s", "0s")

	f.Fuzz(func(t *testing.T, logFmt, logLvl, durStr, rawURL string) {
		if len(logFmt) > 32 || len(logLvl) > 32 || len(durStr) > 32 || len(rawURL) > 128 {
			return
		}
		var buf bytes.Buffer
		_, _ = buildSlogLogger(logFmt, logLvl, &buf)
		_ = envDurationOrDefault("DORIS_ES_PROXY_FUZZ_UNSET_R88", time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_ = runSleepSubcommandErr(ctx, []string{durStr})
		// Positional URL arg (runProbeSubcommandErr has no -url flag).
		// Restrict to non-routable/malformed inputs so fuzzing never dials live hosts.
		if rawURL == "" || rawURL[0] == ':' || rawURL[0] == '-' {
			_ = runProbeSubcommandErr(ctx, []string{"-timeout", "10ms", rawURL}, io.Discard, io.Discard)
		}
		if _, err := buildSlogLogger(logFmt, logLvl, &buf); logFmt == "json" && logLvl == "info" && err != nil {
			t.Fatalf("expected buildSlogLogger(json, info) to succeed, got %v", err)
		}
	})
}
