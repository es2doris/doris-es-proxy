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
	"errors"
	"net/http"
	"strings"
	"testing"
)

type failingWriterR96 struct{}

func (failingWriterR96) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRound96_CLIHardening(t *testing.T) {
	noopListen := func(*http.Server, string, string) error { return http.ErrServerClosed }

	t.Run("serve subcommand accepted", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := runCLI(context.Background(), []string{"serve", "--in-memory", "--listen=127.0.0.1:0"}, strings.NewReader(""), &out, &errBuf, noopListen); err != nil {
			t.Fatalf("expected serve subcommand to succeed, got: %v", err)
		}
	})

	t.Run("unknown positional subcommand rejected", func(t *testing.T) {
		for _, args := range [][]string{
			{"doctro"},
			{"healthcheck", "--listen=:9201"},
			{"--in-memory", "extra-pos"},
		} {
			var out, errBuf bytes.Buffer
			err := runCLI(context.Background(), args, strings.NewReader(""), &out, &errBuf, noopListen)
			if err == nil || !strings.Contains(err.Error(), "unexpected positional argument") {
				t.Fatalf("args=%v: expected unexpected positional argument error, got: %v", args, err)
			}
		}
	})

	t.Run("doctor validates doris-be-scheme", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := runCLI(context.Background(), []string{"doctor", "--doris-be-scheme=htps"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
			t.Fatalf("expected invalid --doris-be-scheme to fail in doctor")
		}
	})

	t.Run("transpile validates format and surfaces write error", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if err := runCLI(context.Background(), []string{"transpile", "--format=yaml"}, strings.NewReader(`{}`), &out, &errBuf, nil); err == nil || !strings.Contains(err.Error(), "invalid --format") {
			t.Fatalf("expected invalid --format error, got: %v", err)
		}
		if err := runCLI(context.Background(), []string{"transpile", "--format=json"}, strings.NewReader(`{}`), failingWriterR96{}, &errBuf, nil); err == nil || !strings.Contains(err.Error(), "write failed") {
			t.Fatalf("expected JSON write error propagation, got: %v", err)
		}
	})

	t.Run("redactDSN strips CR and LF", func(t *testing.T) {
		got := redactDSN("root:s3cr\r\net@tcp(127.0.0.1:9030)/\nline2")
		if strings.ContainsAny(got, "\r\n") || strings.Contains(got, "s3cr") {
			t.Fatalf("unexpected redactDSN output: %q", got)
		}
		gotNoAt := redactDSN("tcp(127.0.0.1:9030)/\r\n")
		if strings.ContainsAny(gotNoAt, "\r\n") {
			t.Fatalf("unexpected redactDSN no-at output: %q", gotNoAt)
		}
	})
}
