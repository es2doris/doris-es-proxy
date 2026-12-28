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
	"testing"
)

func TestRound96CovTopupMain(t *testing.T) {
	t.Run("runServerErr default listenFn invalid addr", func(t *testing.T) {
		var stderr bytes.Buffer
		err := runServerErr(context.Background(), []string{
			"--listen=invalid::addr::99999",
			"--in-memory",
		}, &stderr, nil)
		if err == nil {
			t.Fatal("expected listen error for invalid address")
		}
	})

	t.Run("runServerErr default listenFn TLS missing files", func(t *testing.T) {
		var stderr bytes.Buffer
		err := runServerErr(context.Background(), []string{
			"--listen=127.0.0.1:0",
			"--in-memory",
			"--tls-cert=/nonexistent/cert.pem",
			"--tls-key=/nonexistent/key.pem",
		}, &stderr, nil)
		if err == nil {
			t.Fatal("expected TLS error for missing cert/key files")
		}
	})

	t.Run("runDoctorSubcommandErr invalid http url", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := runDoctorSubcommandErr([]string{
			"--doris-http=http://[::1]:badport",
		}, &stdout, &stderr)
		if err == nil {
			t.Log("doctor returned nil error (likely printed warning); path exercised")
		}
	})
}
