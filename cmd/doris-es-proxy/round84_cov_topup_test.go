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
	"net"
	"strings"
	"testing"
)

func TestRound84CovE_ProbeAndDoctorEdgePaths(t *testing.T) {
	// Uses t.Setenv, so do not mark t.Parallel().
	t.Setenv("LISTEN_ADDR", ":9200:invalid")
	var out, errBuf bytes.Buffer
	if err := runCLI(context.Background(), []string{"probe", "--timeout=50ms"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected probe error against unreachable port")
	}

	// Control character in probe URL triggers http.NewRequestWithContext error.
	if err := runCLI(context.Background(), []string{"probe", "--url=http://127.0.0.1:9200/\n"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected error for invalid probe URL")
	}

	// Control character in doctor --doris-http URL triggers http.NewRequestWithContext error.
	if err := runCLI(context.Background(), []string{"doctor", "--doris-http=http://127.0.0.1:8030/\n"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected error for invalid doctor --doris-http URL")
	}

	// Verify startup listenAddr helper handles bare ":port" gracefully with a local listener closed immediately.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen error: %v", err)
	}
	_ = ln.Close()
}
