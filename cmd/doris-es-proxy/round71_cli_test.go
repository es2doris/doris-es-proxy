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
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRound71_ProbeSubcommand(t *testing.T) {
	t.Parallel()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()

	var out, errBuf bytes.Buffer
	if err := runCLI(context.Background(), []string{"probe", okSrv.URL + "/healthz"}, strings.NewReader(""), &out, &errBuf, nil); err != nil {
		t.Fatalf("probe 200 failed: %v (err=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "OK (HTTP 200)") {
		t.Fatalf("expected OK output, got %q", out.String())
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()

	out.Reset()
	errBuf.Reset()
	if err := runCLI(context.Background(), []string{"probe", "--timeout=1s", failSrv.URL + "/readyz"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected probe 503 to fail")
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	out.Reset()
	if err := runCLI(context.Background(), []string{"probe", "--insecure", tlsSrv.URL + "/healthz"}, strings.NewReader(""), &out, &errBuf, nil); err != nil {
		t.Fatalf("probe --insecure TLS failed: %v", err)
	}

	if err := runCLI(context.Background(), []string{"probe", "--timeout=0s", okSrv.URL}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected invalid timeout error")
	}
	if err := runCLI(context.Background(), []string{"probe", "ftp://127.0.0.1:9200/healthz"}, strings.NewReader(""), &out, &errBuf, nil); err == nil {
		t.Fatalf("expected invalid scheme error")
	}
}

func TestRound71_DoctorFEHTTPReportsAllUnhealthyEndpoints(t *testing.T) {
	t.Parallel()
	feOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer feOK.Close()

	feFailA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer feFailA.Close()

	feFailB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer feFailB.Close()

	endpoints := strings.Join([]string{feFailA.URL, feOK.URL, feFailB.URL}, ",")
	st, err := checkDoctorFEHTTP(context.Background(), endpoints, "root", "")
	if err == nil {
		t.Fatalf("expected multi-FE check to fail when 2 FEs are unhealthy")
	}
	if st == 0 || !strings.Contains(err.Error(), "2/3") || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected summary reporting all unhealthy FEs (2/3 with 503 and 500), got status=%d err=%v", st, err)
	}
}
