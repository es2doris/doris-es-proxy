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
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// startFakeMySQLDorisServer starts a minimal MySQL v10 protocol TCP listener
// that accepts root connections with no password, answers CREATE DATABASE with OK,
// and returns a single-row Doris version string for SELECT VERSION().
func startFakeMySQLDorisServer(t *testing.T, version string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	writePacket := func(conn net.Conn, seq byte, payload []byte) error {
		hdr := [4]byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), seq}
		if _, err := conn.Write(hdr[:]); err != nil {
			return err
		}
		_, err := conn.Write(payload)
		return err
	}
	readPacket := func(conn net.Conn) (byte, []byte, error) {
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return 0, nil, err
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return 0, nil, err
		}
		return hdr[3], buf, nil
	}
	writeLenEncStr := func(buf *bytes.Buffer, s string) {
		buf.WriteByte(byte(len(s)))
		buf.WriteString(s)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()

				// Initial HandshakeV10 packet.
				var hs bytes.Buffer
				hs.WriteByte(10)                   // protocol version
				hs.WriteString("8.0.32-doris\x00") // server version
				var connID [4]byte
				binary.LittleEndian.PutUint32(connID[:], 1)
				hs.Write(connID[:])
				hs.WriteString("12345678\x00") // auth-plugin-data-part-1 + filler
				// capability flags lower 2 bytes (CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH)
				hs.Write([]byte{0x0f, 0xa2})
				hs.WriteByte(33)             // utf8_general_ci
				hs.Write([]byte{0x02, 0x00}) // status flags (autocommit)
				hs.Write([]byte{0x08, 0x00}) // capability flags upper 2 bytes
				hs.WriteByte(21)             // auth plugin data len
				hs.Write(make([]byte, 10))   // reserved
				hs.WriteString("123456789012\x00")
				hs.WriteString("mysql_native_password\x00")
				if err := writePacket(c, 0, hs.Bytes()); err != nil {
					return
				}

				// Read client handshake response.
				seq, _, err := readPacket(c)
				if err != nil {
					return
				}
				// Send OK packet.
				okPkt := []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00}
				if err := writePacket(c, seq+1, okPkt); err != nil {
					return
				}

				// Command loop.
				for {
					seq, payload, err := readPacket(c)
					if err != nil || len(payload) == 0 {
						return
					}
					cmd := payload[0]
					switch cmd {
					case 0x01: // COM_QUIT
						return
					case 0x03: // COM_QUERY
						q := strings.ToUpper(string(payload[1:]))
						if strings.Contains(q, "VERSION") {
							s := seq + 1
							// Column count = 1
							if err := writePacket(c, s, []byte{0x01}); err != nil {
								return
							}
							s++
							// ColumnDefinition41
							var col bytes.Buffer
							writeLenEncStr(&col, "def")
							writeLenEncStr(&col, "")
							writeLenEncStr(&col, "")
							writeLenEncStr(&col, "")
							writeLenEncStr(&col, "VERSION()")
							writeLenEncStr(&col, "VERSION()")
							col.WriteByte(0x0c)                 // length of fixed fields
							col.Write([]byte{0x21, 0x00})       // charset utf8
							col.Write([]byte{0xff, 0x00, 0, 0}) // column length
							col.WriteByte(0xfd)                 // MYSQL_TYPE_VAR_STRING
							col.Write([]byte{0x00, 0x00})       // flags
							col.WriteByte(0x00)                 // decimals
							col.Write([]byte{0x00, 0x00})       // filler
							if err := writePacket(c, s, col.Bytes()); err != nil {
								return
							}
							s++
							// EOF packet
							if err := writePacket(c, s, []byte{0xfe, 0, 0, 0x02, 0}); err != nil {
								return
							}
							s++
							// Row data packet
							var row bytes.Buffer
							writeLenEncStr(&row, version)
							if err := writePacket(c, s, row.Bytes()); err != nil {
								return
							}
							s++
							// EOF packet
							if err := writePacket(c, s, []byte{0xfe, 0, 0, 0x02, 0}); err != nil {
								return
							}
						} else {
							if err := writePacket(c, seq+1, okPkt); err != nil {
								return
							}
						}
					default:
						if err := writePacket(c, seq+1, okPkt); err != nil {
							return
						}
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

type syncBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRound97CovTopupMain(t *testing.T) {
	t.Run("runDoctorSubcommandWithDriverCtx_nil_parentCtx", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		// Pass an invalid flag so it returns immediately after normalizing nil parentCtx.
		err := runDoctorSubcommandWithDriverCtx(nil, "mysql", []string{"--nonexistent-r97-flag"}, &stdout, &stderr) //nolint:staticcheck // intentionally testing nil parentCtx guard
		if err == nil {
			t.Fatal("expected flag parse error")
		}
	})

	t.Run("runMigrateSchemaSubcommandCtxErr_nil_ctx", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := runMigrateSchemaSubcommandCtxErr(nil, []string{"--nonexistent-r97-flag"}, &stdout, &stderr) //nolint:staticcheck // intentionally testing nil ctx guard
		if err == nil {
			t.Fatal("expected flag parse error")
		}
	})

	t.Run("runServerErr_startup_version_probe_succeeds", func(t *testing.T) {
		addr := startFakeMySQLDorisServer(t, "doris version doris-3.0.4")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var stderr syncBuf
		serving := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			errCh <- runServerErr(ctx, []string{
				"--listen", "127.0.0.1:0",
				"--doris-dsn", "root:@tcp(" + addr + ")/es_compat?timeout=1s&readTimeout=1s&writeTimeout=1s",
				"--doris-db", "es_compat",
				"--shutdown-drain-grace", "0s",
				"--shutdown-timeout", "1s",
			}, &stderr, func(s *http.Server, _, _ string) error {
				close(serving)
				<-ctx.Done()
				return http.ErrServerClosed
			})
		}()
		select {
		case <-serving:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for server start; stderr=%s", stderr.String())
		}
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("runServerErr returned error: %v (stderr=%s)", err, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for runServerErr shutdown")
		}
		if !strings.Contains(stderr.String(), "probed Apache Doris version") {
			t.Fatalf("expected version probe log in stderr, got:\n%s", stderr.String())
		}
	})

	t.Run("runServerErr_force_signal_during_drain_grace", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		var stderr syncBuf
		serving := make(chan struct{})
		errCh := make(chan error, 1)
		go func() {
			errCh <- runServerErr(ctx, []string{
				"--listen", "127.0.0.1:0",
				"--in-memory",
				"--shutdown-drain-grace", "5s",
				"--shutdown-timeout", "1s",
			}, &stderr, func(s *http.Server, _, _ string) error {
				close(serving)
				<-ctx.Done()
				// Keep serveDone open briefly so drain grace waits on forceCtx.Done().
				time.Sleep(500 * time.Millisecond)
				return http.ErrServerClosed
			})
		}()
		select {
		case <-serving:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for server start; stderr=%s", stderr.String())
		}
		cancel()
		// Wait until drain grace log appears, then send SIGTERM to trigger forceCtx.Done().
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(stderr.String(), "draining /readyz before HTTP shutdown") {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Give signal.NotifyContext a moment to register before signaling.
		time.Sleep(30 * time.Millisecond)
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatalf("syscall.Kill(SIGTERM) failed: %v", err)
		}
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("runServerErr returned error: %v (stderr=%s)", err, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for runServerErr after force SIGTERM")
		}
		if !strings.Contains(stderr.String(), "force shutdown signal received during drain grace") {
			t.Fatalf("expected force shutdown log, got:\n%s", stderr.String())
		}
	})
}
