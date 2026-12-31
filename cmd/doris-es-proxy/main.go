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
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	_ "github.com/go-sql-driver/mysql"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

var version = "v0.54.0"

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func envBoolOrDefault(key string, fallback bool) bool {
	val := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch val {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envIntOrDefault(key string, fallback int) int {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil {
			return parsed
		}
	}
	return fallback
}

func envDurationOrDefault(key string, fallback time.Duration) time.Duration {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		if parsed, err := time.ParseDuration(val); err == nil {
			return parsed
		}
	}
	return fallback
}

func redactDSN(dsn string) string {
	clean := strings.NewReplacer("\r", "", "\n", "").Replace(dsn)
	atIdx := strings.LastIndexByte(clean, '@')
	if atIdx <= 0 {
		return clean
	}
	colonIdx := strings.IndexByte(clean[:atIdx], ':')
	if colonIdx < 0 || colonIdx+1 == atIdx {
		return clean
	}
	return clean[:colonIdx+1] + "***" + clean[atIdx:]
}

func redactURLCredentials(rawURL string) string {
	trimmed := strings.NewReplacer("\n", "", "\r", "").Replace(strings.TrimSpace(rawURL))
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, ",") {
		parts := strings.Split(trimmed, ",")
		multiURL := true
		for _, part := range parts {
			if !strings.Contains(strings.TrimSpace(part), "://") {
				multiURL = false
				break
			}
		}
		if multiURL {
			redacted := make([]string, 0, len(parts))
			for _, part := range parts {
				redacted = append(redacted, redactURLCredentials(part))
			}
			return strings.Join(redacted, ",")
		}
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User != nil {
			if uname := u.User.Username(); uname != "" {
				u.User = url.User(uname)
			} else {
				u.User = nil
			}
		}
		return u.String()
	}
	return redactDSN(trimmed)
}

func buildSlogLogger(format, level string, out io.Writer) (*slog.Logger, error) {
	if out == nil {
		out = os.Stderr
	}
	var slogLevel slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		slogLevel = slog.LevelInfo
	case "debug":
		slogLevel = slog.LevelDebug
	case "warn":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q: must be one of debug, info, warn, error", level)
	}
	opts := &slog.HandlerOptions{Level: slogLevel}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "json":
		return slog.New(slog.NewJSONHandler(out, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(out, opts)), nil
	default:
		return nil, fmt.Errorf("invalid --log-format %q: must be one of json, text", format)
	}
}

func normalizeBM25ModeCLI(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", proxy.BM25ModeAuto:
		return proxy.BM25ModeAuto, nil
	case proxy.BM25ModeDorisScore:
		return proxy.BM25ModeDorisScore, nil
	case proxy.BM25ModeExactCorpusScan:
		return proxy.BM25ModeExactCorpusScan, nil
	case proxy.BM25ModeApprox:
		return proxy.BM25ModeApprox, nil
	default:
		return "", fmt.Errorf("invalid --bm25-mode %q: must be one of auto, doris-score, exact-corpus-scan, approx", mode)
	}
}

func normalizeDorisTableKeyModelCLI(mode string) (string, error) {
	switch norm := strings.ToLower(strings.TrimSpace(mode)); norm {
	case "":
		return "", nil
	case "unique", "duplicate":
		return norm, nil
	default:
		return "", fmt.Errorf("invalid --doris-table-key-model %q: must be one of unique, duplicate", mode)
	}
}

func normalizeAutoPartitionIntervalCLI(interval string) (string, error) {
	switch norm := strings.ToLower(strings.TrimSpace(interval)); norm {
	case "":
		return "", nil
	case "hour", "day", "month", "year":
		return norm, nil
	default:
		return "", fmt.Errorf("invalid --doris-auto-partition-interval %q: must be one of hour, day, month, year", interval)
	}
}

func normalizeESDistributionCLI(dist string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(dist)) {
	case "", "elasticsearch":
		return "elasticsearch", nil
	case "opensearch":
		return "opensearch", nil
	default:
		return "", fmt.Errorf("invalid --es-distribution %q: must be one of elasticsearch, opensearch", dist)
	}
}

func normalizeBESchemeCLI(scheme string) (string, error) {
	switch s := strings.ToLower(strings.TrimSpace(scheme)); s {
	case "", "http", "https":
		return s, nil
	default:
		return "", fmt.Errorf("invalid --doris-be-scheme %q: must be empty, http, or https", scheme)
	}
}

type cliDDLFlags struct {
	fs                    *flag.FlagSet
	replicationNum        *int
	replicationAllocation *string
	cloud                 *bool
	bucketsAuto           *bool
	storeRowColumn        *bool
	vectorANN             *string
	vectorANNIVFNList     *int
	tableKeyModel         *string
	autoPartitionInterval *string
	autoPartitionColumn   *string
}

func registerCommonDDLFlags(fs *flag.FlagSet) *cliDDLFlags {
	return &cliDDLFlags{
		fs:                    fs,
		replicationNum:        fs.Int("doris-replication-num", envIntOrDefault("DORIS_REPLICATION_NUM", 1), "Default Apache Doris table replication_num property (env: DORIS_REPLICATION_NUM)"),
		replicationAllocation: fs.String("doris-replication-allocation", envOrDefault("DORIS_REPLICATION_ALLOCATION", ""), "Optional Apache Doris table replication_allocation property (env: DORIS_REPLICATION_ALLOCATION)"),
		cloud:                 fs.Bool("doris-cloud", envBoolOrDefault("DORIS_CLOUD", false), "Omit replication properties for Apache Doris Cloud / storage-compute separation (env: DORIS_CLOUD)"),
		bucketsAuto:           fs.Bool("doris-buckets-auto", envBoolOrDefault("DORIS_BUCKETS_AUTO", false), "Emit DISTRIBUTED BY HASH(`_id`) BUCKETS AUTO when explicit shards/buckets are unset (env: DORIS_BUCKETS_AUTO)"),
		storeRowColumn:        fs.Bool("doris-store-row-column", envBoolOrDefault("DORIS_STORE_ROW_COLUMN", true), "Set Apache Doris store_row_column table property for point lookups (env: DORIS_STORE_ROW_COLUMN)"),
		vectorANN:             fs.String("doris-vector-ann", envOrDefault("DORIS_VECTOR_ANN", "off"), "Vector ANN index/pushdown mode: off|auto|hnsw|ivf (env: DORIS_VECTOR_ANN)"),
		vectorANNIVFNList:     fs.Int("doris-vector-ann-ivf-nlist", envIntOrDefault("DORIS_VECTOR_ANN_IVF_NLIST", 128), "Default Apache Doris IVF ANN index nlist count (must be > 0, env: DORIS_VECTOR_ANN_IVF_NLIST)"),
		tableKeyModel:         fs.String("doris-table-key-model", envOrDefault("DORIS_TABLE_KEY_MODEL", ""), "Apache Doris table key model: unique|duplicate (env: DORIS_TABLE_KEY_MODEL)"),
		autoPartitionInterval: fs.String("doris-auto-partition-interval", envOrDefault("DORIS_AUTO_PARTITION_INTERVAL", ""), "Apache Doris AUTO PARTITION interval: hour|day|month|year (env: DORIS_AUTO_PARTITION_INTERVAL)"),
		autoPartitionColumn:   fs.String("doris-auto-partition-column", envOrDefault("DORIS_AUTO_PARTITION_COLUMN", ""), "Apache Doris AUTO PARTITION target field/column (env: DORIS_AUTO_PARTITION_COLUMN)"),
	}
}

func (f *cliDDLFlags) buildDDLOptions(allowUniqueKeyANN bool) (schema.DorisDDLOptions, string, bool, error) {
	if *f.replicationNum <= 0 {
		return schema.DorisDDLOptions{}, "", false, fmt.Errorf("--doris-replication-num must be > 0, got %d", *f.replicationNum)
	}
	if *f.vectorANNIVFNList <= 0 {
		return schema.DorisDDLOptions{}, "", false, fmt.Errorf("--doris-vector-ann-ivf-nlist must be > 0, got %d", *f.vectorANNIVFNList)
	}
	normKeyModel, err := normalizeDorisTableKeyModelCLI(*f.tableKeyModel)
	if err != nil {
		return schema.DorisDDLOptions{}, "", false, err
	}
	normInterval, err := normalizeAutoPartitionIntervalCLI(*f.autoPartitionInterval)
	if err != nil {
		return schema.DorisDDLOptions{}, "", false, err
	}
	ddlANNMode, transpileANNMode, allowANNPushdown, ddlAllowUniqueANN, err := resolveVectorANNConfig(*f.vectorANN, allowUniqueKeyANN, normKeyModel)
	if err != nil {
		return schema.DorisDDLOptions{}, "", false, err
	}
	var storeRowColPtr *bool
	storeRowExplicit := false
	if f.fs != nil {
		f.fs.Visit(func(fl *flag.Flag) {
			if fl.Name == "doris-store-row-column" {
				storeRowExplicit = true
			}
		})
	}
	storeRowEnvVal, storeRowEnvOK := os.LookupEnv("DORIS_STORE_ROW_COLUMN")
	storeRowEnvSet := storeRowEnvOK && strings.TrimSpace(storeRowEnvVal) != ""
	if storeRowExplicit || storeRowEnvSet {
		storeRowCol := *f.storeRowColumn
		storeRowColPtr = &storeRowCol
	}
	opts := schema.DorisDDLOptions{
		ReplicationNum:        *f.replicationNum,
		ReplicationAllocation: strings.TrimSpace(*f.replicationAllocation),
		CloudMode:             *f.cloud,
		BucketsAuto:           *f.bucketsAuto,
		StoreRowColumn:        storeRowColPtr,
		VectorANNMode:         ddlANNMode,
		VectorANNNList:        *f.vectorANNIVFNList,
		TableKeyModel:         normKeyModel,
		AllowUniqueKeyANN:     ddlAllowUniqueANN,
		AutoPartitionInterval: normInterval,
		AutoPartitionColumn:   strings.TrimSpace(*f.autoPartitionColumn),
	}
	return opts, transpileANNMode, allowANNPushdown, nil
}

func asciiLowerCLI(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func parseDorisSemver(raw string) (major, minor, patch int, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, 0, false
	}
	lower := asciiLowerCLI(trimmed)
	search := trimmed
	hasDorisMarker := false
	if idx := strings.LastIndex(lower, "doris"); idx >= 0 {
		hasDorisMarker = true
		search = trimmed[idx+len("doris"):]
	}

	// Scan for the first X.Y[.Z] numeric tuple in search.
	for i := 0; i < len(search); i++ {
		if !unicode.IsDigit(rune(search[i])) {
			continue
		}
		j := i
		for j < len(search) && (unicode.IsDigit(rune(search[j])) || search[j] == '.') {
			j++
		}
		tok := strings.Trim(search[i:j], ".")
		parts := strings.Split(tok, ".")
		if len(parts) < 2 || len(parts) > 4 {
			i = j
			continue
		}
		maj, err1 := strconv.Atoi(parts[0])
		min, err2 := strconv.Atoi(parts[1])
		pat := 0
		var err3 error
		if len(parts) >= 3 {
			pat, err3 = strconv.Atoi(parts[2])
		}
		var err4 error
		if len(parts) == 4 {
			_, err4 = strconv.Atoi(parts[3])
		}
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			i = j
			continue
		}
		// Without an explicit "doris" marker, ignore bare MySQL wire-protocol versions (5.7.x / 8.0.x).
		if !hasDorisMarker && ((maj == 5 && min == 7) || (maj == 8 && min == 0)) {
			return 0, 0, 0, false
		}
		return maj, min, pat, true
	}
	return 0, 0, 0, false
}

func dorisSupportsUniqueKeyANN(rawVersion string) bool {
	maj, min, pat, ok := parseDorisSemver(rawVersion)
	if !ok {
		return false
	}
	if maj > 4 {
		return true
	}
	if maj < 4 {
		return false
	}
	if min > 1 {
		return true
	}
	if min < 1 {
		return false
	}
	return pat >= 4
}

func resolveVectorANNConfig(requestedMode string, allowUniqueKeyANN bool, tableKeyModel string) (ddlMode, transpileMode string, allowANNPushdown, ddlAllowUniqueANN bool, err error) {
	norm := strings.ToLower(strings.TrimSpace(requestedMode))
	isDupKey := strings.EqualFold(strings.TrimSpace(tableKeyModel), "duplicate")
	switch norm {
	case "", "off":
		return "off", "off", false, false, nil
	case "auto":
		if allowUniqueKeyANN || isDupKey {
			return "hnsw", "hnsw", true, allowUniqueKeyANN, nil
		}
		return "off", "off", false, false, nil
	case "hnsw", "ivf":
		return norm, norm, true, allowUniqueKeyANN, nil
	default:
		return "", "", false, false, fmt.Errorf("invalid --doris-vector-ann %q: must be one of off, auto, hnsw, ivf", requestedMode)
	}
}

func isDoctorMissingCatalogError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "error 1049") ||
		strings.Contains(msg, "unknown database") ||
		strings.Contains(msg, "error 1146") ||
		strings.Contains(msg, "42s02") ||
		strings.Contains(msg, "doesn't exist") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "unknown table")
}

func splitCommaTrimmedCLI(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

type serverListenFunc func(srv *http.Server, tlsCertFile, tlsKeyFile string) error

func main() {
	err := runCLI(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, nil)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		log.Fatalf("%v", err)
	}
}

func runCLI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, listenFn serverListenFunc) error {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			_, _ = fmt.Fprintf(stdout, "doris-es-proxy %s\n", version)
			return nil
		case "serve":
			return runServerErr(ctx, args[1:], stderr, listenFn)
		case "transpile":
			return runTranspileSubcommandErr(args[1:], stdin, stdout, stderr)
		case "ddl":
			return runDDLSubcommandErr(args[1:], stdin, stdout, stderr)
		case "doctor":
			return runDoctorSubcommandCtxErr(ctx, args[1:], stdout, stderr)
		case "probe":
			return runProbeSubcommandErr(ctx, args[1:], stdout, stderr)
		case "migrate-schema":
			return runMigrateSchemaSubcommandCtxErr(ctx, args[1:], stdout, stderr)
		case "sleep":
			return runSleepSubcommandErr(ctx, args[1:])
		}
	}
	return runServerErr(ctx, args, stderr, listenFn)
}

func runProbeSubcommandErr(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 3*time.Second, "HTTP probe timeout")
	insecure := fs.Bool("insecure", false, "Skip TLS certificate verification when probing HTTPS endpoints")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return fmt.Errorf("--timeout must be > 0, got %s", *timeout)
	}
	if fs.NArg() > 1 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(fs.Args()[1:], " "))
	}
	targetURL := ""
	if fs.NArg() > 0 && strings.TrimSpace(fs.Arg(0)) != "" {
		targetURL = strings.TrimSpace(fs.Arg(0))
	} else {
		port := "9200"
		if listenAddr := strings.TrimSpace(os.Getenv("LISTEN_ADDR")); listenAddr != "" {
			if _, p, err := net.SplitHostPort(listenAddr); err == nil && p != "" {
				port = p
			} else if strings.HasPrefix(listenAddr, ":") && len(listenAddr) > 1 {
				port = listenAddr[1:]
			}
		}
		scheme := "http"
		if strings.TrimSpace(os.Getenv("TLS_CERT_FILE")) != "" {
			scheme = "https"
			*insecure = true
		}
		targetURL = fmt.Sprintf("%s://127.0.0.1:%s/healthz", scheme, port)
	}
	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid probe URL %q", redactURLCredentials(targetURL))
	}
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if *insecure && strings.EqualFold(u.Scheme, "https") {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- explicit --insecure CLI flag for self-signed health probe
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	// #nosec G704 -- operator-supplied probe URL in CLI probe subcommand
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req) // #nosec G704 -- operator-supplied probe URL in CLI probe subcommand
	if err != nil {
		return fmt.Errorf("probe %s failed: %w", redactURLCredentials(targetURL), err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("probe %s returned HTTP %d", redactURLCredentials(targetURL), resp.StatusCode)
	}
	if stdout != nil {
		_, _ = fmt.Fprintf(stdout, "OK (HTTP %d)\n", resp.StatusCode)
	}
	return nil
}

func runSleepSubcommandErr(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(args[1:], " "))
	}
	dur := 5 * time.Second
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		raw := strings.TrimSpace(args[0])
		if secs, err := strconv.Atoi(raw); err == nil {
			dur = time.Duration(secs) * time.Second
		} else if parsed, err := time.ParseDuration(raw); err == nil {
			dur = parsed
		} else {
			return fmt.Errorf("invalid sleep duration %q: %w", raw, err)
		}
	}
	if dur <= 0 {
		return nil
	}
	timer := time.NewTimer(dur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-timer.C:
		return nil
	}
}

func probeDorisStartupVersion(ctx context.Context, sqlDB *sql.DB, sqlBackend *proxy.DorisSQLBackend) (string, error) {
	if sqlBackend == nil {
		return "", nil
	}
	ver, err := sqlBackend.ProbeDorisVersion(ctx)
	if err != nil {
		return "", err
	}
	if sqlDB != nil && !strings.Contains(strings.ToLower(ver), "doris") &&
		(strings.HasPrefix(ver, "5.7.") || strings.HasPrefix(ver, "8.0.")) {
		var verComment sql.NullString
		if cErr := sqlDB.QueryRowContext(ctx, "SELECT @@version_comment").Scan(&verComment); cErr == nil {
			comment := strings.TrimSpace(verComment.String)
			if comment != "" {
				return ver + " (" + comment + ")", nil
			}
		}
	}
	return ver, nil
}

func startLazyDorisBootstrapAndProbe(
	ctx context.Context,
	interval time.Duration,
	sqlDB *sql.DB,
	sqlBackend *proxy.DorisSQLBackend,
	srv *proxy.Server,
	dorisDB string,
	needDBInit bool,
	needCatalogBoot bool,
	needVersionProbe bool,
	requestedVectorANN string,
	baseDDLOpts schema.DorisDDLOptions,
	logger *slog.Logger,
) (context.CancelFunc, <-chan struct{}) {
	probeCtx, probeCancel := context.WithCancel(ctx)
	doneCh := make(chan struct{})
	if interval <= 0 {
		interval = 2 * time.Second
	}
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if !needDBInit && !needCatalogBoot && !needVersionProbe {
				return
			}
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				if needDBInit && sqlDB != nil && strings.TrimSpace(dorisDB) != "" {
					dbCtx, dbCancel := context.WithTimeout(probeCtx, 2*time.Second)
					// #nosec G201 -- identifier is sanitized and backtick-escaped preserving case
					createDBSQL := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", schema.EscapeDorisDatabaseIdent(dorisDB))
					if _, err := sqlDB.ExecContext(dbCtx, createDBSQL); err == nil {
						needDBInit = false
						if logger != nil {
							logger.Info("deferred Doris database bootstrap succeeded", slog.String("doris_db", dorisDB))
						}
					}
					dbCancel()
				}
				if needCatalogBoot && !needDBInit && srv != nil {
					bootCtx, bootCancel := context.WithTimeout(probeCtx, 2*time.Second)
					if err := srv.BootstrapCatalog(bootCtx); err == nil {
						needCatalogBoot = false
						if logger != nil {
							logger.Info("deferred _es_catalog bootstrap succeeded", slog.String("doris_db", dorisDB))
						}
					}
					bootCancel()
				}
				if needVersionProbe && sqlDB != nil {
					attemptCtx, attemptCancel := context.WithTimeout(probeCtx, 2*time.Second)
					probedVer, err := probeDorisStartupVersion(attemptCtx, sqlDB, sqlBackend)
					attemptCancel()
					if err == nil {
						needVersionProbe = false
						allowUniqueKeyANN := dorisSupportsUniqueKeyANN(probedVer)
						ddlANNMode, transpileANNMode, allowANNPushdown, ddlAllowUniqueANN, _ := resolveVectorANNConfig(requestedVectorANN, allowUniqueKeyANN, baseDDLOpts.TableKeyModel)
						updated := baseDDLOpts
						updated.VectorANNMode = ddlANNMode
						updated.AllowUniqueKeyANN = ddlAllowUniqueANN
						srv.SetDorisDDLOptions(updated)
						srv.SetTranspilerANNOptionsR69(transpileANNMode, allowANNPushdown, allowANNPushdown)
						if logger != nil {
							logger.Info("lazy Apache Doris version probe succeeded",
								slog.String("version", probedVer),
								slog.Bool("allow_unique_key_ann", allowUniqueKeyANN),
							)
						}
					}
				}
			}
		}
	}()
	return probeCancel, doneCh
}

func runServerErr(ctx context.Context, args []string, flagOut io.Writer, listenFn serverListenFunc) error {
	fs := flag.NewFlagSet("doris-es-proxy", flag.ContinueOnError)
	if flagOut != nil {
		fs.SetOutput(flagOut)
	}
	ddlFlags := registerCommonDDLFlags(fs)
	var (
		listenAddr                 = fs.String("listen", envOrDefault("LISTEN_ADDR", ":9200"), "Elasticsearch HTTP REST listen address (env: LISTEN_ADDR)")
		dorisDSN                   = fs.String("doris-dsn", envOrDefault("DORIS_DSN", "root:@tcp(127.0.0.1:9030)/?interpolateParams=true&timeout=5s&readTimeout=120s&writeTimeout=60s"), "Apache Doris FE MySQL wire protocol DSN (env: DORIS_DSN)")
		dorisHTTP                  = fs.String("doris-http", envOrDefault("DORIS_HTTP", "http://127.0.0.1:8030"), "Apache Doris FE HTTP endpoint for Stream Load (env: DORIS_HTTP)")
		dorisUser                  = fs.String("doris-user", envOrDefault("DORIS_USER", "root"), "Apache Doris username (env: DORIS_USER)")
		dorisPassword              = fs.String("doris-password", envOrDefault("DORIS_PASSWORD", ""), "Apache Doris password (env: DORIS_PASSWORD)")
		dorisDB                    = fs.String("doris-db", envOrDefault("DORIS_DB", "es_compat"), "Target Apache Doris database name (env: DORIS_DB)")
		shadowESURL                = fs.String("shadow-es-url", envOrDefault("SHADOW_ES_URL", ""), "Optional legacy Elasticsearch URL for dual-read shadow parity verification (env: SHADOW_ES_URL)")
		useDoris4SearchFunc        = fs.Bool("doris4-search-fn", envBoolOrDefault("DORIS4_SEARCH_FN", false), "Push query_string down to Apache Doris 4.0 SEARCH() SQL function (env: DORIS4_SEARCH_FN)")
		autoPromote                = fs.Bool("auto-promote", envBoolOrDefault("AUTO_PROMOTE", false), "Automatically promote hot unindexed _doc[...] VARIANT fields to f__* inverted index columns (env: AUTO_PROMOTE)")
		bulkCoalesceMs             = fs.Int("bulk-coalesce-ms", envIntOrDefault("BULK_COALESCE_MS", 0), "Group-commit Stream Load micro-batch window in milliseconds across concurrent writes (0 disables, env: BULK_COALESCE_MS)")
		bulkCoalesceBytes          = fs.Int("bulk-coalesce-bytes", envIntOrDefault("BULK_COALESCE_BYTES", proxy.DefaultBulkCoalesceMaxBytes), "Maximum byte size of a coalesced Stream Load batch before immediate flush (env: BULK_COALESCE_BYTES)")
		queryCacheTTL              = fs.Duration("query-cache-ttl", envDurationOrDefault("QUERY_CACHE_TTL", 0), "Optional TTL for caching search responses with automatic write invalidation (e.g. 5s, 0s disables, env: QUERY_CACHE_TTL)")
		basicAuthUser              = fs.String("basic-auth-user", envOrDefault("BASIC_AUTH_USER", ""), "Optional inbound HTTP Basic Auth username (env: BASIC_AUTH_USER)")
		basicAuthPass              = fs.String("basic-auth-pass", envOrDefault("BASIC_AUTH_PASS", ""), "Optional inbound HTTP Basic Auth password (env: BASIC_AUTH_PASS)")
		apiKey                     = fs.String("api-key", envOrDefault("API_KEY", ""), "Optional inbound Elasticsearch ApiKey / Bearer token (env: API_KEY)")
		tlsCertFile                = fs.String("tls-cert", envOrDefault("TLS_CERT_FILE", ""), "Optional TLS server certificate PEM file for HTTPS (env: TLS_CERT_FILE)")
		tlsKeyFile                 = fs.String("tls-key", envOrDefault("TLS_KEY_FILE", ""), "Optional TLS private key PEM file for HTTPS (env: TLS_KEY_FILE)")
		reindexRemoteWhitelist     = fs.String("reindex-remote-whitelist", envOrDefault("DORIS_ES_REINDEX_REMOTE_WHITELIST", ""), "Static comma-separated host:port whitelist for remote _reindex (env: DORIS_ES_REINDEX_REMOTE_WHITELIST)")
		reindexRemoteAllowPrivate  = fs.Bool("reindex-remote-allow-private", envBoolOrDefault("DORIS_ES_REINDEX_REMOTE_ALLOW_PRIVATE", false), "Allow private, loopback, link-local, and CGNAT IPs for remote _reindex (env: DORIS_ES_REINDEX_REMOTE_ALLOW_PRIVATE)")
		pathRepo                   = fs.String("path-repo", envOrDefault("DORIS_ES_PATH_REPO", ""), "Static comma-separated root directories for snapshot path.repo (env: DORIS_ES_PATH_REPO)")
		repositoriesURLAllowedURLs = fs.String("repositories-url-allowed-urls", envOrDefault("DORIS_ES_REPOSITORIES_URL_ALLOWED_URLS", ""), "Static comma-separated URL patterns for snapshot repositories.url.allowed_urls (env: DORIS_ES_REPOSITORIES_URL_ALLOWED_URLS)")
		esTargetVersion            = fs.String("es-version", envOrDefault("ES_TARGET_VERSION", ""), "Optional explicit Elasticsearch compatibility version (e.g. 8.15.5 or 7.10.2, env: ES_TARGET_VERSION)")
		esDistribution             = fs.String("es-distribution", envOrDefault("ES_DISTRIBUTION", "elasticsearch"), "Root wire distribution identity: elasticsearch|opensearch (env: ES_DISTRIBUTION)")
		bm25Mode                   = fs.String("bm25-mode", envOrDefault("BM25_MODE", "auto"), "BM25 corpus stats mode: auto|doris-score|exact-corpus-scan|approx (env: BM25_MODE)")
		bm25MaxRows                = fs.Int("bm25-max-rows", envIntOrDefault("BM25_MAX_ROWS", 50000), "Row-count threshold above which --bm25-mode=auto skips full-table BM25 scans (env: BM25_MAX_ROWS)")
		dorisBEScheme              = fs.String("doris-be-scheme", envOrDefault("DORIS_BE_SCHEME", ""), "Optional Apache Doris BE HTTP scheme override: http|https (defaults to FE scheme, env: DORIS_BE_SCHEME)")
		dorisStreamLoadTimeout     = fs.Duration("doris-stream-load-timeout", envDurationOrDefault("DORIS_STREAM_LOAD_TIMEOUT", 60*time.Second), "Apache Doris HTTP Stream Load request timeout (must be > 0, env: DORIS_STREAM_LOAD_TIMEOUT)")
		seqFlushInterval           = fs.Duration("seq-flush-interval", envDurationOrDefault("SEQ_FLUSH_INTERVAL", 2*time.Second), "Debounce interval for flushing index sequence state to _es_catalog (0s flushes synchronously, env: SEQ_FLUSH_INTERVAL)")
		catalogSyncInterval        = fs.Duration("catalog-sync-interval", envDurationOrDefault("CATALOG_SYNC_INTERVAL", 5*time.Second), "Periodic _es_catalog sync interval across proxy replicas (0s disables, env: CATALOG_SYNC_INTERVAL)")
		dorisMaxOpenConns          = fs.Int("doris-max-open-conns", envIntOrDefault("DORIS_MAX_OPEN_CONNS", 50), "Maximum open Doris MySQL connections in pool (must be > 0, env: DORIS_MAX_OPEN_CONNS)")
		dorisMaxIdleConns          = fs.Int("doris-max-idle-conns", envIntOrDefault("DORIS_MAX_IDLE_CONNS", 10), "Maximum idle Doris MySQL connections in pool (env: DORIS_MAX_IDLE_CONNS)")
		dorisConnMaxLifetime       = fs.Duration("doris-conn-max-lifetime", envDurationOrDefault("DORIS_CONN_MAX_LIFETIME", 5*time.Minute), "Maximum lifetime of a pooled Doris MySQL connection (env: DORIS_CONN_MAX_LIFETIME)")
		httpReadTimeout            = fs.Duration("http-read-timeout", envDurationOrDefault("HTTP_READ_TIMEOUT", 60*time.Second), "HTTP server read timeout (must be > 0, env: HTTP_READ_TIMEOUT)")
		httpWriteTimeout           = fs.Duration("http-write-timeout", envDurationOrDefault("HTTP_WRITE_TIMEOUT", 120*time.Second), "HTTP server write timeout (must be > 0, env: HTTP_WRITE_TIMEOUT)")
		httpIdleTimeout            = fs.Duration("http-idle-timeout", envDurationOrDefault("HTTP_IDLE_TIMEOUT", 120*time.Second), "HTTP server idle timeout (must be > 0, env: HTTP_IDLE_TIMEOUT)")
		shutdownTimeout            = fs.Duration("shutdown-timeout", envDurationOrDefault("SHUTDOWN_TIMEOUT", 15*time.Second), "Graceful shutdown timeout (must be > 0, env: SHUTDOWN_TIMEOUT)")
		shutdownDrainGrace         = fs.Duration("shutdown-drain-grace", envDurationOrDefault("SHUTDOWN_DRAIN_GRACE", 2*time.Second), "Pre-shutdown /readyz draining grace period (must be >= 0, env: SHUTDOWN_DRAIN_GRACE)")
		logFormat                  = fs.String("log-format", envOrDefault("LOG_FORMAT", "json"), "Structured log format: json|text (env: LOG_FORMAT)")
		logLevel                   = fs.String("log-level", envOrDefault("LOG_LEVEL", "info"), "Structured log level: debug|info|warn|error (env: LOG_LEVEL)")
		inMemoryMode               = fs.Bool("in-memory", envBoolOrDefault("IN_MEMORY", false), "Run with in-memory shredded Doris emulator (env: IN_MEMORY)")
		logSQL                     = fs.Bool("log-sql", envBoolOrDefault("LOG_SQL", false), "Log transpiled Apache Doris DDL, Stream Load, HitsSQL, and AggsSQL (env: LOG_SQL)")
	)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(fs.Output(), "Usage: doris-es-proxy [subcommand] [flags]\n\nSubcommands:\n  serve           Run the Elasticsearch-compatible HTTP proxy server (default)\n  transpile       Offline ES Query DSL -> Apache Doris SQL transpiler\n  ddl             Offline ES _mapping -> Apache Doris CREATE TABLE DDL compiler\n  doctor          Live Apache Doris cluster & inverted-index readiness checker\n  migrate-schema  Live Elasticsearch cluster -> Apache Doris DDL & template exporter\n  probe           HTTP health probe (/healthz or /readyz) for container checks\n  sleep           Sleep for a given duration (container preStop helper)\n  version         Print proxy version\n\nServer Flags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %q (known subcommands: serve, version, transpile, ddl, doctor, probe, migrate-schema, sleep)", strings.Join(fs.Args(), " "))
	}
	explicitFlags := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		explicitFlags[fl.Name] = true
	})

	if (*basicAuthUser != "") != (*basicAuthPass != "") {
		return fmt.Errorf("both --basic-auth-user and --basic-auth-pass must be provided together when Basic Auth is enabled")
	}
	if (*tlsCertFile != "") != (*tlsKeyFile != "") {
		return fmt.Errorf("both --tls-cert and --tls-key must be provided together when TLS is enabled")
	}
	normESDist, err := normalizeESDistributionCLI(*esDistribution)
	if err != nil {
		return err
	}
	normBEScheme, err := normalizeBESchemeCLI(*dorisBEScheme)
	if err != nil {
		return err
	}
	normBM25Mode, err := normalizeBM25ModeCLI(*bm25Mode)
	if err != nil {
		return err
	}
	if *bm25MaxRows <= 0 {
		return fmt.Errorf("--bm25-max-rows must be > 0, got %d", *bm25MaxRows)
	}
	if *bulkCoalesceMs < 0 {
		return fmt.Errorf("--bulk-coalesce-ms must be >= 0, got %d", *bulkCoalesceMs)
	}
	if *bulkCoalesceBytes < 0 {
		return fmt.Errorf("--bulk-coalesce-bytes must be >= 0, got %d", *bulkCoalesceBytes)
	}
	if *bulkCoalesceMs > 0 && *bulkCoalesceBytes <= 0 {
		return fmt.Errorf("--bulk-coalesce-bytes must be > 0 when --bulk-coalesce-ms > 0, got %d", *bulkCoalesceBytes)
	}
	if *queryCacheTTL < 0 {
		return fmt.Errorf("--query-cache-ttl must be >= 0, got %s", *queryCacheTTL)
	}
	ddlOpts, transpileANNMode, allowANNPushdown, err := ddlFlags.buildDDLOptions(false)
	if err != nil {
		return err
	}
	if *seqFlushInterval < 0 {
		return fmt.Errorf("--seq-flush-interval must be >= 0, got %s", *seqFlushInterval)
	}
	if *catalogSyncInterval < 0 {
		return fmt.Errorf("--catalog-sync-interval must be >= 0, got %s", *catalogSyncInterval)
	}
	if *dorisMaxOpenConns <= 0 {
		return fmt.Errorf("--doris-max-open-conns must be > 0, got %d", *dorisMaxOpenConns)
	}
	if *dorisMaxIdleConns < 0 {
		return fmt.Errorf("--doris-max-idle-conns must be >= 0, got %d", *dorisMaxIdleConns)
	}
	if *dorisConnMaxLifetime < 0 {
		return fmt.Errorf("--doris-conn-max-lifetime must be >= 0, got %s", *dorisConnMaxLifetime)
	}
	if *dorisStreamLoadTimeout <= 0 {
		return fmt.Errorf("--doris-stream-load-timeout must be > 0, got %s", *dorisStreamLoadTimeout)
	}
	if *httpReadTimeout <= 0 {
		return fmt.Errorf("--http-read-timeout must be > 0, got %s", *httpReadTimeout)
	}
	if *httpWriteTimeout <= 0 {
		return fmt.Errorf("--http-write-timeout must be > 0, got %s", *httpWriteTimeout)
	}
	if *httpIdleTimeout <= 0 {
		return fmt.Errorf("--http-idle-timeout must be > 0, got %s", *httpIdleTimeout)
	}
	if *shutdownTimeout <= 0 {
		return fmt.Errorf("--shutdown-timeout must be > 0, got %s", *shutdownTimeout)
	}
	if *shutdownDrainGrace < 0 {
		return fmt.Errorf("--shutdown-drain-grace must be >= 0, got %s", *shutdownDrainGrace)
	}
	logger, err := buildSlogLogger(*logFormat, *logLevel, flagOut)
	if err != nil {
		return err
	}

	var (
		backend              proxy.DorisBackend
		sqlDB                *sql.DB
		sqlBackend           *proxy.DorisSQLBackend
		needLazyVersionProbe bool
		needLazyDBInit       bool
		needLazyCatalogBoot  bool
		allowUniqueKeyANN    bool
		dorisVer             string
	)
	if *inMemoryMode {
		backend = proxy.NewMemoryBackend(*logSQL)
		logger.Info("doris-es-proxy starting in --in-memory emulator mode",
			slog.String("listen", *listenAddr),
			slog.String("doris_db", *dorisDB),
			slog.Bool("log_sql", *logSQL),
		)
	} else {
		effectiveDSN := proxy.ApplyDSNAuth(*dorisDSN, *dorisUser, *dorisPassword)
		if effectiveDSN != "" {
			db, err := sql.Open("mysql", effectiveDSN)
			if err != nil {
				return fmt.Errorf("failed to configure Doris MySQL driver: %w", err)
			}
			sqlDB = db
			defer func() { _ = sqlDB.Close() }()
		}

		slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
			FEHTTPEndpoint: *dorisHTTP,
			BEScheme:       normBEScheme,
			User:           *dorisUser,
			Password:       *dorisPassword,
			Database:       *dorisDB,
			Timeout:        *dorisStreamLoadTimeout,
		})

		sqlBackend = proxy.NewDorisSQLBackend(sqlDB, slClient)
		sqlBackend.SetDefaultDB(*dorisDB)
		if sqlDB != nil {
			sqlDB.SetMaxOpenConns(*dorisMaxOpenConns)
			sqlDB.SetMaxIdleConns(*dorisMaxIdleConns)
			sqlDB.SetConnMaxIdleTime(2 * time.Minute)
			sqlDB.SetConnMaxLifetime(*dorisConnMaxLifetime)

			dbCtx, dbCancel := context.WithTimeout(ctx, 5*time.Second)
			// #nosec G201 -- identifier is escaped preserving case via schema.EscapeDorisDatabaseIdent
			createDBSQL := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", schema.EscapeDorisDatabaseIdent(*dorisDB))
			if _, err := sqlDB.ExecContext(dbCtx, createDBSQL); err != nil {
				needLazyDBInit = true
				logger.Warn("initial Doris database bootstrap deferred until cluster is reachable",
					slog.String("sql", createDBSQL),
					slog.String("error", err.Error()),
				)
			}
			dbCancel()

			verCtx, verCancel := context.WithTimeout(ctx, 3*time.Second)
			probedVer, verErr := probeDorisStartupVersion(verCtx, sqlDB, sqlBackend)
			verCancel()
			if verErr != nil {
				needLazyVersionProbe = true
				logger.Warn("startup Doris version probe failed; assuming Unique Key ANN unsupported until reachable",
					slog.String("error", verErr.Error()),
				)
			} else {
				dorisVer = probedVer
				allowUniqueKeyANN = dorisSupportsUniqueKeyANN(dorisVer)
				logger.Info("probed Apache Doris version",
					slog.String("version", dorisVer),
					slog.Bool("allow_unique_key_ann", allowUniqueKeyANN),
				)
			}
		}

		ddlOpts, transpileANNMode, allowANNPushdown, _ = ddlFlags.buildDDLOptions(allowUniqueKeyANN)
		sqlBackend.SetDDLOptions(ddlOpts)
		sqlBackend.SetLogSQL(*logSQL)
		backend = sqlBackend
		// #nosec G706 -- DSN and FE HTTP URL credentials and CR/LF are stripped via redactDSN/redactURLCredentials
		logger.Info("doris-es-proxy listening",
			slog.String("listen", *listenAddr),
			slog.String("doris_db", *dorisDB),
			slog.String("mysql_dsn", redactDSN(effectiveDSN)),
			slog.String("fe_http", redactURLCredentials(*dorisHTTP)),
			slog.Bool("log_sql", *logSQL),
			slog.Int("max_open_conns", *dorisMaxOpenConns),
			slog.Int("max_idle_conns", *dorisMaxIdleConns),
			slog.Duration("conn_max_lifetime", *dorisConnMaxLifetime),
		)
	}

	srv := proxy.NewServer(*dorisDB, backend, transpiler.TranspilerOptions{
		UseDoris4SearchFunc:    *useDoris4SearchFunc,
		VectorANNMode:          transpileANNMode,
		AllowANNPushdown:       allowANNPushdown,
		AllowCosineANNPushdown: allowANNPushdown,
	})
	srv.SetLogger(logger)
	srv.SetDorisDDLOptions(ddlOpts)
	seqEnvVal, seqEnvOK := os.LookupEnv("SEQ_FLUSH_INTERVAL")
	seqEnvSet := seqEnvOK && strings.TrimSpace(seqEnvVal) != ""
	if !*inMemoryMode || explicitFlags["seq-flush-interval"] || seqEnvSet {
		srv.SetSeqStateFlushInterval(*seqFlushInterval)
	}
	srv.SetESDistribution(normESDist)
	srv.SetBM25Mode(normBM25Mode)
	srv.SetBM25MaxRows(int64(*bm25MaxRows))
	if strings.TrimSpace(*esTargetVersion) != "" {
		srv.SetTargetESVersion(strings.TrimSpace(*esTargetVersion))
	}
	srv.SetStaticRemoteReindexWhitelist(*reindexRemoteWhitelist)
	srv.SetRemoteReindexAllowPrivateIPs(*reindexRemoteAllowPrivate)
	if roots := splitCommaTrimmedCLI(*pathRepo); len(roots) > 0 {
		srv.SetStaticPathRepo(roots)
	}
	if allowedURLs := splitCommaTrimmedCLI(*repositoriesURLAllowedURLs); len(allowedURLs) > 0 {
		srv.SetStaticRepositoriesURLAllowedURLs(allowedURLs)
	}
	if *shadowESURL != "" {
		srv.SetShadowESURL(*shadowESURL)
		// #nosec G706 -- shadow URL credentials and CR/LF are stripped via redactURLCredentials
		logger.Info("shadow dual-read verification enabled",
			slog.String("shadow_es_url", redactURLCredentials(*shadowESURL)),
			slog.String("metrics_endpoint", "GET /_doris/shadow_stats"),
		)
	}
	if *autoPromote {
		srv.SetAutoPromoteThreshold(3)
		logger.Info("auto-promote enabled: unindexed _doc[...] fields queried >= 3 times will be promoted to f__* columns")
	}
	coalescerTimeout := *dorisStreamLoadTimeout * 2
	if coalescerTimeout < 60*time.Second {
		coalescerTimeout = 60 * time.Second
	}
	srv.SetCoalescerFlushTimeout(coalescerTimeout)
	if *bulkCoalesceMs > 0 {
		srv.SetBulkCoalesce(time.Duration(*bulkCoalesceMs)*time.Millisecond, *bulkCoalesceBytes)
		logger.Info("group-commit Stream Load coalescer enabled",
			slog.Int("window_ms", *bulkCoalesceMs),
			slog.Int("max_bytes", *bulkCoalesceBytes),
		)
	}
	if *queryCacheTTL > 0 {
		srv.SetQueryCacheTTL(*queryCacheTTL, proxy.DefaultQueryCacheMaxEntries)
		logger.Info("search query result cache enabled",
			slog.Duration("ttl", *queryCacheTTL),
			slog.Int("max_entries", proxy.DefaultQueryCacheMaxEntries),
		)
	}
	if *basicAuthUser != "" || *basicAuthPass != "" || *apiKey != "" {
		srv.SetAuth(*basicAuthUser, *basicAuthPass, *apiKey)
		logger.Info("inbound HTTP authentication enabled",
			slog.Bool("basic_auth", *basicAuthUser != "" || *basicAuthPass != ""),
			slog.Bool("api_key", *apiKey != ""),
		)
	}
	bootCtx, bootCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := srv.BootstrapCatalog(bootCtx); err != nil {
		if sqlDB != nil {
			needLazyCatalogBoot = true
		}
		logger.Warn("initial _es_catalog bootstrap deferred", slog.String("error", err.Error()))
	}
	bootCancel()

	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	stopProbe := func() {}
	if (needLazyVersionProbe || needLazyDBInit || needLazyCatalogBoot) && sqlDB != nil && sqlBackend != nil {
		probeCancel, probeDone := startLazyDorisBootstrapAndProbe(sigCtx, 2*time.Second, sqlDB, sqlBackend, srv, *dorisDB, needLazyDBInit, needLazyCatalogBoot, needLazyVersionProbe, *ddlFlags.vectorANN, ddlOpts, logger)
		var probeStopOnce sync.Once
		stopProbe = func() {
			probeStopOnce.Do(func() {
				probeCancel()
				<-probeDone
			})
		}
		defer stopProbe()
	}

	if *catalogSyncInterval > 0 {
		srv.SetCatalogSyncInterval(*catalogSyncInterval)
		logger.Info("background catalog sync loop enabled", slog.Duration("interval", *catalogSyncInterval))
	}

	httpServer := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       *httpReadTimeout,
		WriteTimeout:      *httpWriteTimeout,
		IdleTimeout:       *httpIdleTimeout,
		MaxHeaderBytes:    1 << 20,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	serveDone := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-sigCtx.Done()
		stop()
		srv.MarkReadyzDraining()
		if *shutdownDrainGrace > 0 {
			select {
			case <-serveDone:
			default:
				logger.Info("draining /readyz before HTTP shutdown", slog.Duration("drain_grace", *shutdownDrainGrace))
				forceCtx, forceStop := signal.NotifyContext(context.WithoutCancel(ctx), syscall.SIGINT, syscall.SIGTERM)
				drainTimer := time.NewTimer(*shutdownDrainGrace)
				select {
				case <-drainTimer.C:
				case <-forceCtx.Done():
					logger.Warn("force shutdown signal received during drain grace")
				case <-serveDone:
				}
				drainTimer.Stop()
				forceStop()
			}
		}
		logger.Info("shutting down doris-es-proxy gracefully...")
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), *shutdownTimeout)
		defer cancel()
		if err := httpServer.Shutdown(shutCtx); err != nil {
			logger.Warn("HTTP server shutdown returned error", slog.String("error", err.Error()))
		}
		stopProbe()
		closeTimeout := max(5*time.Second, *shutdownTimeout/2)
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
		defer closeCancel()
		if err := srv.Close(closeCtx); err != nil {
			logger.Warn("proxy server close returned error", slog.String("error", err.Error()))
		}
	}()

	if listenFn == nil {
		listenFn = func(s *http.Server, certFile, keyFile string) error {
			if certFile != "" && keyFile != "" {
				return s.ListenAndServeTLS(certFile, keyFile)
			}
			return s.ListenAndServe()
		}
	}
	if *tlsCertFile != "" && *tlsKeyFile != "" {
		logger.Info("HTTPS TLS listener enabled", slog.String("cert", *tlsCertFile))
	}
	serveErr := listenFn(httpServer, *tlsCertFile, *tlsKeyFile)
	close(serveDone)
	stop()
	<-shutdownDone
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("server exited: %w", serveErr)
	}
	return nil
}

func runTranspileSubcommandErr(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("transpile", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	indexName := fs.String("index", "table_search_index", "Target Elasticsearch index name")
	dorisDB := fs.String("db", "es_compat", "Target Apache Doris database name")
	mappingPath := fs.String("mapping", "", "Optional path to Elasticsearch mapping JSON file")
	queryPath := fs.String("query", "", "Optional path to Elasticsearch _search JSON file (defaults to stdin)")
	doris4Search := fs.Bool("doris4-search-fn", false, "Use Apache Doris 4.0 SEARCH() function")
	format := fs.String("format", "sql", "Output format: sql or json")
	ddlFlags := registerCommonDDLFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(fs.Args(), " "))
	}
	normFormat := strings.ToLower(strings.TrimSpace(*format))
	if normFormat != "" && normFormat != "sql" && normFormat != "json" {
		return fmt.Errorf("invalid --format %q: must be sql or json", *format)
	}
	ddlOpts, transpileANNMode, allowANNPushdown, err := ddlFlags.buildDDLOptions(false)
	if err != nil {
		return err
	}

	var mappingSpec *esast.MappingSpec
	if *mappingPath != "" {
		// #nosec G304 -- CLI subcommand explicitly reads user-specified local file path
		raw, err := os.ReadFile(filepath.Clean(*mappingPath))
		if err != nil {
			return fmt.Errorf("failed to read --mapping %s: %w", *mappingPath, err)
		}
		mappingSpec, err = parseMappingJSON(raw)
		if err != nil {
			return fmt.Errorf("failed to parse --mapping %s: %w", *mappingPath, err)
		}
	}

	var queryBytes []byte
	if *queryPath != "" {
		// #nosec G304 -- CLI subcommand explicitly reads user-specified local file path
		queryBytes, err = os.ReadFile(filepath.Clean(*queryPath))
	} else {
		queryBytes, err = io.ReadAll(stdin)
	}
	if err != nil {
		return fmt.Errorf("failed to read search query payload: %w", err)
	}

	var req esast.SearchRequest
	if len(bytes.TrimSpace(queryBytes)) > 0 {
		if err := json.Unmarshal(queryBytes, &req); err != nil {
			return fmt.Errorf("invalid Elasticsearch _search JSON: %w", err)
		}
	}

	idxSchema := schema.CompileIndexSchema(*dorisDB, *indexName, mappingSpec)
	if ddlOpts.TableKeyModel != "" {
		idxSchema.TableKeyModel = ddlOpts.TableKeyModel
	}
	if ddlOpts.AutoPartitionInterval != "" {
		idxSchema.AutoPartitionInterval = ddlOpts.AutoPartitionInterval
	}
	if ddlOpts.AutoPartitionColumn != "" {
		idxSchema.AutoPartitionColumn = ddlOpts.AutoPartitionColumn
	}
	if ddlOpts.ANNEnabled() {
		idxSchema.VectorANNActive = true
		idxSchema.VectorNormalizeCosine = true
	}
	tr := transpiler.NewTranspiler(idxSchema, transpiler.TranspilerOptions{
		UseDoris4SearchFunc:    *doris4Search,
		VectorANNMode:          transpileANNMode,
		AllowANNPushdown:       allowANNPushdown,
		AllowCosineANNPushdown: allowANNPushdown,
	})
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		return fmt.Errorf("transpile error: %w", err)
	}

	normHitsSQL := proxy.NormalizeDorisSQL(plan.HitsSQL)
	normAggsSQL := proxy.NormalizeDorisSQL(plan.AggsSQL)

	if normFormat == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"index":               *indexName,
			"doris_database":      idxSchema.DorisDB,
			"doris_table":         idxSchema.DorisTable,
			"create_table_ddl":    schema.GenerateCreateTableDDLWithOptions(idxSchema, ddlOpts),
			"hits_sql":            plan.HitsSQL,
			"hits_sql_normalized": normHitsSQL,
			"aggs_sql":            plan.AggsSQL,
			"aggs_sql_normalized": normAggsSQL,
		})
	}

	if normHitsSQL != "" {
		_, _ = fmt.Fprintf(stdout, "-- [HitsSQL] (%s.%s)\n%s;\n", idxSchema.DorisDB, idxSchema.DorisTable, normHitsSQL)
	}
	if normAggsSQL != "" {
		if normHitsSQL != "" {
			_, _ = fmt.Fprintln(stdout)
		}
		_, _ = fmt.Fprintf(stdout, "-- [AggsSQL - Nereids Multi-Cast CTE] (%s.%s)\n%s;\n", idxSchema.DorisDB, idxSchema.DorisTable, normAggsSQL)
	}
	return nil
}

func runDDLSubcommandErr(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ddl", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	indexName := fs.String("index", "table_search_index", "Target Elasticsearch index name")
	dorisDB := fs.String("db", "es_compat", "Target Apache Doris database name")
	mappingPath := fs.String("mapping", "", "Optional path to Elasticsearch mapping JSON file (defaults to stdin)")
	ddlFlags := registerCommonDDLFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(fs.Args(), " "))
	}
	ddlOpts, _, _, err := ddlFlags.buildDDLOptions(false)
	if err != nil {
		return err
	}

	var raw []byte
	if *mappingPath != "" {
		// #nosec G304 -- CLI subcommand explicitly reads user-specified local file path
		raw, err = os.ReadFile(filepath.Clean(*mappingPath))
	} else {
		raw, err = io.ReadAll(stdin)
	}
	if err != nil {
		return fmt.Errorf("failed to read mapping JSON: %w", err)
	}

	var spec *esast.MappingSpec
	if len(bytes.TrimSpace(raw)) > 0 {
		spec, err = parseMappingJSON(raw)
		if err != nil {
			return fmt.Errorf("invalid Elasticsearch mapping JSON: %w", err)
		}
	}
	idxSchema := schema.CompileIndexSchema(*dorisDB, *indexName, spec)
	_, _ = fmt.Fprintln(stdout, schema.GenerateCreateTableDDLWithOptions(idxSchema, ddlOpts))
	return nil
}

func runDoctorSubcommandErr(args []string, stdout, stderr io.Writer) error {
	return runDoctorSubcommandCtxErr(context.Background(), args, stdout, stderr)
}

func runDoctorSubcommandCtxErr(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return runDoctorSubcommandWithDriverCtx(ctx, "mysql", args, stdout, stderr)
}

func runDoctorSubcommandWithDriver(sqlDriver string, args []string, stdout, stderr io.Writer) error {
	return runDoctorSubcommandWithDriverCtx(context.Background(), sqlDriver, args, stdout, stderr)
}

func runDoctorSubcommandWithDriverCtx(parentCtx context.Context, sqlDriver string, args []string, stdout, stderr io.Writer) error {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	dorisDSN := fs.String("doris-dsn", envOrDefault("DORIS_DSN", "root:@tcp(127.0.0.1:9030)/?interpolateParams=true&timeout=5s"), "Apache Doris FE MySQL DSN")
	dorisHTTP := fs.String("doris-http", envOrDefault("DORIS_HTTP", "http://127.0.0.1:8030"), "Apache Doris FE HTTP endpoint")
	dorisUser := fs.String("doris-user", envOrDefault("DORIS_USER", "root"), "Apache Doris username")
	dorisPassword := fs.String("doris-password", envOrDefault("DORIS_PASSWORD", ""), "Apache Doris password")
	dorisDB := fs.String("doris-db", envOrDefault("DORIS_DB", "es_compat"), "Target Apache Doris database name")
	dorisBEScheme := fs.String("doris-be-scheme", envOrDefault("DORIS_BE_SCHEME", ""), "Optional Apache Doris BE HTTP scheme override (http or https; env: DORIS_BE_SCHEME)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(fs.Args(), " "))
	}
	normBEScheme, err := normalizeBESchemeCLI(*dorisBEScheme)
	if err != nil {
		return err
	}
	if stdout == nil {
		stdout = io.Discard
	}

	effectiveDSN := proxy.ApplyDSNAuth(*dorisDSN, *dorisUser, *dorisPassword)
	_, _ = fmt.Fprintf(stdout, "==> doris-es-proxy %s Connectivity Doctor\n", version)

	var failures []string
	mysqlOK := false

	_, _ = fmt.Fprintf(stdout, "  1. Checking Doris FE MySQL (%s)... ", redactDSN(effectiveDSN))
	db, err := sql.Open(sqlDriver, effectiveDSN)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "FAIL (%v)\n", err)
		failures = append(failures, fmt.Sprintf("FE MySQL open failed: %v", err))
	} else {
		defer func() { _ = db.Close() }()
		ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
		defer cancel()

		if pingErr := db.PingContext(ctx); pingErr != nil {
			_, _ = fmt.Fprintf(stdout, "UNREACHABLE (%v)\n", pingErr)
			failures = append(failures, fmt.Sprintf("FE MySQL unreachable: %v", pingErr))
		} else {
			var ver, verComment sql.NullString
			verErr := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&ver)
			commentErr := db.QueryRowContext(ctx, "SELECT @@version_comment").Scan(&verComment)
			if verErr != nil && commentErr != nil {
				_, _ = fmt.Fprintf(stdout, "FAIL (%v)\n", verErr)
				failures = append(failures, fmt.Sprintf("FE MySQL version query failed: %v", verErr))
			} else {
				mysqlOK = true
				vStr := strings.TrimSpace(ver.String)
				cStr := strings.TrimSpace(verComment.String)
				var summary string
				switch {
				case vStr != "" && cStr != "" && !strings.EqualFold(vStr, cStr):
					summary = vStr + " / " + cStr
				case vStr != "":
					summary = vStr
				default:
					summary = cStr
				}
				_, _ = fmt.Fprintf(stdout, "OK (%s)\n", summary)

				// 2. FE HTTP /api/bootstrap
				_, _ = fmt.Fprintf(stdout, "  2. Checking Doris FE HTTP (%s)... ", redactURLCredentials(*dorisHTTP))
				httpStatus, httpErr := checkDoctorFEHTTP(ctx, *dorisHTTP, *dorisUser, *dorisPassword)
				if httpErr != nil {
					if httpStatus >= 400 {
						_, _ = fmt.Fprintf(stdout, "FAIL (HTTP %d)\n", httpStatus)
					} else {
						_, _ = fmt.Fprintf(stdout, "UNREACHABLE (%v)\n", httpErr)
					}
					failures = append(failures, fmt.Sprintf("FE HTTP check failed: %v", httpErr))
				} else {
					_, _ = fmt.Fprintf(stdout, "OK (HTTP %d)\n", httpStatus)
				}

				// 3. SHOW BACKENDS (require >= 1 alive BE)
				_, _ = fmt.Fprintf(stdout, "  3. Checking Doris Backends (SHOW BACKENDS)... ")
				nodes, beErr := proxy.NewDorisSQLBackend(db, nil).ShowBackendsTelemetry(ctx)
				if beErr != nil {
					_, _ = fmt.Fprintf(stdout, "FAIL (%v)\n", beErr)
					failures = append(failures, fmt.Sprintf("SHOW BACKENDS failed: %v", beErr))
				} else {
					aliveBEs := 0
					for _, node := range nodes {
						if node.Alive {
							aliveBEs++
						}
					}
					if aliveBEs < 1 {
						_, _ = fmt.Fprintf(stdout, "FAIL (0/%d alive)\n", len(nodes))
						failures = append(failures, fmt.Sprintf("no alive Doris backends (0/%d alive)", len(nodes)))
					} else {
						_, _ = fmt.Fprintf(stdout, "OK (%d/%d alive)\n", aliveBEs, len(nodes))
						if beHTTPMsg := checkDoctorBEHTTP(ctx, *dorisHTTP, normBEScheme, nodes); beHTTPMsg != "" {
							_, _ = fmt.Fprintf(stdout, "     BE HTTP check: %s\n", beHTTPMsg)
						}
					}
				}

				// 4. _es_catalog presence & readability (non-fatal if fresh uninitialized cluster)
				safeDB := schema.EscapeDorisDatabaseIdent(*dorisDB)
				_, _ = fmt.Fprintf(stdout, "  4. Checking Doris catalog (`%s`.`_es_catalog`)... ", safeDB)
				if strings.TrimSpace(*dorisDB) == "" {
					_, _ = fmt.Fprintf(stdout, "SKIPPED (--doris-db empty)\n")
				} else {
					// #nosec G201 -- identifier is sanitized and backtick-escaped preserving case
					catalogSQL := fmt.Sprintf("SELECT COUNT(*) FROM `%s`.`_es_catalog`", safeDB)
					var catalogCount int64
					if catErr := db.QueryRowContext(ctx, catalogSQL).Scan(&catalogCount); catErr != nil {
						if isDoctorMissingCatalogError(catErr) {
							_, _ = fmt.Fprintf(stdout, "NOT_INITIALIZED (ok) [_es_catalog absent]\n")
						} else {
							_, _ = fmt.Fprintf(stdout, "FAIL (%v)\n", catErr)
							failures = append(failures, fmt.Sprintf("_es_catalog check failed: %v", catErr))
						}
					} else {
						_, _ = fmt.Fprintf(stdout, "OK (%d entries) [_es_catalog present]\n", catalogCount)
					}
				}

				// 5. Doris version & Unique Key ANN capability
				_, _ = fmt.Fprintf(stdout, "  5. Checking Doris Vector ANN capability... ")
				annSupported := dorisSupportsUniqueKeyANN(vStr) || dorisSupportsUniqueKeyANN(cStr)
				if annSupported {
					_, _ = fmt.Fprintf(stdout, "OK (Unique Key ANN supported, doris_version=%s)\n", summary)
				} else {
					_, _ = fmt.Fprintf(stdout, "INFO (Unique Key ANN unsupported, doris_version=%s; duplicate key model required for ANN)\n", summary)
				}
			}
		}

		if !mysqlOK {
			// 2. FE HTTP /api/bootstrap
			_, _ = fmt.Fprintf(stdout, "  2. Checking Doris FE HTTP (%s)... ", redactURLCredentials(*dorisHTTP))
			httpStatus, httpErr := checkDoctorFEHTTP(ctx, *dorisHTTP, *dorisUser, *dorisPassword)
			if httpErr != nil {
				if httpStatus >= 400 {
					_, _ = fmt.Fprintf(stdout, "FAIL (HTTP %d)\n", httpStatus)
				} else {
					_, _ = fmt.Fprintf(stdout, "UNREACHABLE (%v)\n", httpErr)
				}
				failures = append(failures, fmt.Sprintf("FE HTTP check failed: %v", httpErr))
			} else {
				_, _ = fmt.Fprintf(stdout, "OK (HTTP %d)\n", httpStatus)
			}

			// 3. SHOW BACKENDS
			_, _ = fmt.Fprintf(stdout, "  3. Checking Doris Backends (SHOW BACKENDS)... SKIPPED (MySQL unreachable)\n")

			// 4. _es_catalog
			safeDB := schema.EscapeDorisDatabaseIdent(*dorisDB)
			_, _ = fmt.Fprintf(stdout, "  4. Checking Doris catalog (`%s`.`_es_catalog`)... SKIPPED (MySQL unreachable)\n", safeDB)

			// 5. Vector ANN capability
			_, _ = fmt.Fprintf(stdout, "  5. Checking Doris Vector ANN capability... SKIPPED (MySQL unreachable)\n")
		}

		if len(failures) > 0 {
			return fmt.Errorf("doris-es-proxy doctor failed: %s", strings.Join(failures, "; "))
		}
		return nil
	}

	// Only reached when sql.Open itself failed: still report FE HTTP check.
	ctx, cancel := context.WithTimeout(parentCtx, 3*time.Second)
	defer cancel()
	_, _ = fmt.Fprintf(stdout, "  2. Checking Doris FE HTTP (%s)... ", redactURLCredentials(*dorisHTTP))
	httpStatus, httpErr := checkDoctorFEHTTP(ctx, *dorisHTTP, *dorisUser, *dorisPassword)
	if httpErr != nil {
		if httpStatus >= 400 {
			_, _ = fmt.Fprintf(stdout, "FAIL (HTTP %d)\n", httpStatus)
		} else {
			_, _ = fmt.Fprintf(stdout, "UNREACHABLE (%v)\n", httpErr)
		}
		failures = append(failures, fmt.Sprintf("FE HTTP check failed: %v", httpErr))
	} else {
		_, _ = fmt.Fprintf(stdout, "OK (HTTP %d)\n", httpStatus)
	}
	return fmt.Errorf("doris-es-proxy doctor failed: %s", strings.Join(failures, "; "))
}

func checkDoctorFEHTTP(ctx context.Context, rawEndpoints, defaultUser, defaultPass string) (int, error) {
	endpoints := splitCommaTrimmedCLI(rawEndpoints)
	if len(endpoints) == 0 {
		return 0, fmt.Errorf("empty --doris-http endpoint")
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	lastStatus := 0
	lastErrStatus := 0
	var errs []string
	for _, rawEP := range endpoints {
		u, err := url.Parse(rawEP)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Sprintf("invalid FE HTTP URL %q", redactURLCredentials(rawEP)))
			continue
		}
		reqUser, reqPass := defaultUser, defaultPass
		hasAuth := defaultPass != ""
		if u.User != nil {
			if uname := u.User.Username(); uname != "" {
				reqUser = uname
			}
			if pw, ok := u.User.Password(); ok {
				reqPass = pw
				hasAuth = true
			}
			u.User = nil
		}
		baseEP := strings.TrimRight(u.String(), "/")
		probePaths := []string{"/api/bootstrap", "/api/health"}
		var resp *http.Response
		var epErr error
		for idx, p := range probePaths {
			target := baseEP + p
			// #nosec G704 -- operator-supplied --doris-http endpoint in CLI doctor subcommand
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if reqErr != nil {
				epErr = reqErr
				break
			}
			if hasAuth && (reqUser != "" || reqPass != "") {
				req.SetBasicAuth(reqUser, reqPass)
			}
			resp, err = client.Do(req)
			if err != nil {
				epErr = err
				break
			}
			if resp.StatusCode == http.StatusNotFound && idx == 0 {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				continue
			}
			break
		}
		if epErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", redactURLCredentials(rawEP), epErr))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		lastStatus = resp.StatusCode
		if resp.StatusCode >= 400 {
			lastErrStatus = resp.StatusCode
			errs = append(errs, fmt.Sprintf("HTTP %d from %s", resp.StatusCode, redactURLCredentials(rawEP)))
		}
	}
	if len(errs) > 0 {
		if len(endpoints) == 1 {
			return lastErrStatus, errors.New(errs[0])
		}
		return lastErrStatus, fmt.Errorf("unhealthy FE endpoints (%d/%d): %s", len(errs), len(endpoints), strings.Join(errs, "; "))
	}
	return lastStatus, nil
}

func checkDoctorBEHTTP(ctx context.Context, feEndpoints, beSchemeOverride string, nodes []proxy.DorisBackendNodeTelemetry) string {
	scheme := "http"
	switch strings.ToLower(strings.TrimSpace(beSchemeOverride)) {
	case "http":
		scheme = "http"
	case "https":
		scheme = "https"
	default:
		for _, ep := range splitCommaTrimmedCLI(feEndpoints) {
			if u, err := url.Parse(ep); err == nil && strings.EqualFold(u.Scheme, "https") {
				scheme = "https"
				break
			}
		}
	}
	client := &http.Client{
		Timeout: 250 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	checked := 0
	healthy := 0
	for _, node := range nodes {
		if !node.Alive || node.HttpPort <= 0 || strings.TrimSpace(node.Host) == "" {
			continue
		}
		checked++
		probeCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		target := fmt.Sprintf("%s://%s/api/health", scheme, net.JoinHostPort(strings.TrimSpace(node.Host), strconv.Itoa(node.HttpPort)))
		// #nosec G704 -- BE host/port returned by operator's authenticated Doris FE SHOW BACKENDS query
		req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := client.Do(req)
		cancel()
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			healthy++
		}
	}
	if checked == 0 {
		return ""
	}
	return fmt.Sprintf("%d/%d alive BE /api/health reachable", healthy, checked)
}

func runMigrateSchemaSubcommandErr(args []string, stdout, stderr io.Writer) error {
	return runMigrateSchemaSubcommandCtxErr(context.Background(), args, stdout, stderr)
}

func runMigrateSchemaSubcommandCtxErr(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("migrate-schema", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	esURL := fs.String("es-url", envOrDefault("ES_URL", "http://127.0.0.1:9200"), "Source Elasticsearch / OpenSearch HTTP URL (env: ES_URL)")
	indexPattern := fs.String("index", "_all", "Index name or pattern to migrate")
	dorisDB := fs.String("db", "es_compat", "Target Apache Doris database name")
	outDir := fs.String("out-dir", "", "Optional directory to write per-index .sql DDL files (defaults to stdout)")
	esUser := fs.String("es-user", envOrDefault("ES_USER", ""), "Optional source Elasticsearch Basic Auth username (env: ES_USER)")
	esPassword := fs.String("es-password", envOrDefault("ES_PASSWORD", ""), "Optional source Elasticsearch Basic Auth password (env: ES_PASSWORD)")
	esAPIKey := fs.String("es-api-key", envOrDefault("ES_API_KEY", ""), "Optional source Elasticsearch ApiKey / Bearer token (env: ES_API_KEY)")
	esInsecure := fs.Bool("es-insecure-skip-verify", false, "Skip TLS certificate verification when connecting to source Elasticsearch")
	ddlFlags := registerCommonDDLFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional argument(s): %q", strings.Join(fs.Args(), " "))
	}
	ddlOpts, _, _, err := ddlFlags.buildDDLOptions(false)
	if err != nil {
		return err
	}

	trimmedESURL := strings.TrimSpace(*esURL)
	parsedESURL, err := url.Parse(trimmedESURL)
	if err != nil || (parsedESURL.Scheme != "http" && parsedESURL.Scheme != "https") || parsedESURL.Host == "" {
		return fmt.Errorf("invalid --es-url %q: must be an http or https URL with a non-empty host", redactURLCredentials(*esURL))
	}

	endpoint := strings.TrimRight(trimmedESURL, "/") + "/" + url.PathEscape(*indexPattern) + "/_mapping"
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if *esInsecure {
		// #nosec G402 -- explicit operator flag --es-insecure-skip-verify for self-signed ES clusters
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("invalid endpoint %s: %w", redactURLCredentials(endpoint), err)
	}
	if *esAPIKey != "" {
		if strings.HasPrefix(strings.ToLower(*esAPIKey), "apikey ") || strings.HasPrefix(strings.ToLower(*esAPIKey), "bearer ") {
			httpReq.Header.Set("Authorization", *esAPIKey)
		} else {
			httpReq.Header.Set("Authorization", "ApiKey "+*esAPIKey)
		}
	} else if *esUser != "" || *esPassword != "" {
		httpReq.SetBasicAuth(*esUser, *esPassword)
	}
	// #nosec G704 -- operator-supplied --es-url in CLI migrate-schema subcommand
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to fetch mappings from %s: %w", redactURLCredentials(endpoint), err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024*1024))
	if err != nil {
		return fmt.Errorf("failed to read mapping response from %s: %w", redactURLCredentials(endpoint), err)
	}
	if resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(string(raw))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "...(truncated)"
		}
		return fmt.Errorf("mapping endpoint %s returned HTTP %d: %s", redactURLCredentials(endpoint), resp.StatusCode, snippet)
	}

	var byIndex map[string]struct {
		Mappings *esast.MappingSpec `json:"mappings"`
	}
	if err := json.Unmarshal(raw, &byIndex); err != nil {
		return fmt.Errorf("invalid Elasticsearch _mapping response: %w", err)
	}

	idxNames := make([]string, 0, len(byIndex))
	for k := range byIndex {
		if !strings.HasPrefix(k, ".") {
			idxNames = append(idxNames, k)
		}
	}
	sort.Strings(idxNames)

	if *outDir != "" {
		seenFiles := make(map[string]string, len(idxNames)+1)
		seenFiles["00_create_database.sql"] = "<reserved database DDL>"
		for _, idxName := range idxNames {
			fileName := schema.SanitizeDorisIdentifier(idxName) + ".sql"
			if prev, exists := seenFiles[fileName]; exists {
				return fmt.Errorf("duplicate sanitized output filename %q for indices %q and %q", fileName, prev, idxName)
			}
			seenFiles[fileName] = idxName
		}
		cleanDir := filepath.Clean(*outDir)
		if err := os.MkdirAll(cleanDir, 0o750); err != nil {
			return fmt.Errorf("failed to create --out-dir %s: %w", cleanDir, err)
		}
		dbSQL := fmt.Sprintf("-- Generated by doris-es-proxy %s migrate-schema\nCREATE DATABASE IF NOT EXISTS `%s`;\n", version, schema.EscapeDorisDatabaseIdent(*dorisDB))
		if err := os.WriteFile(filepath.Join(cleanDir, "00_create_database.sql"), []byte(dbSQL), 0o600); err != nil {
			return fmt.Errorf("failed to write 00_create_database.sql: %w", err)
		}
		for _, idxName := range idxNames {
			entry := byIndex[idxName]
			compiled := schema.CompileIndexSchema(*dorisDB, idxName, entry.Mappings)
			safeCommentName := strings.NewReplacer("\n", " ", "\r", " ").Replace(idxName)
			ddlContent := fmt.Sprintf("-- Index: %s (Doris table: `%s`.`%s`)\n%s\n", safeCommentName, strings.ReplaceAll(compiled.DorisDB, "`", "``"), strings.ReplaceAll(compiled.DorisTable, "`", "``"), schema.GenerateCreateTableDDLWithOptions(compiled, ddlOpts))
			fileName := schema.SanitizeDorisIdentifier(idxName) + ".sql"
			if err := os.WriteFile(filepath.Join(cleanDir, fileName), []byte(ddlContent), 0o600); err != nil {
				return fmt.Errorf("failed to write %s: %w", fileName, err)
			}
		}
		return nil
	}

	_, _ = fmt.Fprintf(stdout, "-- Generated by doris-es-proxy %s migrate-schema\n", version)
	_, _ = fmt.Fprintf(stdout, "CREATE DATABASE IF NOT EXISTS `%s`;\n\n", schema.EscapeDorisDatabaseIdent(*dorisDB))
	for _, idxName := range idxNames {
		entry := byIndex[idxName]
		compiled := schema.CompileIndexSchema(*dorisDB, idxName, entry.Mappings)
		safeCommentName := strings.NewReplacer("\n", " ", "\r", " ").Replace(idxName)
		_, _ = fmt.Fprintf(stdout, "-- Index: %s (Doris table: `%s`.`%s`)\n%s\n\n", safeCommentName, strings.ReplaceAll(compiled.DorisDB, "`", "``"), strings.ReplaceAll(compiled.DorisTable, "`", "``"), schema.GenerateCreateTableDDLWithOptions(compiled, ddlOpts))
	}
	return nil
}

func parseMappingJSON(raw []byte) (*esast.MappingSpec, error) {
	var createReq esast.IndexCreateRequest
	if err := json.Unmarshal(raw, &createReq); err == nil && createReq.Mappings != nil && len(createReq.Mappings.Properties) > 0 {
		return createReq.Mappings, nil
	}
	var spec esast.MappingSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, err
	}
	return &spec, nil
}
