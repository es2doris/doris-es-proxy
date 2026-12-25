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

package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

var (
	streamLoadPrefixLinkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")
	streamLoadPrefixLinkLocalV6 = netip.MustParsePrefix("fe80::/10")
	streamLoadPrefixCGNATV4     = netip.MustParsePrefix("100.64.0.0/10")
	streamLoadPrefixBenchV4     = netip.MustParsePrefix("198.18.0.0/15")
	streamLoadPrefixProtoV4     = netip.MustParsePrefix("192.0.0.0/24")
	streamLoadAddrAWSIMDSv6     = netip.MustParseAddr("fd00:ec2::254")
	streamLoadPrefixAWSIMDSv6   = netip.MustParsePrefix("fd00:ec2::/32")
	streamLoadPrefixNAT64WK     = netip.MustParsePrefix("64:ff9b::/96")
	streamLoadPrefixNAT64Loc    = netip.MustParsePrefix("64:ff9b:1::/48")
	streamLoadPrefix6to4        = netip.MustParsePrefix("2002::/16")
	streamLoadPrefixTeredo      = netip.MustParsePrefix("2001::/32")
	streamLoadPrefixV4Compat    = netip.MustParsePrefix("::/96")
)

const maxStreamLoadErrorDetailBytes = 512

// StreamLoadConfig configures the Apache Doris HTTP Stream Load client.
type StreamLoadConfig struct {
	FEHTTPEndpoint       string // Comma-separated Doris FE HTTP endpoints, e.g. "http://127.0.0.1:8030,http://127.0.0.2:8030"
	BEScheme             string // Optional Doris BE HTTP scheme override ("http" or "https"; defaults to FE scheme)
	User                 string // e.g. "root"
	Password             string
	Database             string        // e.g. "es_compat"
	Timeout              time.Duration // Request timeout (default 30s)
	MaxBatchBytes        int           // Optional maximum bytes per single HTTP Stream Load batch (default 64 MiB)
	MaxRetries           int           // Transient retry count after attempt 1 (0 defaults to 4 => 5 total attempts; <0 disables retries)
	BaseBackoff          time.Duration // Initial backoff delay (default 100ms)
	MaxBackoff           time.Duration // Maximum backoff delay (default 2s)
	MaxConcurrentUploads int           // Maximum concurrent HTTP Stream Load requests in flight (default 16)
	OnLoadComplete       func(dur time.Duration, bytes int64, retries int, err error)
}

// StreamLoadOptions configures per-load Doris Stream Load behavior.
type StreamLoadOptions struct {
	TableKeyModel string // "unique" (default) or "duplicate"
}

// StreamLoadClient streams NDJSON document batches into Apache Doris Unique Key Merge-on-Write
// tables while preserving Basic Auth headers across validated FE :8030 -> BE :8040 HTTP 307 redirects.
type StreamLoadClient struct {
	cfg              StreamLoadConfig
	httpClient       *http.Client
	errHTTPClient    *http.Client
	cachedBEBase     atomic.Value // string base URL (e.g. "http://127.0.0.1:8040") discovered from FE 307 redirect
	allowedHostsMu   sync.RWMutex
	allowedBEHosts   map[string]struct{}
	hasDiscoveredBEs atomic.Bool
	beMu             sync.RWMutex
	explicitBEs      []string // Discovered live BE base URLs populated via SetDiscoveredBEs
	redirectBEs      []string // Discovered live BE base URLs learned via validated FE 307 redirects
	evictedBEs       map[string]time.Time
	beCooldown       time.Duration
	beCursor         atomic.Uint64
	feCursor         atomic.Uint64
	uploadSemOnce    sync.Once
	uploadSem        chan struct{}
	lookupNetIP      func(ctx context.Context, network, host string) ([]netip.Addr, error)
	onLoadMu         sync.RWMutex
	onLoadComplete   func(dur time.Duration, bytes int64, retries int, err error)
}

// ConfiguredBEScheme returns the explicit Doris Backend HTTP scheme override ("http" or "https"), or "".
func (c *StreamLoadClient) ConfiguredBEScheme() string {
	if c == nil {
		return ""
	}
	s := strings.ToLower(strings.TrimSpace(c.cfg.BEScheme))
	if s == "http" || s == "https" {
		return s
	}
	return ""
}

// SetOnLoadComplete updates the callback invoked when each Stream Load batch finishes.
func (c *StreamLoadClient) SetOnLoadComplete(fn func(dur time.Duration, bytes int64, retries int, err error)) {
	if c == nil {
		return
	}
	c.onLoadMu.Lock()
	c.onLoadComplete = fn
	c.onLoadMu.Unlock()
}

func (c *StreamLoadClient) getOnLoadComplete() func(dur time.Duration, bytes int64, retries int, err error) {
	if c == nil {
		return nil
	}
	c.onLoadMu.RLock()
	fn := c.onLoadComplete
	c.onLoadMu.RUnlock()
	if fn != nil {
		return fn
	}
	return c.cfg.OnLoadComplete
}

func NewStreamLoadClient(cfg StreamLoadConfig) *StreamLoadClient {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	c := &StreamLoadClient{
		cfg:            cfg,
		allowedBEHosts: make(map[string]struct{}),
	}
	c.ensureUploadSem()
	c.seedConfiguredHosts()

	baseDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: nil, // Explicitly ignore ambient HTTP_PROXY/HTTPS_PROXY so metadata/internal targets cannot be reached via proxy bypass.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if isBlockedStreamLoadHost(host) {
				return nil, fmt.Errorf("stream load dial blocked: metadata or link-local address %q", host)
			}
			feLoopback := c.isConfiguredFELoopback()
			if parsedIP, ok := parseNormalizedStreamLoadIP(host); ok {
				if isBlockedStreamLoadAddr(parsedIP) {
					return nil, fmt.Errorf("stream load dial blocked: metadata or link-local IP %s", parsedIP)
				}
				if !feLoopback && parsedIP.IsLoopback() {
					return nil, fmt.Errorf("stream load dial blocked: loopback IP %s disallowed for non-loopback FE endpoint", parsedIP)
				}
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(parsedIP.String(), port))
			}
			ips, resolveErr := c.resolveNetIPs(ctx, "ip", host)
			if resolveErr != nil {
				return nil, resolveErr
			}
			for _, ip := range ips {
				cleanIP := ip.Unmap().WithZone("")
				if isBlockedStreamLoadAddr(cleanIP) {
					return nil, fmt.Errorf("stream load dial blocked: host %q resolved to metadata or link-local IP %s", host, ip)
				}
				if !feLoopback && cleanIP.IsLoopback() {
					return nil, fmt.Errorf("stream load dial blocked: host %q resolved to loopback IP %s for non-loopback FE endpoint", host, ip)
				}
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("stream load dial failed: no IP addresses resolved for %q", host)
			}
			var lastDialErr error
			for _, ip := range ips {
				conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastDialErr = dialErr
			}
			return nil, lastDialErr
		},
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		MaxConnsPerHost:       128,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	c.httpClient = &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		// Preserve Authorization and Stream Load headers only when Doris FE (:8030) redirects to a verified Doris BE (:8040) /_stream_load endpoint without scheme downgrade.
		CheckRedirect: c.checkStreamLoadRedirect,
	}
	errTimeout := cfg.Timeout
	if errTimeout > 10*time.Second {
		errTimeout = 10 * time.Second
	}
	c.errHTTPClient = &http.Client{
		Timeout:   errTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c
}

func (c *StreamLoadClient) ensureUploadSem() chan struct{} {
	if c == nil {
		return nil
	}
	c.uploadSemOnce.Do(func() {
		capSize := c.cfg.MaxConcurrentUploads
		if capSize <= 0 {
			capSize = 16
		}
		c.uploadSem = make(chan struct{}, capSize)
	})
	return c.uploadSem
}

func (c *StreamLoadClient) acquireUploadSlot(ctx context.Context) (func(), error) {
	sem := c.ensureUploadSem()
	if sem == nil {
		return func() {}, nil
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *StreamLoadClient) isConfiguredFELoopback() bool {
	if c == nil {
		return false
	}
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil || len(feURLs) == 0 {
		return false
	}
	for _, feURL := range feURLs {
		if !isLoopbackStreamLoadHost(feURL.Hostname()) {
			return false
		}
	}
	return true
}

func (c *StreamLoadClient) resolveNetIPs(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if c != nil && c.lookupNetIP != nil {
		return c.lookupNetIP(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

func (c *StreamLoadClient) seedConfiguredHosts() {
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil {
		return
	}
	allLoopback := len(feURLs) > 0
	for _, feURL := range feURLs {
		feHost := feURL.Hostname()
		if normFE := normalizeStreamLoadHost(feHost); normFE != "" && !isBlockedStreamLoadHost(feHost) {
			c.allowedBEHosts[normFE] = struct{}{}
		}
		if !isLoopbackStreamLoadHost(feHost) {
			allLoopback = false
		}
	}
	if allLoopback {
		c.allowedBEHosts["127.0.0.1"] = struct{}{}
		c.allowedBEHosts["::1"] = struct{}{}
		c.allowedBEHosts["localhost"] = struct{}{}
	}
}

// AllowBEHosts registers Doris Backend (BE) hostnames or IP addresses (e.g. discovered from `SHOW BACKENDS`)
// in the thread-safe Stream Load redirect and ErrorURL allowlist. Cloud metadata and link-local addresses
// are unconditionally ignored; loopback addresses are only accepted when all configured FE endpoints are loopback.
func (c *StreamLoadClient) AllowBEHosts(hosts []string) {
	if c == nil || len(hosts) == 0 {
		return
	}
	feLoopback := c.isConfiguredFELoopback()
	c.allowedHostsMu.Lock()
	defer c.allowedHostsMu.Unlock()
	if c.allowedBEHosts == nil {
		c.allowedBEHosts = make(map[string]struct{}, len(hosts))
	}
	accepted := false
	for _, raw := range hosts {
		extracted := extractStreamLoadHost(raw)
		if extracted == "" || isBlockedStreamLoadHost(extracted) {
			continue
		}
		if isLoopbackStreamLoadHost(extracted) && !feLoopback {
			continue
		}
		if norm := normalizeStreamLoadHost(extracted); norm != "" {
			c.allowedBEHosts[norm] = struct{}{}
			accepted = true
		}
	}
	if accepted {
		c.hasDiscoveredBEs.Store(true)
	}
}

func (c *StreamLoadClient) hasDiscoveredBEHosts() bool {
	return c != nil && c.hasDiscoveredBEs.Load()
}

// SetDiscoveredBEs updates the live Doris Backend HTTP base URLs (e.g. "http://10.0.0.11:8040")
// used for round-robin Stream Load dispatch, validating each against metadata/scheme/loopback policy.
func (c *StreamLoadClient) SetDiscoveredBEs(beBases []string) {
	if c == nil {
		return
	}
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil {
		return
	}
	reqHTTPS := streamLoadAnyHTTPS(feURLs)
	beScheme := c.ConfiguredBEScheme()
	enforceScheme := ""
	if beScheme != "" {
		enforceScheme = beScheme
	} else if reqHTTPS {
		enforceScheme = "https"
	}
	feLoopback := c.isConfiguredFELoopback()

	validBases := make([]string, 0, len(beBases))
	validHosts := make([]string, 0, len(beBases))
	seen := make(map[string]struct{}, len(beBases))
	for _, raw := range beBases {
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		if trimmed == "" {
			continue
		}
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			continue
		}
		if enforceScheme != "" && scheme != enforceScheme {
			continue
		}
		host := u.Hostname()
		if host == "" || isBlockedStreamLoadHost(host) {
			continue
		}
		if isLoopbackStreamLoadHost(host) && !feLoopback {
			continue
		}
		normBase := streamLoadNormalizedBase(u)
		if _, dup := seen[normBase]; dup {
			continue
		}
		seen[normBase] = struct{}{}
		validBases = append(validBases, normBase)
		validHosts = append(validHosts, host)
	}

	if len(validHosts) > 0 {
		c.AllowBEHosts(validHosts)
	}
	c.beMu.Lock()
	c.explicitBEs = validBases
	if len(c.evictedBEs) > 0 {
		now := time.Now()
		validSet := make(map[string]struct{}, len(validBases))
		for _, base := range validBases {
			validSet[base] = struct{}{}
		}
		for ep, until := range c.evictedBEs {
			_, stillValid := validSet[ep]
			if !stillValid || !now.Before(until) {
				delete(c.evictedBEs, ep)
			}
		}
		if len(c.evictedBEs) == 0 {
			c.evictedBEs = nil
		}
	}
	c.beMu.Unlock()
	if len(validBases) > 0 {
		c.cachedBEBase.Store(validBases[0])
	} else {
		c.cachedBEBase.Store("")
	}
}

// AllowedBEHosts returns a sorted snapshot of currently allowlisted Doris FE/BE hosts.
func (c *StreamLoadClient) AllowedBEHosts() []string {
	if c == nil {
		return nil
	}
	c.allowedHostsMu.RLock()
	defer c.allowedHostsMu.RUnlock()
	out := make([]string, 0, len(c.allowedBEHosts))
	for h := range c.allowedBEHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (c *StreamLoadClient) hasAllowedBEHost(normHost string) bool {
	if c == nil || normHost == "" {
		return false
	}
	c.allowedHostsMu.RLock()
	_, ok := c.allowedBEHosts[normHost]
	c.allowedHostsMu.RUnlock()
	return ok
}

func (c *StreamLoadClient) isKnownBackendHostForAuthR69(u *url.URL) bool {
	if c == nil || u == nil {
		return false
	}
	h := extractStreamLoadHost(u.Host)
	if h == "" {
		return false
	}
	if isLoopbackStreamLoadHost(h) {
		return true
	}
	norm := strings.ToLower(strings.TrimSuffix(h, "."))
	if feURLs, err := c.parseConfiguredFEURLs(); err == nil {
		for _, fe := range feURLs {
			if fe != nil && strings.EqualFold(extractStreamLoadHost(fe.Host), norm) {
				return true
			}
		}
	}
	if c.hasAllowedBEHost(norm) {
		return true
	}
	c.beMu.RLock()
	defer c.beMu.RUnlock()
	for _, b := range c.redirectBEs {
		if bu, err := url.Parse(b); err == nil && strings.EqualFold(extractStreamLoadHost(bu.Host), norm) {
			return true
		}
	}
	return false
}

// ProbeFEHealth probes configured Doris FE HTTP endpoints concurrently on /api/health
// (falling back to /api/bootstrap on HTTP 404), returning true immediately as soon as any
// configured FE answers 2xx and canceling any slower remaining probes.
func (c *StreamLoadClient) ProbeFEHealth(ctx context.Context) bool {
	if c == nil {
		return false
	}
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil || len(feURLs) == 0 {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	httpCli := c.errHTTPClient
	if httpCli == nil {
		httpCli = &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	var validBases []string
	for _, feURL := range feURLs {
		if feURL == nil || isBlockedStreamLoadHost(feURL.Hostname()) {
			continue
		}
		validBases = append(validBases, streamLoadNormalizedBase(feURL))
	}
	if len(validBases) == 0 {
		return false
	}
	resultCh := make(chan bool, len(validBases))
	var wg sync.WaitGroup
	for _, base := range validBases {
		wg.Add(1)
		go func(feBase string) {
			defer wg.Done()
			for _, p := range []string{"/api/health", "/api/bootstrap"} {
				// #nosec G704 -- feBase is operator-configured and validated by isBlockedStreamLoadHost
				req, reqErr := http.NewRequestWithContext(probeCtx, http.MethodGet, feBase+p, nil)
				if reqErr != nil {
					return
				}
				if c.cfg.User != "" || c.cfg.Password != "" {
					req.SetBasicAuth(c.cfg.User, c.cfg.Password)
				}
				// #nosec G704 -- configured FE health check over SSRF-hardened errHTTPClient transport
				resp, doErr := httpCli.Do(req)
				if doErr != nil {
					return
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
					resultCh <- true
					return
				}
				if resp.StatusCode != http.StatusNotFound {
					return
				}
			}
		}(base)
	}
	allDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allDone)
	}()
	select {
	case ok := <-resultCh:
		if ok {
			cancel()
			return true
		}
	case <-allDone:
		select {
		case ok := <-resultCh:
			if ok {
				return true
			}
		default:
		}
	}
	return false
}

func extractStreamLoadHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return u.Hostname()
		}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			return strings.TrimSpace(h)
		}
	}
	return s
}

func parseNormalizedStreamLoadIP(host string) (netip.Addr, bool) {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	if zoneIdx := strings.IndexByte(h, '%'); zoneIdx >= 0 {
		h = h[:zoneIdx]
	}
	if h == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

func normalizeStreamLoadHost(raw string) string {
	h := extractStreamLoadHost(raw)
	if h == "" {
		return ""
	}
	if addr, ok := parseNormalizedStreamLoadIP(h); ok {
		return addr.String()
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}

func isBlockedStreamLoadAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	clean := addr.Unmap().WithZone("")
	return clean.IsUnspecified() ||
		clean.IsMulticast() ||
		clean.IsLinkLocalUnicast() ||
		clean.IsLinkLocalMulticast() ||
		streamLoadPrefixLinkLocalV4.Contains(clean) ||
		streamLoadPrefixLinkLocalV6.Contains(clean) ||
		streamLoadPrefixCGNATV4.Contains(clean) ||
		streamLoadPrefixBenchV4.Contains(clean) ||
		streamLoadPrefixProtoV4.Contains(clean) ||
		clean == streamLoadAddrAWSIMDSv6 ||
		streamLoadPrefixAWSIMDSv6.Contains(clean) ||
		(clean.Is6() && (streamLoadPrefixNAT64WK.Contains(clean) ||
			streamLoadPrefixNAT64Loc.Contains(clean) ||
			streamLoadPrefix6to4.Contains(clean) ||
			streamLoadPrefixTeredo.Contains(clean) ||
			streamLoadPrefixV4Compat.Contains(clean)))
}

func isBlockedStreamLoadHost(host string) bool {
	h := extractStreamLoadHost(host)
	if h == "" {
		return true
	}
	if addr, ok := parseNormalizedStreamLoadIP(h); ok {
		return isBlockedStreamLoadAddr(addr)
	}
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	switch lower {
	case "metadata.google.internal", "metadata.goog", "metadata", "instance-data":
		return true
	default:
		return false
	}
}

func isLoopbackStreamLoadHost(host string) bool {
	h := extractStreamLoadHost(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(h, "."), "localhost") {
		return true
	}
	if addr, ok := parseNormalizedStreamLoadIP(h); ok {
		return addr.IsLoopback()
	}
	return false
}

func isPrivateVPCStreamLoadIP(host string) bool {
	addr, ok := parseNormalizedStreamLoadIP(host)
	if !ok || isBlockedStreamLoadAddr(addr) {
		return false
	}
	return addr.IsPrivate()
}

func streamLoadNormalizedBase(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host
}

func streamLoadAnyHTTPS(feURLs []*url.URL) bool {
	for _, feURL := range feURLs {
		if feURL != nil && strings.EqualFold(feURL.Scheme, "https") {
			return true
		}
	}
	return false
}

func isValidStreamLoadPath(p string) bool {
	if !strings.HasPrefix(p, "/api/") || !strings.HasSuffix(p, "/_stream_load") {
		return false
	}
	inner := strings.TrimPrefix(p, "/api/")
	inner = strings.TrimSuffix(inner, "/_stream_load")
	parts := strings.Split(inner, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return false
	}
	return parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".."
}

func (c *StreamLoadClient) parseConfiguredFEURLs() ([]*url.URL, error) {
	if c == nil {
		return nil, fmt.Errorf("empty Doris FEHTTPEndpoint")
	}
	rawAll := strings.TrimSpace(c.cfg.FEHTTPEndpoint)
	if rawAll == "" {
		return nil, fmt.Errorf("empty Doris FEHTTPEndpoint")
	}
	parts := strings.Split(rawAll, ",")
	urls := make([]*url.URL, 0, len(parts))
	for _, part := range parts {
		raw := strings.TrimSpace(part)
		if raw == "" {
			continue
		}
		feURL, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid Doris FEHTTPEndpoint: %w", err)
		}
		scheme := strings.ToLower(feURL.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("unsupported Doris FEHTTPEndpoint scheme %q", feURL.Scheme)
		}
		if feURL.Hostname() == "" {
			return nil, fmt.Errorf("missing host in Doris FEHTTPEndpoint")
		}
		urls = append(urls, feURL)
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("empty Doris FEHTTPEndpoint")
	}
	return urls, nil
}

func (c *StreamLoadClient) parseConfiguredFEURL() (*url.URL, error) {
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil {
		return nil, err
	}
	return feURLs[0], nil
}

func (c *StreamLoadClient) isTrustedTargetHostAnyFE(feURLs []*url.URL, targetHost string) bool {
	if len(feURLs) == 0 {
		return false
	}
	if isBlockedStreamLoadHost(targetHost) {
		return false
	}
	normTarget := normalizeStreamLoadHost(targetHost)
	if normTarget == "" {
		return false
	}
	for _, feURL := range feURLs {
		if feURL == nil {
			continue
		}
		normFE := normalizeStreamLoadHost(feURL.Hostname())
		if normFE != "" && normTarget == normFE {
			return true
		}
	}
	feIsLoopback := c.isConfiguredFELoopback()
	if isLoopbackStreamLoadHost(targetHost) {
		return feIsLoopback
	}
	if c.hasAllowedBEHost(normTarget) {
		return true
	}
	// Private VPC / container bridge bootstrap before SHOW BACKENDS or SetDiscoveredBEs has populated
	// discovered BEs: permit RFC1918/ULA BE targets ONLY when !c.hasDiscoveredBEHosts() AND FE is private/loopback.
	if !c.hasDiscoveredBEHosts() && isPrivateVPCStreamLoadIP(targetHost) {
		for _, feURL := range feURLs {
			if feURL == nil {
				continue
			}
			feHost := feURL.Hostname()
			if isPrivateVPCStreamLoadIP(feHost) || isLoopbackStreamLoadHost(feHost) {
				return true
			}
		}
	}
	return false
}

func (c *StreamLoadClient) validateStreamLoadTargetHostAndScheme(targetURL *url.URL) (*url.URL, error) {
	if targetURL == nil {
		return nil, fmt.Errorf("nil stream load target URL")
	}
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil {
		return nil, err
	}
	targetScheme := strings.ToLower(targetURL.Scheme)
	if targetScheme != "http" && targetScheme != "https" {
		return nil, fmt.Errorf("stream load rejected unsupported scheme %q", targetURL.Scheme)
	}
	beScheme := c.ConfiguredBEScheme()
	if beScheme == "" && streamLoadAnyHTTPS(feURLs) && targetScheme != "https" {
		return nil, fmt.Errorf("stream load rejected scheme downgrade from https to %s", targetScheme)
	}
	if beScheme != "" && targetScheme != beScheme {
		return nil, fmt.Errorf("stream load rejected scheme %s outside configured --doris-be-scheme %s", targetScheme, beScheme)
	}
	if targetURL.User != nil {
		return nil, fmt.Errorf("stream load rejected embedded userinfo in target URL")
	}
	targetHost := targetURL.Hostname()
	if isBlockedStreamLoadHost(targetHost) {
		return nil, fmt.Errorf("stream load rejected blocked metadata or link-local host %q", targetHost)
	}
	if !c.isTrustedTargetHostAnyFE(feURLs, targetHost) {
		return nil, fmt.Errorf("stream load rejected untrusted redirect host %q", targetHost)
	}
	return feURLs[0], nil
}

func (c *StreamLoadClient) validateStreamLoadTargetURL(targetURL *url.URL) error {
	if _, err := c.validateStreamLoadTargetHostAndScheme(targetURL); err != nil {
		return err
	}
	if !isValidStreamLoadPath(targetURL.Path) {
		return fmt.Errorf("stream load rejected non-stream-load redirect path %q", targetURL.Path)
	}
	return nil
}

func (c *StreamLoadClient) validateCachedBEBaseURL(rawBase string) bool {
	trimmed := strings.TrimSpace(rawBase)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return false
	}
	uCopy := *u
	uCopy.Path = "/api/_db/_tbl/_stream_load"
	return c.validateStreamLoadTargetURL(&uCopy) == nil
}

func (c *StreamLoadClient) matchesConfiguredRedirectUserinfo(u *url.Userinfo) bool {
	if u == nil {
		return true
	}
	user := u.Username()
	pass, hasPass := u.Password()
	if user == "" && (!hasPass || pass == "") {
		return true
	}
	cfgUser := c.cfg.User
	cfgPass := c.cfg.Password
	passOK := !hasPass || pass == "" || pass == cfgPass
	if user == cfgUser && passOK {
		return true
	}
	// Apache Doris FE 307 Stream Load redirects may emit cluster-qualified usernames such as
	// "default_cluster:root" (encoded or raw) or "root@default_cluster" in Location userinfo.
	if cfgUser != "" && len(user) > len(cfgUser)+1 &&
		(strings.HasSuffix(user, ":"+cfgUser) || strings.HasPrefix(user, cfgUser+"@")) &&
		passOK {
		return true
	}
	if cfgUser != "" && user != "" && hasPass {
		if pass == cfgUser || pass == cfgUser+":" || pass == cfgUser+":"+cfgPass {
			return true
		}
	}
	return false
}

func isValidGetLoadStatePathR71(p string) bool {
	if !strings.HasPrefix(p, "/api/") || !strings.HasSuffix(p, "/get_load_state") {
		return false
	}
	parts := strings.Split(strings.Trim(p, "/"), "/")
	return len(parts) == 3 && parts[0] == "api" && parts[1] != "" && parts[2] == "get_load_state"
}

func (c *StreamLoadClient) checkStreamLoadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		req.Header.Del("Authorization")
		return fmt.Errorf("stopped after 5 redirects")
	}
	if len(via) > 0 && req.URL != nil && req.URL.User != nil && c.matchesConfiguredRedirectUserinfo(req.URL.User) {
		req.URL.User = nil
	}
	_, err := c.validateStreamLoadTargetHostAndScheme(req.URL)
	if err != nil {
		req.Header.Del("Authorization")
		return err
	}
	isSameGetLoadState := len(via) > 0 && via[0].URL != nil &&
		isValidGetLoadStatePathR71(via[0].URL.Path) &&
		req.URL.Path == via[0].URL.Path
	if !isSameGetLoadState && (!isValidStreamLoadPath(req.URL.Path) || (len(via) > 0 && via[0].URL != nil && req.URL.Path != via[0].URL.Path)) {
		req.Header.Del("Authorization")
		return fmt.Errorf("stream load rejected non-stream-load redirect path %q", req.URL.Path)
	}
	if len(via) > 0 {
		if auth := via[0].Header.Get("Authorization"); auth != "" {
			// #nosec G119 -- validated Doris BE redirect on non-downgraded scheme, allowlisted BE host, and exact /api/<db>/<table>/_stream_load path
			req.Header.Set("Authorization", auth)
		}
		for _, h := range []string{
			"Expect", "format", "read_json_by_line", "strip_outer_array", "timezone", "timeout",
			"hidden_columns", "function_column.sequence_col", "label",
			"traceparent", "X-Request-ID", "X-Opaque-Id",
		} {
			if v := via[0].Header.Get(h); v != "" && req.Header.Get(h) == "" {
				req.Header.Set(h, v)
			}
		}
	}
	return nil
}

type streamLoadResponse struct {
	Status             string `json:"Status"`
	Message            string `json:"Message"`
	ExistingJobStatus  string `json:"ExistingJobStatus"`
	NumberTotalRows    int64  `json:"NumberTotalRows"`
	NumberLoadedRows   int64  `json:"NumberLoadedRows"`
	NumberFilteredRows int64  `json:"NumberFilteredRows"`
	ErrorURL           string `json:"ErrorURL"`
}

// LoadNDJSON sends a batch of shredded NDJSON rows to Doris via transactional HTTP Stream Load.
// Note: Standard transactional Stream Load (without `group_commit` and without `fuzzy_parse: true`)
// commits synchronously before returning `Status: "Success"`, supports `merge_type: MERGE` with
// `delete: __DORIS_DELETE_SIGN__ = 1` and `function_column.sequence_col: _version`, and allows
// heterogeneous optional fields across documents in the same `/_bulk` NDJSON batch.
func (c *StreamLoadClient) LoadNDJSON(
	ctx context.Context,
	table string,
	ndjsonPayload []byte,
	syncRefresh bool,
) error {
	return c.LoadNDJSONWithOptions(ctx, table, ndjsonPayload, syncRefresh, StreamLoadOptions{})
}

// LoadNDJSONWithOptions sends a batch of NDJSON rows to Doris via transactional HTTP Stream Load
// with explicit StreamLoadOptions (such as TableKeyModel: "duplicate").
func (c *StreamLoadClient) LoadNDJSONWithOptions(
	ctx context.Context,
	table string,
	ndjsonPayload []byte,
	syncRefresh bool,
	opts StreamLoadOptions,
) error {
	if len(bytes.TrimSpace(ndjsonPayload)) == 0 {
		return nil
	}
	maxBytes := c.cfg.MaxBatchBytes
	if maxBytes <= 0 {
		maxBytes = 64 * 1024 * 1024
	}
	if len(ndjsonPayload) > maxBytes {
		trimmed := bytes.TrimRight(ndjsonPayload, "\n")
		if bytes.IndexByte(trimmed, '\n') >= 0 {
			chunkStart := -1
			chunkEnd := 0
			chunkRows := 0
			chunkIdx := 0
			pos := 0
			for pos <= len(trimmed) {
				nextNL := bytes.IndexByte(trimmed[pos:], '\n')
				var lineEnd int
				if nextNL < 0 {
					lineEnd = len(trimmed)
				} else {
					lineEnd = pos + nextNL
				}
				line := trimmed[pos:lineEnd]
				if len(bytes.TrimSpace(line)) > 0 {
					// Preserve trailing newline when present so zero-copy slice has identical NDJSON framing.
					elemEnd := lineEnd
					if nextNL >= 0 {
						elemEnd++
					}
					if chunkStart >= 0 && (chunkEnd-chunkStart)+(elemEnd-pos) > maxBytes {
						chunkSlice := trimmed[chunkStart:chunkEnd]
						if err := c.loadSingleNDJSONBatchWithOptions(ctx, table, chunkSlice, syncRefresh, opts); err != nil {
							return fmt.Errorf("stream load table %q chunk %d (%d bytes, %d rows) failed: %w", table, chunkIdx, len(chunkSlice), chunkRows, err)
						}
						chunkIdx++
						chunkStart = -1
						chunkRows = 0
					}
					if chunkStart < 0 {
						chunkStart = pos
					}
					chunkEnd = elemEnd
					chunkRows++
				}
				if nextNL < 0 {
					break
				}
				pos = lineEnd + 1
			}
			if chunkStart >= 0 {
				chunkSlice := trimmed[chunkStart:chunkEnd]
				if err := c.loadSingleNDJSONBatchWithOptions(ctx, table, chunkSlice, syncRefresh, opts); err != nil {
					if chunkIdx > 0 {
						return fmt.Errorf("stream load table %q chunk %d (%d bytes, %d rows) failed: %w", table, chunkIdx, len(chunkSlice), chunkRows, err)
					}
					return err
				}
			}
			return nil
		}
	}
	return c.loadSingleNDJSONBatchWithOptions(ctx, table, ndjsonPayload, syncRefresh, opts)
}

func (c *StreamLoadClient) retrySettings() (maxAttempts int, baseBackoff, maxBackoff time.Duration) {
	if c.cfg.MaxRetries < 0 {
		maxAttempts = 1
	} else if c.cfg.MaxRetries == 0 {
		maxAttempts = 5 // 1 initial + 4 retries
	} else {
		maxAttempts = 1 + c.cfg.MaxRetries
	}
	baseBackoff = c.cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 100 * time.Millisecond
	}
	maxBackoff = c.cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 2 * time.Second
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	return maxAttempts, baseBackoff, maxBackoff
}

func jitteredStreamLoadDelay(retryIdx int, base, maxDelay time.Duration) time.Duration {
	delay := base
	for i := 0; i < retryIdx && delay < maxDelay; i++ {
		if delay > maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	if delay <= 0 {
		return time.Millisecond
	}
	// Apply +/- 20% jitter using crypto/rand so backoff jitter is goroutine-safe.
	jitterRange := int64(delay) / 5
	if jitterRange > 0 {
		var offset int64
		if nBig, err := rand.Int(rand.Reader, big.NewInt(2*jitterRange+1)); err == nil {
			offset = nBig.Int64() - jitterRange
		}
		delay = time.Duration(int64(delay) + offset)
		if delay > maxDelay {
			delay = maxDelay
		}
		if delay < time.Millisecond {
			delay = time.Millisecond
		}
	}
	return delay
}

func streamLoadRoundRobinIdx(cursor uint64, offset, n int) int {
	if n <= 0 {
		return 0
	}
	if offset > 0 {
		cursor += uint64(offset) // #nosec G115 -- guarded offset > 0 fits in uint64
	}
	return int(cursor % uint64(n)) // #nosec G115 -- guarded n > 0; modulo result is strictly in [0, n)
}

const defaultBEBaseCooldownR79 = 30 * time.Second

func (c *StreamLoadClient) beCooldownDurationR79() time.Duration {
	if c != nil && c.beCooldown > 0 {
		return c.beCooldown
	}
	return defaultBEBaseCooldownR79
}

func (c *StreamLoadClient) selectTargetBase(feBases []string, attempt int, startFEIdx uint64) (string, bool) {
	if len(feBases) == 0 {
		return "", false
	}
	if attempt == 1 {
		now := time.Now()
		var candidate string
		fastPicked := false
		c.beMu.RLock()
		if len(c.evictedBEs) == 0 {
			if len(c.explicitBEs) > 0 {
				candidate = c.explicitBEs[streamLoadRoundRobinIdx(c.beCursor.Add(1)-1, 0, len(c.explicitBEs))]
			}
			fastPicked = true
		} else {
			hasExpired := false
			for _, until := range c.evictedBEs {
				if !now.Before(until) {
					hasExpired = true
					break
				}
			}
			if !hasExpired {
				if len(c.explicitBEs) > 0 {
					var activeCount int
					for _, eb := range c.explicitBEs {
						if _, ev := c.evictedBEs[eb]; !ev {
							activeCount++
						}
					}
					if activeCount > 0 {
						pick := streamLoadRoundRobinIdx(c.beCursor.Add(1)-1, 0, activeCount)
						seen := 0
						for _, eb := range c.explicitBEs {
							if _, ev := c.evictedBEs[eb]; !ev {
								if seen == pick {
									candidate = eb
									break
								}
								seen++
							}
						}
					}
				}
				fastPicked = true
			}
		}
		c.beMu.RUnlock()
		if !fastPicked {
			c.beMu.Lock()
			for b, until := range c.evictedBEs {
				if !now.Before(until) {
					delete(c.evictedBEs, b)
				}
			}
			var activeExplicit []string
			for _, eb := range c.explicitBEs {
				if until, evicted := c.evictedBEs[eb]; !evicted || !now.Before(until) {
					activeExplicit = append(activeExplicit, eb)
				}
			}
			if len(activeExplicit) > 0 {
				candidate = activeExplicit[streamLoadRoundRobinIdx(c.beCursor.Add(1)-1, 0, len(activeExplicit))]
			}
			c.beMu.Unlock()
		}
		if candidate != "" && c.validateCachedBEBaseURL(candidate) {
			return candidate, true
		}

		cached, _ := c.cachedBEBase.Load().(string)
		if cached == "" {
			c.beMu.RLock()
			hasRedir := len(c.redirectBEs) > 0
			c.beMu.RUnlock()
			if hasRedir {
				c.beMu.Lock()
				if len(c.redirectBEs) > 0 {
					c.redirectBEs = nil
				}
				c.beMu.Unlock()
			}
		} else {
			c.beMu.RLock()
			if len(c.redirectBEs) > 0 {
				if len(c.evictedBEs) == 0 {
					candidate = c.redirectBEs[streamLoadRoundRobinIdx(c.beCursor.Add(1)-1, 0, len(c.redirectBEs))]
				} else {
					var activeRedir []string
					for _, rb := range c.redirectBEs {
						if until, evicted := c.evictedBEs[rb]; !evicted || !now.Before(until) {
							activeRedir = append(activeRedir, rb)
						}
					}
					if len(activeRedir) > 0 {
						candidate = activeRedir[streamLoadRoundRobinIdx(c.beCursor.Add(1)-1, 0, len(activeRedir))]
					} else if until, evicted := c.evictedBEs[cached]; !evicted || !now.Before(until) {
						candidate = cached
					} else {
						candidate = ""
					}
				}
			} else if len(c.evictedBEs) == 0 {
				candidate = cached
			} else if until, evicted := c.evictedBEs[cached]; !evicted || !now.Before(until) {
				candidate = cached
			} else {
				candidate = ""
			}
			c.beMu.RUnlock()
			if candidate != "" {
				if c.validateCachedBEBaseURL(candidate) {
					return candidate, true
				}
				c.evictBEBase(candidate)
			}
		}
	}
	feIdx := streamLoadRoundRobinIdx(startFEIdx, attempt-1, len(feBases))
	return feBases[feIdx], false
}

func (c *StreamLoadClient) evictBEBase(badBase string) {
	until := time.Now().Add(c.beCooldownDurationR79())
	now := time.Now()
	c.beMu.Lock()
	if c.evictedBEs == nil {
		c.evictedBEs = make(map[string]time.Time)
	}
	c.evictedBEs[badBase] = until
	c.redirectBEs = removeStreamLoadBaseLocked(c.redirectBEs, badBase)
	nextCached := ""
	for _, eb := range c.explicitBEs {
		if eu, evicted := c.evictedBEs[eb]; !evicted || !now.Before(eu) {
			nextCached = eb
			break
		}
	}
	if nextCached == "" && len(c.redirectBEs) > 0 {
		nextCached = c.redirectBEs[0]
	}
	c.beMu.Unlock()
	if cur, _ := c.cachedBEBase.Load().(string); cur == badBase || cur != "" {
		c.cachedBEBase.Store(nextCached)
	}
}

func removeStreamLoadBaseLocked(slice []string, target string) []string {
	if len(slice) == 0 {
		return slice
	}
	out := slice[:0]
	for _, s := range slice {
		if s != target {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (c *StreamLoadClient) recordDiscoveredRedirectBE(resolvedBase string, feBaseSet map[string]struct{}) {
	if resolvedBase == "" {
		return
	}
	if _, isFE := feBaseSet[resolvedBase]; isFE {
		return
	}
	if !c.validateCachedBEBaseURL(resolvedBase) {
		return
	}
	c.beMu.Lock()
	delete(c.evictedBEs, resolvedBase)
	found := false
	for _, b := range c.redirectBEs {
		if b == resolvedBase {
			found = true
			break
		}
	}
	if !found {
		if len(c.redirectBEs) >= 64 {
			copy(c.redirectBEs, c.redirectBEs[1:])
			c.redirectBEs[len(c.redirectBEs)-1] = resolvedBase
		} else {
			c.redirectBEs = append(c.redirectBEs, resolvedBase)
		}
	}
	c.beMu.Unlock()
	c.cachedBEBase.Store(resolvedBase)
}

func sanitizeStreamLoadHeaderVal(v string) string {
	v = strings.TrimSpace(v)
	if strings.ContainsAny(v, "\r\n") {
		v = strings.ReplaceAll(v, "\r", "")
		v = strings.ReplaceAll(v, "\n", "")
	}
	return v
}

func isNonRetryableStreamLoadErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "stream load rejected") ||
		strings.Contains(msg, "stream load dial blocked") ||
		strings.Contains(msg, "stopped after 5 redirects") ||
		strings.Contains(msg, "FEHTTPEndpoint")
}

func sanitizeStreamLoadLabelR68(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 128))
	for i := 0; i < len(raw) && b.Len() < 128; i++ {
		ch := raw[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

var streamLoadInstanceSaltR73 = func() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffff)
}()

func buildStreamLoadBatchLabelR68(table string) string {
	suffix := fmt.Sprintf("_%s_%d_%d", streamLoadInstanceSaltR73, time.Now().UnixNano(), atomic.AddUint64(&streamLoadLabelSeq, 1))
	const prefix = "es_proxy_"
	maxTbl := 128 - len(prefix) - len(suffix)
	cleanTbl := sanitizeStreamLoadLabelR68(schema.SanitizeDorisIdentifier(table))
	if cleanTbl == "" {
		cleanTbl = "tbl"
	}
	if maxTbl > 0 && len(cleanTbl) > maxTbl {
		cleanTbl = cleanTbl[:maxTbl]
	} else if maxTbl <= 0 {
		cleanTbl = ""
	}
	lbl := sanitizeStreamLoadLabelR68(prefix + cleanTbl + suffix)
	if len(lbl) > 128 {
		lbl = lbl[:128]
	}
	return lbl
}

func (c *StreamLoadClient) loadSingleNDJSONBatchWithOptions(
	ctx context.Context,
	table string,
	ndjsonPayload []byte,
	syncRefresh bool,
	opts StreamLoadOptions,
) (retErr error) {
	if len(bytes.TrimSpace(ndjsonPayload)) == 0 {
		return nil
	}
	batchStart := time.Now()
	retries := 0
	if onLoadComplete := c.getOnLoadComplete(); onLoadComplete != nil {
		defer func() {
			onLoadComplete(time.Since(batchStart), int64(len(ndjsonPayload)), retries, retErr)
		}()
	}

	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil {
		return err
	}
	feBases := make([]string, 0, len(feURLs))
	feBaseSet := make(map[string]struct{}, len(feURLs))
	for _, feURL := range feURLs {
		if isBlockedStreamLoadHost(feURL.Hostname()) {
			return fmt.Errorf("stream load rejected blocked metadata or link-local FEHTTPEndpoint host %q", feURL.Hostname())
		}
		base := streamLoadNormalizedBase(feURL)
		feBases = append(feBases, base)
		feBaseSet[base] = struct{}{}
	}

	dbClean := strings.TrimSpace(strings.ReplaceAll(c.cfg.Database, "\x00", ""))
	if dbClean == "" {
		dbClean = schema.SanitizeDorisIdentifier(c.cfg.Database)
	}
	safeDB := url.PathEscape(dbClean)
	safeTable := url.PathEscape(schema.SanitizeDorisIdentifier(table))
	isDuplicateModel := strings.EqualFold(strings.TrimSpace(opts.TableKeyModel), "duplicate")

	maxAttempts, baseBackoff, maxBackoff := c.retrySettings()
	var lastErr error
	batchLabel := buildStreamLoadBatchLabelR68(table)
	startFEIdx := c.feCursor.Add(1) - 1

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt > 1 {
			retries++
			delay := jitteredStreamLoadDelay(attempt-2, baseBackoff, maxBackoff)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}

		targetBase, usedBE := c.selectTargetBase(feBases, attempt, startFEIdx)
		endpoint := fmt.Sprintf("%s/api/%s/%s/_stream_load", targetBase, safeDB, safeTable)

		// #nosec G704 -- endpoint is constructed from validated FE/BE base URL and sanitized Doris identifiers
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(ndjsonPayload))
		if err != nil {
			return err
		}
		req.SetBasicAuth(c.cfg.User, c.cfg.Password)
		req.Header.Set("Expect", "100-continue")
		req.Header.Set("label", batchLabel)
		req.Header.Set("format", "json")
		req.Header.Set("read_json_by_line", "true")
		req.Header.Set("strip_outer_array", "false")
		req.Header.Set("timezone", "+00:00")
		timeoutDur := c.cfg.Timeout
		if deadline, hasDL := ctx.Deadline(); hasDL {
			if rem := time.Until(deadline); rem > 0 && (timeoutDur <= 0 || rem < timeoutDur) {
				timeoutDur = rem
			}
		}
		if timeoutDur > 0 {
			secs := int(math.Ceil(timeoutDur.Seconds()))
			if secs < 1 {
				secs = 1
			} else if secs > 3600 {
				secs = 3600
			}
			req.Header.Set("timeout", strconv.Itoa(secs))
		}
		if !isDuplicateModel {
			req.Header.Set("hidden_columns", "__DORIS_DELETE_SIGN__")
			req.Header.Set("function_column.sequence_col", "_version")
		}
		if meta, ok := TraceMetaFromContext(ctx); ok {
			if tp := sanitizeStreamLoadHeaderVal(meta.Traceparent); tp != "" {
				req.Header.Set("traceparent", tp)
			}
			if rid := sanitizeStreamLoadHeaderVal(meta.RequestID); rid != "" {
				req.Header.Set("X-Request-ID", rid)
			}
			if oid := sanitizeStreamLoadHeaderVal(meta.OpaqueID); oid != "" {
				req.Header.Set("X-Opaque-Id", oid)
			}
		}

		releaseSlot, slotErr := c.acquireUploadSlot(ctx)
		if slotErr != nil {
			return slotErr
		}
		// #nosec G704 -- validated Doris FE/BE Stream Load HTTP request
		resp, err := c.httpClient.Do(req)
		if err != nil {
			releaseSlot()
			if usedBE {
				c.evictBEBase(targetBase)
			}
			lastErr = fmt.Errorf("doris stream load HTTP error: %w", err)
			if ctx.Err() != nil {
				return lastErr
			}
			// Per-attempt http.Client.Timeout fires context.DeadlineExceeded while caller ctx is still active;
			// retry with the next BE/FE endpoint rather than aborting.
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			if isNonRetryableStreamLoadErr(err) {
				return lastErr
			}
			continue
		}

		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
		_ = resp.Body.Close()
		releaseSlot()
		if readErr != nil {
			if usedBE {
				c.evictBEBase(targetBase)
			}
			lastErr = fmt.Errorf("reading stream load response: %w", readErr)
			if ctx.Err() != nil {
				return lastErr
			}
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests ||
			resp.StatusCode == http.StatusRequestTimeout ||
			resp.StatusCode == http.StatusInternalServerError ||
			resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout {
			if usedBE {
				c.evictBEBase(targetBase)
			}
			lastErr = fmt.Errorf("transient stream load HTTP %d: %s", resp.StatusCode, string(bodyBytes))
			continue
		}

		var slResp streamLoadResponse
		if err := json.Unmarshal(bodyBytes, &slResp); err != nil || (slResp.Status == "" && resp.StatusCode >= 400) {
			if usedBE && attempt < maxAttempts {
				c.evictBEBase(targetBase)
				lastErr = fmt.Errorf("unexpected stream load response from BE (HTTP %d): %s", resp.StatusCode, string(bodyBytes))
				continue
			}
			return fmt.Errorf("unexpected stream load response (HTTP %d): %s", resp.StatusCode, string(bodyBytes))
		}
		if strings.EqualFold(slResp.Status, "Label Already Exists") {
			existingStatus := strings.ToUpper(strings.TrimSpace(slResp.ExistingJobStatus))
			switch existingStatus {
			case "VISIBLE", "FINISHED":
				if attempt > 1 {
					return nil
				}
			case "COMMITTED":
				if !syncRefresh && attempt > 1 {
					return nil
				}
				pollState := c.pollLoadStateUntilVisible(ctx, feBases, safeDB, batchLabel)
				if pollState == "VISIBLE" && attempt > 1 {
					if resp.Request != nil && resp.Request.URL != nil &&
						c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
						c.recordDiscoveredRedirectBE(streamLoadNormalizedBase(resp.Request.URL), feBaseSet)
					}
					return nil
				}
				if (pollState == "ABORTED" || pollState == "UNKNOWN") && attempt < maxAttempts {
					batchLabel = buildStreamLoadBatchLabelR68(table)
					lastErr = fmt.Errorf("doris stream load aborted after label exists status %q (poll=%s): %s", slResp.ExistingJobStatus, pollState, slResp.Message)
					continue
				}
				if pollState != "VISIBLE" && attempt < maxAttempts {
					lastErr = fmt.Errorf("doris stream load label already exists with status %q: %s", slResp.ExistingJobStatus, slResp.Message)
					continue
				}
			case "RUNNING":
				pollState := c.pollLoadStateUntilVisible(ctx, feBases, safeDB, batchLabel)
				if pollState == "VISIBLE" && attempt > 1 {
					if resp.Request != nil && resp.Request.URL != nil &&
						c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
						c.recordDiscoveredRedirectBE(streamLoadNormalizedBase(resp.Request.URL), feBaseSet)
					}
					return nil
				}
				if (pollState == "ABORTED" || pollState == "UNKNOWN") && attempt < maxAttempts {
					batchLabel = buildStreamLoadBatchLabelR68(table)
					lastErr = fmt.Errorf("doris stream load aborted after running label exists %q (poll=%s): %s", slResp.ExistingJobStatus, pollState, slResp.Message)
					continue
				}
				if pollState != "VISIBLE" && attempt < maxAttempts {
					lastErr = fmt.Errorf("doris stream load label already exists with status %q: %s", slResp.ExistingJobStatus, slResp.Message)
					continue
				}
			case "PREPARE", "PRECOMMITTED", "LOADING":
				pollState := c.pollLoadStateUntilVisible(ctx, feBases, safeDB, batchLabel)
				if pollState == "VISIBLE" && attempt > 1 {
					if resp.Request != nil && resp.Request.URL != nil &&
						c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
						c.recordDiscoveredRedirectBE(streamLoadNormalizedBase(resp.Request.URL), feBaseSet)
					}
					return nil
				}
				if (pollState == "ABORTED" || pollState == "UNKNOWN") && attempt < maxAttempts {
					batchLabel = buildStreamLoadBatchLabelR68(table)
					lastErr = fmt.Errorf("doris stream load aborted after prepare label exists %q (poll=%s): %s", slResp.ExistingJobStatus, pollState, slResp.Message)
					continue
				}
				if pollState != "VISIBLE" && attempt < maxAttempts {
					lastErr = fmt.Errorf("doris stream load label already exists with status %q: %s", slResp.ExistingJobStatus, slResp.Message)
					continue
				}
			case "ABORTED", "CANCELLED":
				if attempt < maxAttempts {
					batchLabel = buildStreamLoadBatchLabelR68(table)
					lastErr = fmt.Errorf("doris stream load label already exists with status %q: %s", slResp.ExistingJobStatus, slResp.Message)
					continue
				}
			}
			detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
			msg := slResp.Message
			if msg == "" {
				msg = string(bodyBytes)
			}
			return fmt.Errorf("doris stream load failed (HTTP %d, status=%s, existing_job_status=%s): %s (error_url=%s detail=%s)",
				resp.StatusCode, slResp.Status, slResp.ExistingJobStatus, msg, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
		}
		isPublishTimeout := strings.EqualFold(slResp.Status, "Publish Timeout")
		if isPublishTimeout && syncRefresh {
			pollState := c.pollLoadStateUntilVisible(ctx, feBases, safeDB, batchLabel)
			if pollState == "VISIBLE" {
				if slResp.NumberFilteredRows > 0 {
					detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
					return fmt.Errorf("doris stream load filtered %d/%d rows: %s (error_url=%s detail=%s)",
						slResp.NumberFilteredRows, slResp.NumberTotalRows, slResp.Message, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
				}
				if resp.Request != nil && resp.Request.URL != nil &&
					c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
					resolvedBase := streamLoadNormalizedBase(resp.Request.URL)
					c.recordDiscoveredRedirectBE(resolvedBase, feBaseSet)
				}
				return nil
			}
			if (pollState == "ABORTED" || pollState == "UNKNOWN") && attempt < maxAttempts {
				batchLabel = buildStreamLoadBatchLabelR68(table)
				lastErr = fmt.Errorf("doris stream load aborted after publish timeout (status=%s, poll=%s): %s", slResp.Status, pollState, slResp.Message)
				continue
			}
			if attempt < maxAttempts {
				backoffPoll := c.pollLoadStateUntilVisible(ctx, feBases, safeDB, batchLabel)
				if backoffPoll == "VISIBLE" {
					if slResp.NumberFilteredRows > 0 {
						detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
						return fmt.Errorf("doris stream load filtered %d/%d rows: %s (error_url=%s detail=%s)",
							slResp.NumberFilteredRows, slResp.NumberTotalRows, slResp.Message, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
					}
					if resp.Request != nil && resp.Request.URL != nil &&
						c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
						resolvedBase := streamLoadNormalizedBase(resp.Request.URL)
						c.recordDiscoveredRedirectBE(resolvedBase, feBaseSet)
					}
					return nil
				}
				if backoffPoll == "ABORTED" || backoffPoll == "UNKNOWN" {
					batchLabel = buildStreamLoadBatchLabelR68(table)
					lastErr = fmt.Errorf("doris stream load aborted after publish timeout (status=%s, poll=%s): %s", slResp.Status, backoffPoll, slResp.Message)
					continue
				}
				detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
				msg := slResp.Message
				if msg == "" {
					msg = string(bodyBytes)
				}
				return fmt.Errorf("doris stream load failed (HTTP %d, status=%s, sync_refresh=true): %s (error_url=%s detail=%s)",
					resp.StatusCode, slResp.Status, msg, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
			}
			detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
			msg := slResp.Message
			if msg == "" {
				msg = string(bodyBytes)
			}
			return fmt.Errorf("doris stream load failed (HTTP %d, status=%s, sync_refresh=true): %s (error_url=%s detail=%s)",
				resp.StatusCode, slResp.Status, msg, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
		}
		if !strings.EqualFold(slResp.Status, "Success") && !isPublishTimeout {
			if isTransientStreamLoadError(slResp.Status, slResp.Message) && attempt < maxAttempts {
				if usedBE {
					c.evictBEBase(targetBase)
				}
				batchLabel = buildStreamLoadBatchLabelR68(table)
				lastErr = fmt.Errorf("doris stream load transient failure (status=%s): %s", slResp.Status, slResp.Message)
				continue
			}
			detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
			msg := slResp.Message
			if msg == "" {
				msg = string(bodyBytes)
			}
			return fmt.Errorf("doris stream load failed (HTTP %d, status=%s): %s (error_url=%s detail=%s)", resp.StatusCode, slResp.Status, msg, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
		}
		if slResp.NumberFilteredRows > 0 {
			detail := c.fetchErrorURLDetail(ctx, slResp.ErrorURL)
			return fmt.Errorf("doris stream load filtered %d/%d rows: %s (error_url=%s detail=%s)",
				slResp.NumberFilteredRows, slResp.NumberTotalRows, slResp.Message, sanitizeStreamLoadErrorURLR74(slResp.ErrorURL), detail)
		}
		if resp.Request != nil && resp.Request.URL != nil &&
			c.validateStreamLoadTargetURL(resp.Request.URL) == nil {
			resolvedBase := streamLoadNormalizedBase(resp.Request.URL)
			c.recordDiscoveredRedirectBE(resolvedBase, feBaseSet)
		}
		return nil
	}
	return lastErr
}

func (c *StreamLoadClient) pollLoadStateUntilVisible(ctx context.Context, feBases []string, safeDB, batchLabel string) string {
	if c == nil || len(feBases) == 0 || safeDB == "" || batchLabel == "" || c.httpClient == nil {
		return ""
	}
	pollTimeout := min(max(c.cfg.Timeout/2, 5*time.Second), 15*time.Second)
	pollCtx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	ctx = pollCtx
	_, baseBackoff, maxBackoffCfg := c.retrySettings()
	pollDelay := min(baseBackoff, 25*time.Millisecond)
	if pollDelay <= 0 {
		pollDelay = 10 * time.Millisecond
	}
	maxPollDelay := min(max(maxBackoffCfg, 50*time.Millisecond), 500*time.Millisecond)
	escapedLabel := url.QueryEscape(batchLabel)
	_, hasDeadline := ctx.Deadline()
	const fallbackMaxPolls = 20
	consecutive404 := 0
	for poll := 0; hasDeadline || poll < fallbackMaxPolls; poll++ {
		if ctx.Err() != nil {
			return ""
		}
		if poll > 0 {
			timer := time.NewTimer(pollDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ""
			case <-timer.C:
			}
			pollDelay = min(pollDelay*2, maxPollDelay)
		}
		endpoint := fmt.Sprintf("%s/api/%s/get_load_state?label=%s", feBases[poll%len(feBases)], safeDB, escapedLabel)
		// #nosec G704 -- configured Doris FE HTTP get_load_state poll
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return ""
		}
		req.SetBasicAuth(c.cfg.User, c.cfg.Password)
		// #nosec G704 -- configured Doris FE HTTP get_load_state poll
		resp, err := c.httpClient.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			consecutive404++
			if consecutive404 >= len(feBases) {
				return ""
			}
			continue
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusRequestTimeout &&
			resp.StatusCode != http.StatusTooManyRequests {
			return ""
		}
		consecutive404 = 0
		if resp.StatusCode >= http.StatusInternalServerError {
			continue
		}
		var env struct {
			Code  int             `json:"code"`
			State string          `json:"state"`
			Data  json.RawMessage `json:"data"`
		}
		if json.Unmarshal(raw, &env) != nil {
			continue
		}
		if env.Code != 0 {
			return ""
		}
		st := strings.ToUpper(strings.TrimSpace(env.State))
		if st == "" && len(env.Data) > 0 {
			var strData string
			if json.Unmarshal(env.Data, &strData) == nil {
				st = strings.ToUpper(strings.TrimSpace(strData))
			} else {
				var objData struct {
					State string `json:"state"`
				}
				if json.Unmarshal(env.Data, &objData) == nil {
					st = strings.ToUpper(strings.TrimSpace(objData.State))
				}
			}
		}
		if st == "" {
			continue
		}
		switch st {
		case "VISIBLE", "FINISHED":
			return "VISIBLE"
		case "ABORTED", "CANCELLED", "CANCEL":
			return "ABORTED"
		case "UNKNOWN":
			return "UNKNOWN"
		}
	}
	return ""
}

var streamLoadLabelSeq uint64

func isTransientStreamLoadError(status, msg string) bool {
	combined := strings.ToUpper(status + " " + msg)
	return strings.Contains(combined, "TOO_MANY_VERSIONS") ||
		strings.Contains(combined, "-235") ||
		strings.Contains(combined, "TOO MANY TABLET VERSIONS") ||
		strings.Contains(combined, "MEM_LIMIT_EXCEEDED") ||
		strings.Contains(combined, "MEMORY LIMIT EXCEEDED") ||
		strings.Contains(combined, "SERVICE_UNAVAILABLE") ||
		strings.Contains(combined, "SCHEMA_CHANGE") ||
		strings.Contains(combined, "DOING SCHEMA CHANGE") ||
		strings.Contains(combined, "UNDER SCHEMA CHANGE") ||
		strings.Contains(combined, "BACKEND IS NOT ALIVE") ||
		strings.Contains(combined, "NO AVAILABLE BACKEND") ||
		strings.Contains(combined, "NOT MASTER") ||
		strings.Contains(combined, "E1008") ||
		strings.Contains(combined, "LOAD CHANNEL") ||
		strings.Contains(combined, "IS NOT NORMAL") ||
		strings.Contains(combined, "TXN_CONFLICT") ||
		strings.Contains(combined, "TABLET_NOT_FOUND") ||
		strings.Contains(combined, "TRY AGAIN")
}

func (c *StreamLoadClient) validateErrorDetailURL(parsedErrURL *url.URL) (*url.URL, bool) {
	if parsedErrURL == nil || parsedErrURL.User != nil {
		return nil, false
	}
	feURLs, err := c.parseConfiguredFEURLs()
	if err != nil || len(feURLs) == 0 {
		return nil, false
	}
	errScheme := strings.ToLower(parsedErrURL.Scheme)
	if errScheme != "http" && errScheme != "https" {
		return nil, false
	}
	beScheme := c.ConfiguredBEScheme()
	if beScheme == "" && streamLoadAnyHTTPS(feURLs) && errScheme != "https" {
		return nil, false
	}
	if beScheme != "" && errScheme != beScheme {
		return nil, false
	}
	if !strings.Contains(parsedErrURL.Path, "_load_error") {
		return nil, false
	}
	targetHost := parsedErrURL.Hostname()
	if isBlockedStreamLoadHost(targetHost) || !c.isTrustedTargetHostAnyFE(feURLs, targetHost) {
		return nil, false
	}
	return feURLs[0], true
}

func sanitizeStreamLoadErrorDetail(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "<!doctype") ||
		strings.HasPrefix(lower, "<html") ||
		strings.HasPrefix(lower, "<head") ||
		strings.HasPrefix(lower, "<body") ||
		strings.HasPrefix(lower, "<script") ||
		strings.HasPrefix(lower, "<style") ||
		strings.HasPrefix(lower, "<?xml") ||
		strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<body") ||
		strings.Contains(lower, "<script") {
		return ""
	}
	cleaned := trimmed
	if strings.Contains(lower, "</") || strings.HasPrefix(trimmed, "<") {
		var noTags strings.Builder
		noTags.Grow(len(trimmed))
		inTag := false
		for i := 0; i < len(trimmed); i++ {
			switch trimmed[i] {
			case '<':
				inTag = true
			case '>':
				if inTag {
					inTag = false
					noTags.WriteByte(' ')
				} else {
					noTags.WriteByte('>')
				}
			default:
				if !inTag {
					noTags.WriteByte(trimmed[i])
				}
			}
		}
		cleaned = noTags.String()
	}

	var b strings.Builder
	b.Grow(min(len(cleaned), maxStreamLoadErrorDetailBytes))
	prevSpace := true
	for i := 0; i < len(cleaned); {
		r, width := utf8.DecodeRuneInString(cleaned[i:])
		i += width
		if r == utf8.RuneError && width == 1 {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsSpace(r) {
			if !prevSpace && b.Len()+1 <= maxStreamLoadErrorDetailBytes {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		var encoded [utf8.UTFMax]byte
		n := utf8.EncodeRune(encoded[:], r)
		if b.Len()+n > maxStreamLoadErrorDetailBytes {
			break
		}
		b.Write(encoded[:n])
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func sanitizeStreamLoadErrorURLR74(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return sanitizeStreamLoadErrorDetail(trimmed)
	}
	if u.User != nil {
		u.User = nil
	}
	return u.String()
}

func (c *StreamLoadClient) fetchErrorURLDetail(ctx context.Context, errURL string) string {
	trimmed := strings.TrimSpace(errURL)
	if trimmed == "" {
		return ""
	}
	parsedErrURL, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	feURL, ok := c.validateErrorDetailURL(parsedErrURL)
	if !ok {
		return ""
	}
	// #nosec G704 -- fetching diagnostic error summary from allowlisted Doris BE _load_error URL without following redirects
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedErrURL.String(), nil)
	if err != nil {
		return ""
	}
	if (c.cfg.User != "" || c.cfg.Password != "") && strings.EqualFold(feURL.Scheme, parsedErrURL.Scheme) && c.isKnownBackendHostForAuthR69(parsedErrURL) {
		req.SetBasicAuth(c.cfg.User, c.cfg.Password)
	}
	httpCli := c.errHTTPClient
	if httpCli == nil {
		var tr http.RoundTripper
		if c.httpClient != nil && c.httpClient.Transport != nil {
			tr = c.httpClient.Transport
		} else {
			tr = &http.Transport{Proxy: nil}
		}
		httpCli = &http.Client{
			Timeout:   5 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	// #nosec G704 -- validated Doris BE _load_error diagnostic GET request
	resp, err := httpCli.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return ""
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return sanitizeStreamLoadErrorDetail(string(raw))
}
