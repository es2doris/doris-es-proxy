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
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

const (
	// DefaultBulkCoalesceMaxBytes is the default per-table byte threshold (8 MiB) at which a
	// coalesced Stream Load batch is flushed immediately before its time window expires.
	DefaultBulkCoalesceMaxBytes = 8 * 1024 * 1024
	// DefaultQueryCacheMaxEntries bounds the number of cached search responses when --query-cache-ttl > 0.
	DefaultQueryCacheMaxEntries = 512
	// DefaultQueryCacheMaxEntryBytes bounds the serialized size (1 MiB) of a single cached search response.
	DefaultQueryCacheMaxEntryBytes = 1 * 1024 * 1024
)

const (
	maxConcurrentCoalescerFlushes = 16
	maxCoalescerShardsR68         = 1024
	defaultCoalescerShardIdleR68  = 5 * time.Minute
)

type coalesceSubmission struct {
	data     []byte
	canceled bool
	docIDs   []string
}

type coalesceBatch struct {
	buf           bytes.Buffer
	submissions   []*coalesceSubmission
	pendingDocIDs map[string]int
	totalBytes    int
	flushing      bool
	done          chan struct{}
	err           error
	timer         *time.Timer
	activeWaiters int64
}

type tableCoalesceShard struct {
	flushMu        sync.Mutex
	mu             sync.Mutex
	batch          *coalesceBatch
	inflight       map[*coalesceBatch]struct{}
	pruned         bool
	lastActiveUnix atomic.Int64
}

// StreamLoadCoalescer implements per-table sharded group-commit micro-batching across concurrent
// `/_bulk` and single-document `PUT /{index}/_doc/{id}` requests targeting Apache Doris tables,
// preventing tablet version exhaustion (`-235 TOO_MANY_VERSIONS`) without cross-table lock contention.
type StreamLoadCoalescer struct {
	shardsMu sync.RWMutex
	shards   map[string]*tableCoalesceShard

	// Legacy lock and maps retained only so white-box unit tests (e.g. round8_test.go) setting
	// c.batches directly continue to work; hot-path operations lock only the target table shard.
	mu                sync.Mutex
	window            time.Duration
	maxBytes          int
	closed            bool
	batches           map[string]*coalesceBatch
	inflight          map[*coalesceBatch]string
	windowNs          atomic.Int64
	maxBytesAtom      atomic.Int64
	flushTimeoutNs    atomic.Int64
	closedFlag        atomic.Bool
	bgMu              sync.Mutex
	bgClosing         bool
	bgWg              sync.WaitGroup
	semOnce           sync.Once
	sem               chan struct{}
	loadFn            func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error
	coalescedRequests int64
	coalescedFlushes  int64
	inflightWaiters   atomic.Int64
}

func (c *StreamLoadCoalescer) flushSem() chan struct{} {
	c.semOnce.Do(func() {
		c.sem = make(chan struct{}, maxConcurrentCoalescerFlushes)
	})
	return c.sem
}

// Enabled reports whether background micro-batch coalescing is currently active.
func (c *StreamLoadCoalescer) Enabled() bool {
	return c != nil && c.windowNs.Load() > 0 && !c.closedFlag.Load()
}

func newStreamLoadCoalescer(loadFn func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error) *StreamLoadCoalescer {
	c := &StreamLoadCoalescer{
		shards:   make(map[string]*tableCoalesceShard),
		maxBytes: DefaultBulkCoalesceMaxBytes,
		batches:  make(map[string]*coalesceBatch),
		inflight: make(map[*coalesceBatch]string),
		loadFn:   loadFn,
	}
	c.flushSem()
	c.maxBytesAtom.Store(int64(DefaultBulkCoalesceMaxBytes))
	c.flushTimeoutNs.Store(int64(60 * time.Second))
	return c
}

// SetFlushTimeout sets the flush timeout budget for coalesced Stream Load batches.
func (c *StreamLoadCoalescer) SetFlushTimeout(d time.Duration) {
	if c == nil || d <= 0 {
		return
	}
	c.flushTimeoutNs.Store(int64(d))
}

func (c *StreamLoadCoalescer) effectiveFlushTimeout() time.Duration {
	if c != nil {
		if ns := c.flushTimeoutNs.Load(); ns > 0 {
			return time.Duration(ns)
		}
	}
	return 60 * time.Second
}

// Configure sets the group-commit time window and maximum batch byte threshold.
// Setting `window <= 0` disables micro-batch coalescing (each write executes immediately).
func (c *StreamLoadCoalescer) Configure(window time.Duration, maxBytes int) {
	if maxBytes <= 0 {
		maxBytes = DefaultBulkCoalesceMaxBytes
	}
	c.windowNs.Store(int64(window))
	c.maxBytesAtom.Store(int64(maxBytes))
	c.mu.Lock()
	c.window = window
	c.maxBytes = maxBytes
	c.mu.Unlock()
}

// Stats returns the total number of coalesced write requests and executed backend Stream Load flushes.
func (c *StreamLoadCoalescer) Stats() (requests, flushes int64) {
	return atomic.LoadInt64(&c.coalescedRequests), atomic.LoadInt64(&c.coalescedFlushes)
}

func (c *StreamLoadCoalescer) getShard(table string) *tableCoalesceShard {
	c.shardsMu.RLock()
	sh := c.shards[table]
	c.shardsMu.RUnlock()
	return sh
}

func (c *StreamLoadCoalescer) getOrCreateShard(table string) *tableCoalesceShard {
	c.shardsMu.RLock()
	sh := c.shards[table]
	c.shardsMu.RUnlock()
	if sh != nil {
		sh.lastActiveUnix.Store(time.Now().UnixNano())
		return sh
	}
	now := time.Now()
	c.shardsMu.Lock()
	defer c.shardsMu.Unlock()
	if c.shards == nil {
		c.shards = make(map[string]*tableCoalesceShard)
	}
	if sh = c.shards[table]; sh == nil {
		if len(c.shards) >= maxCoalescerShardsR68 {
			c.pruneIdleShardsLocked(now, time.Minute)
			if len(c.shards) >= maxCoalescerShardsR68 {
				c.pruneIdleShardsLocked(now, 0)
			}
		}
		sh = &tableCoalesceShard{
			inflight: make(map[*coalesceBatch]struct{}),
		}
		sh.lastActiveUnix.Store(now.UnixNano())
		c.shards[table] = sh
	} else {
		sh.lastActiveUnix.Store(now.UnixNano())
	}
	return sh
}

func (c *StreamLoadCoalescer) pruneIdleShardsLocked(now time.Time, maxIdle time.Duration) int {
	if len(c.shards) == 0 {
		return 0
	}
	pruned := 0
	nowUnix := now.UnixNano()
	for tbl, sh := range c.shards {
		if sh == nil {
			delete(c.shards, tbl)
			pruned++
			continue
		}
		if maxIdle > 0 {
			last := sh.lastActiveUnix.Load()
			if last > 0 && time.Duration(nowUnix-last) < maxIdle {
				continue
			}
		}
		if !sh.mu.TryLock() {
			continue
		}
		idle := sh.batch == nil && len(sh.inflight) == 0 && !sh.pruned
		if idle {
			sh.pruned = true
		}
		sh.mu.Unlock()
		if idle {
			delete(c.shards, tbl)
			pruned++
		}
	}
	return pruned
}

// PruneIdleShards removes table coalesce shards with no pending or in-flight batches that have
// been idle for at least maxIdle (or any idle shard when maxIdle <= 0).
func (c *StreamLoadCoalescer) PruneIdleShards(maxIdle time.Duration) int {
	if c == nil {
		return 0
	}
	c.shardsMu.Lock()
	defer c.shardsMu.Unlock()
	return c.pruneIdleShardsLocked(time.Now(), maxIdle)
}

type coalesceShardSnapshot struct {
	table string
	shard *tableCoalesceShard
}

func (c *StreamLoadCoalescer) snapshotShards() []coalesceShardSnapshot {
	c.shardsMu.RLock()
	defer c.shardsMu.RUnlock()
	if len(c.shards) == 0 {
		return nil
	}
	out := make([]coalesceShardSnapshot, 0, len(c.shards))
	for tbl, sh := range c.shards {
		out = append(out, coalesceShardSnapshot{table: tbl, shard: sh})
	}
	return out
}

func extractDocIDsFromNDJSON(ndjson []byte) []string {
	var docIDs []string
	var probe struct {
		ID string `json:"_id"`
	}
	start := 0
	for start < len(ndjson) {
		end := bytes.IndexByte(ndjson[start:], '\n')
		var line []byte
		if end < 0 {
			line = ndjson[start:]
			start = len(ndjson)
		} else {
			line = ndjson[start : start+end]
			start += end + 1
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || !bytes.Contains(line, []byte(`"_id"`)) {
			continue
		}
		probe.ID = ""
		if json.Unmarshal(line, &probe) == nil && probe.ID != "" {
			docIDs = append(docIDs, probe.ID)
		}
	}
	return docIDs
}

func deriveCoalescerFlushContextWithTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	// Never clamp a shared group-commit batch to a single caller's tight deadline;
	// preserve context values only and allow the full flush timeout budget for Doris Stream Load.
	return context.WithTimeout(context.WithoutCancel(ctx), timeout)
}

func (c *StreamLoadCoalescer) deriveFlushContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return deriveCoalescerFlushContextWithTimeout(ctx, c.effectiveFlushTimeout())
}

func (c *StreamLoadCoalescer) startBgTask(fn func()) bool {
	c.bgMu.Lock()
	if c.bgClosing {
		c.bgMu.Unlock()
		return false
	}
	c.bgWg.Add(1)
	c.bgMu.Unlock()
	go func() {
		defer c.bgWg.Done()
		fn()
	}()
	return true
}

// Submit enqueues `ndjson` for `table`. When coalescing is disabled (`window <= 0`), it executes
// `loadFn` directly. When coalescing is enabled, concurrent callers within `window` share a single
// Doris Stream Load transaction and receive the shared commit result without blocking other tables.
func (c *StreamLoadCoalescer) Submit(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return c.SubmitWithDocIDs(ctx, table, ndjson, nil, syncRefresh)
}

// SubmitWithDocIDs behaves like Submit while reusing pre-extracted docIDs (bypassing NDJSON parsing)
// when coalescing is active.
func (c *StreamLoadCoalescer) SubmitWithDocIDs(ctx context.Context, table string, ndjson []byte, docIDs []string, syncRefresh bool) error {
	if len(bytes.TrimSpace(ndjson)) == 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	window := time.Duration(c.windowNs.Load())
	maxBytes := int(c.maxBytesAtom.Load())
	if maxBytes <= 0 {
		maxBytes = DefaultBulkCoalesceMaxBytes
	}
	if window <= 0 || c.closedFlag.Load() {
		return c.loadFn(ctx, table, ndjson, syncRefresh)
	}

	if docIDs == nil {
		docIDs = extractDocIDsFromNDJSON(ndjson)
	}
	entryBytes := make([]byte, len(ndjson), len(ndjson)+1)
	copy(entryBytes, ndjson)
	if entryBytes[len(entryBytes)-1] != '\n' {
		entryBytes = append(entryBytes, '\n')
	}

	var sh *tableCoalesceShard
	for {
		sh = c.getOrCreateShard(table)
		sh.mu.Lock()
		if !sh.pruned {
			break
		}
		sh.mu.Unlock()
	}
	if c.closedFlag.Load() {
		sh.mu.Unlock()
		return c.loadFn(ctx, table, ndjson, syncRefresh)
	}

	atomic.AddInt64(&c.coalescedRequests, 1)
	b := sh.batch
	if b == nil {
		b = &coalesceBatch{
			pendingDocIDs: make(map[string]int),
			done:          make(chan struct{}),
		}
		sh.batch = b
	}
	if b.pendingDocIDs == nil {
		b.pendingDocIDs = make(map[string]int)
	}
	sub := &coalesceSubmission{data: entryBytes, docIDs: docIDs}
	b.submissions = append(b.submissions, sub)
	b.totalBytes += len(entryBytes)
	for _, id := range docIDs {
		b.pendingDocIDs[id]++
	}

	if syncRefresh || b.totalBytes >= maxBytes {
		if b.timer != nil {
			b.timer.Stop()
		}
		var prior []*coalesceBatch
		for ib := range sh.inflight {
			prior = append(prior, ib)
		}
		b.flushing = true
		if b.done == nil {
			b.done = make(chan struct{})
		}
		sh.batch = nil
		sh.inflight[b] = struct{}{}
		sh.mu.Unlock()
		finishInflight := func() {
			sh.mu.Lock()
			delete(sh.inflight, b)
			sh.mu.Unlock()
		}
		sem := c.flushSem()
		canCancel := ctx != nil && ctx.Done() != nil
		dispatchDetached := func(remPrior []*coalesceBatch) {
			detachedParent := context.WithoutCancel(ctx)
			runDetached := func() {
				for _, pb := range remPrior {
					if pb != nil && pb.done != nil {
						<-pb.done
					}
				}
				sem <- struct{}{}
				defer func() { <-sem }()
				bgCtx, bgCancel := c.deriveFlushContext(detachedParent)
				defer bgCancel()
				c.executeBatch(bgCtx, sh, table, b, syncRefresh)
				finishInflight()
			}
			if !c.startBgTask(runDetached) {
				runDetached()
			}
		}
		if len(prior) > 0 {
			c.inflightWaiters.Add(int64(len(prior)))
			for i, pb := range prior {
				if pb == nil || pb.done == nil {
					continue
				}
				if canCancel {
					select {
					case <-pb.done:
					case <-ctx.Done():
						dispatchDetached(prior[i:])
						return ctx.Err()
					}
				} else {
					<-pb.done
				}
			}
		}
		if canCancel {
			if ctx.Err() != nil {
				dispatchDetached(nil)
				return ctx.Err()
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				dispatchDetached(nil)
				return ctx.Err()
			}
		} else {
			sem <- struct{}{}
		}
		defer func() { <-sem }()
		defer finishInflight()
		flushCtx, cancel := c.deriveFlushContext(ctx)
		defer cancel()
		c.executeBatch(flushCtx, sh, table, b, syncRefresh)
		return b.err
	}
	atomic.AddInt64(&b.activeWaiters, 1)
	if b.timer == nil {
		batchRef := b
		shardRef := sh
		b.timer = time.AfterFunc(window, func() {
			if !c.startBgTask(func() {
				c.onTimerFlush(shardRef, table, batchRef)
			}) {
				c.onTimerFlush(shardRef, table, batchRef)
			}
		})
	}
	doneCh := b.done
	sh.mu.Unlock()

	select {
	case <-doneCh:
		return b.err
	case <-ctx.Done():
		sh.mu.Lock()
		if !b.flushing && !sub.canceled {
			sub.canceled = true
			b.totalBytes -= len(sub.data)
			for _, id := range sub.docIDs {
				if cnt := b.pendingDocIDs[id]; cnt <= 1 {
					delete(b.pendingDocIDs, id)
				} else {
					b.pendingDocIDs[id] = cnt - 1
				}
			}
		}
		atomic.AddInt64(&b.activeWaiters, -1)
		sh.mu.Unlock()
		return ctx.Err()
	}
}

func batchContainsDocID(b *coalesceBatch, docID string) bool {
	if b == nil || docID == "" {
		return false
	}
	if b.pendingDocIDs != nil {
		return b.pendingDocIDs[docID] > 0
	}
	// Legacy fallback only when a synthetic batch bypassed Submit.
	idNeedle, err := json.Marshal(docID)
	if err != nil {
		return true
	}
	for _, sub := range b.submissions {
		if sub == nil || sub.canceled || !bytes.Contains(sub.data, idNeedle) {
			continue
		}
		for _, line := range bytes.Split(sub.data, []byte{'\n'}) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || !bytes.Contains(line, idNeedle) {
				continue
			}
			var probe struct {
				ID string `json:"_id"`
			}
			if json.Unmarshal(line, &probe) == nil && probe.ID == docID {
				return true
			}
		}
	}
	return false
}

// FlushTableIfDocPending flushes any buffered or in-flight batch for `table` only when `docID`
// is present in that batch, using O(1) tracked `_id` membership under the table's shard lock.
func (c *StreamLoadCoalescer) FlushTableIfDocPending(ctx context.Context, table, docID string) error {
	if docID == "" {
		return c.FlushTable(ctx, table)
	}
	return c.FlushTableIfAnyDocPending(ctx, table, []string{docID})
}

func batchContainsAnyDocID(b *coalesceBatch, docIDs []string, idSet map[string]struct{}) bool {
	if b == nil || len(docIDs) == 0 {
		return false
	}
	if b.pendingDocIDs != nil {
		if len(b.pendingDocIDs) < len(docIDs) && len(idSet) > 0 {
			for id, cnt := range b.pendingDocIDs {
				if cnt > 0 {
					if _, ok := idSet[id]; ok {
						return true
					}
				}
			}
			return false
		}
		for _, id := range docIDs {
			if b.pendingDocIDs[id] > 0 {
				return true
			}
		}
		return false
	}
	for _, id := range docIDs {
		if batchContainsDocID(b, id) {
			return true
		}
	}
	return false
}

// FlushTableIfAnyDocPending flushes buffered or in-flight batches for `table` only when at least one
// ID from `docIDs` is present in that table's pending or in-flight submissions.
func (c *StreamLoadCoalescer) FlushTableIfAnyDocPending(ctx context.Context, table string, docIDs []string) error {
	if c == nil || len(docIDs) == 0 {
		return nil
	}
	sh := c.getShard(table)
	if sh == nil {
		return nil
	}
	var idSet map[string]struct{}
	if len(docIDs) > 4 {
		idSet = make(map[string]struct{}, len(docIDs))
		for _, id := range docIDs {
			if id != "" {
				idSet[id] = struct{}{}
			}
		}
	}
	needFlush := false
	sh.mu.Lock()
	if sh.batch != nil && batchContainsAnyDocID(sh.batch, docIDs, idSet) {
		needFlush = true
	}
	if !needFlush {
		for ib := range sh.inflight {
			if batchContainsAnyDocID(ib, docIDs, idSet) {
				needFlush = true
				break
			}
		}
	}
	sh.mu.Unlock()
	if !needFlush {
		return nil
	}
	return c.FlushTable(ctx, table)
}

// FlushTable stops any pending group-commit timer for `table`, synchronously flushes its buffered
// batch, and waits for any in-flight flush to complete so subsequent point-lookups observe all
// previously submitted writes.
func (c *StreamLoadCoalescer) FlushTable(ctx context.Context, table string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, hasDL := ctx.Deadline()
	sem := c.flushSem()
	var firstErr error
	var waitBatches []*coalesceBatch

	if sh := c.getShard(table); sh != nil {
		sh.lastActiveUnix.Store(time.Now().UnixNano())
		sh.mu.Lock()
		for ib := range sh.inflight {
			waitBatches = append(waitBatches, ib)
		}
		b := sh.batch
		if b != nil {
			if b.timer != nil {
				b.timer.Stop()
			}
			b.flushing = true
			if b.done == nil {
				b.done = make(chan struct{})
			}
			sh.batch = nil
			sh.inflight[b] = struct{}{}
		}
		sh.mu.Unlock()

		// Wait for prior in-flight flushes on this table first so batches never commit out-of-order.
		if len(waitBatches) > 0 {
			c.inflightWaiters.Add(int64(len(waitBatches)))
		}
		for i, ib := range waitBatches {
			if ib == nil || ib.done == nil {
				waitBatches[i] = nil
				continue
			}
			select {
			case <-ib.done:
				if ib.err != nil && firstErr == nil {
					firstErr = ib.err
				}
			case <-ctx.Done():
				if b != nil {
					remaining := append([]*coalesceBatch(nil), waitBatches[i:]...)
					runDetached := func() {
						for _, rem := range remaining {
							if rem != nil && rem.done != nil {
								<-rem.done
							}
						}
						sem <- struct{}{}
						defer func() { <-sem }()
						bgCtx, cancel := c.deriveFlushContext(context.WithoutCancel(ctx))
						c.executeBatch(bgCtx, sh, table, b, true)
						cancel()
						sh.mu.Lock()
						delete(sh.inflight, b)
						sh.mu.Unlock()
					}
					if !c.startBgTask(runDetached) {
						runDetached()
					}
				}
				return ctx.Err()
			}
			waitBatches[i] = nil
		}

		if b != nil {
			runSync := func() {
				flushCtx, cancel := c.deriveFlushContext(ctx)
				defer cancel()
				defer func() { <-sem }()
				c.executeBatch(flushCtx, sh, table, b, true)
				sh.mu.Lock()
				delete(sh.inflight, b)
				sh.mu.Unlock()
				if b.err != nil && firstErr == nil {
					firstErr = b.err
				}
			}
			execShardDetached := func() {
				runDetached := func() {
					sem <- struct{}{}
					defer func() { <-sem }()
					bgCtx, cancel := c.deriveFlushContext(context.WithoutCancel(ctx))
					c.executeBatch(bgCtx, sh, table, b, true)
					cancel()
					sh.mu.Lock()
					delete(sh.inflight, b)
					sh.mu.Unlock()
				}
				if !c.startBgTask(runDetached) {
					runDetached()
				}
			}
			if hasDL {
				if ctx.Err() != nil {
					execShardDetached()
					return ctx.Err()
				}
				select {
				case sem <- struct{}{}:
					runSync()
				case <-ctx.Done():
					execShardDetached()
					return ctx.Err()
				}
			} else {
				select {
				case sem <- struct{}{}:
					runSync()
				default:
					select {
					case sem <- struct{}{}:
						runSync()
					case <-ctx.Done():
						execShardDetached()
						return ctx.Err()
					}
				}
			}
		}
	}

	// Drain any legacy direct test batch (e.g. round8_test.go).
	c.mu.Lock()
	for ib, tbl := range c.inflight {
		if tbl == table {
			waitBatches = append(waitBatches, ib)
		}
	}
	legacyBatch, legacyExists := c.batches[table]
	if legacyExists {
		if legacyBatch.timer != nil {
			legacyBatch.timer.Stop()
		}
		legacyBatch.flushing = true
		if legacyBatch.done == nil {
			legacyBatch.done = make(chan struct{})
		}
		delete(c.batches, table)
		c.inflight[legacyBatch] = table
	}
	c.mu.Unlock()

	if legacyExists {
		runLegacySync := func() {
			flushCtx, cancel := c.deriveFlushContext(ctx)
			defer cancel()
			defer func() { <-sem }()
			c.executeBatch(flushCtx, nil, table, legacyBatch, true)
			c.mu.Lock()
			delete(c.inflight, legacyBatch)
			c.mu.Unlock()
			if legacyBatch.err != nil && firstErr == nil {
				firstErr = legacyBatch.err
			}
		}
		execLegacyDetached := func() {
			runDetached := func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				bgCtx, cancel := c.deriveFlushContext(context.WithoutCancel(ctx))
				c.executeBatch(bgCtx, nil, table, legacyBatch, true)
				cancel()
				c.mu.Lock()
				delete(c.inflight, legacyBatch)
				c.mu.Unlock()
			}
			if !c.startBgTask(runDetached) {
				runDetached()
			}
		}
		if hasDL {
			if ctx.Err() != nil {
				execLegacyDetached()
				return ctx.Err()
			}
			select {
			case sem <- struct{}{}:
				runLegacySync()
			case <-ctx.Done():
				execLegacyDetached()
				return ctx.Err()
			}
		} else {
			select {
			case sem <- struct{}{}:
				runLegacySync()
			default:
				select {
				case sem <- struct{}{}:
					runLegacySync()
				case <-ctx.Done():
					execLegacyDetached()
					return ctx.Err()
				}
			}
		}
	}

	if len(waitBatches) > 0 {
		c.inflightWaiters.Add(int64(len(waitBatches)))
	}
	for _, ib := range waitBatches {
		if ib == nil || ib.done == nil {
			continue
		}
		select {
		case <-ib.done:
			if ib.err != nil && firstErr == nil {
				firstErr = ib.err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return firstErr
}

type pendingFlushWork struct {
	shard *tableCoalesceShard
	table string
	batch *coalesceBatch
	wait  []*coalesceBatch
}

// FlushAll stops all pending group-commit timers and flushes all pending table batches concurrently
// with a bounded worker pool while respecting `ctx`'s deadline when set.
func (c *StreamLoadCoalescer) FlushAll(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	_, hasDL := ctx.Deadline()
	if hasDL && ctx.Err() != nil {
		return ctx.Err()
	}

	var pending []pendingFlushWork
	var waitBatches []*coalesceBatch

	for _, item := range c.snapshotShards() {
		sh := item.shard
		sh.mu.Lock()
		var shardWait []*coalesceBatch
		for ib := range sh.inflight {
			shardWait = append(shardWait, ib)
		}
		if b := sh.batch; b != nil {
			if b.timer != nil {
				b.timer.Stop()
			}
			b.flushing = true
			if b.done == nil {
				b.done = make(chan struct{})
			}
			sh.batch = nil
			sh.inflight[b] = struct{}{}
			pending = append(pending, pendingFlushWork{shard: sh, table: item.table, batch: b, wait: shardWait})
		} else {
			waitBatches = append(waitBatches, shardWait...)
		}
		sh.mu.Unlock()
	}

	// Also drain any legacy test batches in c.batches.
	c.mu.Lock()
	for ib := range c.inflight {
		waitBatches = append(waitBatches, ib)
	}
	for tbl, b := range c.batches {
		if b.timer != nil {
			b.timer.Stop()
		}
		var tblWait []*coalesceBatch
		for ib, itbl := range c.inflight {
			if itbl == tbl {
				tblWait = append(tblWait, ib)
			}
		}
		b.flushing = true
		if b.done == nil {
			b.done = make(chan struct{})
		}
		c.inflight[b] = tbl
		pending = append(pending, pendingFlushWork{shard: nil, table: tbl, batch: b, wait: tblWait})
	}
	if len(c.batches) > 0 {
		c.batches = make(map[string]*coalesceBatch)
	}
	c.mu.Unlock()

	var (
		errMu    sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	if len(pending) > 0 {
		sem := c.flushSem()
	flushLoop:
		for _, w := range pending {
			dispatchLoopDetached := func(workCopy pendingFlushWork) {
				recordErr(ctx.Err())
				if workCopy.batch.timer != nil {
					workCopy.batch.timer.Stop()
				}
				// Hand off already-detached inflight batch to tracked background execution;
				// clean up inflight bookkeeping upon completion.
				detachedParent := context.WithoutCancel(ctx)
				runDetached := func() {
					for _, ib := range workCopy.wait {
						if ib != nil && ib.done != nil {
							<-ib.done
						}
					}
					sem <- struct{}{}
					defer func() { <-sem }()
					bgCtx, bgCancel := c.deriveFlushContext(detachedParent)
					defer bgCancel()
					c.executeBatch(bgCtx, workCopy.shard, workCopy.table, workCopy.batch, true)
					if workCopy.shard != nil {
						workCopy.shard.mu.Lock()
						delete(workCopy.shard.inflight, workCopy.batch)
						workCopy.shard.mu.Unlock()
					} else {
						c.mu.Lock()
						delete(c.inflight, workCopy.batch)
						c.mu.Unlock()
					}
				}
				if !c.startBgTask(runDetached) {
					runDetached()
				}
			}
			if hasDL {
				if ctx.Err() != nil {
					dispatchLoopDetached(w)
					continue flushLoop
				}
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					dispatchLoopDetached(w)
					continue flushLoop
				}
			} else {
				select {
				case sem <- struct{}{}:
				default:
					select {
					case sem <- struct{}{}:
					case <-ctx.Done():
						dispatchLoopDetached(w)
						continue flushLoop
					}
				}
			}

			wg.Add(1)
			go func(work pendingFlushWork) {
				defer wg.Done()
				semHeld := true
				releaseSem := func() {
					if semHeld {
						semHeld = false
						<-sem
					}
				}
				defer releaseSem()

				dispatchDetached := func(remWait []*coalesceBatch) {
					releaseSem()
					detachedParent := context.WithoutCancel(ctx)
					runDetached := func() {
						for _, rib := range remWait {
							if rib != nil && rib.done != nil {
								<-rib.done
							}
						}
						sem <- struct{}{}
						defer func() { <-sem }()
						bgCtx, bgCancel := c.deriveFlushContext(detachedParent)
						defer bgCancel()
						c.executeBatch(bgCtx, work.shard, work.table, work.batch, true)
						if work.shard != nil {
							work.shard.mu.Lock()
							delete(work.shard.inflight, work.batch)
							work.shard.mu.Unlock()
						} else {
							c.mu.Lock()
							delete(c.inflight, work.batch)
							c.mu.Unlock()
						}
					}
					if !c.startBgTask(runDetached) {
						runDetached()
					}
				}

				if len(work.wait) > 0 {
					releaseSem()
					c.inflightWaiters.Add(int64(len(work.wait)))
					for wi, ib := range work.wait {
						if ib == nil || ib.done == nil {
							continue
						}
						select {
						case <-ib.done:
							recordErr(ib.err)
						case <-ctx.Done():
							remWait := append([]*coalesceBatch(nil), work.wait[wi:]...)
							dispatchDetached(remWait)
							recordErr(ctx.Err())
							return
						}
					}
					if hasDL {
						select {
						case sem <- struct{}{}:
							semHeld = true
						case <-ctx.Done():
							dispatchDetached(nil)
							recordErr(ctx.Err())
							return
						}
					} else {
						sem <- struct{}{}
						semHeld = true
					}
				}
				flushCtx, cancel := c.deriveFlushContext(ctx)
				c.executeBatch(flushCtx, work.shard, work.table, work.batch, true)
				cancel()
				if work.shard != nil {
					work.shard.mu.Lock()
					delete(work.shard.inflight, work.batch)
					work.shard.mu.Unlock()
				} else {
					c.mu.Lock()
					delete(c.inflight, work.batch)
					c.mu.Unlock()
				}
				recordErr(work.batch.err)
			}(w)
		}
		wg.Wait()
	}

	if len(waitBatches) > 0 {
		c.inflightWaiters.Add(int64(len(waitBatches)))
	}
	for _, ib := range waitBatches {
		if ib == nil || ib.done == nil {
			continue
		}
		select {
		case <-ib.done:
			recordErr(ib.err)
		case <-ctx.Done():
			recordErr(ctx.Err())
		}
	}
	c.shardsMu.Lock()
	c.pruneIdleShardsLocked(time.Now(), defaultCoalescerShardIdleR68)
	c.shardsMu.Unlock()
	return firstErr
}

// Close marks the coalescer as closed, flushes all pending batches, and waits for any in-flight
// timer or byte-threshold flushes to finish before returning.
func (c *StreamLoadCoalescer) Close(ctx context.Context) error {
	c.closedFlag.Store(true)
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	err := c.FlushAll(ctx)
	c.bgMu.Lock()
	c.bgClosing = true
	c.bgMu.Unlock()
	waitCh := make(chan struct{})
	go func() {
		c.bgWg.Wait()
		close(waitCh)
	}()
	if ctx == nil {
		<-waitCh
		return err
	}
	select {
	case <-waitCh:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	return err
}

func (c *StreamLoadCoalescer) onTimerFlush(sh *tableCoalesceShard, table string, target *coalesceBatch) {
	sh.mu.Lock()
	if sh.batch != target {
		sh.mu.Unlock()
		return
	}
	sh.batch = nil
	if atomic.LoadInt64(&target.activeWaiters) <= 0 {
		target.err = context.Canceled
		if target.done != nil {
			close(target.done)
		}
		sh.mu.Unlock()
		return
	}
	var prior []*coalesceBatch
	for ib := range sh.inflight {
		prior = append(prior, ib)
	}
	target.flushing = true
	if target.done == nil {
		target.done = make(chan struct{})
	}
	sh.inflight[target] = struct{}{}
	sh.mu.Unlock()
	defer func() {
		sh.mu.Lock()
		delete(sh.inflight, target)
		sh.mu.Unlock()
	}()
	for _, pb := range prior {
		if pb != nil && pb.done != nil {
			<-pb.done
		}
	}

	sem := c.flushSem()
	sem <- struct{}{}
	defer func() { <-sem }()

	flushCtx, cancel := c.deriveFlushContext(context.Background())
	defer cancel()
	c.executeBatch(flushCtx, sh, table, target, false)
}

func (c *StreamLoadCoalescer) executeBatch(ctx context.Context, sh *tableCoalesceShard, table string, b *coalesceBatch, syncRefresh bool) {
	defer func() {
		if sh != nil {
			sh.mu.Lock()
			b.pendingDocIDs = nil
			delete(sh.inflight, b)
			sh.mu.Unlock()
		} else if c != nil {
			c.mu.Lock()
			b.pendingDocIDs = nil
			delete(c.inflight, b)
			c.mu.Unlock()
		}
	}()
	if sh != nil {
		sh.flushMu.Lock()
		defer sh.flushMu.Unlock()
		sh.lastActiveUnix.Store(time.Now().UnixNano())
	}
	if b.done != nil {
		defer close(b.done)
	}
	if sh != nil {
		sh.mu.Lock()
	} else {
		c.mu.Lock()
	}
	var directPayload []byte
	var buf bytes.Buffer
	if b.buf.Len() == 0 {
		nonCanceled := 0
		var onlySub *coalesceSubmission
		for _, sub := range b.submissions {
			if !sub.canceled && len(sub.data) > 0 {
				nonCanceled++
				onlySub = sub
				if nonCanceled > 1 {
					break
				}
			}
		}
		if nonCanceled == 1 && onlySub != nil {
			directPayload = onlySub.data
		}
	}
	if directPayload == nil {
		if b.buf.Len()+b.totalBytes > 0 {
			buf.Grow(b.buf.Len() + b.totalBytes)
		}
		if b.buf.Len() > 0 {
			buf.Write(b.buf.Bytes())
		}
		for _, sub := range b.submissions {
			if !sub.canceled {
				buf.Write(sub.data)
			}
		}
	}
	b.submissions = nil
	b.buf.Reset()
	if sh != nil {
		sh.mu.Unlock()
	} else {
		c.mu.Unlock()
	}
	if directPayload != nil {
		atomic.AddInt64(&c.coalescedFlushes, 1)
		b.err = c.loadFn(ctx, table, directPayload, syncRefresh)
		return
	}
	if buf.Len() == 0 {
		return
	}
	atomic.AddInt64(&c.coalescedFlushes, 1)
	b.err = c.loadFn(ctx, table, buf.Bytes(), syncRefresh)
}

type queryCacheEntry struct {
	raw             []byte
	unindexedFields []string
	targets         []string
	expiresAt       time.Time
}

// QueryResultCache caches compiled Elasticsearch `/_search` responses for a configurable TTL
// and automatically invalidates cached entries when writes or DDL operations occur.
type QueryResultCache struct {
	mu              sync.RWMutex
	ttl             time.Duration
	maxEntries      int
	entries         map[[32]byte]queryCacheEntry
	hits            int64
	misses          int64
	invalidationGen atomic.Uint64
	securityEpochFn func() uint64
}

func newQueryResultCache() *QueryResultCache {
	return &QueryResultCache{
		maxEntries: DefaultQueryCacheMaxEntries,
		entries:    make(map[[32]byte]queryCacheEntry),
	}
}

// SetSecurityEpochFunc registers a provider returning the current security state epoch
// so QueryResultCache keys stay isolated across security configuration mutations.
func (qc *QueryResultCache) SetSecurityEpochFunc(fn func() uint64) {
	if qc == nil {
		return
	}
	qc.mu.Lock()
	qc.securityEpochFn = fn
	qc.mu.Unlock()
}

func (qc *QueryResultCache) currentSecurityEpoch() uint64 {
	if qc == nil {
		return 0
	}
	qc.mu.RLock()
	fn := qc.securityEpochFn
	qc.mu.RUnlock()
	if fn == nil {
		return 0
	}
	return fn()
}

// Configure sets the cache TTL and maximum entry capacity. Setting `ttl <= 0` disables caching.
func (qc *QueryResultCache) Configure(ttl time.Duration, maxEntries int) {
	qc.mu.Lock()
	defer qc.mu.Unlock()
	qc.ttl = ttl
	if maxEntries <= 0 {
		maxEntries = DefaultQueryCacheMaxEntries
	}
	qc.maxEntries = maxEntries
	if ttl <= 0 {
		qc.entries = make(map[[32]byte]queryCacheEntry)
	}
}

// Enabled reports whether the query cache is active (`ttl > 0`).
func (qc *QueryResultCache) Enabled() bool {
	qc.mu.RLock()
	defer qc.mu.RUnlock()
	return qc.ttl > 0
}

// Stats returns the cumulative number of query cache hits and misses.
func (qc *QueryResultCache) Stats() (hits, misses int64) {
	return atomic.LoadInt64(&qc.hits), atomic.LoadInt64(&qc.misses)
}

// InvalidateAll clears all cached query responses (invoked on StreamLoad and DDL writes).
func (qc *QueryResultCache) InvalidateAll() {
	qc.mu.Lock()
	qc.invalidationGen.Add(1)
	if len(qc.entries) > 0 {
		qc.entries = make(map[[32]byte]queryCacheEntry)
	}
	qc.mu.Unlock()
}

// InvalidateIndices removes cached query entries associated with any of the given index names.
func (qc *QueryResultCache) InvalidateIndices(indices ...string) {
	if qc == nil || len(indices) == 0 {
		return
	}
	targetSet := make(map[string]struct{}, len(indices))
	for _, idx := range indices {
		if idx != "" {
			targetSet[idx] = struct{}{}
		}
	}
	if len(targetSet) == 0 {
		return
	}
	qc.mu.Lock()
	qc.invalidationGen.Add(1)
	for k, e := range qc.entries {
		for _, t := range e.targets {
			baseTarget := t
			if cut := strings.IndexByte(t, 0); cut >= 0 {
				baseTarget = t[:cut]
			}
			if _, hit := targetSet[t]; hit {
				delete(qc.entries, k)
				break
			}
			if baseTarget != t {
				if _, hit := targetSet[baseTarget]; hit {
					delete(qc.entries, k)
					break
				}
			}
		}
	}
	qc.mu.Unlock()
}

func isNowDateMathString(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return false
	}
	checkPart := func(part string) bool {
		part = strings.TrimSpace(part)
		return part == "now" || strings.HasPrefix(part, "now+") || strings.HasPrefix(part, "now-") || strings.HasPrefix(part, "now/")
	}
	if idx := strings.Index(s, "||"); idx >= 0 {
		return checkPart(s[:idx]) || checkPart(s[idx+2:])
	}
	return checkPart(s)
}

func containsStandaloneNowToken(s string) bool {
	lower := strings.ToLower(s)
	offset := 0
	for {
		idx := strings.Index(lower[offset:], "now")
		if idx < 0 {
			return false
		}
		pos := offset + idx
		prevWord := pos > 0 && isIdentByteR63Mem(lower[pos-1])
		nextPos := pos + 3
		nextWord := nextPos < len(lower) && isIdentByteR63Mem(lower[nextPos])
		if !prevWord && !nextWord {
			return true
		}
		offset = pos + 3
	}
}

func containsNowDateMath(req *esast.SearchRequest, reqBytes []byte) bool {
	if req != nil {
		if queryContainsNow(req.Query) || queryContainsNow(req.PostFilter) || queryContainsNow(req.AliasFilter) {
			return true
		}
		for i := range req.KNN {
			for j := range req.KNN[i].Filter {
				if queryContainsNow(&req.KNN[i].Filter[j]) {
					return true
				}
			}
		}
		if aggsContainNow(req.EffectiveAggs()) {
			return true
		}
		for i := range req.Rescore {
			if req.Rescore[i].Query != nil && queryContainsNow(req.Rescore[i].Query.RescoreQuery) {
				return true
			}
		}
		if req.Highlight != nil {
			if queryContainsNow(req.Highlight.HighlightQuery) {
				return true
			}
			for field := range req.Highlight.Fields {
				spec := req.Highlight.FieldSpec(field)
				if queryContainsNow(spec.HighlightQuery) {
					return true
				}
			}
		}
		for i := range req.Sort {
			if req.Sort[i].Entry.Nested != nil && queryContainsNow(req.Sort[i].Entry.Nested.Filter) {
				return true
			}
		}
	}
	if len(reqBytes) > 0 {
		lowerBytes := bytes.ToLower(reqBytes)
		for _, pat := range [][]byte{
			[]byte(`"now"`),
			[]byte(`"now-`),
			[]byte(`"now+`),
			[]byte(`"now/`),
			[]byte(`" now"`),
			[]byte(`" now-`),
			[]byte(`" now+`),
			[]byte(`" now/`),
			[]byte(`||now`),
			[]byte("to now]"),
			[]byte("to now}"),
			[]byte("to now-"),
			[]byte("to now+"),
			[]byte("to now/"),
			[]byte("[now "),
			[]byte("{now "),
			[]byte("[now-"),
			[]byte("{now-"),
			[]byte("[now+"),
			[]byte("{now+"),
			[]byte("[now/"),
			[]byte("{now/"),
			[]byte(":now-"),
			[]byte(":now+"),
			[]byte(":now/"),
			[]byte(">now"),
			[]byte("<now"),
			[]byte("=now"),
			[]byte("system.currenttimemillis"),
			[]byte("instant.now"),
			[]byte("zoneddatetime.now"),
			[]byte("localdatetime.now"),
			[]byte("offsetdatetime.now"),
			[]byte("localdate.now"),
			[]byte("new date("),
			[]byte("math.random"),
			[]byte("randomuuid"),
		} {
			if bytes.Contains(lowerBytes, pat) {
				return true
			}
		}
	}
	return false
}

func aggsContainNow(aggs map[string]esast.AggSpec) bool {
	for _, agg := range aggs {
		if queryContainsNow(agg.Filter) {
			return true
		}
		if agg.Filters != nil {
			for k := range agg.Filters.Filters {
				fq := agg.Filters.Filters[k]
				if queryContainsNow(&fq) {
					return true
				}
			}
			for i := range agg.Filters.AnonymousFilters {
				fq := agg.Filters.AnonymousFilters[i]
				if queryContainsNow(&fq) {
					return true
				}
			}
		}
		if agg.DateHistogram != nil {
			if boundsContainNow(agg.DateHistogram.ExtendedBounds) || boundsContainNow(agg.DateHistogram.HardBounds) {
				return true
			}
		}
		if agg.DateRange != nil {
			for _, r := range agg.DateRange.Ranges {
				if boundValContainsNow(r.From) || boundValContainsNow(r.To) {
					return true
				}
			}
		}
		if agg.Range != nil {
			for _, r := range agg.Range.Ranges {
				if boundValContainsNow(r.From) || boundValContainsNow(r.To) {
					return true
				}
			}
		}
		if tSpec := agg.EffectiveTerms(); tSpec != nil && queryContainsNow(tSpec.BackgroundFilter) {
			return true
		}
		if agg.Composite != nil {
			for _, srcMap := range agg.Composite.Sources {
				for _, src := range srcMap {
					if src.Terms != nil && boundValContainsNow(src.Terms.Missing) {
						return true
					}
					if src.DateHistogram != nil && boundValContainsNow(src.DateHistogram.Missing) {
						return true
					}
				}
			}
		}
		if aggsContainNow(agg.SubAggs()) {
			return true
		}
	}
	return false
}

func boundsContainNow(b *esast.HistogramBoundsSpec) bool {
	if b == nil {
		return false
	}
	return boundValContainsNow(b.Min) || boundValContainsNow(b.Max)
}

func boundValContainsNow(v any) bool {
	if s, ok := v.(string); ok {
		return isNowDateMathString(s)
	}
	return false
}

func queryContainsNow(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.QueryString != nil && containsStandaloneNowToken(q.QueryString.Query) {
		return true
	}
	if q.SimpleQueryString != nil && containsStandaloneNowToken(q.SimpleQueryString.Query) {
		return true
	}
	for _, tc := range q.Term {
		if boundValContainsNow(tc.Value) {
			return true
		}
	}
	for _, mc := range q.Match {
		if boundValContainsNow(mc.Query) {
			return true
		}
	}
	for _, mp := range q.MatchPhrase {
		if boundValContainsNow(mp.Query) {
			return true
		}
	}
	for _, mpp := range q.MatchPhrasePrefix {
		if boundValContainsNow(mpp.Query) {
			return true
		}
	}
	for _, mbp := range q.MatchBoolPrefix {
		if boundValContainsNow(mbp.Query) {
			return true
		}
	}
	if q.MultiMatch != nil && boundValContainsNow(q.MultiMatch.Query) {
		return true
	}
	if q.CombinedFields != nil && boundValContainsNow(q.CombinedFields.Query) {
		return true
	}
	if q.Terms != nil {
		for _, vals := range q.Terms.Fields {
			for _, v := range vals {
				if boundValContainsNow(v) {
					return true
				}
			}
		}
	}
	for _, rc := range q.Range {
		if boundValContainsNow(rc.GT) || boundValContainsNow(rc.GTE) || boundValContainsNow(rc.LT) || boundValContainsNow(rc.LTE) || boundValContainsNow(rc.From) || boundValContainsNow(rc.To) {
			return true
		}
	}
	if q.ConstantScore != nil && queryContainsNow(&q.ConstantScore.Filter) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsNow(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil && (queryContainsNow(&q.Boosting.Positive) || queryContainsNow(&q.Boosting.Negative)) {
		return true
	}
	if q.Nested != nil && queryContainsNow(&q.Nested.Query) {
		return true
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.RandomScore != nil && q.FunctionScore.RandomScore.Seed == nil {
			return true
		}
		if queryContainsNow(q.FunctionScore.Query) {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if q.FunctionScore.Functions[i].RandomScore != nil && q.FunctionScore.Functions[i].RandomScore.Seed == nil {
				return true
			}
			if queryContainsNow(q.FunctionScore.Functions[i].Filter) {
				return true
			}
		}
	}
	if q.ScriptScore != nil && queryContainsNow(q.ScriptScore.Query) {
		return true
	}
	if q.Wrapper != nil && queryContainsNow(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && queryContainsNow(q.Pinned.Organic) {
		return true
	}
	if q.HasChild != nil && queryContainsNow(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryContainsNow(&q.HasParent.Query) {
		return true
	}
	if q.KNN != nil {
		for i := range q.KNN.Filter {
			if queryContainsNow(&q.KNN.Filter[i]) {
				return true
			}
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsNow(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsNow(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsNow(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsNow(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	return false
}

var queryCacheResponseShapingURLParamsR67 = []string{
	"typed_keys",
	"rest_total_hits_as_int",
	"search_type",
	"preference",
	"filter_path",
	"pretty",
	"human",
	"format",
	"source",
	"source_content_type",
}

func formatResponseShapingQueryParamsForCacheR67(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, k := range queryCacheResponseShapingURLParamsR67 {
		if vals, has := q[k]; has {
			sb.WriteString("qp:")
			sb.WriteString(k)
			sb.WriteByte('=')
			sb.WriteString(strings.Join(vals, "\x1f"))
			sb.WriteByte(';')
		}
	}
	return sb.String()
}

func buildQueryCacheKeyWithAuthAndParams(
	targets []string,
	req *esast.SearchRequest,
	authScope string,
	securityEpoch uint64,
	urlParams url.Values,
) (string, bool) {
	if req == nil || req.PIT != nil {
		return "", false
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return "", false
	}
	var afSuffix string
	checkBytes := reqBytes
	if req.AliasFilter != nil {
		afBytes, err := json.Marshal(req.AliasFilter)
		if err != nil {
			return "", false
		}
		afSuffix = "\x00af:" + string(afBytes)
		checkBytes = append(append([]byte(nil), reqBytes...), afBytes...)
	}
	if containsNowDateMath(req, checkBytes) {
		return "", false
	}
	var rtSuffix string
	if strings.TrimSpace(req.Routing) != "" {
		rtSuffix = "\x00rt:" + strings.TrimSpace(req.Routing)
	}
	var authSuffix string
	if authScope != "" {
		authSuffix = "\x00auth:" + authScope
	}
	var epochSuffix string
	if securityEpoch > 0 {
		epochSuffix = fmt.Sprintf("\x00se:%d", securityEpoch)
	}
	var qpSuffix string
	if qp := formatResponseShapingQueryParamsForCacheR67(urlParams); qp != "" {
		qpSuffix = "\x00qp:" + qp
	}
	return strings.Join(targets, ",") + "\x00" + string(reqBytes) + afSuffix + rtSuffix + authSuffix + epochSuffix + qpSuffix, true
}

// Get looks up a cached search response for `(targets, req)` and returns a fresh unmarshaled copy.
func (qc *QueryResultCache) Get(targets []string, req *esast.SearchRequest) (map[string]any, bool) {
	resp, _, ok := qc.GetWithMeta(targets, req)
	return resp, ok
}

// GetWithMeta looks up a cached search response and its associated unindexed fields for `(targets, req)`.
func (qc *QueryResultCache) GetWithMeta(targets []string, req *esast.SearchRequest) (map[string]any, []string, bool) {
	return qc.GetWithMetaForAuth(targets, req, "")
}

// GetWithMetaForAuth looks up a cached search response isolated by resolved auth scope.
func (qc *QueryResultCache) GetWithMetaForAuth(targets []string, req *esast.SearchRequest, authScope string) (map[string]any, []string, bool) {
	return qc.GetWithMetaForAuthWithParams(targets, req, authScope, nil)
}

// QueryCacheDigestKeyR80 holds a precomputed query cache key digest scoped to a security epoch.
type QueryCacheDigestKeyR80 struct {
	Digest          [32]byte
	Epoch           uint64
	InvalidationGen uint64
	Valid           bool
}

// BuildKeyDigestForAuthWithParams precomputes the cache digest once for lookup + fill reuse
// by streaming key components directly into SHA-256 without allocating an intermediate full-key string.
func (qc *QueryResultCache) BuildKeyDigestForAuthWithParams(
	targets []string,
	req *esast.SearchRequest,
	authScope string,
	urlParams url.Values,
) QueryCacheDigestKeyR80 {
	if !qc.Enabled() || req == nil || req.PIT != nil {
		return QueryCacheDigestKeyR80{}
	}
	epoch := qc.currentSecurityEpoch()
	invGen := qc.invalidationGen.Load()
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return QueryCacheDigestKeyR80{}
	}
	var afBytes []byte
	checkBytes := reqBytes
	if req.AliasFilter != nil {
		afBytes, err = json.Marshal(req.AliasFilter)
		if err != nil {
			return QueryCacheDigestKeyR80{}
		}
		checkBytes = append(append([]byte(nil), reqBytes...), afBytes...)
	}
	if containsNowDateMath(req, checkBytes) {
		return QueryCacheDigestKeyR80{}
	}
	h := sha256.New()
	for i, tgt := range targets {
		if i > 0 {
			_, _ = h.Write([]byte{','})
		}
		_, _ = io.WriteString(h, tgt)
	}
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(reqBytes)
	if len(afBytes) > 0 {
		_, _ = io.WriteString(h, "\x00af:")
		_, _ = h.Write(afBytes)
	}
	if rt := strings.TrimSpace(req.Routing); rt != "" {
		_, _ = io.WriteString(h, "\x00rt:")
		_, _ = io.WriteString(h, rt)
	}
	if authScope != "" {
		_, _ = io.WriteString(h, "\x00auth:")
		_, _ = io.WriteString(h, authScope)
	}
	if epoch > 0 {
		_, _ = fmt.Fprintf(h, "\x00se:%d", epoch)
	}
	if qp := formatResponseShapingQueryParamsForCacheR67(urlParams); qp != "" {
		_, _ = io.WriteString(h, "\x00qp:")
		_, _ = io.WriteString(h, qp)
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return QueryCacheDigestKeyR80{
		Digest:          digest,
		Epoch:           epoch,
		InvalidationGen: invGen,
		Valid:           true,
	}
}

// GetRawByDigestWithMeta looks up raw cached response bytes using a precomputed digest.
func (qc *QueryResultCache) GetRawByDigestWithMeta(dk QueryCacheDigestKeyR80) ([]byte, []string, bool) {
	if !dk.Valid || !qc.Enabled() {
		return nil, nil, false
	}
	qc.mu.RLock()
	if qc.ttl <= 0 {
		qc.mu.RUnlock()
		return nil, nil, false
	}
	entry, found := qc.entries[dk.Digest]
	qc.mu.RUnlock()
	if !found || time.Now().After(entry.expiresAt) {
		atomic.AddInt64(&qc.misses, 1)
		return nil, nil, false
	}
	atomic.AddInt64(&qc.hits, 1)
	// entry.raw is immutable once stored; callers must treat the returned slice as read-only.
	return entry.raw, append([]string(nil), entry.unindexedFields...), true
}

// GetByDigestWithMeta looks up a decoded cached search response using a precomputed digest.
func (qc *QueryResultCache) GetByDigestWithMeta(dk QueryCacheDigestKeyR80) (map[string]any, []string, bool) {
	if !dk.Valid || !qc.Enabled() {
		return nil, nil, false
	}
	qc.mu.RLock()
	if qc.ttl <= 0 {
		qc.mu.RUnlock()
		return nil, nil, false
	}
	entry, found := qc.entries[dk.Digest]
	qc.mu.RUnlock()
	if !found || time.Now().After(entry.expiresAt) {
		atomic.AddInt64(&qc.misses, 1)
		return nil, nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(entry.raw))
	dec.UseNumber()
	var decoded map[string]any
	if err := dec.Decode(&decoded); err != nil {
		atomic.AddInt64(&qc.misses, 1)
		return nil, nil, false
	}
	normalized, _ := normalizeCacheJSONValue(decoded).(map[string]any)
	atomic.AddInt64(&qc.hits, 1)
	return normalized, append([]string(nil), entry.unindexedFields...), true
}

// GetWithMetaForAuthWithParams looks up a cached search response isolated by auth scope, security epoch, and response-shaping URL parameters.
func (qc *QueryResultCache) GetWithMetaForAuthWithParams(targets []string, req *esast.SearchRequest, authScope string, urlParams url.Values) (map[string]any, []string, bool) {
	return qc.GetByDigestWithMeta(qc.BuildKeyDigestForAuthWithParams(targets, req, authScope, urlParams))
}

// Put stores a serialized snapshot of `resp` in the cache for `(targets, req)`.
func (qc *QueryResultCache) Put(targets []string, req *esast.SearchRequest, resp map[string]any) {
	qc.PutWithMeta(targets, req, resp, nil)
}

// PutWithMeta stores a serialized snapshot of `resp` and its unindexed fields in the cache for `(targets, req)`.
func (qc *QueryResultCache) PutWithMeta(targets []string, req *esast.SearchRequest, resp map[string]any, unindexedFields []string) {
	qc.PutWithMetaForAuth(targets, req, "", resp, unindexedFields)
}

// PutWithMetaForAuth stores a serialized snapshot of `resp` isolated by resolved auth scope.
func (qc *QueryResultCache) PutWithMetaForAuth(targets []string, req *esast.SearchRequest, authScope string, resp map[string]any, unindexedFields []string) {
	qc.PutWithMetaForAuthWithParams(targets, req, authScope, nil, resp, unindexedFields)
}

// PutWithMetaForAuthWithParams stores a serialized snapshot of `resp` isolated by auth scope, security epoch, and response-shaping URL parameters.
func (qc *QueryResultCache) PutWithMetaForAuthWithParams(targets []string, req *esast.SearchRequest, authScope string, urlParams url.Values, resp map[string]any, unindexedFields []string) {
	dk := qc.BuildKeyDigestForAuthWithParams(targets, req, authScope, urlParams)
	if !dk.Valid {
		return
	}
	qc.PutWithMetaByDigest(dk, targets, resp, unindexedFields)
}

// PutWithMetaByDigest stores `resp` using a precomputed digest when its epoch still matches,
// returning the marshaled bytes when stored so callers can avoid double-marshaling.
func (qc *QueryResultCache) PutWithMetaByDigest(dk QueryCacheDigestKeyR80, targets []string, resp map[string]any, unindexedFields []string) []byte {
	if resp == nil || !dk.Valid || !qc.Enabled() {
		return nil
	}
	if dk.Epoch != qc.currentSecurityEpoch() {
		return nil
	}
	digest := dk.Digest
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) > DefaultQueryCacheMaxEntryBytes {
		return nil
	}
	unindexedCopy := append([]string(nil), unindexedFields...)
	targetsCopy := append([]string(nil), targets...)

	qc.mu.Lock()
	defer qc.mu.Unlock()
	if qc.ttl <= 0 || qc.invalidationGen.Load() != dk.InvalidationGen {
		return nil
	}
	now := time.Now()
	if len(qc.entries) >= qc.maxEntries {
		for k, v := range qc.entries {
			if now.After(v.expiresAt) {
				delete(qc.entries, k)
			}
		}
		if len(qc.entries) >= qc.maxEntries {
			for k := range qc.entries {
				delete(qc.entries, k)
				break
			}
		}
	}
	qc.entries[digest] = queryCacheEntry{
		raw:             raw,
		unindexedFields: unindexedCopy,
		targets:         targetsCopy,
		expiresAt:       now.Add(qc.ttl),
	}
	return raw
}

func normalizeCacheJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		for k, val := range typed {
			typed[k] = normalizeCacheJSONValue(val)
		}
		return typed
	case []any:
		for i, elem := range typed {
			typed[i] = normalizeCacheJSONValue(elem)
		}
		return typed
	case json.Number:
		if iv, err := typed.Int64(); err == nil {
			return iv
		}
		if strings.ContainsAny(typed.String(), ".eE") {
			if fv, err := typed.Float64(); err == nil {
				return fv
			}
		}
		return typed
	default:
		return v
	}
}
