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
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

const (
	defaultCatalogTombstoneRetentionR67 = 5 * time.Minute
	minCatalogTombstonePurgeIntervalR67 = 30 * time.Second
)

type catalogEntryDigestR67 struct {
	epochMs     int64
	payloadHash string
}

type catalogCompiledIndexDeltaR67 struct {
	entityKey                  string
	deleted                    bool
	compiled                   *schema.IndexSchema
	defaultPipeline            string
	finalPipeline              string
	customSettings             map[string]any
	closed                     bool
	legacyTypeName             string
	es8Mode                    *bool
	fieldAddedAtSeqNo          map[string]int64
	adoptedConstantFields      []string
	dorisTableKeyModel         string
	dorisLayoutFinalized       bool
	dorisAutoPartitionInterval string
	dorisAutoPartitionColumn   string
	dorisAutoPartitionDorisCol string
	dorisVectorANNActive       bool
	dorisVectorNormalizeCosine bool
	dorisVectorANNMode         string
	dorisVectorANNNList        int
	dorisAllowUniqueKeyANN     bool
	dorisVectorANNColumns      []string
}

type catalogParsedDeltaR67 struct {
	entityType   string
	entityKey    string
	deleted      bool
	idxDelta     *catalogCompiledIndexDeltaR67
	tpl          esast.IndexTemplateRequest
	comp         map[string]any
	pipe         map[string]any
	pol          map[string]any
	aliasTgt     []string
	aliasMeta    map[string]AliasMetadata
	ds           map[string]any
	ilmPol       map[string]any
	script       map[string]any
	seqState     persistedIndexSeqState
	secUser      map[string]any
	secRole      map[string]any
	secAPIKey    map[string]any
	clusterPers  map[string]any
	clusterTrans map[string]any
	objMap       map[string]any
	rules        []map[string]any
	privApp      map[string]map[string]any
}

type refCountedDDLLockR69 struct {
	mu            sync.Mutex
	refs          int
	pendingDelete bool
}

// CatalogTombstonePurger is an optional extension of CatalogBackend for bulk purging
// expired catalog tombstones older than a watermark epoch.
type CatalogTombstonePurger interface {
	PurgeCatalogTombstones(ctx context.Context, db string, olderThanEpoch int64) (int64, error)
}

// CatalogSyncer manages watermark-based incremental catalog synchronization,
// outside-lock schema compilation, targeted cache invalidation, periodic sync ticks,
// tombstone purging, and per-index DDL serialization.
type CatalogSyncer struct {
	server *Server

	sf          sfGroupR67
	stateMu     sync.Mutex
	seenDigests map[string]catalogEntryDigestR67
	lastEpochMs atomic.Int64
	syncedOnce  atomic.Bool

	ddlMu      sync.Mutex
	indexDDLMu map[string]*refCountedDDLLockR69

	lifecycleMu         sync.Mutex
	tickerMu            sync.Mutex
	stopCancel          context.CancelFunc
	stopCh              chan struct{}
	doneCh              chan struct{}
	activeSyncGen       uint64
	activeSyncCancel    context.CancelFunc
	lastPurgeAt         time.Time
	tombstoneRetent     time.Duration
	lastSyncUnixNs      atomic.Int64
	lastFullReconcileAt atomic.Int64
	intervalNs          atomic.Int64

	localWriteMu    sync.Mutex
	localWriteSeq   atomic.Int64
	localWriteByKey map[string]int64
}

func (cs *CatalogSyncer) seedSeenDigestR83(entityType, entityKey, payloadJSON string, epochMs int64) {
	if cs == nil || entityType == "" || entityKey == "" {
		return
	}
	cs.stateMu.Lock()
	if cs.seenDigests == nil {
		cs.seenDigests = make(map[string]catalogEntryDigestR67)
	}
	dk := entityType + "\x00" + entityKey
	if prev, ok := cs.seenDigests[dk]; ok && epochMs < prev.epochMs {
		cs.stateMu.Unlock()
		return
	}
	cs.seenDigests[dk] = catalogEntryDigestR67{
		epochMs:     epochMs,
		payloadHash: hashCatalogPayloadR67(payloadJSON),
	}
	cs.stateMu.Unlock()
}

func (cs *CatalogSyncer) recordLocalCatalogWriteR71(entityType, entityKey string) {
	if cs == nil || entityType == "" || entityKey == "" {
		return
	}
	seq := cs.localWriteSeq.Add(1)
	cs.localWriteMu.Lock()
	if cs.localWriteByKey == nil {
		cs.localWriteByKey = make(map[string]int64)
	}
	key := entityType + "\x00" + entityKey
	if _, exists := cs.localWriteByKey[key]; !exists && len(cs.localWriteByKey) >= maxCatalogLocalWriteKeysR74 {
		cutoff := seq - int64(maxCatalogLocalWriteKeysR74-1024)
		for k, sVal := range cs.localWriteByKey {
			if sVal <= cutoff {
				delete(cs.localWriteByKey, k)
			}
		}
		if len(cs.localWriteByKey) >= maxCatalogLocalWriteKeysR74 {
			var oldestKey string
			var oldestSeq int64
			for k, sVal := range cs.localWriteByKey {
				if oldestKey == "" || sVal < oldestSeq {
					oldestKey = k
					oldestSeq = sVal
				}
			}
			if oldestKey != "" {
				delete(cs.localWriteByKey, oldestKey)
			}
		}
	}
	cs.localWriteByKey[key] = seq
	cs.localWriteMu.Unlock()
}

func newCatalogSyncer(s *Server) *CatalogSyncer {
	return &CatalogSyncer{
		server:          s,
		seenDigests:     make(map[string]catalogEntryDigestR67),
		indexDDLMu:      make(map[string]*refCountedDDLLockR69),
		tombstoneRetent: defaultCatalogTombstoneRetentionR67,
	}
}

// LastEpochMs returns the highest monotonic catalog entry watermark seen by this syncer.
func (cs *CatalogSyncer) LastEpochMs() int64 {
	if cs == nil {
		return 0
	}
	return cs.lastEpochMs.Load()
}

// LockIndexDDL acquires a per-index DDL mutex and returns an unlock function so dynamic
// ALTER TABLE operations on the same index cannot race concurrently.
func (cs *CatalogSyncer) LockIndexDDL(indexName string) func() {
	if cs == nil {
		return func() {}
	}
	key := strings.TrimSpace(indexName)
	if key == "" {
		key = "_default"
	}
	cs.ddlMu.Lock()
	entry, ok := cs.indexDDLMu[key]
	if !ok {
		entry = &refCountedDDLLockR69{}
		cs.indexDDLMu[key] = entry
	}
	entry.pendingDelete = false
	entry.refs++
	cs.ddlMu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			cs.ddlMu.Lock()
			entry.refs--
			if entry.refs <= 0 && entry.pendingDelete && cs.indexDDLMu[key] == entry {
				delete(cs.indexDDLMu, key)
			}
			cs.ddlMu.Unlock()
		})
	}
}

// LockIndexDDL acquires the Server's per-index DDL lock and returns an unlock function.
func (s *Server) LockIndexDDL(indexName string) func() {
	if s == nil || s.catalogSyncer == nil {
		return func() {}
	}
	return s.catalogSyncer.LockIndexDDL(indexName)
}

// DeleteIndexDDLLock marks the per-index DDL mutex entry for cleanup once all holders release it.
func (cs *CatalogSyncer) DeleteIndexDDLLock(indexName string) {
	if cs == nil {
		return
	}
	key := strings.TrimSpace(indexName)
	if key == "" {
		return
	}
	cs.ddlMu.Lock()
	if entry, ok := cs.indexDDLMu[key]; ok {
		entry.pendingDelete = true
		if entry.refs <= 0 {
			delete(cs.indexDDLMu, key)
		}
	}
	cs.ddlMu.Unlock()
}

// DeleteIndexDDLLock removes the Server's per-index DDL mutex entry when an index is deleted.
func (s *Server) DeleteIndexDDLLock(indexName string) {
	if s == nil || s.catalogSyncer == nil {
		return
	}
	s.catalogSyncer.DeleteIndexDDLLock(indexName)
}

func catalogEpochAgeMsR68(now time.Time, epoch int64) int64 {
	if epoch <= 0 {
		return 0
	}
	// Auto-detect microsecond epochs (allocVersion(0) uses UnixMicro > 1e14) vs millisecond epochs.
	if epoch > 1e14 {
		return (now.UnixMicro() - epoch) / 1000
	}
	return now.UnixMilli() - epoch
}

func catalogTombstoneCutoffEpochR68(now time.Time, retent time.Duration, refEpoch int64) int64 {
	if refEpoch > 1e14 {
		return now.Add(-retent).UnixMicro()
	}
	return now.Add(-retent).UnixMilli()
}

var deletedCatalogPayloadHashR68 = hashCatalogPayloadR67("__DELETED__")

func hashCatalogPayloadR67(payload string) string {
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:8])
}

func compileCatalogIndexDeltaR67(dorisDB string, e CatalogEntry) *catalogCompiledIndexDeltaR67 {
	out := &catalogCompiledIndexDeltaR67{
		entityKey: e.EntityKey,
		deleted:   e.PayloadJSON == "__DELETED__",
	}
	if out.deleted {
		return out
	}

	var metaEnv struct {
		esast.MappingSpec
		DefaultPipeline            string           `json:"_default_pipeline,omitempty"`
		FinalPipeline              string           `json:"_final_pipeline,omitempty"`
		CustomSettings             map[string]any   `json:"_custom_settings,omitempty"`
		Closed                     bool             `json:"_closed,omitempty"`
		LegacyTypeName             string           `json:"_legacy_type_name,omitempty"`
		ES8Mode                    *bool            `json:"_es8_mode,omitempty"`
		FieldAddedAtSeqNo          map[string]int64 `json:"_field_added_seq_no,omitempty"`
		AdoptedConstantFields      []string         `json:"_adopted_constant_fields,omitempty"`
		DorisTableKeyModel         string           `json:"_doris_table_key_model,omitempty"`
		DorisLayoutFinalized       bool             `json:"_doris_layout_finalized,omitempty"`
		DorisAutoPartitionInterval string           `json:"_doris_auto_partition_interval,omitempty"`
		DorisAutoPartitionColumn   string           `json:"_doris_auto_partition_column,omitempty"`
		DorisAutoPartitionDorisCol string           `json:"_doris_auto_partition_doris_column,omitempty"`
		DorisVectorANNActive       bool             `json:"_doris_vector_ann_active,omitempty"`
		DorisVectorNormalizeCosine bool             `json:"_doris_vector_normalize_cosine,omitempty"`
		DorisVectorANNMode         string           `json:"_doris_vector_ann_mode,omitempty"`
		DorisVectorANNNList        int              `json:"_doris_vector_ann_nlist,omitempty"`
		DorisAllowUniqueKeyANN     bool             `json:"_doris_allow_unique_key_ann,omitempty"`
		DorisVectorANNColumns      []string         `json:"_doris_vector_ann_columns,omitempty"`
	}
	if len(strings.TrimSpace(e.PayloadJSON)) > 0 && e.PayloadJSON != "null" {
		_ = json.Unmarshal([]byte(e.PayloadJSON), &metaEnv)
	}
	spec := metaEnv.MappingSpec
	var specPtr *esast.MappingSpec
	if len(spec.Properties) > 0 || len(spec.Runtime) > 0 || spec.Dynamic != nil || spec.Subobjects != nil || spec.Routing != nil ||
		len(spec.DynamicTemplates) > 0 || spec.DateDetection != nil || spec.NumericDetection != nil || len(spec.DynamicDateFormats) > 0 ||
		len(spec.Meta) > 0 || len(spec.Source) > 0 || len(spec.Size) > 0 || spec.Enabled != nil {
		specPtr = &spec
	}

	compiled := schema.CompileIndexSchema(dorisDB, e.EntityKey, specPtr)
	if len(metaEnv.CustomSettings) > 0 {
		_ = parseAndApplyIndexMappingSettingsRound59(metaEnv.CustomSettings, compiled)
		if compiled.AnalysisConfig == nil {
			_ = compiled.SetAnalysisSettings(normalizeJSONNumbersForAnalysisR65(metaEnv.CustomSettings))
		}
		tsMode, tsRoutingPath, tsStart, tsEnd, tsErr := schema.ExtractTSDBSettings(metaEnv.CustomSettings)
		if tsErr == nil && tsMode == "time_series" {
			compiled.IndexMode = "time_series"
			compiled.RoutingPath = tsRoutingPath
			compiled.TimeSeriesStartTime = tsStart
			compiled.TimeSeriesEndTime = tsEnd
			compiled.SyntheticSource = true
		}
	}
	if metaEnv.DorisTableKeyModel != "" {
		compiled.TableKeyModel = metaEnv.DorisTableKeyModel
	}
	// Preserve Doris layout finalization flag from catalog metadata (or explicit key model).
	compiled.LayoutFinalized = metaEnv.DorisLayoutFinalized || metaEnv.DorisTableKeyModel != ""
	if metaEnv.DorisAutoPartitionInterval != "" {
		compiled.AutoPartitionInterval = metaEnv.DorisAutoPartitionInterval
	}
	if metaEnv.DorisAutoPartitionColumn != "" {
		compiled.AutoPartitionColumn = metaEnv.DorisAutoPartitionColumn
	}
	if metaEnv.DorisAutoPartitionDorisCol != "" {
		compiled.AutoPartitionDorisColumn = metaEnv.DorisAutoPartitionDorisCol
	}
	if metaEnv.DorisVectorANNActive {
		compiled.VectorANNActive = true
	}
	if metaEnv.DorisVectorNormalizeCosine {
		compiled.VectorNormalizeCosine = true
	}
	if metaEnv.DorisVectorANNMode != "" {
		compiled.VectorANNMode = metaEnv.DorisVectorANNMode
	}
	if metaEnv.DorisVectorANNNList > 0 {
		compiled.VectorANNNList = metaEnv.DorisVectorANNNList
	}
	if metaEnv.DorisAllowUniqueKeyANN {
		compiled.AllowUniqueKeyANN = true
	}
	if len(metaEnv.DorisVectorANNColumns) > 0 {
		compiled.VectorANNColumns = make(map[string]bool, len(metaEnv.DorisVectorANNColumns))
		for _, c := range metaEnv.DorisVectorANNColumns {
			if c != "" {
				compiled.VectorANNColumns[c] = true
			}
		}
	}

	out.compiled = compiled
	out.defaultPipeline = metaEnv.DefaultPipeline
	out.finalPipeline = metaEnv.FinalPipeline
	out.customSettings = metaEnv.CustomSettings
	out.closed = metaEnv.Closed
	out.legacyTypeName = metaEnv.LegacyTypeName
	out.es8Mode = metaEnv.ES8Mode
	out.fieldAddedAtSeqNo = metaEnv.FieldAddedAtSeqNo
	out.adoptedConstantFields = metaEnv.AdoptedConstantFields
	out.dorisTableKeyModel = metaEnv.DorisTableKeyModel
	out.dorisLayoutFinalized = compiled.LayoutFinalized
	out.dorisAutoPartitionInterval = metaEnv.DorisAutoPartitionInterval
	out.dorisAutoPartitionColumn = metaEnv.DorisAutoPartitionColumn
	out.dorisAutoPartitionDorisCol = metaEnv.DorisAutoPartitionDorisCol
	out.dorisVectorANNActive = metaEnv.DorisVectorANNActive
	out.dorisVectorNormalizeCosine = metaEnv.DorisVectorNormalizeCosine
	out.dorisVectorANNMode = metaEnv.DorisVectorANNMode
	out.dorisVectorANNNList = metaEnv.DorisVectorANNNList
	out.dorisAllowUniqueKeyANN = metaEnv.DorisAllowUniqueKeyANN
	out.dorisVectorANNColumns = metaEnv.DorisVectorANNColumns
	return out
}

// Sync synchronizes catalog metadata from the backing store using watermarks,
// incremental polling when supported, zero-alloc fast path on no-op polls,
// and outside-lock schema compilation.
func (cs *CatalogSyncer) Sync(ctx context.Context) error {
	return cs.syncWithStop(ctx, nil)
}

func (cs *CatalogSyncer) syncWithStop(ctx context.Context, expectStopCh chan struct{}) error {
	if cs == nil || cs.server == nil {
		return nil
	}
	s := cs.server
	cb, ok := s.backend.(CatalogBackend)
	if !ok {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	_, err, _ := cs.sf.Do("catalog-sync", func() (any, error) {
		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		cs.tickerMu.Lock()
		if expectStopCh != nil && cs.stopCh != expectStopCh {
			cs.tickerMu.Unlock()
			return nil, context.Canceled
		}
		cs.activeSyncGen++
		gen := cs.activeSyncGen
		cs.activeSyncCancel = cancel
		cs.tickerMu.Unlock()
		defer func() {
			cs.tickerMu.Lock()
			if cs.activeSyncGen == gen {
				cs.activeSyncCancel = nil
			}
			cs.tickerMu.Unlock()
		}()
		return nil, cs.syncOnce(syncCtx, cb)
	})
	if err == nil {
		cs.lastSyncUnixNs.Store(time.Now().UnixNano())
	}
	return err
}

// IsFreshWithinInterval reports whether background catalog sync is enabled and a sync succeeded within the interval.
func (cs *CatalogSyncer) IsFreshWithinInterval() bool {
	if cs == nil {
		return false
	}
	iv := cs.intervalNs.Load()
	last := cs.lastSyncUnixNs.Load()
	if iv <= 0 || last <= 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) < time.Duration(iv)
}

const (
	defaultCatalogWatermarkLookbackMsR69   int64 = 15000
	defaultCatalogFullReconcileIntervalR69       = 5 * time.Minute
)

func (cs *CatalogSyncer) syncOnce(ctx context.Context, cb CatalogBackend) error {
	s := cs.server
	since := cs.lastEpochMs.Load()
	wasSyncedOnce := cs.syncedOnce.Load()
	lastFull := cs.lastFullReconcileAt.Load()
	needFullReconcile := !wasSyncedOnce || since <= 0 || lastFull <= 0 || time.Since(time.Unix(0, lastFull)) >= defaultCatalogFullReconcileIntervalR69
	var (
		entries            []CatalogEntry
		err                error
		usedFull           bool
		sweepStartWriteSeq int64
	)
	sweepStartWriteSeq = cs.localWriteSeq.Load()
	if inc, okInc := s.backend.(IncrementalCatalogBackend); okInc && !needFullReconcile {
		lookback := defaultCatalogWatermarkLookbackMsR69
		if since > 1e14 {
			lookback *= 1000
		}
		querySince := since - lookback
		if querySince < 1 {
			querySince = 1
		}
		entries, err = inc.LoadCatalogEntriesSince(ctx, s.dorisDB, querySince)
	} else {
		usedFull = true
		entries, err = cb.LoadCatalogEntries(ctx, s.dorisDB)
	}
	if err != nil {
		s.RecordCatalogSyncMetric("error")
		return err
	}
	now := time.Now()
	cs.syncedOnce.Store(true)
	if usedFull {
		cs.lastFullReconcileAt.Store(now.UnixNano())
	}

	var presentKeys map[string]struct{}
	if usedFull {
		presentKeys = make(map[string]struct{}, len(entries))
		for _, e := range entries {
			if e.PayloadJSON != "__DELETED__" {
				presentKeys[e.EntityType+"\x00"+e.EntityKey] = struct{}{}
			}
		}
	}

	var localIndicesPresent map[string]struct{}
	if cs.server != nil && len(entries) > 0 {
		cs.server.mu.RLock()
		localIndicesPresent = make(map[string]struct{}, len(cs.server.indices))
		for k := range cs.server.indices {
			localIndicesPresent[k] = struct{}{}
		}
		cs.server.mu.RUnlock()
	}

	cs.stateMu.Lock()
	retent := cs.tombstoneRetent
	if retent <= 0 {
		retent = defaultCatalogTombstoneRetentionR67
	}
	retentMs := retent.Milliseconds()
	shouldPurge := time.Since(cs.lastPurgeAt) >= minCatalogTombstonePurgeIntervalR67

	var staleAbsentKeys []string
	if usedFull {
		cs.localWriteMu.Lock()
		for dk, dg := range cs.seenDigests {
			if dg.payloadHash == deletedCatalogPayloadHashR68 {
				continue
			}
			if _, ok := presentKeys[dk]; ok {
				continue
			}
			if cs.localWriteByKey != nil && cs.localWriteByKey[dk] > sweepStartWriteSeq {
				continue
			}
			staleAbsentKeys = append(staleAbsentKeys, dk)
		}
		for dk, seq := range cs.localWriteByKey {
			if seq <= sweepStartWriteSeq {
				delete(cs.localWriteByKey, dk)
			}
		}
		cs.localWriteMu.Unlock()
	}

	if len(entries) == 0 && len(staleAbsentKeys) == 0 {
		var expiredTombstoneKeys []string
		if shouldPurge {
			for dk, dg := range cs.seenDigests {
				if dg.payloadHash == deletedCatalogPayloadHashR68 && catalogEpochAgeMsR68(now, dg.epochMs) >= retentMs {
					expiredTombstoneKeys = append(expiredTombstoneKeys, dk)
				}
			}
		}
		cs.stateMu.Unlock()
		if shouldPurge && len(expiredTombstoneKeys) > 0 {
			if purger, okPurge := s.backend.(CatalogTombstonePurger); okPurge {
				cutoff := catalogTombstoneCutoffEpochR68(now, retent, since)
				if _, purgeErr := purger.PurgeCatalogTombstones(ctx, s.dorisDB, cutoff); purgeErr != nil {
					s.logWarn("failed to purge expired catalog tombstones", "error", purgeErr.Error())
				} else {
					cs.stateMu.Lock()
					for _, dk := range expiredTombstoneKeys {
						delete(cs.seenDigests, dk)
					}
					cs.lastPurgeAt = time.Now()
					cs.stateMu.Unlock()
				}
			}
		}
		s.RecordCatalogSyncMetric("noop")
		return nil
	}

	var changed []CatalogEntry
	var purgeCandidates []CatalogEntry
	maxEpoch := since
	refEpoch := since

	for _, e := range entries {
		if e.UpdatedEpochMs > maxEpoch {
			maxEpoch = e.UpdatedEpochMs
		}
		if e.UpdatedEpochMs > refEpoch {
			refEpoch = e.UpdatedEpochMs
		}
		if e.PayloadJSON == "__DELETED__" && shouldPurge && e.UpdatedEpochMs > 0 && catalogEpochAgeMsR68(now, e.UpdatedEpochMs) >= retentMs {
			purgeCandidates = append(purgeCandidates, e)
		}
		digestKey := e.EntityType + "\x00" + e.EntityKey
		cs.localWriteMu.Lock()
		concurrentLocalWrite := cs.localWriteByKey != nil && cs.localWriteByKey[digestKey] > sweepStartWriteSeq
		cs.localWriteMu.Unlock()
		if concurrentLocalWrite {
			continue
		}
		prev, seen := cs.seenDigests[digestKey]
		payloadHash := hashCatalogPayloadR67(e.PayloadJSON)
		missingLocalIndex := false
		if e.EntityType == "index" && e.PayloadJSON != "__DELETED__" && cs.server != nil {
			_, exists := localIndicesPresent[e.EntityKey]
			missingLocalIndex = !exists
		}
		if seen && prev.payloadHash == payloadHash && e.UpdatedEpochMs <= prev.epochMs && !missingLocalIndex {
			continue
		}
		if seen && !usedFull && e.UpdatedEpochMs < prev.epochMs {
			continue
		}
		changed = append(changed, e)
	}
	var staleTombstoneKeys []string
	if shouldPurge {
		for dk, dg := range cs.seenDigests {
			if dg.payloadHash == deletedCatalogPayloadHashR68 && catalogEpochAgeMsR68(now, dg.epochMs) >= retentMs {
				staleTombstoneKeys = append(staleTombstoneKeys, dk)
			}
		}
	}
	cs.stateMu.Unlock()

	purgedDigestKeys := make(map[string]struct{})
	if shouldPurge {
		if purger, okPurge := s.backend.(CatalogTombstonePurger); okPurge && (len(purgeCandidates) > 0 || len(staleTombstoneKeys) > 0) {
			cutoff := catalogTombstoneCutoffEpochR68(now, retent, refEpoch)
			if _, purgeErr := purger.PurgeCatalogTombstones(ctx, s.dorisDB, cutoff); purgeErr != nil {
				s.logWarn("failed to purge expired catalog tombstones", "error", purgeErr.Error())
			} else {
				cs.stateMu.Lock()
				for _, pe := range purgeCandidates {
					dk := pe.EntityType + "\x00" + pe.EntityKey
					delete(cs.seenDigests, dk)
					purgedDigestKeys[dk] = struct{}{}
				}
				for _, dk := range staleTombstoneKeys {
					delete(cs.seenDigests, dk)
					purgedDigestKeys[dk] = struct{}{}
				}
				cs.lastPurgeAt = time.Now()
				cs.stateMu.Unlock()
			}
		} else if len(purgeCandidates) > 0 {
			for _, pe := range purgeCandidates {
				if delErr := cb.DeleteCatalogEntry(ctx, s.dorisDB, pe.EntityType, pe.EntityKey); delErr != nil {
					s.logWarn("failed to purge expired catalog tombstone", "entity_type", pe.EntityType, "entity_key", pe.EntityKey, "error", delErr.Error())
				} else {
					dk := pe.EntityType + "\x00" + pe.EntityKey
					cs.stateMu.Lock()
					delete(cs.seenDigests, dk)
					purgedDigestKeys[dk] = struct{}{}
					cs.stateMu.Unlock()
				}
			}
			cs.stateMu.Lock()
			cs.lastPurgeAt = time.Now()
			cs.stateMu.Unlock()
		}
	}

	if len(changed) == 0 && len(staleAbsentKeys) == 0 {
		if maxEpoch > cs.lastEpochMs.Load() {
			cs.lastEpochMs.Store(maxEpoch)
		}
		s.RecordCatalogSyncMetric("noop")
		return nil
	}

	// Parse & compile all changed schemas OUTSIDE s.mu.Lock().
	parsed := make([]catalogParsedDeltaR67, 0, len(changed)+len(staleAbsentKeys))
	for _, dk := range staleAbsentKeys {
		et, ek, okCut := strings.Cut(dk, "\x00")
		if !okCut || et == "" || ek == "" {
			continue
		}
		parsed = append(parsed, catalogParsedDeltaR67{
			entityType: et,
			entityKey:  ek,
			deleted:    true,
		})
	}

	for _, e := range changed {
		isDeleted := e.PayloadJSON == "__DELETED__"
		pd := catalogParsedDeltaR67{
			entityType: e.EntityType,
			entityKey:  e.EntityKey,
			deleted:    isDeleted,
		}
		switch e.EntityType {
		case "template":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.tpl); err != nil {
					continue
				}
			}
		case "legacy_template":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.tpl); err != nil {
					continue
				}
				pd.tpl.Legacy = true
			}
		case "component_template":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.comp); err != nil || pd.comp == nil {
					continue
				}
			}
		case "index":
			pd.idxDelta = compileCatalogIndexDeltaR67(s.dorisDB, e)
		case "pipeline":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.pipe); err != nil || pd.pipe == nil {
					continue
				}
			}
		case "enrich_policy":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.pol); err != nil || pd.pol == nil {
					continue
				}
			}
		case "alias":
			if !isDeleted {
				var targets []string
				if err := json.Unmarshal([]byte(e.PayloadJSON), &targets); err == nil {
					pd.aliasTgt = targets
				} else {
					var env struct {
						Targets []string                 `json:"targets"`
						Meta    map[string]AliasMetadata `json:"meta,omitempty"`
					}
					if err := json.Unmarshal([]byte(e.PayloadJSON), &env); err != nil {
						continue
					}
					pd.aliasTgt = env.Targets
					pd.aliasMeta = env.Meta
				}
			}
		case "data_stream":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.ds); err != nil || len(pd.ds) == 0 {
					continue
				}
			}
		case "ilm_policy":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.ilmPol); err != nil || len(pd.ilmPol) == 0 {
					continue
				}
			}
		case "script":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.script); err != nil || len(pd.script) == 0 {
					continue
				}
			}
		case "index_seq_state":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.seqState); err != nil {
					continue
				}
			}
		case "security_user":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.secUser); err != nil || pd.secUser == nil {
					continue
				}
				delete(pd.secUser, "password")
			}
		case "security_role":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.secRole); err != nil || pd.secRole == nil {
					continue
				}
			}
		case "security_api_key":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.secAPIKey); err != nil || pd.secAPIKey == nil {
					continue
				}
				delete(pd.secAPIKey, "api_key")
				delete(pd.secAPIKey, "secret")
				delete(pd.secAPIKey, "encoded")
			}
		case "cluster_settings":
			if !isDeleted {
				var csPayload struct {
					Persistent map[string]any `json:"persistent"`
					Transient  map[string]any `json:"transient"`
				}
				if err := json.Unmarshal([]byte(e.PayloadJSON), &csPayload); err != nil {
					continue
				}
				pd.clusterPers = csPayload.Persistent
				pd.clusterTrans = csPayload.Transient
			}
		case "search_pipeline", "ism_policy", "ism_managed_index", "slm_policy", "inference_endpoint", "security_role_mapping", "security_service_token":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.objMap); err != nil || pd.objMap == nil {
					continue
				}
			}
		case "synonym_set", "query_ruleset":
			if !isDeleted {
				var env struct {
					Rules []map[string]any `json:"rules"`
				}
				if err := json.Unmarshal([]byte(e.PayloadJSON), &env); err != nil {
					continue
				}
				if env.Rules == nil {
					env.Rules = []map[string]any{}
				}
				pd.rules = env.Rules
			}
		case "security_privilege":
			if !isDeleted {
				if err := json.Unmarshal([]byte(e.PayloadJSON), &pd.privApp); err != nil || pd.privApp == nil {
					continue
				}
			}
		default:
			continue
		}
		parsed = append(parsed, pd)
	}

	// Apply delta updates under s.mu.Lock() and invalidate caches only when live in-memory state actually changes.
	affectedIndices := make([]string, 0, len(parsed))
	cacheTargetsToInvalidate := make([]string, 0, len(parsed))
	type bm25DeletedTargetR78 struct {
		db    string
		table string
	}
	var deletedIndices []string
	var deletedBM25Tables []bm25DeletedTargetR78
	globalCacheInvalidateNeeded := false
	securityChanged := false
	s.mu.Lock()
	var skipDigestKeys map[string]bool
	if cs.localWriteSeq.Load() != sweepStartWriteSeq {
		cs.localWriteMu.Lock()
		for dk, wSeq := range cs.localWriteByKey {
			if wSeq > sweepStartWriteSeq {
				if skipDigestKeys == nil {
					skipDigestKeys = make(map[string]bool)
				}
				skipDigestKeys[dk] = true
			}
		}
		cs.localWriteMu.Unlock()
	}
	for _, pd := range parsed {
		if skipDigestKeys != nil && skipDigestKeys[pd.entityType+"\x00"+pd.entityKey] {
			continue
		}
		switch pd.entityType {
		case "template":
			if pd.deleted {
				if _, existed := s.templates[pd.entityKey]; existed {
					globalCacheInvalidateNeeded = true
				}
				delete(s.templates, pd.entityKey)
			} else {
				if prev, existed := s.templates[pd.entityKey]; !existed || !catalogJSONEqualR67(prev, pd.tpl) {
					globalCacheInvalidateNeeded = true
				}
				s.templates[pd.entityKey] = pd.tpl
			}
		case "legacy_template":
			if pd.deleted {
				if _, existed := s.legacyTemplates[pd.entityKey]; existed {
					globalCacheInvalidateNeeded = true
				}
				delete(s.legacyTemplates, pd.entityKey)
			} else {
				if s.legacyTemplates == nil {
					s.legacyTemplates = make(map[string]esast.IndexTemplateRequest)
				}
				if prev, existed := s.legacyTemplates[pd.entityKey]; !existed || !catalogJSONEqualR67(prev, pd.tpl) {
					globalCacheInvalidateNeeded = true
				}
				s.legacyTemplates[pd.entityKey] = pd.tpl
			}
		case "component_template":
			if pd.deleted {
				if _, existed := s.componentTemplates[pd.entityKey]; existed {
					globalCacheInvalidateNeeded = true
				}
				delete(s.componentTemplates, pd.entityKey)
			} else {
				if s.componentTemplates == nil {
					s.componentTemplates = make(map[string]map[string]any)
				}
				if prev := s.componentTemplates[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.comp) {
					globalCacheInvalidateNeeded = true
				}
				s.componentTemplates[pd.entityKey] = pd.comp
			}
		case "index":
			if pd.deleted {
				prevIdx := s.indices[pd.entityKey]
				if prevIdx != nil {
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
					deletedIndices = append(deletedIndices, pd.entityKey)
					if prevIdx.DorisTable != "" {
						db := prevIdx.DorisDB
						if db == "" {
							db = s.dorisDB
						}
						deletedBM25Tables = append(deletedBM25Tables, bm25DeletedTargetR78{db: db, table: prevIdx.DorisTable})
					}
				}
				cs.DeleteIndexDDLLock(pd.entityKey)
				delete(s.indices, pd.entityKey)
				if prevIdx != nil && prevIdx.DorisTable != "" && s.tableKeyModels != nil {
					stillUsed := false
					for _, other := range s.indices {
						if other != nil && other.DorisTable == prevIdx.DorisTable {
							stillUsed = true
							break
						}
					}
					if !stillUsed {
						delete(s.tableKeyModels, prevIdx.DorisTable)
						s.lastBackfillCutoffByTbl.Delete(prevIdx.DorisDB + "\x00" + prevIdx.DorisTable)
					}
				}
				delete(s.indexDefaultPipelines, pd.entityKey)
				delete(s.indexFinalPipelines, pd.entityKey)
				delete(s.indexCustomSettings, pd.entityKey)
				delete(s.closedIndices, pd.entityKey)
				delete(s.indexNextSeqNo, pd.entityKey)
				delete(s.docSeqNos, pd.entityKey)
				delete(s.docDeleted, pd.entityKey)
				delete(s.docExtTombstones, pd.entityKey)
				delete(s.unrefreshedDocs, pd.entityKey)
				delete(s.indexStats, pd.entityKey)
				continue
			}
			d := pd.idxDelta
			if d == nil || d.compiled == nil {
				continue
			}
			compiled := d.compiled
			s.applyDorisDDLOptionsToSchema(compiled)
			prevSchema := s.indices[pd.entityKey]
			prevClosed := s.closedIndices[pd.entityKey]
			prevCustom := s.indexCustomSettings[pd.entityKey]
			if prevSchema != nil {
				if d.legacyTypeName == "" {
					compiled.LegacyTypeName = prevSchema.LegacyTypeName
				}
				if d.es8Mode == nil {
					compiled.ES8Mode = prevSchema.ES8Mode
				}
				if compiled.IndexMode == "" {
					compiled.IndexMode = prevSchema.IndexMode
					compiled.RoutingPath = prevSchema.RoutingPath
					compiled.TimeSeriesStartTime = prevSchema.TimeSeriesStartTime
					compiled.TimeSeriesEndTime = prevSchema.TimeSeriesEndTime
					compiled.SyntheticSource = prevSchema.SyntheticSource
				}
				// Re-copy base index settings from prevSchema when custom settings weren't explicitly re-supplied.
				if len(d.customSettings) == 0 {
					compiled.CopyIndexMappingSettingsFrom(prevSchema)
				} else {
					compiled.PreservePhysicalColumnsFrom(prevSchema)
				}
				if len(prevSchema.FieldAddedAtSeqNo) > 0 {
					compiled.FieldAddedAtSeqNo = make(map[string]int64, len(prevSchema.FieldAddedAtSeqNo)+len(d.fieldAddedAtSeqNo))
					for k, v := range prevSchema.FieldAddedAtSeqNo {
						compiled.FieldAddedAtSeqNo[k] = v
					}
				}
				for fn, pfb := range prevSchema.Fields {
					if pfb.AdoptedConstantValue {
						if cfb, ok := compiled.Fields[fn]; ok {
							cfb.AdoptedConstantValue = true
							compiled.Fields[fn] = cfb
						}
					}
				}
			}
			for _, fn := range d.adoptedConstantFields {
				if cfb, ok := compiled.Fields[fn]; ok {
					cfb.AdoptedConstantValue = true
					compiled.Fields[fn] = cfb
				}
			}
			if d.legacyTypeName != "" {
				compiled.LegacyTypeName = d.legacyTypeName
			}
			if d.es8Mode != nil {
				compiled.ES8Mode = *d.es8Mode
			}
			if d.dorisTableKeyModel != "" {
				compiled.TableKeyModel = d.dorisTableKeyModel
			} else if prevSchema != nil && prevSchema.TableKeyModel != "" {
				compiled.TableKeyModel = prevSchema.TableKeyModel
			}
			if d.dorisAutoPartitionInterval != "" {
				compiled.AutoPartitionInterval = d.dorisAutoPartitionInterval
			} else if prevSchema != nil && prevSchema.AutoPartitionInterval != "" {
				compiled.AutoPartitionInterval = prevSchema.AutoPartitionInterval
			}
			if d.dorisAutoPartitionColumn != "" {
				compiled.AutoPartitionColumn = d.dorisAutoPartitionColumn
			} else if prevSchema != nil && prevSchema.AutoPartitionColumn != "" {
				compiled.AutoPartitionColumn = prevSchema.AutoPartitionColumn
			}
			if d.dorisAutoPartitionDorisCol != "" {
				compiled.AutoPartitionDorisColumn = d.dorisAutoPartitionDorisCol
			} else if prevSchema != nil && prevSchema.AutoPartitionDorisColumn != "" {
				compiled.AutoPartitionDorisColumn = prevSchema.AutoPartitionDorisColumn
			}
			if d.dorisVectorANNActive {
				compiled.VectorANNActive = true
			} else if prevSchema != nil && prevSchema.VectorANNActive {
				compiled.VectorANNActive = true
			}
			if d.dorisVectorNormalizeCosine {
				compiled.VectorNormalizeCosine = true
			} else if prevSchema != nil && prevSchema.VectorNormalizeCosine {
				compiled.VectorNormalizeCosine = true
			}
			if d.dorisVectorANNMode != "" {
				compiled.VectorANNMode = d.dorisVectorANNMode
			} else if prevSchema != nil && prevSchema.VectorANNMode != "" {
				compiled.VectorANNMode = prevSchema.VectorANNMode
			}
			if d.dorisVectorANNNList > 0 {
				compiled.VectorANNNList = d.dorisVectorANNNList
			} else if prevSchema != nil && prevSchema.VectorANNNList > 0 {
				compiled.VectorANNNList = prevSchema.VectorANNNList
			}
			if d.dorisAllowUniqueKeyANN {
				compiled.AllowUniqueKeyANN = true
			} else if prevSchema != nil && prevSchema.AllowUniqueKeyANN {
				compiled.AllowUniqueKeyANN = true
			}
			if len(d.dorisVectorANNColumns) > 0 {
				compiled.VectorANNColumns = make(map[string]bool, len(d.dorisVectorANNColumns))
				for _, c := range d.dorisVectorANNColumns {
					if c != "" {
						compiled.VectorANNColumns[c] = true
					}
				}
			} else if prevSchema != nil && len(prevSchema.VectorANNColumns) > 0 {
				compiled.VectorANNColumns = make(map[string]bool, len(prevSchema.VectorANNColumns))
				for k, v := range prevSchema.VectorANNColumns {
					compiled.VectorANNColumns[k] = v
				}
			}
			compiled.LayoutFinalized = d.dorisLayoutFinalized || (prevSchema != nil && prevSchema.LayoutFinalized)
			if len(d.fieldAddedAtSeqNo) > 0 {
				if compiled.FieldAddedAtSeqNo == nil {
					compiled.FieldAddedAtSeqNo = make(map[string]int64, len(d.fieldAddedAtSeqNo))
				}
				for k, v := range d.fieldAddedAtSeqNo {
					compiled.FieldAddedAtSeqNo[k] = v
				}
			}
			compiled.RefreshMappingHash()
			if prevSchema == nil || prevSchema.MappingHash != compiled.MappingHash || prevClosed != d.closed || !catalogJSONEqualR67(prevCustom, d.customSettings) {
				affectedIndices = append(affectedIndices, pd.entityKey)
				cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
			}
			s.indices[pd.entityKey] = compiled
			if compiled.DorisTable != "" {
				if s.tableKeyModels == nil {
					s.tableKeyModels = make(map[string]string)
				}
				s.tableKeyModels[compiled.DorisTable] = strings.TrimSpace(compiled.TableKeyModel)
			}
			if d.defaultPipeline != "" {
				s.indexDefaultPipelines[pd.entityKey] = d.defaultPipeline
			} else {
				delete(s.indexDefaultPipelines, pd.entityKey)
			}
			if d.finalPipeline != "" {
				s.indexFinalPipelines[pd.entityKey] = d.finalPipeline
			} else {
				delete(s.indexFinalPipelines, pd.entityKey)
			}
			if len(d.customSettings) > 0 {
				if s.indexCustomSettings == nil {
					s.indexCustomSettings = make(map[string]map[string]any)
				}
				s.indexCustomSettings[pd.entityKey] = d.customSettings
			} else {
				delete(s.indexCustomSettings, pd.entityKey)
			}
			if d.closed {
				if s.closedIndices == nil {
					s.closedIndices = make(map[string]bool)
				}
				s.closedIndices[pd.entityKey] = true
			} else {
				delete(s.closedIndices, pd.entityKey)
			}
		case "pipeline":
			if pd.deleted {
				if _, existed := s.pipelines[pd.entityKey]; existed {
					globalCacheInvalidateNeeded = true
				}
				delete(s.pipelines, pd.entityKey)
			} else {
				if s.pipelines == nil {
					s.pipelines = make(map[string]map[string]any)
				}
				if prev := s.pipelines[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.pipe) {
					globalCacheInvalidateNeeded = true
				}
				s.pipelines[pd.entityKey] = pd.pipe
			}
		case "enrich_policy":
			if pd.deleted {
				if _, existed := s.enrichPolicies[pd.entityKey]; existed {
					globalCacheInvalidateNeeded = true
				}
				delete(s.enrichPolicies, pd.entityKey)
			} else {
				if s.enrichPolicies == nil {
					s.enrichPolicies = make(map[string]map[string]any)
				}
				if prev := s.enrichPolicies[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.pol) {
					globalCacheInvalidateNeeded = true
				}
				s.enrichPolicies[pd.entityKey] = pd.pol
			}
		case "alias":
			prevTgt := s.aliases[pd.entityKey]
			prevMeta := s.aliasMeta[pd.entityKey]
			if pd.deleted || len(pd.aliasTgt) == 0 {
				if len(prevTgt) > 0 || len(prevMeta) > 0 {
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, prevTgt...)
				}
				delete(s.aliases, pd.entityKey)
				delete(s.aliasMeta, pd.entityKey)
			} else {
				if !catalogJSONEqualR67(prevTgt, pd.aliasTgt) || !catalogJSONEqualR67(prevMeta, pd.aliasMeta) {
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, prevTgt...)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.aliasTgt...)
				}
				s.aliases[pd.entityKey] = pd.aliasTgt
				if len(pd.aliasMeta) > 0 {
					s.aliasMeta[pd.entityKey] = pd.aliasMeta
				} else {
					delete(s.aliasMeta, pd.entityKey)
				}
			}
		case "data_stream":
			prevDS := s.dataStreams[pd.entityKey]
			if pd.deleted {
				if prevDS != nil {
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, extractDataStreamIndexNamesR73(prevDS)...)
				}
				delete(s.dataStreams, pd.entityKey)
			} else {
				if !catalogJSONEqualR67(prevDS, pd.ds) {
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, extractDataStreamIndexNamesR73(prevDS)...)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, extractDataStreamIndexNamesR73(pd.ds)...)
				}
				if s.dataStreams == nil {
					s.dataStreams = make(map[string]map[string]any)
				}
				s.dataStreams[pd.entityKey] = pd.ds
			}
		case "ilm_policy":
			if pd.deleted {
				delete(s.ilmPolicies, pd.entityKey)
			} else {
				if s.ilmPolicies == nil {
					s.ilmPolicies = make(map[string]map[string]any)
				}
				s.ilmPolicies[pd.entityKey] = pd.ilmPol
			}
		case "script":
			if pd.deleted {
				delete(s.scripts, pd.entityKey)
			} else {
				if s.scripts == nil {
					s.scripts = make(map[string]map[string]any)
				}
				s.scripts[pd.entityKey] = pd.script
			}
			globalCacheInvalidateNeeded = true
		case "index_seq_state":
			if pd.deleted {
				if _, existed := s.indexNextSeqNo[pd.entityKey]; existed {
					affectedIndices = append(affectedIndices, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
				}
				delete(s.indexNextSeqNo, pd.entityKey)
			} else {
				if s.indexNextSeqNo == nil {
					s.indexNextSeqNo = make(map[string]int64)
				}
				if pd.seqState.NextSeqNo > s.indexNextSeqNo[pd.entityKey] {
					s.indexNextSeqNo[pd.entityKey] = pd.seqState.NextSeqNo
					affectedIndices = append(affectedIndices, pd.entityKey)
					cacheTargetsToInvalidate = append(cacheTargetsToInvalidate, pd.entityKey)
				}
			}
		case "security_user":
			if pd.deleted {
				if _, existed := s.securityUsers[pd.entityKey]; existed {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				delete(s.securityUsers, pd.entityKey)
			} else if pd.secUser != nil {
				if s.securityUsers == nil {
					s.securityUsers = make(map[string]map[string]any)
				}
				if prev := s.securityUsers[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.secUser) {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				s.securityUsers[pd.entityKey] = pd.secUser
			}
		case "security_role":
			if pd.deleted {
				if _, existed := s.securityRoles[pd.entityKey]; existed {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				delete(s.securityRoles, pd.entityKey)
			} else if pd.secRole != nil {
				if s.securityRoles == nil {
					s.securityRoles = make(map[string]map[string]any)
				}
				if prev := s.securityRoles[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.secRole) {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				s.securityRoles[pd.entityKey] = pd.secRole
			}
		case "security_api_key":
			if pd.deleted {
				if _, existed := s.securityAPIKeys[pd.entityKey]; existed {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				delete(s.securityAPIKeys, pd.entityKey)
			} else if pd.secAPIKey != nil {
				if s.securityAPIKeys == nil {
					s.securityAPIKeys = make(map[string]map[string]any)
				}
				if prev := s.securityAPIKeys[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.secAPIKey) {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				s.securityAPIKeys[pd.entityKey] = pd.secAPIKey
			}
		case "cluster_settings":
			if pd.deleted {
				if len(s.clusterPersistentSettings) > 0 || len(s.clusterTransientSettings) > 0 {
					globalCacheInvalidateNeeded = true
				}
				s.clusterPersistentSettings = make(map[string]any)
				s.clusterTransientSettings = make(map[string]any)
			} else {
				nextPers := pd.clusterPers
				if nextPers == nil {
					nextPers = make(map[string]any)
				}
				nextTrans := pd.clusterTrans
				if nextTrans == nil {
					nextTrans = make(map[string]any)
				}
				if !catalogJSONEqualR67(s.clusterPersistentSettings, nextPers) || !catalogJSONEqualR67(s.clusterTransientSettings, nextTrans) {
					globalCacheInvalidateNeeded = true
				}
				s.clusterPersistentSettings = nextPers
				s.clusterTransientSettings = nextTrans
			}
		case "search_pipeline":
			globalCacheInvalidateNeeded = syncCatalogMapEntityLockedR72(&s.searchPipelines, pd.entityKey, pd.deleted, pd.objMap) || globalCacheInvalidateNeeded
		case "ism_policy":
			globalCacheInvalidateNeeded = syncCatalogMapEntityLockedR72(&s.ismPolicies, pd.entityKey, pd.deleted, pd.objMap) || globalCacheInvalidateNeeded
		case "ism_managed_index":
			globalCacheInvalidateNeeded = syncCatalogMapEntityLockedR72(&s.ismManagedIndices, pd.entityKey, pd.deleted, pd.objMap) || globalCacheInvalidateNeeded
		case "slm_policy":
			globalCacheInvalidateNeeded = syncCatalogMapEntityLockedR72(&s.slmPolicies, pd.entityKey, pd.deleted, pd.objMap) || globalCacheInvalidateNeeded
		case "inference_endpoint":
			globalCacheInvalidateNeeded = syncCatalogMapEntityLockedR72(&s.inferenceEndpoints, pd.entityKey, pd.deleted, pd.objMap) || globalCacheInvalidateNeeded
		case "synonym_set":
			globalCacheInvalidateNeeded = syncCatalogSliceMapEntityLockedR73(&s.synonymSets, pd.entityKey, pd.deleted, pd.rules) || globalCacheInvalidateNeeded
		case "query_ruleset":
			globalCacheInvalidateNeeded = syncCatalogSliceMapEntityLockedR73(&s.queryRulesets, pd.entityKey, pd.deleted, pd.rules) || globalCacheInvalidateNeeded
		case "security_role_mapping":
			if syncCatalogMapEntityLockedR72(&s.securityRoleMappings, pd.entityKey, pd.deleted, pd.objMap) {
				securityChanged = true
				globalCacheInvalidateNeeded = true
			}
		case "security_service_token":
			if syncCatalogMapEntityLockedR72(&s.securityServiceTokens, pd.entityKey, pd.deleted, pd.objMap) {
				securityChanged = true
				globalCacheInvalidateNeeded = true
			}
		case "security_privilege":
			if pd.deleted {
				if _, existed := s.securityPrivileges[pd.entityKey]; existed {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				delete(s.securityPrivileges, pd.entityKey)
			} else if pd.privApp != nil {
				if s.securityPrivileges == nil {
					s.securityPrivileges = make(map[string]map[string]map[string]any)
				}
				if prev := s.securityPrivileges[pd.entityKey]; prev == nil || !catalogJSONEqualR67(prev, pd.privApp) {
					securityChanged = true
					globalCacheInvalidateNeeded = true
				}
				s.securityPrivileges[pd.entityKey] = pd.privApp
			}
		}
	}
	s.mu.Unlock()

	if securityChanged {
		s.bumpSecurityEpoch()
	}

	cs.stateMu.Lock()
	if cs.localWriteSeq.Load() != sweepStartWriteSeq {
		cs.localWriteMu.Lock()
		for dk, wSeq := range cs.localWriteByKey {
			if wSeq > sweepStartWriteSeq {
				if skipDigestKeys == nil {
					skipDigestKeys = make(map[string]bool)
				}
				skipDigestKeys[dk] = true
			}
		}
		cs.localWriteMu.Unlock()
	}
	for _, dk := range staleAbsentKeys {
		if skipDigestKeys != nil && skipDigestKeys[dk] {
			continue
		}
		delete(cs.seenDigests, dk)
	}
	for _, e := range changed {
		dk := e.EntityType + "\x00" + e.EntityKey
		if skipDigestKeys != nil && skipDigestKeys[dk] {
			continue
		}
		if _, wasPurged := purgedDigestKeys[dk]; wasPurged {
			delete(cs.seenDigests, dk)
			continue
		}
		epochMs := e.UpdatedEpochMs
		if prev, hadPrev := cs.seenDigests[dk]; hadPrev && prev.epochMs > epochMs {
			epochMs = prev.epochMs
		}
		cs.seenDigests[dk] = catalogEntryDigestR67{
			epochMs:     epochMs,
			payloadHash: hashCatalogPayloadR67(e.PayloadJSON),
		}
	}
	if maxEpoch > cs.lastEpochMs.Load() {
		cs.lastEpochMs.Store(maxEpoch)
	}
	cs.stateMu.Unlock()

	if globalCacheInvalidateNeeded {
		s.queryCache.InvalidateAll()
		s.invalidateShardRequestCacheR63()
	} else if len(cacheTargetsToInvalidate) > 0 {
		s.queryCache.InvalidateIndices(cacheTargetsToInvalidate...)
		s.clearShardRequestCacheEntriesR63(cacheTargetsToInvalidate)
	}
	for _, tbl := range deletedBM25Tables {
		if s.bm25Cache != nil {
			s.bm25Cache.invalidateTableWithOptions(tbl.db, tbl.table, true)
		}
		if capClearer, ok := s.backend.(interface{ ClearTableColCaps(dbName, table string) }); ok {
			capClearer.ClearTableColCaps(tbl.db, tbl.table)
		}
	}
	for _, idxName := range deletedIndices {
		s.purgeShardRequestCacheIndicesR63([]string{idxName})
		s.invalidateBM25ForIndexFullR68(idxName)
		s.mu.RLock()
		sc := s.indices[idxName]
		s.mu.RUnlock()
		if sc != nil {
			if capClearer, ok := s.backend.(interface{ ClearTableColCaps(dbName, table string) }); ok {
				capClearer.ClearTableColCaps(sc.DorisDB, sc.DorisTable)
			}
		} else if capClearer, ok := s.backend.(interface{ ClearTableColCaps(dbName, table string) }); ok {
			capClearer.ClearTableColCaps(s.dorisDB, idxName)
		}
	}
	for _, idxName := range affectedIndices {
		s.invalidateBM25ForIndexR67(idxName)
		s.mu.RLock()
		sc := s.indices[idxName]
		s.mu.RUnlock()
		if sc != nil {
			if capClearer, ok := s.backend.(interface{ ClearTableColCaps(dbName, table string) }); ok {
				capClearer.ClearTableColCaps(sc.DorisDB, sc.DorisTable)
			}
		}
	}
	s.RecordCatalogSyncMetric("applied")
	return nil
}

func extractDataStreamIndexNamesR73(ds map[string]any) []string {
	if len(ds) == 0 {
		return nil
	}
	rawIndices, ok := ds["indices"].([]any)
	if !ok || len(rawIndices) == 0 {
		return nil
	}
	out := make([]string, 0, len(rawIndices))
	for _, item := range rawIndices {
		if m, okM := item.(map[string]any); okM {
			if idxName, _ := m["index_name"].(string); idxName != "" {
				out = append(out, idxName)
			}
		} else if idxName, okS := item.(string); okS && idxName != "" {
			out = append(out, idxName)
		}
	}
	return out
}

func syncCatalogSliceMapEntityLockedR73(target *map[string][]map[string]any, key string, deleted bool, rules []map[string]any) bool {
	if target == nil || key == "" {
		return false
	}
	if deleted {
		if _, existed := (*target)[key]; existed {
			delete(*target, key)
			return true
		}
		return false
	}
	if *target == nil {
		*target = make(map[string][]map[string]any)
	}
	prev, existed := (*target)[key]
	if !existed || !catalogJSONEqualR67(prev, rules) {
		(*target)[key] = rules
		return true
	}
	return false
}

func catalogJSONEqualR67(a, b any) bool {
	if isEmptyCatalogAnyR67(a) && isEmptyCatalogAnyR67(b) {
		return true
	}
	ba, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(ba, bb)
}

func isEmptyCatalogAnyR67(v any) bool {
	if v == nil {
		return true
	}
	switch x := v.(type) {
	case map[string]any:
		return len(x) == 0
	case map[string]AliasMetadata:
		return len(x) == 0
	case []string:
		return len(x) == 0
	}
	return false
}

// Start configures or restarts background periodic catalog synchronization every interval (<=0 disables).
func (cs *CatalogSyncer) Start(interval time.Duration) {
	if cs == nil {
		return
	}
	cs.lifecycleMu.Lock()
	defer cs.lifecycleMu.Unlock()
	cs.stopLocked()
	if interval <= 0 {
		cs.intervalNs.Store(0)
		return
	}
	cs.intervalNs.Store(int64(interval))
	stopCtx, stopCancel := context.WithCancel(context.Background())
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	cs.tickerMu.Lock()
	cs.stopCancel = stopCancel
	cs.stopCh = stopCh
	cs.doneCh = doneCh
	cs.tickerMu.Unlock()

	tickTimeout := interval
	if tickTimeout > 10*time.Second {
		tickTimeout = 10 * time.Second
	}

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCtx.Done():
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(stopCtx, tickTimeout)
				if err := cs.syncWithStop(ctx, stopCh); err != nil && cs.server != nil && stopCtx.Err() == nil {
					cs.server.logWarn("background catalog sync failed", "error", err.Error())
				}
				cancel()
			}
		}
	}()
}

// Stop halts any active background catalog synchronization goroutine and waits for exit.
func (cs *CatalogSyncer) Stop() {
	if cs == nil {
		return
	}
	cs.lifecycleMu.Lock()
	defer cs.lifecycleMu.Unlock()
	cs.stopLocked()
}

func (cs *CatalogSyncer) stopLocked() {
	cs.tickerMu.Lock()
	stopCancel := cs.stopCancel
	activeSyncCancel := cs.activeSyncCancel
	stopCh := cs.stopCh
	doneCh := cs.doneCh
	cs.stopCancel = nil
	cs.activeSyncCancel = nil
	cs.stopCh = nil
	cs.doneCh = nil
	cs.tickerMu.Unlock()

	if stopCancel != nil {
		stopCancel()
	}
	if activeSyncCancel != nil {
		activeSyncCancel()
	}
	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		<-doneCh
	}
}

// SetCatalogSyncInterval starts or stops background periodic catalog synchronization (`<=0` stops).
func (s *Server) SetCatalogSyncInterval(d time.Duration) {
	if s == nil || s.catalogSyncer == nil {
		return
	}
	s.catalogSyncer.Start(d)
}

func (s *Server) syncCatalogIfStale(ctx context.Context) error {
	if s == nil || s.catalogSyncer == nil {
		return nil
	}
	if s.catalogSyncer.IsFreshWithinInterval() {
		return nil
	}
	return s.syncCatalogFromBackend(ctx)
}

func syncCatalogMapEntityLockedR72(
	target *map[string]map[string]any,
	key string,
	deleted bool,
	val map[string]any,
) bool {
	if deleted {
		if *target == nil {
			return false
		}
		if _, existed := (*target)[key]; existed {
			delete(*target, key)
			return true
		}
		return false
	}
	if val == nil {
		return false
	}
	if *target == nil {
		*target = make(map[string]map[string]any)
	}
	prev := (*target)[key]
	changed := prev == nil || !catalogJSONEqualR67(prev, val)
	(*target)[key] = deepCloneDocMap(val)
	return changed
}
