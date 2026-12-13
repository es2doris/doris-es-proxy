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
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// HitRow represents a single matched document returned by Doris for Query 1 (HitsSQL).
type HitRow struct {
	Index              string
	ID                 string
	Routing            string
	Version            int64
	SeqNo              int64
	HasSeqNo           bool
	Source             json.RawMessage
	RawSource          json.RawMessage
	Score              float64
	TotalHits          int64
	Schema             *schema.IndexSchema
	Query              *esast.Query
	RuntimeFields      map[string]any
	SearchScope        *activeSearchScope
	HasPreRescoreScore bool
	PreRescoreScore    float64
	RescoreWindowFlags []bool
}

// EffectiveSource returns the original unfiltered document JSON when RawSource is set,
// or Source otherwise.
func (h HitRow) EffectiveSource() json.RawMessage {
	if len(h.RawSource) > 0 {
		return h.RawSource
	}
	return h.Source
}

// AggRow represents a single facet bucket or metric row returned by Doris for Query 2 (AggsSQL).
type AggRow struct {
	AggName   string
	BucketKey string
	DocCount  int64
	Value     float64
	Weight    int64
}

func (r AggRow) effectiveCount() int64 {
	if r.DocCount != 0 {
		return r.DocCount
	}
	return int64(r.Value)
}

func (r AggRow) effectiveValue() float64 {
	if r.Value != 0 {
		return r.Value
	}
	return float64(r.DocCount)
}

// DorisBackend abstracts the execution of DDL, SQL queries, point lookups, and Stream Loads
// against Apache Doris so the proxy can run against either a live Doris FE+BE cluster or an
// in-memory test harness.
type DorisBackend interface {
	Ping(ctx context.Context) error
	ExecDDL(ctx context.Context, ddl string) error
	QueryHits(ctx context.Context, sql string) ([]HitRow, error)
	QueryAggs(ctx context.Context, sql string) ([]AggRow, error)
	GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error)
	GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
	StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error
}

// CatalogEntry represents a persisted index schema, alias, or index template in Doris `_es_catalog`.
type CatalogEntry struct {
	EntityType     string `json:"entity_type"`      // "index" | "alias" | "template"
	EntityKey      string `json:"entity_key"`       // indexName, aliasName, or templateName
	PayloadJSON    string `json:"payload_json"`     // serialized MappingSpec, []string alias targets, or IndexTemplateRequest
	UpdatedEpochMs int64  `json:"updated_epoch_ms"` // monotonic epoch ms
}

// CatalogBackend is an optional extension of DorisBackend for persisting index mappings,
// aliases, and templates in Apache Doris (`_es_catalog`) so proxy instances remain 100% stateless
// across pod restarts and multi-replica horizontal scaling.
type CatalogBackend interface {
	InitCatalog(ctx context.Context, db string) error
	UpsertCatalogEntry(ctx context.Context, db string, entry CatalogEntry) error
	DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error
	LoadCatalogEntries(ctx context.Context, db string) ([]CatalogEntry, error)
}

// SQLRowsBackend is an optional extension of DorisBackend for executing read-only
// SQL queries returning named column maps (e.g., batched BM25 corpus statistics
// and pre-collapse MAX(_score)).
type SQLRowsBackend interface {
	QueryRows(ctx context.Context, sql string) ([]map[string]any, error)
}

// IncrementalCatalogBackend is an optional extension of CatalogBackend for watermark-based
// delta catalog polling across stateless proxy replicas.
type IncrementalCatalogBackend interface {
	LoadCatalogEntriesSince(ctx context.Context, db string, sinceEpochMs int64) ([]CatalogEntry, error)
}

// VersionProbeBackend is an optional extension of DorisBackend for probing the live
// Apache Doris FE/SQL version.
type VersionProbeBackend interface {
	ProbeDorisVersion(ctx context.Context) (string, error)
}

// ClusterHealthBackend is an optional extension of DorisBackend for probing Doris FE HTTP
// reachability and alive Backend (BE) count in `/readyz`.
type ClusterHealthBackend interface {
	CheckClusterHealth(ctx context.Context) (aliveBEs int, feHTTPOK bool, err error)
}

// DBStatsBackend is an optional extension of DorisBackend for exporting sql.DB pool statistics
// to `/metrics`.
type DBStatsBackend interface {
	DBStats() (sql.DBStats, bool)
}

func sqlRowValToInt64R66(v any) (int64, bool) {
	switch tv := v.(type) {
	case nil:
		return 0, false
	case int:
		return int64(tv), true
	case int64:
		return tv, true
	case uint64:
		if tv <= math.MaxInt64 {
			return int64(tv), true
		}
		return 0, false
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return int64(tv), true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return int64(f), true
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return iv, true
		}
		if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return int64(fv), true
		}
	case []byte:
		return sqlRowValToInt64R66(string(tv))
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return 0, false
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return int64(fv), true
		}
	}
	return 0, false
}

func sqlRowValToFloat64R66(v any) (float64, bool) {
	if fv, ok := toFloat64(v); ok {
		return fv, true
	}
	switch tv := v.(type) {
	case float32:
		f := float64(tv)
		if !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case uint64:
		return float64(tv), true
	case []byte:
		return sqlRowValToFloat64R66(string(tv))
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return 0, false
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, true
		}
	}
	return 0, false
}

// populateCorpusBM25StatsIfNeededR66 collects BM25 field/term requirements and executes ONE
// lightweight batched SQL query per table on non-MemoryBackend backends implementing SQLRowsBackend.
// On *MemoryBackend, opts.CorpusBM25Stats remains nil so prepareScoreEvaluatorR63Mem runs unchanged.
func (s *Server) populateCorpusBM25StatsIfNeededR66(
	ctx context.Context,
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
	opts *transpiler.TranspilerOptions,
) {
	s.populateCorpusBM25StatsWithCacheR67(ctx, idxSchema, req, opts)
}

// AliasMetadata stores optional Elasticsearch alias filter, write-index flag, hidden flag, and routing metadata.
type AliasMetadata struct {
	Filter        *esast.Query   `json:"filter,omitempty"`
	RawFilter     map[string]any `json:"raw_filter,omitempty"`
	IsWriteIndex  *bool          `json:"is_write_index,omitempty"`
	IsHidden      *bool          `json:"is_hidden,omitempty"`
	Routing       string         `json:"routing,omitempty"`
	IndexRouting  string         `json:"index_routing,omitempty"`
	SearchRouting string         `json:"search_routing,omitempty"`
}

func (m AliasMetadata) isEmpty() bool {
	return m.Filter == nil && len(m.RawFilter) == 0 && m.IsWriteIndex == nil && m.IsHidden == nil && m.Routing == "" && m.IndexRouting == "" && m.SearchRouting == ""
}

func (m AliasMetadata) toMap() map[string]any {
	out := map[string]any{}
	if len(m.RawFilter) > 0 {
		out["filter"] = m.RawFilter
	} else if m.Filter != nil {
		out["filter"] = m.Filter
	}
	if m.IsWriteIndex != nil {
		out["is_write_index"] = *m.IsWriteIndex
	}
	if m.IsHidden != nil {
		out["is_hidden"] = *m.IsHidden
	}
	idxRt := m.IndexRouting
	if idxRt == "" && m.Routing != "" {
		idxRt = m.Routing
	}
	srchRt := m.SearchRouting
	if srchRt == "" && m.Routing != "" {
		srchRt = m.Routing
	}
	if idxRt != "" {
		out["index_routing"] = idxRt
	}
	if srchRt != "" {
		out["search_routing"] = srchRt
	}
	return out
}

// Server implements the Elasticsearch / OpenSearch HTTP REST API adapter backed by Apache Doris.
type Server struct {
	dorisDB              string
	backend              DorisBackend
	transpileOpts        transpiler.TranspilerOptions
	maxBodyBytes         int64
	slowTracker          *SlowQueryTracker
	shadowVerifier       *ShadowVerifier
	coalescer            *StreamLoadCoalescer
	queryCache           *QueryResultCache
	shardReqCacheOnce    sync.Once
	shardReqCache        *shardRequestCacheStoreR63
	totalHTTPRequests    int64
	autoPromoteThreshold int64
	lastSeqVersion       int64

	authMu        sync.RWMutex
	basicAuthUser string
	basicAuthPass string
	apiKey        string

	staticRepoMu          sync.RWMutex
	staticPathRepos       []string
	staticAllowedRepoURLs []string
	lazyRolloverMu        sync.Mutex

	telemetryMu           sync.Mutex
	analyticsUsage        *analyticsUsageTrackerR65
	healthUsage           *healthAPIUsageR65
	licenseTrialActivated atomic.Bool
	esqlTelemetry         *esqlServerTelemetryR64
	enrichExecSearches    atomic.Int64

	mu                            sync.RWMutex
	indices                       map[string]*schema.IndexSchema
	tableKeyModels                map[string]string                   // dorisTable -> TableKeyModel ("", "unique", "duplicate")
	aliases                       map[string][]string                 // aliasName -> ordered target indexNames
	aliasMeta                     map[string]map[string]AliasMetadata // aliasName -> indexName -> metadata
	docRouting                    map[string]map[string]string        // indexName -> docID -> routing
	docVersions                   map[string]map[string]int64         // indexName -> docID -> last known version (including tombstones)
	indexDefaultPipelines         map[string]string                   // indexName -> default ingest pipeline ID
	indexFinalPipelines           map[string]string                   // indexName -> final ingest pipeline ID
	templates                     map[string]esast.IndexTemplateRequest
	componentTemplates            map[string]map[string]any
	pipelines                     map[string]map[string]any
	enrichPolicies                map[string]map[string]any
	ilmPolicies                   map[string]map[string]any
	dataStreams                   map[string]map[string]any
	scripts                       map[string]map[string]any
	snapshotRepos                 map[string]map[string]any
	snapshots                     map[string]map[string]map[string]any
	closedIndices                 map[string]bool
	clusterPersistentSettings     map[string]any
	clusterTransientSettings      map[string]any
	indexCustomSettings           map[string]map[string]any
	templateVersions              map[string]int
	ilmMode                       string
	slmPolicies                   map[string]map[string]any
	slmMode                       string
	slmStats                      map[string]int64
	watches                       map[string]map[string]any
	watcherState                  string
	transforms                    map[string]map[string]any
	danglingIndices               map[string]map[string]any
	autoscalingPolicies           map[string]map[string]any
	synonymSets                   map[string][]map[string]any
	queryRulesets                 map[string][]map[string]any
	votingExclusions              []map[string]any
	nodeShutdowns                 map[string]map[string]any
	rollupJobs                    map[string]map[string]any
	ccrAutoFollow                 map[string]map[string]any
	ccrFollowers                  map[string]map[string]any
	securityUsers                 map[string]map[string]any
	securityRoles                 map[string]map[string]any
	securityPrivileges            map[string]map[string]map[string]any
	securityAPIKeys               map[string]map[string]any
	securityServiceTokens         map[string]map[string]any
	searchPipelines               map[string]map[string]any
	ismPolicies                   map[string]map[string]any
	ismManagedIndices             map[string]map[string]any
	logstashPipelines             map[string]map[string]any
	inferenceEndpoints            map[string]map[string]any
	connectors                    map[string]map[string]any
	connectorSyncJobs             map[string]map[string]any
	searchApplications            map[string]map[string]any
	analyticsCollections          map[string]map[string]any
	asyncSearches                 map[string]map[string]any
	esqlAsyncQueries              map[string]map[string]any
	watcherSettings               map[string]any
	licenseState                  map[string]any
	sqlAsyncSearches              map[string]map[string]any
	eqlSearches                   map[string]map[string]any
	mlJobs                        map[string]map[string]any
	mlDatafeeds                   map[string]map[string]any
	mlTrainedModels               map[string]map[string]any
	mlCalendars                   map[string]map[string]any
	mlFilters                     map[string]map[string]any
	mlUpgradeMode                 bool
	securityRoleMappings          map[string]map[string]any
	mlDataFrameAnalytics          map[string]map[string]any
	mlModelDeployments            map[string]map[string]any
	mlModelAliases                map[string]string
	securityProfiles              map[string]map[string]any
	securitySettings              map[string]any
	geoipDatabases                map[string]map[string]any
	templateLifecycles            map[string]map[string]any
	remoteClusters                map[string]map[string]any
	slmPolicyStats                map[string]map[string]int64
	fleetSecrets                  map[string]map[string]any
	securitySessions              map[string]map[string]any
	securityTokensInitialized     bool
	migrationSystemFeatures       map[string]bool
	legacyTemplates               map[string]esast.IndexTemplateRequest
	pits                          map[string]*pitContextEntry
	scrollContexts                map[string]*scrollContextEntry
	invalidatedScrollSessions     map[string]bool
	scrollSeq                     int64
	taskReg                       *taskRegistry
	targetESVersion               string
	explicitTargetESVersion       bool
	explicitTargetESVerAtomic     atomic.Bool
	indexNextSeqNo                map[string]int64
	docSeqNos                     map[string]map[string]int64
	docDeleted                    map[string]map[string]bool
	docExtTombstones              map[string]map[string]int64
	unrefreshedDocs               map[string]map[int]map[string]unrefreshedDocState
	indexStats                    map[string]*indexLiveStats
	implicitTimestampSortEligible map[string]bool
	unmergedDeletedSources        map[string][][]byte
	unmergedDeletedBytes          map[string]int64
	unmergedDeletedOrder          []string
	unmergedTotalBytes            int64
	docRoutingOrder               map[string][]string
	docVersionOrder               map[string][]string
	securityEpoch                 atomic.Uint64
	allowTestFixtureAuth          atomic.Bool
	ddlOptsMu                     sync.RWMutex
	ddlOpts                       schema.DorisDDLOptions
	bm25Mu                        sync.RWMutex
	bm25Mode                      string
	bm25MaxRows                   int64
	bm25Cache                     *bm25CorpusCacheR67
	catalogSyncer                 *CatalogSyncer
	metrics                       *ProxyMetricsR67
	readyzCache                   *readyzCacheR67
	loggerMu                      sync.RWMutex
	logger                        *slog.Logger
	asyncTaskSem                  chan struct{}
	autoPromoteWg                 sync.WaitGroup
	autoPromoteMu                 sync.Mutex
	autoPromoteActive             map[string]bool
	autoPromoteClosed             bool
	shutdownCtx                   context.Context
	shutdownCancel                context.CancelFunc
	internalClusterState          *internalClusterStateR67
	esDistributionMu              sync.RWMutex
	esDistribution                string
	streamLoadMetricsWired        bool
	seqStateMu                    sync.Mutex
	dirtyIndexSeqs                map[string]int64
	lastFlushedSeqs               map[string]int64
	seqFlushInterval              time.Duration
	seqFlushConfigured            bool
	seqFlushRunning               bool
	seqFlushClosed                bool
	seqFlushStopCh                chan struct{}
	seqFlushDoneCh                chan struct{}
	annModeOverride               string
	annPushdownOverride           *bool
	cosineANNPushdownOverride     *bool
}

func NewServer(dorisDB string, backend DorisBackend, opts transpiler.TranspilerOptions) *Server {
	if dorisDB == "" {
		dorisDB = "es_compat"
	}
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())
	s := &Server{
		dorisDB:                       dorisDB,
		backend:                       backend,
		shutdownCtx:                   shutdownCtx,
		shutdownCancel:                shutdownCancel,
		transpileOpts:                 opts,
		maxBodyBytes:                  DefaultMaxRequestBodyBytes,
		slowTracker:                   newSlowQueryTracker(),
		shadowVerifier:                newShadowVerifier(""),
		queryCache:                    newQueryResultCache(),
		shardReqCache:                 newShardRequestCacheStoreR63(),
		analyticsUsage:                &analyticsUsageTrackerR65{},
		healthUsage:                   newHealthAPIUsageR65(),
		esqlTelemetry:                 newESQLServerTelemetryR64(),
		indices:                       make(map[string]*schema.IndexSchema),
		tableKeyModels:                make(map[string]string),
		aliases:                       make(map[string][]string),
		aliasMeta:                     make(map[string]map[string]AliasMetadata),
		docRouting:                    make(map[string]map[string]string),
		docVersions:                   make(map[string]map[string]int64),
		docRoutingOrder:               make(map[string][]string),
		docVersionOrder:               make(map[string][]string),
		indexDefaultPipelines:         make(map[string]string),
		indexFinalPipelines:           make(map[string]string),
		templates:                     make(map[string]esast.IndexTemplateRequest),
		componentTemplates:            make(map[string]map[string]any),
		pipelines:                     make(map[string]map[string]any),
		enrichPolicies:                make(map[string]map[string]any),
		ilmPolicies:                   make(map[string]map[string]any),
		dataStreams:                   make(map[string]map[string]any),
		scripts:                       make(map[string]map[string]any),
		snapshotRepos:                 make(map[string]map[string]any),
		snapshots:                     make(map[string]map[string]map[string]any),
		closedIndices:                 make(map[string]bool),
		clusterPersistentSettings:     make(map[string]any),
		clusterTransientSettings:      make(map[string]any),
		indexCustomSettings:           make(map[string]map[string]any),
		templateVersions:              make(map[string]int),
		ilmMode:                       "RUNNING",
		slmPolicies:                   make(map[string]map[string]any),
		slmMode:                       "RUNNING",
		slmStats:                      make(map[string]int64),
		watches:                       make(map[string]map[string]any),
		watcherState:                  "started",
		transforms:                    make(map[string]map[string]any),
		danglingIndices:               make(map[string]map[string]any),
		autoscalingPolicies:           make(map[string]map[string]any),
		synonymSets:                   make(map[string][]map[string]any),
		queryRulesets:                 make(map[string][]map[string]any),
		nodeShutdowns:                 make(map[string]map[string]any),
		rollupJobs:                    make(map[string]map[string]any),
		ccrAutoFollow:                 make(map[string]map[string]any),
		ccrFollowers:                  make(map[string]map[string]any),
		securityUsers:                 make(map[string]map[string]any),
		securityRoles:                 make(map[string]map[string]any),
		securityPrivileges:            make(map[string]map[string]map[string]any),
		securityAPIKeys:               make(map[string]map[string]any),
		securityServiceTokens:         make(map[string]map[string]any),
		logstashPipelines:             make(map[string]map[string]any),
		inferenceEndpoints:            make(map[string]map[string]any),
		connectors:                    make(map[string]map[string]any),
		searchPipelines:               make(map[string]map[string]any),
		ismPolicies:                   make(map[string]map[string]any),
		ismManagedIndices:             make(map[string]map[string]any),
		connectorSyncJobs:             make(map[string]map[string]any),
		searchApplications:            make(map[string]map[string]any),
		analyticsCollections:          make(map[string]map[string]any),
		asyncSearches:                 make(map[string]map[string]any),
		esqlAsyncQueries:              make(map[string]map[string]any),
		watcherSettings:               make(map[string]any),
		licenseState:                  make(map[string]any),
		sqlAsyncSearches:              make(map[string]map[string]any),
		eqlSearches:                   make(map[string]map[string]any),
		mlJobs:                        make(map[string]map[string]any),
		mlDatafeeds:                   make(map[string]map[string]any),
		mlTrainedModels:               make(map[string]map[string]any),
		mlCalendars:                   make(map[string]map[string]any),
		mlFilters:                     make(map[string]map[string]any),
		securityRoleMappings:          make(map[string]map[string]any),
		mlDataFrameAnalytics:          make(map[string]map[string]any),
		mlModelDeployments:            make(map[string]map[string]any),
		mlModelAliases:                make(map[string]string),
		securityProfiles:              make(map[string]map[string]any),
		securitySettings:              make(map[string]any),
		geoipDatabases:                make(map[string]map[string]any),
		templateLifecycles:            make(map[string]map[string]any),
		remoteClusters:                make(map[string]map[string]any),
		slmPolicyStats:                make(map[string]map[string]int64),
		fleetSecrets:                  make(map[string]map[string]any),
		securitySessions:              make(map[string]map[string]any),
		migrationSystemFeatures:       make(map[string]bool),
		legacyTemplates:               make(map[string]esast.IndexTemplateRequest),
		pits:                          make(map[string]*pitContextEntry),
		scrollContexts:                make(map[string]*scrollContextEntry),
		invalidatedScrollSessions:     make(map[string]bool),
		taskReg:                       newTaskRegistry(),
		targetESVersion:               "7.10.2",
		indexNextSeqNo:                make(map[string]int64),
		docSeqNos:                     make(map[string]map[string]int64),
		docDeleted:                    make(map[string]map[string]bool),
		docExtTombstones:              make(map[string]map[string]int64),
		unrefreshedDocs:               make(map[string]map[int]map[string]unrefreshedDocState),
		indexStats:                    make(map[string]*indexLiveStats),
		implicitTimestampSortEligible: make(map[string]bool),
		unmergedDeletedSources:        make(map[string][][]byte),
		unmergedDeletedBytes:          make(map[string]int64),
		bm25Mode:                      BM25ModeAuto,
		bm25MaxRows:                   defaultBM25MaxRowsR67,
		bm25Cache:                     newBM25CorpusCacheR67(),
		metrics:                       newProxyMetricsR67(),
		readyzCache:                   newReadyzCacheR67(),
		asyncTaskSem:                  make(chan struct{}, 16),
		internalClusterState:          newInternalClusterStateR67(),
	}
	s.catalogSyncer = newCatalogSyncer(s)
	if db, ok := backend.(*DorisSQLBackend); ok && db != nil {
		db.SetSQLMetricsRecorder(func(_ string, dur time.Duration, err error) {
			s.RecordSQLMetrics(dur, err)
		})
		s.streamLoadMetricsWired = db.SetStreamLoadMetricsRecorder(s.RecordStreamLoadMetrics)
		s.seqFlushInterval = defaultSeqStateFlushIntervalR69
	}
	s.coalescer = newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		slStart := time.Now()
		tableKeyModel := s.tableKeyModelForTableR68(table)
		var err error
		if slOpt, ok := s.backend.(interface {
			StreamLoadWithOptions(ctx context.Context, table string, ndjson []byte, syncRefresh bool, opts StreamLoadOptions) error
		}); ok {
			err = slOpt.StreamLoadWithOptions(ctx, table, ndjson, syncRefresh, StreamLoadOptions{TableKeyModel: tableKeyModel})
		} else {
			err = s.backend.StreamLoad(ctx, table, ndjson, syncRefresh)
		}
		if !s.streamLoadMetricsWired {
			s.RecordStreamLoadMetrics(time.Since(slStart), int64(len(ndjson)), 0, err)
		}
		s.invalidateQueryCacheForTableR72(table)
		s.invalidateBM25ForTableR67(s.dorisDB, table)
		return err
	})
	return s
}

// SecurityEpoch returns the monotonic security mutation generation counter.
func (s *Server) SecurityEpoch() uint64 {
	if s == nil {
		return 0
	}
	return s.securityEpoch.Load()
}

func (s *Server) bumpSecurityEpoch() uint64 {
	if s == nil {
		return 0
	}
	ep := s.securityEpoch.Add(1)
	if s.queryCache != nil {
		s.queryCache.InvalidateAll()
	}
	s.invalidateShardRequestCacheR63()
	return ep
}

// SetAllowTestFixtureAuth enables or disables acceptance of the upstream YAML fixture
// `test_admin:x-pack-test-password` credential when static proxy auth is not configured.
func (s *Server) SetAllowTestFixtureAuth(allow bool) {
	if s == nil {
		return
	}
	s.allowTestFixtureAuth.Store(allow)
	s.bumpSecurityEpoch()
}

// AllowTestFixtureAuth reports whether the upstream YAML test fixture credential is enabled.
func (s *Server) AllowTestFixtureAuth() bool {
	if s == nil {
		return false
	}
	return s.allowTestFixtureAuth.Load()
}

// SetTranspilerANNOptionsR69 updates vector ANN transpiler options safely from background probes.
func (s *Server) SetTranspilerANNOptionsR69(mode string, allowPushdown, allowCosine bool) {
	if s == nil {
		return
	}
	ap := allowPushdown
	ac := allowCosine
	s.ddlOptsMu.Lock()
	s.annModeOverride = strings.TrimSpace(mode)
	s.annPushdownOverride = &ap
	s.cosineANNPushdownOverride = &ac
	s.ddlOptsMu.Unlock()
}

// SetDorisDDLOptions configures Doris DDL generation options (replication, cloud mode, buckets, key model, ANN mode).
func (s *Server) SetDorisDDLOptions(opts schema.DorisDDLOptions) {
	if s == nil {
		return
	}
	s.ddlOptsMu.Lock()
	s.ddlOpts = opts
	s.ddlOptsMu.Unlock()
	if db, ok := s.backend.(*DorisSQLBackend); ok && db != nil {
		db.SetDDLOptions(opts)
	}
}

// DorisDDLOptions returns the configured Doris DDL generation options.
func (s *Server) DorisDDLOptions() schema.DorisDDLOptions {
	if s == nil {
		return schema.DorisDDLOptions{}
	}
	s.ddlOptsMu.RLock()
	opts := s.ddlOpts
	s.ddlOptsMu.RUnlock()
	return opts
}

// SetESDistribution configures the root wire distribution identity ("elasticsearch" or "opensearch").
func (s *Server) SetESDistribution(dist string) {
	if s == nil {
		return
	}
	norm := strings.ToLower(strings.TrimSpace(dist))
	if norm != "opensearch" {
		norm = "elasticsearch"
	}
	s.esDistributionMu.Lock()
	s.esDistribution = norm
	s.esDistributionMu.Unlock()
}

// ESDistribution returns the configured root wire distribution identity ("elasticsearch" or "opensearch").
func (s *Server) ESDistribution() string {
	if s == nil {
		return "elasticsearch"
	}
	s.esDistributionMu.RLock()
	dist := s.esDistribution
	s.esDistributionMu.RUnlock()
	if dist == "" {
		return "elasticsearch"
	}
	return dist
}

func (s *Server) applyDorisDDLOptionsToSchema(sch *schema.IndexSchema) {
	if s == nil || sch == nil || sch.LayoutFinalized {
		return
	}
	opts := s.DorisDDLOptions()
	if strings.TrimSpace(sch.TableKeyModel) == "" && strings.TrimSpace(opts.TableKeyModel) != "" {
		sch.TableKeyModel = strings.TrimSpace(opts.TableKeyModel)
	}
	if opts.ANNEnabled() {
		sch.VectorANNActive = true
		sch.VectorNormalizeCosine = true
	}
	if strings.TrimSpace(sch.VectorANNMode) == "" && strings.TrimSpace(opts.VectorANNMode) != "" {
		sch.VectorANNMode = strings.TrimSpace(opts.VectorANNMode)
	}
	if sch.VectorANNNList <= 0 && opts.VectorANNNList > 0 {
		sch.VectorANNNList = opts.VectorANNNList
	}
	if opts.AllowUniqueKeyANN {
		sch.AllowUniqueKeyANN = true
	}
	if strings.TrimSpace(sch.AutoPartitionInterval) == "" && strings.TrimSpace(opts.AutoPartitionInterval) != "" {
		sch.AutoPartitionInterval = strings.TrimSpace(opts.AutoPartitionInterval)
	}
	if strings.TrimSpace(sch.AutoPartitionColumn) == "" && strings.TrimSpace(opts.AutoPartitionColumn) != "" {
		sch.AutoPartitionColumn = strings.TrimSpace(opts.AutoPartitionColumn)
	}
}

func needsPhysicalDeleteBeforeOverwriteR70(sch *schema.IndexSchema) bool {
	if sch == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(sch.TableKeyModel), "duplicate") || sch.HasAutoPartition()
}

func (s *Server) tableKeyModelForTableR68(table string) string {
	if s == nil {
		return ""
	}
	if table != "" {
		s.mu.RLock()
		if km, ok := s.tableKeyModels[table]; ok {
			s.mu.RUnlock()
			if km != "" {
				return km
			}
			return strings.TrimSpace(s.DorisDDLOptions().TableKeyModel)
		}
		for _, sc := range s.indices {
			if sc != nil && sc.DorisTable == table && strings.TrimSpace(sc.TableKeyModel) != "" {
				km := strings.TrimSpace(sc.TableKeyModel)
				s.mu.RUnlock()
				s.mu.Lock()
				if s.tableKeyModels == nil {
					s.tableKeyModels = make(map[string]string)
				}
				s.tableKeyModels[table] = km
				s.mu.Unlock()
				return km
			}
		}
		s.mu.RUnlock()
	}
	return strings.TrimSpace(s.DorisDDLOptions().TableKeyModel)
}

func (s *Server) waitAsyncTasksDrainR68(ctx context.Context) {
	if s == nil || s.asyncTaskSem == nil {
		return
	}
	total := cap(s.asyncTaskSem)
	acquired := 0
	for acquired < total {
		select {
		case s.asyncTaskSem <- struct{}{}:
			acquired++
		case <-ctx.Done():
			for i := 0; i < acquired; i++ {
				<-s.asyncTaskSem
			}
			return
		}
	}
	for i := 0; i < acquired; i++ {
		<-s.asyncTaskSem
	}
}

// SetAuth configures optional inbound HTTP Basic Auth (`basicUser` / `basicPass`) and/or
// Elasticsearch `ApiKey` / `Bearer` token authentication.
func (s *Server) SetAuth(basicUser, basicPass, apiKey string) {
	s.authMu.Lock()
	s.basicAuthUser = strings.TrimSpace(basicUser)
	s.basicAuthPass = basicPass
	s.apiKey = strings.TrimSpace(apiKey)
	s.authMu.Unlock()
	s.bumpSecurityEpoch()
}

func splitStaticRepoSettingListR66(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		for _, part := range strings.Split(raw, ",") {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			if _, dup := seen[trimmed]; dup {
				continue
			}
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

// SetStaticPathRepo configures the node-static `path.repo` root directories
// (`--path-repo` / `DORIS_ES_PATH_REPO`) on `s`.
func (s *Server) SetStaticPathRepo(roots []string) {
	if s == nil {
		return
	}
	normalized := splitStaticRepoSettingListR66(roots)
	s.staticRepoMu.Lock()
	s.staticPathRepos = normalized
	s.staticRepoMu.Unlock()
}

// SetStaticRepositoriesURLAllowedURLs configures the node-static `repositories.url.allowed_urls`
// patterns (`--repositories-url-allowed-urls` / `DORIS_ES_REPOSITORIES_URL_ALLOWED_URLS`) on `s`.
func (s *Server) SetStaticRepositoriesURLAllowedURLs(patterns []string) {
	if s == nil {
		return
	}
	normalized := splitStaticRepoSettingListR66(patterns)
	s.staticRepoMu.Lock()
	s.staticAllowedRepoURLs = normalized
	s.staticRepoMu.Unlock()
}

func (s *Server) getStaticPathReposResolvedR66() []string {
	if s == nil {
		return nil
	}
	s.staticRepoMu.RLock()
	rawRoots := append([]string(nil), s.staticPathRepos...)
	s.staticRepoMu.RUnlock()
	if len(rawRoots) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(rawRoots))
	out := make([]string, 0, len(rawRoots))
	for _, r := range rawRoots {
		resolved, err := resolveSymlinkBestEffortR65(r)
		if err != nil || resolved == "" {
			continue
		}
		if _, dup := seen[resolved]; dup {
			continue
		}
		seen[resolved] = struct{}{}
		out = append(out, resolved)
	}
	return out
}

func (s *Server) getStaticAllowedRepoURLsR66() []string {
	if s == nil {
		return nil
	}
	s.staticRepoMu.RLock()
	defer s.staticRepoMu.RUnlock()
	if len(s.staticAllowedRepoURLs) == 0 {
		return nil
	}
	return append([]string(nil), s.staticAllowedRepoURLs...)
}

func (s *Server) getStaticRepoDefaultsR66() (pathRepos []string, allowedURLs []string) {
	if s == nil {
		return []string{}, []string{}
	}
	s.staticRepoMu.RLock()
	defer s.staticRepoMu.RUnlock()
	if len(s.staticPathRepos) > 0 {
		pathRepos = append([]string(nil), s.staticPathRepos...)
	} else {
		pathRepos = []string{}
	}
	if len(s.staticAllowedRepoURLs) > 0 {
		allowedURLs = append([]string(nil), s.staticAllowedRepoURLs...)
	} else {
		allowedURLs = []string{}
	}
	return pathRepos, allowedURLs
}

// Close marks `/readyz` draining, stops background sync, flushes buffered state, and waits for in-flight tasks prior to shutdown.
func (s *Server) Close(ctx context.Context) error {
	s.MarkReadyzDraining()
	s.autoPromoteMu.Lock()
	s.autoPromoteClosed = true
	s.autoPromoteMu.Unlock()
	if s.catalogSyncer != nil {
		s.catalogSyncer.Stop()
	}
	drainCtx := ctx
	if drainCtx == nil {
		drainCtx = context.Background()
	}
	if _, hasDeadline := drainCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		drainCtx, cancel = context.WithTimeout(drainCtx, 2*time.Second)
		defer cancel()
	}
	asyncBudget := time.Second
	if dl, okDL := drainCtx.Deadline(); okDL {
		if rem := time.Until(dl); rem > 0 {
			asyncBudget = rem / 2
			if asyncBudget < 100*time.Millisecond && rem >= 100*time.Millisecond {
				asyncBudget = 100 * time.Millisecond
			}
		} else {
			asyncBudget = 0
		}
	}
	if asyncBudget > 0 {
		asyncCtx, asyncCancel := context.WithTimeout(drainCtx, asyncBudget)
		s.waitAsyncTasksDrainR68(asyncCtx)
		autoPromoteDone := make(chan struct{})
		go func() {
			s.autoPromoteWg.Wait()
			close(autoPromoteDone)
		}()
		select {
		case <-autoPromoteDone:
		case <-asyncCtx.Done():
		}
		asyncCancel()
	}
	if s.shutdownCancel != nil {
		s.shutdownCancel()
	}
	if reg := s.getTaskRegistry(); reg != nil {
		reg.cancelAllActiveR75()
	}
	flushCtx := drainCtx
	if flushCtx.Err() != nil {
		var fCancel context.CancelFunc
		flushCtx, fCancel = context.WithTimeout(context.Background(), 3*time.Second)
		defer fCancel()
	}
	err := s.coalescer.Close(flushCtx)
	s.stopSeqStateFlusher()
	s.seqStateMu.Lock()
	pendingSeqs := s.dirtyIndexSeqs
	s.dirtyIndexSeqs = nil
	flushedSnap := make(map[string]int64, len(s.lastFlushedSeqs))
	for k, v := range s.lastFlushedSeqs {
		flushedSnap[k] = v
	}
	s.seqStateMu.Unlock()
	s.mu.RLock()
	for idxName, seq := range s.indexNextSeqNo {
		if seq > 0 && seq > flushedSnap[idxName] && seq > pendingSeqs[idxName] {
			if pendingSeqs == nil {
				pendingSeqs = make(map[string]int64)
			}
			pendingSeqs[idxName] = seq
		}
	}
	s.mu.RUnlock()
	if len(pendingSeqs) > 0 {
		if flushCtx.Err() != nil {
			var seqCancel context.CancelFunc
			flushCtx, seqCancel = context.WithTimeout(context.Background(), 3*time.Second)
			defer seqCancel()
		}
		const maxSeqFlushConcurrency = 8
		sem := make(chan struct{}, maxSeqFlushConcurrency)
		var seqWG sync.WaitGroup
	seqLoop:
		for idxName, seq := range pendingSeqs {
			if seq <= 0 {
				continue
			}
			select {
			case sem <- struct{}{}:
			case <-flushCtx.Done():
				break seqLoop
			}
			seqWG.Add(1)
			go func(name string, nextSeq int64) {
				defer func() {
					<-sem
					seqWG.Done()
				}()
				s.writeIndexSeqStateImmediate(flushCtx, name, nextSeq)
			}(idxName, seq)
		}
		seqWG.Wait()
	}
	s.staticRepoMu.Lock()
	s.staticPathRepos = nil
	s.staticAllowedRepoURLs = nil
	s.staticRepoMu.Unlock()
	s.cleanupGlobalServerRegistriesR62Search()
	s.clearTSDBIndexTombstonesR63("*")
	s.cleanupWave3PolishStateR63()
	s.cleanupShardRequestCacheR63()
	return err
}

// SetBulkCoalesce configures group-commit Stream Load micro-batching across concurrent write requests.
func (s *Server) shouldPrefetchBulkOpExistingDocR69(_ context.Context, _ string, action string, autoID, hasOCC bool) bool {
	if autoID && (action == "index" || action == "create") && !hasOCC {
		return false
	}
	return true
}

func (s *Server) SetBulkCoalesce(window time.Duration, maxBytes int) {
	s.coalescer.Configure(window, maxBytes)
}

// SetQueryCacheTTL configures the bounded search response cache TTL (`<= 0` disables caching).
func (s *Server) SetQueryCacheTTL(ttl time.Duration, maxEntries int) {
	s.queryCache.Configure(ttl, maxEntries)
}

// SetMaxRequestBodyBytes configures the maximum HTTP request body size in bytes (`<= 0` uses DefaultMaxRequestBodyBytes).
func (s *Server) SetMaxRequestBodyBytes(maxBytes int64) {
	atomic.StoreInt64(&s.maxBodyBytes, maxBytes)
}

func (s *Server) streamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return s.streamLoadWithDocIDs(ctx, table, ndjson, nil, syncRefresh)
}

func (s *Server) invalidateQueryCacheForTableR72(table string) {
	if s == nil {
		return
	}
	if table == "" {
		if s.queryCache != nil {
			s.queryCache.InvalidateAll()
		}
		s.invalidateShardRequestCacheR63()
		return
	}
	s.mu.RLock()
	var matched []string
	for idxName, sc := range s.indices {
		if sc != nil && sc.DorisTable == table {
			matched = append(matched, idxName)
		}
	}
	s.mu.RUnlock()
	if len(matched) == 0 {
		matched = []string{table}
	}
	if s.queryCache != nil {
		s.queryCache.InvalidateIndices(matched...)
	}
	s.clearShardRequestCacheEntriesR63(matched)
}

func (s *Server) SetCoalescerFlushTimeout(timeout time.Duration) {
	if s == nil || s.coalescer == nil || timeout <= 0 {
		return
	}
	s.coalescer.SetFlushTimeout(timeout)
}

func (s *Server) streamLoadWithDocIDs(ctx context.Context, table string, ndjson []byte, docIDs []string, syncRefresh bool) error {
	coalesced := s.coalescer != nil && s.coalescer.Enabled()
	err := s.coalescer.SubmitWithDocIDs(ctx, table, ndjson, docIDs, syncRefresh)
	if !coalesced && err == nil {
		// Synchronous loadFn already invalidated queryCache & BM25 caches inside SubmitWithDocIDs.
		return nil
	}
	s.invalidateQueryCacheForTableR72(table)
	s.invalidateBM25ForTableR67(s.dorisDB, table)
	return err
}

func (s *Server) allocVersion(minFloor int64) int64 {
	for {
		cur := atomic.LoadInt64(&s.lastSeqVersion)
		next := time.Now().UnixMicro()
		if cur+1 > next {
			next = cur + 1
		}
		if minFloor > next {
			next = minFloor
		}
		if atomic.CompareAndSwapInt64(&s.lastSeqVersion, cur, next) {
			return next
		}
	}
}

const maxGlobalDocMetaEntriesR67 = 200000

func compactStringOrderSliceR71(ord []string) []string {
	if len(ord) > 64 && cap(ord) > len(ord)*2 {
		compacted := make([]string, len(ord))
		copy(compacted, ord)
		return compacted
	}
	return ord
}

func (s *Server) setDocRouting(indexName, docID, routing string) {
	if indexName == "" || docID == "" {
		return
	}
	s.mu.Lock()
	s.setDocRoutingLockedR71(indexName, docID, routing)
	s.mu.Unlock()
}

func (s *Server) setDocRoutingLockedR71(indexName, docID, routing string) {
	if s.docRouting == nil {
		s.docRouting = make(map[string]map[string]string)
	}
	if s.docRoutingOrder == nil {
		s.docRoutingOrder = make(map[string][]string)
	}
	if routing == "" {
		if m, ok := s.docRouting[indexName]; ok {
			delete(m, docID)
		}
		return
	}
	if s.docRouting[indexName] == nil {
		s.docRouting[indexName] = make(map[string]string)
	}
	if _, exists := s.docRouting[indexName][docID]; !exists {
		ord := append(s.docRoutingOrder[indexName], docID)
		for len(s.docRouting[indexName]) >= maxDocMetaPerIndexR62Admin && len(ord) > 0 {
			evictID := ord[0]
			ord[0] = ""
			ord = ord[1:]
			delete(s.docRouting[indexName], evictID)
		}
		s.docRoutingOrder[indexName] = compactStringOrderSliceR71(ord)
		totalRouting := 0
		for _, m := range s.docRouting {
			totalRouting += len(m)
		}
		if totalRouting >= maxGlobalDocMetaEntriesR67 {
			for idxK, m := range s.docRouting {
				if idxK != indexName && len(m) > 0 {
					delete(s.docRouting, idxK)
					delete(s.docRoutingOrder, idxK)
					break
				}
			}
		}
	}
	s.docRouting[indexName][docID] = routing
}

func (s *Server) getDocRouting(indexName, docID string) string {
	if indexName == "" || docID == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.docRouting == nil {
		return ""
	}
	if m, ok := s.docRouting[indexName]; ok {
		return m[docID]
	}
	return ""
}

func (s *Server) setDocVersion(indexName, docID string, ver int64) {
	if indexName == "" || docID == "" || ver <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.docVersions == nil {
		s.docVersions = make(map[string]map[string]int64)
	}
	if s.docVersionOrder == nil {
		s.docVersionOrder = make(map[string][]string)
	}
	if s.docVersions[indexName] == nil {
		s.docVersions[indexName] = make(map[string]int64)
	}
	if _, exists := s.docVersions[indexName][docID]; !exists {
		ord := append(s.docVersionOrder[indexName], docID)
		for len(s.docVersions[indexName]) >= maxDocMetaPerIndexR62Admin && len(ord) > 0 {
			evictID := ord[0]
			ord[0] = ""
			ord = ord[1:]
			delete(s.docVersions[indexName], evictID)
		}
		s.docVersionOrder[indexName] = compactStringOrderSliceR71(ord)
		totalVersions := 0
		for _, m := range s.docVersions {
			totalVersions += len(m)
		}
		if totalVersions >= maxGlobalDocMetaEntriesR67 {
			for idxK, m := range s.docVersions {
				if idxK != indexName && len(m) > 0 {
					delete(s.docVersions, idxK)
					delete(s.docVersionOrder, idxK)
					break
				}
			}
		}
	}
	s.docVersions[indexName][docID] = ver
}

func (s *Server) getDocVersion(indexName, docID string) int64 {
	if indexName == "" || docID == "" {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.docVersions == nil {
		return 0
	}
	if m, ok := s.docVersions[indexName]; ok {
		return m[docID]
	}
	return 0
}

func (s *Server) resolveEffectiveWriteRouting(rawIndex, targetIndex, reqRouting, pipeRouting string) string {
	if pipeRouting != "" {
		return pipeRouting
	}
	if reqRouting != "" {
		return reqRouting
	}
	if rawIndex != "" && targetIndex != "" {
		s.mu.RLock()
		meta := s.aliasMeta[rawIndex][targetIndex]
		s.mu.RUnlock()
		if meta.IndexRouting != "" {
			return meta.IndexRouting
		}
		if meta.Routing != "" {
			return meta.Routing
		}
	}
	return ""
}

func (s *Server) resolveEffectiveReadRouting(rawIndex, targetIndex, reqRouting string) string {
	if reqRouting != "" {
		return reqRouting
	}
	if rawIndex != "" && targetIndex != "" {
		s.mu.RLock()
		meta := s.aliasMeta[rawIndex][targetIndex]
		s.mu.RUnlock()
		if meta.SearchRouting != "" {
			return meta.SearchRouting
		}
		if meta.Routing != "" {
			return meta.Routing
		}
	}
	return ""
}

func (s *Server) docMatchesRequestRouting(indexName, docID, reqRouting string) bool {
	reqRouting = strings.TrimSpace(reqRouting)
	if reqRouting == "" && s.isTimeSeriesIndexR63(indexName) {
		return true
	}
	numShards, _, routingShards := s.getIndexShardAndReplicaCounts(indexName)
	if numShards > 1 {
		docShard := s.shardForDocRoutingRound60(indexName, docID, s.getDocRouting(indexName, docID))
		if reqRouting == "" {
			return esMurmur3Shard(docID, numShards, routingShards) == docShard
		}
		for _, part := range strings.Split(reqRouting, ",") {
			p := strings.TrimSpace(part)
			if p != "" && esMurmur3Shard(p, numShards, routingShards) == docShard {
				return true
			}
		}
		return false
	}
	if reqRouting == "" {
		return true
	}
	storedRouting := s.getDocRouting(indexName, docID)
	if storedRouting == "" {
		return true
	}
	for _, part := range strings.Split(reqRouting, ",") {
		if strings.TrimSpace(part) == storedRouting {
			return true
		}
	}
	return false
}

func (s *Server) isRoutingRequired(idxSchema *schema.IndexSchema) bool {
	return idxSchema != nil && idxSchema.RawMapping != nil && idxSchema.RawMapping.Routing != nil && idxSchema.RawMapping.Routing.Required
}

// BootstrapCatalog creates `_es_catalog` if supported by the backend and rehydrates
// all persisted index mappings, aliases, and templates into memory.
func (s *Server) BootstrapCatalog(ctx context.Context) error {
	cb, ok := s.backend.(CatalogBackend)
	if !ok {
		return nil
	}
	if err := cb.InitCatalog(ctx, s.dorisDB); err != nil {
		return err
	}
	return s.syncCatalogFromBackend(ctx)
}

func (s *Server) syncCatalogFromBackend(ctx context.Context) error {
	if s == nil || s.catalogSyncer == nil {
		return nil
	}
	return s.catalogSyncer.Sync(ctx)
}

func (s *Server) persistDataStream(ctx context.Context, name string, ds map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "data_stream", name, ds)
}

func (s *Server) deleteDataStreamCatalog(ctx context.Context, name string) {
	s.deleteCatalogEntity(ctx, "data_stream", name)
}

func (s *Server) persistILMPolicy(ctx context.Context, name string, pol map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "ilm_policy", name, pol)
}

func (s *Server) deleteILMPolicyCatalog(ctx context.Context, name string) {
	s.deleteCatalogEntity(ctx, "ilm_policy", name)
}

func (s *Server) persistTemplate(ctx context.Context, name string, tpl esast.IndexTemplateRequest) {
	s.recordCatalogLocalWriteR71("template", name)
	if cb, ok := s.backend.(CatalogBackend); ok {
		if raw, err := marshalTemplatePreservingEmptyMaps(tpl); err == nil {
			s.upsertCatalogEntryCheckedR73(ctx, cb, "template", name, string(raw))
		}
	}
}

func (s *Server) persistComponentTemplate(ctx context.Context, name string, comp map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "component_template", name, comp)
}

func (s *Server) persistIngestPipeline(ctx context.Context, id string, body map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "pipeline", id, body)
}

func (s *Server) deleteIngestPipelineCatalog(ctx context.Context, id string) {
	s.deleteCatalogEntity(ctx, "pipeline", id)
}

func (s *Server) persistEnrichPolicy(ctx context.Context, name string, body map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "enrich_policy", name, body)
}

func (s *Server) deleteEnrichPolicyCatalog(ctx context.Context, name string) {
	s.deleteCatalogEntity(ctx, "enrich_policy", name)
}

func (s *Server) persistIndex(ctx context.Context, indexName string, idxSchema *schema.IndexSchema) {
	if s == nil {
		return
	}
	if idxSchema != nil && idxSchema.DorisTable != "" {
		s.mu.Lock()
		if s.tableKeyModels == nil {
			s.tableKeyModels = make(map[string]string)
		}
		s.tableKeyModels[idxSchema.DorisTable] = strings.TrimSpace(idxSchema.TableKeyModel)
		s.mu.Unlock()
	}
	s.recordCatalogLocalWriteR71("index", indexName)
	if cb, ok := s.backend.(CatalogBackend); ok {
		s.mu.RLock()
		defPipe := s.indexDefaultPipelines[indexName]
		finPipe := s.indexFinalPipelines[indexName]
		var customSettingsCopy map[string]any
		if cs := s.indexCustomSettings[indexName]; len(cs) > 0 {
			customSettingsCopy = deepCloneDocMap(cs)
		}
		isClosed := s.closedIndices[indexName]
		s.mu.RUnlock()

		payloadMap := make(map[string]any)
		if idxSchema != nil && idxSchema.RawMapping != nil {
			if len(idxSchema.RawMapping.Properties) > 0 {
				payloadMap["properties"] = idxSchema.RawMapping.Properties
			}
			if len(idxSchema.RawMapping.Runtime) > 0 {
				payloadMap["runtime"] = idxSchema.RawMapping.Runtime
			}
			if idxSchema.RawMapping.Dynamic != nil {
				payloadMap["dynamic"] = idxSchema.RawMapping.Dynamic
			}
			if idxSchema.RawMapping.Subobjects != nil {
				payloadMap["subobjects"] = idxSchema.RawMapping.Subobjects
			}
			if idxSchema.RawMapping.Routing != nil {
				payloadMap["_routing"] = idxSchema.RawMapping.Routing
			}
			if len(idxSchema.RawMapping.DynamicTemplates) > 0 {
				payloadMap["dynamic_templates"] = idxSchema.RawMapping.DynamicTemplates
			}
			if idxSchema.RawMapping.DateDetection != nil {
				payloadMap["date_detection"] = idxSchema.RawMapping.DateDetection
			}
			if idxSchema.RawMapping.NumericDetection != nil {
				payloadMap["numeric_detection"] = idxSchema.RawMapping.NumericDetection
			}
			if len(idxSchema.RawMapping.DynamicDateFormats) > 0 {
				payloadMap["dynamic_date_formats"] = idxSchema.RawMapping.DynamicDateFormats
			}
			if len(idxSchema.RawMapping.Meta) > 0 {
				payloadMap["_meta"] = idxSchema.RawMapping.Meta
			}
			if len(idxSchema.RawMapping.Source) > 0 {
				payloadMap["_source"] = idxSchema.RawMapping.Source
			}
			if len(idxSchema.RawMapping.Size) > 0 {
				payloadMap["_size"] = idxSchema.RawMapping.Size
			}
			if idxSchema.RawMapping.Enabled != nil {
				payloadMap["enabled"] = idxSchema.RawMapping.Enabled
			}
		}
		if idxSchema != nil {
			if idxSchema.LegacyTypeName != "" {
				payloadMap["_legacy_type_name"] = idxSchema.LegacyTypeName
			}
			payloadMap["_es8_mode"] = idxSchema.ES8Mode
			if len(idxSchema.FieldAddedAtSeqNo) > 0 {
				payloadMap["_field_added_seq_no"] = idxSchema.FieldAddedAtSeqNo
			}
			var adoptedCK []string
			for fn, fb := range idxSchema.Fields {
				if fb.AdoptedConstantValue {
					adoptedCK = append(adoptedCK, fn)
				}
			}
			if len(adoptedCK) > 0 {
				sort.Strings(adoptedCK)
				payloadMap["_adopted_constant_fields"] = adoptedCK
			}
			if idxSchema.TableKeyModel != "" {
				payloadMap["_doris_table_key_model"] = idxSchema.TableKeyModel
			}
			if idxSchema.LayoutFinalized {
				payloadMap["_doris_layout_finalized"] = true
			}
			if idxSchema.AutoPartitionInterval != "" {
				payloadMap["_doris_auto_partition_interval"] = idxSchema.AutoPartitionInterval
			}
			if idxSchema.AutoPartitionColumn != "" {
				payloadMap["_doris_auto_partition_column"] = idxSchema.AutoPartitionColumn
			}
			if idxSchema.VectorANNActive {
				payloadMap["_doris_vector_ann_active"] = true
			}
			if idxSchema.VectorNormalizeCosine {
				payloadMap["_doris_vector_normalize_cosine"] = true
			}
			if idxSchema.VectorANNMode != "" {
				payloadMap["_doris_vector_ann_mode"] = idxSchema.VectorANNMode
			}
			if idxSchema.VectorANNNList > 0 {
				payloadMap["_doris_vector_ann_nlist"] = idxSchema.VectorANNNList
			}
			if idxSchema.AllowUniqueKeyANN {
				payloadMap["_doris_allow_unique_key_ann"] = true
			}
			if len(idxSchema.VectorANNColumns) > 0 {
				annCols := make([]string, 0, len(idxSchema.VectorANNColumns))
				for colName, active := range idxSchema.VectorANNColumns {
					if active {
						annCols = append(annCols, colName)
					}
				}
				sort.Strings(annCols)
				if len(annCols) > 0 {
					payloadMap["_doris_vector_ann_columns"] = annCols
				}
			}
		}
		if defPipe != "" {
			payloadMap["_default_pipeline"] = defPipe
		}
		if finPipe != "" {
			payloadMap["_final_pipeline"] = finPipe
		}
		if len(customSettingsCopy) > 0 {
			payloadMap["_custom_settings"] = customSettingsCopy
		}
		if isClosed {
			payloadMap["_closed"] = true
		}
		payload := "{}"
		if len(payloadMap) > 0 {
			if raw, err := json.Marshal(payloadMap); err == nil {
				payload = string(raw)
			}
		}
		s.upsertCatalogEntryCheckedR73(ctx, cb, "index", indexName, payload)
	}
}

func (s *Server) persistAlias(ctx context.Context, aliasName string, targets []string) {
	if len(targets) == 0 {
		s.deleteCatalogEntity(ctx, "alias", aliasName)
		return
	}
	s.recordCatalogLocalWriteR71("alias", aliasName)
	if cb, ok := s.backend.(CatalogBackend); ok {
		s.mu.RLock()
		metaByIdx := s.aliasMeta[aliasName]
		hasMeta := false
		metaCopy := make(map[string]AliasMetadata, len(metaByIdx))
		for k, v := range metaByIdx {
			if !v.isEmpty() {
				hasMeta = true
				metaCopy[k] = v
			}
		}
		s.mu.RUnlock()

		var raw []byte
		var err error
		if hasMeta {
			raw, err = json.Marshal(struct {
				Targets []string                 `json:"targets"`
				Meta    map[string]AliasMetadata `json:"meta"`
			}{Targets: targets, Meta: metaCopy})
		} else {
			raw, err = json.Marshal(targets)
		}
		if err == nil {
			s.upsertCatalogEntryCheckedR73(ctx, cb, "alias", aliasName, string(raw))
		}
	}
}

func (s *Server) recordCatalogLocalWriteR71(entityType, entityKey string) {
	if s != nil && s.catalogSyncer != nil {
		s.catalogSyncer.recordLocalCatalogWriteR71(entityType, entityKey)
	}
}

func cloneMapExcludingKeysR71(src map[string]any, dropKeys ...string) map[string]any {
	if src == nil {
		return nil
	}
	cp := deepCloneDocMap(src)
	for _, k := range dropKeys {
		delete(cp, k)
	}
	return cp
}

func (s *Server) logCatalogErrorR73(op, entityType, entityKey string, err error) {
	if s == nil || err == nil {
		return
	}
	s.loggerMu.RLock()
	lg := s.logger
	s.loggerMu.RUnlock()
	if lg != nil {
		lg.Warn("catalog persistence operation failed", "op", op, "entity_type", entityType, "entity_key", entityKey, "err", err)
	}
}

func (s *Server) upsertCatalogEntryCheckedR73(ctx context.Context, cb CatalogBackend, entityType, entityKey, payloadJSON string) {
	if s == nil || cb == nil || entityType == "" || entityKey == "" {
		return
	}
	if err := cb.UpsertCatalogEntry(ctx, s.dorisDB, CatalogEntry{
		EntityType:     entityType,
		EntityKey:      entityKey,
		PayloadJSON:    payloadJSON,
		UpdatedEpochMs: s.allocVersion(0),
	}); err != nil {
		s.logCatalogErrorR73("upsert", entityType, entityKey, err)
	}
}

func (s *Server) persistSecurityUserCatalogR71(ctx context.Context, username string, userObj map[string]any) {
	if s == nil || username == "" || userObj == nil {
		return
	}
	sanitized := cloneMapExcludingKeysR71(userObj, "password")
	s.upsertCatalogJSONEntityR72(ctx, "security_user", username, sanitized)
}

func (s *Server) deleteSecurityUserCatalogR71(ctx context.Context, username string) {
	s.deleteCatalogEntity(ctx, "security_user", username)
}

func (s *Server) persistSecurityRoleCatalogR71(ctx context.Context, roleName string, roleObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "security_role", roleName, roleObj)
}

func (s *Server) deleteSecurityRoleCatalogR71(ctx context.Context, roleName string) {
	s.deleteCatalogEntity(ctx, "security_role", roleName)
}

func (s *Server) persistSecurityAPIKeyCatalogR71(ctx context.Context, keyID string, keyObj map[string]any) {
	if s == nil || keyID == "" || keyObj == nil {
		return
	}
	sanitized := cloneMapExcludingKeysR71(keyObj, "api_key", "secret", "encoded")
	s.upsertCatalogJSONEntityR72(ctx, "security_api_key", keyID, sanitized)
}

func (s *Server) persistClusterSettingsCatalogR71(ctx context.Context) {
	if s == nil {
		return
	}
	s.recordCatalogLocalWriteR71("cluster_settings", "settings")
	if cb, ok := s.backend.(CatalogBackend); ok {
		s.mu.RLock()
		payloadMap := map[string]any{
			"persistent": deepCloneDocMap(s.clusterPersistentSettings),
			"transient":  deepCloneDocMap(s.clusterTransientSettings),
		}
		s.mu.RUnlock()
		if raw, err := json.Marshal(payloadMap); err == nil {
			s.upsertCatalogEntryCheckedR73(ctx, cb, "cluster_settings", "settings", string(raw))
		}
	}
}

func (s *Server) upsertCatalogJSONEntityR72(ctx context.Context, entityType, entityKey string, payload map[string]any) {
	if s == nil || entityType == "" || entityKey == "" || payload == nil {
		return
	}
	s.recordCatalogLocalWriteR71(entityType, entityKey)
	if cb, ok := s.backend.(CatalogBackend); ok {
		if raw, err := json.Marshal(payload); err == nil {
			s.upsertCatalogEntryCheckedR73(ctx, cb, entityType, entityKey, string(raw))
		}
	}
}

func (s *Server) persistSearchPipelineCatalogR72(ctx context.Context, id string, pl map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "search_pipeline", id, pl)
}

func (s *Server) deleteSearchPipelineCatalogR72(ctx context.Context, id string) {
	s.deleteCatalogEntity(ctx, "search_pipeline", id)
}

func (s *Server) persistISMPolicyCatalogR72(ctx context.Context, id string, recObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "ism_policy", id, recObj)
}

func (s *Server) deleteISMPolicyCatalogR72(ctx context.Context, id string) {
	s.deleteCatalogEntity(ctx, "ism_policy", id)
}

func (s *Server) persistISMManagedIndexCatalogR72(ctx context.Context, idxName string, recObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "ism_managed_index", idxName, recObj)
}

func (s *Server) deleteISMManagedIndexCatalogR72(ctx context.Context, idxName string) {
	s.deleteCatalogEntity(ctx, "ism_managed_index", idxName)
}

func (s *Server) persistSLMPolicyCatalogR72(ctx context.Context, policyID string, polObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "slm_policy", policyID, polObj)
}

func (s *Server) deleteSLMPolicyCatalogR72(ctx context.Context, policyID string) {
	s.deleteCatalogEntity(ctx, "slm_policy", policyID)
}

func (s *Server) persistInferenceEndpointCatalogR72(ctx context.Context, inferenceID string, epObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "inference_endpoint", inferenceID, epObj)
}

func (s *Server) deleteInferenceEndpointCatalogR72(ctx context.Context, inferenceID string) {
	s.deleteCatalogEntity(ctx, "inference_endpoint", inferenceID)
}

func (s *Server) persistSynonymSetCatalogR73(ctx context.Context, setID string, rules []map[string]any) {
	if s == nil || setID == "" {
		return
	}
	cloned := make([]map[string]any, 0, len(rules))
	for _, rm := range rules {
		if rm != nil {
			cloned = append(cloned, deepCloneDocMap(rm))
		}
	}
	s.upsertCatalogJSONEntityR72(ctx, "synonym_set", setID, map[string]any{"rules": cloned})
}

func (s *Server) deleteSynonymSetCatalogR73(ctx context.Context, setID string) {
	s.deleteCatalogEntity(ctx, "synonym_set", setID)
}

func (s *Server) persistQueryRulesetCatalogR73(ctx context.Context, rulesetID string, rules []map[string]any) {
	if s == nil || rulesetID == "" {
		return
	}
	cloned := make([]map[string]any, 0, len(rules))
	for _, rm := range rules {
		if rm != nil {
			cloned = append(cloned, deepCloneDocMap(rm))
		}
	}
	s.upsertCatalogJSONEntityR72(ctx, "query_ruleset", rulesetID, map[string]any{"rules": cloned})
}

func (s *Server) deleteQueryRulesetCatalogR73(ctx context.Context, rulesetID string) {
	s.deleteCatalogEntity(ctx, "query_ruleset", rulesetID)
}

func (s *Server) persistSecurityRoleMappingCatalogR73(ctx context.Context, mappingName string, mappingObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "security_role_mapping", mappingName, mappingObj)
}

func (s *Server) deleteSecurityRoleMappingCatalogR73(ctx context.Context, mappingName string) {
	s.deleteCatalogEntity(ctx, "security_role_mapping", mappingName)
}

func (s *Server) persistSecurityPrivilegeAppCatalogR73(ctx context.Context, appName string, appPrivs map[string]map[string]any) {
	if s == nil || appName == "" {
		return
	}
	if len(appPrivs) == 0 {
		s.deleteCatalogEntity(ctx, "security_privilege", appName)
		return
	}
	payload := make(map[string]any, len(appPrivs))
	for privName, spec := range appPrivs {
		if spec != nil {
			payload[privName] = deepCloneDocMap(spec)
		}
	}
	s.upsertCatalogJSONEntityR72(ctx, "security_privilege", appName, payload)
}

func (s *Server) persistSecurityServiceTokenCatalogR73(ctx context.Context, fullKey string, tokObj map[string]any) {
	s.upsertCatalogJSONEntityR72(ctx, "security_service_token", fullKey, tokObj)
}

func (s *Server) deleteSecurityServiceTokenCatalogR73(ctx context.Context, fullKey string) {
	s.deleteCatalogEntity(ctx, "security_service_token", fullKey)
}

func (s *Server) deleteCatalogEntity(ctx context.Context, entityType, entityKey string) {
	s.recordCatalogLocalWriteR71(entityType, entityKey)
	if cb, ok := s.backend.(CatalogBackend); ok {
		if err := cb.DeleteCatalogEntry(ctx, s.dorisDB, entityType, entityKey); err != nil {
			s.logCatalogErrorR73("delete", entityType, entityKey, err)
		}
		s.upsertCatalogEntryCheckedR73(ctx, cb, entityType, entityKey, "__DELETED__")
	}
}

type serverHTTPHandlerR66 struct {
	srv     *Server
	handler http.Handler
}

func (h *serverHTTPHandlerR66) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.handler.ServeHTTP(w, r)
}

func (h *serverHTTPHandlerR66) Server() any {
	return h.srv
}

func (h *serverHTTPHandlerR66) Unwrap() http.Handler {
	return h.handler
}

func (h *serverHTTPHandlerR66) SetStaticPathRepo(roots []string) {
	if h != nil && h.srv != nil {
		h.srv.SetStaticPathRepo(roots)
	}
}

func (h *serverHTTPHandlerR66) SetStaticRepositoriesURLAllowedURLs(patterns []string) {
	if h != nil && h.srv != nil {
		h.srv.SetStaticRepositoriesURLAllowedURLs(patterns)
	}
}

func (h *serverHTTPHandlerR66) SetRemoteReindexTransport(rt http.RoundTripper) {
	if h != nil && h.srv != nil {
		h.srv.SetRemoteReindexTransport(rt)
	}
}

func (h *serverHTTPHandlerR66) SetRemoteReindexWhitelistForTest(pattern string) {
	if h != nil && h.srv != nil {
		h.srv.SetRemoteReindexWhitelistForTest(pattern)
	}
}

// Handler returns an `http.Handler` that routes Elasticsearch / OpenSearch REST endpoints
// without `http.ServeMux` wildcard ambiguity between `/_alias/{name}` and `/{index}/_search`.
func (s *Server) Handler() http.Handler {
	wrapped := s.withWireMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hasExplicitTargetESVersion() {
			r = r.WithContext(context.WithValue(r.Context(), legacySimpleScoreCtxKeyR63{}, true))
		}
		if r.URL == nil || (r.URL.Path != "/_info" && !strings.HasPrefix(r.URL.Path, "/_info/")) {
			recordHTTPClientRequestRound61(s, r, r.ContentLength)
		}
		w = refreshFormatOptionsMultiFilterPathR64(w, r)
		if r.Method == http.MethodHead {
			w = &headResponseWriterR64{ResponseWriter: w}
		}
		segs := parseRequestRouteSegsR75(r)
		if len(segs) == 0 {
			s.handleRootHandshake(w, r)
			return
		}

		switch {
		case segs[0] == "_internal":
			s.handleInternalAPI(w, r, segs)
			return
		case segs[0] == "_info":
			if len(segs) >= 2 {
				r.SetPathValue("target", strings.Join(segs[1:], "/"))
			}
			s.handleClusterInfoRound61(w, r)
			return
		case (len(segs) == 3 || len(segs) == 4) && segs[0] == "_scripts" && segs[1] == "painless" && segs[2] == "_context":
			if len(segs) == 4 {
				r.SetPathValue("context", segs[3])
			}
			s.handlePainlessContextDetailRound61(w, r)
			return
		case (len(segs) == 1 && segs[0] == "_upgrade") || (len(segs) == 2 && segs[1] == "_upgrade" && !strings.HasPrefix(segs[0], "_")):
			if len(segs) == 2 {
				r.SetPathValue("index", segs[0])
			}
			if r.Method == http.MethodPost {
				s.handleUpgrade(w, r)
			} else {
				s.handleGetUpgrade(w, r)
			}
			return
		case segs[0] == "_synonyms":
			s.handleSynonyms(w, r, segs)
			return
		case segs[0] == "_query_rules":
			s.handleQueryRules(w, r, segs)
			return
		case segs[0] == "_features":
			s.handleFeatures(w, r, segs)
			return
		case (len(segs) == 2 || len(segs) == 3) && segs[0] == "_cluster" && segs[1] == "voting_config_exclusions":
			s.handleVotingConfigExclusions(w, r)
			return
		case len(segs) == 2 && segs[0] == "_migration" && segs[1] == "deprecations":
			s.handleMigrationDeprecations(w, r, "")
			return
		case len(segs) == 2 && segs[0] == "_migration" && segs[1] == "system_features":
			s.handleMigrationSystemFeaturesRound57(w, r)
			return
		case len(segs) == 3 && segs[1] == "_migration" && segs[2] == "deprecations":
			s.handleMigrationDeprecations(w, r, segs[0])
			return
		case len(segs) == 2 && segs[0] == "_monitoring" && segs[1] == "bulk":
			s.handleMonitoringBulkR65(w, r)
			return
		case len(segs) == 3 && segs[0] == "_monitoring" && segs[2] == "bulk":
			r.SetPathValue("type", segs[1])
			s.handleMonitoringBulkR65(w, r)
			return
		case len(segs) == 2 && segs[0] == "_nodes" && segs[1] == "shutdown":
			s.handleNodesShutdown(w, r, "")
			return
		case len(segs) == 3 && segs[0] == "_nodes" && segs[2] == "shutdown":
			s.handleNodesShutdown(w, r, segs[1])
			return
		case segs[0] == "_rollup":
			s.handleRollup(w, r, segs, "")
			return
		case len(segs) == 3 && segs[1] == "_rollup" && segs[2] == "data":
			s.handleRollup(w, r, segs, segs[0])
			return
		case len(segs) == 1 && segs[0] == "_rollup_search":
			s.handleRollupSearch(w, r)
			return
		case len(segs) == 2 && segs[1] == "_rollup_search":
			r.SetPathValue("index", segs[0])
			s.handleRollupSearch(w, r)
			return
		case segs[0] == "_searchable_snapshots":
			s.handleSearchableSnapshots(w, r, segs, "")
			return
		case len(segs) == 3 && segs[1] == "_searchable_snapshots" && segs[2] == "stats":
			s.handleSearchableSnapshots(w, r, segs, segs[0])
			return
		case len(segs) == 4 && segs[1] == "_searchable_snapshots" && segs[2] == "cache" && segs[3] == "clear":
			s.handleSearchableSnapshots(w, r, segs, segs[0])
			return
		case len(segs) == 3 && (segs[0] == "_reindex" || segs[0] == "_update_by_query" || segs[0] == "_delete_by_query") && segs[2] == "_rethrottle":
			s.handleTaskRethrottleRound57(w, r, "", segs[1])
			return
		case len(segs) == 4 && (segs[1] == "_update_by_query" || segs[1] == "_delete_by_query") && segs[3] == "_rethrottle":
			s.handleTaskRethrottleRound57(w, r, segs[0], segs[2])
			return
		case segs[0] == "_ccr":
			s.handleCCR(w, r, segs, "")
			return
		case len(segs) == 3 && segs[1] == "_ccr":
			s.handleCCR(w, r, segs, segs[0])
			return
		case segs[0] == "_security":
			s.handleSecurityAPI(w, r, segs)
			return
		case len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "security":
			s.handleSecurityAPI(w, r, append([]string{"_security"}, segs[2:]...))
			return
		case segs[0] == "_logstash":
			s.handleLogstashPipeline(w, r, segs)
			return
		case segs[0] == "_inference":
			s.handleInferenceAPI(w, r, segs)
			return
		case segs[0] == "_connector":
			s.handleConnectorAPI(w, r, segs)
			return
		case segs[0] == "_application":
			s.handleApplicationAPI(w, r, segs)
			return
		case segs[0] == "_text_structure":
			s.handleTextStructureAPI(w, r, segs)
			return
		case segs[0] == "_profiling":
			s.handleProfilingAPI(w, r, segs)
			return
		case segs[0] == "_async_search":
			s.handleAsyncSearch(w, r, segs)
			return
		case len(segs) == 2 && segs[1] == "_async_search":
			r.SetPathValue("index", segs[0])
			s.handleAsyncSearch(w, r, segs)
			return
		case segs[0] == "_query":
			s.handleESQLQuery(w, r, segs)
			return
		case len(segs) == 3 && segs[0] == "_watcher" && segs[1] == "_query" && segs[2] == "watches":
			s.handleWatcherQueryWatches(w, r)
			return
		case segs[0] == "_ssl" || (len(segs) >= 2 && segs[0] == "_xpack" && segs[1] == "ssl"):
			s.handleSSLCertificates(w, r)
			return
		case segs[0] == "_license" || segs[0] == "_xpack":
			if len(segs) == 3 && segs[0] == "_xpack" && segs[1] == "monitoring" && (segs[2] == "bulk" || segs[2] == "_bulk") {
				s.handleMonitoringBulkR65(w, r)
				return
			}
			if len(segs) == 4 && segs[0] == "_xpack" && segs[1] == "monitoring" && (segs[3] == "bulk" || segs[3] == "_bulk") {
				r.SetPathValue("type", segs[2])
				s.handleMonitoringBulkR65(w, r)
				return
			}
			if segs[0] == "_license" || (len(segs) >= 2 && segs[1] == "license") {
				s.handleLicenseAPI(w, r, segs)
			} else {
				s.handleXPackAPI(w, r, segs)
			}
			return
		case segs[0] == "_health_report":
			s.handleHealthReport(w, r, segs)
			return
		case segs[0] == "_sql":
			s.handleSQLAPI(w, r, segs)
			return
		case segs[0] == "_eql" || (len(segs) == 3 && segs[1] == "_eql" && segs[2] == "search"):
			s.handleEQLSearchAPI(w, r, segs)
			return
		case (len(segs) == 1 && segs[0] == "_reload_search_analyzers") || (len(segs) == 2 && segs[1] == "_reload_search_analyzers"):
			s.handleReloadSearchAnalyzers(w, r, segs)
			return
		case (len(segs) == 1 && segs[0] == "_disk_usage") || (len(segs) == 2 && segs[1] == "_disk_usage"):
			s.handleIndexDiskUsage(w, r, segs)
			return
		case (len(segs) == 1 && segs[0] == "_field_usage_stats") || (len(segs) == 2 && segs[1] == "_field_usage_stats"):
			s.handleIndexFieldUsageStats(w, r, segs)
			return
		case len(segs) == 5 && segs[0] == "_snapshot" && segs[3] == "_clone":
			s.handleSnapshotClone(w, r, segs)
			return
		case segs[0] == "_ml":
			s.handleMLAPI(w, r, segs)
			return
		case segs[0] == "_search" && len(segs) >= 2 && segs[1] == "pipeline":
			s.handleSearchPipelineR71(w, r, segs)
			return
		case segs[0] == "_plugins", segs[0] == "_opendistro":
			s.handleOpenSearchPluginsR71(w, r, segs)
			return
		case segs[0] == "_fleet" || (len(segs) == 3 && segs[1] == "_fleet"):
			s.handleFleetAPI(w, r, segs)
			return
		case (len(segs) == 2 && segs[0] == "_graph" && segs[1] == "explore") || (len(segs) == 3 && segs[1] == "_graph" && segs[2] == "explore"):
			s.handleGraphExplore(w, r, segs)
			return
		case len(segs) >= 2 && segs[0] == "_cluster" && segs[1] == "info":
			s.handleClusterInfo(w, r, segs)
			return
		case len(segs) >= 2 && segs[0] == "_nodes" && (segs[1] == "repositories_metering" || segs[1] == "_repositories_metering" || (len(segs) >= 3 && (segs[2] == "repositories_metering" || segs[2] == "_repositories_metering")) || segs[1] == "clear_repositories_metering_archive" || segs[1] == "_clear_repositories_metering_archive" || (len(segs) >= 3 && (segs[2] == "clear_repositories_metering_archive" || segs[2] == "_clear_repositories_metering_archive"))):
			normSegs := append([]string(nil), segs...)
			for i := 1; i < len(normSegs); i++ {
				switch normSegs[i] {
				case "_repositories_metering":
					normSegs[i] = "repositories_metering"
				case "_clear_repositories_metering_archive":
					normSegs[i] = "clear_repositories_metering_archive"
				}
			}
			s.handleNodesRepositoriesMetering(w, r, normSegs)
			return
		case len(segs) >= 2 && segs[0] == "_cat" && segs[1] == "component_templates":
			s.handleCatComponentTemplates(w, r, segs)
			return
		case len(segs) >= 2 && segs[0] == "_cat" && (segs[1] == "ml_anomaly_detectors" || segs[1] == "ml_jobs" || segs[1] == "ml_datafeeds" || segs[1] == "ml_trained_models" || segs[1] == "ml_data_frame_analytics" || (segs[1] == "ml" && len(segs) >= 3)):
			s.handleCatML(w, r, segs)
			return
		case (len(segs) == 3 || len(segs) == 4) && segs[0] == "_ingest" && segs[1] == "geoip" && segs[2] == "database":
			s.handleIngestGeoIPDatabase(w, r, segs)
			return
		}

		switch len(segs) {
		case 1:
			switch segs[0] {
			case "_bulk":
				s.handleBulk(w, r)
			case "_search":
				s.handleSearch(w, r)
			case "_knn_search":
				s.handleKNNSearch(w, r)
			case "_snapshot":
				s.handleSnapshotRoot(w, r)
			case "_msearch":
				s.handleMSearch(w, r)
			case "_mpercolate":
				s.handleMPercolate(w, r)
			case "_mget":
				s.handleMGet(w, r)
			case "_count":
				s.handleCount(w, r)
			case "_stats":
				s.handleIndexStatsR62Search(w, r)
			case "_search_shards":
				s.handleSearchShards(w, r)
			case "_reindex":
				s.handleReindexR63(w, r)
			case "_update_by_query":
				s.handleUpdateByQuery(w, r)
			case "_delete_by_query":
				s.handleDeleteByQuery(w, r)
			case "_aliases":
				if r.Method == http.MethodPost {
					s.handleUpdateAliases(w, r)
				} else {
					s.handleGetAliases(w, r)
				}
			case "_alias":
				s.handleGetAliases(w, r)
			case "_settings":
				s.handleIndexSettings(w, r)
			case "_refresh", "_flush", "_forcemerge":
				s.handleRefreshFlushForceMergeR62Search(w, r)
			case "_cat":
				s.handleCatRoot(w, r)
			case "_nodes":
				s.handleNodesRound60(w, r, segs)
			case "_mapping", "_mappings":
				switch r.Method {
				case http.MethodGet:
					s.handleGetAllMappings(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				}
			case "_field_caps":
				if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
					return
				}
				s.handleFieldCapsRound61(w, r)
			case "_analyze":
				s.handleAnalyze(w, r)
			case "_pit":
				s.handlePIT(w, r)
			case "_template", "_index_template", "_component_template":
				s.handleIndexTemplateR63(w, r)
			case "_data_stream":
				s.handleDataStream(w, r)
			case "_termvectors", "_termvector":
				s.handleTermVectors(w, r)
			case "_mtermvectors", "_mtermvector":
				s.handleMTermVectors(w, r)
			case "_rank_eval":
				s.handleRankEval(w, r)
			case "_tasks":
				s.handleTasksList(w, r)
			case "_recovery":
				s.handleIndexRecovery(w, r)
			case "_segments":
				s.handleIndexSegments(w, r)
			case "_shard_stores":
				s.handleIndexShardStores(w, r)
			case "metrics", "_prometheus":
				s.handleMetrics(w, r)
			case "healthz", "_healthz", "livez":
				s.handleHealthz(w, r)
			case "readyz", "_readyz":
				s.handleReadyz(w, r)
			case "_transform":
				s.handleTransform(w, r)
			case "_dangling":
				s.handleDanglingIndices(w, r)
			case "_capabilities":
				s.handleCapabilitiesR61Admin(w, r)
			case "_script_context":
				if r.Method == http.MethodHead {
					rc := *r
					rc.Method = http.MethodGet
					s.handleScriptsContextRound57(w, &rc)
				} else {
					s.handleScriptsContextRound57(w, r)
				}
			case "_script_language", "_script_languages":
				if r.Method == http.MethodHead {
					rc := *r
					rc.Method = http.MethodGet
					s.handleScriptsLanguagesRound57(w, &rc)
				} else {
					s.handleScriptsLanguagesRound57(w, r)
				}
			default:
				r.SetPathValue("index", segs[0])
				switch r.Method {
				case http.MethodPut:
					s.handleCreateIndex(w, r)
				case http.MethodGet:
					s.handleGetIndex(w, r)
				case http.MethodHead:
					s.handleHeadIndex(w, r)
				case http.MethodDelete:
					s.handleDeleteIndex(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			}

		case 2:
			switch {
			case segs[0] == "_stats":
				r.SetPathValue("metric", segs[1])
				s.handleIndexStatsR62Search(w, r)
			case segs[0] == "_cluster" && segs[1] == "health":
				s.handleClusterHealth(w, r)
			case segs[0] == "_cluster" && segs[1] == "settings":
				s.handleClusterSettings(w, r)
			case segs[0] == "_cluster" && segs[1] == "state":
				s.handleClusterStateRound60(w, r, segs)
			case segs[0] == "_cluster" && segs[1] == "stats":
				s.handleClusterStatsRound60(w, r, segs)
			case segs[0] == "_cluster" && segs[1] == "allocation":
				s.handleClusterAllocationExplain(w, r)
			case segs[0] == "_cluster" && segs[1] == "pending_tasks":
				s.handleClusterPendingTasks(w, r)
			case segs[0] == "_cluster" && segs[1] == "reroute":
				s.handleClusterReroute(w, r)
			case segs[0] == "_remote" && segs[1] == "info":
				s.handleRemoteInfo(w, r)
			case segs[0] == "_nodes" && segs[1] == "reload_secure_settings":
				s.handleReloadSecureSettings(w, r)
			case segs[0] == "_nodes":
				s.handleNodesRound60(w, r, segs)
			case segs[0] == "_snapshot":
				r.SetPathValue("repository", segs[1])
				s.handleSnapshotRepo(w, r)
			case segs[0] == "_scripts":
				r.SetPathValue("id", segs[1])
				s.handleScriptsAPI(w, r)
			case segs[0] == "_search" && segs[1] == "template":
				s.handleSearchTemplate(w, r)
			case segs[0] == "_search" && segs[1] == "point_in_time":
				s.handleOpenSearchPITR72(w, r, segs)
			case segs[0] == "_render" && segs[1] == "template":
				s.handleRenderSearchTemplate(w, r)
			case segs[0] == "_msearch" && segs[1] == "template":
				s.handleMSearchTemplate(w, r)
			case segs[0] == "_tasks" && segs[1] == "_cancel":
				s.handleTasksCancel(w, r)
			case segs[0] == "_tasks":
				r.SetPathValue("task_id", segs[1])
				s.handleTasksGet(w, r)
			case segs[0] == "_cache" && segs[1] == "clear":
				s.handleCacheClearR63(w, r)
			case segs[0] == "_ilm" && segs[1] == "policy":
				s.handleILMPolicy(w, r)
			case segs[0] == "_ilm" && segs[1] == "explain":
				s.handleILMExplain(w, r)
			case segs[0] == "_ilm" && segs[1] == "status":
				s.handleILMStatus(w, r)
			case segs[0] == "_ilm" && segs[1] == "start":
				s.handleILMStart(w, r)
			case segs[0] == "_ilm" && segs[1] == "stop":
				s.handleILMStop(w, r)
			case segs[0] == "_slm" && segs[1] == "policy":
				s.handleSLMPolicy(w, r)
			case segs[0] == "_slm":
				r.SetPathValue("action", segs[1])
				s.handleSLMAction(w, r)
			case segs[0] == "_watcher":
				r.SetPathValue("action", segs[1])
				s.handleWatcherRoot(w, r)
			case segs[0] == "_transform":
				r.SetPathValue("id", segs[1])
				s.handleTransform(w, r)
			case segs[0] == "_dangling":
				r.SetPathValue("index_uuid", segs[1])
				s.handleDanglingIndices(w, r)
			case segs[0] == "_autoscaling":
				r.SetPathValue("action", segs[1])
				s.handleAutoscaling(w, r)
			case segs[0] == "_data_stream" && segs[1] == "_stats":
				s.handleDataStreamsStatsR62Search(w, r)
			case segs[0] == "_data_stream" && segs[1] == "_modify":
				s.handleModifyDataStreamR62Search(w, r)
			case segs[0] == "_data_stream":
				r.SetPathValue("name", segs[1])
				s.handleDataStream(w, r)
			case segs[0] == "_cat" && segs[1] == "data_streams":
				s.handleCatDataStreams(w, r)
			case segs[0] == "_cat" && segs[1] == "transforms":
				s.handleCatTransforms(w, r)
			case segs[0] == "_cat" && segs[1] == "snapshots":
				s.handleCatSnapshotsRound61(w, r)
			case segs[0] == "_cat" && segs[1] == "indices":
				s.handleCatIndices(w, r)
			case segs[0] == "_cat" && segs[1] == "aliases":
				s.handleCatAliases(w, r)
			case segs[0] == "_cat" && segs[1] == "nodes":
				s.handleCatNodes(w, r)
			case segs[0] == "_cat" && segs[1] == "shards":
				s.handleCatShards(w, r)
			case segs[0] == "_cat" && segs[1] == "count":
				s.handleCatCount(w, r)
			case segs[0] == "_cat" && segs[1] == "health":
				s.handleCatHealth(w, r)
			case segs[0] == "_cat" && segs[1] == "allocation":
				s.handleCatAllocation(w, r)
			case segs[0] == "_cat" && segs[1] == "fielddata":
				s.handleCatFielddata(w, r)
			case segs[0] == "_cat" && segs[1] == "master":
				s.handleCatMaster(w, r)
			case segs[0] == "_cat" && segs[1] == "nodeattrs":
				s.handleCatNodeattrs(w, r)
			case segs[0] == "_cat" && segs[1] == "pending_tasks":
				s.handleCatPendingTasks(w, r)
			case segs[0] == "_cat" && segs[1] == "plugins":
				s.handleCatPlugins(w, r)
			case segs[0] == "_cat" && segs[1] == "recovery":
				s.handleCatRecovery(w, r)
			case segs[0] == "_cat" && segs[1] == "repositories":
				s.handleCatRepositories(w, r)
			case segs[0] == "_cat" && segs[1] == "segments":
				s.handleCatSegments(w, r)
			case segs[0] == "_cat" && segs[1] == "tasks":
				s.handleCatTasks(w, r)
			case segs[0] == "_cat" && segs[1] == "thread_pool":
				s.handleCatThreadPool(w, r)
			case segs[0] == "_cat" && (segs[1] == "templates" || segs[1] == "index_templates"):
				s.handleCatTemplatesRound58(w, r)
			case segs[0] == "_pit" && segs[1] == "_all":
				r.SetPathValue("pit_all", "true")
				s.handlePIT(w, r)
			case segs[0] == "_search" && segs[1] == "scroll":
				s.handleScroll(w, r)
			case segs[0] == "_doris" && segs[1] == "explain":
				s.handleDorisExplain(w, r)
			case segs[0] == "_doris" && segs[1] == "ui":
				s.handleDorisUI(w, r)
			case segs[0] == "_doris" && segs[1] == "slowlog":
				s.handleDorisSlowlog(w, r)
			case segs[0] == "_doris" && segs[1] == "shadow_stats":
				s.handleDorisShadowStats(w, r)
			case segs[0] == "_doris" && segs[1] == "metrics":
				s.handleMetrics(w, r)
			case segs[0] == "_validate" && segs[1] == "query":
				s.handleValidateQuery(w, r)
			case segs[0] == "_resolve" && segs[1] == "index":
				r.SetPathValue("name", "*")
				s.handleResolveIndexR62Search(w, r)
			case segs[0] == "_resolve" && segs[1] == "cluster":
				r.SetPathValue("name", "*")
				s.handleResolveCluster(w, r)
			case segs[0] == "_ilm" && segs[1] == "migrate_to_data_tiers":
				s.handleILMMigrateToDataTiers(w, r)
			case segs[0] == "_ingest" && segs[1] == "pipeline":
				s.handleIngestPipeline(w, r)
			case segs[0] == "_ingest" && segs[1] == "_simulate":
				s.handleSimulateIndexIngestRound57(w, r)
			case segs[0] == "_flush" && segs[1] == "synced":
				s.handleFlushSyncedR62Search(w, r, "")
			case segs[0] == "_enrich" && (segs[1] == "policy" || segs[1] == "_stats" || segs[1] == "stats"):
				s.handleEnrichAPI(w, r)
			case segs[0] == "_security" && segs[1] == "_authenticate":
				s.handleSecurityAuthenticate(w, r)
			case segs[0] == "_alias" || segs[0] == "_aliases":
				r.SetPathValue("name", segs[1])
				s.handleGetAliases(w, r)
			case segs[0] == "_index_template" && segs[1] == "_simulate":
				s.handleSimulateIndexTemplate(w, r)
			case segs[0] == "_index_template" || segs[0] == "_template" || segs[0] == "_component_template":
				r.SetPathValue("name", segs[1])
				s.handleIndexTemplateR63(w, r)
			case segs[0] == "_mapping" || segs[0] == "_mappings":
				r.SetPathValue("type", segs[1])
				switch r.Method {
				case http.MethodGet, http.MethodHead:
					s.handleGetAllMappings(w, r)
				case http.MethodPut, http.MethodPost:
					r.SetPathValue("index", "_all")
					s.handlePutMapping(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				}
			default:
				r.SetPathValue("index", segs[0])
				switch segs[1] {
				case "_mapping", "_mappings":
					switch r.Method {
					case http.MethodGet:
						s.handleGetMapping(w, r)
					case http.MethodPut, http.MethodPost:
						s.handlePutMapping(w, r)
					default:
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
					}
				case "_settings":
					s.handleIndexSettings(w, r)
				case "_alias", "_aliases":
					s.handleGetIndexAliases(w, r)
				case "_search":
					s.handleSearch(w, r)
				case "_knn_search":
					s.handleKNNSearch(w, r)
				case "_msearch":
					s.handleMSearch(w, r)
				case "_mpercolate":
					s.handleMPercolate(w, r)
				case "_mget":
					s.handleMGet(w, r)
				case "_count":
					s.handleCount(w, r)
				case "_stats":
					s.handleIndexStatsR62Search(w, r)
				case "_search_shards":
					s.handleSearchShards(w, r)
				case "_bulk":
					s.handleBulk(w, r)
				case "_refresh", "_flush", "_forcemerge":
					s.handleRefreshFlushForceMergeR62Search(w, r)
				case "_update_by_query":
					s.handleUpdateByQuery(w, r)
				case "_delete_by_query":
					s.handleDeleteByQuery(w, r)
				case "_field_caps":
					if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
						return
					}
					s.handleFieldCapsRound61(w, r)
				case "_terms_enum":
					s.handleTermsEnum(w, r)
				case "_analyze":
					s.handleAnalyze(w, r)
				case "_pit":
					s.handlePIT(w, r)
				case "_rollover":
					r.SetPathValue("alias", segs[0])
					s.handleRolloverR62Search(w, r)
				case "_termvectors", "_termvector":
					s.handleTermVectors(w, r)
				case "_mtermvectors", "_mtermvector":
					s.handleMTermVectors(w, r)
				case "_rank_eval":
					s.handleRankEval(w, r)
				case "_recovery":
					s.handleIndexRecovery(w, r)
				case "_segments":
					s.handleIndexSegments(w, r)
				case "_shard_stores":
					s.handleIndexShardStores(w, r)
				case "_open":
					s.handleIndexOpenWrapperR66(w, r)
				case "_close":
					s.handleIndexCloseR63(w, r)
				case "_freeze":
					s.handleFreezeIndexRound57(w, r, segs[0], true)
				case "_unfreeze":
					s.handleFreezeIndexRound57(w, r, segs[0], false)
				case "_downgrade":
					s.handleIndexDowngrade(w, r)
				case "_doc":
					if r.Method == http.MethodPost {
						s.handlePutDoc(w, r)
					} else {
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
					}
				case "_create":
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
				case "_clone", "_shrink", "_split", "_downsample":
					writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: target index is missing;")
				default:
					if r.Method == http.MethodGet && isIndexGetFeaturesSegmentR62Search(segs[1]) {
						s.handleGetIndexR62Search(w, r, segs[1])
						return
					}
					if !isReservedActionEndpointSegment(segs[1]) && r.Method == http.MethodPost {
						s.handlePutDoc(w, withLegacyDocType(r, segs[1]))
					} else {
						writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
					}
				}
			}

		case 3:
			if segs[0] == "_resolve" && segs[1] == "cluster" {
				s.handleResolveClusterCompatR61Admin(w, r, segs[2])
				return
			}
			if segs[0] == "_data_stream" && segs[2] == "_lifecycle" {
				s.handleDataStreamLifecycleR63(w, r, segs[1])
				return
			}
			if segs[1] == "_lifecycle" && segs[2] == "explain" {
				s.handleExplainDataLifecycleR63(w, r, segs[0])
				return
			}
			if segs[1] == "_downsample" {
				s.handleDownsampleIndex(w, r, segs[0], segs[2])
				return
			}
			if segs[0] == "_cluster" && segs[1] == "health" {
				r.SetPathValue("index", segs[2])
				s.handleClusterHealth(w, r)
				return
			}
			if segs[0] == "_cluster" && segs[1] == "state" {
				s.handleClusterStateRound60(w, r, segs)
				return
			}
			if segs[0] == "_cluster" && segs[1] == "stats" {
				s.handleClusterStatsRound60(w, r, segs)
				return
			}
			if segs[0] == "_cluster" && segs[1] == "allocation" && segs[2] == "explain" {
				s.handleClusterAllocationExplain(w, r)
				return
			}
			if segs[0] == "_nodes" && segs[2] == "reload_secure_settings" {
				s.handleReloadSecureSettings(w, r)
				return
			}
			if segs[0] == "_nodes" {
				s.handleNodesRound60(w, r, segs)
				return
			}
			if segs[0] == "_snapshot" {
				r.SetPathValue("repository", segs[1])
				r.SetPathValue("snapshot", segs[2])
				s.handleSnapshotActionOrItem(w, r)
				return
			}
			if segs[0] == "_index_template" && segs[1] == "_simulate" {
				r.SetPathValue("name", segs[2])
				s.handleSimulateIndexTemplate(w, r)
				return
			}
			if segs[0] == "_index_template" && segs[1] == "_simulate_index" {
				r.SetPathValue("name", segs[2])
				s.handleSimulateIndexTemplateIndex(w, r)
				return
			}
			if segs[0] == "_scripts" {
				if segs[1] == "painless" && segs[2] == "_execute" {
					s.handlePainlessExecute(w, r)
					return
				}
				r.SetPathValue("id", segs[1])
				r.SetPathValue("context", segs[2])
				s.handleScriptsAPI(w, r)
				return
			}
			if segs[0] == "_render" && segs[1] == "template" {
				r.SetPathValue("id", segs[2])
				s.handleRenderSearchTemplate(w, r)
				return
			}
			if segs[1] == "_search" && segs[2] == "template" {
				r.SetPathValue("index", segs[0])
				s.handleSearchTemplate(w, r)
				return
			}
			if (segs[0] == "_search" && segs[1] == "point_in_time") || (segs[1] == "_search" && segs[2] == "point_in_time") {
				s.handleOpenSearchPITR72(w, r, segs)
				return
			}
			if segs[1] == "_msearch" && segs[2] == "template" {
				r.SetPathValue("index", segs[0])
				s.handleMSearchTemplate(w, r)
				return
			}
			if segs[0] == "_tasks" && segs[2] == "_cancel" {
				r.SetPathValue("task_id", segs[1])
				s.handleTasksCancel(w, r)
				return
			}
			if segs[1] == "_cache" && segs[2] == "clear" {
				r.SetPathValue("index", segs[0])
				s.handleCacheClearR63(w, r)
				return
			}
			if segs[1] == "_flush" && segs[2] == "synced" {
				s.handleFlushSyncedR62Search(w, r, segs[0])
				return
			}
			if segs[0] == "_ilm" && segs[1] == "policy" {
				r.SetPathValue("policy", segs[2])
				s.handleILMPolicy(w, r)
				return
			}
			if segs[0] == "_ilm" && segs[1] == "move" {
				r.SetPathValue("index", segs[2])
				s.handleILMMoveToStep(w, r)
				return
			}
			if segs[0] == "_slm" && segs[1] == "policy" {
				r.SetPathValue("policy_id", segs[2])
				s.handleSLMPolicy(w, r)
				return
			}
			if segs[0] == "_watcher" && segs[1] == "watch" {
				if segs[2] == "_execute" {
					r.SetPathValue("action", "_execute")
					s.handleWatcherWatchAction(w, r)
					return
				}
				r.SetPathValue("id", segs[2])
				s.handleWatcherWatch(w, r)
				return
			}
			if segs[0] == "_watcher" && (segs[1] == "stats" || segs[1] == "_stats") {
				r.SetPathValue("action", "stats")
				r.SetPathValue("metric", segs[2])
				s.handleWatcherRoot(w, r)
				return
			}
			if segs[0] == "_transform" {
				r.SetPathValue("id", segs[1])
				r.SetPathValue("action", segs[2])
				s.handleTransformAction(w, r)
				return
			}
			if segs[0] == "_autoscaling" && segs[1] == "policy" {
				r.SetPathValue("action", "policy")
				r.SetPathValue("name", segs[2])
				s.handleAutoscaling(w, r)
				return
			}
			if segs[0] == "_search" && segs[1] == "scroll" {
				r.SetPathValue("scroll_id", segs[2])
				s.handleScroll(w, r)
				return
			}
			if segs[0] == "_resolve" && segs[1] == "index" {
				r.SetPathValue("name", segs[2])
				s.handleResolveIndexR62Search(w, r)
				return
			}
			if segs[0] == "_data_stream" && segs[1] == "_migrate" {
				r.SetPathValue("name", segs[2])
				s.handleMigrateToDataStreamR62Search(w, r)
				return
			}
			if segs[0] == "_data_stream" && segs[1] == "_promote" {
				r.SetPathValue("name", segs[2])
				s.handlePromoteDataStream(w, r)
				return
			}
			if segs[0] == "_data_stream" && segs[2] == "_stats" {
				r.SetPathValue("name", segs[1])
				s.handleDataStreamsStatsR62Search(w, r)
				return
			}
			if segs[0] == "_data_stream" && segs[2] == "_rollover" {
				r.SetPathValue("alias", segs[1])
				s.handleRolloverR62Search(w, r)
				return
			}
			if segs[0] == "_ingest" && segs[1] == "processor" && segs[2] == "grok" {
				s.handleIngestProcessorGrok(w, r)
				return
			}
			if segs[0] == "_ingest" && segs[1] == "geoip" && segs[2] == "stats" {
				s.handleIngestGeoIPStats(w, r)
				return
			}
			if segs[0] == "_ingest" && segs[1] == "pipeline" {
				if segs[2] == "_simulate" {
					s.handleSimulateIngestPipeline(w, r)
					return
				}
				r.SetPathValue("id", segs[2])
				s.handleIngestPipeline(w, r)
				return
			}
			if segs[0] == "_enrich" && segs[1] == "policy" {
				r.SetPathValue("name", segs[2])
				s.handleEnrichAPI(w, r)
				return
			}
			if segs[0] == "_cat" {
				r.SetPathValue("index", segs[2])
				r.SetPathValue("name", segs[2])
				r.SetPathValue("node_id", segs[2])
				r.SetPathValue("fields", segs[2])
				r.SetPathValue("thread_pool_patterns", segs[2])
				switch segs[1] {
				case "data_streams":
					s.handleCatDataStreams(w, r)
					return
				case "transforms":
					r.SetPathValue("transform_id", segs[2])
					s.handleCatTransforms(w, r)
					return
				case "snapshots":
					r.SetPathValue("repository", segs[2])
					s.handleCatSnapshotsRound61(w, r)
					return
				case "indices":
					s.handleCatIndices(w, r)
					return
				case "aliases":
					s.handleCatAliases(w, r)
					return
				case "count":
					s.handleCatCount(w, r)
					return
				case "shards":
					s.handleCatShards(w, r)
					return
				case "allocation":
					s.handleCatAllocation(w, r)
					return
				case "fielddata":
					s.handleCatFielddata(w, r)
					return
				case "recovery":
					s.handleCatRecovery(w, r)
					return
				case "segments":
					s.handleCatSegments(w, r)
					return
				case "thread_pool":
					s.handleCatThreadPool(w, r)
					return
				case "nodes":
					s.handleCatNodes(w, r)
					return
				case "master":
					s.handleCatMaster(w, r)
					return
				case "nodeattrs":
					s.handleCatNodeattrs(w, r)
					return
				case "plugins":
					s.handleCatPlugins(w, r)
					return
				case "templates", "index_templates":
					s.handleCatTemplatesRound58(w, r)
					return
				}
			}
			if (segs[0] == "_mapping" || segs[0] == "_mappings") && segs[1] == "field" {
				r.SetPathValue("fields", segs[2])
				s.handleGetFieldMapping(w, r)
				return
			}
			r.SetPathValue("index", segs[0])
			if segs[1] == "_ingest" && segs[2] == "_simulate" {
				s.handleSimulateIndexIngestRound57(w, r)
				return
			}
			if segs[1] == "_stats" {
				r.SetPathValue("metric", segs[2])
				s.handleIndexStatsR62Search(w, r)
				return
			}
			if segs[1] == "_alias" || segs[1] == "_aliases" {
				r.SetPathValue("name", segs[2])
				s.handleIndexAliasByName(w, r)
				return
			}
			if segs[1] == "_ilm" && segs[2] == "explain" {
				s.handleILMExplain(w, r)
				return
			}
			if segs[1] == "_ilm" && segs[2] == "remove" {
				s.handleILMRemovePolicy(w, r)
				return
			}
			if segs[1] == "_ilm" && segs[2] == "retry" {
				s.handleILMRetry(w, r)
				return
			}
			if segs[1] == "_doris" && segs[2] == "explain" {
				s.handleDorisExplain(w, r)
				return
			}
			if segs[1] == "_doris" && segs[2] == "ddl" {
				s.handleDorisDDL(w, r)
				return
			}
			if segs[1] == "_doris" && segs[2] == "slowlog" {
				s.handleDorisSlowlog(w, r)
				return
			}
			if segs[1] == "_doris" && segs[2] == "promote" {
				s.handleDorisPromoteField(w, r)
				return
			}
			if segs[1] == "_validate" && segs[2] == "query" {
				s.handleValidateQuery(w, r)
				return
			}
			if segs[1] == "_rollover" {
				r.SetPathValue("alias", segs[0])
				r.SetPathValue("new_index", segs[2])
				s.handleRolloverR62Search(w, r)
				return
			}
			if segs[1] == "_settings" {
				r.SetPathValue("name", segs[2])
				s.handleIndexSettings(w, r)
				return
			}
			if segs[1] == "_mapping" || segs[1] == "_mappings" {
				r.SetPathValue("type", segs[2])
				switch r.Method {
				case http.MethodGet, http.MethodHead:
					s.handleGetMapping(w, r)
				case http.MethodPut, http.MethodPost:
					s.handlePutMapping(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				}
				return
			}
			if (segs[1] == "_doc" || !isReservedActionEndpointSegment(segs[1])) && (segs[2] == "_search" || segs[2] == "_msearch" || segs[2] == "_mpercolate" || segs[2] == "_mget" || segs[2] == "_bulk" || segs[2] == "_count" || segs[2] == "_mtermvectors" || segs[2] == "_mtermvector") {
				r2 := withLegacyDocType(r, segs[1])
				switch segs[2] {
				case "_search":
					s.handleSearch(w, r2)
				case "_msearch":
					s.handleMSearch(w, r2)
				case "_mpercolate":
					s.handleMPercolate(w, r2)
				case "_mget":
					s.handleMGet(w, r2)
				case "_bulk":
					s.handleBulk(w, r2)
				case "_count":
					s.handleCount(w, r2)
				case "_mtermvectors", "_mtermvector":
					s.handleMTermVectors(w, r2)
				}
				return
			}
			if segs[1] == "_block" {
				r.SetPathValue("block", segs[2])
				s.handleAddIndexBlock(w, r)
				return
			}
			r.SetPathValue("id", segs[2])
			switch segs[1] {
			case "_doc":
				switch r.Method {
				case http.MethodPut, http.MethodPost:
					s.handlePutDoc(w, r)
				case http.MethodGet:
					s.handleGetDoc(w, r)
				case http.MethodHead:
					s.handleHeadDoc(w, r)
				case http.MethodDelete:
					s.handleDeleteDoc(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			case "_create":
				switch r.Method {
				case http.MethodPut, http.MethodPost:
					s.handlePutDoc(w, r)
				default:
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			case "_update":
				if r.Method == http.MethodPost {
					s.handleUpdateDoc(w, r)
				} else {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			case "_source":
				if r.Method == http.MethodGet || r.Method == http.MethodHead {
					s.handleGetSource(w, r)
				} else {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			case "_explain":
				s.handleExplainDoc(w, r)
			case "_termvectors", "_termvector":
				s.handleTermVectors(w, r)
			case "_clone", "_shrink", "_split":
				if r.Method == http.MethodPost || r.Method == http.MethodPut {
					r.SetPathValue("target", segs[2])
					s.handleResizeOrCloneIndexR63(w, r, segs[0], segs[1])
				} else {
					writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
				}
			default:
				if !isReservedActionEndpointSegment(segs[1]) || (segs[1] == "_all" && !s.isES8Mode(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
					r2 := withLegacyDocType(r, segs[1])
					switch r.Method {
					case http.MethodPut, http.MethodPost:
						s.handlePutDoc(w, r2)
					case http.MethodGet:
						s.handleGetDoc(w, r2)
					case http.MethodHead:
						s.handleHeadDoc(w, r2)
					case http.MethodDelete:
						s.handleDeleteDoc(w, r2)
					default:
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
					}
					return
				}
				writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			}

		case 4:
			if segs[0] == "_scripts" && segs[1] == "painless" && segs[2] == "_context" {
				r.SetPathValue("context", segs[3])
				s.handlePainlessContextDetailRound61(w, r)
				return
			}
			if segs[0] == "_snapshot" {
				r.SetPathValue("repository", segs[1])
				r.SetPathValue("snapshot", segs[2])
				r.SetPathValue("action", segs[3])
				s.handleSnapshotItemAction(w, r)
				return
			}
			if segs[0] == "_slm" && segs[1] == "policy" && segs[3] == "_execute" {
				r.SetPathValue("policy_id", segs[2])
				s.handleSLMExecutePolicy(w, r)
				return
			}
			if segs[0] == "_watcher" && segs[1] == "watch" {
				r.SetPathValue("id", segs[2])
				r.SetPathValue("action", segs[3])
				s.handleWatcherWatchAction(w, r)
				return
			}
			if segs[0] == "_cluster" && segs[1] == "state" {
				s.handleClusterStateRound60(w, r, segs)
				return
			}
			if segs[0] == "_cluster" && segs[1] == "stats" {
				s.handleClusterStatsRound60(w, r, segs)
				return
			}
			if segs[0] == "_nodes" {
				s.handleNodesRound60(w, r, segs)
				return
			}
			if (segs[0] == "_mapping" || segs[0] == "_mappings") && segs[2] == "field" {
				r.SetPathValue("type", segs[1])
				r.SetPathValue("fields", segs[3])
				s.handleGetFieldMapping(w, r)
				return
			}
			if (segs[1] == "_mapping" || segs[1] == "_mappings") && segs[2] == "field" {
				r.SetPathValue("index", segs[0])
				r.SetPathValue("fields", segs[3])
				s.handleGetFieldMapping(w, r)
				return
			}
			if segs[0] == "_ingest" && segs[1] == "pipeline" && segs[3] == "_simulate" {
				r.SetPathValue("id", segs[2])
				s.handleSimulateIngestPipeline(w, r)
				return
			}
			if segs[0] == "_enrich" && segs[1] == "policy" && segs[3] == "_execute" {
				r.SetPathValue("name", segs[2])
				r.SetPathValue("action", "_execute")
				s.handleEnrichAPI(w, r)
				return
			}
			if segs[1] == "_explain" && segs[3] == "_explain" {
				r.SetPathValue("index", segs[0])
				r.SetPathValue("id", segs[2])
				s.handleExplainDoc(w, r)
				return
			}
			if segs[1] == "_doc" || !isReservedActionEndpointSegment(segs[1]) || (segs[1] == "_all" && !s.isES8Mode(r) && segs[3] == "_source") {
				r2 := withLegacyDocType(r, segs[1])
				r2.SetPathValue("index", segs[0])
				r2.SetPathValue("id", segs[2])
				switch segs[3] {
				case "_update":
					if r.Method == http.MethodPost {
						s.handleUpdateDoc(w, r2)
					} else {
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
					}
					return
				case "_source":
					if r.Method == http.MethodGet || r.Method == http.MethodHead {
						s.handleGetSource(w, r2)
					} else {
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
					}
					return
				case "_create":
					if r.Method == http.MethodPut || r.Method == http.MethodPost {
						s.handlePutDoc(w, r2)
					} else {
						writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
					}
					return
				case "_explain":
					s.handleExplainDoc(w, r2)
					return
				case "_termvectors", "_termvector":
					s.handleTermVectors(w, r2)
					return
				}
			}
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

		case 5:
			if segs[0] == "_nodes" {
				s.handleNodesRound60(w, r, segs)
				return
			}
			if (segs[1] == "_mapping" || segs[1] == "_mappings") && segs[3] == "field" {
				r.SetPathValue("index", segs[0])
				r.SetPathValue("type", segs[2])
				r.SetPathValue("fields", segs[4])
				s.handleGetFieldMapping(w, r)
				return
			}
			if segs[0] == "_watcher" && segs[1] == "watch" && segs[3] == "_ack" {
				r.SetPathValue("id", segs[2])
				r.SetPathValue("action", "_ack")
				r.SetPathValue("action_id", segs[4])
				s.handleWatcherWatchAction(w, r)
				return
			}
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

		case 6:
			if segs[1] == "_mvt" {
				r.SetPathValue("index", segs[0])
				r.SetPathValue("field", segs[2])
				r.SetPathValue("zoom", segs[3])
				r.SetPathValue("x", segs[4])
				r.SetPathValue("y", segs[5])
				s.handleMVT(w, r)
				return
			}
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)

		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		}
	}))
	return &serverHTTPHandlerR66{
		srv:     s,
		handler: wrapped,
	}
}

func (s *Server) handleRootHandshake(w http.ResponseWriter, r *http.Request) {
	verNum := s.effectiveClusterESVersionNumber(r)
	if s.ESDistribution() == "opensearch" {
		luceneVer := "9.10.0"
		minIdxVer := "7.0.0"
		if strings.HasPrefix(verNum, "3.") {
			luceneVer = "10.1.0"
			minIdxVer = "2.0.0"
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"name":         "doris-es-proxy",
			"cluster_name": "apache-doris-search-cluster",
			"cluster_uuid": "doris-es-0000-0000-0000-000000000001",
			"version": map[string]any{
				"distribution":                        "opensearch",
				"number":                              verNum,
				"build_type":                          "tar",
				"build_hash":                          "doris4x",
				"build_date":                          "2021-01-13T00:42:12.435326Z",
				"build_snapshot":                      false,
				"lucene_version":                      luceneVer,
				"minimum_wire_compatibility_version":  "7.10.0",
				"minimum_index_compatibility_version": minIdxVer,
			},
			"tagline": "The OpenSearch Project: https://opensearch.org/",
		})
		return
	}
	minWire := "6.8.0"
	minIdx := "6.0.0-beta1"
	luceneVer := "9.10.0"
	if s.isES9Mode(r) {
		minWire = "8.18.0"
		minIdx = "8.0.0"
		luceneVer = "10.1.0"
	} else if s.isES8Mode(r) {
		minWire = "7.17.0"
		minIdx = "7.0.0"
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"name":         "doris-es-proxy",
		"cluster_name": "apache-doris-search-cluster",
		"cluster_uuid": "doris-es-0000-0000-0000-000000000001",
		"version": map[string]any{
			"number":                              verNum,
			"build_flavor":                        "default",
			"build_type":                          "tar",
			"build_hash":                          "doris4x",
			"build_date":                          "2021-01-13T00:42:12.435326Z",
			"build_snapshot":                      false,
			"lucene_version":                      luceneVer,
			"minimum_wire_compatibility_version":  minWire,
			"minimum_index_compatibility_version": minIdx,
		},
		"tagline": "You Know, for Search",
	})
}

func (s *Server) handleClusterHealth(w http.ResponseWriter, r *http.Request) {
	s.handleClusterHealthR62Search(w, r)
}

func flattenSettingsInput(prefix string, src map[string]any, out map[string]any) {
	for k, v := range src {
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		if subMap, ok := v.(map[string]any); ok {
			if len(subMap) == 0 {
				out[fullKey] = nil
			} else {
				flattenSettingsInput(fullKey, subMap, out)
			}
			continue
		}
		out[fullKey] = v
	}
}

func applyFlatSettingsToStore(store map[string]any, rawSection any) {
	secMap, ok := rawSection.(map[string]any)
	if !ok || secMap == nil {
		return
	}
	flat := make(map[string]any)
	flattenSettingsInput("", secMap, flat)
	for k, v := range flat {
		if v == nil {
			delete(store, k)
			dotPrefix := k + "."
			for existingKey := range store {
				if strings.HasPrefix(existingKey, dotPrefix) {
					delete(store, existingKey)
				}
			}
		} else if arr, isArr := v.([]any); isArr {
			strArr := make([]string, 0, len(arr))
			for _, elem := range arr {
				strArr = append(strArr, fmt.Sprintf("%v", elem))
			}
			store[k] = strArr
		} else if strArr, isStrArr := v.([]string); isStrArr {
			store[k] = append([]string(nil), strArr...)
		} else {
			store[k] = fmt.Sprintf("%v", v)
		}
	}
}

func formatSettingsMap(flat map[string]any, asFlat bool) map[string]any {
	if asFlat {
		out := make(map[string]any, len(flat))
		for k, v := range flat {
			out[k] = v
		}
		return out
	}
	out := make(map[string]any)
	for k, v := range flat {
		parts := strings.Split(k, ".")
		curr := out
		for i := 0; i < len(parts)-1; i++ {
			p := parts[i]
			next, ok := curr[p].(map[string]any)
			if !ok {
				next = make(map[string]any)
				curr[p] = next
			}
			curr = next
		}
		curr[parts[len(parts)-1]] = v
	}
	return out
}

func (s *Server) handleClusterSettings(w http.ResponseWriter, r *http.Request) {
	flatSettings := isTruthyBoolQueryParam(r, "flat_settings")
	includeDefaults := isTruthyBoolQueryParam(r, "include_defaults")

	if r.Method == http.MethodPut {
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var reqMap map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &reqMap); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if reqMap != nil {
			if pm, ok := reqMap["persistent"].(map[string]any); ok {
				if st, et, er := ValidateDynamicClusterSettingsSectionRound62("persistent", pm); st != 0 {
					writeESError(w, st, et, er)
					return
				}
			}
			if tm, ok := reqMap["transient"].(map[string]any); ok {
				if st, et, er := ValidateDynamicClusterSettingsSectionRound62("transient", tm); st != 0 {
					writeESError(w, st, et, er)
					return
				}
			}
		}
		s.mu.Lock()
		if s.clusterPersistentSettings == nil {
			s.clusterPersistentSettings = make(map[string]any)
		}
		if s.clusterTransientSettings == nil {
			s.clusterTransientSettings = make(map[string]any)
		}
		applyFlatSettingsToStore(s.clusterPersistentSettings, reqMap["persistent"])
		applyFlatSettingsToStore(s.clusterTransientSettings, reqMap["transient"])
		persOut := formatSettingsMap(s.clusterPersistentSettings, flatSettings)
		transOut := formatSettingsMap(s.clusterTransientSettings, flatSettings)
		s.mu.Unlock()
		s.persistClusterSettingsCatalogR71(r.Context())
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"acknowledged": true,
			"persistent":   persOut,
			"transient":    transOut,
		})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	s.mu.RLock()
	persOut := formatSettingsMap(s.clusterPersistentSettings, flatSettings)
	transOut := formatSettingsMap(s.clusterTransientSettings, flatSettings)
	s.mu.RUnlock()
	resp := map[string]any{
		"persistent": persOut,
		"transient":  transOut,
	}
	if includeDefaults {
		staticPathRepos, staticAllowedURLs := s.getStaticRepoDefaultsR66()
		resp["defaults"] = formatSettingsMap(map[string]any{
			"cluster.routing.allocation.enable": "all",
			"node.attr.testattr":                "test",
			"path.repo":                         staticPathRepos,
			"repositories.url.allowed_urls":     staticAllowedURLs,
		}, flatSettings)
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func extractDefaultPipelineFromSettings(settings map[string]any) (string, bool) {
	if len(settings) == 0 {
		return "", false
	}
	if inner, ok := settings["settings"].(map[string]any); ok {
		settings = inner
	}
	if v, ok := settings["default_pipeline"].(string); ok {
		return strings.TrimSpace(v), true
	}
	if v, ok := settings["index.default_pipeline"].(string); ok {
		return strings.TrimSpace(v), true
	}
	if idxObj, ok := settings["index"].(map[string]any); ok {
		if v, ok := idxObj["default_pipeline"].(string); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func extractFinalPipelineFromSettings(settings map[string]any) (string, bool) {
	if len(settings) == 0 {
		return "", false
	}
	if inner, ok := settings["settings"].(map[string]any); ok {
		settings = inner
	}
	if v, ok := settings["final_pipeline"].(string); ok {
		return strings.TrimSpace(v), true
	}
	if v, ok := settings["index.final_pipeline"].(string); ok {
		return strings.TrimSpace(v), true
	}
	if idxObj, ok := settings["index"].(map[string]any); ok {
		if v, ok := idxObj["final_pipeline"].(string); ok {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func (s *Server) resolveEffectivePipeline(indexName, reqPipeline, itemPipeline string) string {
	if p := strings.TrimSpace(reqPipeline); p != "" {
		if p == "_none" || p == "none" {
			return ""
		}
		return p
	}
	if p := strings.TrimSpace(itemPipeline); p != "" {
		if p == "_none" || p == "none" {
			return ""
		}
		return p
	}
	s.mu.RLock()
	defPipe, hasPipe := s.indexDefaultPipelines[indexName]
	_, hasIdx := s.indices[indexName]
	s.mu.RUnlock()
	if !hasPipe && !hasIdx {
		if resolved, _, wErr := s.resolveWriteIndexWithFilter(indexName); wErr == nil && resolved != "" && resolved != indexName {
			s.mu.RLock()
			defPipe, hasPipe = s.indexDefaultPipelines[resolved]
			_, hasIdx = s.indices[resolved]
			s.mu.RUnlock()
		}
		if !hasPipe && !hasIdx {
			if resolved := s.resolveIndexName(indexName); resolved != "" && resolved != indexName {
				s.mu.RLock()
				defPipe, hasPipe = s.indexDefaultPipelines[resolved]
				_, hasIdx = s.indices[resolved]
				s.mu.RUnlock()
			}
		}
	}
	if !hasPipe && !hasIdx {
		_ = s.syncCatalogFromBackend(context.Background())
		s.mu.RLock()
		defPipe, hasPipe = s.indexDefaultPipelines[indexName]
		_, hasIdx = s.indices[indexName]
		if !hasPipe && !hasIdx {
			_, tplDef, hasTplDef, _, _, _ := s.matchingTemplateConfigLocked(indexName)
			if hasTplDef {
				defPipe = tplDef
			}
		}
		s.mu.RUnlock()
	}
	if defPipe == "_none" || defPipe == "none" {
		return ""
	}
	return defPipe
}

func (s *Server) resolveFinalPipeline(indexName string) string {
	s.mu.RLock()
	finPipe, hasPipe := s.indexFinalPipelines[indexName]
	_, hasIdx := s.indices[indexName]
	s.mu.RUnlock()
	if !hasPipe && !hasIdx {
		if resolved, _, wErr := s.resolveWriteIndexWithFilter(indexName); wErr == nil && resolved != "" && resolved != indexName {
			s.mu.RLock()
			finPipe, hasPipe = s.indexFinalPipelines[resolved]
			_, hasIdx = s.indices[resolved]
			s.mu.RUnlock()
		}
		if !hasPipe && !hasIdx {
			if resolved := s.resolveIndexName(indexName); resolved != "" && resolved != indexName {
				s.mu.RLock()
				finPipe, hasPipe = s.indexFinalPipelines[resolved]
				_, hasIdx = s.indices[resolved]
				s.mu.RUnlock()
			}
		}
	}
	if !hasPipe && !hasIdx {
		_ = s.syncCatalogFromBackend(context.Background())
		s.mu.RLock()
		finPipe, hasPipe = s.indexFinalPipelines[indexName]
		_, hasIdx = s.indices[indexName]
		if !hasPipe && !hasIdx {
			_, _, _, tplFin, hasTplFin, _ := s.matchingTemplateConfigLocked(indexName)
			if hasTplFin {
				finPipe = tplFin
			}
		}
		s.mu.RUnlock()
	}
	if finPipe == "_none" || finPipe == "none" {
		return ""
	}
	return finPipe
}

func extractCustomIndexSettings(settings map[string]any) map[string]any {
	if len(settings) == 0 {
		return nil
	}
	root := settings
	if inner, ok := root["settings"].(map[string]any); ok {
		root = inner
	}
	flat := make(map[string]any)
	flattenSettingsInput("", root, flat)
	normalized := make(map[string]any, len(flat))
	for k, v := range flat {
		cleanKey := strings.TrimPrefix(k, "index.")
		if cleanKey == "" {
			continue
		}
		normalized[cleanKey] = v
	}
	return normalized
}

func matchesSettingNameFilter(nameFilter string, shortKey string) bool {
	if nameFilter == "" || nameFilter == "*" || nameFilter == "_all" {
		return true
	}
	fullKey := "index." + shortKey
	if matchMultiWildcardWithExclusions(nameFilter, shortKey) || matchMultiWildcardWithExclusions(nameFilter, fullKey) {
		return true
	}
	for _, pat := range strings.Split(nameFilter, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" || strings.HasPrefix(pat, "-") {
			continue
		}
		if strings.HasPrefix(shortKey, pat+".") || strings.HasPrefix(fullKey, pat+".") {
			return true
		}
	}
	return false
}

func formatIndexSettingsOutput(shortFlat map[string]any, flatSettings bool) map[string]any {
	if flatSettings {
		out := make(map[string]any, len(shortFlat))
		for k, v := range shortFlat {
			out["index."+k] = v
		}
		return out
	}
	if len(shortFlat) == 0 {
		return map[string]any{}
	}
	return map[string]any{
		"index": formatSettingsMap(shortFlat, false),
	}
}

func (s *Server) handleIndexSettings(w http.ResponseWriter, r *http.Request) {
	rawIndex := r.PathValue("index")
	validTargets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(validTargets) > 0 {
		rawPat := rawIndex
		if strings.TrimSpace(rawPat) == "" {
			rawPat = "*"
		}
		neededSettingsPrivs := []string{"read", "view_index_metadata", "manage"}
		if r.Method == http.MethodPut {
			neededSettingsPrivs = []string{"manage"}
		}
		var okAuth bool
		validTargets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawPat, validTargets, neededSettingsPrivs)
		if !okAuth {
			return
		}
	}

	if r.Method == http.MethodPut {
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			var settings map[string]any
			dec := json.NewDecoder(bytes.NewReader(bodyBytes))
			dec.UseNumber()
			if err := dec.Decode(&settings); err != nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", "Failed to parse content to map")
				return
			}
			defPipe, hasDef := extractDefaultPipelineFromSettings(settings)
			finPipe, hasFin := extractFinalPipelineFromSettings(settings)
			for _, pName := range []string{defPipe, finPipe} {
				if pName != "" && pName != "_none" && pName != "none" {
					s.mu.RLock()
					_, exists := s.pipelines[pName]
					s.mu.RUnlock()
					if !exists {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Pipeline ["+pName+"] is not defined")
						return
					}
				}
			}
			customFlat := extractCustomIndexSettings(settings)
			isOnlyBlocksUpdate := !hasDef && !hasFin && len(customFlat) > 0
			for k := range customFlat {
				if !strings.HasPrefix(k, "blocks.") {
					isOnlyBlocksUpdate = false
					break
				}
			}
			if !isOnlyBlocksUpdate {
				if _, reason := s.findMetadataBlockedTargetIndex(validTargets, false); reason != "" {
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
			}
			if len(customFlat) > 0 {
				if anSt, anET, anER := s.validateIndexAnalysisSettingsR62Search(settings); anSt != 0 {
					writeESError(w, anSt, anET, anER)
					return
				}
				for _, tlogKey := range []string{"translog.retention.age", "translog.retention.size"} {
					if rawV, hasTlog := customFlat[tlogKey]; hasTlog {
						if s.isES8Mode(r) {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("unknown setting [index.%s] please check that any required plugins are installed, or check the breaking changes documentation for removed settings", tlogKey))
							return
						}
						if rawV != nil {
							emitESDeprecationWarningRound61(w, s, r,
								"Translog retention settings [index.translog.retention.age] and [index.translog.retention.size] are deprecated and effectively ignored. They will be removed in a future version.")
							break
						}
					}
				}
				probe := schema.CompileIndexSchema(s.dorisDB, "_probe", nil)
				if err := parseAndApplyIndexMappingSettingsRound59(settings, probe); err != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
					return
				}
				if rawTM, hasTM := customFlat["top_metrics_max_size"]; hasTM && rawTM != nil {
					if _, err := parseSettingStrictIntRound59(rawTM, "index.top_metrics_max_size", 1); err != nil {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
						return
					}
				}
			}
			preserveExisting := isTruthyBoolQueryParam(r, "preserve_existing")
			type tsdbUpdateInfo struct {
				hasEndTime bool
				endTime    string
			}
			tsdbUpdates := make(map[string]tsdbUpdateInfo, len(validTargets))
			if len(customFlat) > 0 {
				s.mu.RLock()
				for _, indexName := range validTargets {
					idxSchema := s.indices[indexName]
					curCustom := s.indexCustomSettings[indexName]
					isClosed := s.closedIndices[indexName]
					for _, nonDyn := range []string{"mode", "routing_path", "time_series.start_time"} {
						val, touched := customFlat[nonDyn]
						if !touched || val == nil {
							continue
						}
						if preserveExisting {
							if _, hasExisting := curCustom[nonDyn]; hasExisting {
								continue
							}
						}
						s.mu.RUnlock()
						if isClosed {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("final %s setting [index.%s], not updateable", indexName, nonDyn))
						} else {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
								fmt.Sprintf("Can't update non dynamic settings [[index.%s]] for open indices [[%s/%s]]", nonDyn, indexName, indexName))
						}
						return
					}
					preview := make(map[string]any, len(curCustom)+len(customFlat)+4)
					for k, v := range curCustom {
						preview[k] = v
					}
					effMode := "standard"
					if idxSchema != nil && idxSchema.IndexMode != "" {
						effMode = idxSchema.IndexMode
					} else if curMode, okM := curCustom["mode"]; okM && curMode != nil {
						if ms := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", curMode))); ms != "" {
							effMode = ms
						}
					}
					if _, hasMode := preview["mode"]; !hasMode && effMode != "" && effMode != "standard" {
						preview["mode"] = effMode
					}
					if idxSchema != nil {
						if _, hasRP := preview["routing_path"]; !hasRP && len(idxSchema.RoutingPath) > 0 {
							preview["routing_path"] = append([]string(nil), idxSchema.RoutingPath...)
						}
						if _, hasST := preview["time_series.start_time"]; !hasST && idxSchema.TimeSeriesStartTime != "" {
							preview["time_series.start_time"] = idxSchema.TimeSeriesStartTime
						}
						if _, hasET := preview["time_series.end_time"]; !hasET && idxSchema.TimeSeriesEndTime != "" {
							preview["time_series.end_time"] = idxSchema.TimeSeriesEndTime
						}
					}
					for k, v := range customFlat {
						if k == "default_pipeline" || k == "final_pipeline" {
							continue
						}
						if preserveExisting {
							if _, hasExisting := preview[k]; hasExisting || k == "number_of_replicas" || k == "number_of_shards" {
								continue
							}
						}
						if v == nil {
							delete(preview, k)
						} else {
							preview[k] = normalizeCustomSettingValue(v)
						}
					}
					if pm, okPM := preview["mode"]; okPM && pm != nil {
						if pms := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", pm))); pms != "" {
							effMode = pms
						}
					}
					if err := schema.ValidateIndexModeSettingsUpdate(effMode, preview); err != nil {
						s.mu.RUnlock()
						et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
						writeESError(w, http.StatusBadRequest, et, er)
						return
					}
					if effMode == "time_series" {
						if nextET, hasET := customFlat["time_series.end_time"]; hasET {
							skipPreserve := false
							if preserveExisting {
								if _, hasExisting := curCustom["time_series.end_time"]; hasExisting {
									skipPreserve = true
								} else if idxSchema != nil && idxSchema.TimeSeriesEndTime != "" {
									skipPreserve = true
								}
							}
							if !skipPreserve {
								if nextET != nil {
									curET := any("")
									if idxSchema != nil && idxSchema.TimeSeriesEndTime != "" {
										curET = idxSchema.TimeSeriesEndTime
									} else if ce, okCE := curCustom["time_series.end_time"]; okCE && ce != nil {
										curET = ce
									}
									if err := schema.ValidateTSDBEndTimeUpdate(curET, nextET); err != nil {
										s.mu.RUnlock()
										et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
										writeESError(w, http.StatusBadRequest, et, er)
										return
									}
									tsdbUpdates[indexName] = tsdbUpdateInfo{
										hasEndTime: true,
										endTime:    strings.TrimSpace(fmt.Sprintf("%v", normalizeCustomSettingValue(nextET))),
									}
								} else {
									tsdbUpdates[indexName] = tsdbUpdateInfo{hasEndTime: true, endTime: ""}
								}
							}
						}
					}
				}
				s.mu.RUnlock()
			}
			for _, indexName := range validTargets {
				s.mu.Lock()
				if s.indexCustomSettings == nil {
					s.indexCustomSettings = make(map[string]map[string]any)
				}
				if s.indexCustomSettings[indexName] == nil {
					s.indexCustomSettings[indexName] = make(map[string]any)
				}
				for k, v := range customFlat {
					if k == "default_pipeline" || k == "final_pipeline" {
						continue
					}
					if preserveExisting {
						if _, hasExisting := s.indexCustomSettings[indexName][k]; hasExisting || k == "number_of_replicas" || k == "number_of_shards" {
							continue
						}
					}
					if v == nil {
						delete(s.indexCustomSettings[indexName], k)
					} else {
						s.indexCustomSettings[indexName][k] = normalizeCustomSettingValue(v)
					}
				}
				if hasDef {
					if defPipe == "" {
						delete(s.indexDefaultPipelines, indexName)
					} else {
						s.indexDefaultPipelines[indexName] = defPipe
					}
				}
				if hasFin {
					if finPipe == "" {
						delete(s.indexFinalPipelines, indexName)
					} else {
						s.indexFinalPipelines[indexName] = finPipe
					}
				}
				idxSchema := s.indices[indexName]
				var updatedSchema *schema.IndexSchema
				if idxSchema != nil {
					clonedBase := idxSchema.CloneIndexSchema()
					var resetSpec *esast.MappingSpec
					if clonedBase.RawMapping != nil {
						resetSpec = clonedBase.RawMapping
					}
					freshDefaults := schema.CompileIndexSchema(s.dorisDB, indexName, resetSpec)
					cloned := idxSchema.CloneIndexSchema()
					cloned.CopyIndexMappingSettingsFrom(freshDefaults)
					_ = parseAndApplyIndexMappingSettingsRound59(s.indexCustomSettings[indexName], cloned)
					if tsInfo, okTS := tsdbUpdates[indexName]; okTS && tsInfo.hasEndTime {
						cloned.TimeSeriesEndTime = tsInfo.endTime
					}
					updatedSchema = cloned
					s.indices[indexName] = updatedSchema
				}
				s.mu.Unlock()
				if updatedSchema != nil {
					s.persistIndex(r.Context(), indexName, updatedSchema)
				}
			}
		}
		s.queryCache.InvalidateAll()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}

	flatSettings := isTruthyBoolQueryParam(r, "flat_settings")
	includeDefaults := isTruthyBoolQueryParam(r, "include_defaults")
	nameFilter := strings.TrimSpace(r.PathValue("name"))

	out := make(map[string]any, len(validTargets))
	s.mu.RLock()
	for _, indexName := range validTargets {
		defPipe := s.indexDefaultPipelines[indexName]
		finPipe := s.indexFinalPipelines[indexName]
		shortFlat := map[string]any{
			"number_of_shards":   "1",
			"number_of_replicas": "0",
			"provided_name":      indexName,
			"creation_date":      "1700000000000",
			"uuid":               indexName,
			"version.created":    "8120099",
		}
		if defPipe != "" {
			shortFlat["default_pipeline"] = defPipe
		}
		if finPipe != "" {
			shortFlat["final_pipeline"] = finPipe
		}
		for k, v := range s.indexCustomSettings[indexName] {
			shortFlat[k] = v
		}
		if nameFilter != "" {
			filtered := make(map[string]any)
			for k, v := range shortFlat {
				if matchesSettingNameFilter(nameFilter, k) {
					filtered[k] = v
				}
			}
			shortFlat = filtered
		}
		idxEntry := map[string]any{
			"settings": formatIndexSettingsOutput(shortFlat, flatSettings),
		}
		if includeDefaults {
			defFlat := map[string]any{
				"refresh_interval":  "1s",
				"max_result_window": "10000",
			}
			if nameFilter != "" {
				filteredDef := make(map[string]any)
				for k, v := range defFlat {
					if matchesSettingNameFilter(nameFilter, k) {
						filteredDef[k] = v
					}
				}
				defFlat = filteredDef
			}
			idxEntry["defaults"] = formatIndexSettingsOutput(defFlat, flatSettings)
		}
		out[indexName] = idxEntry
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSecurityAuthenticate(w http.ResponseWriter, r *http.Request) {
	s.handleSecurityAuthenticateR67(w, r)
}

func readRequestBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeESError(w, http.StatusRequestEntityTooLarge, "circuit_breaking_exception", "request body exceeded max allowed size: "+err.Error())
			return nil, false
		}
		writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to read request body: "+err.Error())
		return nil, false
	}
	return bodyBytes, true
}

func (s *Server) handleILMPolicy(w http.ResponseWriter, r *http.Request) {
	_ = s.syncCatalogFromBackend(r.Context())
	policy := strings.TrimSpace(r.PathValue("policy"))
	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if policy == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: lifecycle policy name is missing;")
			return
		}
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		var polObj map[string]any
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			if err := json.Unmarshal(bodyBytes, &polObj); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
		if polObj == nil {
			polObj = map[string]any{"policy": map[string]any{"phases": map[string]any{}}}
		}
		polInner, okInner := polObj["policy"].(map[string]any)
		if _, hasPolKey := polObj["policy"]; hasPolKey && !okInner {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "[policy] must be an object")
			return
		}
		if !okInner {
			polInner = polObj
		}
		if msg, validPol := validateILMPolicyBodyR64(polInner); !validPol {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", msg)
			return
		}
		s.mu.Lock()
		if s.ilmPolicies == nil {
			s.ilmPolicies = make(map[string]map[string]any)
		}
		ver := 1
		if existing, exists := s.ilmPolicies[policy]; exists {
			if v, okV := toInt64(existing["version"]); okV && v > 0 {
				ver = int(v) + 1
			}
		}
		storedPol := map[string]any{
			"version":       ver,
			"modified_date": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			"policy":        polInner,
		}
		s.ilmPolicies[policy] = storedPol
		s.mu.Unlock()
		s.persistILMPolicy(r.Context(), policy, storedPol)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodDelete:
		if policy == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: lifecycle policy name is missing;")
			return
		}
		s.mu.Lock()
		var toDelete []string
		if strings.ContainsAny(policy, "*?,") || strings.HasPrefix(policy, "-") || policy == "_all" {
			for k := range s.ilmPolicies {
				if matchMultiWildcardWithExclusions(policy, k) {
					toDelete = append(toDelete, k)
				}
			}
		} else if _, exists := s.ilmPolicies[policy]; exists {
			toDelete = []string{policy}
		}
		sort.Strings(toDelete)
		for _, k := range toDelete {
			if usedBy := s.collectIndicesUsingILMPolicyLockedR64(k); len(usedBy) > 0 {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Cannot delete policy [%s]. It is in use by one or more indices: [%s]", k, strings.Join(usedBy, ", ")))
				return
			}
		}
		for _, k := range toDelete {
			delete(s.ilmPolicies, k)
		}
		s.mu.Unlock()
		if len(toDelete) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "lifecycle policy ["+policy+"] does not exist")
			return
		}
		for _, k := range toDelete {
			s.deleteILMPolicyCatalog(r.Context(), k)
		}
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
	case http.MethodHead:
		if hasMultiWildcardPatternListR64(policy) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "wildcard only supports a single value, please use comma-separated values or a single wildcard value")
			return
		}
		if policy != "" {
			s.mu.RLock()
			exists := false
			if strings.ContainsAny(policy, "*?,") || strings.HasPrefix(policy, "-") || policy == "_all" {
				for k := range s.ilmPolicies {
					if matchMultiWildcardWithExclusions(policy, k) {
						exists = true
						break
					}
				}
			} else {
				_, exists = s.ilmPolicies[policy]
				if !exists {
					_, exists = builtinStackILMPolicyR68(policy)
				}
			}
			s.mu.RUnlock()
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet, "":
		if hasMultiWildcardPatternListR64(policy) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "wildcard only supports a single value, please use comma-separated values or a single wildcard value")
			return
		}
		s.mu.RLock()
		if policy != "" && policy != "_all" && policy != "*" {
			if strings.ContainsAny(policy, "*?,") || strings.HasPrefix(policy, "-") {
				for _, part := range strings.Split(policy, ",") {
					part = strings.TrimSpace(part)
					if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
						continue
					}
					if _, exists := s.ilmPolicies[part]; !exists {
						s.mu.RUnlock()
						writeESError(w, http.StatusNotFound, "resource_not_found_exception", "lifecycle policy ["+part+"] does not exist")
						return
					}
				}
				out := make(map[string]any)
				for k, v := range s.ilmPolicies {
					if matchMultiWildcardWithExclusions(policy, k) {
						out[k] = deepCloneDocMap(v)
					}
				}
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, out)
				return
			}
			if stored, exists := s.ilmPolicies[policy]; exists {
				cp := deepCloneDocMap(stored)
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{policy: cp})
				return
			}
			if builtinPol, okBuiltin := builtinStackILMPolicyR68(policy); okBuiltin {
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{policy: builtinPol})
				return
			}
			s.mu.RUnlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "lifecycle policy ["+policy+"] does not exist")
			return
		}
		out := make(map[string]any, len(s.ilmPolicies))
		for k, v := range s.ilmPolicies {
			out[k] = deepCloneDocMap(v)
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, out)
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleILMExplain(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	onlyManaged := isTruthyBoolQueryParam(r, "only_managed")
	onlyErrors := isTruthyBoolQueryParam(r, "only_errors")
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	var targets []string
	if rawIndex != "" {
		validTargets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
		targets = validTargets
	} else {
		targets = s.collectAllILMExplainTargetsR64()
	}
	indices := make(map[string]any, len(targets))
	s.mu.RLock()
	for _, idx := range targets {
		var owningDS map[string]any
		if dsName := s.findOwningDataStreamLockedR62Search(idx); dsName != "" {
			owningDS = s.dataStreams[dsName]
		}
		entry, managed, hasError := buildILMExplainIndexEntryR64(
			idx,
			s.indexCustomSettings[idx],
			owningDS,
			s.indices[idx],
			s.ilmPolicies,
		)
		if onlyManaged && !managed {
			continue
		}
		if onlyErrors && !hasError {
			continue
		}
		indices[idx] = entry
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"indices": indices})
}

func (s *Server) handleDataStream(w http.ResponseWriter, r *http.Request) {
	s.handleDataStreamR62Search(w, r)
}

func (s *Server) handleCatIndices(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	healthFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("health")))
	if healthFilter != "" && healthFilter != "green" && healthFilter != "yellow" && healthFilter != "red" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("No enum constant org.elasticsearch.cluster.health.ClusterHealthStatus.%s", strings.ToUpper(healthFilter)))
		return
	}
	rawEW := r.URL.Query().Get("expand_wildcards")
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(rawEW)
	if ewErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
		return
	}
	if strings.TrimSpace(rawEW) == "" {
		// _cat/indices defaults to open,closed (excluding hidden unless requested)
		ewOpen = true
		ewClosed = true
		ewHidden = false
	}

	_ = s.syncCatalogFromBackend(r.Context())
	pat := strings.TrimSpace(r.PathValue("index"))
	explicitDotPattern := false
	for _, tok := range strings.Split(pat, ",") {
		tok = strings.TrimSpace(tok)
		if strings.HasPrefix(tok, ".") {
			explicitDotPattern = true
			break
		}
	}
	if pat != "" && pat != "_all" && pat != "*" {
		s.mu.RLock()
		for _, tok := range strings.Split(pat, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
				continue
			}
			if okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, tok, []string{"monitor", "view_index_metadata", "read", "manage"}, true); !okAuth {
				s.mu.RUnlock()
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:monitor/stats] is unauthorized for index ["+tok+"]")
				return
			}
		}
		s.mu.RUnlock()
	}
	var names []string
	explicitNamedIdx := make(map[string]bool)
	if pat != "" && pat != "_all" && pat != "*" {
		if ewNone && strings.ContainsAny(pat, "*?") {
			if !r.URL.Query().Has("allow_no_indices") || isTruthyBoolQueryParam(r, "allow_no_indices") {
				names = nil
			} else {
				writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+pat+"]")
				return
			}
		} else {
			ignoreUnavail := isTruthyBoolQueryParam(r, "ignore_unavailable")
			s.mu.RLock()
			var missingConcrete string
			for _, tok := range strings.Split(pat, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "" || strings.HasPrefix(tok, "-") || strings.ContainsAny(tok, "*?") || tok == "_all" {
					continue
				}
				_, isIdx := s.indices[tok]
				aliasTargets, isAlias := s.aliases[tok]
				_, isDS := s.dataStreams[tok]
				if isIdx {
					explicitNamedIdx[tok] = true
				}
				if isAlias {
					for _, at := range aliasTargets {
						explicitNamedIdx[at] = true
					}
				}
				if isDS {
					for _, bi := range extractDataStreamBackingIndexNames(s.dataStreams[tok]) {
						explicitNamedIdx[bi] = true
					}
				}
				if !isIdx && !isAlias && !isDS && missingConcrete == "" {
					missingConcrete = tok
				}
			}
			s.mu.RUnlock()
			if missingConcrete != "" && !ignoreUnavail {
				writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+missingConcrete+"]")
				return
			}
			resolved, _ := s.resolveTargetIndicesWithOptions(pat, ewHidden || explicitDotPattern)
			seenResolved := make(map[string]bool, len(resolved)+len(explicitNamedIdx))
			for _, rn := range resolved {
				seenResolved[rn] = true
				names = append(names, rn)
			}
			for en := range explicitNamedIdx {
				if !seenResolved[en] {
					seenResolved[en] = true
					names = append(names, en)
				}
			}
		}
	} else if !ewNone {
		s.mu.RLock()
		names = make([]string, 0, len(s.indices))
		for name := range s.indices {
			names = append(names, name)
		}
		s.mu.RUnlock()
	}

	var telTables map[string]DorisTableDataTelemetry
	if r != nil && r.Method != http.MethodHead && !isTruthyBoolQueryParam(r, "help") {
		if tb, ok := s.backend.(TelemetryBackend); ok && tb != nil {
			if tel := tb.CollectClusterTelemetry(r.Context(), s.dorisDB); tel != nil {
				telTables = tel.Tables
			}
		}
	}

	sort.Strings(names)
	list := make([]map[string]any, 0, len(names))
	catPrivs := []string{"monitor", "view_index_metadata", "read", "manage"}
	for _, name := range names {
		isClosed := s.isIndexClosed(name)
		s.mu.RLock()
		okAuth, _ := s.callerAuthorizedForTargetLockedR69(r, name, catPrivs, true)
		if !okAuth {
			s.mu.RUnlock()
			continue
		}
		isHidden := s.isIndexExplicitlyHiddenLocked(name) || strings.HasPrefix(name, ".")
		creationMs := s.getIndexCreationDateMsLocked(name, 1700000000000)
		var dorisTbl string
		if sc := s.indices[name]; sc != nil {
			dorisTbl = sc.DorisTable
		}
		s.mu.RUnlock()
		isExplicitTarget := pat == name || explicitNamedIdx[name]
		if ewHidden && !ewOpen && !ewClosed {
			if !isHidden && !isExplicitTarget {
				continue
			}
		} else {
			if isClosed && !ewClosed && !isExplicitTarget {
				continue
			}
			if !isClosed && !ewOpen && !isExplicitTarget {
				continue
			}
			if isHidden && !ewHidden && !explicitDotPattern && !isExplicitTarget {
				continue
			}
		}

		numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(name)
		idxHealth := "green"
		if numReplicas > 0 {
			idxHealth = "yellow"
		}
		if healthFilter != "" && idxHealth != healthFilter {
			continue
		}

		idxStatus := "open"
		if isClosed {
			idxStatus = "close"
		}
		cdStr := strconv.FormatInt(creationMs, 10)
		cdsStr := time.UnixMilli(creationMs).UTC().Format("2006-01-02T15:04:05.000Z")
		uuidStr := catIndexUUID22(name)

		if isClosed {
			list = append(list, map[string]any{
				"health":               idxHealth,
				"status":               idxStatus,
				"index":                name,
				"uuid":                 uuidStr,
				"pri":                  strconv.Itoa(numShards),
				"rep":                  strconv.Itoa(numReplicas),
				"docs.count":           nil,
				"docs.deleted":         nil,
				"store.size":           nil,
				"pri.store.size":       nil,
				"dataset.size":         nil,
				"total.data_set.size":  nil,
				"creation.date":        cdStr,
				"creation.date.string": cdsStr,
			})
			continue
		}

		docsCount := "0"
		storeSize := "0b"
		if r != nil && r.Method != http.MethodHead && !isTruthyBoolQueryParam(r, "help") {
			cnt, bytesEst := s.computeLiveIndexDocCountAndStoreBytesRound59(r.Context(), name, true)
			if bytesEst == 0 && dorisTbl != "" && len(telTables) > 0 {
				if td, okTD := telTables[dorisTbl]; okTD {
					if td.SizeBytes > 0 {
						bytesEst = td.SizeBytes
					}
					if cnt == 0 && td.RowCount > 0 {
						cnt = td.RowCount
					}
				}
			}
			docsCount = strconv.FormatInt(cnt, 10)
			if bytesEst > 0 {
				storeSize = fmt.Sprintf("%db", bytesEst)
			}
		}
		list = append(list, map[string]any{
			"health":               idxHealth,
			"status":               idxStatus,
			"index":                name,
			"uuid":                 uuidStr,
			"pri":                  strconv.Itoa(numShards),
			"rep":                  strconv.Itoa(numReplicas),
			"docs.count":           docsCount,
			"docs.deleted":         "0",
			"store.size":           storeSize,
			"pri.store.size":       storeSize,
			"dataset.size":         storeSize,
			"total.data_set.size":  storeSize,
			"creation.date":        cdStr,
			"creation.date.string": cdsStr,
		})
	}
	defaultHeaders := []string{"health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"}
	if s.isES8Mode(r) {
		defaultHeaders = append(defaultHeaders, "dataset.size")
	}
	helpHeaders := []string{"health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size", "dataset.size", "total.data_set.size", "creation.date", "creation.date.string"}
	writeCatResponseWithHelpCols(w, r, defaultHeaders, helpHeaders, list)
}

func (s *Server) handleCatAliases(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if s.isES8Mode(r) && r != nil && r.URL != nil && r.URL.Query().Has("local") {
		val := strings.TrimSpace(r.URL.Query().Get("local"))
		if val == "" {
			val = "true"
		}
		emitESDeprecationWarningRound61(w, s, r,
			fmt.Sprintf("the [?local=%s] query parameter to cat-aliases requests has no effect and will be removed in a future version", val))
	}
	rawEW := r.URL.Query().Get("expand_wildcards")
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(rawEW)
	if ewErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
		return
	}
	if strings.TrimSpace(rawEW) == "" {
		ewOpen = true
		ewClosed = true
		ewHidden = true
	}
	_ = s.syncCatalogFromBackend(r.Context())
	namePattern := strings.TrimSpace(r.PathValue("name"))
	explicitDotAlias := false
	for _, tok := range strings.Split(namePattern, ",") {
		if strings.HasPrefix(strings.TrimSpace(tok), ".") {
			explicitDotAlias = true
			break
		}
	}
	s.mu.RLock()
	list := make([]map[string]any, 0)
	aliasNames := make([]string, 0, len(s.aliases))
	for alias := range s.aliases {
		aliasNames = append(aliasNames, alias)
	}
	sort.Strings(aliasNames)
	for _, alias := range aliasNames {
		if ewNone && (namePattern == "" || strings.ContainsAny(namePattern, "*?") || namePattern == "_all") {
			continue
		}
		if namePattern != "" && namePattern != "*" && namePattern != "_all" && !matchMultiWildcardWithExclusions(namePattern, alias) {
			continue
		}
		isAliasHidden := strings.HasPrefix(alias, ".")
		if isAliasHidden && !ewHidden && !explicitDotAlias && namePattern != alias {
			continue
		}
		targets := s.aliases[alias]
		metaByIdx := s.aliasMeta[alias]
		catPrivs := []string{"monitor", "view_index_metadata", "read", "manage"}
		okAliasAuth, _ := s.callerAuthorizedForTargetLockedR69(r, alias, catPrivs, true)
		for _, idx := range targets {
			if !okAliasAuth {
				if okIdxAuth, _ := s.callerAuthorizedForTargetLockedR69(r, idx, catPrivs, true); !okIdxAuth {
					continue
				}
			}
			isClosed := s.closedIndices[idx]
			isIdxHidden := s.isIndexExplicitlyHiddenLocked(idx) || strings.HasPrefix(idx, ".")
			if ewHidden && !ewOpen && !ewClosed {
				if !isAliasHidden && !isIdxHidden && namePattern != alias {
					continue
				}
			} else {
				if isClosed && !ewClosed {
					continue
				}
				if !isClosed && !ewOpen {
					continue
				}
				if isIdxHidden && !ewHidden && !explicitDotAlias && namePattern != alias {
					continue
				}
			}
			filterMark := "-"
			writeMark := "-"
			indexRouting := "-"
			searchRouting := "-"
			if metaByIdx != nil {
				m := metaByIdx[idx]
				if m.Filter != nil {
					filterMark = "*"
				}
				if m.IsWriteIndex != nil {
					if *m.IsWriteIndex {
						writeMark = "true"
					} else {
						writeMark = "false"
					}
				}
				if m.IndexRouting != "" {
					indexRouting = m.IndexRouting
				} else if m.Routing != "" {
					indexRouting = m.Routing
				}
				if m.SearchRouting != "" {
					searchRouting = m.SearchRouting
				} else if m.Routing != "" {
					searchRouting = m.Routing
				}
			}
			list = append(list, map[string]any{
				"alias":          alias,
				"index":          idx,
				"filter":         filterMark,
				"routing.index":  indexRouting,
				"routing.search": searchRouting,
				"is_write_index": writeMark,
			})
		}
	}
	s.mu.RUnlock()
	writeCatResponse(w, r, []string{"alias", "index", "filter", "routing.index", "routing.search", "is_write_index"}, list)
}

func (s *Server) handleCatRoot(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	endpoints := []string{
		"/_cat/allocation",
		"/_cat/shards",
		"/_cat/master",
		"/_cat/nodes",
		"/_cat/tasks",
		"/_cat/indices",
		"/_cat/segments",
		"/_cat/count",
		"/_cat/recovery",
		"/_cat/health",
		"/_cat/pending_tasks",
		"/_cat/aliases",
		"/_cat/thread_pool",
		"/_cat/plugins",
		"/_cat/fielddata",
		"/_cat/nodeattrs",
		"/_cat/repositories",
		"/_cat/snapshots",
		"/_cat/templates",
		"/_cat/component_templates",
		"/_cat/transforms",
		"/_cat/data_streams",
		"/_cat/ml_anomaly_detectors",
		"/_cat/ml_jobs",
		"/_cat/ml_datafeeds",
		"/_cat/ml_trained_models",
		"/_cat/ml_data_frame_analytics",
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "json") || strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, endpoints)
		return
	}
	ensureESCompatHeaders(w, r)
	body := []byte("=^.^=\n" + strings.Join(endpoints, "\n") + "\n")
	w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
	if r != nil && r.Method == http.MethodHead {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	isFlush := strings.HasSuffix(strings.Trim(r.URL.Path, "/"), "_flush") || strings.Contains(r.URL.Path, "/_flush/")
	var targets []string
	if rawIndex != "" {
		var ok bool
		targets, _, ok = s.resolveValidatedReadTargets(w, r, rawIndex)
		if !ok {
			return
		}
		if !s.ensureNoExplicitClosedTargetRound59(w, r, rawIndex) {
			return
		}
	} else {
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		for name := range s.indices {
			if !s.closedIndices[name] {
				targets = append(targets, name)
			}
		}
		s.mu.RUnlock()
		if !s.callerHasClusterPrivilegeR78(r, []string{"manage", "all"}) {
			var okAuth bool
			targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, "*", targets, []string{"write", "index", "create_index", "delete", "delete_index", "manage"})
			if !okAuth {
				return
			}
		}
	}
	_ = s.coalescer.FlushAll(r.Context())
	s.FlushPendingIndexSeqStates(r.Context())
	s.queryCache.InvalidateAll()
	totalShards := 0
	successfulShards := 0
	for _, t := range targets {
		if s.isIndexClosed(t) {
			continue
		}
		s.refreshAllIndexShardsRound60(t)
		if st := s.getOrCreateIndexLiveStats(t); st != nil {
			st.refreshTotal.Add(1)
			if isFlush {
				st.flushTotal.Add(1)
				markIndexFlushedRound61(s, t)
			}
		}
		numShards, numReplicas, _ := s.getIndexShardAndReplicaCounts(t)
		totalShards += numShards * (1 + numReplicas)
		successfulShards += numShards
	}
	if totalShards == 0 && !s.hasAuthoritativeIndexCatalog() {
		totalShards = 1
		successfulShards = 1
	}
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, append(append([]string(nil), targets...), rawIndex))
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"_shards": map[string]any{"total": totalShards, "successful": successfulShards, "failed": 0},
	})
}

type scrollCursor struct {
	Index        string              `json:"idx"`
	Req          esast.SearchRequest `json:"req"`
	LastSort     []any               `json:"after,omitempty"`
	Total        int64               `json:"tot,omitempty"`
	FetchedCount int64               `json:"fetched,omitempty"`
	Exhausted    bool                `json:"eof,omitempty"`
}

func extractRespTotalHits(resp map[string]any) int64 {
	if resp == nil {
		return 0
	}
	if hitsWrapper, ok := resp["hits"].(map[string]any); ok {
		switch tot := hitsWrapper["total"].(type) {
		case map[string]any:
			if v, okV := toInt64(tot["value"]); okV {
				return v
			}
		default:
			if v, okV := toInt64(tot); okV {
				return v
			}
		}
	}
	return 0
}

func extractRespReturnedHitsCount(resp map[string]any) int {
	if resp == nil {
		return 0
	}
	hitsWrapper, ok := resp["hits"].(map[string]any)
	if !ok {
		return 0
	}
	switch hs := hitsWrapper["hits"].(type) {
	case []map[string]any:
		return len(hs)
	case []any:
		return len(hs)
	}
	return 0
}

func trimRespHitsToMax(resp map[string]any, maxHits int) {
	if resp == nil || maxHits < 0 {
		return
	}
	hitsWrapper, ok := resp["hits"].(map[string]any)
	if !ok {
		return
	}
	switch hs := hitsWrapper["hits"].(type) {
	case []map[string]any:
		if len(hs) > maxHits {
			hitsWrapper["hits"] = hs[:maxHits]
		}
	case []any:
		if len(hs) > maxHits {
			hitsWrapper["hits"] = hs[:maxHits]
		}
	}
}

func encodeScrollCursorWithFetched(indexName string, req *esast.SearchRequest, lastSort []any, total, fetched int64, exhausted bool) string {
	var r esast.SearchRequest
	if req != nil {
		r = *req
	}
	c := scrollCursor{
		Index:        indexName,
		Req:          r,
		LastSort:     lastSort,
		Total:        total,
		FetchedCount: fetched,
		Exhausted:    exhausted,
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeScrollCursor(token string) (*scrollCursor, bool) {
	if token == "" || token == "doris-scroll-eof" {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, false
	}
	var c scrollCursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, false
	}
	if c.Index == "" && !c.Exhausted && len(c.LastSort) == 0 {
		return nil, false
	}
	return &c, true
}

func (s *Server) handleScroll(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodDelete {
		pathScrollID := strings.TrimSpace(r.PathValue("scroll_id"))
		queryScrollID := strings.TrimSpace(r.URL.Query().Get("scroll_id"))
		clearAll := false
		var ids []string
		appendSplitIDs := func(raw string) {
			for _, p := range strings.Split(raw, ",") {
				p = strings.TrimSpace(p)
				if p == "_all" {
					clearAll = true
				} else if p != "" {
					ids = append(ids, p)
				}
			}
		}
		hasBodyScrollID := false
		if trimmedBody := bytes.TrimSpace(bodyBytes); len(trimmedBody) > 0 {
			switch trimmedBody[0] {
			case '{':
				var body struct {
					ScrollID any `json:"scroll_id"`
				}
				if err := json.Unmarshal(trimmedBody, &body); err != nil {
					writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
					return
				}
				switch sid := body.ScrollID.(type) {
				case string:
					hasBodyScrollID = true
					appendSplitIDs(sid)
				case []any:
					hasBodyScrollID = true
					for _, elem := range sid {
						sVal, okS := elem.(string)
						if !okS {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scroll_id] elements must be strings")
							return
						}
						appendSplitIDs(sVal)
					}
				case nil:
				default:
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scroll_id] must be a string or array of strings")
					return
				}
			case '[':
				hasBodyScrollID = true
				var arr []string
				if err := json.Unmarshal(trimmedBody, &arr); err != nil {
					writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
					return
				}
				for _, elem := range arr {
					appendSplitIDs(elem)
				}
			default:
				hasBodyScrollID = true
				var rawStr string
				if err := json.Unmarshal(trimmedBody, &rawStr); err == nil {
					appendSplitIDs(rawStr)
				} else {
					appendSplitIDs(strings.Trim(string(trimmedBody), "\"'"))
				}
			}
		}
		if !hasBodyScrollID {
			if pathScrollID == "_all" || queryScrollID == "_all" {
				clearAll = true
			}
			if pathScrollID != "" && pathScrollID != "_all" {
				appendSplitIDs(pathScrollID)
			}
			if queryScrollID != "" && queryScrollID != "_all" {
				appendSplitIDs(queryScrollID)
			}
		}
		if !clearAll && len(ids) == 0 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: no scroll ids specified;")
			return
		}
		succeeded, numFreed := s.clearStatefulScrollForRequestR69(r, ids, clearAll)
		if !clearAll && !succeeded {
			missingID := ids[0]
			reason := "No search context found for id [" + missingID + "]"
			writeJSONWithRequest(w, r, http.StatusNotFound, map[string]any{
				"succeeded": false,
				"num_freed": numFreed,
				"error": map[string]any{
					"root_cause": []map[string]any{{
						"type":   "search_context_missing_exception",
						"reason": reason,
					}},
					"type":   "search_context_missing_exception",
					"reason": reason,
				},
				"status": http.StatusNotFound,
			})
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"succeeded": succeeded, "num_freed": numFreed})
		return
	}

	rawScrollTTL := strings.TrimSpace(r.URL.Query().Get("scroll"))
	scrollID := strings.TrimSpace(r.URL.Query().Get("scroll_id"))
	if scrollID == "" {
		scrollID = strings.TrimSpace(r.PathValue("scroll_id"))
	}
	if trimmedBody := bytes.TrimSpace(bodyBytes); len(trimmedBody) > 0 {
		switch trimmedBody[0] {
		case '{':
			var body struct {
				ScrollID any    `json:"scroll_id"`
				Scroll   string `json:"scroll"`
			}
			if err := json.Unmarshal(trimmedBody, &body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
			if strings.TrimSpace(body.Scroll) != "" {
				rawScrollTTL = strings.TrimSpace(body.Scroll)
			}
			switch v := body.ScrollID.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					scrollID = strings.TrimSpace(v)
				}
			case []any:
				if len(v) > 0 {
					scrollID = strings.TrimSpace(fmt.Sprintf("%v", v[0]))
				}
			case nil:
			default:
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scroll_id] must be a string")
				return
			}
		case '[':
			writeESError(w, http.StatusBadRequest, "parsing_exception", "scroll request body must be a JSON object or raw scroll_id string")
			return
		default:
			var rawStr string
			if errStr := json.Unmarshal(trimmedBody, &rawStr); errStr == nil && rawStr != "" {
				scrollID = strings.TrimSpace(rawStr)
			} else {
				scrollID = strings.TrimSpace(strings.Trim(string(trimmedBody), "\"'"))
			}
		}
	}
	var extendTTL time.Duration
	if rawScrollTTL != "" {
		ttl, err := parseESPositiveDuration(rawScrollTTL)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse [scroll] value [%s]: %v", rawScrollTTL, err))
			return
		}
		maxKeepAlive := 24 * time.Hour
		s.mu.RLock()
		if rawMax, okM := s.getClusterSettingStringLocked("search.max_keep_alive"); okM && strings.TrimSpace(rawMax) != "" {
			if parsedMax, mErr := parseESPositiveDuration(rawMax); mErr == nil && parsedMax > 0 {
				maxKeepAlive = parsedMax
			}
		}
		s.mu.RUnlock()
		if ttl > maxKeepAlive {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Keep alive for scroll (%s) is too large. It must be less than or equal to (%s). This limit can be set by changing the [search.max_keep_alive] cluster level setting.", rawScrollTTL, formatESDurationR61Admin(maxKeepAlive)))
			return
		}
		extendTTL = ttl
	}
	if scrollID == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: scrollId is missing;")
		return
	}
	s.executeStatefulScrollR61CRUD(w, r, scrollID, extendTTL)
}

func isTruthyBoolQueryParam(r *http.Request, key string) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	if !q.Has(key) {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(q.Get(key))) {
	case "", "true", "1":
		return true
	default:
		return false
	}
}

func parseOptionalBoolAny(v any) (bool, bool) {
	if v == nil {
		return false, false
	}
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		switch strings.ToLower(strings.TrimSpace(tv)) {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
	}
	return false, false
}

func extractLastHitSort(resp map[string]any) []any {
	hitsWrapper, ok := resp["hits"].(map[string]any)
	if !ok {
		return nil
	}
	switch hitList := hitsWrapper["hits"].(type) {
	case []map[string]any:
		if len(hitList) > 0 {
			if lastSort, ok := hitList[len(hitList)-1]["sort"].([]any); ok {
				return lastSort
			}
		}
	case []any:
		if len(hitList) > 0 {
			if lastHit, ok := hitList[len(hitList)-1].(map[string]any); ok {
				if lastSort, ok := lastHit["sort"].([]any); ok {
					return lastSort
				}
			}
		}
	}
	return nil
}

func matchesTemplateNamePatterns(name string, patterns []string) bool {
	matched := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "-") {
			if matchWildcardPattern(strings.TrimPrefix(pat, "-"), name) {
				return false
			}
			continue
		}
		if pat == "_all" || matchWildcardPattern(pat, name) {
			matched = true
		}
	}
	return matched
}

func (s *Server) handleIndexTemplate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	isComponent := strings.Contains(r.URL.Path, "_component_template")
	if isComponent {
		switch r.Method {
		case http.MethodPut, http.MethodPost:
			if name == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: name is missing;")
				return
			}
			var comp map[string]any
			bodyBytes, ok := readRequestBody(w, r)
			if !ok {
				return
			}
			if len(bytes.TrimSpace(bodyBytes)) > 0 {
				if err := json.Unmarshal(bodyBytes, &comp); err != nil {
					writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
					return
				}
			}
			if comp == nil {
				comp = map[string]any{}
			}
			if isTruthyBoolQueryParam(r, "create") {
				_ = s.syncCatalogFromBackend(r.Context())
				s.mu.RLock()
				_, exists := s.componentTemplates[name]
				s.mu.RUnlock()
				if exists {
					writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "component_template ["+name+"] already exists")
					return
				}
			}
			s.mu.Lock()
			s.componentTemplates[name] = comp
			s.mu.Unlock()
			s.persistComponentTemplate(r.Context(), name, comp)
			s.queryCache.InvalidateAll()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		case http.MethodHead:
			ensureESCompatHeaders(w, r)
			_ = s.syncCatalogFromBackend(r.Context())
			patterns := []string{"*"}
			if name != "" && name != "_all" {
				patterns = strings.Split(name, ",")
				for i := range patterns {
					patterns[i] = strings.TrimSpace(patterns[i])
				}
			}
			s.mu.RLock()
			ok := false
			if name != "" && name != "_all" && !strings.ContainsAny(name, "*?") && !strings.HasPrefix(name, "-") {
				ok = true
				for _, p := range patterns {
					if p == "" {
						continue
					}
					if _, exists := s.componentTemplates[p]; !exists {
						if _, okBuiltin := builtinStackComponentTemplateR68(p); !okBuiltin {
							ok = false
							break
						}
					}
				}
			} else {
				for k := range s.componentTemplates {
					if matchesTemplateNamePatterns(k, patterns) {
						ok = true
						break
					}
				}
			}
			s.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			_ = s.syncCatalogFromBackend(r.Context())
			patterns := []string{"*"}
			if name != "" && name != "_all" {
				patterns = strings.Split(name, ",")
				for i := range patterns {
					patterns[i] = strings.TrimSpace(patterns[i])
				}
			}
			s.mu.RLock()
			var matchedNames []string
			for k := range s.componentTemplates {
				if matchesTemplateNamePatterns(k, patterns) {
					matchedNames = append(matchedNames, k)
				}
			}
			sort.Strings(matchedNames)
			list := make([]map[string]any, 0, len(matchedNames))
			for _, k := range matchedNames {
				list = append(list, map[string]any{"name": k, "component_template": s.componentTemplates[k]})
			}
			s.mu.RUnlock()
			if name != "" && !strings.ContainsAny(name, "*?,") && !strings.HasPrefix(name, "-") && name != "_all" && len(list) == 0 {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "component_template ["+name+"] missing")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"component_templates": list})
		case http.MethodDelete:
			s.handleDeleteComponentTemplateRound61(w, r, name)
			s.queryCache.InvalidateAll()
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		}
		return
	}
	if s.interceptIndexTemplateTypesR61CRUD(w, r, name) {
		return
	}
	s.handleComposableOrLegacyTemplateRound58(w, r, name)
}

func (s *Server) matchingTemplateMappingsLocked(indexName string) *esast.MappingSpec {
	merged, _, _, _, _, _ := s.matchingTemplateConfigLocked(indexName)
	return merged
}

func (s *Server) matchingTemplateConfigLocked(indexName string) (*esast.MappingSpec, string, bool, string, bool, map[string]map[string]any) {
	merged, defP, hasDefP, finP, hasFinP, aliases, _, _ := s.matchingTemplateFullConfigLocked(indexName)
	return merged, defP, hasDefP, finP, hasFinP, aliases
}

func validateESIndexName(name string) (string, bool) {
	if name == "" {
		return "index name may not be empty", false
	}
	if name == "." || name == ".." {
		return fmt.Sprintf("Invalid index name [%s], must not be '.' or '..'", name), false
	}
	if strings.HasPrefix(name, "-") || strings.HasPrefix(name, "_") || strings.HasPrefix(name, "+") {
		return fmt.Sprintf("Invalid index name [%s], must not start with '_', '-', or '+'", name), false
	}
	if strings.ToLower(name) != name {
		return fmt.Sprintf("Invalid index name [%s], must be lowercase", name), false
	}
	if len(name) > 255 {
		return fmt.Sprintf("Invalid index name [%s], index name is too long, (%d > 255)", name, len(name)), false
	}
	if strings.ContainsAny(name, "\\/*?\"<>| ,#:") {
		return fmt.Sprintf("Invalid index name [%s], must not contain the following characters [\\, /, *, ?, \", <, >, |,  , ,, #, :]", name), false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fmt.Sprintf("Invalid index name [%s], must not contain control characters", name), false
		}
	}
	return "", true
}

func (s *Server) isIndexClosed(indexName string) bool {
	if indexName == "" {
		return false
	}
	s.mu.RLock()
	closed := s.closedIndices[indexName]
	s.mu.RUnlock()
	return closed
}

func (s *Server) findClosedTargetIndex(r *http.Request, rawIndex string) string {
	rawIndex = strings.TrimSpace(rawIndex)
	ew := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("expand_wildcards")))
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.closedIndices) == 0 {
		return ""
	}
	if rawIndex == "" || rawIndex == "_all" || rawIndex == "*" {
		if strings.Contains(ew, "closed") || ew == "all" {
			for idxName := range s.indices {
				if s.closedIndices[idxName] {
					return idxName
				}
			}
		}
		return ""
	}
	for _, part := range strings.Split(rawIndex, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "-") {
			continue
		}
		if strings.ContainsAny(part, "*?") || part == "_all" {
			if ew == "open" {
				continue
			}
			for idxName := range s.indices {
				if (part == "_all" || matchWildcardPattern(part, idxName)) && s.closedIndices[idxName] {
					return idxName
				}
			}
			continue
		}
		if s.closedIndices[part] {
			return part
		}
		for _, t := range s.aliases[part] {
			if s.closedIndices[t] {
				return t
			}
		}
	}
	return ""
}

func (s *Server) resolveValidatedReadTargets(w http.ResponseWriter, r *http.Request, rawIndex string) ([]string, map[string]*esast.Query, bool) {
	_ = s.syncCatalogFromBackend(r.Context())
	rawIndex = strings.TrimSpace(rawIndex)
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(r.URL.Query().Get("expand_wildcards"))
	if ewErr != nil {
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusBadRequest)
			return nil, nil, false
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
		return nil, nil, false
	}
	if ewNone && (strings.ContainsAny(rawIndex, "*?") || rawIndex == "_all") {
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusNotFound)
			return nil, nil, false
		}
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
		return nil, nil, false
	}
	ignoreUnavailable := isTruthyBoolQueryParam(r, "ignore_unavailable")
	allowNoIndices := true
	hasExplicitAllowNoIndices := false
	if rawAllow := strings.TrimSpace(r.URL.Query().Get("allow_no_indices")); rawAllow != "" {
		hasExplicitAllowNoIndices = true
		allowNoIndices = isTruthyBoolQueryParam(r, "allow_no_indices")
	}

	s.mu.RLock()
	var missingConcrete string
	concreteTargets := make(map[string]bool)
	if rawIndex != "" && rawIndex != "_all" && rawIndex != "*" {
		for _, part := range strings.Split(rawIndex, ",") {
			part = strings.TrimSpace(part)
			if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
				continue
			}
			concreteTargets[part] = true
			for _, at := range s.aliases[part] {
				concreteTargets[at] = true
			}
			_, isIdx := s.indices[part]
			_, isAlias := s.aliases[part]
			_, isDS := s.dataStreams[part]
			if isDS {
				for _, bi := range extractDataStreamBackingIndexNames(s.dataStreams[part]) {
					concreteTargets[bi] = true
				}
			}
			if !isIdx && !isAlias && !isDS && strings.HasPrefix(part, ".ds-") && strings.HasSuffix(part, "-000001") {
				dsName := strings.TrimSuffix(strings.TrimPrefix(part, ".ds-"), "-000001")
				if _, okDS := s.dataStreams[dsName]; okDS {
					isDS = true
				}
			}
			if !isIdx && !isAlias && !isDS && missingConcrete == "" {
				missingConcrete = part
			}
		}
	}
	s.mu.RUnlock()

	if missingConcrete != "" && !ignoreUnavailable {
		if r.Method == http.MethodHead {
			ensureESCompatHeaders(w, r)
			w.WriteHeader(http.StatusNotFound)
			return nil, nil, false
		}
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+missingConcrete+"]")
		return nil, nil, false
	}

	targets, aliasFilters := s.resolveTargetIndicesWithOptions(rawIndex, ewHidden)
	s.mu.RLock()
	var validTargets []string
	for _, t := range targets {
		isValid := false
		if _, ok := s.indices[t]; ok {
			isValid = true
		} else if strings.HasPrefix(t, ".ds-") && strings.HasSuffix(t, "-000001") {
			dsName := strings.TrimSuffix(strings.TrimPrefix(t, ".ds-"), "-000001")
			if _, isDS := s.dataStreams[dsName]; isDS {
				if _, okDS := s.indices[dsName]; okDS {
					isValid = true
				}
			}
		}
		if !isValid {
			continue
		}
		isClosed := s.closedIndices[t]
		if !concreteTargets[t] {
			if (isClosed && !ewClosed) || (!isClosed && !ewOpen) {
				continue
			}
			if s.isIndexExplicitlyHiddenLocked(t) && !ewHidden && !isBackingIndexAllowedWithoutHiddenR63(s, rawIndex, t) {
				continue
			}
		}
		validTargets = append(validTargets, t)
	}
	s.mu.RUnlock()

	if len(validTargets) == 0 && rawIndex != "" {
		if !allowNoIndices || (!hasExplicitAllowNoIndices && !ignoreUnavailable && !strings.ContainsAny(rawIndex, "*?,") && !strings.HasPrefix(rawIndex, "-") && rawIndex != "_all") {
			if r.Method == http.MethodHead {
				ensureESCompatHeaders(w, r)
				w.WriteHeader(http.StatusNotFound)
				return nil, nil, false
			}
			errName := rawIndex
			if missingConcrete != "" {
				errName = missingConcrete
			}
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+errName+"]")
			return nil, nil, false
		}
	}
	return validTargets, aliasFilters, true
}

func (s *Server) handleCreateIndex(w http.ResponseWriter, r *http.Request) {
	indexName := resolveESIndexDateMathR62Search(r.PathValue("index"))
	if reason, ok := validateESIndexName(indexName); !ok {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
		return
	}
	incType, _, okInc := checkIncludeTypeNameParamR61CRUD(w, s, r, "create index")
	if !okInc {
		return
	}
	var req esast.IndexCreateRequest
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	rewrittenBody, explicitTypeName, hasExplicitMappings, errTp, errRsn := validateCreateIndexRootAndMappingsR61CRUD(bodyBytes, incType)
	if errTp != "" {
		writeESError(w, http.StatusBadRequest, errTp, errRsn)
		return
	}
	bodyBytes = s.rewriteSearchBodyQueryRules(rewrittenBody)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(bodyBytes))
		dec.UseNumber()
		if err := dec.Decode(&req); err != nil {
			writeESError(w, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
			return
		}
		if err := validateNonEmptyPropertyNamesR61CRUD(req.Mappings); err != nil {
			et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
			writeESError(w, http.StatusBadRequest, et, er)
			return
		}
	}
	if len(req.Aliases) > 0 {
		resolvedAliases := make(map[string]map[string]any, len(req.Aliases))
		for rawAl, rawMeta := range req.Aliases {
			resolvedAliases[resolveESIndexDateMathR62Search(rawAl)] = rawMeta
		}
		req.Aliases = resolvedAliases
	}

	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	oldSchema := s.indices[indexName]
	hasAliasCollision := s.dataStreams[indexName] != nil || len(s.aliases[indexName]) > 0
	var collidingAlias string
	for alias := range req.Aliases {
		if alias == indexName || s.indices[alias] != nil || s.dataStreams[alias] != nil {
			collidingAlias = alias
			break
		}
	}
	dsTplName, _, matchesDSTpl := s.findWinningDataStreamTemplateLockedR62Search(indexName)
	tplMappings, tplDefPipe, hasTplDefPipe, tplFinPipe, hasTplFinPipe, tplAliases, tplCustomSettings, _ := s.matchingTemplateFullConfigLocked(indexName)
	tplLegacyType, tplHasMap := s.matchingLegacyTemplateTypeLockedR61CRUD(indexName)
	s.mu.RUnlock()
	if oldSchema != nil {
		writeDuplicateIndexExistsErrorR61CRUD(w, r, indexName)
		return
	}
	if hasAliasCollision {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception",
			fmt.Sprintf("Invalid index name [%s], an alias or data stream with the same name already exists", indexName))
		return
	}
	if matchesDSTpl {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("cannot create index with name [%s], because it matches with template [%s] that creates data streams only, use create data stream api instead", indexName, dsTplName))
		return
	}
	if collidingAlias != "" {
		writeESError(w, http.StatusBadRequest, "invalid_alias_name_exception",
			fmt.Sprintf("Invalid alias name [%s], an index exists with the same name as the alias", collidingAlias))
		return
	}

	if p, found := extractDefaultPipelineFromSettings(req.Settings); found && p != "" && p != "_none" && p != "none" {
		s.mu.RLock()
		hasPipes := len(s.pipelines) > 0
		_, pipeExists := s.pipelines[p]
		s.mu.RUnlock()
		if hasPipes && !pipeExists {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("pipeline with id [%s] does not exist", p))
			return
		}
	}
	if fp, found := extractFinalPipelineFromSettings(req.Settings); found && fp != "" && fp != "_none" && fp != "none" {
		s.mu.RLock()
		hasPipes := len(s.pipelines) > 0
		_, pipeExists := s.pipelines[fp]
		s.mu.RUnlock()
		if hasPipes && !pipeExists {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("pipeline with id [%s] does not exist", fp))
			return
		}
	}

	effectiveMappings := schema.MergeMappingSpecs(tplMappings, req.Mappings)
	normalizeMappingScriptsInPlaceR62Search(effectiveMappings)
	if err := schema.ValidateMappingSpec(effectiveMappings); err != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(err, "mapper_parsing_exception")
		writeESError(w, http.StatusBadRequest, et, normalizeUnsupportedParametersSpacingR63(er))
		return
	}
	if st, et, er := validateSemanticTextMappingSpecsR69(s, nil, effectiveMappings); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	emitCreateIndexWave3DeprecationWarningsR63(w, s, r, bodyBytes, effectiveMappings)
	if err := validateMappedPropertyScriptsR62Search(effectiveMappings); err != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, et, er)
		return
	}
	if effectiveMappings != nil && len(effectiveMappings.Runtime) > 0 {
		if err := ValidateRuntimeMappingsPainlessRound61(nil, effectiveMappings.Runtime); err != nil {
			et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
			writeESError(w, http.StatusBadRequest, et, er)
			return
		}
		if !s.hasExplicitTargetESVersion() {
			if _, err := TopoSortRuntimeMappingsRound61(effectiveMappings.Runtime); err != nil {
				et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
				writeESError(w, http.StatusBadRequest, et, er)
				return
			}
		}
	}
	if err := schema.ValidateSyntheticSourceMapping(effectiveMappings); err != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, et, er)
		return
	}

	compiled := schema.CompileIndexSchema(s.dorisDB, indexName, effectiveMappings)
	compiled.ES8Mode = s.isES8Mode(r)
	s.applyDorisDDLOptionsToSchema(compiled)
	if !compiled.ES8Mode {
		if (incType || hasExplicitMappings) && explicitTypeName != "" {
			if hasExplicitMappings && tplHasMap && tplLegacyType != "" && tplLegacyType != "_doc" && explicitTypeName != "_doc" && tplLegacyType != explicitTypeName {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Rejecting mapping update to [%s] as the final mapping would have more than 1 type: [%s, %s]", indexName, tplLegacyType, explicitTypeName))
				return
			}
			compiled.LegacyTypeName = explicitTypeName
		} else if tplHasMap && tplLegacyType != "" {
			compiled.LegacyTypeName = tplLegacyType
		}
	}
	if len(tplCustomSettings) > 0 {
		if err := parseAndApplyIndexMappingSettingsRound59(tplCustomSettings, compiled); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
	}
	if len(req.Settings) > 0 {
		if err := parseAndApplyIndexMappingSettingsRound59(req.Settings, compiled); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
	}

	mergedSettings := make(map[string]any)
	for k, v := range tplCustomSettings {
		mergedSettings[k] = v
	}
	for k, v := range req.Settings {
		mergedSettings[k] = v
	}
	if depSt, depET, depER := s.validateIndexDeprecatedSettingsR62Search(w, r, indexName, req.Settings); depSt != 0 {
		writeESError(w, depSt, depET, depER)
		return
	}
	if anSt, anET, anER := s.validateIndexAnalysisSettingsR62Search(mergedSettings); anSt != 0 {
		writeESError(w, anSt, anET, anER)
		return
	}
	if err := schema.ValidateIndexModeSettings(extractIndexModeSettingR62Search(mergedSettings), mergedSettings); err != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, et, er)
		return
	}
	if mode, routingPath, startTime, endTime, tsErr := schema.ExtractTSDBSettings(mergedSettings); tsErr != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(tsErr, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, et, er)
		return
	} else if mode == "time_series" {
		if effectiveMappings != nil && effectiveMappings.Routing != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				"routing is forbidden on CRUD operations that target indices in [index.mode=time_series]")
			return
		}
		if effectiveMappings != nil && effectiveMappings.Source != nil {
			sm, _ := effectiveMappings.Source["mode"].(string)
			sm = strings.ToLower(strings.TrimSpace(sm))
			en, hasEn := parseOptionalBoolAny(effectiveMappings.Source["enabled"])
			if (sm != "" && sm != "synthetic") || (hasEn && !en) {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					"Indices with with index mode [time_series] only support synthetic source (time series indices only support synthetic source)")
				return
			}
		}
		compiled.IndexMode = "time_series"
		compiled.RoutingPath = routingPath
		compiled.TimeSeriesStartTime = startTime
		compiled.TimeSeriesEndTime = endTime
		compiled.SyntheticSource = true
		if effectiveMappings != nil && len(effectiveMappings.Runtime) > 0 {
			if rtErr := schema.ValidateTSDBRuntimeFieldsRoutingPath(routingPath, effectiveMappings.Runtime); rtErr != nil {
				et, er := splitSchemaErrorPrefixR61CRUD(rtErr, "illegal_argument_exception")
				writeESError(w, http.StatusBadRequest, et, er)
				return
			}
		}
		if err := schema.ValidateTSDBMapping(effectiveMappings, routingPath); err != nil {
			et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
			writeESError(w, http.StatusBadRequest, et, er)
			return
		}
		if err := validateTSDBSyntheticTextFieldsR61CRUD(effectiveMappings); err != nil {
			et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
			writeESError(w, http.StatusBadRequest, et, er)
			return
		}
		for _, rawMeta := range tplAliases {
			if err := validateAliasNoRoutingOnTSDBR61CRUD(parseAliasMetadata(rawMeta)); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
		}
		for _, rawMeta := range req.Aliases {
			if err := validateAliasNoRoutingOnTSDBR61CRUD(parseAliasMetadata(rawMeta)); err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
				return
			}
		}
	} else {
		flatMode := make(map[string]any)
		flattenSettingsInput("", mergedSettings, flatMode)
		for _, mk := range []string{"mode", "index.mode", "settings.mode", "settings.index.mode"} {
			if mv, okM := flatMode[mk]; okM && mv != nil {
				if strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", mv)), "logsdb") {
					compiled.IndexMode = "logsdb"
					break
				}
			}
		}
	}
	if effectiveMappings != nil && len(effectiveMappings.Runtime) > 0 {
		if rtErr := schema.ValidateTSDBRuntimeShadowing(compiled, effectiveMappings.Runtime); rtErr != nil {
			et, er := splitSchemaErrorPrefixR61CRUD(rtErr, "illegal_argument_exception")
			writeESError(w, http.StatusBadRequest, et, er)
			return
		}
	}
	schema.ApplyIndexModeDefaults(compiled)
	if compiled.IndexMode == "time_series" {
		if compiled.RawMapping == nil {
			compiled.RawMapping = &esast.MappingSpec{}
		}
		if compiled.RawMapping.Source == nil {
			compiled.RawMapping.Source = map[string]any{"mode": "synthetic"}
		}
	}
	if err := compiled.SetAnalysisSettings(normalizeJSONNumbersForAnalysisR65(mergedSettings)); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	if err := schema.ValidateIndexSortFields(compiled, mergedSettings); err != nil {
		et, er := splitSchemaErrorPrefixR61CRUD(err, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, et, er)
		return
	}

	if err := schema.ValidateMappingLimits(compiled, effectiveMappings); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	ddl := schema.GenerateCreateTableDDLWithOptions(compiled, s.DorisDDLOptions())
	if err := s.backend.ExecDDL(r.Context(), ddl); err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
		return
	}

	aliasesToPersist := make(map[string][]string)
	s.mu.Lock()
	s.indices[indexName] = compiled
	if s.implicitTimestampSortEligible == nil {
		s.implicitTimestampSortEligible = make(map[string]bool)
	}
	s.implicitTimestampSortEligible[indexName] = isTimestampImplicitSortSchemaR66(compiled)
	if hasTplDefPipe {
		if tplDefPipe == "" {
			delete(s.indexDefaultPipelines, indexName)
		} else {
			s.indexDefaultPipelines[indexName] = tplDefPipe
		}
	}
	if hasTplFinPipe {
		if tplFinPipe == "" {
			delete(s.indexFinalPipelines, indexName)
		} else {
			s.indexFinalPipelines[indexName] = tplFinPipe
		}
	}
	if p, found := extractDefaultPipelineFromSettings(req.Settings); found {
		if p == "" {
			delete(s.indexDefaultPipelines, indexName)
		} else {
			s.indexDefaultPipelines[indexName] = p
		}
	}
	if fp, found := extractFinalPipelineFromSettings(req.Settings); found {
		if fp == "" {
			delete(s.indexFinalPipelines, indexName)
		} else {
			s.indexFinalPipelines[indexName] = fp
		}
	}
	if len(tplCustomSettings) > 0 {
		if s.indexCustomSettings == nil {
			s.indexCustomSettings = make(map[string]map[string]any)
		}
		if s.indexCustomSettings[indexName] == nil {
			s.indexCustomSettings[indexName] = make(map[string]any)
		}
		for k, v := range tplCustomSettings {
			if k == "default_pipeline" || k == "final_pipeline" || v == nil {
				continue
			}
			s.indexCustomSettings[indexName][k] = normalizeCustomSettingValue(v)
		}
	}
	if customFlat := extractCustomIndexSettings(req.Settings); len(customFlat) > 0 {
		if s.indexCustomSettings == nil {
			s.indexCustomSettings = make(map[string]map[string]any)
		}
		if s.indexCustomSettings[indexName] == nil {
			s.indexCustomSettings[indexName] = make(map[string]any)
		}
		for k, v := range customFlat {
			if k == "default_pipeline" || k == "final_pipeline" || v == nil {
				continue
			}
			s.indexCustomSettings[indexName][k] = normalizeCustomSettingValue(v)
		}
	}
	s.ensureIndexCreationDateLocked(indexName)
	if s.indexStats == nil {
		s.indexStats = make(map[string]*indexLiveStats)
	}
	stInit := &indexLiveStats{}
	stInit.refreshTotal.Store(1)
	stInit.flushTotal.Store(0)
	s.indexStats[indexName] = stInit
	for alias, rawMeta := range tplAliases {
		meta := parseAliasMetadata(rawMeta)
		s.addAliasWithMetaLocked(alias, indexName, meta)
		aliasesToPersist[alias] = append([]string(nil), s.aliases[alias]...)
	}
	for alias, rawMeta := range req.Aliases {
		meta := parseAliasMetadata(rawMeta)
		s.addAliasWithMetaLocked(alias, indexName, meta)
		aliasesToPersist[alias] = append([]string(nil), s.aliases[alias]...)
	}
	s.mu.Unlock()
	s.persistIndex(r.Context(), indexName, compiled)
	for alias, targets := range aliasesToPersist {
		s.persistAlias(r.Context(), alias, targets)
	}
	s.queryCache.InvalidateAll()

	shardsAck := !indexHasMissingSynonymsSetRound61(s, mergedSettings)
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": shardsAck,
		"index":               indexName,
	})
}

func (s *Server) handleGetIndex(w http.ResponseWriter, r *http.Request) {
	s.handleGetIndexR62Search(w, r, "")
}

func (s *Server) handleHeadIndex(w http.ResponseWriter, r *http.Request) {
	ensureESCompatHeaders(w, r)
	_ = s.syncCatalogFromBackend(r.Context())
	raw := strings.TrimSpace(r.PathValue("index"))
	if raw == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(r.URL.Query().Get("expand_wildcards"))
	if ewErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if ewNone && (strings.ContainsAny(raw, "*?") || raw == "_all") {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	ignoreUnavailable := strings.EqualFold(r.URL.Query().Get("ignore_unavailable"), "true")
	checkExistsLocked := func(name string) bool {
		if _, ok := s.indices[name]; ok {
			return true
		}
		if targets, ok := s.aliases[name]; ok && len(targets) > 0 {
			return true
		}
		if _, ok := s.dataStreams[name]; ok {
			return true
		}
		return false
	}

	if !strings.ContainsAny(raw, "*?,") && !strings.HasPrefix(raw, "-") && raw != "_all" {
		s.mu.RLock()
		exists := checkExistsLocked(raw)
		s.mu.RUnlock()
		if !exists {
			_ = s.syncCatalogFromBackend(r.Context())
			s.mu.RLock()
			exists = checkExistsLocked(raw)
			s.mu.RUnlock()
		}
		if !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	concreteTargets := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "-") || strings.ContainsAny(part, "*?") || part == "_all" {
			continue
		}
		concreteTargets[part] = true
		s.mu.RLock()
		exists := checkExistsLocked(part)
		for _, at := range s.aliases[part] {
			concreteTargets[at] = true
		}
		s.mu.RUnlock()
		if !exists && !ignoreUnavailable {
			w.WriteHeader(http.StatusNotFound)
			return
		}
	}

	targets, _ := s.resolveTargetIndicesWithOptions(raw, ewHidden)
	s.mu.RLock()
	matched := 0
	for _, t := range targets {
		if !checkExistsLocked(t) {
			continue
		}
		if !concreteTargets[t] {
			isClosed := s.closedIndices[t]
			if (isClosed && !ewClosed) || (!isClosed && !ewOpen) {
				continue
			}
			if s.isIndexExplicitlyHiddenLocked(t) && !ewHidden && !isBackingIndexAllowedWithoutHiddenR63(s, raw, t) {
				continue
			}
		}
		matched++
	}
	s.mu.RUnlock()
	if matched == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleDeleteIndex(w http.ResponseWriter, r *http.Request) {
	s.handleDeleteIndexR61CRUD(w, r)
}

func (s *Server) handleGetAllMappings(w http.ResponseWriter, r *http.Request) {
	s.handleGetMappingsWithTypesR61CRUD(w, r, true)
}

func (s *Server) handleGetMapping(w http.ResponseWriter, r *http.Request) {
	s.handleGetMappingsWithTypesR61CRUD(w, r, false)
}

func (s *Server) handleGetFieldMapping(w http.ResponseWriter, r *http.Request) {
	s.handleGetFieldMappingR61CRUD(w, r)
}

func (s *Server) handlePutMapping(w http.ResponseWriter, r *http.Request) {
	s.handlePutMappingNormalizedR62Search(w, r)
}

func (s *Server) handleGetAliases(w http.ResponseWriter, r *http.Request) {
	s.handleGetAliasesR62Search(w, r)
}

func (s *Server) handleGetIndexAliases(w http.ResponseWriter, r *http.Request) {
	s.handleGetIndexAliasesR62Search(w, r)
}

func (s *Server) handleIndexAliasByName(w http.ResponseWriter, r *http.Request) {
	s.handleIndexAliasByNameR62Search(w, r)
}

func (s *Server) handleUpdateAliases(w http.ResponseWriter, r *http.Request) {
	s.handleUpdateAliasesR62Search(w, r)
}

func parseAliasMetadata(raw any) AliasMetadata {
	if raw == nil {
		return AliasMetadata{}
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return AliasMetadata{}
	}
	var meta AliasMetadata
	_ = json.Unmarshal(b, &meta)
	var rawMap map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&rawMap) == nil && rawMap != nil {
		if rf, ok := rawMap["filter"].(map[string]any); ok && len(rf) > 0 {
			meta.RawFilter = rf
		}
	}
	return meta
}

func (s *Server) addAliasWithMetaLocked(alias, indexName string, meta AliasMetadata) {
	existing := s.aliases[alias]
	found := false
	for _, t := range existing {
		if t == indexName {
			found = true
			break
		}
	}
	if !found {
		s.aliases[alias] = append(existing, indexName)
	}
	if meta.IsWriteIndex != nil && *meta.IsWriteIndex && s.aliasMeta[alias] != nil {
		for otherIdx, otherMeta := range s.aliasMeta[alias] {
			if otherIdx != indexName && otherMeta.IsWriteIndex != nil && *otherMeta.IsWriteIndex {
				falseVal := false
				otherMeta.IsWriteIndex = &falseVal
				s.aliasMeta[alias][otherIdx] = otherMeta
			}
		}
	}
	if !meta.isEmpty() {
		if s.aliasMeta[alias] == nil {
			s.aliasMeta[alias] = make(map[string]AliasMetadata)
		}
		s.aliasMeta[alias][indexName] = meta
	} else if s.aliasMeta[alias] != nil {
		delete(s.aliasMeta[alias], indexName)
	}
}

func (s *Server) getAliasMetaMapLocked(alias, indexName string) map[string]any {
	if byIdx := s.aliasMeta[alias]; byIdx != nil {
		if meta, ok := byIdx[indexName]; ok && !meta.isEmpty() {
			return meta.toMap()
		}
	}
	return map[string]any{}
}

func (s *Server) removeAliasTargetLocked(alias, indexName string) {
	existing := s.aliases[alias]
	if len(existing) == 0 {
		return
	}
	var filtered []string
	for _, t := range existing {
		if !matchWildcardPattern(indexName, t) {
			filtered = append(filtered, t)
		} else if s.aliasMeta[alias] != nil {
			delete(s.aliasMeta[alias], t)
		}
	}
	if len(filtered) == 0 {
		delete(s.aliases, alias)
		delete(s.aliasMeta, alias)
	} else {
		s.aliases[alias] = filtered
	}
}

func extractURLSourceFilter(r *http.Request) *esast.SourceFilter {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return nil
	}
	q := r.URL.Query()
	var sf *esast.SourceFilter
	if srcVals := q["_source"]; len(srcVals) > 0 {
		srcParam := strings.TrimSpace(strings.Join(srcVals, ","))
		if strings.EqualFold(srcParam, "false") {
			sf = &esast.SourceFilter{Disabled: true}
		} else if strings.EqualFold(srcParam, "true") {
			sf = &esast.SourceFilter{Fetch: true}
		} else if srcParam != "" {
			sf = &esast.SourceFilter{Fetch: true, Includes: esast.StoredFieldsSlice(srcParam)}
		}
	}
	for _, key := range []string{"_source_includes", "_source_include"} {
		if incVals := q[key]; len(incVals) > 0 {
			if sf == nil {
				sf = &esast.SourceFilter{Fetch: true}
			}
			sf.Disabled = false
			sf.Fetch = true
			sf.Includes = append(sf.Includes, esast.StoredFieldsSlice(strings.Join(incVals, ","))...)
		}
	}
	for _, key := range []string{"_source_excludes", "_source_exclude"} {
		if excVals := q[key]; len(excVals) > 0 {
			if sf == nil {
				sf = &esast.SourceFilter{Fetch: true}
			}
			sf.Disabled = false
			sf.Fetch = true
			sf.Excludes = append(sf.Excludes, esast.StoredFieldsSlice(strings.Join(excVals, ","))...)
		}
	}
	return sf
}

func parseOCCParamsFromRequest(r *http.Request) (ifSeqNo *int64, ifPrimaryTerm *int64, version *int64, versionType string, errReason string) {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return nil, nil, nil, "", ""
	}
	q := r.URL.Query()
	if q.Has("if_seq_no") {
		raw := strings.TrimSpace(q.Get("if_seq_no"))
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			return nil, nil, nil, "", fmt.Sprintf("invalid if_seq_no [%s]", raw)
		}
		ifSeqNo = &v
	}
	if q.Has("if_primary_term") {
		raw := strings.TrimSpace(q.Get("if_primary_term"))
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			return nil, nil, nil, "", fmt.Sprintf("invalid if_primary_term [%s]", raw)
		}
		ifPrimaryTerm = &v
	}
	if (ifSeqNo != nil) != (ifPrimaryTerm != nil) {
		return nil, nil, nil, "", "Validation Failed: 1: both if_seq_no and if_primary_term must be provided;"
	}
	versionType = strings.ToLower(strings.TrimSpace(q.Get("version_type")))
	if q.Has("version") {
		raw := strings.TrimSpace(q.Get("version"))
		if raw != "" {
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				return nil, nil, nil, "", fmt.Sprintf("invalid version [%s]", raw)
			}
			if versionType == "" || versionType == "internal" {
				if v <= 0 {
					return nil, nil, nil, "", fmt.Sprintf("invalid version [%s]", raw)
				}
			} else if v < 0 {
				return nil, nil, nil, "", fmt.Sprintf("invalid version [%s]", raw)
			}
			version = &v
		}
	}
	return ifSeqNo, ifPrimaryTerm, version, versionType, ""
}

func validateOCCWithSeqNo(docID string, found bool, currentVer, currentSeqNo int64, ifSeqNo, ifPrimaryTerm, reqVersion *int64, versionType string) (assignedVersion int64, hasAssigned bool, status int, errType string, errReason string) {
	if (ifSeqNo != nil) != (ifPrimaryTerm != nil) {
		return 0, false, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: both if_seq_no and if_primary_term must be provided;"
	}
	if (ifSeqNo != nil || ifPrimaryTerm != nil) && (reqVersion != nil || strings.TrimSpace(versionType) != "") {
		return 0, false, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: can't provide both seq_no/primary_term and version/version_type;"
	}
	if ifSeqNo != nil && ifPrimaryTerm != nil {
		if !found {
			return 0, false, http.StatusConflict, "version_conflict_engine_exception",
				fmt.Sprintf("[%s]: version conflict, required seqNo [%d], primary term [%d]. but no document was found", docID, *ifSeqNo, *ifPrimaryTerm)
		}
		if *ifPrimaryTerm != 1 || currentSeqNo != *ifSeqNo {
			return 0, false, http.StatusConflict, "version_conflict_engine_exception",
				fmt.Sprintf("[%s]: version conflict, required seqNo [%d], primary term [%d]. current document has seqNo [%d] and primary term [1]", docID, *ifSeqNo, *ifPrimaryTerm, currentSeqNo)
		}
	}
	vt := strings.ToLower(strings.TrimSpace(versionType))
	if reqVersion == nil && vt != "" {
		switch vt {
		case "internal":
		case "external", "external_gt", "external_gte":
			return 0, false, http.StatusBadRequest, "action_request_validation_exception",
				fmt.Sprintf("Validation Failed: 1: version must be set when version_type is [%s];", vt)
		default:
			return 0, false, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unknown version_type [%s]", versionType)
		}
	}
	if reqVersion != nil {
		switch vt {
		case "", "internal":
			if *reqVersion <= 0 {
				return 0, false, http.StatusBadRequest, "action_request_validation_exception", "version must be > 0 for internal version_type"
			}
			if !found || currentVer != *reqVersion {
				return 0, false, http.StatusConflict, "version_conflict_engine_exception",
					fmt.Sprintf("[%s]: version conflict, current version [%d] is different than the one provided [%d]", docID, currentVer, *reqVersion)
			}
		case "external", "external_gt":
			if *reqVersion < 0 {
				return 0, false, http.StatusBadRequest, "action_request_validation_exception", "version must be >= 0 for external version_type"
			}
			if found && currentVer >= *reqVersion {
				return 0, false, http.StatusConflict, "version_conflict_engine_exception",
					fmt.Sprintf("[%s]: version conflict, current version [%d] is higher or equal to the one provided [%d]", docID, currentVer, *reqVersion)
			}
			return *reqVersion, true, 0, "", ""
		case "external_gte":
			if *reqVersion < 0 {
				return 0, false, http.StatusBadRequest, "action_request_validation_exception", "version must be >= 0 for external_gte version_type"
			}
			if found && currentVer > *reqVersion {
				return 0, false, http.StatusConflict, "version_conflict_engine_exception",
					fmt.Sprintf("[%s]: version conflict, current version [%d] is higher than the one provided [%d]", docID, currentVer, *reqVersion)
			}
			return *reqVersion, true, 0, "", ""
		default:
			return 0, false, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unknown version_type [%s]", versionType)
		}
	}
	return 0, false, 0, "", ""
}

func (s *Server) isTargetAliasOrDataStream(rawName string) bool {
	rawName = strings.TrimSpace(rawName)
	if rawName == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.aliases[rawName]) > 0 {
		return true
	}
	if _, ok := s.dataStreams[rawName]; ok {
		return true
	}
	return false
}

func validateReadDocVersionParams(rawVer, rawVerType, docID string, found bool, currentVer int64) (int, string, string) {
	vt := strings.ToLower(strings.TrimSpace(rawVerType))
	if rawVer == "" && vt == "" {
		return 0, "", ""
	}
	switch vt {
	case "", "internal", "external", "external_gt", "external_gte", "force":
	default:
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unknown version_type [%s]", rawVerType)
	}
	if rawVer == "" {
		return 0, "", ""
	}
	reqVer, err := strconv.ParseInt(strings.TrimSpace(rawVer), 10, 64)
	if err != nil {
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse value [%s] for [version]", rawVer)
	}
	if vt == "" || vt == "internal" {
		if reqVer <= 0 {
			return http.StatusBadRequest, "action_request_validation_exception",
				fmt.Sprintf("Validation Failed: 1: version must be > 0 for internal version_type, got [%d];", reqVer)
		}
	} else if reqVer < 0 {
		return http.StatusBadRequest, "action_request_validation_exception",
			fmt.Sprintf("Validation Failed: 1: version must be >= 0, got [%d];", reqVer)
	}
	if found && vt != "force" {
		conflict := currentVer != reqVer
		if vt == "external_gt" {
			conflict = reqVer <= currentVer
		}
		if conflict {
			return http.StatusConflict, "version_conflict_engine_exception",
				fmt.Sprintf("[%s]: version conflict, current version [%d] is different than the one provided [%d]", docID, currentVer, reqVer)
		}
	}
	return 0, "", ""
}

func isTimestampImplicitSortSchemaR66(sc *schema.IndexSchema) bool {
	if sc == nil {
		return false
	}
	tsB, ok := sc.Fields["@timestamp"]
	if !ok || tsB.Kind == schema.StorageDynamicVariant || tsB.EnabledFalse || tsB.DocValuesFalse {
		return false
	}
	return tsB.ESType == "date" || tsB.ESType == "date_nanos"
}

type statusCaptureResponseWriterR66 struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureResponseWriterR66) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureResponseWriterR66) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusCaptureResponseWriterR66) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (s *Server) handleIndexOpenWrapperR66(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		return
	}
	s.mu.RLock()
	wasClosed := make(map[string]bool, len(s.closedIndices))
	for idx, cl := range s.closedIndices {
		if cl {
			wasClosed[idx] = true
		}
	}
	s.mu.RUnlock()

	rec := &statusCaptureResponseWriterR66{ResponseWriter: w}
	s.handleIndexOpenR63(rec, r)
	if rec.status == 0 || rec.status >= http.StatusMultipleChoices {
		return
	}
	s.mu.Lock()
	if s.implicitTimestampSortEligible == nil {
		s.implicitTimestampSortEligible = make(map[string]bool)
	}
	for idx := range wasClosed {
		if !s.closedIndices[idx] {
			if sc := s.indices[idx]; isTimestampImplicitSortSchemaR66(sc) {
				s.implicitTimestampSortEligible[idx] = true
			}
		}
	}
	s.mu.Unlock()
}

func extractHitFieldsMap(h HitRow, hitIdx string, req *esast.SearchRequest, idxSchema *schema.IndexSchema) map[string][]any {
	specs := req.EffectiveFieldSpecs()
	if len(specs) == 0 {
		return nil
	}
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	out := make(map[string][]any)
	var allLeafScalars map[string][]any
	for _, spec := range specs {
		if spec.Field == "" {
			continue
		}
		switch spec.Field {
		case "_id":
			out["_id"] = []any{h.ID}
			continue
		case "_index":
			out["_index"] = []any{hitIdx}
			continue
		case "_routing":
			if h.Routing != "" {
				out["_routing"] = []any{h.Routing}
			}
			continue
		case "_version":
			if h.Version > 0 {
				out["_version"] = []any{h.Version}
			} else {
				out["_version"] = []any{int64(1)}
			}
			continue
		case "_seq_no":
			seqNo := h.SeqNo
			if !h.HasSeqNo {
				if h.Version > 0 {
					seqNo = h.Version - 1
				} else {
					seqNo = 0
				}
			}
			out["_seq_no"] = []any{seqNo}
			continue
		case "_primary_term":
			out["_primary_term"] = []any{int64(1)}
			continue
		}
		cleanField := strings.TrimSuffix(strings.TrimSuffix(spec.Field, ".keyword"), ".ngram")
		if strings.ContainsAny(cleanField, "*?") {
			if allLeafScalars == nil {
				allLeafScalars = make(map[string][]any)
				collectAllLeafScalarPaths(doc, "", allLeafScalars)
			}
			for leafPath, vals := range allLeafScalars {
				if matchWildcardPattern(cleanField, leafPath) && len(vals) > 0 {
					if _, alreadyExplicit := out[leafPath]; !alreadyExplicit {
						out[leafPath] = formatFieldValues(leafPath, vals, spec.Format, idxSchema)
					}
				}
			}
			if idxSchema != nil {
				hasExplicitDot := strings.Contains(cleanField, ".")
				for fieldName, fb := range idxSchema.Fields {
					if !hasExplicitDot && (strings.HasSuffix(fieldName, ".keyword") || strings.HasSuffix(fieldName, ".ngram")) {
						continue
					}
					if _, already := out[fieldName]; already {
						continue
					}
					if !matchWildcardPattern(cleanField, fieldName) {
						continue
					}
					pathSegs := strings.Split(strings.TrimSuffix(strings.TrimSuffix(fieldName, ".keyword"), ".ngram"), ".")
					if len(fb.SourceJSONPath) > 0 {
						pathSegs = fb.SourceJSONPath
					}
					vals := collectSchemaAwareScalarValues(doc, fieldName, pathSegs, idxSchema)
					if len(vals) > 0 {
						out[fieldName] = formatFieldValues(fieldName, vals, spec.Format, idxSchema)
					}
				}
			}
			continue
		}
		pathSegs := strings.Split(cleanField, ".")
		if idxSchema != nil {
			b := idxSchema.ResolveField(spec.Field)
			if len(b.SourceJSONPath) > 0 {
				pathSegs = b.SourceJSONPath
			}
		}
		vals := collectSchemaAwareScalarValues(doc, spec.Field, pathSegs, idxSchema)
		if len(vals) > 0 {
			out[spec.Field] = formatFieldValues(spec.Field, vals, spec.Format, idxSchema)
		}
	}
	return out
}

func formatFieldValues(field string, vals []any, format string, idxSchema *schema.IndexSchema) []any {
	cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	isDateField := cleanField == "@timestamp"
	isDateNanosField := false
	isBoolField := false
	var mappedFormat string
	if idxSchema != nil {
		b := idxSchema.ResolveField(field)
		if b.ESType == "date" || b.ESType == "date_nanos" {
			isDateField = true
			isDateNanosField = b.ESType == "date_nanos"
			mappedFormat = b.Format
		}
		if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
			isBoolField = true
		}
	}
	effFormat := format
	if effFormat == "" && mappedFormat != "" {
		effFormat = strings.TrimSpace(strings.Split(mappedFormat, "||")[0])
	}
	formatted := make([]any, 0, len(vals))
	for _, v := range vals {
		if jsonNum, ok := v.(json.Number); ok {
			if iv, err := jsonNum.Int64(); err == nil {
				v = iv
			} else if fv, err := jsonNum.Float64(); err == nil {
				v = fv
			}
		}
		if isDateNanosField {
			if ns, ok := parseDateNanosValueRound58(v, mappedFormat); ok {
				formatted = append(formatted, formatDateNanosWithFormatRound58(ns, effFormat))
				continue
			}
		}
		switch typed := v.(type) {
		case string:
			if isBoolField {
				switch strings.ToLower(strings.TrimSpace(typed)) {
				case "true", "1":
					v = true
				case "false", "0":
					v = false
				}
			} else if strings.EqualFold(effFormat, "epoch_millis") {
				if ms, ok := schema.ParseESDateWithFormatToEpochMillis(typed, mappedFormat, time.Now().UTC()); ok {
					v = ms
				}
			} else if strings.EqualFold(effFormat, "epoch_second") {
				if ms, ok := schema.ParseESDateWithFormatToEpochMillis(typed, mappedFormat, time.Now().UTC()); ok {
					v = int64(math.Floor(float64(ms) / 1000.0))
				}
			} else if isDateField && effFormat != "" {
				if ms, ok := schema.ParseESDateWithFormatToEpochMillis(typed, mappedFormat, time.Now().UTC()); ok {
					v = formatDateHistogramKeyAsString(ms, &esast.DateHistogramAggSpec{Format: effFormat})
				}
			} else if idxSchema != nil {
				b := idxSchema.ResolveField(field)
				if b.EffectiveLowercase(strings.HasSuffix(field, ".keyword")) {
					v = strings.ToLower(typed)
				}
			}
		case int64:
			if isBoolField {
				switch typed {
				case 1:
					v = true
				case 0:
					v = false
				}
			} else if isDateField {
				if strings.EqualFold(effFormat, "epoch_millis") {
					v = typed
				} else if strings.EqualFold(effFormat, "epoch_second") {
					v = int64(math.Floor(float64(typed) / 1000.0))
				} else {
					v = formatDateHistogramKeyAsString(typed, &esast.DateHistogramAggSpec{Format: effFormat})
				}
			}
		case float64:
			if isBoolField {
				switch typed {
				case 1:
					v = true
				case 0:
					v = false
				}
			} else if isDateField {
				ms := int64(typed)
				if strings.EqualFold(effFormat, "epoch_millis") {
					v = ms
				} else if strings.EqualFold(effFormat, "epoch_second") {
					v = int64(math.Floor(float64(ms) / 1000.0))
				} else {
					v = formatDateHistogramKeyAsString(ms, &esast.DateHistogramAggSpec{Format: effFormat})
				}
			}
		}
		formatted = append(formatted, v)
	}
	return formatted
}

func collectAllLeafScalarPaths(node any, prefix string, out map[string][]any) {
	switch curr := node.(type) {
	case map[string]any:
		for k, v := range curr {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			collectAllLeafScalarPaths(v, full, out)
		}
	case []any:
		for _, item := range curr {
			collectAllLeafScalarPaths(item, prefix, out)
		}
	case nil:
	default:
		if prefix != "" {
			out[prefix] = append(out[prefix], curr)
		}
	}
}

func collectScalarValuesAtPath(node any, path []string) []any {
	return collectScalarValuesAtPathWithNull(node, path, nil)
}

func collectScalarValuesAtPathWithNull(node any, path []string, nullValue any) []any {
	if node == nil {
		if len(path) == 0 && nullValue != nil {
			return []any{nullValue}
		}
		return nil
	}
	if len(path) == 0 {
		switch v := node.(type) {
		case map[string]any:
			return nil
		case []any:
			var res []any
			for _, item := range v {
				res = append(res, collectScalarValuesAtPathWithNull(item, nil, nullValue)...)
			}
			return res
		default:
			return []any{v}
		}
	}
	switch curr := node.(type) {
	case map[string]any:
		if len(path) == 1 {
			if next, exists := curr[path[0]]; exists {
				return collectScalarValuesAtPathWithNull(next, nil, nullValue)
			}
			return nil
		}
		if len(path) > 1 {
			if next, exists := curr[path[0]]; exists {
				return collectScalarValuesAtPathWithNull(next, path[1:], nullValue)
			}
			if flat, exists := curr[strings.Join(path, ".")]; exists {
				return collectScalarValuesAtPathWithNull(flat, nil, nullValue)
			}
		}
		return nil
	case []any:
		var res []any
		for _, item := range curr {
			res = append(res, collectScalarValuesAtPathWithNull(item, path, nullValue)...)
		}
		return res
	}
	return nil
}

func collectSchemaAwareScalarValues(doc map[string]any, field string, pathSegs []string, idxSchema *schema.IndexSchema) []any {
	var nullVal any
	cleanTarget := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	if idxSchema != nil {
		b := idxSchema.ResolveField(field)
		nullVal = b.NullValue
		if b.AliasTarget != "" {
			cleanTarget = strings.TrimSuffix(strings.TrimSuffix(b.AliasTarget, ".keyword"), ".ngram")
		} else if len(b.SourceJSONPath) > 0 {
			cleanTarget = strings.Join(b.SourceJSONPath, ".")
		}
	}
	vals := collectScalarValuesAtPathWithNull(doc, pathSegs, nullVal)
	if len(vals) == 0 && doc != nil && strings.Contains(cleanTarget, ".") {
		if flatVal, exists := doc[cleanTarget]; exists && flatVal != nil {
			vals = collectScalarValuesAtPathWithNull(map[string]any{"v": flatVal}, []string{"v"}, nullVal)
		}
	}
	if len(vals) == 0 && idxSchema != nil && idxSchema.RawMapping != nil {
		visited := map[string]bool{cleanTarget: true}
		frontier := []string{cleanTarget}
		for hop := 0; hop < 4 && len(frontier) > 0; hop++ {
			var nextFrontier []string
			for _, target := range frontier {
				for _, srcPath := range collectCopyToSourcePaths(idxSchema.RawMapping.Properties, "", target) {
					var srcNull any
					if sb, ok := idxSchema.Fields[srcPath]; ok {
						srcNull = sb.NullValue
					}
					srcVals := collectScalarValuesAtPathWithNull(doc, strings.Split(srcPath, "."), srcNull)
					if len(srcVals) > 0 {
						vals = append(vals, srcVals...)
					}
					if !visited[srcPath] {
						visited[srcPath] = true
						nextFrontier = append(nextFrontier, srcPath)
					}
				}
			}
			frontier = nextFrontier
		}
	}
	if idxSchema != nil && len(vals) > 0 {
		if b := idxSchema.ResolveField(field); b.IgnoreAbove > 0 {
			filtered := make([]any, 0, len(vals))
			for _, v := range vals {
				if s, ok := v.(string); ok && utf8.RuneCountInString(s) > b.IgnoreAbove {
					continue
				}
				filtered = append(filtered, v)
			}
			vals = filtered
		}
	}
	return vals
}

func deepCloneDocMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp, _ := deepCloneAnyR68(m).(map[string]any)
	return cp
}

func filterIgnoreAboveInPlace(curr any, segs []string, ignoreAbove int) {
	if curr == nil || len(segs) == 0 || ignoreAbove <= 0 {
		return
	}
	switch node := curr.(type) {
	case map[string]any:
		if len(segs) == 1 {
			k := segs[0]
			val, exists := node[k]
			if !exists {
				return
			}
			switch tv := val.(type) {
			case string:
				if utf8.RuneCountInString(tv) > ignoreAbove {
					node[k] = nil
				}
			case []any:
				filtered := make([]any, 0, len(tv))
				for _, item := range tv {
					if s, ok := item.(string); ok && utf8.RuneCountInString(s) > ignoreAbove {
						continue
					}
					filtered = append(filtered, item)
				}
				switch len(filtered) {
				case 0:
					node[k] = nil
				case 1:
					node[k] = filtered[0]
				default:
					node[k] = filtered
				}
			}
			return
		}
		if len(segs) > 1 {
			if next, exists := node[segs[0]]; exists {
				filterIgnoreAboveInPlace(next, segs[1:], ignoreAbove)
			}
		}
		if flatKey := strings.Join(segs, "."); node[flatKey] != nil {
			filterIgnoreAboveInPlace(node, []string{flatKey}, ignoreAbove)
		}
	case []any:
		for _, elem := range node {
			filterIgnoreAboveInPlace(elem, segs, ignoreAbove)
		}
	}
}

func setRuntimeScriptDocPath(curr map[string]any, segs []string, val any) {
	if curr == nil || len(segs) == 0 {
		return
	}
	if len(segs) == 1 {
		curr[segs[0]] = val
		return
	}
	head := segs[0]
	rest := segs[1:]
	switch next := curr[head].(type) {
	case map[string]any:
		setRuntimeScriptDocPath(next, rest, val)
	case []any:
		wroteToElem := false
		for _, elem := range next {
			if em, ok := elem.(map[string]any); ok {
				setRuntimeScriptDocPath(em, rest, val)
				wroteToElem = true
			}
		}
		if !wroteToElem && len(next) == 0 {
			child := make(map[string]any)
			setRuntimeScriptDocPath(child, rest, val)
			curr[head] = child
		}
	default:
		if next == nil {
			child := make(map[string]any)
			setRuntimeScriptDocPath(child, rest, val)
			curr[head] = child
		}
	}
}

func prepareDocForRuntimeScript(idxSchema *schema.IndexSchema, doc map[string]any) map[string]any {
	var cp map[string]any
	ensureCopy := func() {
		if cp == nil {
			cp = deepCloneDocMap(doc)
			if cp == nil {
				cp = make(map[string]any)
			}
			cp["__raw_source"] = doc
		}
	}
	if doc != nil {
		if doc["__meta_index"] == nil && idxSchema != nil && idxSchema.IndexName != "" && idxSchema.IndexName != "eval_idx" {
			ensureCopy()
			cp["__meta_index"] = idxSchema.IndexName
		}
		if doc["__meta_version"] == nil {
			ensureCopy()
			cp["__meta_version"] = int64(1)
		}
	}
	if idxSchema == nil || len(idxSchema.Fields) == 0 {
		if idxSchema != nil && idxSchema.RawMapping != nil {
			dynStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", idxSchema.RawMapping.Dynamic)))
			if dynStr == "false" || dynStr == "strict" {
				ensureCopy()
				cp["__strict_doc_fields"] = map[string]bool{}
			}
		}
		if cp != nil {
			return cp
		}
		return doc
	}
	ensureCopy()
	if ftMap := extractSchemaFieldTypesMapRound60(idxSchema); len(ftMap) > 0 {
		cp["__field_types"] = ftMap
		if idxSchema.RawMapping != nil {
			dynStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", idxSchema.RawMapping.Dynamic)))
			if dynStr == "false" || dynStr == "strict" {
				strictSet := make(map[string]bool, len(ftMap))
				for k := range ftMap {
					strictSet[k] = true
				}
				cp["__strict_doc_fields"] = strictSet
			}
		}
	}
	for fieldName, fb := range idxSchema.Fields {
		cleanField := strings.TrimSuffix(strings.TrimSuffix(fieldName, ".keyword"), ".ngram")
		if cleanField == "" {
			continue
		}
		rawSegs := strings.Split(cleanField, ".")
		rawVals := collectScalarValuesAtPath(doc, rawSegs)
		if len(rawVals) > 0 {
			if fb.IgnoreAbove > 0 {
				exceeded := false
				for _, rv := range rawVals {
					if s, ok := rv.(string); ok && utf8.RuneCountInString(s) > fb.IgnoreAbove {
						exceeded = true
						break
					}
				}
				if exceeded {
					ensureCopy()
					filterIgnoreAboveInPlace(cp, rawSegs, fb.IgnoreAbove)
				}
			}
			continue
		}
		pathSegs := rawSegs
		if len(fb.SourceJSONPath) > 0 {
			pathSegs = fb.SourceJSONPath
		}
		vals := collectSchemaAwareScalarValues(doc, fieldName, pathSegs, idxSchema)
		if len(vals) == 0 {
			continue
		}
		ensureCopy()
		if len(vals) == 1 {
			setRuntimeScriptDocPath(cp, rawSegs, vals[0])
		} else {
			setRuntimeScriptDocPath(cp, rawSegs, vals)
		}
	}
	if cp != nil {
		return cp
	}
	return doc
}

func extractHitSortValues(h HitRow, sorts []esast.SortSpec, idxSchema *schema.IndexSchema) []any {
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	if h.ID != "" {
		doc["__meta_id"] = h.ID
	}
	if h.Index != "" {
		doc["__meta_index"] = h.Index
	}
	if h.Version > 0 {
		doc["__meta_version"] = h.Version
	} else {
		doc["__meta_version"] = int64(1)
	}
	if h.Schema != nil {
		idxSchema = h.Schema
	}
	out := make([]any, 0, len(sorts))
	for _, s := range sorts {
		switch s.Entry.Field {
		case "_score":
			out = append(out, h.Score)
		case "_index":
			out = append(out, h.Index)
		case "_id", "_doc", "_shard_doc":
			out = append(out, h.ID)
		case "_tsid":
			var tsidVal any
			if idxSchema != nil && strings.EqualFold(idxSchema.IndexMode, "time_series") {
				tmpRow := map[string]any{}
				schema.PopulateTSDBColumnsForShred(idxSchema, doc, tmpRow)
				if ts, _ := tmpRow["__tsid"].(string); ts != "" {
					tsidVal = ts
				}
			}
			out = append(out, tsidVal)
		case "_script":
			var val any
			srcStr, params := extractScriptSourceAndParams(s.Entry.Script)
			if srcStr != "" {
				evalSingleScriptDoc := func(d map[string]any) (any, bool) {
					evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, d, resolveRuntimeScriptES8ModeR61Search(idxSchema, d))
					if _, isMissing := scriptHasMissingDocValueRef(evalDoc, srcStr); isMissing {
						return nil, false
					}
					cp := make(map[string]any, len(params)+1)
					for k, v := range params {
						cp[k] = v
					}
					cp["_score"] = h.Score
					v, err := painless.Eval(evalDoc, srcStr, cp)
					if err != nil || v == nil {
						return nil, false
					}
					if arr, ok := v.([]any); ok {
						v = reduceSortFieldValues(arr, s.Entry.Mode, s.Entry.Order)
					}
					if !strings.EqualFold(s.Entry.Type, "string") {
						if fv, ok := toFloat64(v); ok {
							return fv, true
						}
					}
					return v, true
				}
				if s.Entry.Nested != nil {
					nestedPath := deepestNestedSortPathLocal(s.Entry.Nested)
					if nestedPath != "" {
						nestedSegs := strings.Split(nestedPath, ".")
						nestedEvalSchema := deriveNestedEvalSchema(idxSchema, nestedPath)
						var elemVals []any
						for _, cand := range extractNestedElementsAtPath(doc, nestedSegs) {
							elemDoc := buildSingleNestedElementDoc(nestedSegs, cand.obj)
							if s.Entry.Nested.Filter != nil && !evalBranchMatchesDoc(nestedEvalSchema, elemDoc, s.Entry.Nested.Filter) {
								continue
							}
							if ev, ok := evalSingleScriptDoc(elemDoc); ok && ev != nil {
								elemVals = append(elemVals, ev)
							}
						}
						if len(elemVals) == 1 {
							val = elemVals[0]
						} else if len(elemVals) > 1 {
							val = reduceSortFieldValues(elemVals, s.Entry.Mode, s.Entry.Order)
						}
					} else if ev, ok := evalSingleScriptDoc(doc); ok {
						val = ev
					}
				} else if ev, ok := evalSingleScriptDoc(doc); ok {
					val = ev
				}
			}
			if val == nil && s.Entry.Missing != "" && !strings.EqualFold(s.Entry.Missing, "_last") && !strings.EqualFold(s.Entry.Missing, "_first") {
				if !strings.EqualFold(s.Entry.Type, "string") {
					if fv, err := strconv.ParseFloat(s.Entry.Missing, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
						val = fv
					} else {
						val = s.Entry.Missing
					}
				} else {
					val = s.Entry.Missing
				}
			}
			out = append(out, val)
		case "_geo_distance":
			out = append(out, evalGeoDistanceSortValue(prepareDocForRuntimeScript(idxSchema, doc), s))
		default:
			resolvedSortField := resolveSortEntryField(s, idxSchema)
			cleanField := strings.TrimSuffix(strings.TrimSuffix(resolvedSortField, ".keyword"), ".ngram")
			pathSegs := strings.Split(cleanField, ".")
			if idxSchema != nil {
				b := idxSchema.ResolveField(resolvedSortField)
				if len(b.SourceJSONPath) > 0 {
					pathSegs = b.SourceJSONPath
				}
			}
			var rawVals []any
			var sortB schema.FieldBinding
			if idxSchema != nil {
				sortB = idxSchema.ResolveField(resolvedSortField)
			}
			if idxSchema != nil && idxSchema.IsDynamicFalseUnmappedField(resolvedSortField) {
				rawVals = nil
			} else if s.Entry.Nested == nil && idxSchema != nil && sortB.Kind == schema.StorageNestedSubfield && (idxSchema.NestedEvalRoot == "" || sortB.NestedPath != idxSchema.NestedEvalRoot) {
				rawVals = nil
			} else if s.Entry.Nested != nil && s.Entry.Nested.Filter != nil {
				nestedPath := deepestNestedSortPathLocal(s.Entry.Nested)
				if nestedPath == "" && idxSchema != nil {
					nestedPath = sortB.NestedPath
				}
				if nestedPath != "" && strings.HasPrefix(cleanField, nestedPath+".") {
					nestedSegs := strings.Split(nestedPath, ".")
					relSegs := strings.Split(strings.TrimPrefix(cleanField, nestedPath+"."), ".")
					nestedEvalSchema := deriveNestedEvalSchema(idxSchema, nestedPath)
					for _, cand := range extractNestedElementsAtPath(doc, nestedSegs) {
						elemDoc := buildSingleNestedElementDoc(nestedSegs, cand.obj)
						if evalBranchMatchesDoc(nestedEvalSchema, elemDoc, s.Entry.Nested.Filter) {
							rawVals = append(rawVals, collectScalarValuesAtPath(cand.obj, relSegs)...)
						}
					}
				} else {
					rawVals = collectSchemaAwareScalarValues(doc, resolvedSortField, pathSegs, idxSchema)
				}
			} else {
				rawVals = collectSchemaAwareScalarValues(doc, resolvedSortField, pathSegs, idxSchema)
				if len(rawVals) == 0 && idxSchema != nil && idxSchema.NestedEvalRoot != "" && sortB.NestedPath == idxSchema.NestedEvalRoot {
					rootSegs := strings.Split(idxSchema.NestedEvalRoot, ".")
					fullSegs := append(rootSegs, pathSegs...)
					rawVals = collectSchemaAwareScalarValues(doc, resolvedSortField, fullSegs, idxSchema)
					if len(rawVals) == 0 && len(sortB.RelativeJSONPath) > 0 {
						rawVals = collectSchemaAwareScalarValues(doc, resolvedSortField, sortB.RelativeJSONPath, idxSchema)
					}
				}
			}
			normVals := make([]any, 0, len(rawVals))
			for _, v := range rawVals {
				if jsonNum, ok := v.(json.Number); ok {
					if idxSchema != nil {
						bNum := idxSchema.ResolveField(resolvedSortField)
						if bNum.ESType == "unsigned_long" || bNum.DorisType == schema.DorisLargeInt {
							if uv, err := strconv.ParseUint(jsonNum.String(), 10, 64); err == nil {
								v = uv
							}
						}
					}
					if _, stillNum := v.(json.Number); stillNum {
						if iv, err := jsonNum.Int64(); err == nil {
							v = iv
						} else if fv, err := jsonNum.Float64(); err == nil {
							v = fv
						}
					}
				}
				if idxSchema != nil {
					b := idxSchema.ResolveField(resolvedSortField)
					if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
						switch tv := v.(type) {
						case string:
							switch strings.ToLower(strings.TrimSpace(tv)) {
							case "true", "1":
								v = true
							case "false", "0":
								v = false
							}
						case int64:
							v = tv != 0
						case float64:
							v = tv != 0
						}
					} else if b.ESType == "date_nanos" {
						if ns, ok := parseDateNanosValueRound58(v, b.Format); ok {
							v = ns
						}
					} else if b.ESType == "unsigned_long" || b.DorisType == schema.DorisLargeInt {
						if strVal, ok := v.(string); ok {
							trimmedUL := strings.TrimSpace(strVal)
							if trimmedUL == "" {
								if b.NullValue != nil {
									if uv, err := strconv.ParseUint(strings.TrimSpace(fmt.Sprintf("%v", b.NullValue)), 10, 64); err == nil {
										v = uv
									} else {
										continue
									}
								} else {
									continue
								}
							} else if uv, err := strconv.ParseUint(trimmedUL, 10, 64); err == nil {
								v = uv
							}
						}
					} else if strVal, ok := v.(string); ok {
						if b.EffectiveLowercase(true) {
							v = strings.ToLower(strVal)
						} else if b.ESType == "date" || b.DorisType == schema.DorisBigInt {
							if ms, ok := schema.ParseESDateToEpochMillis(strVal, time.Now().UTC()); ok {
								v = ms
							} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
								v = iv
							}
						} else if b.DorisType == schema.DorisDouble || b.ESType == "double" || b.ESType == "float" || b.ESType == "half_float" || b.ESType == "scaled_float" || strings.EqualFold(s.Entry.Type, "double") || strings.EqualFold(s.Entry.Type, "float") {
							if fv, ok := parseFiniteFloat(strings.TrimSpace(strVal)); ok {
								v = fv
							}
						}
					}
				}
				normVals = append(normVals, v)
			}
			var val any
			if len(normVals) == 1 {
				val = normVals[0]
			} else if len(normVals) > 1 {
				if s.Entry.Mode == "" && s.Entry.Order == "" {
					val = normVals[0]
				} else {
					val = reduceSortFieldValues(normVals, s.Entry.Mode, s.Entry.Order)
				}
			} else if s.Entry.Missing != "" {
				mStr := s.Entry.Missing
				if strings.EqualFold(mStr, "_last") || strings.EqualFold(mStr, "_first") {
					if idxSchema != nil {
						b := idxSchema.ResolveField(resolvedSortField)
						if b.ESType == "unsigned_long" || b.DorisType == schema.DorisLargeInt {
							desc := strings.EqualFold(s.Entry.Order, "desc")
							if (strings.EqualFold(mStr, "_last") && !desc) || (strings.EqualFold(mStr, "_first") && desc) {
								val = uint64(math.MaxUint64)
							} else {
								val = uint64(0)
							}
						}
					}
				} else {
					if strings.EqualFold(s.Entry.Type, "boolean") {
						switch strings.ToLower(strings.TrimSpace(mStr)) {
						case "true", "1":
							val = true
						case "false", "0":
							val = false
						}
					}
					if idxSchema != nil && val == nil {
						b := idxSchema.ResolveField(resolvedSortField)
						if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
							switch strings.ToLower(strings.TrimSpace(mStr)) {
							case "true", "1":
								val = true
							case "false", "0":
								val = false
							}
						} else if b.ESType == "date_nanos" {
							if ns, ok := parseDateNanosValueRound58(mStr, b.Format); ok {
								val = ns
							}
						} else if b.ESType == "date" || b.DorisType == schema.DorisBigInt {
							if ms, ok := schema.ParseESDateToEpochMillis(mStr, time.Now().UTC()); ok {
								val = ms
							}
						}
					}
					if val == nil && idxSchema != nil {
						b := idxSchema.ResolveField(resolvedSortField)
						if b.ESType == "unsigned_long" || b.DorisType == schema.DorisLargeInt {
							if uv, err := strconv.ParseUint(strings.TrimSpace(mStr), 10, 64); err == nil {
								val = uv
							}
						}
					}
					if val == nil {
						if iv, err := strconv.ParseInt(mStr, 10, 64); err == nil {
							val = iv
						} else if fv, err := strconv.ParseFloat(mStr, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
							val = fv
						} else {
							if idxSchema != nil {
								b := idxSchema.ResolveField(resolvedSortField)
								if b.EffectiveLowercase(true) {
									mStr = strings.ToLower(mStr)
								}
							}
							val = mStr
						}
					}
				}
			}
			out = append(out, formatSortValueWithEntryFormatR63(val, s, idxSchema))
		}
	}
	return out
}

func reduceSortFieldValues(vals []any, mode, order string) any {
	if len(vals) == 0 {
		return nil
	}
	if len(vals) == 1 {
		return vals[0]
	}
	effMode := strings.ToLower(strings.TrimSpace(mode))
	if effMode == "" {
		if strings.EqualFold(order, "desc") {
			effMode = "max"
		} else {
			effMode = "min"
		}
	}
	nums := make([]float64, 0, len(vals))
	allInt := true
	allNumeric := true
	for _, v := range vals {
		if _, isInt := v.(int64); !isInt {
			allInt = false
		}
		if f, ok := toFloat64(v); ok {
			nums = append(nums, f)
		} else {
			allNumeric = false
			break
		}
	}
	if allNumeric && len(nums) > 0 {
		switch effMode {
		case "max":
			res := nums[0]
			for _, f := range nums[1:] {
				if f > res {
					res = f
				}
			}
			if allInt {
				return int64(res)
			}
			return res
		case "sum":
			var sum float64
			for _, f := range nums {
				sum += f
			}
			if allInt {
				return int64(sum)
			}
			return sum
		case "avg":
			var sum float64
			for _, f := range nums {
				sum += f
			}
			return sum / float64(len(nums))
		case "median":
			sorted := append([]float64(nil), nums...)
			sort.Float64s(sorted)
			mid := len(sorted) / 2
			if len(sorted)%2 == 1 {
				return sorted[mid]
			}
			return (sorted[mid-1] + sorted[mid]) / 2.0
		default: // "min"
			res := nums[0]
			for _, f := range nums[1:] {
				if f < res {
					res = f
				}
			}
			if allInt {
				return int64(res)
			}
			return res
		}
	}
	strs := make([]string, len(vals))
	allIPv4 := true
	for i, v := range vals {
		strs[i] = fmt.Sprintf("%v", v)
		if _, ok := parseIPv4SortUint32(strs[i]); !ok {
			allIPv4 = false
		}
	}
	if allIPv4 {
		sort.Slice(strs, func(i, j int) bool {
			ipI, _ := parseIPv4SortUint32(strs[i])
			ipJ, _ := parseIPv4SortUint32(strs[j])
			return ipI < ipJ
		})
		switch effMode {
		case "max":
			return strs[len(strs)-1]
		case "median":
			return strs[len(strs)/2]
		case "avg":
			var sum float64
			for _, s := range strs {
				ip, _ := parseIPv4SortUint32(s)
				sum += float64(ip)
			}
			return sum / float64(len(strs))
		case "sum":
			var sum int64
			for _, s := range strs {
				ip, _ := parseIPv4SortUint32(s)
				sum += int64(ip)
			}
			return sum
		default:
			return strs[0]
		}
	}
	sort.Strings(strs)
	if effMode == "max" {
		return strs[len(strs)-1]
	}
	if effMode == "median" {
		return strs[len(strs)/2]
	}
	return strs[0]
}

func filterSourceJSON(raw json.RawMessage, sf *esast.SourceFilter) json.RawMessage {
	if sf == nil {
		return raw
	}
	if sf.Disabled {
		return nil
	}
	if len(sf.Includes) == 0 && len(sf.Excludes) == 0 {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return raw
	}
	filtered := filterMapByPaths(doc, "", sf.Includes, sf.Excludes)
	out, err := json.Marshal(filtered)
	if err != nil {
		return raw
	}
	return json.RawMessage(out)
}

func filterMapByPaths(m map[string]any, prefix string, includes, excludes []string) map[string]any {
	out := make(map[string]any)
	for k, v := range m {
		fullPath := k
		if prefix != "" {
			fullPath = prefix + "." + k
		}
		if matchesAnyGlob(fullPath, excludes) {
			continue
		}
		if len(includes) > 0 {
			exactOrParentMatch := matchesAnyGlob(fullPath, includes)
			hasChildInclude := hasWildcardChildInclude(fullPath, includes)
			if !exactOrParentMatch && !hasChildInclude {
				continue
			}
			if !exactOrParentMatch && hasChildInclude {
				if subMap, ok := v.(map[string]any); ok {
					filteredSub := filterMapByPaths(subMap, fullPath, includes, excludes)
					if len(filteredSub) > 0 {
						out[k] = filteredSub
					}
					continue
				}
				if subSlice, ok := v.([]any); ok {
					var newSlice []any
					for _, elem := range subSlice {
						if elemMap, ok := elem.(map[string]any); ok {
							filteredElem := filterMapByPaths(elemMap, fullPath, includes, excludes)
							if len(filteredElem) > 0 {
								newSlice = append(newSlice, filteredElem)
							}
						}
					}
					if len(newSlice) > 0 {
						out[k] = newSlice
					}
					continue
				}
				continue
			}
		}
		if subMap, ok := v.(map[string]any); ok && len(excludes) > 0 {
			out[k] = filterMapByPaths(subMap, fullPath, nil, excludes)
			continue
		}
		if subSlice, ok := v.([]any); ok && len(excludes) > 0 {
			newSlice := make([]any, 0, len(subSlice))
			for _, elem := range subSlice {
				if elemMap, ok := elem.(map[string]any); ok {
					newSlice = append(newSlice, filterMapByPaths(elemMap, fullPath, nil, excludes))
				} else {
					newSlice = append(newSlice, elem)
				}
			}
			out[k] = newSlice
			continue
		}
		out[k] = v
	}
	return out
}

func hasWildcardChildInclude(fullPath string, includes []string) bool {
	pathSegs := strings.Split(fullPath, ".")
	for _, inc := range includes {
		if strings.HasPrefix(inc, fullPath+".") {
			return true
		}
		incSegs := strings.Split(inc, ".")
		matchedPrefix := true
		for i, ps := range pathSegs {
			if i >= len(incSegs) {
				matchedPrefix = false
				break
			}
			if starIdx := strings.IndexByte(incSegs[i], '*'); starIdx >= 0 {
				litPrefix := incSegs[i][:starIdx]
				if strings.HasPrefix(ps, litPrefix) {
					return true
				}
			}
			if !matchWildcardPattern(incSegs[i], ps) {
				matchedPrefix = false
				break
			}
		}
		if matchedPrefix && len(incSegs) > len(pathSegs) {
			return true
		}
	}
	return false
}

func matchesAnyGlob(path string, patterns []string) bool {
	for _, pat := range patterns {
		if matchWildcardPattern(pat, path) {
			return true
		}
	}
	return false
}

func formatDateHistogramKeyAsString(epochMs int64, spec *esast.DateHistogramAggSpec) string {
	return formatDateHistogramKeyAsStringRound60(epochMs, spec)
}

func sortedOrderMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		ki, kj := strings.TrimSpace(keys[i]), strings.TrimSpace(keys[j])
		pi := ki != "_key" && ki != "_term" && ki != "key"
		pj := kj != "_key" && kj != "_term" && kj != "key"
		if pi != pj {
			return pi
		}
		return ki < kj
	})
	return keys
}

func sortHistogramBuckets(buckets []map[string]any, order any) []map[string]any {
	type histSortSpec struct {
		target string
		desc   bool
	}
	var specs []histSortSpec
	parseMap := func(m map[string]any) {
		for _, k := range sortedOrderMapKeys(m) {
			v := m[k]
			if dir := extractCompositeSourceOrder(v); dir != "" {
				specs = append(specs, histSortSpec{
					target: strings.TrimSpace(k),
					desc:   strings.EqualFold(strings.TrimSpace(dir), "desc"),
				})
			}
		}
	}
	switch ov := order.(type) {
	case map[string]any:
		parseMap(ov)
	case []any:
		for _, item := range ov {
			if m, ok := item.(map[string]any); ok {
				parseMap(m)
			}
		}
	}
	if len(specs) == 0 || len(buckets) <= 1 {
		return buckets
	}
	sort.SliceStable(buckets, func(i, j int) bool {
		for _, sp := range specs {
			var vi, vj float64
			var okI, okJ bool
			switch sp.target {
			case "_key", "_term", "key":
				vi, okI = toFloat64(buckets[i]["key"])
				vj, okJ = toFloat64(buckets[j]["key"])
			case "_count", "doc_count":
				vi, okI = toFloat64(buckets[i]["doc_count"])
				vj, okJ = toFloat64(buckets[j]["doc_count"])
			default:
				vi, okI = extractBucketMetricByPath(buckets[i], sp.target)
				vj, okJ = extractBucketMetricByPath(buckets[j], sp.target)
			}
			if !okI && !okJ {
				continue
			}
			if !okI {
				return false
			}
			if !okJ {
				return true
			}
			if vi != vj {
				if sp.desc {
					return vi > vj
				}
				return vi < vj
			}
		}
		ki, _ := toFloat64(buckets[i]["key"])
		kj, _ := toFloat64(buckets[j]["key"])
		return ki < kj
	})
	return buckets
}

func (s *Server) isHighlightWeightMatchesDisabledR65(indexName string) bool {
	if s == nil || indexName == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cs := s.indexCustomSettings[indexName]
	if cs == nil {
		return false
	}
	for _, k := range []string{"index.highlight.weight_matches_mode.enabled", "highlight.weight_matches_mode.enabled"} {
		if v, ok := cs[k]; ok && v != nil {
			if b, isB := v.(bool); isB {
				return !b
			}
			sVal := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
			return sVal == "false" || sVal == "0" || sVal == "off" || sVal == "no"
		}
	}
	return false
}

func buildHighlightMapWithSchema(raw json.RawMessage, req *esast.SearchRequest, hitSchema *schema.IndexSchema) map[string][]string {
	var idxName string
	if hitSchema != nil {
		idxName = hitSchema.IndexName
	}
	return buildHighlightMapWithSchemaAndServerWave3R63(nil, idxName, raw, req, hitSchema)
}

func buildHighlightMapWithSchemaAndServerWave3R63(srv *Server, indexName string, raw json.RawMessage, req *esast.SearchRequest, hitSchema *schema.IndexSchema) map[string][]string {
	if req == nil || req.Highlight == nil || len(req.Highlight.Fields) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	checkHighlightDocMaxAnalyzedOffsetR61Search(doc, req, hitSchema, -1)
	out := make(map[string][]string)
	var allLeafPaths map[string][]string
	fieldNames := make([]string, 0, len(req.Highlight.Fields))
	for field := range req.Highlight.Fields {
		fieldNames = append(fieldNames, field)
	}
	sort.Slice(fieldNames, func(i, j int) bool {
		wi := strings.ContainsAny(fieldNames[i], "*?")
		wj := strings.ContainsAny(fieldNames[j], "*?")
		if wi != wj {
			return !wi
		}
		return fieldNames[i] < fieldNames[j]
	})
	for _, field := range fieldNames {
		fSpec := req.Highlight.FieldSpec(field)
		effTagSchema := req.Highlight.TagSchema
		if fSpec.TagSchema != "" {
			effTagSchema = fSpec.TagSchema
		}
		preTag := "<em>"
		postTag := "</em>"
		if strings.EqualFold(effTagSchema, "styled") {
			preTag = `<em class="hlt1">`
			postTag = "</em>"
		}
		if len(req.Highlight.PreTags) > 0 && req.Highlight.PreTags[0] != "" {
			preTag = req.Highlight.PreTags[0]
		}
		if len(req.Highlight.PostTags) > 0 && req.Highlight.PostTags[0] != "" {
			postTag = req.Highlight.PostTags[0]
		}
		if len(fSpec.PreTags) > 0 && fSpec.PreTags[0] != "" {
			preTag = fSpec.PreTags[0]
		}
		if len(fSpec.PostTags) > 0 && fSpec.PostTags[0] != "" {
			postTag = fSpec.PostTags[0]
		}
		effEncoder := req.Highlight.Encoder
		if fSpec.Encoder != "" {
			effEncoder = fSpec.Encoder
		}
		htmlEscape := strings.EqualFold(effEncoder, "html")

		effQuery := req.Query
		if req.Highlight.HighlightQuery != nil {
			effQuery = req.Highlight.HighlightQuery
		}
		if fSpec.HighlightQuery != nil {
			effQuery = fSpec.HighlightQuery
		}

		requireFieldMatch := true
		if req.Highlight.RequireFieldMatch != nil {
			requireFieldMatch = *req.Highlight.RequireFieldMatch
		}
		if fSpec.RequireFieldMatch != nil {
			requireFieldMatch = *fSpec.RequireFieldMatch
		}
		if fSpec.HighlightQuery != nil && fSpec.RequireFieldMatch == nil && req.Highlight.RequireFieldMatch == nil {
			requireFieldMatch = false
		}

		effFragSize := 0
		if req.Highlight.FragmentSize != nil {
			effFragSize = *req.Highlight.FragmentSize
		}
		if fSpec.FragmentSize != nil {
			effFragSize = *fSpec.FragmentSize
		}
		effNumFrags := -1
		if req.Highlight.NumberOfFragments != nil {
			effNumFrags = *req.Highlight.NumberOfFragments
		}
		if fSpec.NumberOfFragments != nil {
			effNumFrags = *fSpec.NumberOfFragments
		}
		if effNumFrags > 0 && effFragSize <= 0 {
			effFragSize = 100
		}
		effNoMatchSize := 0
		if req.Highlight.NoMatchSize != nil {
			effNoMatchSize = *req.Highlight.NoMatchSize
		}
		if fSpec.NoMatchSize != nil {
			effNoMatchSize = *fSpec.NoMatchSize
		}

		effHLType := strings.ToLower(strings.TrimSpace(fSpec.Type))
		if effHLType == "" {
			effHLType = strings.ToLower(strings.TrimSpace(req.Highlight.Type))
		}
		if effHLType == "" {
			effHLType = "unified"
		}
		forceSrc := (fSpec.ForceSource != nil && *fSpec.ForceSource) || (req.Highlight.ForceSource != nil && *req.Highlight.ForceSource)
		fieldMaxOffset := -1
		if fSpec.MaxAnalyzedOffset != nil {
			fieldMaxOffset = *fSpec.MaxAnalyzedOffset
		} else if req.Highlight.MaxAnalyzedOffset != nil {
			fieldMaxOffset = *req.Highlight.MaxAnalyzedOffset
		}

		cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
		if strings.ContainsAny(cleanField, "*?") {
			if allLeafPaths == nil {
				allLeafPaths = make(map[string][]string)
				collectAllLeafStringPaths(doc, "", allLeafPaths)
				if hitSchema != nil {
					for mfName, mfBind := range hitSchema.Fields {
						if mfBind.AliasTarget != "" || strings.HasSuffix(mfName, ".keyword") {
							continue
						}
						mfType := strings.ToLower(strings.TrimSpace(mfBind.ESType))
						if mfType != "text" && mfType != "search_as_you_type" && mfType != "match_only_text" {
							continue
						}
						if _, exists := allLeafPaths[mfName]; exists {
							continue
						}
						if mfVals := collectHighlightFieldStrings(doc, mfName, hitSchema); len(mfVals) > 0 {
							allLeafPaths[mfName] = mfVals
						}
					}
				}
			}
			leafKeys := make([]string, 0, len(allLeafPaths))
			for lk := range allLeafPaths {
				leafKeys = append(leafKeys, lk)
			}
			sort.Strings(leafKeys)
			queryHasNested := queryContainsNested(effQuery)
			effectiveHLMode := effHLType
			if effHLType == "unified" && (len(req.KNN) > 0 || queryHasNested || (srv != nil && srv.isHighlightWeightMatchesDisabledR65(indexName))) {
				effectiveHLMode = "plain"
			}
			for _, leafPath := range leafKeys {
				vals := allLeafPaths[leafPath]
				if _, alreadyExplicit := out[leafPath]; alreadyExplicit {
					continue
				}
				if hitSchema != nil && hitSchema.ResolveField(leafPath).NestedPath != "" && !queryHasNested {
					continue
				}
				if matchWildcardPattern(cleanField, leafPath) {
					targetFields := []string{leafPath}
					if len(fSpec.MatchedFields) > 0 {
						targetFields = append(targetFields, fSpec.MatchedFields...)
					}
					leafMaxOff := fieldMaxOffset
					if effHLType == "fvh" || effHLType == "fast-vector-highlighter" ||
						(effHLType == "unified" && fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(hitSchema, leafPath) && !forceSrc) {
						leafMaxOff = -1
					}
					isKw := false
					if hitSchema != nil {
						et := strings.ToLower(strings.TrimSpace(hitSchema.ResolveField(leafPath).ESType))
						isKw = et == "keyword" || et == "constant_keyword" || et == "wildcard"
					}
					re := compileHighlightRegexForFields(effQuery, targetFields, requireFieldMatch, hitSchema)
					frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(vals, re, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, leafMaxOff, effectiveHLMode, isKw)
					if len(frags) > 0 {
						out[leafPath] = frags
					}
				}
			}
			continue
		}

		if effHLType == "fvh" || effHLType == "fast-vector-highlighter" ||
			(effHLType == "unified" && fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(hitSchema, field) && !forceSrc) {
			fieldMaxOffset = -1
		}
		targetFields := []string{field}
		if len(fSpec.MatchedFields) > 0 {
			targetFields = append(targetFields, fSpec.MatchedFields...)
		}
		vals := collectHighlightFieldStrings(doc, field, hitSchema)
		if saytFrags, handledSAYT := highlightSAYTBoolPrefixR62Search(effQuery, field, vals, preTag, postTag, htmlEscape, hitSchema); handledSAYT {
			if len(saytFrags) > 0 {
				out[field] = saytFrags
			}
			continue
		}
		effectiveHLMode := effHLType
		if effHLType == "unified" && (len(req.KNN) > 0 || queryContainsNested(effQuery) || (srv != nil && srv.isHighlightWeightMatchesDisabledR65(indexName))) {
			effectiveHLMode = "plain"
		}
		if effectiveHLMode == "annotated" {
			if frags := buildAnnotatedHighlightSnippetsWave3R63(vals, effQuery, fieldMaxOffset); len(frags) > 0 {
				out[field] = frags
			}
			continue
		}
		if frags, handledNG := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63(indexName, hitSchema, field, vals, effQuery, preTag, postTag, htmlEscape); handledNG {
			if len(frags) > 0 {
				out[field] = frags
			}
			continue
		}
		isKw := false
		if hitSchema != nil {
			et := strings.ToLower(strings.TrimSpace(hitSchema.ResolveField(field).ESType))
			isKw = et == "keyword" || et == "constant_keyword" || et == "wildcard"
		}
		if !isKw && len(fSpec.MatchedFields) > 0 && strings.EqualFold(effectiveHLMode, "unified") {
			if frags, handledMF := srv.buildUnifiedMatchedFieldsHighlightSnippetsR66(indexName, hitSchema, field, fSpec.MatchedFields, vals, effQuery, requireFieldMatch, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, fieldMaxOffset); handledMF {
				if len(frags) > 0 {
					out[field] = frags
				}
				continue
			}
		}
		re := compileHighlightRegexForFields(effQuery, targetFields, requireFieldMatch, hitSchema)
		frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(vals, re, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, fieldMaxOffset, effectiveHLMode, isKw)
		if len(frags) > 0 {
			out[field] = frags
		}
	}
	return out
}

func collectHighlightFieldStrings(doc map[string]any, field string, hitSchema *schema.IndexSchema) []string {
	cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	for _, sfx := range []string{"._2gram", "._3gram", "._4gram", "._index_prefix"} {
		cleanField = strings.TrimSuffix(cleanField, sfx)
	}
	pathSegs := strings.Split(cleanField, ".")
	if hitSchema != nil {
		b := hitSchema.ResolveField(field)
		if len(b.SourceJSONPath) > 0 {
			pathSegs = b.SourceJSONPath
			cleanField = strings.Join(b.SourceJSONPath, ".")
		} else if b.AliasTarget != "" {
			cleanField = strings.TrimSuffix(strings.TrimSuffix(b.AliasTarget, ".keyword"), ".ngram")
			pathSegs = strings.Split(cleanField, ".")
		} else if strings.Contains(cleanField, ".") {
			if dot := strings.LastIndexByte(cleanField, '.'); dot > 0 {
				parentPath := cleanField[:dot]
				subName := cleanField[dot+1:]
				if rawParent, okP := lookupRawPropertyWithMultiFieldR61Search(hitSchema, parentPath); okP {
					if _, isMF := rawParent.Fields[subName]; isMF {
						cleanField = parentPath
						pathSegs = strings.Split(cleanField, ".")
					}
				}
			}
		}
	}
	vals := collectStringValuesAtPath(doc, pathSegs)
	if len(vals) == 0 && hitSchema != nil && hitSchema.RawMapping != nil && hasMappedPropertyScriptsR62Search(hitSchema.RawMapping.Properties) {
		if calcMap := evalIndexTimeMappedFieldsForHitR62Search(hitSchema, doc); len(calcMap) > 0 {
			for _, cv := range calcMap[cleanField] {
				vals = append(vals, fmt.Sprintf("%v", cv))
			}
		}
	}
	if len(vals) == 0 && hitSchema != nil && hitSchema.RawMapping != nil {
		visited := map[string]bool{cleanField: true}
		frontier := []string{cleanField}
		for hop := 0; hop < 4 && len(frontier) > 0; hop++ {
			var nextFrontier []string
			for _, target := range frontier {
				targetsToCheck := []string{target}
				for fn, fb := range hitSchema.Fields {
					if fb.AliasTarget == target || strings.TrimSuffix(fb.AliasTarget, ".keyword") == target {
						targetsToCheck = append(targetsToCheck, fn)
					}
				}
				for _, t := range targetsToCheck {
					for _, srcPath := range collectCopyToSourcePaths(hitSchema.RawMapping.Properties, "", t) {
						vals = append(vals, collectStringValuesAtPath(doc, strings.Split(srcPath, "."))...)
						if !visited[srcPath] {
							visited[srcPath] = true
							nextFrontier = append(nextFrontier, srcPath)
						}
					}
				}
			}
			frontier = nextFrontier
		}
	}
	return vals
}

func collectCopyToSourcePaths(props map[string]esast.FieldProperty, prefix, target string) []string {
	var out []string
	for name, prop := range props {
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		for _, ct := range prop.CopyToSlice() {
			if ct == target || strings.TrimSuffix(ct, ".keyword") == target {
				out = append(out, full)
			}
		}
		if len(prop.Properties) > 0 {
			out = append(out, collectCopyToSourcePaths(prop.Properties, full, target)...)
		}
	}
	return out
}

func compileHighlightRegexForFields(q *esast.Query, targetFields []string, requireFieldMatch bool, hitSchema *schema.IndexSchema) *regexp.Regexp {
	var terms []string
	if !requireFieldMatch {
		terms = extractQueryTerms(q)
	} else {
		allowed := buildAllowedHighlightQueryFields(targetFields, hitSchema)
		collectTermsFromQueryForFields(q, allowed, &terms)
	}
	if len(terms) == 0 {
		return nil
	}
	var quotedTerms []string
	seenTerms := make(map[string]struct{}, len(terms))
	for _, term := range terms {
		term = strings.Trim(term, "\"")
		if len(strings.Trim(term, "*?")) == 0 {
			continue
		}
		lc := strings.ToLower(term)
		if _, exists := seenTerms[lc]; exists {
			continue
		}
		seenTerms[lc] = struct{}{}
		if strings.ContainsAny(term, "*?") {
			var sb strings.Builder
			for _, r := range term {
				switch r {
				case '*':
					sb.WriteString(`[\p{L}\p{N}_]*`)
				case '?':
					sb.WriteString(`[\p{L}\p{N}_]`)
				default:
					sb.WriteString(regexp.QuoteMeta(string(r)))
				}
			}
			quotedTerms = append(quotedTerms, sb.String())
		} else {
			quotedTerms = append(quotedTerms, regexp.QuoteMeta(term))
		}
	}
	if len(quotedTerms) == 0 {
		return nil
	}
	sort.SliceStable(quotedTerms, func(i, j int) bool {
		return len(quotedTerms[i]) > len(quotedTerms[j])
	})
	re, err := painless.CompileBoundedRawRegex("(?i)(" + strings.Join(quotedTerms, "|") + ")")
	if err != nil {
		return nil
	}
	return re
}

func buildAllowedHighlightQueryFields(targetFields []string, hitSchema *schema.IndexSchema) map[string]bool {
	allowed := make(map[string]bool, len(targetFields)*4)
	addField := func(f string) {
		if f == "" {
			return
		}
		clean := strings.TrimSuffix(strings.TrimSuffix(f, ".keyword"), ".ngram")
		allowed[f] = true
		allowed[clean] = true
		allowed[clean+".keyword"] = true
		allowed[clean+".ngram"] = true
	}
	for _, tf := range targetFields {
		addField(tf)
		if hitSchema != nil {
			b := hitSchema.ResolveField(tf)
			if b.ESFieldPath != "" {
				addField(b.ESFieldPath)
			}
			if len(b.SourceJSONPath) > 0 {
				addField(strings.Join(b.SourceJSONPath, "."))
			}
			if b.AliasTarget != "" {
				addField(b.AliasTarget)
			}
			clean := strings.TrimSuffix(strings.TrimSuffix(tf, ".keyword"), ".ngram")
			if len(b.SourceJSONPath) > 0 {
				clean = strings.Join(b.SourceJSONPath, ".")
			}
			for fn, fb := range hitSchema.Fields {
				if fb.AliasTarget == tf || fb.AliasTarget == clean || strings.TrimSuffix(fb.AliasTarget, ".keyword") == clean {
					addField(fn)
				}
				if len(fb.SourceJSONPath) > 0 && strings.Join(fb.SourceJSONPath, ".") == clean {
					addField(fn)
				}
			}
			for nestedRoot := range hitSchema.NestedRoots {
				if strings.HasPrefix(clean, nestedRoot+".") {
					addField(strings.TrimPrefix(clean, nestedRoot+"."))
				}
			}
			if hitSchema.RawMapping != nil {
				visitedSrc := map[string]bool{clean: true}
				frontierSrc := []string{clean}
				for hop := 0; hop < 4 && len(frontierSrc) > 0; hop++ {
					var nextFrontier []string
					for _, t := range frontierSrc {
						for _, src := range collectCopyToSourcePaths(hitSchema.RawMapping.Properties, "", t) {
							addField(src)
							if !visitedSrc[src] {
								visitedSrc[src] = true
								nextFrontier = append(nextFrontier, src)
							}
						}
					}
					frontierSrc = nextFrontier
				}
				visitedDst := map[string]bool{clean: true}
				frontierDst := []string{clean}
				for hop := 0; hop < 4 && len(frontierDst) > 0; hop++ {
					var nextFrontier []string
					for _, s := range frontierDst {
						for _, dst := range collectCopyToTargetsForField(hitSchema.RawMapping.Properties, "", s) {
							addField(dst)
							cleanDst := strings.TrimSuffix(dst, ".keyword")
							if !visitedDst[cleanDst] {
								visitedDst[cleanDst] = true
								nextFrontier = append(nextFrontier, cleanDst)
							}
						}
					}
					frontierDst = nextFrontier
				}
			}
			for fn, fb := range hitSchema.Fields {
				if fb.AliasTarget != "" {
					cleanTarget := strings.TrimSuffix(strings.TrimSuffix(fb.AliasTarget, ".keyword"), ".ngram")
					if allowed[fb.AliasTarget] || allowed[cleanTarget] {
						addField(fn)
					}
				}
			}
		}
	}
	return allowed
}

func collectCopyToTargetsForField(props map[string]esast.FieldProperty, prefix, sourceField string) []string {
	var out []string
	for name, prop := range props {
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		if full == sourceField {
			out = append(out, prop.CopyToSlice()...)
		}
		if len(prop.Properties) > 0 {
			out = append(out, collectCopyToTargetsForField(prop.Properties, full, sourceField)...)
		}
	}
	return out
}

func fieldMatchesAllowedHighlightSet(queryField string, allowed map[string]bool) bool {
	if len(allowed) == 0 {
		return true
	}
	qf := queryField
	if idx := strings.IndexByte(qf, '^'); idx >= 0 {
		qf = qf[:idx]
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(qf, ".keyword"), ".ngram")
	if allowed[qf] || allowed[clean] {
		return true
	}
	if strings.ContainsAny(clean, "*?") {
		for af := range allowed {
			if matchWildcardPattern(clean, af) {
				return true
			}
		}
	}
	return false
}

func collectTermsFromQueryForFields(q *esast.Query, allowed map[string]bool, out *[]string) {
	if q == nil {
		return
	}
	for field, te := range q.Term {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", te.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	if q.Terms != nil {
		for f, vals := range q.Terms.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				for _, v := range vals {
					if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
						*out = append(*out, s)
					}
				}
			}
		}
	}
	for field, me := range q.Match {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			*out = append(*out, strings.Fields(fmt.Sprintf("%v", me.Query))...)
		}
	}
	for field, pe := range q.MatchPhrase {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			if pe.Slop > 0 {
				*out = append(*out, strings.Fields(pe.Query)...)
			} else {
				*out = append(*out, pe.Query)
			}
		}
	}
	for field, pe := range q.MatchPhrasePrefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			words := strings.Fields(pe.Query)
			if len(words) > 0 {
				*out = append(*out, words[:len(words)-1]...)
				*out = append(*out, words[len(words)-1]+"*")
			}
		}
	}
	for field, pe := range q.MatchBoolPrefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			words := strings.Fields(pe.Query)
			if len(words) > 0 {
				*out = append(*out, words[:len(words)-1]...)
				*out = append(*out, words[len(words)-1]+"*")
			}
		}
	}
	if q.CombinedFields != nil && q.CombinedFields.Query != nil {
		matched := len(q.CombinedFields.Fields) == 0
		for _, f := range q.CombinedFields.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			*out = append(*out, strings.Fields(fmt.Sprintf("%v", q.CombinedFields.Query))...)
		}
	}
	if q.MultiMatch != nil && q.MultiMatch.Query != nil {
		matched := len(q.MultiMatch.Fields) == 0
		for _, f := range q.MultiMatch.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			qStr := fmt.Sprintf("%v", q.MultiMatch.Query)
			if strings.EqualFold(q.MultiMatch.Type, "phrase") {
				if q.MultiMatch.Slop > 0 {
					*out = append(*out, strings.Fields(qStr)...)
				} else {
					*out = append(*out, qStr)
				}
			} else if strings.EqualFold(q.MultiMatch.Type, "phrase_prefix") || strings.EqualFold(q.MultiMatch.Type, "bool_prefix") {
				words := strings.Fields(qStr)
				if len(words) > 0 {
					*out = append(*out, words[:len(words)-1]...)
					*out = append(*out, words[len(words)-1]+"*")
				}
			} else {
				*out = append(*out, strings.Fields(qStr)...)
			}
		}
	}
	if q.QueryString != nil && q.QueryString.Query != "" {
		defaultMatched := q.QueryString.DefaultField == "" && len(q.QueryString.Fields) == 0
		if q.QueryString.DefaultField != "" && fieldMatchesAllowedHighlightSet(q.QueryString.DefaultField, allowed) {
			defaultMatched = true
		}
		for _, f := range q.QueryString.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				defaultMatched = true
				break
			}
		}
		extractLuceneScopedTermsForHighlight(q.QueryString.Query, defaultMatched, allowed, out)
	}
	if q.SimpleQueryString != nil && q.SimpleQueryString.Query != "" {
		matched := len(q.SimpleQueryString.Fields) == 0
		for _, f := range q.SimpleQueryString.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			for _, tok := range strings.Fields(q.SimpleQueryString.Query) {
				if tildeIdx := strings.LastIndexByte(tok, '~'); tildeIdx > 0 {
					allDigits := true
					for j := tildeIdx + 1; j < len(tok); j++ {
						if (tok[j] < '0' || tok[j] > '9') && tok[j] != '.' && tok[j] != ')' && tok[j] != '"' {
							allDigits = false
							break
						}
					}
					if allDigits {
						tok = tok[:tildeIdx]
					}
				}
				tok = strings.Trim(tok, "()\"+-|~")
				if strings.Trim(tok, "*?") != "" {
					*out = append(*out, tok)
				}
			}
		}
	}
	for field, we := range q.Wildcard {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if strings.Trim(we.Value, "*?") != "" {
				*out = append(*out, we.Value)
			}
		}
	}
	for field, pe := range q.Prefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Value != "" {
			*out = append(*out, pe.Value+"*")
		}
	}
	for field, ts := range q.TermsSet {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			for _, v := range ts.Terms {
				if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
					*out = append(*out, s)
				}
			}
		}
	}
	for field, fe := range q.Fuzzy {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", fe.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	for field, re := range q.Regexp {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if cleaned := strings.Trim(re.Value, ".*+?^$()[]{}|\\"); cleaned != "" {
				*out = append(*out, cleaned)
			}
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectTermsFromQueryForFields(&q.Bool.Must[i], allowed, out)
		}
		for i := range q.Bool.Should {
			collectTermsFromQueryForFields(&q.Bool.Should[i], allowed, out)
		}
		for i := range q.Bool.Filter {
			collectTermsFromQueryForFields(&q.Bool.Filter[i], allowed, out)
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectTermsFromQueryForFields(&q.DisMax.Queries[i], allowed, out)
		}
	}
	if q.Boosting != nil {
		collectTermsFromQueryForFields(&q.Boosting.Positive, allowed, out)
	}
	if q.Nested != nil {
		collectTermsFromQueryForFields(&q.Nested.Query, allowed, out)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectTermsFromQueryForFields(q.FunctionScore.Query, allowed, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectTermsFromQueryForFields(q.ScriptScore.Query, allowed, out)
	}
	if q.ConstantScore != nil {
		collectTermsFromQueryForFields(&q.ConstantScore.Filter, allowed, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectTermsFromQueryForFields(q.Wrapper.Decoded, allowed, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectTermsFromQueryForFields(q.Pinned.Organic, allowed, out)
	}
	for field, st := range q.SpanTerm {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", st.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	if q.SpanMulti != nil && q.SpanMulti.Match != nil {
		collectTermsFromQueryForFields(q.SpanMulti.Match, allowed, out)
	}
	if q.SpanNear != nil {
		for i := range q.SpanNear.Clauses {
			collectTermsFromQueryForFields(&q.SpanNear.Clauses[i], allowed, out)
		}
	}
	if q.SpanOr != nil {
		for i := range q.SpanOr.Clauses {
			collectTermsFromQueryForFields(&q.SpanOr.Clauses[i], allowed, out)
		}
	}
	if q.SpanNot != nil && q.SpanNot.Include != nil {
		collectTermsFromQueryForFields(q.SpanNot.Include, allowed, out)
	}
	if q.SpanFirst != nil && q.SpanFirst.Match != nil {
		collectTermsFromQueryForFields(q.SpanFirst.Match, allowed, out)
	}
	if q.SpanContaining != nil {
		if q.SpanContaining.Big != nil {
			collectTermsFromQueryForFields(q.SpanContaining.Big, allowed, out)
		}
		if q.SpanContaining.Little != nil {
			collectTermsFromQueryForFields(q.SpanContaining.Little, allowed, out)
		}
	}
	if q.SpanWithin != nil {
		if q.SpanWithin.Big != nil {
			collectTermsFromQueryForFields(q.SpanWithin.Big, allowed, out)
		}
		if q.SpanWithin.Little != nil {
			collectTermsFromQueryForFields(q.SpanWithin.Little, allowed, out)
		}
	}
	if q.FieldMaskingSpan != nil && q.FieldMaskingSpan.Query != nil {
		if q.FieldMaskingSpan.Field == "" || fieldMatchesAllowedHighlightSet(q.FieldMaskingSpan.Field, allowed) {
			collectTermsFromQueryForFields(q.FieldMaskingSpan.Query, nil, out)
		} else {
			collectTermsFromQueryForFields(q.FieldMaskingSpan.Query, allowed, out)
		}
	}
	for field, rule := range q.Intervals {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			collectTermsFromIntervalsRule(&rule, out)
		}
	}
}

func collectTermsFromIntervalsRule(rule *esast.IntervalsRule, out *[]string) {
	if rule == nil {
		return
	}
	if rule.Match != nil && rule.Match.Query != "" {
		*out = append(*out, strings.Fields(rule.Match.Query)...)
	}
	if rule.Prefix != nil && rule.Prefix.Prefix != "" {
		*out = append(*out, rule.Prefix.Prefix+"*")
	}
	if rule.Wildcard != nil && strings.Trim(rule.Wildcard.Pattern, "*?") != "" {
		*out = append(*out, rule.Wildcard.Pattern)
	}
	if rule.Fuzzy != nil && rule.Fuzzy.Term != "" {
		*out = append(*out, rule.Fuzzy.Term)
	}
	if rule.AllOf != nil {
		for i := range rule.AllOf.Intervals {
			collectTermsFromIntervalsRule(&rule.AllOf.Intervals[i], out)
		}
	}
	if rule.AnyOf != nil {
		for i := range rule.AnyOf.Intervals {
			collectTermsFromIntervalsRule(&rule.AnyOf.Intervals[i], out)
		}
	}
}

func extractLuceneScopedTermsForHighlight(raw string, defaultMatched bool, allowed map[string]bool, out *[]string) {
	appendCleaned := func(tok string) {
		hadSlop := false
		if tildeIdx := strings.LastIndexByte(tok, '~'); tildeIdx > 0 {
			allDigits := true
			for j := tildeIdx + 1; j < len(tok); j++ {
				if (tok[j] < '0' || tok[j] > '9') && tok[j] != '.' && tok[j] != ')' && tok[j] != '"' {
					allDigits = false
					break
				}
			}
			if allDigits {
				hadSlop = true
				tok = tok[:tildeIdx]
			}
		}
		tok = strings.Trim(tok, "()\"+-!~")
		if strings.Trim(tok, "*?") != "" {
			*out = append(*out, tok)
			if hadSlop && strings.ContainsAny(tok, " \t") {
				for _, w := range strings.Fields(tok) {
					w = strings.Trim(w, "()\"+-!~*?")
					if w != "" {
						*out = append(*out, w)
					}
				}
			}
		}
	}
	n := len(raw)
	i := 0
	var activeGroupField string
	groupDepth := 0
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		if (raw[i] == '+' || raw[i] == '-' || raw[i] == '!') && i+1 < n && raw[i+1] == '(' {
			i++
		}
		if raw[i] == '(' {
			if groupDepth > 0 {
				groupDepth++
			}
			i++
			continue
		}
		if raw[i] == ')' {
			if groupDepth > 0 {
				groupDepth--
				if groupDepth == 0 {
					activeGroupField = ""
				}
			}
			i++
			continue
		}
		start := i
		inQuote := false
		colonIdx := -1
		for i < n {
			ch := raw[i]
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == '"' {
				inQuote = !inQuote
				i++
				continue
			}
			if !inQuote {
				if ch == ':' && colonIdx < 0 {
					colonIdx = i
					if i+1 < n {
						next := raw[i+1]
						if next == '(' || ((next == '+' || next == '-' || next == '!') && i+2 < n && raw[i+2] == '(') {
							fieldPrefix := strings.TrimLeft(raw[start:colonIdx], "+-!(")
							activeGroupField = fieldPrefix
							groupDepth = 1
							if next == '(' {
								i += 2
							} else {
								i += 3
							}
							start = i
							colonIdx = -1
							break
						}
					}
				}
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ')' {
					break
				}
			}
			i++
		}
		if start >= i {
			continue
		}
		tok := raw[start:i]
		upper := strings.ToUpper(strings.Trim(tok, "()"))
		if upper == "AND" || upper == "OR" || upper == "NOT" || upper == "TO" {
			continue
		}
		if colonIdx >= start {
			fieldName := strings.TrimLeft(raw[start:colonIdx], "+-!(")
			valPart := raw[colonIdx+1 : i]
			if fieldMatchesAllowedHighlightSet(fieldName, allowed) {
				appendCleaned(valPart)
			}
			continue
		}
		if activeGroupField != "" {
			if fieldMatchesAllowedHighlightSet(activeGroupField, allowed) {
				appendCleaned(tok)
			}
			continue
		}
		if defaultMatched {
			appendCleaned(tok)
		}
	}
}

func buildHighlightedFieldSnippetsWithMaxOffset(
	vals []string,
	re *regexp.Regexp,
	preTag, postTag string,
	htmlEscape bool,
	fragSize int,
	numFrags int,
	noMatchSize int,
	maxAnalyzedOffset int,
) []string {
	var out []string
	for _, v := range vals {
		analyzedV := v
		var unanalyzedSuffix string
		if maxAnalyzedOffset >= 0 {
			runes := []rune(v)
			if len(runes) > maxAnalyzedOffset {
				analyzedV = string(runes[:maxAnalyzedOffset])
				unanalyzedSuffix = string(runes[maxAnalyzedOffset:])
			}
		}
		if re == nil || !re.MatchString(analyzedV) {
			continue
		}
		if numFrags == 0 || fragSize <= 0 || utf8.RuneCountInString(v) <= fragSize {
			highlighted, ok := highlightWithCombinedRegexAndEncoder(analyzedV, re, preTag, postTag, htmlEscape)
			if ok {
				if unanalyzedSuffix != "" {
					if htmlEscape {
						highlighted += html.EscapeString(unanalyzedSuffix)
					} else {
						highlighted += unanalyzedSuffix
					}
				}
				out = append(out, highlighted)
			}
			continue
		}
		locs := re.FindAllStringIndex(analyzedV, -1)
		lastEnd := -1
		for _, loc := range locs {
			if loc[0] < lastEnd {
				continue
			}
			half := (fragSize - (loc[1] - loc[0])) / 2
			if half < 0 {
				half = 0
			}
			start := loc[0] - half
			if start < 0 {
				start = 0
			}
			end := start + fragSize
			if end > len(v) {
				end = len(v)
				start = end - fragSize
				if start < 0 {
					start = 0
				}
			}
			if end < loc[1] {
				end = loc[1]
			}
			for start > 0 && !utf8.RuneStart(v[start]) {
				start--
			}
			for end < len(v) && !utf8.RuneStart(v[end]) {
				end++
			}
			var highlighted string
			var ok bool
			if unanalyzedSuffix != "" && end > len(analyzedV) {
				hlPart := v[start:len(analyzedV)]
				tailPart := v[len(analyzedV):end]
				highlighted, ok = highlightWithCombinedRegexAndEncoder(hlPart, re, preTag, postTag, htmlEscape)
				if ok {
					if htmlEscape {
						highlighted += html.EscapeString(tailPart)
					} else {
						highlighted += tailPart
					}
				}
			} else {
				snippet := v[start:end]
				highlighted, ok = highlightWithCombinedRegexAndEncoder(snippet, re, preTag, postTag, htmlEscape)
			}
			if ok {
				out = append(out, highlighted)
				lastEnd = end
				if numFrags > 0 && len(out) >= numFrags {
					return out[:numFrags]
				}
			}
		}
	}
	if numFrags > 0 && len(out) > numFrags {
		out = out[:numFrags]
	}
	if len(out) == 0 && noMatchSize > 0 {
		for _, v := range vals {
			if v == "" {
				continue
			}
			runes := []rune(v)
			if len(runes) > noMatchSize {
				runes = runes[:noMatchSize]
			}
			s := string(runes)
			if htmlEscape {
				s = html.EscapeString(s)
			}
			return []string{s}
		}
	}
	return out
}

func highlightWithCombinedRegexAndEncoder(text string, re *regexp.Regexp, preTag, postTag string, htmlEscape bool) (string, bool) {
	if !htmlEscape {
		return highlightWithCombinedRegex(text, re, preTag, postTag)
	}
	if re == nil {
		return text, false
	}
	locs := re.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return text, false
	}
	var sb strings.Builder
	prev := 0
	for _, loc := range locs {
		if loc[0] > prev {
			sb.WriteString(html.EscapeString(text[prev:loc[0]]))
		}
		sb.WriteString(preTag)
		sb.WriteString(html.EscapeString(text[loc[0]:loc[1]]))
		sb.WriteString(postTag)
		prev = loc[1]
	}
	if prev < len(text) {
		sb.WriteString(html.EscapeString(text[prev:]))
	}
	return sb.String(), true
}

func collectAllLeafStringPaths(node any, prefix string, out map[string][]string) {
	switch curr := node.(type) {
	case map[string]any:
		for k, v := range curr {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			collectAllLeafStringPaths(v, full, out)
		}
	case []any:
		for _, item := range curr {
			collectAllLeafStringPaths(item, prefix, out)
		}
	case string:
		if prefix != "" {
			out[prefix] = append(out[prefix], curr)
		}
	}
}

func collectLeafStringValues(node any) []string {
	switch v := node.(type) {
	case string:
		return []string{v}
	case []any:
		var res []string
		for _, item := range v {
			res = append(res, collectLeafStringValues(item)...)
		}
		return res
	}
	return nil
}

func collectStringValuesAtPath(node any, path []string) []string {
	if node == nil {
		return nil
	}
	for i, head := range path {
		switch curr := node.(type) {
		case map[string]any:
			if i+1 < len(path) {
				if flatVal, exists := curr[strings.Join(path[i:], ".")]; exists {
					if res := collectLeafStringValues(flatVal); len(res) > 0 {
						return res
					}
				}
				return collectStringValuesAtPath(curr[head], path[i+1:])
			}
			return collectLeafStringValues(curr[head])
		case []any:
			var res []string
			for _, item := range curr {
				res = append(res, collectStringValuesAtPath(item, path[i:])...)
			}
			return res
		default:
			return nil
		}
	}
	return collectLeafStringValues(node)
}

func highlightWithCombinedRegex(text string, re *regexp.Regexp, preTag, postTag string) (string, bool) {
	if re == nil || !re.MatchString(text) {
		return text, false
	}
	result := re.ReplaceAllStringFunc(text, func(m string) string {
		return preTag + m + postTag
	})
	return result, true
}

func extractQueryTerms(q *esast.Query) []string {
	var out []string
	collectTermsFromQuery(q, &out)
	return out
}

func collectTermsFromQuery(q *esast.Query, out *[]string) {
	collectTermsFromQueryForFields(q, nil, out)
}

func (s *Server) resolveTargetIndices(pattern string) []string {
	out, _ := s.resolveTargetIndicesWithFilters(pattern)
	return out
}

func (s *Server) resolveTargetIndicesWithFilters(pattern string) ([]string, map[string]*esast.Query) {
	return s.resolveTargetIndicesWithOptions(pattern, false)
}

func (s *Server) resolveTargetIndicesWithOptions(pattern string, includeHidden bool) ([]string, map[string]*esast.Query) {
	out, filters := s.resolveTargetIndicesWithOptionsOnce(pattern, includeHidden)
	if len(out) == 0 {
		_ = s.syncCatalogFromBackend(context.Background())
		out, filters = s.resolveTargetIndicesWithOptionsOnce(pattern, includeHidden)
	}
	return out, filters
}

func jsonStructurallyEqual(a, b json.RawMessage) bool {
	if bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b)) {
		return true
	}
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		return false
	}
	ba, errA := json.Marshal(va)
	bb, errB := json.Marshal(vb)
	return errA == nil && errB == nil && bytes.Equal(ba, bb)
}

func deepestNestedSortPathLocal(n *esast.NestedSortSpec) string {
	curr := n
	var path string
	for curr != nil {
		if p := strings.TrimSpace(curr.Path); p != "" {
			path = p
		}
		curr = curr.Nested
	}
	return path
}

func resolveSortEntryField(s esast.SortSpec, idxSchema *schema.IndexSchema) string {
	field := strings.TrimSpace(s.Entry.Field)
	nestedPath := deepestNestedSortPathLocal(s.Entry.Nested)
	if nestedPath != "" && field != "" && field != nestedPath && !strings.HasPrefix(field, nestedPath+".") {
		prefixed := nestedPath + "." + field
		if idxSchema != nil {
			if _, ok := idxSchema.Fields[prefixed]; ok {
				return prefixed
			}
			if _, ok := idxSchema.Fields[field]; !ok {
				return prefixed
			}
		} else {
			return prefixed
		}
	}
	return field
}

func (s *Server) applySearchRoutingToAliasFilters(rawIndexPattern string, targets []string, reqRouting string, aliasFilters map[string]*esast.Query) map[string]*esast.Query {
	reqRouting = strings.TrimSpace(reqRouting)
	var reqRoutingVals []string
	if reqRouting != "" {
		for _, p := range strings.Split(reqRouting, ",") {
			if p = strings.TrimSpace(p); p != "" {
				reqRoutingVals = append(reqRoutingVals, p)
			}
		}
	}

	s.mu.RLock()
	aliasRoutingsByIdx := make(map[string][]string)
	directNoAliasRouting := make(map[string]bool)
	if len(reqRoutingVals) == 0 && rawIndexPattern != "" && rawIndexPattern != "_all" && rawIndexPattern != "*" {
		for _, part := range strings.Split(rawIndexPattern, ",") {
			part = strings.TrimSpace(part)
			if part == "" || strings.HasPrefix(part, "-") {
				continue
			}
			if part == "_all" || part == "*" {
				for _, t := range targets {
					directNoAliasRouting[t] = true
				}
				continue
			}
			for _, t := range targets {
				if matchWildcardPattern(part, t) {
					directNoAliasRouting[t] = true
				}
			}
			for alias, aTargets := range s.aliases {
				if matchWildcardPattern(part, alias) {
					metaByIdx := s.aliasMeta[alias]
					for _, t := range aTargets {
						var sr string
						if metaByIdx != nil {
							sr = strings.TrimSpace(metaByIdx[t].SearchRouting)
							if sr == "" {
								sr = strings.TrimSpace(metaByIdx[t].Routing)
							}
						}
						if sr == "" {
							directNoAliasRouting[t] = true
						} else {
							for _, rv := range strings.Split(sr, ",") {
								if rv = strings.TrimSpace(rv); rv != "" {
									aliasRoutingsByIdx[t] = append(aliasRoutingsByIdx[t], rv)
								}
							}
						}
					}
				}
			}
		}
	}

	routingRestrictions := make(map[string]map[string]bool)
	for _, t := range targets {
		if len(reqRoutingVals) > 0 {
			set := make(map[string]bool, len(reqRoutingVals))
			for _, rv := range reqRoutingVals {
				set[rv] = true
			}
			routingRestrictions[t] = set
		} else if !directNoAliasRouting[t] && len(aliasRoutingsByIdx[t]) > 0 {
			set := make(map[string]bool, len(aliasRoutingsByIdx[t]))
			for _, rv := range aliasRoutingsByIdx[t] {
				set[rv] = true
			}
			routingRestrictions[t] = set
		}
	}

	if len(routingRestrictions) == 0 {
		s.mu.RUnlock()
		return aliasFilters
	}

	if aliasFilters == nil {
		aliasFilters = make(map[string]*esast.Query, len(routingRestrictions))
	} else {
		cp := make(map[string]*esast.Query, len(aliasFilters)+len(routingRestrictions))
		for k, v := range aliasFilters {
			cp[k] = v
		}
		aliasFilters = cp
	}

	for idxName, allowedSet := range routingRestrictions {
		numShards := 1
		routingNumShards := 1
		if cs := s.indexCustomSettings[idxName]; cs != nil {
			for _, k := range []string{"number_of_shards", "index.number_of_shards"} {
				if raw, ok := cs[k]; ok && raw != nil {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil && n > 0 {
						numShards = n
						break
					}
				}
			}
			for _, k := range []string{"number_of_routing_shards", "index.number_of_routing_shards"} {
				if raw, ok := cs[k]; ok && raw != nil {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil && n > 0 {
						routingNumShards = n
						break
					}
				}
			}
		}
		if routingNumShards <= 1 {
			routingNumShards = defaultESRoutingNumShards(numShards)
		}

		allowedIDsMap := make(map[string]bool)
		excludedDefaultIDs := make(map[string]bool)
		if numShards > 1 {
			allowedShards := make(map[int]bool, len(allowedSet))
			for rv := range allowedSet {
				allowedShards[esMurmur3Shard(rv, numShards, routingNumShards)] = true
			}
			seenCandidates := make(map[string]bool)
			docRtMap := s.docRouting[idxName]
			for docID := range docRtMap {
				seenCandidates[docID] = true
			}
			for docID := range s.docVersions[idxName] {
				seenCandidates[docID] = true
			}
			for docID := range s.docSeqNos[idxName] {
				if s.docDeleted == nil || !s.docDeleted[idxName][docID] {
					seenCandidates[docID] = true
				}
			}
			for docID := range seenCandidates {
				effRt := strings.TrimSpace(docRtMap[docID])
				if effRt == "" {
					effRt = docID
				}
				if allowedShards[esMurmur3Shard(effRt, numShards, routingNumShards)] {
					allowedIDsMap[docID] = true
				} else {
					excludedDefaultIDs[docID] = true
				}
			}
			for rv := range allowedSet {
				if !excludedDefaultIDs[rv] {
					allowedIDsMap[rv] = true
				}
			}
		} else {
			if docMap := s.docRouting[idxName]; len(docMap) > 0 {
				for docID, rt := range docMap {
					effRt := strings.TrimSpace(rt)
					if effRt == "" {
						effRt = docID
					}
					if allowedSet[effRt] {
						allowedIDsMap[docID] = true
					} else {
						excludedDefaultIDs[docID] = true
					}
				}
			}
			for rv := range allowedSet {
				if !excludedDefaultIDs[rv] {
					allowedIDsMap[rv] = true
				}
			}
		}
		allowedIDs := make([]string, 0, len(allowedIDsMap))
		for id := range allowedIDsMap {
			allowedIDs = append(allowedIDs, id)
		}
		sort.Strings(allowedIDs)
		if len(allowedIDs) == 0 {
			allowedIDs = []string{"__NO_MATCHING_ROUTING_SHARD_DOCS__"}
		}
		idsQuery := esast.Query{
			Ids: &esast.IdsQuery{Values: allowedIDs},
		}
		if prev := aliasFilters[idxName]; prev != nil {
			combined := esast.Query{
				Bool: &esast.BoolQuery{
					Filter: []esast.Query{*prev, idsQuery},
				},
			}
			aliasFilters[idxName] = &combined
		} else {
			cp := idsQuery
			aliasFilters[idxName] = &cp
		}
	}
	s.mu.RUnlock()
	return aliasFilters
}

func (s *Server) resolveTargetIndicesWithOptionsOnce(pattern string, includeHidden bool) ([]string, map[string]*esast.Query) {
	if pattern == "" || pattern == "_all" || pattern == "*" {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var all []string
		for name := range s.indices {
			if !includeHidden && s.isIndexExplicitlyHiddenLocked(name) {
				continue
			}
			all = append(all, name)
		}
		sort.Strings(all)
		return all, nil
	}

	parts := strings.Split(pattern, ",")
	seen := make(map[string]bool)
	directNoFilter := make(map[string]bool)
	aliasFilters := make(map[string][]esast.Query)
	var out []string
	var needsSync bool

	addTarget := func(idx string, f *esast.Query) {
		if idx == "" {
			return
		}
		if !seen[idx] {
			seen[idx] = true
			out = append(out, idx)
		}
		if f == nil {
			directNoFilter[idx] = true
			delete(aliasFilters, idx)
		} else if !directNoFilter[idx] {
			aliasFilters[idx] = append(aliasFilters[idx], *f)
		}
	}

	removeTarget := func(idx string) {
		if !seen[idx] {
			return
		}
		delete(seen, idx)
		delete(directNoFilter, idx)
		delete(aliasFilters, idx)
		filtered := out[:0]
		for _, existing := range out {
			if existing != idx {
				filtered = append(filtered, existing)
			}
		}
		out = filtered
	}

	scanLocked := func(checkUnknown bool) {
		var excls []string
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "-") {
				if excl := strings.TrimSpace(strings.TrimPrefix(part, "-")); excl != "" {
					excls = append(excls, excl)
				}
			}
		}
		isExcluded := func(name string) bool {
			for _, excl := range excls {
				if matchWildcardPattern(excl, name) {
					return true
				}
			}
			return false
		}
		isIndexExcluded := func(idxName string) bool {
			if isExcluded(idxName) {
				return true
			}
			for alias, targets := range s.aliases {
				if isExcluded(alias) {
					for _, t := range targets {
						if t == idxName {
							return true
						}
					}
				}
			}
			return false
		}

		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.HasPrefix(part, "-") {
				excl := strings.TrimSpace(strings.TrimPrefix(part, "-"))
				if excl == "" {
					continue
				}
				snapshot := append([]string(nil), out...)
				for _, idxName := range snapshot {
					if matchWildcardPattern(excl, idxName) || (directNoFilter[idxName] && isIndexExcluded(idxName)) {
						removeTarget(idxName)
					}
				}
				continue
			}
			if part == "_all" || part == "*" {
				for idxName := range s.indices {
					if !includeHidden && (s.isIndexExplicitlyHiddenLocked(idxName) || strings.HasPrefix(idxName, ".") || s.findOwningDataStreamLockedR62Search(idxName) != "") {
						continue
					}
					if !isIndexExcluded(idxName) {
						addTarget(idxName, nil)
					}
				}
				for dsName, ds := range s.dataStreams {
					if isExcluded(dsName) {
						continue
					}
					if !includeHidden {
						if hv, okH := ds["hidden"].(bool); (okH && hv) || strings.HasPrefix(dsName, ".") {
							continue
						}
					}
					if rawIndices, ok := ds["indices"].([]any); ok {
						for _, item := range rawIndices {
							if m, okM := item.(map[string]any); okM {
								if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
									addTarget(bIdx, nil)
								}
							}
						}
					}
				}
				continue
			}
			if strings.ContainsAny(part, "*?") {
				matchedAny := false
				partStartsDot := strings.HasPrefix(part, ".")
				for idxName := range s.indices {
					if matchWildcardPattern(part, idxName) {
						matchedAny = true
						if !includeHidden && !partStartsDot && (s.isIndexExplicitlyHiddenLocked(idxName) || strings.HasPrefix(idxName, ".") || s.findOwningDataStreamLockedR62Search(idxName) != "") {
							continue
						}
						if !isIndexExcluded(idxName) {
							addTarget(idxName, nil)
						}
					}
				}
				for alias, targets := range s.aliases {
					if matchWildcardPattern(part, alias) {
						matchedAny = true
						if isExcluded(alias) {
							continue
						}
						metaByIdx := s.aliasMeta[alias]
						for _, t := range targets {
							if isExcluded(t) {
								continue
							}
							var f *esast.Query
							if metaByIdx != nil {
								f = metaByIdx[t].Filter
							}
							if ds := s.dataStreams[t]; ds != nil {
								if !includeHidden && !partStartsDot {
									if hv, okH := ds["hidden"].(bool); okH && hv {
										continue
									}
								}
								if rawIndices, okI := ds["indices"].([]any); okI {
									for _, item := range rawIndices {
										if m, okM := item.(map[string]any); okM {
											if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
												addTarget(bIdx, f)
											}
										}
									}
								}
								continue
							}
							if !includeHidden && !partStartsDot {
								if metaByIdx != nil && metaByIdx[t].IsHidden != nil && *metaByIdx[t].IsHidden {
									continue
								}
								if s.isIndexExplicitlyHiddenLocked(t) && (metaByIdx == nil || metaByIdx[t].IsHidden == nil) {
									continue
								}
							}
							addTarget(t, f)
						}
					}
				}
				for dsName, ds := range s.dataStreams {
					if matchWildcardPattern(part, dsName) {
						matchedAny = true
						if isExcluded(dsName) {
							continue
						}
						if !includeHidden && !partStartsDot && ds != nil {
							if hv, okH := ds["hidden"].(bool); (okH && hv) || strings.HasPrefix(dsName, ".") {
								continue
							}
						}
						if rawIndices, ok := ds["indices"].([]any); ok {
							for _, item := range rawIndices {
								if m, okM := item.(map[string]any); okM {
									if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
										addTarget(bIdx, nil)
									}
								}
							}
						}
					}
				}
				if checkUnknown && !matchedAny {
					needsSync = true
				}
				continue
			}
			if targets, ok := s.aliases[part]; ok && len(targets) > 0 {
				if isExcluded(part) {
					continue
				}
				metaByIdx := s.aliasMeta[part]
				for _, t := range targets {
					if isExcluded(t) {
						continue
					}
					var f *esast.Query
					if metaByIdx != nil {
						f = metaByIdx[t].Filter
					}
					if ds := s.dataStreams[t]; ds != nil {
						if rawIndices, okI := ds["indices"].([]any); okI {
							for _, item := range rawIndices {
								if m, okM := item.(map[string]any); okM {
									if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
										addTarget(bIdx, f)
									}
								}
							}
						}
						continue
					}
					addTarget(t, f)
				}
				continue
			}
			if ds, ok := s.dataStreams[part]; ok {
				if isExcluded(part) {
					continue
				}
				addedDS := false
				if rawIndices, okI := ds["indices"].([]any); okI {
					for _, item := range rawIndices {
						if m, okM := item.(map[string]any); okM {
							if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
								addTarget(bIdx, nil)
								addedDS = true
							}
						}
					}
				}
				if addedDS {
					continue
				}
			}
			if checkUnknown {
				if _, isKnownIndex := s.indices[part]; !isKnownIndex {
					needsSync = true
				}
			}
			if !isIndexExcluded(part) {
				addTarget(part, nil)
			}
		}
	}

	s.mu.RLock()
	scanLocked(true)
	s.mu.RUnlock()

	if needsSync {
		_ = s.syncCatalogFromBackend(context.Background())
		seen = make(map[string]bool)
		directNoFilter = make(map[string]bool)
		aliasFilters = make(map[string][]esast.Query)
		out = nil
		s.mu.RLock()
		scanLocked(false)
		s.mu.RUnlock()
	}

	sort.Strings(out)
	var finalFilters map[string]*esast.Query
	if len(aliasFilters) > 0 {
		finalFilters = make(map[string]*esast.Query, len(aliasFilters))
		for idx, qs := range aliasFilters {
			if len(qs) == 1 {
				qCopy := qs[0]
				finalFilters[idx] = &qCopy
			} else if len(qs) > 1 {
				finalFilters[idx] = &esast.Query{
					Bool: &esast.BoolQuery{
						Should:             append([]esast.Query(nil), qs...),
						MinimumShouldMatch: 1,
					},
				}
			}
		}
	}
	return out, finalFilters
}

func combineQueryWithAliasFilter(q, aliasFilter *esast.Query) *esast.Query {
	if aliasFilter == nil {
		return q
	}
	if q == nil || q.MatchAll != nil {
		return &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{*aliasFilter},
			},
		}
	}
	return &esast.Query{
		Bool: &esast.BoolQuery{
			Must:   []esast.Query{*q},
			Filter: []esast.Query{*aliasFilter},
		},
	}
}

func applyIndexAliasFilter(req *esast.SearchRequest, aliasFilter *esast.Query) *esast.SearchRequest {
	if req == nil || aliasFilter == nil {
		return req
	}
	cp := *req
	af := *aliasFilter
	cp.AliasFilter = &af
	if len(req.KNN) > 0 {
		cpKNN := make([]esast.KNNQuery, len(req.KNN))
		for i, k := range req.KNN {
			cpK := k
			cpK.Filter = append(append([]esast.Query(nil), k.Filter...), *aliasFilter)
			cpKNN[i] = cpK
		}
		cp.KNN = cpKNN
	}
	return &cp
}

func (s *Server) resolveWriteIndex(nameOrAlias string) (string, error) {
	idx, _, err := s.resolveWriteIndexWithFilter(nameOrAlias)
	return idx, err
}

func (s *Server) resolveWriteIndexWithFilter(nameOrAlias string) (string, *esast.Query, error) {
	if nameOrAlias == "" {
		return "default_index", nil, nil
	}
	validated, vErr := validateSingleDocTargetName(nameOrAlias)
	if vErr != nil {
		return "", nil, vErr
	}
	nameOrAlias = validated
	resolveLocked := func() (string, *esast.Query, bool, error) {
		if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
			metaByIdx := s.aliasMeta[nameOrAlias]
			if len(targets) == 1 {
				if metaByIdx != nil && metaByIdx[targets[0]].IsWriteIndex != nil && !*metaByIdx[targets[0]].IsWriteIndex {
					return "", nil, true, fmt.Errorf("no write index is defined for alias [%s]. The write index may be explicitly disabled using is_write_index=false or the alias points to multiple indices without one being designated as a write index", nameOrAlias)
				}
				var f *esast.Query
				if metaByIdx != nil && metaByIdx[targets[0]].Filter != nil {
					cp := *metaByIdx[targets[0]].Filter
					f = &cp
				}
				return targets[0], f, true, nil
			}
			var writeTargets []string
			for _, t := range targets {
				if metaByIdx != nil && metaByIdx[t].IsWriteIndex != nil && *metaByIdx[t].IsWriteIndex {
					writeTargets = append(writeTargets, t)
				}
			}
			if len(writeTargets) == 1 {
				var f *esast.Query
				if metaByIdx != nil && metaByIdx[writeTargets[0]].Filter != nil {
					cp := *metaByIdx[writeTargets[0]].Filter
					f = &cp
				}
				return writeTargets[0], f, true, nil
			}
			return "", nil, true, fmt.Errorf("no write index is defined for alias [%s]. The write index may be explicitly disabled using is_write_index=false or the alias points to multiple indices without one being designated as a write index", nameOrAlias)
		}
		if ds, ok := s.dataStreams[nameOrAlias]; ok {
			if rawIndices, okI := ds["indices"].([]any); okI && len(rawIndices) > 0 {
				if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
					if bIdx, okS := m["index_name"].(string); okS && bIdx != "" {
						return bIdx, nil, true, nil
					}
				}
			}
		}
		if _, ok := s.indices[nameOrAlias]; ok {
			return nameOrAlias, nil, true, nil
		}
		return "", nil, false, nil
	}

	s.mu.RLock()
	resolved, filter, found, err := resolveLocked()
	s.mu.RUnlock()
	if found {
		return resolved, filter, err
	}

	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, filter, found, err = resolveLocked()
	if found {
		return resolved, filter, err
	}
	return nameOrAlias, nil, nil
}

func (s *Server) resolveReadDocIndexWithFilter(nameOrAlias string) (string, *esast.Query, error) {
	if nameOrAlias == "" {
		return "default_index", nil, nil
	}
	validated, vErr := validateSingleDocTargetName(nameOrAlias)
	if vErr != nil {
		return "", nil, vErr
	}
	nameOrAlias = validated
	resolveLocked := func() (string, *esast.Query, bool, error) {
		if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
			if len(targets) > 1 {
				sortedTargets := append([]string(nil), targets...)
				sort.Strings(sortedTargets)
				return "", nil, true, esWireError(fmt.Sprintf("Alias [%s] has more than one index associated with it [%s], can't execute a single index op", nameOrAlias, strings.Join(sortedTargets, ", ")))
			}
			var f *esast.Query
			if metaByIdx := s.aliasMeta[nameOrAlias]; metaByIdx != nil && metaByIdx[targets[0]].Filter != nil {
				cp := *metaByIdx[targets[0]].Filter
				f = &cp
			}
			return targets[0], f, true, nil
		}
		if ds, ok := s.dataStreams[nameOrAlias]; ok {
			if rawIndices, okI := ds["indices"].([]any); okI && len(rawIndices) > 0 {
				if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
					if bIdx, okS := m["index_name"].(string); okS && bIdx != "" {
						return bIdx, nil, true, nil
					}
				}
			}
		}
		if _, ok := s.indices[nameOrAlias]; ok {
			return nameOrAlias, nil, true, nil
		}
		return "", nil, false, nil
	}

	s.mu.RLock()
	resolved, filter, found, err := resolveLocked()
	s.mu.RUnlock()
	if found {
		return resolved, filter, err
	}

	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, filter, found, err = resolveLocked()
	if found {
		return resolved, filter, err
	}
	return nameOrAlias, nil, nil
}

func (s *Server) resolveEffectiveIndexRouting(rawIndex, resolvedIndex string) string {
	return s.resolveEffectiveWriteRouting(rawIndex, resolvedIndex, "", "")
}

func effectiveRuntimeMappings(idxSchema *schema.IndexSchema, reqMappings map[string]esast.FieldProperty) map[string]esast.FieldProperty {
	var hasIdx bool
	if idxSchema != nil && idxSchema.RawMapping != nil && len(idxSchema.RawMapping.Runtime) > 0 {
		hasIdx = true
	}
	if !hasIdx && len(reqMappings) == 0 {
		return nil
	}
	out := make(map[string]esast.FieldProperty, len(reqMappings)+4)
	if hasIdx {
		for k, v := range idxSchema.RawMapping.Runtime {
			out[k] = v
		}
	}
	for k, v := range reqMappings {
		out[k] = v
	}
	return out
}

func (s *Server) augmentSchemaWithRuntimeMappings(idxSchema *schema.IndexSchema, reqMappings map[string]esast.FieldProperty) *schema.IndexSchema {
	rtMap := effectiveRuntimeMappings(idxSchema, reqMappings)
	if len(rtMap) == 0 || idxSchema == nil {
		return idxSchema
	}
	cp := *idxSchema
	cp.IsRuntimeEvalSchema = true
	cp.Fields = make(map[string]schema.FieldBinding, len(idxSchema.Fields)+len(rtMap)*2)
	for k, v := range idxSchema.Fields {
		cp.Fields[k] = v
	}
	cp.OrderedFields = append([]schema.FieldBinding(nil), idxSchema.OrderedFields...)
	orderedIndexByPath := make(map[string]int, len(cp.OrderedFields))
	for idx, ob := range cp.OrderedFields {
		orderedIndexByPath[ob.ESFieldPath] = idx
	}
	for fName, prop := range rtMap {
		if prop.IsCompositeRuntime() {
			continue
		}
		esType := strings.ToLower(strings.TrimSpace(prop.Type))
		if esType == "" {
			esType = "keyword"
		}
		dType := schema.DorisString
		switch esType {
		case "long", "integer", "short", "byte", "unsigned_long", "date", "date_nanos":
			dType = schema.DorisBigInt
		case "double", "float", "half_float", "scaled_float":
			dType = schema.DorisDouble
		case "boolean":
			dType = schema.DorisBoolean
		}

		var matchedNestedRoot, relNestedSub string
		if len(cp.NestedRoots) > 0 && strings.Contains(fName, ".") {
			parts := strings.Split(fName, ".")
			for k := len(parts) - 1; k >= 1; k-- {
				candRoot := strings.Join(parts[:k], ".")
				if cp.NestedRoots[candRoot] != "" {
					matchedNestedRoot = candRoot
					relNestedSub = strings.Join(parts[k:], ".")
					break
				}
			}
		}

		var binding schema.FieldBinding
		if matchedNestedRoot != "" && relNestedSub != "" {
			prefCol := "n__" + schema.SanitizeDorisIdentifier(fName)
			binding = schema.FieldBinding{
				ESFieldPath:        fName,
				ESType:             esType,
				Format:             prop.Format,
				Kind:               schema.StorageNestedSubfield,
				ColumnName:         prefCol,
				DorisType:          dType,
				NestedPath:         matchedNestedRoot,
				CorrelatedArrayCol: cp.NestedRoots[matchedNestedRoot],
				RelativeJSONPath:   strings.Split(relNestedSub, "."),
				PrefilterArrayCol:  prefCol,
				IsMultiValued:      true,
				FromRuntime:        true,
				FromScript:         prop.Script != nil,
				NotIndexed:         prop.Index != nil && !*prop.Index,
				DocValuesFalse:     prop.DocValues != nil && !*prop.DocValues,
				NullValue:          prop.NullValue,
				Coerce:             prop.Coerce,
				ScalingFactor:      prop.ScalingFactor,
				IgnoreAbove:        prop.IgnoreAbove,
				SourceJSONPath:     strings.Split(fName, "."),
			}
		} else {
			colIdent := "f__" + schema.SanitizeDorisIdentifier(fName)
			binding = schema.FieldBinding{
				ESFieldPath:    fName,
				ESType:         esType,
				Format:         prop.Format,
				Kind:           schema.StoragePromotedArray,
				ColumnName:     colIdent,
				DorisType:      dType,
				IsMultiValued:  true,
				FromRuntime:    true,
				FromScript:     prop.Script != nil,
				NotIndexed:     prop.Index != nil && !*prop.Index,
				DocValuesFalse: prop.DocValues != nil && !*prop.DocValues,
				NullValue:      prop.NullValue,
				Coerce:         prop.Coerce,
				ScalingFactor:  prop.ScalingFactor,
				IgnoreAbove:    prop.IgnoreAbove,
				SourceJSONPath: []string{fName},
			}
		}
		cp.Fields[fName] = binding
		if prevIdx, exists := orderedIndexByPath[fName]; exists {
			cp.OrderedFields[prevIdx] = binding
		} else {
			orderedIndexByPath[fName] = len(cp.OrderedFields)
			cp.OrderedFields = append(cp.OrderedFields, binding)
		}
		if esType == "keyword" || esType == "text" {
			kwBinding := binding
			kwBinding.ESFieldPath = fName + ".keyword"
			kwBinding.ESType = "keyword"
			cp.Fields[fName+".keyword"] = kwBinding
		}
	}
	return augmentSchemaWithCompositeRuntimeR62Search(&cp, rtMap)
}

func (s *Server) handlePIT(w http.ResponseWriter, r *http.Request) {
	s.handlePITRound58(w, r)
}

func extractPITIndex(rawIndex string, pit *esast.PITSpec) string {
	if rawIndex == "" && pit != nil && pit.ID != "" {
		if pitIdx, ok := decodePITIndex(pit.ID); ok && pitIdx != "" {
			return pitIdx
		}
	}
	return rawIndex
}

func decodePITIndex(pitID string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(pitID)
	if err != nil {
		return "", false
	}
	s := string(raw)
	if strings.HasPrefix(s, "pit:") {
		rest := strings.TrimPrefix(s, "pit:")
		if hash := strings.LastIndexByte(rest, '#'); hash >= 0 {
			rest = rest[:hash]
		}
		return rest, true
	}
	return "", false
}

func matchWildcardPattern(pattern, target string) bool {
	if pattern == "*" || pattern == "_all" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == target
	}
	pIdx, tIdx := 0, 0
	starIdx, matchIdx := -1, 0
	for tIdx < len(target) {
		if pIdx < len(pattern) && (pattern[pIdx] == target[tIdx] || pattern[pIdx] == '?') {
			pIdx++
			tIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = tIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			tIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	}
	w.Header().Set("X-Elastic-Product", "Elasticsearch")
	opts, _, isHead := unwrapResponseFormatAndHeadR64(w)
	if len(opts.filterPaths) > 0 {
		v = applyFilterPathRound61(v, opts.filterPaths)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if opts.pretty {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	if isHead {
		if status == http.StatusOK && w.Header().Get("Content-Length") == "" && w.Header().Get("Content-Encoding") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		}
		w.WriteHeader(status)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeESError(w http.ResponseWriter, status int, errType, reason string) {
	if errType == "parsing_exception" {
		if strings.HasPrefix(reason, "illegal_argument_exception: ") {
			errType = "illegal_argument_exception"
			reason = strings.TrimPrefix(reason, "illegal_argument_exception: ")
		} else if strings.HasPrefix(reason, "x_content_parse_exception: ") {
			errType = "x_content_parse_exception"
			reason = strings.TrimPrefix(reason, "x_content_parse_exception: ")
		}
	}
	for errType != "" && strings.HasPrefix(reason, errType+": ") {
		reason = strings.TrimPrefix(reason, errType+": ")
	}
	opts, _, isHead := unwrapResponseFormatAndHeadR64(w)
	if isHead {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		w.WriteHeader(status)
		return
	}
	if strings.HasPrefix(reason, "all_shards_failed|") {
		parts := strings.SplitN(reason, "|", 3)
		if len(parts) == 3 {
			rootType := parts[1]
			rootReason := parts[2]
			rootCause := map[string]any{"type": rootType, "reason": rootReason}
			errObj := map[string]any{
				"root_cause": []map[string]any{rootCause},
				"type":       errType,
				"reason":     "all shards failed",
				"phase":      "query",
				"grouped":    true,
				"caused_by":  map[string]any{"type": rootType, "reason": rootReason},
				"failed_shards": []map[string]any{
					{
						"shard":  0,
						"reason": map[string]any{"type": rootType, "reason": rootReason},
					},
				},
			}
			if opts.errorTrace {
				trace := fmt.Sprintf("org.elasticsearch.ElasticsearchException$1: %s\n\tat org.elasticsearch.rest.BytesRestResponse.build(BytesRestResponse.java:140)", rootReason)
				rootCause["stack_trace"] = trace
				errObj["stack_trace"] = trace
			}
			writeJSON(w, status, map[string]any{
				"error":  errObj,
				"status": status,
			})
			return
		}
	}
	rootCause := map[string]any{"type": errType, "reason": reason}
	errObj := map[string]any{
		"root_cause": []map[string]any{rootCause},
		"type":       errType,
		"reason":     reason,
	}
	if opts.errorTrace {
		trace := fmt.Sprintf("org.elasticsearch.ElasticsearchException$1: %s\n\tat org.elasticsearch.rest.BytesRestResponse.build(BytesRestResponse.java:140)", reason)
		rootCause["stack_trace"] = trace
		errObj["stack_trace"] = trace
	}
	writeJSON(w, status, map[string]any{
		"error":  errObj,
		"status": status,
	})
}
