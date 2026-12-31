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
	"bufio"
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- used only to emulate Doris MD5() SQL function in MemoryBackend
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"math/big"
	"math/rand"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// MemoryBackend is a stateful in-process Apache Doris storage & SQL execution emulator
// used for instant local quickstart demos (`--in-memory`) and deterministic E2E test suites.
// It stores shredded Stream Load JSON rows (`f__*`, `n__*`, `_doc`, `_source`, `_all_text`,
// `_id`, `_version`, `__DORIS_DELETE_SIGN__`) in Unique Key Merge-on-Write tables and evaluates
// transpiled Doris SQL (`WHERE`, `_score`, `ORDER BY`, `LIMIT/OFFSET`, `WITH base_matched AS (...)`,
// `LATERAL VIEW EXPLODE`, `array_exists`, `array_contains`, and `MATCH_*` predicates).
type MemoryBackend struct {
	mu              sync.RWMutex
	histMu          sync.Mutex
	logSQL          bool
	ddls            []string
	hitsSQLs        []string
	aggsSQLs        []string
	tables          map[string]map[string]map[string]any // table -> _id -> latest row map
	duplicateTables map[string]bool                      // table -> true when created with DUPLICATE KEY
	dupRows         map[string][]map[string]any          // table -> append-only row log for DUPLICATE KEY tables
	stringCols      map[string]map[string]bool           // table -> VARCHAR/STRING scalar columns
	catalog         map[string]CatalogEntry              // entityType+":"+entityKey -> CatalogEntry
}

func NewMemoryBackend(logSQL bool) *MemoryBackend {
	return &MemoryBackend{
		logSQL:          logSQL,
		tables:          make(map[string]map[string]map[string]any),
		duplicateTables: make(map[string]bool),
		dupRows:         make(map[string][]map[string]any),
		stringCols:      make(map[string]map[string]bool),
		catalog:         make(map[string]CatalogEntry),
	}
}

func (m *MemoryBackend) InitCatalog(_ context.Context, _ string) error {
	return nil
}

func (m *MemoryBackend) UpsertCatalogEntry(_ context.Context, _ string, entry CatalogEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.catalog[entry.EntityType+":"+entry.EntityKey] = entry
	return nil
}

func (m *MemoryBackend) DeleteCatalogEntry(_ context.Context, _, entityType, entityKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.catalog, entityType+":"+entityKey)
	return nil
}

func (m *MemoryBackend) LoadCatalogEntries(_ context.Context, _ string) ([]CatalogEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CatalogEntry, 0, len(m.catalog))
	for _, e := range m.catalog {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedEpochMs != out[j].UpdatedEpochMs {
			return out[i].UpdatedEpochMs < out[j].UpdatedEpochMs
		}
		return out[i].EntityKey < out[j].EntityKey
	})
	return out, nil
}

func appendBoundedSQL(slice []string, sqlStr string) []string {
	const maxSQLHistory = 256
	slice = append(slice, sqlStr)
	if len(slice) > maxSQLHistory {
		slice = append([]string(nil), slice[len(slice)-maxSQLHistory:]...)
	}
	return slice
}

func (m *MemoryBackend) ExecDDL(_ context.Context, ddl string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ddls = appendBoundedSQL(m.ddls, ddl)
	if m.logSQL {
		log.Printf("[Doris DDL]\n%s", ddl)
	}

	upper := strings.ToUpper(ddl)
	recordDDLStringColumnsR63Mem(m.stringCols, ddl)
	if strings.HasPrefix(upper, "CREATE TABLE") {
		tbl := extractTableNameFromDDL(ddl)
		if tbl != "" && m.tables[tbl] == nil {
			m.tables[tbl] = make(map[string]map[string]any)
		}
		if tbl != "" && strings.Contains(upper, "DUPLICATE KEY(") {
			if m.duplicateTables == nil {
				m.duplicateTables = make(map[string]bool)
			}
			m.duplicateTables[tbl] = true
		}
	} else if strings.HasPrefix(upper, "DROP TABLE") {
		tbl := extractTableNameFromDDL(ddl)
		delete(m.tables, tbl)
		delete(m.duplicateTables, tbl)
		delete(m.dupRows, tbl)
	}
	return nil
}

func (m *MemoryBackend) StreamLoad(_ context.Context, table string, ndjson []byte, _ bool) error {
	initCap := min(max(len(ndjson), 4096), 1024*1024)
	scanner := bufio.NewScanner(bytes.NewReader(ndjson))
	scanner.Buffer(make([]byte, 0, initCap), 16*1024*1024)
	var decodedRows []map[string]any
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.UseNumber()
		var row map[string]any
		if err := dec.Decode(&row); err != nil {
			return err
		}
		decodedRows = append(decodedRows, row)
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tables[table] == nil {
		m.tables[table] = make(map[string]map[string]any)
	}
	rowsLoaded := 0
	defaultIndexedAt := time.Now().UTC().Format("2006-01-02 15:04:05.000")
	for _, row := range decodedRows {
		coerceRowStringColumnsR63Mem(row, m.stringCols[table])
		if ts, _ := row["_indexed_at"].(string); strings.TrimSpace(ts) == "" {
			row["_indexed_at"] = defaultIndexedAt
		}
		id := fmt.Sprintf("%v", row["_id"])
		if m.duplicateTables[table] {
			if m.dupRows == nil {
				m.dupRows = make(map[string][]map[string]any)
			}
			m.dupRows[table] = append(m.dupRows[table], row)
			m.tables[table][id] = row
			rowsLoaded++
			continue
		}
		newVer, _ := toInt64(row["_version"])
		if existing, ok := m.tables[table][id]; ok {
			if curVer, ok := toInt64(existing["_version"]); ok && newVer < curVer {
				continue
			}
		}
		m.tables[table][id] = row
		rowsLoaded++
	}
	if m.logSQL {
		// #nosec G706 -- table name is sanitized and only logged when --log-sql is enabled
		log.Printf("[Doris Stream Load] table=%s rows=%d merge_type=MERGE", table, rowsLoaded)
	}
	return nil
}

func isTombstoneRow(row map[string]any) bool {
	if row == nil {
		return true
	}
	delSign, _ := toInt64(row["__DORIS_DELETE_SIGN__"])
	return delSign != 0
}

// DeleteDocsByIDs removes rows by _id from MemoryBackend so re-creating a deleted document
// with _version = 1 succeeds without colliding against a higher tombstone _version.
func (m *MemoryBackend) DeleteDocsByIDs(_ context.Context, _, table string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tbl := m.tables[table]
	if tbl == nil && len(m.dupRows[table]) == 0 {
		return nil
	}
	delSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		delSet[id] = true
		if tbl != nil {
			delete(tbl, id)
		}
	}
	if m.duplicateTables[table] && len(m.dupRows[table]) > 0 {
		kept := make([]map[string]any, 0, len(m.dupRows[table]))
		for _, row := range m.dupRows[table] {
			if !delSet[fmt.Sprintf("%v", row["_id"])] {
				kept = append(kept, row)
			}
		}
		m.dupRows[table] = kept
	}
	return nil
}

// DeleteDocsByIDsBeforeR79 removes rows by _id whose `_indexed_at` is strictly before `cutoff`.
func (m *MemoryBackend) DeleteDocsByIDsBeforeR79(_ context.Context, _, table string, ids []string, cutoff time.Time) error {
	if len(ids) == 0 || cutoff.IsZero() {
		return nil
	}
	cutoffStr := cutoff.UTC().Format("2006-01-02 15:04:05.000")
	m.mu.Lock()
	defer m.mu.Unlock()
	tbl := m.tables[table]
	if tbl == nil && len(m.dupRows[table]) == 0 {
		return nil
	}
	delSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		delSet[id] = true
		if tbl != nil {
			if row, ok := tbl[id]; ok {
				rowTS, _ := row["_indexed_at"].(string)
				if strings.TrimSpace(rowTS) < cutoffStr {
					delete(tbl, id)
				}
			}
		}
	}
	if m.duplicateTables[table] && len(m.dupRows[table]) > 0 {
		kept := make([]map[string]any, 0, len(m.dupRows[table]))
		for _, row := range m.dupRows[table] {
			if !delSet[fmt.Sprintf("%v", row["_id"])] {
				kept = append(kept, row)
				continue
			}
			rowTS, _ := row["_indexed_at"].(string)
			if strings.TrimSpace(rowTS) >= cutoffStr {
				kept = append(kept, row)
			}
		}
		m.dupRows[table] = kept
	}
	return nil
}

func (m *MemoryBackend) tableRowsR70(table string) []map[string]any {
	if m.duplicateTables[table] {
		return m.dupRows[table]
	}
	tbl := m.tables[table]
	rows := make([]map[string]any, 0, len(tbl))
	for _, r := range tbl {
		rows = append(rows, r)
	}
	return rows
}

func (m *MemoryBackend) Ping(_ context.Context) error {
	return nil
}

func isPercolatorQueryDSLKeyR65(k string) bool {
	switch k {
	case "term", "terms", "terms_set", "match", "match_all", "match_none", "match_phrase",
		"match_phrase_prefix", "match_bool_prefix", "multi_match", "query_string",
		"simple_query_string", "bool", "range", "exists", "prefix", "wildcard",
		"regexp", "fuzzy", "ids", "constant_score", "dis_max", "function_score",
		"boosting", "nested", "has_child", "has_parent", "parent_id", "geo_shape",
		"geo_bounding_box", "geo_distance", "geo_polygon", "geo_grid", "shape",
		"percolate", "script", "script_score", "knn", "type", "span_term",
		"span_multi", "span_near", "span_or", "span_not", "span_first",
		"span_containing", "span_within", "intervals", "more_like_this",
		"combined_fields", "common", "wrapper":
		return true
	default:
		return false
	}
}

func isPercolatorQueryObjectR65(key string, dm map[string]any) bool {
	if dm == nil {
		return false
	}
	if key == "query" && len(dm) == 0 {
		return true
	}
	if key != "query" && key != "queries" {
		return false
	}
	for subK := range dm {
		if isPercolatorQueryDSLKeyR65(subK) {
			return true
		}
	}
	return false
}

func hasKeyWithDottedPrefixR65(m map[string]any, prefix string) bool {
	for k := range m {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func hasNestedPathInMapR65(m map[string]any, dottedPath string) bool {
	if m == nil || dottedPath == "" {
		return false
	}
	if _, ok := m[dottedPath]; ok {
		return true
	}
	for i := 0; i < len(dottedPath); i++ {
		if dottedPath[i] != '.' {
			continue
		}
		head := dottedPath[:i]
		tail := dottedPath[i+1:]
		if sub, ok := m[head].(map[string]any); ok {
			if hasNestedPathInMapR65(sub, tail) {
				return true
			}
		}
	}
	return false
}

func filterDocMapExcludingDottedKeysR65(dst map[string]any, prefix string, srcMap map[string]any) (map[string]any, bool) {
	if len(srcMap) == 0 {
		return nil, false
	}
	var filtered map[string]any
	for subK, subV := range srcMap {
		fullPath := subK
		if prefix != "" {
			fullPath = prefix + "." + subK
		}
		if _, existsDot := dst[fullPath]; existsDot {
			continue
		}
		if subMap, isMap := subV.(map[string]any); isMap {
			subFiltered, keep := filterDocMapExcludingDottedKeysR65(dst, fullPath, subMap)
			if keep && len(subFiltered) > 0 {
				if filtered == nil {
					filtered = make(map[string]any, len(srcMap))
				}
				filtered[subK] = subFiltered
			}
			continue
		}
		if hasKeyWithDottedPrefixR65(dst, fullPath+".") {
			continue
		}
		if filtered == nil {
			filtered = make(map[string]any, len(srcMap))
		}
		filtered[subK] = subV
	}
	return filtered, len(filtered) > 0
}

func mergeMissingDocKeysIntoSourceMap(dst, src map[string]any) bool {
	if dst == nil || len(src) == 0 {
		return false
	}
	changed := false
	for k, sv := range src {
		dv, exists := dst[k]
		if !exists {
			if strings.Contains(k, ".") && hasNestedPathInMapR65(dst, k) {
				continue
			}
			if sm, okS := sv.(map[string]any); okS && hasKeyWithDottedPrefixR65(dst, k+".") {
				if filtered, keep := filterDocMapExcludingDottedKeysR65(dst, k, sm); keep {
					dst[k] = filtered
					changed = true
				}
				continue
			}
			dst[k] = sv
			changed = true
			continue
		}
		dm, okD := dv.(map[string]any)
		sm, okS := sv.(map[string]any)
		if okD && okS {
			if isPercolatorQueryObjectR65(k, dm) {
				continue
			}
			if mergeMissingDocKeysIntoSourceMap(dm, sm) {
				changed = true
			}
		}
	}
	return changed
}

func mergeSourceWithDocVariantJSON(srcRaw json.RawMessage, docRaw json.RawMessage) json.RawMessage {
	srcTrim := bytes.TrimSpace(srcRaw)
	docTrim := bytes.TrimSpace(docRaw)
	if len(srcTrim) == 0 {
		if len(docTrim) > 0 {
			return docRaw
		}
		return nil
	}
	if len(docTrim) == 0 || bytes.Equal(docTrim, []byte("{}")) || bytes.Equal(docTrim, []byte("null")) || bytes.Equal(srcTrim, docTrim) {
		return srcRaw
	}
	var srcMap map[string]any
	decS := json.NewDecoder(bytes.NewReader(srcTrim))
	decS.UseNumber()
	if err := decS.Decode(&srcMap); err != nil || srcMap == nil {
		return srcRaw
	}
	var docMap map[string]any
	decD := json.NewDecoder(bytes.NewReader(docTrim))
	decD.UseNumber()
	if err := decD.Decode(&docMap); err != nil || len(docMap) == 0 {
		return srcRaw
	}
	if !mergeMissingDocKeysIntoSourceMap(srcMap, docMap) {
		return srcRaw
	}
	if merged, err := json.Marshal(srcMap); err == nil {
		return json.RawMessage(merged)
	}
	return srcRaw
}

func memExtractRawDocJSON(row map[string]any) json.RawMessage {
	if row == nil {
		return nil
	}
	var docBytes json.RawMessage
	if docVal, hasDoc := row["_doc"]; hasDoc && docVal != nil {
		switch dv := docVal.(type) {
		case string:
			if dv != "" {
				docBytes = json.RawMessage(dv)
			}
		case json.RawMessage:
			if len(dv) > 0 {
				docBytes = dv
			}
		case []byte:
			if len(dv) > 0 {
				docBytes = json.RawMessage(dv)
			}
		default:
			if b, err := json.Marshal(dv); err == nil {
				docBytes = json.RawMessage(b)
			}
		}
	}
	var srcBytes json.RawMessage
	if srcStr, ok := row["_source"].(string); ok && srcStr != "" {
		srcBytes = json.RawMessage(srcStr)
	}
	return mergeSourceWithDocVariantJSON(srcBytes, docBytes)
}

func (m *MemoryBackend) GetDocByID(_ context.Context, _, table, id string) (*HitRow, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tbl := m.tables[table]
	if tbl == nil {
		return nil, false, nil
	}
	row, ok := tbl[id]
	if !ok {
		return nil, false, nil
	}
	ver, _ := toInt64(row["_version"])
	srcStr, _ := row["_source"].(string)
	hit := &HitRow{
		ID:        id,
		Version:   ver,
		Source:    json.RawMessage(srcStr),
		RawSource: memExtractRawDocJSON(row),
		Score:     1.0,
	}
	if isTombstoneRow(row) {
		return hit, false, nil
	}
	return hit, true, nil
}

func (m *MemoryBackend) GetDocsByIDs(_ context.Context, _, table string, ids []string) (map[string]HitRow, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]HitRow, len(ids))
	tbl := m.tables[table]
	if tbl == nil {
		return out, nil
	}
	for _, id := range ids {
		if row, ok := tbl[id]; ok && !isTombstoneRow(row) {
			ver, _ := toInt64(row["_version"])
			srcStr, _ := row["_source"].(string)
			out[id] = HitRow{
				ID:        id,
				Version:   ver,
				Source:    json.RawMessage(srcStr),
				RawSource: memExtractRawDocJSON(row),
				Score:     1.0,
			}
		}
	}
	return out, nil
}

var (
	reHitsSQL             = regexp.MustCompile(`(?s)^SELECT ` + "`_id`, `_version`, (?:`_source`|'' AS `_source`), (?:CAST\\((.+) AS DOUBLE\\)|score\\(\\)) AS `_score`, (COUNT\\(\\*\\) OVER\\(\\)|CAST\\(-1 AS BIGINT\\)) AS `_total_hits` FROM `[^`]+`\\.`([^`]+)` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (.+) ORDER BY (.+) LIMIT (\\d+) OFFSET (\\d+)$")
	reSearchAfterHitsSQL  = regexp.MustCompile(`(?s)^SELECT ` + "`_id`, `_version`, (?:`_source`|'' AS `_source`), `_score`, `_total_hits` FROM \\(SELECT .+?, (?:CAST\\((.+) AS DOUBLE\\)|score\\(\\)) AS `_score`, (COUNT\\(\\*\\) OVER\\(\\)|CAST\\(-1 AS BIGINT\\)) AS `_total_hits` FROM `[^`]+`\\.`([^`]+)` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (.+)\\) `_scored` WHERE (.+) ORDER BY (.+) LIMIT (\\d+) OFFSET (\\d+)$")
	reCollapsedHitsSQL    = regexp.MustCompile(`(?s)^SELECT ` + "`_id`, `_version`, (?:`_source`|'' AS `_source`), `_score`, `_total_hits` FROM \\(SELECT .+?, ROW_NUMBER\\(\\) OVER \\(PARTITION BY (.+?) ORDER BY .+?\\) AS `_collapse_rn` FROM \\(SELECT .+?, (?:CAST\\((.+) AS DOUBLE\\)|score\\(\\)) AS `_score`, (COUNT\\(\\*\\) OVER\\(\\)|CAST\\(-1 AS BIGINT\\)) AS `_total_hits` FROM `[^`]+`\\.`([^`]+)` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (.+)\\) `_scored`\\) `_collapsed` WHERE (?:\\()?`_collapse_rn` = 1(?: OR .+? IS NULL)?(?:\\) AND \\((.+)\\))? ORDER BY (.+) LIMIT (\\d+) OFFSET (\\d+)$")
	reCollapseMaxScoreSQL = regexp.MustCompile(`(?s)^SELECT CAST\(MAX\(` + "`_score`" + `\) AS DOUBLE\) AS ` + "`_overall_max_score`" + ` FROM \(SELECT (?:CAST\((.+?) AS DOUBLE\)|score\(\)) AS ` + "`_score`" + ` FROM ` + "`[^`]+`\\.`([^`]+)`" + ` WHERE ` + "`__DORIS_DELETE_SIGN__`" + ` = 0 AND (.+?)\) ` + "`_scored`" + `$`)
	reCTEBase             = regexp.MustCompile(`(?s)^WITH ` + "`base_matched` AS \\(SELECT \\* FROM `[^`]+`\\.`([^`]+)` WHERE `__DORIS_DELETE_SIGN__` = 0(?: AND \\((.+?)\\))?\\)\n(.+)$")
	reDirectMetaTotalR92  = regexp.MustCompile(`(?s)^SELECT '__meta_total' AS ` + "`_agg_name`, '_count' AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM `[^`]+`\\.`([^`]+)` WHERE `__DORIS_DELETE_SIGN__` = 0(?: AND \\((.+)\\))?$")
)

func parseOrderSpec(spec string) (colExpr string, desc bool, nullsFirst bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false, false
	}
	upper := asciiUpperSQLR89(s)
	if strings.HasSuffix(upper, " NULLS FIRST") {
		nullsFirst = true
		s = strings.TrimSpace(s[:len(s)-len(" NULLS FIRST")])
		upper = asciiUpperSQLR89(s)
	} else if strings.HasSuffix(upper, " NULLS LAST") {
		s = strings.TrimSpace(s[:len(s)-len(" NULLS LAST")])
		upper = asciiUpperSQLR89(s)
	}
	switch {
	case strings.HasSuffix(upper, " DESC"):
		return strings.TrimSpace(s[:len(s)-5]), true, nullsFirst
	case strings.HasSuffix(upper, " ASC"):
		return strings.TrimSpace(s[:len(s)-4]), false, nullsFirst
	default:
		return s, false, nullsFirst
	}
}

func splitHitsWhereBody(whereBody string) (mainWhere, postWhere string) {
	trimmed := strings.TrimSpace(whereBody)
	if trimmed == "" {
		return "TRUE", "TRUE"
	}
	if len(splitTopLevelLogicalOp(trimmed, " OR ")) > 1 {
		return trimmed, "TRUE"
	}
	parts := splitTopLevelLogicalOp(trimmed, " AND ")
	if len(parts) == 0 {
		return trimmed, "TRUE"
	}
	if len(parts) == 1 {
		return parts[0], "TRUE"
	}
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return strings.Join(parts[:len(parts)-1], " AND "), parts[len(parts)-1]
}

func (m *MemoryBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	m.histMu.Lock()
	m.hitsSQLs = appendBoundedSQL(m.hitsSQLs, sqlStr)
	m.histMu.Unlock()
	logSQL := m.logSQL

	if logSQL {
		log.Printf("[Doris HitsSQL]\n%s", sqlStr)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if err := checkStrictNereidsSQLTypesR63Mem(sqlStr); err != nil {
		return nil, err
	}
	if err := CheckStrictNereidsNormalizedSQLR94(NormalizeDorisSQL(sqlStr)); err != nil {
		return nil, err
	}

	var scoreExpr, totalExpr, collapseCol, collapseSearchAfterWhere, tableName, mainWhere, postWhere, orderByClause string
	var limit, offset int
	if sub := reHitsSQL.FindStringSubmatch(sqlStr); sub != nil {
		scoreExpr = sub[1]
		totalExpr = sub[2]
		tableName = sub[3]
		mainWhere, postWhere = splitHitsWhereBody(sub[4])
		orderByClause = sub[5]
		limit, _ = strconv.Atoi(sub[6])
		offset, _ = strconv.Atoi(sub[7])
	} else if ssub := reSearchAfterHitsSQL.FindStringSubmatch(sqlStr); ssub != nil {
		scoreExpr = ssub[1]
		totalExpr = ssub[2]
		tableName = ssub[3]
		mainWhere, postWhere = splitHitsWhereBody(ssub[4])
		collapseSearchAfterWhere = ssub[5]
		orderByClause = ssub[6]
		limit, _ = strconv.Atoi(ssub[7])
		offset, _ = strconv.Atoi(ssub[8])
	} else if csub := reCollapsedHitsSQL.FindStringSubmatch(sqlStr); csub != nil {
		collapseCol = csub[1]
		scoreExpr = csub[2]
		totalExpr = csub[3]
		tableName = csub[4]
		mainWhere, postWhere = splitHitsWhereBody(csub[5])
		collapseSearchAfterWhere = csub[6]
		orderByClause = csub[7]
		limit, _ = strconv.Atoi(csub[8])
		offset, _ = strconv.Atoi(csub[9])
	} else {
		return nil, fmt.Errorf("unrecognized HitsSQL format: %s", sqlStr)
	}
	if scoreExpr == "" {
		scoreExpr = "score()"
	}

	tbl := m.tables[tableName]
	rows := m.tableRowsR70(tableName)
	isDup := m.duplicateTables[tableName]
	if err := checkStrictCastRowsR65Mem(tbl, sqlStr); err != nil {
		return nil, err
	}
	if hasKNNTopSubqueryMemR80(mainWhere) || hasKNNTopSubqueryMemR80(scoreExpr) || hasKNNTopSubqueryMemR80(postWhere) || hasKNNTopSubqueryMemR80(collapseSearchAfterWhere) {
		mainWhere = resolveKNNTopKSubqueriesRowsR70(rows, isDup, mainWhere)
		postWhere = resolveKNNTopKSubqueriesRowsR70(rows, isDup, postWhere)
		scoreExpr = resolveKNNTopKSubqueriesRowsR70(rows, isDup, scoreExpr)
		collapseSearchAfterWhere = resolveKNNTopKSubqueriesRowsR70(rows, isDup, collapseSearchAfterWhere)
	}
	var matchedRows []map[string]any
	var hits []HitRow
	evalScore := prepareScoreEvaluatorR63Mem(ctx, tbl, scoreExpr)

	for _, row := range rows {
		if !isDup && isTombstoneRow(row) {
			continue
		}
		if evalWhereExpr(row, mainWhere) && evalWhereExpr(row, postWhere) {
			score := evalScore(row)
			ver, _ := toInt64(row["_version"])
			srcStr, _ := row["_source"].(string)
			rowCopy := make(map[string]any, len(row)+1)
			for k, v := range row {
				rowCopy[k] = v
			}
			rowCopy["_score"] = score
			matchedRows = append(matchedRows, rowCopy)
			hits = append(hits, HitRow{
				ID:        fmt.Sprintf("%v", row["_id"]),
				Version:   ver,
				Source:    json.RawMessage(srcStr),
				RawSource: memExtractRawDocJSON(row),
				Score:     score,
			})
		}
	}

	totalHits := int64(len(hits))
	if strings.Contains(totalExpr, "-1") {
		totalHits = -1
	}
	for i := range hits {
		hits[i].TotalHits = totalHits
	}

	sortIdx := make([]int, len(hits))
	for i := range sortIdx {
		sortIdx[i] = i
	}
	orderSpecs := splitTopLevelArgs(orderByClause)
	sort.SliceStable(sortIdx, func(a, b int) bool {
		ia, ib := sortIdx[a], sortIdx[b]
		for _, spec := range orderSpecs {
			colExpr, desc, nullsFirst := parseOrderSpec(spec)
			if colExpr == "" {
				continue
			}
			var cmp int
			switch colExpr {
			case "`_score`":
				cmp = compareFloats(hits[ia].Score, hits[ib].Score)
			case "`_id`":
				cmp = strings.Compare(hits[ia].ID, hits[ib].ID)
			case "`__tsid`":
				va := resolveColumnValue(matchedRows[ia], colExpr)
				vb := resolveColumnValue(matchedRows[ib], colExpr)
				if va == nil && vb == nil {
					continue
				}
				if va == nil {
					return nullsFirst
				}
				if vb == nil {
					return !nullsFirst
				}
				cmp = compareTSIDRawBytesMem(fmt.Sprintf("%v", va), fmt.Sprintf("%v", vb))
			default:
				va := resolveColumnValue(matchedRows[ia], colExpr)
				vb := resolveColumnValue(matchedRows[ib], colExpr)
				if va == nil && vb == nil {
					continue
				}
				if va == nil {
					return nullsFirst
				}
				if vb == nil {
					return !nullsFirst
				}
				cmp = compareAny(va, vb)
			}
			if cmp != 0 {
				if desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return hits[ia].ID < hits[ib].ID
	})

	sortedHits := make([]HitRow, 0, len(hits))
	seenCollapse := make(map[string]bool)
	for _, idx := range sortIdx {
		if collapseCol != "" {
			cVal := resolveColumnValue(matchedRows[idx], collapseCol)
			switch s := cVal.(type) {
			case []any:
				cVal = nil
				for _, el := range s {
					if el == nil {
						continue
					}
					if cVal == nil || compareAny(el, cVal) < 0 {
						cVal = el
					}
				}
			case []string:
				cVal = nil
				for _, el := range s {
					if cVal == nil || compareAny(el, cVal) < 0 {
						cVal = el
					}
				}
			}
			if cVal != nil {
				cKey := fmt.Sprintf("%v", cVal)
				if seenCollapse[cKey] {
					continue
				}
				seenCollapse[cKey] = true
			}
		}
		if collapseSearchAfterWhere != "" && !evalWhereExpr(matchedRows[idx], collapseSearchAfterWhere) {
			continue
		}
		sortedHits = append(sortedHits, hits[idx])
	}

	if offset >= len(sortedHits) {
		return nil, nil
	}
	end := offset + limit
	if end > len(sortedHits) {
		end = len(sortedHits)
	}
	return sortedHits[offset:end], nil
}

// QueryRows evaluates supported scalar/aggregate SQL plans (such as pre-collapse MAX(_score))
// against MemoryBackend tables.
func (m *MemoryBackend) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if err := checkStrictNereidsSQLTypesR63Mem(sqlStr); err != nil {
		return nil, err
	}
	if err := CheckStrictNereidsNormalizedSQLR94(NormalizeDorisSQL(sqlStr)); err != nil {
		return nil, err
	}

	if sub := reCollapseMaxScoreSQL.FindStringSubmatch(strings.TrimSpace(sqlStr)); sub != nil {
		scoreExpr := sub[1]
		if scoreExpr == "" {
			scoreExpr = "score()"
		}
		tableName := sub[2]
		mainWhere, postWhere := splitHitsWhereBody(sub[3])
		tbl := m.tables[tableName]
		rows := m.tableRowsR70(tableName)
		isDup := m.duplicateTables[tableName]
		if err := checkStrictCastRowsR65Mem(tbl, sqlStr); err != nil {
			return nil, err
		}
		if hasKNNTopSubqueryMemR80(mainWhere) || hasKNNTopSubqueryMemR80(scoreExpr) || hasKNNTopSubqueryMemR80(postWhere) {
			mainWhere = resolveKNNTopKSubqueriesRowsR70(rows, isDup, mainWhere)
			postWhere = resolveKNNTopKSubqueriesRowsR70(rows, isDup, postWhere)
			scoreExpr = resolveKNNTopKSubqueriesRowsR70(rows, isDup, scoreExpr)
		}
		evalScore := prepareScoreEvaluatorR63Mem(ctx, tbl, scoreExpr)
		var maxScore float64
		matched := false
		for _, row := range rows {
			if !isDup && isTombstoneRow(row) {
				continue
			}
			if evalWhereExpr(row, mainWhere) && evalWhereExpr(row, postWhere) {
				sc := evalScore(row)
				if !matched || sc > maxScore {
					maxScore = sc
					matched = true
				}
			}
		}
		if !matched {
			return []map[string]any{{"_overall_max_score": nil}}, nil
		}
		return []map[string]any{{"_overall_max_score": maxScore}}, nil
	}
	return nil, fmt.Errorf("unrecognized QueryRows SQL format: %s", sqlStr)
}

func (m *MemoryBackend) QueryAggs(_ context.Context, sqlStr string) ([]AggRow, error) {
	m.histMu.Lock()
	m.aggsSQLs = appendBoundedSQL(m.aggsSQLs, sqlStr)
	m.histMu.Unlock()
	logSQL := m.logSQL

	if logSQL {
		log.Printf("[Doris AggsSQL (Nereids Multi-Cast CTE)]\n%s", sqlStr)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if err := checkStrictNereidsSQLTypesR63Mem(sqlStr); err != nil {
		return nil, err
	}
	if err := CheckStrictNereidsNormalizedSQLR94(NormalizeDorisSQL(sqlStr)); err != nil {
		return nil, err
	}

	var tableName, baseWhere string
	var unionBranches []string
	if sub := reCTEBase.FindStringSubmatch(sqlStr); sub != nil {
		tableName = sub[1]
		baseWhere = sub[2]
		unionBranches = strings.Split(sub[3], "\nUNION ALL\n")
	} else if sub := reDirectMetaTotalR92.FindStringSubmatch(sqlStr); sub != nil {
		tableName = sub[1]
		baseWhere = sub[2]
		unionBranches = []string{"SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`"}
	} else {
		return nil, fmt.Errorf("unrecognized AggsSQL format: %s", sqlStr)
	}

	tbl := m.tables[tableName]
	tableRows := m.tableRowsR70(tableName)
	isDup := m.duplicateTables[tableName]
	if err := checkStrictCastRowsR65Mem(tbl, sqlStr); err != nil {
		return nil, err
	}
	if hasKNNTopSubqueryMemR80(baseWhere) {
		baseWhere = resolveKNNTopKSubqueriesRowsR70(tableRows, isDup, baseWhere)
	}
	var baseRows []map[string]any
	for _, row := range tableRows {
		if !isDup && isTombstoneRow(row) {
			continue
		}
		if evalWhereExpr(row, baseWhere) {
			baseRows = append(baseRows, row)
		}
	}

	var out []AggRow
	for _, branch := range unionBranches {
		branch = strings.TrimSpace(branch)
		if strings.HasPrefix(branch, "(SELECT ") && strings.HasSuffix(branch, ")") {
			branch = strings.TrimSpace(branch[1 : len(branch)-1])
		}
		if hasKNNTopSubqueryMemR80(branch) {
			branch = resolveKNNTopKSubqueriesRowsR70(tableRows, isDup, branch)
		}
		branch = resolveRound62AggSubqueriesR62Mem(baseRows, branch)
		rows := evalAggBranch(baseRows, branch)
		out = append(out, rows...)
	}
	return out, nil
}

const docCountAggExprPatR62Mem = `(?:COUNT\(\*\)|COALESCE\(SUM\(COALESCE\((?:TRY_CAST|CAST)\(json_extract_string\(` + "`_source`" + `, '\$\.(?:"_doc_count"|_doc_count)'\) AS BIGINT\), 1\)\), 0\))`

var (
	reDocCountAggExprR62Mem     = regexp.MustCompile(docCountAggExprPatR62Mem)
	reAggArrayExplode           = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, CAST\\((.+?) AS STRING\\) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE\\(`([^`]+)`\\) `_t` AS `_elem` WHERE (?:\\((.+)\\) AND )?`_elem` IS NOT NULL GROUP BY (?:`_elem`|`_bucket_key`)(?: HAVING (.+?))? ORDER BY (.+?) LIMIT (\\d+)")
	reAggArrayExplodeMissing    = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, COALESCE\\(CAST\\((.+?) AS STRING\\), ('(?:''|[^'])*')\\) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE\\(CASE WHEN `([^`]+)` IS NULL.+?\\) `_t` AS `_elem`(?: WHERE (.+?))? GROUP BY `_bucket_key`(?: HAVING (.+?))? ORDER BY (.+?) LIMIT (\\d+)")
	reAggScalarTerms            = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, CAST\\((.+?) AS STRING\\) AS `_bucket_key`, CAST\\(" + docCountAggExprPatR62Mem + " AS DOUBLE\\) AS `_doc_count` FROM `base_matched` WHERE (.+?) IS NOT NULL GROUP BY .+?(?: HAVING (.+?))? ORDER BY (.+?) LIMIT (\\d+)")
	reAggScalarTermsMissing     = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, COALESCE\\(CAST\\((.+?) AS STRING\\), ('(?:''|[^'])*')\\) AS `_bucket_key`, CAST\\(" + docCountAggExprPatR62Mem + " AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+?))? GROUP BY `_bucket_key`(?: HAVING (.+?))? ORDER BY (.+?) LIMIT (\\d+)")
	reAggNestedTerms            = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, (?:json_extract_string\\(`_nel`, '\\$\\.((?:''|[^'])+)'\\)|CAST\\((.+?) AS STRING\\)) AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE\\(`([^`]+)`\\) `_nt` AS `_nel` WHERE (?:\\((.+)\\) AND )?(?:json_extract_string\\(`_nel`, '\\$\\.(?:''|[^'])+'\\)|CAST\\(.+? AS STRING\\)) IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT (\\d+)")
	reAggNestedTermsMissing     = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, COALESCE\\((?:json_extract_string\\(`_nel`, '\\$\\.((?:''|[^'])+)'\\)|CAST\\((.+?) AS STRING\\)), ('(?:''|[^'])*')\\) AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE\\((?:CASE WHEN )?`([^`]+)`(?: IS NULL.+?)?\\) `_nt` AS `_nel`(?: WHERE (.+?))? GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT (\\d+)")
	reAggNestedMetric           = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '(_metric|_avg_weight|_nested_doc_count|_stats_[a-z_]+)' AS `_bucket_key`, CAST\\((?:COALESCE\\((AVG|SUM|MIN|MAX|COUNT|STDDEV_POP)\\((.+?)\\), 0\\)|(COUNT)\\((DISTINCT )?(.+?)\\)) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_(?:nt|t|ht|mv_\\d+)` AS `_(?:nel|elem|helem|mvel_\\d+)`)(?: WHERE (.+))?$")
	reAggWeightedAvg            = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '(_metric|_stats_avg)' AS `_bucket_key`, CAST\\(COALESCE\\(SUM\\(\\((.+?)\\) \\* \\((.+?)\\)\\) / NULLIF\\(SUM\\((.+?)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_ht` AS `_helem`)(?: WHERE (.+))?$")
	reAggPercentileWeighted     = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(PERCENTILE_APPROX_WEIGHTED\\((.+?)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_ht` AS `_helem`)(?: WHERE (.+))?$")
	reAggExactHistPercentile    = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(MIN\\(CASE WHEN `_cum_w` \\+ 0\\.000000001 >= ([0-9.]+) \\* `_tot_w` .+ FROM \\(SELECT (.+?) AS `_hv`, SUM\\((.+?)\\) AS `_hw` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_ht` AS `_helem`)(?: WHERE (.+?))? GROUP BY `_hv`\\) `_hbins`\\) `_hwcum`$")
	reAggPercentileRankWeight   = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(100\\.0 \\* SUM\\(CASE WHEN (.+?) <= ([0-9.eE+-]+) THEN (.+?) ELSE 0\\.0 END\\) / NULLIF\\(SUM\\((.+?)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_ht` AS `_helem`)(?: WHERE (.+))?$")
	reAggSubWeightedAvg         = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(SUM\\(\\((.+?)\\) \\* \\((.+?)\\)\\) / NULLIF\\(SUM\\((.+?)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggSubPercentileWeighted  = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(PERCENTILE_APPROX_WEIGHTED\\((.+?)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggSubExactHistPercentile = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, `_bucket_key`, CAST\\(COALESCE\\(MIN\\(CASE WHEN `_cum_w` \\+ 0\\.000000001 >= ([0-9.]+) \\* `_tot_w` .+ FROM \\(SELECT (.+?) AS `_bucket_key`, (.+?) AS `_hv`, SUM\\((.+?)\\) AS `_hw` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`, `_hv`\\) `_hbins`\\) `_hwcum` GROUP BY `_bucket_key`$")
	reAggSubPercentileRankWgt   = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(100\\.0 \\* SUM\\(CASE WHEN (.+?) <= ([0-9.eE+-]+) THEN (.+?) ELSE 0\\.0 END\\) / NULLIF\\(SUM\\((.+?)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggFilter                 = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '(_filter|_global|_reverse_nested|_sampler|_children|_parent)' AS `_bucket_key`, CAST\\(" + docCountAggExprPatR62Mem + " AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+))?$")
	reAggMissing                = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '_missing' AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` WHERE (?:\\((.+)\\) AND )?NOT \\((.+)\\)$")
	reAggCardScalar             = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '_metric' AS `_bucket_key`, CAST\\(COUNT\\(DISTINCT (.+?)\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+))?$")
	reAggValueCountScalar       = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '_metric' AS `_bucket_key`, CAST\\(COUNT\\((.+?)\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+))?$")
	reAggMetric                 = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '(_metric|_avg_weight|_stats_[a-z_]+)' AS `_bucket_key`, CAST\\(COALESCE\\((AVG|SUM|MIN|MAX|COUNT|STDDEV_POP)\\((.+?)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+))?$")
	reAggPercentile             = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(PERCENTILE_APPROX\\((.+?), ([0-9.]+)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched`(?: LATERAL VIEW EXPLODE\\(.+?\\) `_(?:nt|t)` AS `_(?:nel|elem)`)?)(?: WHERE (.+))?$")
	reAggPercentileRank         = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(AVG\\(CASE WHEN (.+?) <= ([0-9.eE+-]+) THEN 100\\.0 ELSE 0\\.0 END\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched`(?: LATERAL VIEW EXPLODE\\(.+?\\) `_(?:nt|t)` AS `_(?:nel|elem)`)?)(?: WHERE (.+))?$")
	reAggDateHist               = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, CAST\\((?:TRY_)?CAST\\(FLOOR\\((?:\\((.+?) \\+ (-?\\d+)\\)|(.+?)) / (\\d+)\\) \\* \\d+(?: - -?\\d+)? AS BIGINT\\) AS STRING\\) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched`(?: LATERAL VIEW EXPLODE\\((?:CASE WHEN .+ END|`[^`]+`)\\) `_(?:t|ht|rng_t)` AS `_(?:elem|helem|bidx|off)`)?) WHERE (?:(?:\\((.+)\\) AND )?(?:`[^`]+`|(?:TRY_CAST|CAST)\\([^)]+\\)|`_doc`\\[[^\\]]+\\]) IS NOT NULL|(.+?)) GROUP BY `_bucket_key` ORDER BY (?:TRY_)?CAST\\(`_bucket_key` AS BIGINT\\) ASC")
	reAggDateHistGeneric        = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (.+?) WHERE (.+?) GROUP BY `_bucket_key` ORDER BY (?:TRY_)?CAST\\(`_bucket_key` AS BIGINT\\) ASC")
	reAggHist                   = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, CAST\\((?:\\()?(?:(?:TRY_)?CAST\\()?FLOOR\\(\\((.+?) - ([^)]+)\\) / ([^)]+)\\)(?: AS LARGEINT\\))? \\* [^)]+ \\+ [^)]+(?:\\))? AS STRING\\) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)|COALESCE\\(SUM\\((.+?)\\), 0\\)) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched`(?: LATERAL VIEW EXPLODE\\(.+?\\) `_(?:t|ht|rng_t)` AS `_(?:elem|helem|bidx|off)`)?) WHERE (?:(?:\\((.+)\\) AND )?(?:`[^`]+`|(?:TRY_CAST|CAST)\\([^)]+\\)|`_doc`\\[[^\\]]+\\]) IS NOT NULL|(.+?)) GROUP BY `_bucket_key` ORDER BY (?:TRY_)?CAST\\(`_bucket_key` AS DOUBLE\\) ASC")
	reAggRawValues              = regexp.MustCompile(`^SELECT '(__raw_vals__(?:''|[^'])*)' AS ` + "`_agg_name`, CONCAT\\('_vals:', (?:IF\\(COUNT\\(.+?\\) <= \\d+, )?COALESCE\\(ARRAY_JOIN\\(COLLECT_LIST\\((?:TRY_)?CAST\\((.+?) AS DOUBLE\\)(?:, \\d+)?\\), ','\\), ''\\)(?:, ':OVERFLOW:'\\))?\\) AS `_bucket_key`, CAST\\(COUNT\\(.+?\\) AS DOUBLE\\) AS `_doc_count` FROM (.+)$")
	reAggSubRawValues           = regexp.MustCompile(`^SELECT '(__raw_vals__(?:''|[^'])*)' AS ` + "`_agg_name`, CONCAT\\(CAST\\((.+?) AS STRING\\), '\\\\x1f(?:', '_vals:|_vals:)', (?:IF\\(COUNT\\(.+?\\) <= \\d+, )?COALESCE\\(ARRAY_JOIN\\(COLLECT_LIST\\((?:TRY_)?CAST\\((.+?) AS DOUBLE\\)(?:, \\d+)?\\), ','\\), ''\\)(?:, ':OVERFLOW:'\\))?\\) AS `_bucket_key`, CAST\\(COUNT\\(.+?\\) AS DOUBLE\\) AS `_doc_count` FROM (.+)$")
	reAggRange                  = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\((?:" + docCountAggExprPatR62Mem + "|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched`(?: LATERAL VIEW EXPLODE\\(.+?\\) `_t` AS `_elem`)?) WHERE (.+)$")
	reAggRangeHistR65           = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '([^']+)' AS `_bucket_key`, CAST\\(COALESCE\\(SUM\\(TRY_CAST\\(SPLIT_PART\\(`_helem`, ',', 2\\) AS DOUBLE\\)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (`base_matched` LATERAL VIEW EXPLODE\\(.+?\\) `_ht` AS `_helem`) WHERE (.+)$")
	reAggSubMetric              = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\((?:COALESCE\\((AVG|SUM|MIN|MAX|COUNT|STDDEV_POP)\\((.+?)\\), 0\\)|(COUNT)\\((DISTINCT )?(.+?)\\)) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggSubPercentile          = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(PERCENTILE_APPROX\\((.+?), ([0-9.]+)\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggSubPercentileRank      = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(AVG\\(CASE WHEN (.+?) <= ([0-9.eE+-]+) THEN 100\\.0 ELSE 0\\.0 END\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reAggSubTerms               = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, (CONCAT\\(.+?\\)) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key` ORDER BY `_doc_count` (DESC|ASC), `_bucket_key` ASC")
	reAggTopHits                = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, `_id` AS `_bucket_key`, CAST\\(1 AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+?))? ORDER BY (.+?) LIMIT (\\d+)")
	reAggSubTopHits             = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, CONCAT\\((.+?), '\\\\x1f', `_id`\\) AS `_bucket_key`, CAST\\(ROW_NUMBER\\(\\) OVER \\(PARTITION BY .+? ORDER BY (.+?)\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?)\\) `_agg_sub_\\d+` WHERE `_doc_count` <= (\\d+)")
	reAggComposite              = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\((?:" + docCountAggExprPatR62Mem + "|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (.+?)(?: WHERE (.+?))? GROUP BY `_bucket_key` ORDER BY (.+?) LIMIT (\\d+)")
	reAggGenericGroupedBuckets  = regexp.MustCompile(`SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\((?:COUNT\\(\\*\\)|COUNT\\(DISTINCT `_id`\\)) AS DOUBLE\\) AS `_doc_count` FROM (.+?)(?: WHERE (.+?))? GROUP BY `_bucket_key` ORDER BY `_doc_count` (DESC|ASC), `_bucket_key` ASC LIMIT (\\d+)")
)

func computePopStdDev(nums []float64) float64 {
	if len(nums) == 0 {
		return 0
	}
	var sum float64
	for _, v := range nums {
		sum += v
	}
	mean := sum / float64(len(nums))
	var sqDiff float64
	for _, v := range nums {
		d := v - mean
		sqDiff += d * d
	}
	return math.Sqrt(sqDiff / float64(len(nums)))
}

type memWeightedVal struct {
	v float64
	w float64
}

func computeWeightedQuantile(pairs []memWeightedVal, totalW, q float64) float64 {
	if len(pairs) == 0 || totalW <= 0 {
		return 0
	}
	if q <= 0 {
		return pairs[0].v
	}
	if q >= 1 {
		return pairs[len(pairs)-1].v
	}
	target := q * totalW
	var cumW float64
	for i, p := range pairs {
		cumW += p.w
		if cumW > target {
			return p.v
		}
		if cumW == target {
			if i+1 < len(pairs) {
				return (p.v + pairs[i+1].v) / 2.0
			}
			return p.v
		}
	}
	return pairs[len(pairs)-1].v
}

func evalAggBranch(baseRows []map[string]any, branch string) []AggRow {
	hasHavingCountGtZero := false
	havingExpr := ""
	if hIdx := strings.LastIndex(branch, " HAVING COUNT("); hIdx > 0 && strings.HasSuffix(branch, ") > 0") {
		hasHavingCountGtZero = true
		branch = branch[:hIdx]
	} else if hIdx := strings.LastIndex(branch, " HAVING SUM("); hIdx > 0 && strings.HasSuffix(branch, ") > 0") {
		hasHavingCountGtZero = true
		branch = branch[:hIdx]
	} else if hIdx := strings.LastIndex(branch, " HAVING "); hIdx > 0 {
		tail := branch[hIdx+len(" HAVING "):]
		orderIdx := strings.Index(tail, " ORDER BY ")
		limitIdx := strings.Index(tail, " LIMIT ")
		endIdx := len(tail)
		if orderIdx >= 0 && orderIdx < endIdx {
			endIdx = orderIdx
		}
		if limitIdx >= 0 && limitIdx < endIdx {
			endIdx = limitIdx
		}
		havingExpr = strings.TrimSpace(tail[:endIdx])
		havingExpr = reDocCountAggExprR62Mem.ReplaceAllString(havingExpr, "`_doc_count`")
		branch = branch[:hIdx] + tail[endIdx:]
	}
	filterHaving := func(rows []AggRow) []AggRow {
		if havingExpr == "" {
			return rows
		}
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			synth := map[string]any{
				"_agg_name":             r.AggName,
				"_bucket_key":           r.BucketKey,
				"_doc_count":            r.DocCount,
				"doc_count":             r.DocCount,
				"bucket_key":            r.BucketKey,
				"COUNT(*)":              r.DocCount,
				"COUNT(DISTINCT `_id`)": r.DocCount,
			}
			if evalWhereExpr(synth, havingExpr) {
				filtered = append(filtered, r)
			}
		}
		return filtered
	}
	topFilteredBuckets := func(aggName string, counts map[string]int64, limit int) []AggRow {
		rows := filterHaving(topBuckets(aggName, counts, 0))
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		return rows
	}
	ascFilteredBuckets := func(aggName string, counts map[string]int64, limit int) []AggRow {
		rows := make([]AggRow, 0, len(counts))
		for k, c := range counts {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: k,
				DocCount:  c,
				Value:     float64(c),
			})
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].DocCount != rows[j].DocCount {
				return rows[i].DocCount < rows[j].DocCount
			}
			return rows[i].BucketKey < rows[j].BucketKey
		})
		rows = filterHaving(rows)
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		return rows
	}
	if strings.Contains(branch, "'__meta_total'") || strings.Contains(branch, "'__meta_query_total'") {
		metaName := "__meta_total"
		if strings.Contains(branch, "'__meta_query_total'") {
			metaName = "__meta_query_total"
		}
		var cnt int64
		if idx := strings.Index(branch, " FROM `base_matched` WHERE "); idx >= 0 {
			extraWhere := strings.TrimSpace(branch[idx+len(" FROM `base_matched` WHERE "):])
			for _, row := range baseRows {
				if evalWhereExpr(row, extraWhere) {
					cnt++
				}
			}
		} else {
			cnt = int64(len(baseRows))
		}
		return []AggRow{{AggName: metaName, BucketKey: "_count", DocCount: cnt, Value: float64(cnt)}}
	}

	if m := reAggSubRawValues.FindStringSubmatch(branch); m != nil {
		aggName := strings.ReplaceAll(m[1], "''", "'")
		parentBucketExpr := m[2]
		valExpr := m[3]
		tail := strings.TrimSpace(m[4])
		groupSuffix := " GROUP BY " + parentBucketExpr
		if strings.HasSuffix(tail, groupSuffix) {
			tail = strings.TrimSpace(tail[:len(tail)-len(groupSuffix)])
		} else if gIdx := strings.LastIndex(tail, " GROUP BY "); gIdx > 0 {
			tail = strings.TrimSpace(tail[:gIdx])
		}
		fromClause, whereClause := splitTopLevelFromAndWhere(tail)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		byBucket := make(map[string][]string)
		var bucketOrder []string
		for _, row := range expanded {
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				if _, exists := byBucket[bKey]; !exists {
					bucketOrder = append(bucketOrder, bKey)
				}
				if val := resolveColumnValue(row, valExpr); val != nil {
					for _, elem := range asSliceOrSingle(val) {
						if f, ok := toFloat(elem); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
							byBucket[bKey] = append(byBucket[bKey], strconv.FormatFloat(f, 'f', -1, 64))
						}
					}
				}
			}
		}
		sort.Strings(bucketOrder)
		rows := make([]AggRow, 0, len(bucketOrder))
		for _, bKey := range bucketOrder {
			parts := byBucket[bKey]
			if len(parts) == 0 && hasHavingCountGtZero {
				continue
			}
			cnt := int64(len(parts))
			rawJoined := strings.Join(parts, ",")
			if cnt > 4096 {
				rawJoined = ":OVERFLOW:"
			}
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: bKey + "\x1f_vals:" + rawJoined,
				DocCount:  cnt,
				Value:     float64(cnt),
				Weight:    cnt,
			})
		}
		return filterHaving(rows)
	}

	if m := reAggRawValues.FindStringSubmatch(branch); m != nil {
		aggName := strings.ReplaceAll(m[1], "''", "'")
		valExpr := m[2]
		fromClause, whereClause := splitTopLevelFromAndWhere(strings.TrimSpace(m[3]))
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		var parts []string
		for _, row := range expanded {
			if val := resolveColumnValue(row, valExpr); val != nil {
				for _, elem := range asSliceOrSingle(val) {
					if f, ok := toFloat(elem); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
						parts = append(parts, strconv.FormatFloat(f, 'f', -1, 64))
					}
				}
			}
		}
		cnt := int64(len(parts))
		if cnt == 0 && hasHavingCountGtZero {
			return nil
		}
		rawJoined := strings.Join(parts, ",")
		if cnt > 50000 {
			rawJoined = ":OVERFLOW:"
		}
		return filterHaving([]AggRow{{
			AggName:   aggName,
			BucketKey: "_vals:" + rawJoined,
			DocCount:  cnt,
			Value:     float64(cnt),
			Weight:    cnt,
		}})
	}

	if rows, handled := evalRound63AggBranchR63Mem(baseRows, branch, filterHaving); handled {
		return rows
	}

	if rows, handled := evalRound62AggBranchR62Mem(baseRows, branch, filterHaving); handled {
		return rows
	}

	if m := reAggArrayExplode.FindStringSubmatch(branch); m != nil {
		aggName, elemExpr, arrCol, extraWhere, havingClause, orderClause := m[1], m[2], m[3], m[4], m[5], m[6]
		limit, _ := strconv.Atoi(m[7])
		counts := make(map[string]int64)
		dedupPerDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			var seenInDoc map[string]bool
			if dedupPerDoc {
				seenInDoc = make(map[string]bool)
			}
			for _, elem := range toStringSlice(row[arrCol]) {
				if elem == "" {
					continue
				}
				valStr := elem
				if elemExpr != "`_elem`" {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp["_elem"] = elem
					if v := resolveColumnValue(cp, elemExpr); v != nil {
						valStr = fmt.Sprintf("%v", v)
					} else {
						valStr = ""
					}
				}
				if valStr != "" && (!dedupPerDoc || !seenInDoc[valStr]) {
					if dedupPerDoc {
						seenInDoc[valStr] = true
					}
					counts[valStr]++
				}
			}
		}
		return finalizeMemTermsBucketsR79(filterHaving, aggName, counts, havingClause, orderClause, limit)
	}

	if m := reAggArrayExplodeMissing.FindStringSubmatch(branch); m != nil {
		aggName, elemExpr, missingLit, arrCol, extraWhere, havingClause, orderClause := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
		missingVal := unquoteSQLLiteral(missingLit)
		limit, _ := strconv.Atoi(m[8])
		counts := make(map[string]int64)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			elems := toStringSlice(row[arrCol])
			added := false
			seenInDoc := make(map[string]bool)
			for _, elem := range elems {
				if elem == "" {
					continue
				}
				valStr := elem
				if elemExpr != "`_elem`" {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp["_elem"] = elem
					if v := resolveColumnValue(cp, elemExpr); v != nil {
						valStr = fmt.Sprintf("%v", v)
					} else {
						valStr = ""
					}
				}
				if valStr != "" {
					if !seenInDoc[valStr] {
						seenInDoc[valStr] = true
						counts[valStr]++
					}
					added = true
				}
			}
			if !added && missingVal != "" {
				counts[missingVal]++
			}
		}
		return finalizeMemTermsBucketsR79(filterHaving, aggName, counts, havingClause, orderClause, limit)
	}

	if m := reAggNestedTerms.FindStringSubmatch(branch); m != nil {
		aggName, relPath, scriptExpr, corrCol, extraWhere := m[1], m[2], m[3], m[4], m[5]
		limit, _ := strconv.Atoi(m[6])
		counts := make(map[string]int64)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			for _, elemJSON := range toStringSlice(row[corrCol]) {
				var val any
				if scriptExpr != "" {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp["_nel"] = elemJSON
					val = resolveColumnValue(cp, scriptExpr)
				} else {
					val = extractJSONPathRawR62Mem(elemJSON, "$."+unquoteSQLLiteral("'"+relPath+"'"))
				}
				if val != nil {
					seenInElem := make(map[string]bool)
					for _, item := range asSliceOrSingle(val) {
						if item == nil {
							continue
						}
						s := fmt.Sprintf("%v", item)
						if s != "" && !seenInElem[s] {
							seenInElem[s] = true
							counts[s]++
						}
					}
				}
			}
		}
		return topFilteredBuckets(aggName, counts, limit)
	}

	if m := reAggNestedTermsMissing.FindStringSubmatch(branch); m != nil {
		aggName, relPath, scriptExpr, missingLit, corrCol, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6]
		missingVal := unquoteSQLLiteral(missingLit)
		limit, _ := strconv.Atoi(m[7])
		counts := make(map[string]int64)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			elems := toStringSlice(row[corrCol])
			for _, elemJSON := range elems {
				var val any
				if scriptExpr != "" {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp["_nel"] = elemJSON
					val = resolveColumnValue(cp, scriptExpr)
				} else {
					val = extractJSONPathRawR62Mem(elemJSON, "$."+unquoteSQLLiteral("'"+relPath+"'"))
				}
				if val == nil {
					if missingVal != "" {
						counts[missingVal]++
					}
					continue
				}
				items := asSliceOrSingle(val)
				if len(items) == 0 {
					if missingVal != "" {
						counts[missingVal]++
					}
				} else {
					seenInElem := make(map[string]bool)
					for _, item := range items {
						s := fmt.Sprintf("%v", item)
						if item == nil || s == "" {
							s = missingVal
						}
						if s != "" && !seenInElem[s] {
							seenInElem[s] = true
							counts[s]++
						}
					}
				}
			}
		}
		return topFilteredBuckets(aggName, counts, limit)
	}

	if !strings.HasSuffix(branch, " GROUP BY `_bucket_key`") {
		if m := reAggWeightedAvg.FindStringSubmatch(branch); m != nil {
			aggName, bKey, valExpr, cntExpr, _, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
			expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
			var weightedSum, totalWeight float64
			for _, row := range expanded {
				v, okV := toFloat(resolveColumnValue(row, valExpr))
				w, okW := toFloat(resolveColumnValue(row, cntExpr))
				if okV && okW && w > 0 {
					weightedSum += v * w
					totalWeight += w
				}
			}
			if totalWeight <= 0 {
				if bKey == "_metric" || hasHavingCountGtZero {
					return nil
				}
				return []AggRow{{AggName: aggName, BucketKey: bKey, DocCount: 0, Value: 0, Weight: -1}}
			}
			res := weightedSum / totalWeight
			return []AggRow{{AggName: aggName, BucketKey: bKey, DocCount: int64(res), Value: res, Weight: int64(totalWeight)}}
		}
		if m := reAggExactHistPercentile.FindStringSubmatch(branch); m != nil {
			aggName, pctKey, qStr, valExpr, cntExpr, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
			q, _ := strconv.ParseFloat(qStr, 64)
			expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
			var pairs []memWeightedVal
			var totalW float64
			for _, row := range expanded {
				v, okV := toFloat(resolveColumnValue(row, valExpr))
				w, okW := toFloat(resolveColumnValue(row, cntExpr))
				if okV && okW && w > 0 {
					pairs = append(pairs, memWeightedVal{v: v, w: w})
					totalW += w
				}
			}
			if totalW <= 0 {
				if hasHavingCountGtZero {
					return nil
				}
				return []AggRow{{AggName: aggName, BucketKey: pctKey, DocCount: 0, Value: 0, Weight: -1}}
			}
			sort.Slice(pairs, func(i, j int) bool { return pairs[i].v < pairs[j].v })
			res := computeWeightedQuantile(pairs, totalW, q)
			return []AggRow{{AggName: aggName, BucketKey: pctKey, DocCount: int64(res), Value: res, Weight: int64(totalW)}}
		}
		if m := reAggPercentileWeighted.FindStringSubmatch(branch); m != nil {
			aggName, pctKey, rawArgs, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5]
			args := splitTopLevelArgs(rawArgs)
			if len(args) == 3 {
				valExpr, cntExpr, qStr := strings.TrimSpace(args[0]), strings.TrimSpace(args[1]), strings.TrimSpace(args[2])
				q, _ := strconv.ParseFloat(qStr, 64)
				expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
				var pairs []memWeightedVal
				var totalW float64
				for _, row := range expanded {
					v, okV := toFloat(resolveColumnValue(row, valExpr))
					w, okW := toFloat(resolveColumnValue(row, cntExpr))
					if okV && okW && w > 0 {
						pairs = append(pairs, memWeightedVal{v: v, w: w})
						totalW += w
					}
				}
				if totalW <= 0 {
					if hasHavingCountGtZero {
						return nil
					}
					return []AggRow{{AggName: aggName, BucketKey: pctKey, DocCount: 0, Value: 0, Weight: -1}}
				}
				sort.Slice(pairs, func(i, j int) bool { return pairs[i].v < pairs[j].v })
				res := computeWeightedQuantile(pairs, totalW, q)
				return []AggRow{{AggName: aggName, BucketKey: pctKey, DocCount: int64(res), Value: res, Weight: int64(totalW)}}
			}
		}
		if m := reAggPercentileRankWeight.FindStringSubmatch(branch); m != nil {
			aggName, valKey, valExpr, threshStr, cntExpr, _, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
			thresh, _ := strconv.ParseFloat(threshStr, 64)
			expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
			var leWeight, totalWeight float64
			for _, row := range expanded {
				v, okV := toFloat(resolveColumnValue(row, valExpr))
				w, okW := toFloat(resolveColumnValue(row, cntExpr))
				if okV && okW && w > 0 {
					totalWeight += w
					if v <= thresh {
						leWeight += w
					}
				}
			}
			if totalWeight <= 0 {
				if hasHavingCountGtZero {
					return nil
				}
				return []AggRow{{AggName: aggName, BucketKey: valKey, DocCount: 0, Value: 0, Weight: -1}}
			}
			res := 100.0 * leWeight / totalWeight
			return []AggRow{{AggName: aggName, BucketKey: valKey, DocCount: int64(res), Value: res, Weight: int64(totalWeight)}}
		}
		if m := reAggNestedMetric.FindStringSubmatch(branch); m != nil {
			aggName, bKey := m[1], m[2]
			fn := m[3]
			colExpr := m[4]
			isDistinct := m[6] != ""
			if fn == "" {
				fn = m[5]
				colExpr = m[7]
			}
			fromClause, extraWhere := m[8], m[9]
			expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
			var nums []float64
			seen := make(map[string]bool)
			var cnt int64
			for _, row := range expanded {
				var val any
				if colExpr == "*" {
					val = 1
				} else {
					val = resolveColumnValue(row, colExpr)
				}
				if val == nil {
					continue
				}
				for _, elem := range asSliceOrSingle(val) {
					if elem == nil {
						continue
					}
					cnt++
					seen[fmt.Sprintf("%v", elem)] = true
					if f, ok := toFloat(elem); ok {
						nums = append(nums, f)
					}
				}
			}
			w := int64(len(nums))
			if len(nums) == 0 && (hasHavingCountGtZero || fn == "AVG" || fn == "MIN" || fn == "MAX" || fn == "STDDEV_POP") {
				if bKey == "_metric" || hasHavingCountGtZero {
					return nil
				}
				w = -1
			}
			var res float64
			switch fn {
			case "COUNT":
				if isDistinct {
					res = float64(len(seen))
				} else {
					res = float64(cnt)
				}
			case "SUM":
				for _, v := range nums {
					res += v
				}
			case "AVG":
				if len(nums) > 0 {
					for _, v := range nums {
						res += v
					}
					res /= float64(len(nums))
				}
			case "MIN":
				if len(nums) > 0 {
					res = nums[0]
					for _, v := range nums[1:] {
						if v < res {
							res = v
						}
					}
				}
			case "MAX":
				if len(nums) > 0 {
					res = nums[0]
					for _, v := range nums[1:] {
						if v > res {
							res = v
						}
					}
				}
			case "STDDEV_POP":
				res = computePopStdDev(nums)
			}
			return []AggRow{{AggName: aggName, BucketKey: bKey, DocCount: int64(res), Value: res, Weight: w}}
		}
	}

	if m := reAggScalarTermsMissing.FindStringSubmatch(branch); m != nil && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(m[6])), "MIN(") {
		aggName, colExpr, missingLit, extraWhere, havingClause, orderClause := m[1], m[2], m[3], m[4], m[5], m[6]
		missingVal := unquoteSQLLiteral(missingLit)
		limit, _ := strconv.Atoi(m[7])
		counts := make(map[string]int64)
		useDocCnt := strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			val := resolveColumnValue(row, colExpr)
			s := ""
			if val != nil {
				s = fmt.Sprintf("%v", val)
			}
			if s == "" {
				s = missingVal
			}
			if s != "" {
				counts[s] += rowDocCountWeightR62Mem(row, useDocCnt)
			}
		}
		return finalizeMemTermsBucketsR79(filterHaving, aggName, counts, havingClause, orderClause, limit)
	}

	if m := reAggScalarTerms.FindStringSubmatch(branch); m != nil && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(m[5])), "MIN(") {
		aggName, colExpr, wherePrefix, havingClause, orderClause := m[1], m[2], strings.TrimSpace(m[3]), m[4], m[5]
		var extraWhere string
		if strings.HasSuffix(wherePrefix, " AND "+colExpr) {
			extraWhere = trimOuterParens(strings.TrimSpace(strings.TrimSuffix(wherePrefix, " AND "+colExpr)))
		} else if wherePrefix != colExpr {
			if parts := splitTopLevelLogicalOp(wherePrefix, " AND "); len(parts) > 1 {
				extraWhere = trimOuterParens(strings.TrimSpace(strings.Join(parts[:len(parts)-1], " AND ")))
			}
		}
		limit, _ := strconv.Atoi(m[6])
		counts := make(map[string]int64)
		useDocCnt := strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			val := resolveColumnValue(row, colExpr)
			if val != nil {
				s := fmt.Sprintf("%v", val)
				if s != "" {
					counts[s] += rowDocCountWeightR62Mem(row, useDocCnt)
				}
			}
		}
		if colExpr == "`__tsid`" {
			rows := filterHaving(topBuckets(aggName, counts, 0))
			sort.Slice(rows, func(i, j int) bool {
				if rows[i].DocCount != rows[j].DocCount {
					return rows[i].DocCount > rows[j].DocCount
				}
				if cmp := compareTSIDRawBytesMem(rows[i].BucketKey, rows[j].BucketKey); cmp != 0 {
					return cmp < 0
				}
				return rows[i].BucketKey < rows[j].BucketKey
			})
			if limit > 0 && len(rows) > limit {
				rows = rows[:limit]
			}
			return rows
		}
		return finalizeMemTermsBucketsR79(filterHaving, aggName, counts, havingClause, orderClause, limit)
	}

	if m := reAggFilter.FindStringSubmatch(branch); m != nil {
		aggName, bKey, filterWhere := m[1], m[2], m[3]
		var cnt int64
		useDocCnt := strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`)
		for _, row := range baseRows {
			if filterWhere == "" || evalWhereExpr(row, filterWhere) {
				cnt += rowDocCountWeightR62Mem(row, useDocCnt)
			}
		}
		return []AggRow{{AggName: aggName, BucketKey: bKey, DocCount: cnt, Value: float64(cnt)}}
	}

	if m := reAggMissing.FindStringSubmatch(branch); m != nil {
		aggName, extraWhere, existsWhere := m[1], m[2], m[3]
		var cnt int64
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			if !evalWhereExpr(row, existsWhere) {
				cnt++
			}
		}
		return []AggRow{{AggName: aggName, BucketKey: "_missing", DocCount: cnt, Value: float64(cnt)}}
	}

	if m := reAggCardScalar.FindStringSubmatch(branch); m != nil {
		aggName, colExpr, extraWhere := m[1], m[2], m[3]
		seen := make(map[string]bool)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			if val := resolveColumnValue(row, colExpr); val != nil {
				seen[fmt.Sprintf("%v", val)] = true
			}
		}
		cnt := int64(len(seen))
		return []AggRow{{AggName: aggName, BucketKey: "_metric", DocCount: cnt, Value: float64(cnt)}}
	}

	if m := reAggValueCountScalar.FindStringSubmatch(branch); m != nil {
		aggName, colExpr, extraWhere := m[1], m[2], m[3]
		var cnt int64
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			if val := resolveColumnValue(row, colExpr); val != nil {
				cnt++
			}
		}
		return []AggRow{{AggName: aggName, BucketKey: "_metric", DocCount: cnt, Value: float64(cnt)}}
	}

	if m := reAggMetric.FindStringSubmatch(branch); m != nil {
		aggName, bKey, fn, colExpr, extraWhere := m[1], m[2], m[3], m[4], m[5]
		var nums []float64
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			if val := resolveColumnValue(row, colExpr); val != nil {
				for _, elem := range asSliceOrSingle(val) {
					if f, ok := toFloat(elem); ok {
						nums = append(nums, f)
					}
				}
			}
		}
		w := int64(len(nums))
		if len(nums) == 0 && (fn == "AVG" || fn == "MIN" || fn == "MAX" || fn == "STDDEV_POP" || (hasHavingCountGtZero && bKey == "_avg_weight")) {
			if bKey == "_metric" || (hasHavingCountGtZero && bKey == "_avg_weight") {
				return nil
			}
			w = -1
		}
		var res float64
		if len(nums) > 0 {
			switch fn {
			case "SUM":
				for _, v := range nums {
					res += v
				}
			case "AVG":
				for _, v := range nums {
					res += v
				}
				res /= float64(len(nums))
			case "MIN":
				res = nums[0]
				for _, v := range nums[1:] {
					if v < res {
						res = v
					}
				}
			case "MAX":
				res = nums[0]
				for _, v := range nums[1:] {
					if v > res {
						res = v
					}
				}
			case "COUNT":
				res = float64(len(nums))
			case "STDDEV_POP":
				res = computePopStdDev(nums)
			}
		}
		return []AggRow{{AggName: aggName, BucketKey: bKey, DocCount: int64(res), Value: res, Weight: w}}
	}

	if m := reAggSubPercentile.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, colExpr, qStr, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6]
		q, _ := strconv.ParseFloat(qStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		byBucket := make(map[string][]float64)
		var bucketOrder []string
		for _, row := range expanded {
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				if _, exists := byBucket[bKey]; !exists {
					bucketOrder = append(bucketOrder, bKey)
				}
				if val := resolveColumnValue(row, colExpr); val != nil {
					for _, elem := range asSliceOrSingle(val) {
						if f, ok := toFloat(elem); ok {
							byBucket[bKey] = append(byBucket[bKey], f)
						}
					}
				}
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			nums := byBucket[bKey]
			if len(nums) == 0 && hasHavingCountGtZero {
				continue
			}
			sort.Float64s(nums)
			var res float64
			var w int64 = -1
			if len(nums) > 0 {
				w = int64(len(nums))
				pos := q * float64(len(nums)-1)
				lower := int(math.Floor(pos))
				upper := int(math.Ceil(pos))
				if lower == upper || upper >= len(nums) {
					res = nums[lower]
				} else {
					weight := pos - float64(lower)
					res = nums[lower]*(1-weight) + nums[upper]*weight
				}
			}
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    w,
			})
		}
		return out
	}

	if m := reAggSubPercentileRank.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, colExpr, threshStr, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6]
		thresh, _ := strconv.ParseFloat(threshStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		type rankAcc struct {
			total   int64
			leCount int64
		}
		byBucket := make(map[string]*rankAcc)
		var bucketOrder []string
		for _, row := range expanded {
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				acc, exists := byBucket[bKey]
				if !exists {
					acc = &rankAcc{}
					byBucket[bKey] = acc
					bucketOrder = append(bucketOrder, bKey)
				}
				if val := resolveColumnValue(row, colExpr); val != nil {
					for _, elem := range asSliceOrSingle(val) {
						if f, ok := toFloat(elem); ok {
							acc.total++
							if f <= thresh {
								acc.leCount++
							}
						}
					}
				}
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			acc := byBucket[bKey]
			if acc.total == 0 && hasHavingCountGtZero {
				continue
			}
			var res float64
			var w int64 = -1
			if acc.total > 0 {
				w = acc.total
				res = float64(acc.leCount) * 100.0 / float64(acc.total)
			}
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    w,
			})
		}
		return out
	}

	if m := reAggPercentile.FindStringSubmatch(branch); m != nil {
		aggName, pctKey, colExpr, qStr, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6]
		q, _ := strconv.ParseFloat(qStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
		var nums []float64
		for _, row := range expanded {
			if val := resolveColumnValue(row, colExpr); val != nil {
				for _, elem := range asSliceOrSingle(val) {
					if f, ok := toFloat(elem); ok {
						nums = append(nums, f)
					}
				}
			}
		}
		sort.Float64s(nums)
		if len(nums) == 0 && hasHavingCountGtZero {
			return nil
		}
		var res float64
		var w int64 = -1
		if len(nums) > 0 {
			w = int64(len(nums))
			pos := q * float64(len(nums)-1)
			lower := int(math.Floor(pos))
			upper := int(math.Ceil(pos))
			if lower == upper || upper >= len(nums) {
				res = nums[lower]
			} else {
				weight := pos - float64(lower)
				res = nums[lower]*(1-weight) + nums[upper]*weight
			}
		}
		return []AggRow{{AggName: aggName, BucketKey: pctKey, DocCount: int64(res), Value: res, Weight: w}}
	}

	if m := reAggPercentileRank.FindStringSubmatch(branch); m != nil {
		aggName, valKey, colExpr, threshStr, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6]
		thresh, _ := strconv.ParseFloat(threshStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
		var total, leCount int64
		for _, row := range expanded {
			if val := resolveColumnValue(row, colExpr); val != nil {
				for _, elem := range asSliceOrSingle(val) {
					if f, ok := toFloat(elem); ok {
						total++
						if f <= thresh {
							leCount++
						}
					}
				}
			}
		}
		var res float64
		var w int64 = -1
		if total > 0 {
			w = total
			res = float64(leCount) * 100.0 / float64(total)
		}
		return []AggRow{{AggName: aggName, BucketKey: valKey, DocCount: int64(res), Value: res, Weight: w}}
	}

	if m := reAggDateHist.FindStringSubmatch(branch); m != nil {
		aggName := m[1]
		colExpr := m[4]
		var tzShiftMs int64
		if m[2] != "" {
			colExpr = m[2]
			tzShiftMs, _ = strconv.ParseInt(m[3], 10, 64)
		}
		intervalStr, fromClause, extraWhere := m[5], m[6], m[7]
		if extraWhere == "" {
			extraWhere = m[8]
		}
		intervalMs, _ := strconv.ParseInt(intervalStr, 10, 64)
		if intervalMs <= 0 {
			intervalMs = 86400000
		}
		expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
		counts := make(map[int64]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		for _, row := range expanded {
			if val := resolveColumnValue(row, colExpr); val != nil {
				seenRowBucket := make(map[int64]bool)
				for _, elem := range asSliceOrSingle(val) {
					if ts, ok := toInt64(elem); ok {
						b := int64(math.Floor(float64(ts+tzShiftMs)/float64(intervalMs)))*intervalMs - tzShiftMs
						if seenRowBucket[b] {
							continue
						}
						seenRowBucket[b] = true
						if isDistinctDoc {
							dk := fmt.Sprintf("%v\x00%d", row["_id"], b)
							if seenDocBucket[dk] {
								continue
							}
							seenDocBucket[dk] = true
						}
						counts[b]++
					}
				}
			}
		}
		keys := make([]int64, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		rows := make([]AggRow, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: strconv.FormatInt(k, 10),
				DocCount:  counts[k],
				Value:     float64(counts[k]),
			})
		}
		return filterHaving(rows)
	}

	if m := reAggDateHistGeneric.FindStringSubmatch(branch); m != nil {
		aggName, bucketKeyExpr, fromClause, whereClause := m[1], m[2], m[3], m[4]
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		counts := make(map[int64]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		explodes := parseLateralViewExplodes(fromClause)
		shareOffMemo := len(explodes) == 1 && explodes[0].aliasName == "_off"
		var baseMemos map[any]*memExprEvalMemoR85
		if shareOffMemo {
			baseMemos = make(map[any]*memExprEvalMemoR85, len(baseRows))
		}
		for _, row := range expanded {
			var rowMemo *memExprEvalMemoR85
			if shareOffMemo {
				if id := row["_id"]; id != nil && id != "" {
					bm := baseMemos[id]
					if bm == nil {
						bm = newMemExprEvalMemoR85()
						baseMemos[id] = bm
					}
					rowMemo = bm.newChildMemoR85([]string{"_off"})
				} else {
					rowMemo = newMemExprEvalMemoR85()
				}
			} else {
				rowMemo = newMemExprEvalMemoR85()
			}
			seenRowBucket := make(map[int64]bool)
			for _, bStr := range evalBucketKeyExprsMemoR85(row, bucketKeyExpr, rowMemo) {
				if bStr == "" {
					continue
				}
				b, err := strconv.ParseInt(bStr, 10, 64)
				if err != nil {
					continue
				}
				if seenRowBucket[b] {
					continue
				}
				seenRowBucket[b] = true
				if isDistinctDoc {
					dk := fmt.Sprintf("%v\x00%d", row["_id"], b)
					if seenDocBucket[dk] {
						continue
					}
					seenDocBucket[dk] = true
				}
				counts[b]++
			}
		}
		keys := make([]int64, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		rows := make([]AggRow, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: strconv.FormatInt(k, 10),
				DocCount:  counts[k],
				Value:     float64(counts[k]),
			})
		}
		return filterHaving(rows)
	}

	if m := reAggHist.FindStringSubmatch(branch); m != nil {
		aggName, colExpr, offsetStr, intervalStr, sumExpr, fromClause, extraWhere := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
		if extraWhere == "" {
			extraWhere = m[8]
		}
		if strings.Contains(branch, "AS LARGEINT)") {
			if offBI, okO := parseMemBigIntR65(offsetStr); okO {
				if intBI, okI := parseMemBigIntR65(intervalStr); okI && intBI.Sign() > 0 {
					rawColExpr := unwrapMemDoubleCastExprR65(colExpr)
					expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
					counts := make(map[string]int64)
					keyOrder := make(map[string]*big.Int)
					seenDocBucket := make(map[string]bool)
					isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
					for _, row := range expanded {
						if val := resolveColumnValue(row, rawColExpr); val != nil {
							seenRowBucket := make(map[string]bool)
							for _, elem := range asSliceOrSingle(val) {
								if elemBI, okE := parseMemBigIntValueR65(elem); okE {
									bkBI := floorBucketBigIntR65(elemBI, offBI, intBI)
									bStr := bkBI.String()
									if seenRowBucket[bStr] {
										continue
									}
									seenRowBucket[bStr] = true
									if isDistinctDoc {
										dk := fmt.Sprintf("%v\x00%s", row["_id"], bStr)
										if seenDocBucket[dk] {
											continue
										}
										seenDocBucket[dk] = true
									}
									keyOrder[bStr] = bkBI
									counts[bStr]++
								}
							}
						}
					}
					keys := make([]string, 0, len(counts))
					for k := range counts {
						keys = append(keys, k)
					}
					sort.Slice(keys, func(i, j int) bool {
						return keyOrder[keys[i]].Cmp(keyOrder[keys[j]]) < 0
					})
					rows := make([]AggRow, 0, len(keys))
					for _, k := range keys {
						rows = append(rows, AggRow{
							AggName:   aggName,
							BucketKey: k,
							DocCount:  counts[k],
							Value:     float64(counts[k]),
						})
					}
					return filterHaving(rows)
				}
			}
		}
		offset, _ := strconv.ParseFloat(offsetStr, 64)
		interval, _ := strconv.ParseFloat(intervalStr, 64)
		if interval <= 0 {
			interval = 1.0
		}
		expanded := expandFromClauseRows(baseRows, fromClause, extraWhere)
		counts := make(map[float64]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		for _, row := range expanded {
			if sumExpr != "" {
				if val := resolveColumnValue(row, colExpr); val != nil {
					if f, ok := toFloat(val); ok {
						if wf, okW := toFloat(resolveColumnValue(row, sumExpr)); okW {
							rawB := math.Floor((f-offset)/interval+1e-9)*interval + offset
							b := rawB
							if math.Abs(rawB) < 1e6 {
								b = math.Round(rawB*1e12) / 1e12
							}
							counts[b] += int64(math.Round(wf))
						}
					}
				}
				continue
			}
			if val := resolveColumnValue(row, colExpr); val != nil {
				seenRowBucket := make(map[float64]bool)
				for _, elem := range asSliceOrSingle(val) {
					if f, ok := toFloat(elem); ok {
						rawB := math.Floor((f-offset)/interval+1e-9)*interval + offset
						b := rawB
						if math.Abs(rawB) < 1e6 {
							b = math.Round(rawB*1e12) / 1e12
						}
						if seenRowBucket[b] {
							continue
						}
						seenRowBucket[b] = true
						if isDistinctDoc {
							dk := fmt.Sprintf("%v\x00%g", row["_id"], b)
							if seenDocBucket[dk] {
								continue
							}
							seenDocBucket[dk] = true
						}
						counts[b]++
					}
				}
			}
		}
		keys := make([]float64, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Float64s(keys)
		rows := make([]AggRow, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: strconv.FormatFloat(k, 'f', -1, 64),
				DocCount:  counts[k],
				Value:     float64(counts[k]),
			})
		}
		return filterHaving(rows)
	}

	if m := reAggTopHits.FindStringSubmatch(branch); m != nil {
		aggName, extraWhere, orderByClause, limitStr := m[1], m[2], m[3], m[4]
		limit, _ := strconv.Atoi(limitStr)
		var rows []map[string]any
		for _, r := range baseRows {
			if extraWhere != "" && !evalWhereExpr(r, extraWhere) {
				continue
			}
			rows = append(rows, r)
		}
		sortRowsByOrderClause(rows, orderByClause)
		if limit <= 0 {
			rows = nil
		} else if len(rows) > limit {
			rows = rows[:limit]
		}
		var out []AggRow
		for i, r := range rows {
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: fmt.Sprintf("%v", r["_id"]),
				DocCount:  int64(i + 1),
				Value:     float64(i + 1),
			})
		}
		return out
	}

	if m := reAggSubTopHits.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, orderByClause, fromClause, whereClause, limitStr := m[1], m[2], m[3], m[4], m[5], m[6]
		limit, _ := strconv.Atoi(limitStr)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		byBucket := make(map[string][]map[string]any)
		seenBucketDoc := make(map[string]bool)
		var bucketOrder []string
		for _, row := range expanded {
			rowID := fmt.Sprintf("%v", row["_id"])
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				dk := bKey + "\x00" + rowID
				if seenBucketDoc[dk] {
					continue
				}
				seenBucketDoc[dk] = true
				if _, exists := byBucket[bKey]; !exists {
					bucketOrder = append(bucketOrder, bKey)
				}
				byBucket[bKey] = append(byBucket[bKey], row)
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			rows := byBucket[bKey]
			sortRowsByOrderClause(rows, orderByClause)
			if limit <= 0 {
				rows = nil
			} else if len(rows) > limit {
				rows = rows[:limit]
			}
			for i, r := range rows {
				out = append(out, AggRow{
					AggName:   aggName,
					BucketKey: bKey + "\x1f" + fmt.Sprintf("%v", r["_id"]),
					DocCount:  int64(i + 1),
					Value:     float64(i + 1),
				})
			}
		}
		return out
	}

	if m := reAggSubTerms.FindStringSubmatch(branch); m != nil {
		aggName, bucketKeyExpr, fromClause, whereClause, dir := m[1], m[2], m[3], m[4], m[5]
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		counts := make(map[string]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		distinctExpr := extractDistinctCountExprR98(branch)
		useDocCnt := distinctExpr == "" && (strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`))
		for _, row := range expanded {
			w := rowDocCountWeightR62Mem(row, useDocCnt)
			for _, bKey := range evalBucketKeyExprs(row, bucketKeyExpr) {
				if bKey != "" {
					if distinctExpr != "" {
						var dv any
						if isDistinctDoc && distinctExpr == "`_id`" {
							dv = row["_id"]
						} else {
							dv = resolveColumnValue(row, distinctExpr)
						}
						dk := fmt.Sprintf("%v\x00%s", dv, bKey)
						if seenDocBucket[dk] {
							continue
						}
						seenDocBucket[dk] = true
					}
					counts[bKey] += w
				}
			}
		}
		if dir == "ASC" {
			return ascFilteredBuckets(aggName, counts, 0)
		}
		return topFilteredBuckets(aggName, counts, 0)
	}

	if m := reAggComposite.FindStringSubmatch(branch); m != nil && (!strings.HasPrefix(strings.TrimSpace(m[2]), "CONCAT(") || !strings.Contains(strings.ToUpper(m[5]), "`_DOC_COUNT`")) {
		aggName, bucketKeyExpr, fromClause, whereClause, orderClause, limitStr := m[1], m[2], m[3], m[4], m[5], m[6]
		isSubComposite := strings.HasPrefix(strings.TrimSpace(bucketKeyExpr), "CONCAT(")
		limit, _ := strconv.Atoi(limitStr)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		counts := make(map[string]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		distinctExpr := extractDistinctCountExprR98(branch)
		useDocCnt := distinctExpr == "" && (strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`))
		for _, row := range expanded {
			w := rowDocCountWeightR62Mem(row, useDocCnt)
			for _, bKey := range evalBucketKeyExprs(row, bucketKeyExpr) {
				if bKey != "" {
					if distinctExpr != "" {
						var dv any
						if isDistinctDoc && distinctExpr == "`_id`" {
							dv = row["_id"]
						} else {
							dv = resolveColumnValue(row, distinctExpr)
						}
						dk := fmt.Sprintf("%v\x00%s", dv, bKey)
						if seenDocBucket[dk] {
							continue
						}
						seenDocBucket[dk] = true
					}
					counts[bKey] += w
				}
			}
		}
		out := make([]AggRow, 0, len(counts))
		for k, cnt := range counts {
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: k,
				DocCount:  cnt,
				Value:     float64(cnt),
			})
		}
		sortMemCompositeBucketsWithPrefixR87(out, orderClause, isSubComposite)
		out = filterHaving(out)
		if limit > 0 && len(out) > limit {
			out = out[:limit]
		}
		return out
	}

	if m := reAggGenericGroupedBuckets.FindStringSubmatch(branch); m != nil {
		aggName, bucketKeyExpr, fromClause, whereClause, dir, limitStr := m[1], m[2], m[3], m[4], m[5], m[6]
		limit, _ := strconv.Atoi(limitStr)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		counts := make(map[string]int64)
		seenDocBucket := make(map[string]bool)
		isDistinctDoc := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
		distinctExpr := extractDistinctCountExprR98(branch)
		useDocCnt := distinctExpr == "" && (strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`))
		for _, row := range expanded {
			w := rowDocCountWeightR62Mem(row, useDocCnt)
			for _, bKey := range evalBucketKeyExprs(row, bucketKeyExpr) {
				if bKey != "" {
					if distinctExpr != "" {
						var dv any
						if isDistinctDoc && distinctExpr == "`_id`" {
							dv = row["_id"]
						} else {
							dv = resolveColumnValue(row, distinctExpr)
						}
						dk := fmt.Sprintf("%v\x00%s", dv, bKey)
						if seenDocBucket[dk] {
							continue
						}
						seenDocBucket[dk] = true
					}
					counts[bKey] += w
				}
			}
		}
		if dir == "ASC" {
			return ascFilteredBuckets(aggName, counts, limit)
		}
		return topFilteredBuckets(aggName, counts, limit)
	}

	if m := reAggSubWeightedAvg.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, valExpr, cntExpr, _, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		type wAcc struct {
			wSum float64
			wTot float64
		}
		byBucket := make(map[string]*wAcc)
		var bucketOrder []string
		for _, row := range expanded {
			v, okV := toFloat(resolveColumnValue(row, valExpr))
			w, okW := toFloat(resolveColumnValue(row, cntExpr))
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				acc, exists := byBucket[bKey]
				if !exists {
					acc = &wAcc{}
					byBucket[bKey] = acc
					bucketOrder = append(bucketOrder, bKey)
				}
				if okV && okW && w > 0 {
					acc.wSum += v * w
					acc.wTot += w
				}
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			acc := byBucket[bKey]
			if acc.wTot <= 0 {
				continue
			}
			res := acc.wSum / acc.wTot
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    int64(acc.wTot),
			})
		}
		return out
	}

	if m := reAggSubExactHistPercentile.FindStringSubmatch(branch); m != nil {
		aggName, qStr, parentBucketExpr, valExpr, cntExpr, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
		q, _ := strconv.ParseFloat(qStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		type wpAcc struct {
			pairs  []memWeightedVal
			totalW float64
		}
		byBucket := make(map[string]*wpAcc)
		var bucketOrder []string
		for _, row := range expanded {
			v, okV := toFloat(resolveColumnValue(row, valExpr))
			w, okW := toFloat(resolveColumnValue(row, cntExpr))
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				acc, exists := byBucket[bKey]
				if !exists {
					acc = &wpAcc{}
					byBucket[bKey] = acc
					bucketOrder = append(bucketOrder, bKey)
				}
				if okV && okW && w > 0 {
					acc.pairs = append(acc.pairs, memWeightedVal{v: v, w: w})
					acc.totalW += w
				}
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			acc := byBucket[bKey]
			if acc.totalW <= 0 {
				continue
			}
			sort.Slice(acc.pairs, func(i, j int) bool { return acc.pairs[i].v < acc.pairs[j].v })
			res := computeWeightedQuantile(acc.pairs, acc.totalW, q)
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    int64(acc.totalW),
			})
		}
		return out
	}

	if m := reAggSubPercentileWeighted.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, rawArgs, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5]
		args := splitTopLevelArgs(rawArgs)
		if len(args) == 3 {
			valExpr, cntExpr, qStr := strings.TrimSpace(args[0]), strings.TrimSpace(args[1]), strings.TrimSpace(args[2])
			q, _ := strconv.ParseFloat(qStr, 64)
			expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
			type wpAcc struct {
				pairs  []memWeightedVal
				totalW float64
			}
			byBucket := make(map[string]*wpAcc)
			var bucketOrder []string
			for _, row := range expanded {
				v, okV := toFloat(resolveColumnValue(row, valExpr))
				w, okW := toFloat(resolveColumnValue(row, cntExpr))
				for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
					if bKey == "" {
						continue
					}
					acc, exists := byBucket[bKey]
					if !exists {
						acc = &wpAcc{}
						byBucket[bKey] = acc
						bucketOrder = append(bucketOrder, bKey)
					}
					if okV && okW && w > 0 {
						acc.pairs = append(acc.pairs, memWeightedVal{v: v, w: w})
						acc.totalW += w
					}
				}
			}
			sort.Strings(bucketOrder)
			var out []AggRow
			for _, bKey := range bucketOrder {
				acc := byBucket[bKey]
				if acc.totalW <= 0 {
					continue
				}
				sort.Slice(acc.pairs, func(i, j int) bool { return acc.pairs[i].v < acc.pairs[j].v })
				res := computeWeightedQuantile(acc.pairs, acc.totalW, q)
				out = append(out, AggRow{
					AggName:   aggName,
					BucketKey: bKey,
					DocCount:  int64(res),
					Value:     res,
					Weight:    int64(acc.totalW),
				})
			}
			return out
		}
	}

	if m := reAggSubPercentileRankWgt.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, valExpr, threshStr, cntExpr, _, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8]
		thresh, _ := strconv.ParseFloat(threshStr, 64)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		type wrAcc struct {
			leW  float64
			totW float64
		}
		byBucket := make(map[string]*wrAcc)
		var bucketOrder []string
		for _, row := range expanded {
			v, okV := toFloat(resolveColumnValue(row, valExpr))
			w, okW := toFloat(resolveColumnValue(row, cntExpr))
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				acc, exists := byBucket[bKey]
				if !exists {
					acc = &wrAcc{}
					byBucket[bKey] = acc
					bucketOrder = append(bucketOrder, bKey)
				}
				if okV && okW && w > 0 {
					acc.totW += w
					if v <= thresh {
						acc.leW += w
					}
				}
			}
		}
		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			acc := byBucket[bKey]
			if acc.totW <= 0 {
				continue
			}
			res := 100.0 * acc.leW / acc.totW
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    int64(acc.totW),
			})
		}
		return out
	}

	if m := reAggSubMetric.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr := m[1], m[2]
		fn := m[3]
		colExpr := m[4]
		isDistinct := m[6] != ""
		if fn == "" {
			fn = m[5]
			colExpr = m[7]
		}
		fromClause, whereClause := m[8], m[9]
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)

		type bucketAcc struct {
			nums []float64
			cnt  int64
			seen map[string]bool
		}
		byBucket := make(map[string]*bucketAcc)
		var bucketOrder []string

		for _, row := range expanded {
			for _, bKey := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bKey == "" {
					continue
				}
				acc, exists := byBucket[bKey]
				if !exists {
					acc = &bucketAcc{seen: make(map[string]bool)}
					byBucket[bKey] = acc
					bucketOrder = append(bucketOrder, bKey)
				}
				var val any
				if strings.TrimSpace(colExpr) == "*" {
					val = int64(1)
				} else {
					val = resolveColumnValue(row, colExpr)
				}
				if val == nil {
					continue
				}
				for _, elem := range asSliceOrSingle(val) {
					if elem == nil {
						continue
					}
					acc.cnt++
					acc.seen[fmt.Sprintf("%v", elem)] = true
					if f, ok := toFloat(elem); ok {
						acc.nums = append(acc.nums, f)
					}
				}
			}
		}

		sort.Strings(bucketOrder)
		var out []AggRow
		for _, bKey := range bucketOrder {
			acc := byBucket[bKey]
			hasCount := len(acc.nums) > 0 || (fn == "COUNT" && acc.cnt > 0)
			if (len(acc.nums) == 0 && (fn == "AVG" || fn == "MIN" || fn == "MAX" || fn == "STDDEV_POP")) || (!hasCount && hasHavingCountGtZero) {
				continue
			}
			var res float64
			switch fn {
			case "COUNT":
				if isDistinct {
					res = float64(len(acc.seen))
				} else {
					res = float64(acc.cnt)
				}
			case "SUM":
				for _, v := range acc.nums {
					res += v
				}
			case "AVG":
				if len(acc.nums) > 0 {
					for _, v := range acc.nums {
						res += v
					}
					res /= float64(len(acc.nums))
				}
			case "MIN":
				if len(acc.nums) > 0 {
					res = acc.nums[0]
					for _, v := range acc.nums[1:] {
						if v < res {
							res = v
						}
					}
				}
			case "MAX":
				if len(acc.nums) > 0 {
					res = acc.nums[0]
					for _, v := range acc.nums[1:] {
						if v > res {
							res = v
						}
					}
				}
			case "STDDEV_POP":
				res = computePopStdDev(acc.nums)
			}
			weightVal := int64(len(acc.nums))
			if fn == "COUNT" && weightVal == 0 {
				weightVal = acc.cnt
			}
			out = append(out, AggRow{
				AggName:   aggName,
				BucketKey: bKey,
				DocCount:  int64(res),
				Value:     res,
				Weight:    weightVal,
			})
		}
		return out
	}

	if m := reAggRangeHistR65.FindStringSubmatch(branch); m != nil {
		aggName, bkey, fromClause, rangeWhere := m[1], m[2], m[3], m[4]
		if bkey != "_filter" && bkey != "_missing" && bkey != "_metric" && bkey != "_count" &&
			bkey != "_global" && bkey != "_reverse_nested" && bkey != "_sampler" &&
			bkey != "_children" && bkey != "_parent" {
			expanded := expandFromClauseRows(baseRows, fromClause, rangeWhere)
			var totalCnt float64
			for _, r := range expanded {
				helemStr := fmt.Sprintf("%v", r["_helem"])
				parts := strings.Split(helemStr, ",")
				if len(parts) >= 2 {
					if cntF, okC := toFloat(strings.TrimSpace(parts[1])); okC {
						totalCnt += cntF
					}
				}
			}
			cntInt := int64(math.Round(totalCnt))
			return []AggRow{{AggName: aggName, BucketKey: bkey, DocCount: cntInt, Value: totalCnt}}
		}
	}

	if m := reAggRange.FindStringSubmatch(branch); m != nil {
		aggName, bkey, fromClause, rangeWhere := m[1], m[2], m[3], m[4]
		if bkey != "_filter" && bkey != "_missing" && bkey != "_metric" && bkey != "_count" &&
			bkey != "_global" && bkey != "_reverse_nested" && bkey != "_sampler" &&
			bkey != "_children" && bkey != "_parent" {
			expanded := expandFromClauseRows(baseRows, fromClause, rangeWhere)
			useDocCnt := strings.Contains(branch, "$._doc_count") || strings.Contains(branch, `$."_doc_count"`)
			dedupID := strings.Contains(branch, "COUNT(DISTINCT `_id`)")
			var seenIDs map[string]bool
			if dedupID {
				seenIDs = make(map[string]bool, len(expanded))
			}
			var cnt int64
			for _, r := range expanded {
				if dedupID {
					idStr := fmt.Sprintf("%v", r["_id"])
					if seenIDs[idStr] {
						continue
					}
					seenIDs[idStr] = true
				}
				cnt += rowDocCountWeightR62Mem(r, useDocCnt)
			}
			return []AggRow{{AggName: aggName, BucketKey: bkey, DocCount: cnt, Value: float64(cnt)}}
		}
	}

	return nil
}

func (m *MemoryBackend) tablesSnapshotR66(table string) map[string]map[string]any {
	if m == nil || table == "" {
		return nil
	}
	m.mu.RLock()
	tbl := m.tables[table]
	out := make(map[string]map[string]any, len(tbl))
	for k, v := range tbl {
		out[k] = v
	}
	m.mu.RUnlock()
	return out
}

func compareTSIDRawBytesMem(a, b string) int {
	ba, errA := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(a), "="))
	bb, errB := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(b), "="))
	if errA == nil && errB == nil {
		return bytes.Compare(ba, bb)
	}
	return strings.Compare(a, b)
}

func sortRowsByOrderClause(rows []map[string]any, orderByClause string) {
	orderSpecs := splitTopLevelArgs(orderByClause)
	sort.SliceStable(rows, func(i, j int) bool {
		for _, spec := range orderSpecs {
			colExpr, desc, nullsFirst := parseOrderSpec(spec)
			if colExpr == "" {
				continue
			}
			var cmp int
			switch colExpr {
			case "`_id`":
				cmp = strings.Compare(fmt.Sprintf("%v", rows[i]["_id"]), fmt.Sprintf("%v", rows[j]["_id"]))
			case "`_score`":
				sa, _ := toFloat(rows[i]["_score"])
				sb, _ := toFloat(rows[j]["_score"])
				if sa < sb {
					cmp = -1
				} else if sa > sb {
					cmp = 1
				}
			case "`__tsid`":
				va := resolveColumnValue(rows[i], colExpr)
				vb := resolveColumnValue(rows[j], colExpr)
				if va == nil && vb == nil {
					continue
				}
				if va == nil {
					return nullsFirst
				}
				if vb == nil {
					return !nullsFirst
				}
				cmp = compareTSIDRawBytesMem(fmt.Sprintf("%v", va), fmt.Sprintf("%v", vb))
			default:
				va := resolveColumnValue(rows[i], colExpr)
				vb := resolveColumnValue(rows[j], colExpr)
				if va == nil && vb == nil {
					continue
				}
				if va == nil {
					return nullsFirst
				}
				if vb == nil {
					return !nullsFirst
				}
				cmp = compareAny(va, vb)
			}
			if cmp != 0 {
				if desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return false
	})
}

var (
	reCaseWhenExplodeCol = regexp.MustCompile("^CASE WHEN `([^`]+)` IS NULL.+END$")
	reDedupSelectInner   = regexp.MustCompile("^SELECT DISTINCT (?:`base_matched`\\.)?`_id` AS `_rn_id(?:_\\d+)?`, (.+?) AS `(_rn_bkey(?:_\\d+)?)`((?:,\\s*`[^`]+`)*) FROM (.+)$")
	reDedupJoinTail      = regexp.MustCompile("^\\s*`_rn_dedup(?:_\\d+)?` ON `base_matched`\\.`_id` = `_rn_dedup(?:_\\d+)?`\\.`_rn_id(?:_\\d+)?`(.*)$")
)

type parsedLateralExplode struct {
	innerExpr string
	aliasName string
}

func parseLateralViewExplodes(fromClause string) []parsedLateralExplode {
	const marker = "LATERAL VIEW EXPLODE("
	var out []parsedLateralExplode
	rest := fromClause
	for {
		idx := strings.Index(rest, marker)
		if idx < 0 {
			break
		}
		openIdx := idx + len("LATERAL VIEW EXPLODE")
		depth := 0
		inSingleQuote := false
		inBacktick := false
		closeIdx := -1
		for i := openIdx; i < len(rest); i++ {
			ch := rest[i]
			if ch == '\'' && !inBacktick {
				inSingleQuote = !inSingleQuote
				continue
			}
			if ch == '`' && !inSingleQuote {
				inBacktick = !inBacktick
				continue
			}
			if inSingleQuote || inBacktick {
				continue
			}
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 {
					closeIdx = i
					break
				}
			}
		}
		if closeIdx <= openIdx {
			break
		}
		innerExpr := strings.TrimSpace(rest[openIdx+1 : closeIdx])
		afterClose := rest[closeIdx+1:]
		asMarker := " AS `"
		asPos := strings.Index(afterClose, asMarker)
		if asPos < 0 {
			rest = afterClose
			continue
		}
		afterAs := afterClose[asPos+len(asMarker):]
		endTick := strings.IndexByte(afterAs, '`')
		if endTick < 0 {
			rest = afterClose
			continue
		}
		aliasName := afterAs[:endTick]
		out = append(out, parsedLateralExplode{innerExpr: innerExpr, aliasName: aliasName})
		rest = afterAs[endTick+1:]
	}
	return out
}

func findLeadingBaseMatchedInnerJoin(fromClause string) (trimmed, prefixLateral string, openIdx int, ok bool) {
	trimmed = strings.TrimSpace(fromClause)
	const basePfx = "`base_matched`"
	if !strings.HasPrefix(trimmed, basePfx) {
		return "", "", 0, false
	}
	const joinMarker = " INNER JOIN ("
	upper := strings.ToUpper(trimmed)
	depth := 0
	inSingle, inDouble, inBacktick := false, false, false
	for i := len(basePfx); i <= len(trimmed)-len(joinMarker); i++ {
		c := trimmed[i]
		if inSingle {
			if c == '\\' && i+1 < len(trimmed) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(trimmed) && trimmed[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(trimmed) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(trimmed) && trimmed[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && upper[i:i+len(joinMarker)] == joinMarker {
				prefixLateral = strings.TrimSpace(trimmed[len(basePfx):i])
				openIdx = i + len(joinMarker) - 1
				return trimmed, prefixLateral, openIdx, true
			}
		}
	}
	return "", "", 0, false
}

func combineJoinLateralTails(prefixLateral, afterJoinTail string) string {
	left := strings.TrimSpace(prefixLateral)
	right := strings.TrimSpace(afterJoinTail)
	if left == "" {
		return right
	}
	if right == "" {
		return " " + left
	}
	return " " + left + " " + right
}

func parseLeadingDedupJoinWithExtraR95(fromClause string) (innerBucketExpr, bkeyAlias string, extraCols []string, innerFrom, innerWhere, tailFrom string, ok bool) {
	trimmed, prefixLateral, openIdx, found := findLeadingBaseMatchedInnerJoin(fromClause)
	if !found {
		return "", "", nil, "", "", "", false
	}
	depth := 0
	inSingleQuote := false
	closeIdx := -1
	for i := openIdx; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch == '\'' {
			inSingleQuote = !inSingleQuote
			continue
		}
		if inSingleQuote {
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth == 0 {
				closeIdx = i
				break
			}
		}
	}
	if closeIdx <= openIdx {
		return "", "", nil, "", "", "", false
	}
	subquery := trimmed[openIdx+1 : closeIdx]
	afterParen := trimmed[closeIdx+1:]
	tm := reDedupJoinTail.FindStringSubmatch(afterParen)
	if tm == nil {
		return "", "", nil, "", "", "", false
	}
	tailFrom = combineJoinLateralTails(prefixLateral, tm[1])
	sm := reDedupSelectInner.FindStringSubmatch(subquery)
	if sm == nil {
		return "", "", nil, "", "", "", false
	}
	innerBucketExpr = sm[1]
	bkeyAlias = sm[2]
	if rawExtra := strings.TrimSpace(sm[3]); rawExtra != "" {
		for _, tok := range strings.Split(rawExtra, ",") {
			col := strings.Trim(strings.TrimSpace(tok), "`")
			if col != "" {
				extraCols = append(extraCols, col)
			}
		}
	}
	fromAndWhere := sm[4]
	// Find top-level " WHERE " in fromAndWhere
	wDepth := 0
	wQuote := false
	wherePos := -1
	for i := 0; i <= len(fromAndWhere)-7; i++ {
		ch := fromAndWhere[i]
		if ch == '\'' {
			wQuote = !wQuote
			continue
		}
		if wQuote {
			continue
		}
		switch ch {
		case '(':
			wDepth++
		case ')':
			if wDepth > 0 {
				wDepth--
			}
		default:
			if wDepth == 0 && fromAndWhere[i:i+7] == " WHERE " {
				wherePos = i
			}
		}
	}
	if wherePos < 0 {
		innerFrom = strings.TrimSpace(fromAndWhere)
		innerWhere = ""
	} else {
		innerFrom = strings.TrimSpace(fromAndWhere[:wherePos])
		innerWhere = strings.TrimSpace(fromAndWhere[wherePos+7:])
	}
	return innerBucketExpr, bkeyAlias, extraCols, innerFrom, innerWhere, tailFrom, true
}

func unwrapLeadingRnScopeDerivedTableR96(fromClause string) (innerFrom, tailFrom string, ok bool) {
	trimmed := strings.TrimSpace(fromClause)
	if !strings.HasPrefix(trimmed, "(") {
		return "", "", false
	}
	depth := 0
	inSingle, inDouble, inBacktick := false, false, false
	closeIdx := -1
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if inSingle {
			if c == '\\' && i+1 < len(trimmed) {
				i++
			} else if c == '\'' {
				if i+1 < len(trimmed) && trimmed[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(trimmed) {
				i++
			} else if c == '"' {
				if i+1 < len(trimmed) && trimmed[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closeIdx = i
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx <= 1 {
		return "", "", false
	}
	sub := strings.TrimSpace(trimmed[1:closeIdx])
	after := strings.TrimSpace(trimmed[closeIdx+1:])
	if !strings.HasPrefix(sub, "SELECT `base_matched`.*, ") {
		return "", "", false
	}
	if !strings.HasPrefix(after, "`_rn_scope_") {
		return "", "", false
	}
	endAlias := strings.IndexByte(after[1:], '`')
	if endAlias < 0 {
		return "", "", false
	}
	tailFrom = strings.TrimSpace(after[1+endAlias+1:])
	// Find top-level " FROM " inside sub.
	depth = 0
	inSingle, inDouble, inBacktick = false, false, false
	fromIdx := -1
	for i := 0; i <= len(sub)-6; i++ {
		c := sub[i]
		if inSingle {
			if c == '\\' && i+1 < len(sub) {
				i++
			} else if c == '\'' {
				if i+1 < len(sub) && sub[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(sub) {
				i++
			} else if c == '"' {
				if i+1 < len(sub) && sub[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && sub[i:i+6] == " FROM " {
				fromIdx = i
			}
		}
		if fromIdx >= 0 {
			break
		}
	}
	if fromIdx < 0 {
		return "", "", false
	}
	innerFrom = strings.TrimSpace(sub[fromIdx+6:])
	return innerFrom, tailFrom, true
}

func splitTopLevelInnerJoinR96(fromClause string) (lhs, rhs string, ok bool) {
	depth := 0
	inSingle, inDouble, inBacktick := false, false, false
	const tok = " INNER JOIN "
	for i := 0; i <= len(fromClause)-len(tok); i++ {
		c := fromClause[i]
		if inSingle {
			if c == '\\' && i+1 < len(fromClause) {
				i++
			} else if c == '\'' {
				if i+1 < len(fromClause) && fromClause[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(fromClause) {
				i++
			} else if c == '"' {
				if i+1 < len(fromClause) && fromClause[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && fromClause[i:i+len(tok)] == tok {
				return strings.TrimSpace(fromClause[:i]), strings.TrimSpace(fromClause[i+len(tok):]), true
			}
		}
	}
	return "", "", false
}

func expandFromClauseRows(baseRows []map[string]any, fromClause, whereClause string) []map[string]any {
	currRows := baseRows
	for {
		scopeInner, scopeTail, okScope := unwrapLeadingRnScopeDerivedTableR96(fromClause)
		if !okScope {
			break
		}
		lhsFrom, rhsJoin, okSplit := splitTopLevelInnerJoinR96(scopeInner)
		if !okSplit {
			currRows = expandFromClauseRows(currRows, scopeInner, "")
			fromClause = scopeTail
			continue
		}
		currRows = expandFromClauseRows(currRows, lhsFrom, "")
		fromClause = "`base_matched` INNER JOIN " + rhsJoin
		if scopeTail != "" {
			fromClause += " " + scopeTail
		}
		break
	}
	if innerBucketExpr, bkeyAlias, extraCols, innerFrom, innerWhere, tailFrom, ok := parseLeadingDedupJoinWithExtraR95(fromClause); ok {
		innerRows := expandFromClauseRows(baseRows, innerFrom, innerWhere)
		baseByID := make(map[string]map[string]any, len(baseRows))
		for _, r := range baseRows {
			baseByID[fmt.Sprintf("%v", r["_id"])] = r
		}
		seen := make(map[string]bool)
		var deduped []map[string]any
		for _, r := range innerRows {
			idStr := fmt.Sprintf("%v", r["_id"])
			bKey := evalBucketKeyExpr(r, innerBucketExpr)
			if bKey == "" {
				continue
			}
			pairKey := idStr + "\x00" + bKey
			for _, col := range extraCols {
				pairKey += "\x00" + fmt.Sprintf("%v", r[col])
			}
			if seen[pairKey] {
				continue
			}
			seen[pairKey] = true
			if orig, ok := baseByID[idStr]; ok {
				cp := make(map[string]any, len(orig)+2+len(extraCols))
				for k, v := range orig {
					cp[k] = v
				}
				for _, col := range extraCols {
					cp[col] = r[col]
				}
				cp[bkeyAlias] = bKey
				cp["_rn_bkey"] = bKey
				deduped = append(deduped, cp)
			}
		}
		currRows = deduped
		fromClause = tailFrom
	}
	if joinedRows, tailFrom, ok := expandRound62LeadingJoinR62Mem(baseRows, currRows, fromClause); ok {
		currRows = joinedRows
		fromClause = tailFrom
	}
	explodes := parseLateralViewExplodes(fromClause)
	if len(explodes) == 0 {
		var out []map[string]any
		for _, row := range currRows {
			if evalWhereExprMemoR85(row, whereClause, 0, newMemExprEvalMemoR85()) {
				out = append(out, row)
			}
		}
		return out
	}
	aliasNames := make([]string, 0, len(explodes))
	for _, exp := range explodes {
		if exp.aliasName != "" {
			aliasNames = append(aliasNames, exp.aliasName)
		}
	}
	var preExplode, postExplode []string
	for _, c := range splitTopLevelAndConjunctsR85(whereClause) {
		if exprRefsAnyAliasTokenR85(c, aliasNames) {
			postExplode = append(postExplode, c)
		} else {
			preExplode = append(preExplode, c)
		}
	}
	var out []map[string]any
	for _, baseRow := range currRows {
		baseMemo := newMemExprEvalMemoR85()
		keep := true
		for _, c := range preExplode {
			if !evalWhereExprMemoR85(baseRow, c, 0, baseMemo) {
				keep = false
				break
			}
		}
		if !keep {
			continue
		}
		docRows := []map[string]any{baseRow}
		for expIdx, exp := range explodes {
			isCaseNull := false
			explodeCol := ""
			if cm := reCaseWhenExplodeCol.FindStringSubmatch(exp.innerExpr); cm != nil {
				isCaseNull = true
				explodeCol = cm[1]
			} else if strings.Contains(exp.innerExpr, "CAST([NULL] AS ARRAY<") || strings.Contains(exp.innerExpr, "ARRAY(NULL)") {
				isCaseNull = true
			} else if strings.HasPrefix(exp.innerExpr, "`") && strings.HasSuffix(exp.innerExpr, "`") && strings.Count(exp.innerExpr, "`") == 2 {
				explodeCol = strings.Trim(exp.innerExpr, "`")
			}
			aliasName := exp.aliasName
			var nextRows []map[string]any
			for _, row := range docRows {
				var elems []string
				var rawVal any
				if explodeCol != "" {
					elems = toStringSlice(row[explodeCol])
				} else {
					evalMemo := baseMemo
					if expIdx > 0 {
						evalMemo = baseMemo.newChildMemoR85(aliasNames[:expIdx])
					}
					rawVal = resolveColumnValueMemoR85(row, exp.innerExpr, 0, evalMemo)
					elems = toStringSlice(rawVal)
				}
				if len(elems) == 0 && (isCaseNull || sliceContainsNilR98(rawVal)) {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp[aliasName] = nil
					nextRows = append(nextRows, cp)
					continue
				}
				for _, elem := range elems {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp[aliasName] = elem
					nextRows = append(nextRows, cp)
				}
			}
			docRows = nextRows
		}
		if len(postExplode) == 0 {
			out = append(out, docRows...)
			continue
		}
		for _, row := range docRows {
			childMemo := baseMemo.newChildMemoR85(aliasNames)
			match := true
			for _, c := range postExplode {
				if !evalWhereExprMemoR85(row, c, 0, childMemo) {
					match = false
					break
				}
			}
			if match {
				out = append(out, row)
			}
		}
	}
	return out
}

func splitTopLevelAndConjunctsR85(expr string) []string {
	expr = trimOuterParens(strings.TrimSpace(expr))
	if expr == "" {
		return nil
	}
	parts := splitTopLevelLogicalOp(expr, " AND ")
	if len(parts) <= 1 {
		return []string{expr}
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, splitTopLevelAndConjunctsR85(p)...)
	}
	return out
}

func exprRefsAnyAliasTokenR85(expr string, aliases []string) bool {
	for _, a := range aliases {
		if a == "" {
			continue
		}
		if strings.Contains(expr, "`"+a+"`") || strings.Contains(expr, a) {
			return true
		}
	}
	return false
}

var (
	reBucketDateHist = regexp.MustCompile(`^CAST\((?:TRY_)?CAST\(FLOOR\((?:\((.+?) \+ (-?\d+)\)|(.+?)) / (\d+)\) \* \d+(?: - -?\d+)? AS BIGINT\) AS STRING\)$`)
	reBucketHist     = regexp.MustCompile(`^CAST\((?:\()?` + `(?:(?:TRY_)?CAST\()?FLOOR\(\((.+?) - ([^)]+)\) / ([^)]+)\)(?: AS LARGEINT\))?` + ` \* [^)]+ \+ [^)]+(?:\))? AS STRING\)$`)
)

func unwrapMemDoubleCastExprR65(expr string) string {
	s := strings.TrimSpace(expr)
	for {
		if strings.HasPrefix(s, "CAST(") && strings.HasSuffix(s, " AS DOUBLE)") {
			s = strings.TrimSpace(s[len("CAST(") : len(s)-len(" AS DOUBLE)")])
			continue
		}
		if strings.HasPrefix(s, "TRY_CAST(") && strings.HasSuffix(s, " AS DOUBLE)") {
			s = strings.TrimSpace(s[len("TRY_CAST(") : len(s)-len(" AS DOUBLE)")])
			continue
		}
		break
	}
	return s
}

func parseMemBigIntR65(raw string) (*big.Int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	if dot := strings.IndexByte(s, '.'); dot >= 0 && !strings.ContainsAny(s, "eE") {
		frac := strings.TrimRight(s[dot+1:], "0")
		if frac == "" {
			s = s[:dot]
		}
	}
	if bi, ok := new(big.Int).SetString(s, 10); ok {
		return bi, true
	}
	f, _, err := big.ParseFloat(s, 10, 256, big.ToZero)
	if err != nil || f == nil {
		return nil, false
	}
	bi, acc := f.Int(nil)
	return bi, acc == big.Exact
}

func parseMemBigIntValueR65(v any) (*big.Int, bool) {
	switch tv := v.(type) {
	case uint64:
		return new(big.Int).SetUint64(tv), true
	case int64:
		return big.NewInt(tv), true
	case int:
		return big.NewInt(int64(tv)), true
	case json.Number:
		return parseMemBigIntR65(tv.String())
	case string:
		return parseMemBigIntR65(tv)
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, false
		}
		f := new(big.Float).SetFloat64(tv)
		bi, _ := f.Int(nil)
		return bi, true
	default:
		return parseMemBigIntR65(fmt.Sprintf("%v", v))
	}
}

func floorBucketBigIntR65(val, offset, interval *big.Int) *big.Int {
	diff := new(big.Int).Sub(val, offset)
	q, r := new(big.Int).QuoRem(diff, interval, new(big.Int))
	if r.Sign() < 0 {
		q.Sub(q, big.NewInt(1))
	}
	prod := new(big.Int).Mul(q, interval)
	return prod.Add(prod, offset)
}

func unescapeCONCATWSSeparator(rawLit string) string {
	sep := unquoteSQLLiteral(strings.TrimSpace(rawLit))
	if sep == `\x1f` {
		return "\x1f"
	}
	return sep
}

func evalBucketKeyExprs(row map[string]any, expr string) []string {
	return evalBucketKeyExprsMemoR85(row, expr, newMemExprEvalMemoR85())
}

func evalBucketKeyExprsMemoR85(row map[string]any, expr string, rowMemo *memExprEvalMemoR85) []string {
	if rowMemo == nil {
		rowMemo = newMemExprEvalMemoR85()
	}
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "CONCAT_WS(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("CONCAT_WS(") : len(expr)-1]
		allArgs := splitTopLevelArgs(inner)
		if len(allArgs) >= 2 {
			sep := unescapeCONCATWSSeparator(allArgs[0])
			args := allArgs[1:]
			partials := [][]string{{}}
			for _, a := range args {
				vals := evalBucketKeyExprsMemoR85(row, a, rowMemo)
				if len(vals) == 0 {
					return nil
				}
				var next [][]string
				for _, prev := range partials {
					for _, v := range vals {
						if v == "" {
							continue
						}
						next = append(next, append(append([]string(nil), prev...), v))
					}
				}
				partials = next
			}
			var out []string
			for _, p := range partials {
				if len(p) == len(args) {
					out = append(out, strings.Join(p, sep))
				}
			}
			return out
		}
	}
	if strings.HasPrefix(expr, "CONCAT(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("CONCAT(") : len(expr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 3 && (strings.TrimSpace(args[1]) == `'\x1f'` || strings.TrimSpace(args[1]) == "'\x1f'") {
			ps := evalBucketKeyExprs(row, args[0])
			cs := evalBucketKeyExprs(row, args[2])
			var out []string
			for _, p := range ps {
				if p == "" {
					continue
				}
				for _, c := range cs {
					if c != "" {
						out = append(out, p+"\x1f"+c)
					}
				}
			}
			return out
		}
	}
	if strings.HasPrefix(expr, "COALESCE(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("COALESCE(") : len(expr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			vs := evalBucketKeyExprs(row, args[0])
			if len(vs) > 0 {
				return vs
			}
			m := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			if m != "" {
				return []string{m}
			}
			return nil
		}
	}
	if m := reBucketDateHist.FindStringSubmatch(expr); m != nil {
		colExpr := m[3]
		var tzShiftMs int64
		if m[1] != "" {
			colExpr = m[1]
			tzShiftMs, _ = strconv.ParseInt(m[2], 10, 64)
		}
		intervalMs, _ := strconv.ParseInt(m[4], 10, 64)
		if intervalMs <= 0 {
			intervalMs = 86400000
		}
		if val := resolveColumnValue(row, colExpr); val != nil {
			var out []string
			seen := make(map[string]bool)
			for _, elem := range asSliceOrSingle(val) {
				if ts, ok := toInt64(elem); ok {
					b := int64(math.Floor(float64(ts+tzShiftMs)/float64(intervalMs)))*intervalMs - tzShiftMs
					s := strconv.FormatInt(b, 10)
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
			return out
		}
		return nil
	}
	if m := reBucketHist.FindStringSubmatch(expr); m != nil {
		colExpr, offsetStr, intervalStr := m[1], m[2], m[3]
		if strings.Contains(expr, "AS LARGEINT)") {
			if offBI, okO := parseMemBigIntR65(offsetStr); okO {
				if intBI, okI := parseMemBigIntR65(intervalStr); okI && intBI.Sign() > 0 {
					rawColExpr := unwrapMemDoubleCastExprR65(colExpr)
					if val := resolveColumnValue(row, rawColExpr); val != nil {
						var out []string
						seen := make(map[string]bool)
						for _, elem := range asSliceOrSingle(val) {
							if elemBI, okE := parseMemBigIntValueR65(elem); okE {
								s := floorBucketBigIntR65(elemBI, offBI, intBI).String()
								if !seen[s] {
									seen[s] = true
									out = append(out, s)
								}
							}
						}
						return out
					}
					return nil
				}
			}
		}
		offset, _ := strconv.ParseFloat(offsetStr, 64)
		interval, _ := strconv.ParseFloat(intervalStr, 64)
		if interval <= 0 {
			interval = 1.0
		}
		if val := resolveColumnValue(row, colExpr); val != nil {
			var out []string
			seen := make(map[string]bool)
			for _, elem := range asSliceOrSingle(val) {
				if f, ok := toFloat(elem); ok {
					b := math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
					s := strconv.FormatFloat(b, 'f', -1, 64)
					if !seen[s] {
						seen[s] = true
						out = append(out, s)
					}
				}
			}
			return out
		}
		return nil
	}
	unwrapped := expr
	if strings.HasPrefix(unwrapped, "CAST(") && strings.HasSuffix(unwrapped, " AS STRING)") {
		unwrapped = strings.TrimSpace(unwrapped[len("CAST(") : len(unwrapped)-len(" AS STRING)")])
	}
	if strings.HasPrefix(unwrapped, "json_extract_string(") && strings.HasSuffix(unwrapped, ")") && hasMatchingOuterParens(unwrapped, len("json_extract_string")) {
		args := splitTopLevelArgs(unwrapped[len("json_extract_string(") : len(unwrapped)-1])
		if len(args) == 2 {
			res := evalJSONExtractArgsR67Mem(row, args[0], args[1])
			if arr, ok := res.([]any); ok {
				var out []string
				seen := make(map[string]bool, len(arr))
				for _, item := range arr {
					if item != nil {
						if s := fmt.Sprintf("%v", item); s != "" && !seen[s] {
							seen[s] = true
							out = append(out, s)
						}
					}
				}
				return out
			}
		}
	}
	if rawVal := resolveColumnValueMemoR85(row, unwrapped, 0, rowMemo); rawVal != nil {
		switch tv := rawVal.(type) {
		case []any:
			var out []string
			for _, item := range tv {
				if item != nil {
					if s := fmt.Sprintf("%v", item); s != "" {
						out = append(out, s)
					}
				}
			}
			if len(out) > 0 {
				return out
			}
		case []string:
			var out []string
			for _, s := range tv {
				if s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	if single := evalBucketKeyExprMemoR85(row, expr, rowMemo); single != "" {
		return []string{single}
	}
	return nil
}

func evalBucketKeyExpr(row map[string]any, expr string) string {
	return evalBucketKeyExprMemoR85(row, expr, newMemExprEvalMemoR85())
}

func evalBucketKeyExprMemoR85(row map[string]any, expr string, rowMemo *memExprEvalMemoR85) string {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "'") && strings.HasSuffix(expr, "'") {
		return unquoteSQLLiteral(expr)
	}
	if strings.HasPrefix(expr, "CONCAT_WS(") && strings.HasSuffix(expr, ")") {
		if vals := evalBucketKeyExprs(row, expr); len(vals) > 0 {
			return vals[0]
		}
		return ""
	}
	if strings.HasPrefix(expr, "CONCAT(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("CONCAT(") : len(expr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 3 && (strings.TrimSpace(args[1]) == `'\x1f'` || strings.TrimSpace(args[1]) == "'\x1f'") {
			p := evalBucketKeyExprMemoR85(row, args[0], rowMemo)
			c := evalBucketKeyExpr(row, args[2])
			if p == "" || c == "" {
				return ""
			}
			return p + "\x1f" + c
		}
	}
	if m := reBucketDateHist.FindStringSubmatch(expr); m != nil {
		colExpr := m[3]
		var tzShiftMs int64
		if m[1] != "" {
			colExpr = m[1]
			tzShiftMs, _ = strconv.ParseInt(m[2], 10, 64)
		}
		intervalStr := m[4]
		intervalMs, _ := strconv.ParseInt(intervalStr, 10, 64)
		if intervalMs <= 0 {
			intervalMs = 86400000
		}
		if val := resolveColumnValue(row, colExpr); val != nil {
			if ts, ok := toInt64(val); ok {
				b := int64(math.Floor(float64(ts+tzShiftMs)/float64(intervalMs)))*intervalMs - tzShiftMs
				return strconv.FormatInt(b, 10)
			}
		}
		return ""
	}
	if m := reBucketHist.FindStringSubmatch(expr); m != nil {
		colExpr, offsetStr, intervalStr := m[1], m[2], m[3]
		if strings.Contains(expr, "AS LARGEINT)") {
			if offBI, okO := parseMemBigIntR65(offsetStr); okO {
				if intBI, okI := parseMemBigIntR65(intervalStr); okI && intBI.Sign() > 0 {
					rawColExpr := unwrapMemDoubleCastExprR65(colExpr)
					if val := resolveColumnValue(row, rawColExpr); val != nil {
						if elemBI, okE := parseMemBigIntValueR65(val); okE {
							return floorBucketBigIntR65(elemBI, offBI, intBI).String()
						}
					}
					return ""
				}
			}
		}
		offset, _ := strconv.ParseFloat(offsetStr, 64)
		interval, _ := strconv.ParseFloat(intervalStr, 64)
		if interval <= 0 {
			interval = 1.0
		}
		if val := resolveColumnValue(row, colExpr); val != nil {
			if f, ok := toFloat(val); ok {
				b := math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
				return strconv.FormatFloat(b, 'f', -1, 64)
			}
		}
		return ""
	}
	if strings.HasPrefix(expr, "COALESCE(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("COALESCE(") : len(expr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			v := evalBucketKeyExprMemoR85(row, args[0], rowMemo)
			if v != "" {
				return v
			}
			return unquoteSQLLiteral(strings.TrimSpace(args[1]))
		}
	}
	if strings.HasPrefix(expr, "CAST(") && strings.HasSuffix(expr, " AS STRING)") {
		inner := expr[len("CAST:") : len(expr)-len(" AS STRING)")]
		if strings.HasPrefix(expr, "CAST(") {
			inner = expr[len("CAST(") : len(expr)-len(" AS STRING)")]
		}
		val := resolveColumnValueMemoR85(row, inner, 0, rowMemo)
		if val == nil {
			return ""
		}
		return fmt.Sprintf("%v", val)
	}
	val := resolveColumnValueMemoR85(row, expr, 0, rowMemo)
	if val == nil {
		return ""
	}
	return fmt.Sprintf("%v", val)
}

func topBuckets(aggName string, counts map[string]int64, limit int) []AggRow {
	rows := make([]AggRow, 0, len(counts))
	for k, c := range counts {
		rows = append(rows, AggRow{
			AggName:   aggName,
			BucketKey: k,
			DocCount:  c,
			Value:     float64(c),
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].DocCount != rows[j].DocCount {
			return rows[i].DocCount > rows[j].DocCount
		}
		return rows[i].BucketKey < rows[j].BucketKey
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func evalWhereExpr(row map[string]any, expr string) bool {
	return evalWhereExprMemoR85(row, expr, 0, newMemExprEvalMemoR85())
}

func evalWhereExprMemoR85(row map[string]any, expr string, depth int, memo *memExprEvalMemoR85) (ret bool) {
	if depth > maxMemExprDepthR85 {
		return false
	}
	expr = trimOuterParens(strings.TrimSpace(expr))
	if expr == "" || expr == "1=1" || strings.EqualFold(expr, "TRUE") {
		return true
	}
	if expr == "1=0" || expr == "0=1" || strings.EqualFold(expr, "FALSE") {
		return false
	}
	if memo != nil && canMemoizeMemExprR85(expr) {
		target := memo.memoForExprR85(expr)
		if v, ok := target.whereBools[expr]; ok {
			return v
		}
		defer func() {
			target.whereBools[expr] = ret
		}()
	}

	if parts := splitTopLevelLogicalOp(expr, " OR "); len(parts) > 1 {
		for _, p := range parts {
			if evalWhereExprMemoR85(row, p, depth+1, memo) {
				return true
			}
		}
		return false
	}

	if parts := splitTopLevelLogicalOp(expr, " AND "); len(parts) > 1 {
		for _, p := range parts {
			if !evalWhereExprMemoR85(row, p, depth+1, memo) {
				return false
			}
		}
		return true
	}

	if strings.HasPrefix(expr, "NOT COALESCE(") && strings.HasSuffix(expr, ", FALSE)") {
		inner := expr[len("NOT COALESCE(") : len(expr)-len(", FALSE)")]
		return !evalWhereExprMemoR85(row, inner, depth+1, memo)
	}
	if strings.HasPrefix(expr, "NOT ") {
		return !evalWhereExprMemoR85(row, expr[4:], depth+1, memo)
	}

	if strings.HasPrefix(expr, "array_exists(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("array_exists(") : len(expr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			arrowIdx := strings.Index(args[0], "->")
			if arrowIdx > 0 {
				varName := strings.TrimSpace(args[0][:arrowIdx])
				bodyExpr := strings.TrimSpace(args[0][arrowIdx+2:])
				colArg := strings.TrimSpace(args[1])
				colName := strings.Trim(colArg, "`")
				arrVal := row[colName]
				if arrVal == nil {
					arrVal = resolveColumnValue(row, colArg)
				}
				var parentNestedID string
				if strings.HasPrefix(varName, "_el") && len(varName) > 3 {
					parentVar := varName[:len(varName)-1]
					if parentJSON, ok := row[parentVar].(string); ok && parentJSON != "" {
						if pid := extractJSONPathFromStr(parentJSON, []string{"_nested_id"}); pid != nil {
							parentNestedID = fmt.Sprintf("%v", pid)
						}
					}
				}
				for _, elemStr := range toStringSlice(arrVal) {
					if parentNestedID != "" {
						if elemParent := extractJSONPathFromStr(elemStr, []string{"_parent_id"}); elemParent != nil {
							epStr := fmt.Sprintf("%v", elemParent)
							if epStr != parentNestedID && !strings.HasPrefix(epStr, parentNestedID+".") {
								continue
							}
						}
					}
					if evalLambdaBody(row, elemStr, varName, bodyExpr) {
						return true
					}
				}
				return false
			}
		}
	}

	if strings.HasPrefix(strings.ToLower(expr), "array_contains(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("array_contains(") : len(expr)-1]
		if args := splitTopLevelArgs(inner); len(args) == 2 {
			colExpr := strings.TrimSpace(args[0])
			targetArg := strings.TrimSpace(args[1])
			targetVal := parseSQLLiteralValue(targetArg)
			targetStr := fmt.Sprintf("%v", targetVal)
			val := resolveColumnValue(row, colExpr)
			for _, item := range toStringSlice(val) {
				if item == targetStr || compareAny(item, targetVal) == 0 {
					return true
				}
			}
			return false
		}
	}

	if strings.HasPrefix(strings.ToLower(expr), "arrays_overlap(") && strings.HasSuffix(expr, ")") {
		inner := expr[len("arrays_overlap(") : len(expr)-1]
		if args := splitTopLevelArgs(inner); len(args) == 2 {
			colExpr := strings.TrimSpace(args[0])
			listArg := strings.TrimSpace(args[1])
			targets := make(map[string]bool)
			var targetVals []any
			var listStr string
			var isLitArr bool
			if strings.HasPrefix(listArg, "[") && strings.HasSuffix(listArg, "]") {
				listStr = strings.TrimSuffix(strings.TrimPrefix(listArg, "["), "]")
				isLitArr = true
			} else if len(listArg) >= 7 && strings.EqualFold(listArg[:6], "ARRAY(") && strings.HasSuffix(listArg, ")") {
				listStr = listArg[6 : len(listArg)-1]
				isLitArr = true
			}
			if isLitArr {
				for _, part := range splitTopLevelArgs(listStr) {
					tv := parseSQLLiteralValue(strings.TrimSpace(part))
					targets[fmt.Sprintf("%v", tv)] = true
					targetVals = append(targetVals, tv)
				}
			} else if rhsVal := resolveColumnValue(row, listArg); rhsVal != nil {
				for _, tv := range toStringSlice(rhsVal) {
					targets[tv] = true
					targetVals = append(targetVals, tv)
				}
			}
			val := resolveColumnValue(row, colExpr)
			for _, item := range toStringSlice(val) {
				if targets[item] {
					return true
				}
				for _, tv := range targetVals {
					if compareAny(item, tv) == 0 {
						return true
					}
				}
			}
			return false
		}
	}

	if strings.HasPrefix(asciiLowerSQLR90(expr), "array_size(") && strings.HasSuffix(expr, ") > 0") {
		colExpr := strings.TrimSpace(expr[len("array_size(") : len(expr)-len(") > 0")])
		return len(toStringSlice(resolveColumnValue(row, colExpr))) > 0
	}

	if strings.HasSuffix(expr, " IS NOT NULL") {
		colExpr := strings.TrimSpace(expr[:len(expr)-len(" IS NOT NULL")])
		val := resolveColumnValueMemoR85(row, colExpr, depth+1, memo)
		if arr, ok := val.([]any); ok {
			return len(arr) > 0
		}
		if arr, ok := val.([]string); ok {
			return len(arr) > 0
		}
		if arr, ok := val.([]float64); ok {
			return len(arr) > 0
		}
		return val != nil
	}
	if strings.HasSuffix(expr, " IS NULL") {
		colExpr := strings.TrimSpace(expr[:len(expr)-len(" IS NULL")])
		val := resolveColumnValueMemoR85(row, colExpr, depth+1, memo)
		if arr, ok := val.([]any); ok {
			return len(arr) == 0
		}
		if arr, ok := val.([]string); ok {
			return len(arr) == 0
		}
		if arr, ok := val.([]float64); ok {
			return len(arr) == 0
		}
		return val == nil
	}

	if strings.HasPrefix(expr, "SEARCH(") && strings.HasSuffix(expr, ")") {
		args := splitTopLevelArgs(expr[len("SEARCH(") : len(expr)-1])
		if len(args) >= 3 {
			dsl := unquoteSQLLiteral(strings.TrimSpace(args[0]))
			col := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			op := strings.ToUpper(unquoteSQLLiteral(strings.TrimSpace(args[2])))
			return evalDoris4SearchDSLR80Mem(row, dsl, col, op)
		}
	}

	for _, matchOp := range []string{" MATCH_PHRASE_PREFIX ", " MATCH_PHRASE ", " MATCH_REGEXP ", " MATCH_ALL ", " MATCH_ANY "} {
		if idx := findTopLevelOp(expr, matchOp); idx > 0 {
			colExpr := strings.TrimSpace(expr[:idx])
			lit := unquoteSQLLiteral(strings.TrimSpace(expr[idx+len(matchOp):]))
			return evalFulltextMatch(row, colExpr, strings.TrimSpace(matchOp), lit)
		}
	}

	if idx := findTopLevelOp(expr, " IN ("); idx > 0 && strings.HasSuffix(expr, ")") {
		colExpr := strings.TrimSpace(expr[:idx])
		negate := false
		if len(colExpr) > 4 && strings.EqualFold(colExpr[len(colExpr)-4:], " NOT") {
			negate = true
			colExpr = strings.TrimSpace(colExpr[:len(colExpr)-4])
		}
		listStr := expr[idx+len(" IN (") : len(expr)-1]
		val := resolveColumnValue(row, colExpr)
		if val == nil {
			return false
		}
		targets := make(map[string]bool)
		var parsedTargets []any
		for _, item := range splitTopLevelArgs(listStr) {
			unq := unquoteSQLLiteral(strings.TrimSpace(item))
			targets[unq] = true
			parsedTargets = append(parsedTargets, parseSQLLiteralValue(item))
		}
		matched := false
		for _, elem := range asSliceOrSingle(val) {
			if elem == nil {
				continue
			}
			if targets[fmt.Sprintf("%v", elem)] {
				matched = true
				break
			}
			for _, pt := range parsedTargets {
				if compareAny(elem, pt) == 0 {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if negate {
			return !matched
		}
		return matched
	}

	if idx := findTopLevelOp(expr, " LIKE "); idx > 0 {
		lhs := strings.TrimSpace(expr[:idx])
		rhs := strings.TrimSpace(expr[idx+len(" LIKE "):])
		ci := false
		if strings.HasPrefix(lhs, "lower(") && strings.HasSuffix(lhs, ")") {
			ci = true
			lhs = lhs[6 : len(lhs)-1]
		}
		if strings.HasPrefix(rhs, "lower(") && strings.HasSuffix(rhs, ")") {
			ci = true
			rhs = rhs[6 : len(rhs)-1]
		}
		val := resolveColumnValue(row, lhs)
		if val == nil {
			return false
		}
		pat := unquoteSQLLiteral(rhs)
		for _, elem := range asSliceOrSingle(val) {
			if elem != nil && evalLikePattern(fmt.Sprintf("%v", elem), pat, ci) {
				return true
			}
		}
		return false
	}

	if idx := findTopLevelOp(expr, " REGEXP "); idx > 0 {
		lhs := strings.TrimSpace(expr[:idx])
		pat := unquoteSQLLiteral(strings.TrimSpace(expr[idx+len(" REGEXP "):]))
		val := resolveColumnValue(row, lhs)
		if val == nil {
			return false
		}
		re, err := painless.CompileBoundedRawRegex(pat)
		if err != nil {
			return false
		}
		for _, elem := range asSliceOrSingle(val) {
			if elem != nil && re.MatchString(fmt.Sprintf("%v", elem)) {
				return true
			}
		}
		return false
	}

	for _, op := range []string{">=", "<=", "!=", "=", ">", "<"} {
		if idx := findTopLevelOp(expr, op); idx > 0 {
			lhs := trimOuterParens(strings.TrimSpace(expr[:idx]))
			rhs := trimOuterParens(strings.TrimSpace(expr[idx+len(op):]))
			ci := false
			if strings.HasPrefix(lhs, "lower(") && strings.HasSuffix(lhs, ")") {
				ci = true
				lhs = trimOuterParens(lhs[6 : len(lhs)-1])
			}
			if strings.HasPrefix(rhs, "lower(") && strings.HasSuffix(rhs, ")") {
				ci = true
				rhs = trimOuterParens(rhs[6 : len(rhs)-1])
			}
			if isArithmeticSQLExpr(lhs) || strings.HasPrefix(lhs, "CAST(COALESCE(") || strings.HasPrefix(lhs, "TRY_CAST(COALESCE(") {
				if hasUnwrappedNullColumnRefMemoR85(row, lhs, depth+1, memo) || hasNullArithmeticOperandWithRowMemoR85(row, lhs, depth+1, memo) {
					return false
				}
				lhsNum := evalNumericExprMemoR85(row, lhs, depth+1, memo)
				rhsNum, err := strconv.ParseFloat(rhs, 64)
				if err != nil {
					if hasUnwrappedNullColumnRefMemoR85(row, rhs, depth+1, memo) || hasNullArithmeticOperandWithRowMemoR85(row, rhs, depth+1, memo) {
						return false
					}
					rhsNum = evalNumericExprMemoR85(row, rhs, depth+1, memo)
				}
				switch op {
				case ">=":
					return lhsNum >= rhsNum
				case "<=":
					return lhsNum <= rhsNum
				case "!=":
					return lhsNum != rhsNum
				case "=":
					return lhsNum == rhsNum
				case ">":
					return lhsNum > rhsNum
				case "<":
					return lhsNum < rhsNum
				}
			}
			val := resolveColumnValueMemoR85(row, lhs, depth+1, memo)
			if val == nil {
				return false
			}
			var rhsVal any
			rhsExprPrefixes := []string{
				"json_extract_string(", "CAST(", "TRY_CAST(", "COALESCE(",
				"GREATEST(", "LEAST(", "FLOOR(", "CEIL(", "ROUND(", "ABS(",
				"DATE_TRUNC(", "UNIX_TIMESTAMP(", "TIMESTAMPDIFF(", "MICROSECOND(", "SECONDS_ADD(", "DAYS_ADD(",
			}
			rhsIsExpr := (strings.HasPrefix(rhs, "`") && strings.HasSuffix(rhs, "`")) || isArithmeticSQLExpr(rhs)
			if !rhsIsExpr {
				for _, pfx := range rhsExprPrefixes {
					if strings.HasPrefix(rhs, pfx) {
						rhsIsExpr = true
						break
					}
				}
			}
			if rhsIsExpr {
				rhsVal = resolveColumnValueMemoR85(row, rhs, depth+1, memo)
				if rhsVal == nil {
					return false
				}
			} else {
				rhsVal = parseSQLLiteralValue(rhs)
			}
			if ci {
				rhsVal = strings.ToLower(fmt.Sprintf("%v", rhsVal))
			}
			for _, elem := range asSliceOrSingle(val) {
				if elem == nil {
					continue
				}
				elemVal := elem
				if ci {
					elemVal = strings.ToLower(fmt.Sprintf("%v", elemVal))
				}
				cmp := compareAny(elemVal, rhsVal)
				matched := false
				switch op {
				case "=":
					matched = cmp == 0
				case "!=":
					matched = cmp != 0
				case ">":
					matched = cmp > 0
				case ">=":
					matched = cmp >= 0
				case "<":
					matched = cmp < 0
				case "<=":
					matched = cmp <= 0
				}
				if matched {
					return true
				}
			}
			return false
		}
	}

	return false
}

func asSliceOrSingle(val any) []any {
	switch v := val.(type) {
	case nil:
		return nil
	case []any:
		return v
	case []string:
		out := make([]any, len(v))
		for i, s := range v {
			out[i] = s
		}
		return out
	default:
		return []any{val}
	}
}

func evalLambdaBody(outerRow map[string]any, elemStr, varName, bodyExpr string) bool {
	bodyExpr = trimOuterParens(strings.TrimSpace(bodyExpr))
	if parts := splitTopLevelLogicalOp(bodyExpr, " OR "); len(parts) > 1 {
		for _, p := range parts {
			if evalLambdaBody(outerRow, elemStr, varName, p) {
				return true
			}
		}
		return false
	}
	if parts := splitTopLevelLogicalOp(bodyExpr, " AND "); len(parts) > 1 {
		for _, p := range parts {
			if !evalLambdaBody(outerRow, elemStr, varName, p) {
				return false
			}
		}
		return true
	}

	syntheticRow := make(map[string]any, len(outerRow)+1)
	for k, v := range outerRow {
		syntheticRow[k] = v
	}
	syntheticRow[varName] = elemStr
	return evalWhereExpr(syntheticRow, bodyExpr)
}

func evalFulltextMatch(row map[string]any, colExpr, matchOp, queryStr string) bool {
	colName := strings.Trim(colExpr, "`")
	rawVal, ok := row[colName]
	if !ok {
		rawVal = resolveColumnValue(row, colExpr)
	}
	if rawVal == nil {
		return false
	}

	var haystacks []string
	switch v := rawVal.(type) {
	case string:
		haystacks = []string{strings.ToLower(v)}
	case []any:
		for _, item := range v {
			haystacks = append(haystacks, strings.ToLower(fmt.Sprintf("%v", item)))
		}
	case []string:
		for _, item := range v {
			haystacks = append(haystacks, strings.ToLower(item))
		}
	default:
		haystacks = []string{strings.ToLower(fmt.Sprintf("%v", v))}
	}
	combined := strings.Join(haystacks, " ")

	switch matchOp {
	case "MATCH_REGEXP":
		re, err := painless.CompileBoundedRawRegex("(?i)" + queryStr)
		if err != nil {
			return false
		}
		if re.MatchString(combined) {
			return true
		}
		for _, tok := range tokenizeWords(combined) {
			if re.MatchString(tok) {
				return true
			}
		}
		return false
	case "MATCH_PHRASE":
		parts := strings.SplitN(queryStr, "~", 2)
		cleanPhrase := strings.ToLower(strings.TrimSpace(parts[0]))
		slop := 0
		if len(parts) == 2 {
			slop, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
		}
		if strings.Contains(combined, cleanPhrase) {
			return true
		}
		if slop > 0 {
			phraseTokens := tokenizeWords(cleanPhrase)
			docTokens := tokenizeWords(combined)
			return matchPhraseWithSlop(docTokens, phraseTokens, slop)
		}
		return false
	case "MATCH_PHRASE_PREFIX":
		cleanPhrase := strings.ToLower(strings.TrimSpace(strings.Split(queryStr, "~")[0]))
		phraseTokens := tokenizeWords(cleanPhrase)
		docTokens := tokenizeWords(combined)
		if len(phraseTokens) == 0 {
			return cleanPhrase != "" && strings.Contains(combined, cleanPhrase)
		}
		if len(docTokens) < len(phraseTokens) {
			return false
		}
		for i := 0; i <= len(docTokens)-len(phraseTokens); i++ {
			matched := true
			for j := 0; j < len(phraseTokens)-1; j++ {
				if docTokens[i+j] != phraseTokens[j] {
					matched = false
					break
				}
			}
			if matched && strings.HasPrefix(docTokens[i+len(phraseTokens)-1], phraseTokens[len(phraseTokens)-1]) {
				return true
			}
		}
		return false
	case "MATCH_ALL":
		tokens := tokenizeWords(queryStr)
		for _, tok := range tokens {
			if !strings.Contains(combined, tok) {
				return false
			}
		}
		return len(tokens) > 0
	default:
		tokens := tokenizeWords(queryStr)
		for _, tok := range tokens {
			if strings.Contains(combined, tok) {
				return true
			}
		}
		return false
	}
}

func tokenizeWords(s string) []string {
	runes := []rune(strings.ToLower(s))
	n := len(runes)
	var out []string
	var cur strings.Builder
	isAlnum := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
	for i := 0; i < n; i++ {
		r := runes[i]
		if isAlnum(r) {
			cur.WriteRune(r)
		} else if r == '_' && cur.Len() > 0 && i+1 < n && isAlnum(runes[i+1]) {
			cur.WriteByte('_')
		} else if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func matchPhraseWithSlop(docTokens, phraseTokens []string, slop int) bool {
	if len(phraseTokens) == 0 {
		return false
	}
	if len(phraseTokens) == 1 {
		for _, dt := range docTokens {
			if dt == phraseTokens[0] {
				return true
			}
		}
		return false
	}
	for start := 0; start < len(docTokens); start++ {
		if docTokens[start] != phraseTokens[0] {
			continue
		}
		pos := start
		totalGap := 0
		matched := true
		for j := 1; j < len(phraseTokens); j++ {
			foundNext := -1
			for k := pos + 1; k < len(docTokens); k++ {
				if docTokens[k] == phraseTokens[j] {
					foundNext = k
					break
				}
			}
			if foundNext < 0 {
				matched = false
				break
			}
			totalGap += (foundNext - pos - 1)
			pos = foundNext
			if totalGap > slop {
				matched = false
				break
			}
		}
		if matched && totalGap <= slop {
			return true
		}
	}
	return false
}

const maxMemExprDepthR85 = 64

type memExprEvalMemoR85 struct {
	vals           map[string]any
	nums           map[string]float64
	nulls          map[string]bool
	unwrappedNulls map[string]bool
	whereBools     map[string]bool
	parent         *memExprEvalMemoR85
	volatileTokens []string
}

func newMemExprEvalMemoR85() *memExprEvalMemoR85 {
	return &memExprEvalMemoR85{
		vals:           make(map[string]any),
		nums:           make(map[string]float64),
		nulls:          make(map[string]bool),
		unwrappedNulls: make(map[string]bool),
		whereBools:     make(map[string]bool),
	}
}

func (m *memExprEvalMemoR85) newChildMemoR85(volatileTokens []string) *memExprEvalMemoR85 {
	return &memExprEvalMemoR85{
		vals:           make(map[string]any),
		nums:           make(map[string]float64),
		nulls:          make(map[string]bool),
		unwrappedNulls: make(map[string]bool),
		whereBools:     make(map[string]bool),
		parent:         m,
		volatileTokens: volatileTokens,
	}
}

func (m *memExprEvalMemoR85) memoForExprR85(expr string) *memExprEvalMemoR85 {
	if m == nil {
		return nil
	}
	if m.parent != nil && !exprRefsAnyAliasTokenR85(expr, m.volatileTokens) {
		return m.parent
	}
	return m
}

func canMemoizeMemExprR85(expr string) bool {
	return len(expr) > 24 && !strings.Contains(expr, "RAND(")
}

func evalNumericExpr(row map[string]any, expr string) float64 {
	return evalNumericExprMemoR85(row, expr, 0, newMemExprEvalMemoR85())
}

func splitTopLevelMulDivModR86(expr string) ([]byte, []string, bool) {
	depth := 0
	caseDepth := 0
	inSingle, inDouble, inBacktick := false, false, false
	var ops []byte
	var terms []string
	start := 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if inSingle {
			if c == '\\' && i+1 < len(expr) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(expr) && expr[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(expr) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '*', '/', '%':
			if depth == 0 && caseDepth == 0 {
				prev := strings.TrimSpace(expr[start:i])
				if prev != "" {
					ops = append(ops, c)
					terms = append(terms, prev)
					start = i + 1
				}
			}
		default:
			if depth == 0 && (c == 'C' || c == 'c') && i+4 <= len(expr) && strings.EqualFold(expr[i:i+4], "CASE") {
				prevOK := i == 0 || !isIdentByteR63Mem(expr[i-1])
				nextOK := i+4 == len(expr) || !isIdentByteR63Mem(expr[i+4])
				if prevOK && nextOK {
					caseDepth++
					i += 3
				}
			} else if depth == 0 && caseDepth > 0 && (c == 'E' || c == 'e') && i+3 <= len(expr) && strings.EqualFold(expr[i:i+3], "END") {
				prevOK := i == 0 || !isIdentByteR63Mem(expr[i-1])
				nextOK := i+3 == len(expr) || !isIdentByteR63Mem(expr[i+3])
				if prevOK && nextOK {
					caseDepth--
					i += 2
				}
			}
		}
	}
	if len(ops) == 0 {
		return nil, nil, false
	}
	last := strings.TrimSpace(expr[start:])
	if last == "" {
		return nil, nil, false
	}
	terms = append(terms, last)
	return ops, terms, true
}

func evalNumericExprMemoR85(row map[string]any, expr string, depth int, memo *memExprEvalMemoR85) (ret float64) {
	if depth > maxMemExprDepthR85 {
		return 0
	}
	expr = trimOuterParens(strings.TrimSpace(expr))
	if expr == "" {
		return 0
	}
	if memo != nil && canMemoizeMemExprR85(expr) {
		target := memo.memoForExprR85(expr)
		if v, ok := target.nums[expr]; ok {
			return v
		}
		defer func() {
			target.nums[expr] = ret
		}()
	}
	if f, err := strconv.ParseFloat(expr, 64); err == nil {
		return f
	}

	if parts := splitTopLevelBinaryMath(expr, '&'); len(parts) >= 2 {
		v, ok := evalBitwiseAndStrictR63Mem(row, parts)
		if !ok {
			return math.NaN()
		}
		return v
	}

	if parts := splitTopLevelBinaryMath(expr, '+'); len(parts) > 1 {
		sum := 0.0
		for _, p := range parts {
			sum += evalNumericExprMemoR85(row, p, depth+1, memo)
		}
		return sum
	}

	if parts := splitTopLevelBinaryMath(expr, '-'); len(parts) > 1 {
		res := evalNumericExprMemoR85(row, parts[0], depth+1, memo)
		for _, p := range parts[1:] {
			res -= evalNumericExprMemoR85(row, p, depth+1, memo)
		}
		return res
	}

	if ops, terms, ok := splitTopLevelMulDivModR86(expr); ok {
		res := evalNumericExprMemoR85(row, terms[0], depth+1, memo)
		for i, op := range ops {
			rhs := evalNumericExprMemoR85(row, terms[i+1], depth+1, memo)
			switch op {
			case '*':
				res *= rhs
			case '/':
				if rhs == 0 {
					return 0
				}
				res /= rhs
			case '%':
				if rhs == 0 {
					return 0
				}
				res = math.Mod(res, rhs)
			}
		}
		return res
	}

	if strings.HasPrefix(expr, "-") {
		return -evalNumericExprMemoR85(row, strings.TrimSpace(expr[1:]), depth+1, memo)
	}
	if strings.HasPrefix(expr, "+") {
		return evalNumericExprMemoR85(row, strings.TrimSpace(expr[1:]), depth+1, memo)
	}

	if len(expr) > len("CASE WHEN ")+len(" END") && strings.HasPrefix(expr, "CASE WHEN ") && strings.HasSuffix(expr, " END") {
		inner := expr[len("CASE WHEN ") : len(expr)-len(" END")]
		elseIdx := findTopLevelOp(inner, " ELSE ")
		var elseExpr string
		whenChain := inner
		if elseIdx > 0 {
			elseExpr = inner[elseIdx+6:]
			whenChain = inner[:elseIdx]
		}
		for {
			thenIdx := findTopLevelOp(whenChain, " THEN ")
			if thenIdx <= 0 {
				break
			}
			cond := whenChain[:thenIdx]
			rest := whenChain[thenIdx+6:]
			nextWhenIdx := findTopLevelOp(rest, " WHEN ")
			var thenExpr string
			if nextWhenIdx > 0 {
				thenExpr = rest[:nextWhenIdx]
			} else {
				thenExpr = rest
			}
			if evalWhereExprMemoR85(row, cond, depth+1, memo) {
				return evalNumericExprMemoR85(row, thenExpr, depth+1, memo)
			}
			if nextWhenIdx <= 0 {
				break
			}
			whenChain = rest[nextWhenIdx+6:]
		}
		if elseIdx > 0 {
			return evalNumericExprMemoR85(row, elseExpr, depth+1, memo)
		}
		return 0
	}

	if expr == "RAND()" {
		// #nosec G404 -- non-cryptographic SQL RAND() emulation for unseeded random_score
		return rand.Float64()
	}
	if strings.HasPrefix(expr, "CONV(SUBSTRING(MD5(CONCAT(") && strings.HasSuffix(expr, ")), 1, 8), 16, 10)") {
		inner := expr[len("CONV(SUBSTRING(MD5(CONCAT(") : len(expr)-len(")), 1, 8), 16, 10)")]
		var sb strings.Builder
		for _, arg := range splitTopLevelArgs(inner) {
			val := resolveColumnValueMemoR85(row, strings.TrimSpace(arg), depth+1, memo)
			if val != nil {
				_, _ = fmt.Fprintf(&sb, "%v", val)
			}
		}
		// #nosec G401 -- used only to emulate Doris MD5() SQL function in MemoryBackend
		sum := md5.Sum([]byte(sb.String()))
		hexStr := hex.EncodeToString(sum[:])
		if len(hexStr) >= 8 {
			if u, err := strconv.ParseUint(hexStr[:8], 16, 64); err == nil {
				return float64(u)
			}
		}
		return 0
	}

	if strings.HasPrefix(expr, "CAST(COALESCE(") && strings.HasSuffix(expr, ", FALSE) AS INT)") {
		inner := expr[len("CAST(COALESCE(") : len(expr)-len(", FALSE) AS INT)")]
		if evalWhereExprMemoR85(row, inner, depth+1, memo) {
			return 1
		}
		return 0
	}

	if strings.HasPrefix(expr, "TRY_CAST(") && !strings.HasPrefix(expr, "TRY_CAST(`_doc`") && hasMatchingOuterParens(expr, 8) {
		for _, suffix := range []string{" AS DOUBLE)", " AS BIGINT)", " AS LARGEINT)", " AS INT)"} {
			if strings.HasSuffix(expr, suffix) {
				v := resolveColumnValueMemoR85(row, expr, depth+1, memo)
				if f, ok := toFloat(v); ok {
					return f
				}
				return 0
			}
		}
	}
	if strings.HasPrefix(expr, "CAST(") && !strings.HasPrefix(expr, "CAST(`_doc`") && hasMatchingOuterParens(expr, 4) {
		for _, suffix := range []string{" AS DOUBLE)", " AS BIGINT)", " AS LARGEINT)", " AS INT)"} {
			if strings.HasSuffix(expr, suffix) {
				inner := strings.TrimSpace(expr[len("CAST(") : len(expr)-len(suffix)])
				return evalNumericExprMemoR85(row, inner, depth+1, memo)
			}
		}
	}

	if strings.EqualFold(expr, "PI()") {
		return math.Pi
	}
	if (strings.HasPrefix(expr, "IF(") || strings.HasPrefix(expr, "if(")) && strings.HasSuffix(expr, ")") && hasMatchingOuterParens(expr, 2) {
		args := splitTopLevelArgs(expr[3 : len(expr)-1])
		if len(args) == 3 {
			chosen := strings.TrimSpace(args[2])
			if evalWhereExprMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo) {
				chosen = strings.TrimSpace(args[1])
			}
			if strings.EqualFold(chosen, "NULL") {
				return 0
			}
			return evalNumericExprMemoR85(row, chosen, depth+1, memo)
		}
	}

	for _, fn := range []string{"GREATEST", "LEAST", "COALESCE", "POW", "LOG10", "LN", "EXP", "SQRT", "SIN", "COS", "TAN", "ASIN", "ACOS", "ATAN2", "ATAN", "FLOOR", "CEIL", "ROUND", "TRUNCATE", "ABS", "UNIX_TIMESTAMP", "TIMESTAMPDIFF", "MICROSECOND"} {
		if strings.HasPrefix(expr, fn+"(") && strings.HasSuffix(expr, ")") && hasMatchingOuterParens(expr, len(fn)) {
			inner := expr[len(fn)+1 : len(expr)-1]
			args := splitTopLevelArgs(inner)
			switch fn {
			case "MICROSECOND":
				if len(args) == 1 {
					if v := memEvalMicrosecondMemoR85(row, args[0], depth+1, memo); v != nil {
						if fv, ok := toFloat(v); ok {
							return fv
						}
					}
				}
				return 0
			case "TIMESTAMPDIFF":
				if len(args) == 3 {
					if v := memEvalTimestampDiffMemoR85(row, args[0], args[1], args[2], depth+1, memo); v != nil {
						if fv, ok := toFloat(v); ok {
							return fv
						}
					}
				}
				return 0
			case "UNIX_TIMESTAMP":
				if len(args) == 1 {
					if v := memEvalUnixTimestampMemoR85(row, args[0], depth+1, memo); v != nil {
						if fv, ok := toFloat(v); ok {
							return fv
						}
					}
				}
				return 0
			case "POW":
				if len(args) == 2 {
					return math.Pow(evalNumericExprMemoR85(row, args[0], depth+1, memo), evalNumericExprMemoR85(row, args[1], depth+1, memo))
				}
				return 0
			case "ATAN2":
				if len(args) == 2 {
					return math.Atan2(evalNumericExprMemoR85(row, args[0], depth+1, memo), evalNumericExprMemoR85(row, args[1], depth+1, memo))
				}
				return 0
			case "TRUNCATE":
				if len(args) >= 1 {
					return math.Trunc(evalNumericExprMemoR85(row, args[0], depth+1, memo))
				}
				return 0
			case "GREATEST":
				maxVal := 0.0
				for i, a := range args {
					v := evalNumericExprMemoR85(row, a, depth+1, memo)
					if i == 0 || v > maxVal {
						maxVal = v
					}
				}
				return maxVal
			case "LEAST":
				minVal := 0.0
				for i, a := range args {
					v := evalNumericExprMemoR85(row, a, depth+1, memo)
					if i == 0 || v < minVal {
						minVal = v
					}
				}
				return minVal
			case "COALESCE":
				for i, rawArg := range args {
					arg := strings.TrimSpace(rawArg)
					if strings.EqualFold(arg, "NULL") {
						continue
					}
					if colVal := resolveColumnValueMemoR85(row, arg, depth+1, memo); colVal != nil {
						if f, ok := toFloat(colVal); ok {
							return f
						}
						switch sv := colVal.(type) {
						case []any:
							for _, el := range sv {
								if f, ok := toFloat(el); ok {
									return f
								}
							}
						case []float64:
							if len(sv) > 0 {
								return sv[0]
							}
						case []string:
							for _, el := range sv {
								if f, ok := toFloat(el); ok {
									return f
								}
							}
						}
					}
					if isArithmeticSQLExpr(arg) && !hasUnwrappedNullColumnRefMemoR85(row, arg, depth+1, memo) && !hasNullArithmeticOperandWithRowMemoR85(row, arg, depth+1, memo) {
						if fv := evalNumericExprMemoR85(row, arg, depth+1, memo); !math.IsNaN(fv) && !math.IsInf(fv, 0) {
							return fv
						}
					}
					if i == len(args)-1 {
						return evalNumericExprMemoR85(row, arg, depth+1, memo)
					}
				}
			case "LOG10":
				return math.Log10(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "LN":
				return math.Log(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "EXP":
				return math.Exp(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "SQRT":
				return math.Sqrt(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "SIN":
				return math.Sin(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "COS":
				return math.Cos(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "TAN":
				return math.Tan(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "ASIN":
				return math.Asin(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "ACOS":
				return math.Acos(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "ATAN":
				return math.Atan(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "FLOOR":
				return math.Floor(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "CEIL":
				return math.Ceil(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "ROUND":
				return math.Round(evalNumericExprMemoR85(row, inner, depth+1, memo))
			case "ABS":
				return math.Abs(evalNumericExprMemoR85(row, inner, depth+1, memo))
			}
		}
	}

	val := resolveColumnValueMemoR85(row, expr, depth+1, memo)
	if f, ok := toFloat(val); ok {
		return f
	}
	return 0
}

func resolveColumnValue(row map[string]any, colExpr string) any {
	return resolveColumnValueMemoR85(row, colExpr, 0, newMemExprEvalMemoR85())
}

func resolveColumnValueMemoR85(row map[string]any, colExpr string, depth int, memo *memExprEvalMemoR85) (ret any) {
	if depth > maxMemExprDepthR85 {
		return nil
	}
	colExpr = trimOuterParens(strings.TrimSpace(colExpr))
	if memo != nil && canMemoizeMemExprR85(colExpr) {
		target := memo.memoForExprR85(colExpr)
		if v, ok := target.vals[colExpr]; ok {
			return v
		}
		defer func() {
			target.vals[colExpr] = ret
		}()
	}
	if (strings.HasPrefix(colExpr, "GREATEST(") || strings.HasPrefix(colExpr, "LEAST(")) && strings.HasSuffix(colExpr, ")") {
		fnLen := len("LEAST")
		if strings.HasPrefix(colExpr, "GREATEST(") {
			fnLen = len("GREATEST")
		}
		if hasMatchingOuterParens(colExpr, fnLen) {
			fv := evalNumericExprMemoR85(row, colExpr, depth+1, memo)
			if !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				return fv
			}
			return nil
		}
	}
	if strings.HasPrefix(colExpr, "CONCAT_WS(") && strings.HasSuffix(colExpr, ")") {
		vals := evalBucketKeyExprs(row, colExpr)
		if len(vals) == 1 {
			return vals[0]
		}
		if len(vals) > 1 {
			return vals
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "`") && strings.HasSuffix(colExpr, "`") && !strings.Contains(colExpr, "`.`") {
		colName := strings.Trim(colExpr, "`")
		if val := row[colName]; val != nil {
			return val
		}
		if strings.HasPrefix(colName, "n__") {
			return extractDynamicNestedJSONElementsFromRow(row, strings.TrimPrefix(colName, "n__"))
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "'") && strings.HasSuffix(colExpr, "'") {
		return unquoteSQLLiteral(colExpr)
	}
	if val, ok := row[colExpr]; ok {
		return val
	}
	if memIsSignedASCIIDigits(colExpr) {
		if bi, ok := memParseExactBigInt(colExpr); ok {
			return memNormalizeExactIntValue(bi)
		}
	}
	if f, err := strconv.ParseFloat(colExpr, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return f
	}
	if strings.HasPrefix(colExpr, "element_at(") && strings.HasSuffix(colExpr, ", 1)") {
		inner := strings.TrimSpace(colExpr[len("element_at(") : len(colExpr)-len(", 1)")])
		elems := toStringSlice(resolveColumnValueMemoR85(row, inner, depth+1, memo))
		if len(elems) > 0 {
			return elems[0]
		}
		return nil
	}
	for _, pfx := range []string{
		"array_map(_x -> CAST(_x AS DOUBLE), ",
		"array_map(_x -> TRY_CAST(_x AS DOUBLE), ",
		"array_map(_x -> CAST(_x AS BIGINT), ",
		"array_map(_x -> TRY_CAST(_x AS BIGINT), ",
		"array_map(_x -> CAST(_x AS LARGEINT), ",
		"array_map(_x -> TRY_CAST(_x AS LARGEINT), ",
	} {
		if strings.HasPrefix(colExpr, pfx) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("array_map")) {
			inner := strings.TrimSpace(colExpr[len(pfx) : len(colExpr)-1])
			raw := resolveColumnValueMemoR85(row, inner, depth+1, memo)
			if raw == nil {
				return nil
			}
			isDouble := strings.Contains(pfx, "AS DOUBLE")
			elems := asSliceOrSingle(raw)
			if typed, okA := raw.([]any); okA {
				elems = typed
			}
			out := make([]any, 0, len(elems))
			for _, el := range elems {
				if el == nil {
					out = append(out, nil)
					continue
				}
				if !isDouble {
					if bi, ok := memParseExactBigInt(fmt.Sprintf("%v", el)); ok {
						out = append(out, memNormalizeExactIntValue(bi))
						continue
					}
					if fv, ok := toFloat(el); ok {
						out = append(out, int64(math.Trunc(fv)))
					} else {
						out = append(out, nil)
					}
					continue
				}
				if fv, ok := toFloat(el); ok {
					out = append(out, fv)
				} else {
					out = append(out, nil)
				}
			}
			return out
		}
	}
	if strings.HasPrefix(colExpr, "array_map(_el -> json_extract_string(_el, ") && strings.HasSuffix(colExpr, ")") {
		args := splitTopLevelArgs(colExpr[len("array_map(") : len(colExpr)-1])
		if len(args) == 2 {
			lambda := strings.TrimSpace(args[0])
			if strings.HasPrefix(lambda, "_el -> json_extract_string(_el,") && strings.HasSuffix(lambda, ")") {
				pathLit := strings.TrimSpace(lambda[len("_el -> json_extract_string(_el,") : len(lambda)-1])
				rawPath := unquoteSQLLiteral(pathLit)
				var out []any
				for _, elemJSON := range toStringSlice(resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)) {
					if v := extractJSONPathRawR62Mem(elemJSON, rawPath); v != nil {
						for _, sub := range asSliceOrSingle(v) {
							if sub != nil {
								out = append(out, sub)
							}
						}
					}
				}
				if len(out) == 0 {
					return nil
				}
				return out
			}
		}
	}
	if (strings.HasPrefix(colExpr, "ARRAY_RANGE(") || strings.HasPrefix(colExpr, "array_range(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_RANGE")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_RANGE(") : len(colExpr)-1])
		if len(args) == 2 {
			fLo := evalNumericExprMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo)
			fHi := evalNumericExprMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)
			if math.IsNaN(fLo) || math.IsNaN(fHi) || math.IsInf(fLo, 0) || math.IsInf(fHi, 0) || math.Abs(fLo) > 4e18 {
				return nil
			}
			if fHi <= fLo {
				return []any{}
			}
			lo := int64(math.Trunc(fLo))
			count := int64(math.Trunc(fHi - fLo))
			if count > 10001 {
				count = 10001
			}
			out := make([]any, 0, int(count))
			for i := int64(0); i < count; i++ {
				out = append(out, lo+i)
			}
			return out
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "array_filter(") && strings.HasSuffix(colExpr, ")") {
		args := splitTopLevelArgs(colExpr[len("array_filter(") : len(colExpr)-1])
		if len(args) == 2 {
			lambda := strings.TrimSpace(args[0])
			if arrowIdx := strings.Index(lambda, "->"); arrowIdx > 0 {
				varName := strings.TrimSpace(lambda[:arrowIdx])
				condSQL := strings.TrimSpace(lambda[arrowIdx+2:])
				var out []string
				for _, elemJSON := range toStringSlice(resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)) {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp[varName] = elemJSON
					if evalWhereExpr(cp, condSQL) {
						out = append(out, elemJSON)
					}
				}
				return out
			}
		}
	}
	if strings.HasPrefix(colExpr, "array_map(_x -> IPV4_STRING_TO_NUM_OR_NULL(_x), ") && strings.HasSuffix(colExpr, ")") {
		inner := strings.TrimSpace(colExpr[len("array_map(_x -> IPV4_STRING_TO_NUM_OR_NULL(_x), ") : len(colExpr)-1])
		var out []any
		for _, elem := range toStringSlice(resolveColumnValueMemoR85(row, inner, depth+1, memo)) {
			if ipNum, ok := parseIPv4SortUint32(elem); ok {
				out = append(out, int64(ipNum))
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	if strings.HasPrefix(strings.ToLower(colExpr), "array_map(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("array_map")) {
		args := splitTopLevelArgs(colExpr[len("array_map(") : len(colExpr)-1])
		if len(args) >= 2 {
			lambda := strings.TrimSpace(args[0])
			if arrowIdx := findTopLevelLambdaArrowR64(lambda); arrowIdx > 0 {
				paramPart := strings.TrimSpace(lambda[:arrowIdx])
				bodyExpr := strings.TrimSpace(lambda[arrowIdx+2:])
				var paramNames []string
				if strings.HasPrefix(paramPart, "(") && strings.HasSuffix(paramPart, ")") {
					for _, p := range strings.Split(paramPart[1:len(paramPart)-1], ",") {
						paramNames = append(paramNames, strings.TrimSpace(p))
					}
				} else {
					paramNames = []string{paramPart}
				}
				if len(paramNames) == len(args)-1 {
					arrElems := make([][]any, len(paramNames))
					minLen := -1
					for k := range paramNames {
						av := resolveColumnValueMemoR85(row, strings.TrimSpace(args[1+k]), depth+1, memo)
						if av == nil {
							return nil
						}
						var elems []any
						switch typed := av.(type) {
						case []any:
							elems = typed
						case []string:
							elems = make([]any, len(typed))
							for i, s := range typed {
								elems[i] = s
							}
						case []float64:
							elems = make([]any, len(typed))
							for i, f := range typed {
								elems[i] = f
							}
						default:
							elems = asSliceOrSingle(av)
						}
						arrElems[k] = elems
						if minLen < 0 || len(elems) < minLen {
							minLen = len(elems)
						}
					}
					out := make([]any, 0, max(0, minLen))
					for i := 0; i < minLen; i++ {
						cp := make(map[string]any, len(row)+len(paramNames))
						for k, v := range row {
							cp[k] = v
						}
						for k, pName := range paramNames {
							cp[pName] = arrElems[k][i]
						}
						if mv := resolveColumnValue(cp, bodyExpr); mv != nil {
							out = append(out, mv)
						}
					}
					return out
				}
			}
		}
	}
	if strings.HasPrefix(strings.ToUpper(colExpr), "ARRAY_FILTER(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_FILTER")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_FILTER(") : len(colExpr)-1])
		if len(args) == 2 {
			lambda := strings.TrimSpace(args[0])
			if arrowIdx := findTopLevelLambdaArrowR64(lambda); arrowIdx > 0 {
				paramName := strings.TrimSpace(lambda[:arrowIdx])
				bodyExpr := strings.TrimSpace(lambda[arrowIdx+2:])
				av := resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)
				if av == nil {
					return nil
				}
				elems := asSliceOrSingle(av)
				if typed, okA := av.([]any); okA {
					elems = typed
				}
				out := make([]any, 0, len(elems))
				for _, el := range elems {
					cp := make(map[string]any, len(row)+1)
					for k, v := range row {
						cp[k] = v
					}
					cp[paramName] = el
					if evalWhereExpr(cp, bodyExpr) {
						out = append(out, el)
					}
				}
				return out
			}
		}
	}
	if strings.HasPrefix(strings.ToUpper(colExpr), "ARRAY_FLATTEN(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_FLATTEN")) {
		inner := strings.TrimSpace(colExpr[len("ARRAY_FLATTEN(") : len(colExpr)-1])
		av := resolveColumnValueMemoR85(row, inner, depth+1, memo)
		if av == nil {
			return nil
		}
		var out []any
		var flatten func(v any)
		flatten = func(v any) {
			if v == nil {
				return
			}
			switch tv := v.(type) {
			case []any:
				for _, el := range tv {
					flatten(el)
				}
			case []string:
				for _, el := range tv {
					out = append(out, el)
				}
			case []float64:
				for _, el := range tv {
					out = append(out, el)
				}
			case []int64:
				for _, el := range tv {
					out = append(out, el)
				}
			case string:
				trimmed := strings.TrimSpace(tv)
				if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
					var parsed []any
					if json.Unmarshal([]byte(trimmed), &parsed) == nil {
						for _, el := range parsed {
							flatten(el)
						}
						return
					}
				}
				out = append(out, tv)
			default:
				out = append(out, tv)
			}
		}
		if sArr, ok := av.([]any); ok {
			for _, el := range sArr {
				flatten(el)
			}
		} else {
			flatten(av)
		}
		return out
	}
	if strings.HasPrefix(strings.ToUpper(colExpr), "ARRAY_SORT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_SORT")) {
		inner := strings.TrimSpace(colExpr[len("ARRAY_SORT(") : len(colExpr)-1])
		av := resolveColumnValueMemoR85(row, inner, depth+1, memo)
		if av == nil {
			return nil
		}
		var elems []any
		switch typed := av.(type) {
		case []any:
			elems = append([]any(nil), typed...)
		case []string:
			elems = make([]any, len(typed))
			for i, s := range typed {
				elems[i] = s
			}
		case []float64:
			elems = make([]any, len(typed))
			for i, f := range typed {
				elems[i] = f
			}
		default:
			elems = append([]any(nil), asSliceOrSingle(av)...)
		}
		sort.SliceStable(elems, func(i, j int) bool {
			if elems[i] == nil {
				return elems[j] != nil
			}
			if elems[j] == nil {
				return false
			}
			fi, oki := toFloat64(elems[i])
			fj, okj := toFloat64(elems[j])
			if oki && okj {
				return fi < fj
			}
			return fmt.Sprintf("%v", elems[i]) < fmt.Sprintf("%v", elems[j])
		})
		return elems
	}
	if strings.HasPrefix(strings.ToUpper(colExpr), "ELEMENT_AT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ELEMENT_AT")) {
		args := splitTopLevelArgs(colExpr[len("ELEMENT_AT(") : len(colExpr)-1])
		if len(args) == 2 {
			av := resolveColumnValueMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo)
			if av == nil {
				return nil
			}
			idxF, okIdx := toFloat64(resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo))
			if !okIdx {
				return nil
			}
			idx := int(idxF)
			elems := asSliceOrSingle(av)
			if typed, okA := av.([]any); okA {
				elems = typed
			}
			if idx > 0 && idx <= len(elems) {
				return elems[idx-1]
			}
			if idx < 0 && len(elems)+idx >= 0 {
				return elems[len(elems)+idx]
			}
			return nil
		}
	}
	if strings.HasPrefix(colExpr, "array_median(") && strings.HasSuffix(colExpr, ")") {
		inner := strings.TrimSpace(colExpr[len("array_median(") : len(colExpr)-1])
		elems := toStringSlice(resolveColumnValueMemoR85(row, inner, depth+1, memo))
		hasHex32 := false
		for _, e := range elems {
			if isHex32String(e) {
				hasHex32 = true
				break
			}
		}
		if hasHex32 {
			var hexes []string
			for _, e := range elems {
				if e != "" {
					hexes = append(hexes, strings.ToUpper(e))
				}
			}
			if len(hexes) == 0 {
				return nil
			}
			sort.Strings(hexes)
			mid := len(hexes) / 2
			if len(hexes)%2 == 1 {
				return hexes[mid]
			}
			biA, okA := new(big.Int).SetString(hexes[mid-1], 16)
			biB, okB := new(big.Int).SetString(hexes[mid], 16)
			if okA && okB {
				avg := new(big.Int).Rsh(new(big.Int).Add(biA, biB), 1)
				s := strings.ToUpper(avg.Text(16))
				if len(s) < 32 {
					s = strings.Repeat("0", 32-len(s)) + s
				}
				return s
			}
			return hexes[mid-1]
		}
		var nums []float64
		var strs []string
		for _, e := range elems {
			if f, ok := toFloat(e); ok {
				nums = append(nums, f)
			} else if e != "" {
				strs = append(strs, e)
			}
		}
		if len(nums) > 0 {
			sort.Float64s(nums)
			mid := len(nums) / 2
			if len(nums)%2 == 1 {
				return nums[mid]
			}
			return (nums[mid-1] + nums[mid]) / 2.0
		}
		if len(strs) > 0 {
			sort.Strings(strs)
			return strs[len(strs)/2]
		}
		return nil
	}
	if lowerExpr := strings.ToLower(colExpr); (strings.HasPrefix(lowerExpr, "array_min(") || strings.HasPrefix(lowerExpr, "array_max(") || strings.HasPrefix(lowerExpr, "array_avg(") || strings.HasPrefix(lowerExpr, "array_sum(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("array_min")) {
		fn := lowerExpr[:len("array_min")]
		inner := strings.TrimSpace(colExpr[len("array_min(") : len(colExpr)-1])
		rawResolved := resolveColumnValueMemoR85(row, inner, depth+1, memo)
		elems := toStringSlice(rawResolved)
		if len(elems) == 0 {
			return nil
		}
		if fn == "array_avg" || fn == "array_sum" {
			var sum float64
			var cnt int
			for _, e := range elems {
				if f, ok := toFloat(e); ok {
					sum += f
					cnt++
				}
			}
			if cnt == 0 {
				return nil
			}
			if fn == "array_avg" {
				return sum / float64(cnt)
			}
			return sum
		}
		isMax := fn == "array_max"
		if iSlice, okI := rawResolved.([]int64); okI && len(iSlice) > 0 {
			bestI := iSlice[0]
			for _, v := range iSlice[1:] {
				if (!isMax && v < bestI) || (isMax && v > bestI) {
					bestI = v
				}
			}
			return bestI
		}
		if fSlice, okF := rawResolved.([]float64); okF && len(fSlice) > 0 {
			bestF := fSlice[0]
			for _, v := range fSlice[1:] {
				if (!isMax && v < bestF) || (isMax && v > bestF) {
					bestF = v
				}
			}
			return bestF
		}
		isNumericMap, mapCastType := memArrayMapCastType(inner)
		isLargeIntMap := mapCastType == "LARGEINT"
		isBigIntMap := mapCastType == "BIGINT" || mapCastType == "INT"
		isDoubleMap := mapCastType == "DOUBLE"
		if aSlice, okA := rawResolved.([]any); okA && len(aSlice) > 0 && !isNumericMap {
			var bestAny any
			hasAny := false
			for _, el := range aSlice {
				if el == nil {
					continue
				}
				if !hasAny || (!isMax && compareAny(el, bestAny) < 0) || (isMax && compareAny(el, bestAny) > 0) {
					bestAny = el
					hasAny = true
				}
			}
			if hasAny {
				return bestAny
			}
		}
		best := elems[0]
		for _, e := range elems[1:] {
			var cmp int
			if isNumericMap {
				if biE, okE := memParseExactBigInt(e); okE {
					if biB, okB := memParseExactBigInt(best); okB {
						cmp = biE.Cmp(biB)
					} else {
						cmp = compareAny(e, best)
					}
				} else if fE, okFE := toFloat(e); okFE {
					if fB, okFB := toFloat(best); okFB {
						cmp = compareFloats(fE, fB)
					} else {
						cmp = compareAny(e, best)
					}
				} else {
					cmp = compareAny(e, best)
				}
			} else if ipE, okE := parseIPv4SortUint32(e); okE {
				if ipBest, okBest := parseIPv4SortUint32(best); okBest {
					if ipE < ipBest {
						cmp = -1
					} else if ipE > ipBest {
						cmp = 1
					}
				} else {
					cmp = compareAny(e, best)
				}
			} else {
				cmp = compareAny(e, best)
			}
			if (!isMax && cmp < 0) || (isMax && cmp > 0) {
				best = e
			}
		}
		if isLargeIntMap {
			if bi, ok := memParseExactBigInt(best); ok {
				return memNormalizeExactIntValue(bi)
			}
		}
		if isBigIntMap {
			if iv, ok := toInt64(best); ok {
				return iv
			}
		}
		if isDoubleMap {
			if fv, ok := toFloat(best); ok {
				return fv
			}
		}
		return best
	}
	if strings.HasPrefix(colExpr, "COALESCE(") && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("COALESCE(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		for i, rawArg := range args {
			arg := strings.TrimSpace(rawArg)
			if strings.EqualFold(arg, "NULL") {
				continue
			}
			if v := resolveColumnValueMemoR85(row, arg, depth+1, memo); v != nil && fmt.Sprintf("%v", v) != "" {
				return v
			}
			if strings.HasPrefix(arg, "'") && strings.HasSuffix(arg, "'") {
				lit := unquoteSQLLiteral(arg)
				if lit != "" || i == len(args)-1 {
					return lit
				}
			} else if memIsSignedASCIIDigits(arg) {
				if bi, ok := memParseExactBigInt(arg); ok {
					return memNormalizeExactIntValue(bi)
				}
			} else if f, err := strconv.ParseFloat(arg, 64); err == nil {
				return f
			} else if i == len(args)-1 && (strings.EqualFold(arg, "TRUE") || strings.EqualFold(arg, "FALSE")) {
				return strings.EqualFold(arg, "TRUE")
			} else if isArithmeticSQLExpr(arg) && !hasUnwrappedNullColumnRef(row, arg) && !hasNullArithmeticOperandR63Mem(row, arg) {
				if fv := evalNumericExprMemoR85(row, arg, depth+1, memo); !math.IsNaN(fv) && !math.IsInf(fv, 0) {
					return fv
				}
			}
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "HEX(IPV6_STRING_TO_NUM_OR_NULL(") && strings.HasSuffix(colExpr, "))") && hasMatchingOuterParens(colExpr, 3) {
		inner := colExpr[len("HEX(IPV6_STRING_TO_NUM_OR_NULL(") : len(colExpr)-2]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					s := strings.TrimSpace(fmt.Sprintf("%v", elem))
					if strings.Contains(s, ":") {
						if ip := net.ParseIP(s); ip != nil {
							if ip16 := ip.To16(); len(ip16) == 16 {
								out = append(out, strings.ToUpper(hex.EncodeToString(ip16)))
							}
						}
					}
				}
				if len(out) == 0 {
					return nil
				}
				return out
			default:
				s := strings.TrimSpace(fmt.Sprintf("%v", v))
				if strings.Contains(s, ":") {
					if ip := net.ParseIP(s); ip != nil {
						if ip16 := ip.To16(); len(ip16) == 16 {
							return strings.ToUpper(hex.EncodeToString(ip16))
						}
					}
				}
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "HEX(") || strings.HasPrefix(colExpr, "hex(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, 3) {
		inner := colExpr[len("HEX(") : len(colExpr)-1]
		formatHexInt := func(iv int64) string {
			if iv >= 0 {
				return strings.ToUpper(strconv.FormatInt(iv, 16))
			}
			twoPow64 := new(big.Int).Lsh(big.NewInt(1), 64)
			return strings.ToUpper(new(big.Int).Add(big.NewInt(iv), twoPow64).Text(16))
		}
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			if rawBytes, okB := v.([]byte); okB {
				return strings.ToUpper(hex.EncodeToString(rawBytes))
			}
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					if rb, okB := elem.([]byte); okB {
						out = append(out, strings.ToUpper(hex.EncodeToString(rb)))
					} else if iv, ok := toInt64(elem); ok {
						out = append(out, formatHexInt(iv))
					}
				}
				if len(out) == 0 {
					return nil
				}
				return out
			default:
				if iv, ok := toInt64(v); ok {
					return formatHexInt(iv)
				}
			}
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "IPV4_STRING_TO_NUM_OR_NULL(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("IPV4_STRING_TO_NUM_OR_NULL")) {
		inner := colExpr[len("IPV4_STRING_TO_NUM_OR_NULL(") : len(colExpr)-1]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					s := strings.TrimSpace(fmt.Sprintf("%v", elem))
					if !strings.Contains(s, ":") {
						if ip := net.ParseIP(s); ip != nil {
							if ip4 := ip.To4(); ip4 != nil {
								out = append(out, int64(uint32(ip4[0])<<24|uint32(ip4[1])<<16|uint32(ip4[2])<<8|uint32(ip4[3])))
							}
						}
					}
				}
				if len(out) == 0 {
					return nil
				}
				return out
			default:
				s := strings.TrimSpace(fmt.Sprintf("%v", v))
				if !strings.Contains(s, ":") {
					if ip := net.ParseIP(s); ip != nil {
						if ip4 := ip.To4(); ip4 != nil {
							return int64(uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3]))
						}
					}
				}
			}
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "CHAR_LENGTH(") && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("CHAR_LENGTH(") : len(colExpr)-1]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					if elem != nil {
						out = append(out, int64(len([]rune(fmt.Sprintf("%v", elem)))))
					}
				}
				return out
			default:
				return int64(len([]rune(fmt.Sprintf("%v", v))))
			}
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "json_extract_string(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("json_extract_string")) {
		args := splitTopLevelArgs(colExpr[len("json_extract_string(") : len(colExpr)-1])
		if len(args) == 2 {
			res := evalJSONExtractArgsR67Mem(row, args[0], args[1])
			if rv, ok := res.(map[string]any); ok {
				if b, err := json.Marshal(rv); err == nil {
					return string(b)
				}
			}
			return res
		}
	}
	if strings.HasPrefix(colExpr, "json_extract(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("json_extract")) {
		args := splitTopLevelArgs(colExpr[len("json_extract(") : len(colExpr)-1])
		if len(args) == 2 {
			return evalJSONExtractArgsR67Mem(row, args[0], args[1])
		}
	}
	isCastDoc := strings.HasPrefix(colExpr, "CAST(`_doc`") && hasMatchingOuterParens(colExpr, 4)
	isTryCastDoc := strings.HasPrefix(colExpr, "TRY_CAST(`_doc`") && hasMatchingOuterParens(colExpr, 8)
	if isCastDoc || isTryCastDoc {
		asIdx := strings.LastIndex(colExpr, " AS ")
		if asIdx > 0 {
			prefixLen := len("CAST(`_doc`")
			if isTryCastDoc {
				prefixLen = len("TRY_CAST(`_doc`")
			}
			pathPart := colExpr[prefixLen:asIdx]
			var segs []string
			for _, p := range strings.Split(pathPart, "['") {
				p = strings.TrimSuffix(p, "']")
				if p != "" {
					p = strings.ReplaceAll(p, "''", "'")
					p = strings.ReplaceAll(p, `\\`, `\`)
					segs = append(segs, p)
				}
			}
			srcStr, _ := row["_source"].(string)
			if docVal, hasDoc := row["_doc"]; hasDoc && docVal != nil {
				if docStr, ok := docVal.(string); ok {
					srcStr = docStr
				} else if docBytes, err := json.Marshal(docVal); err == nil {
					srcStr = string(docBytes)
				}
			}
			res := extractJSONPathFromStr(srcStr, segs)
			if res == nil && len(segs) == 1 && segs[0] == "_ignored" {
				res = row["_ignored"]
			}
			if res != nil {
				if strings.HasSuffix(colExpr, " AS LARGEINT)") {
					return memCoerceSQLLargeInt(res)
				} else if strings.HasSuffix(colExpr, " AS BIGINT)") {
					if iv, ok := toInt64(res); ok {
						return iv
					}
					if s, ok := res.(string); ok {
						if ms, ok := schema.ParseESDateToEpochMillis(s, time.Now().UTC()); ok {
							return ms
						}
					}
					if isTryCastDoc {
						return nil
					}
				} else if strings.HasSuffix(colExpr, " AS DOUBLE)") {
					if fv, ok := toFloat(res); ok {
						return fv
					}
					if isTryCastDoc {
						return nil
					}
				} else if strings.HasSuffix(colExpr, " AS ARRAY<STRING>)") {
					return memCoerceVariantToArrayOfString(res)
				} else if strings.HasSuffix(colExpr, " AS ARRAY<LARGEINT>)") {
					return toStringSlice(memCoerceSQLLargeInt(res))
				} else if strings.HasSuffix(colExpr, " AS ARRAY<FLOAT>)") || strings.HasSuffix(colExpr, " AS ARRAY<DOUBLE>)") {
					return memCoerceArrayOfFloat(res)
				} else if strings.HasSuffix(colExpr, " AS BOOLEAN)") {
					switch res.(type) {
					case []any, []string:
						var out []any
						for _, elem := range asSliceOrSingle(res) {
							if bv, ok := coerceSQLBool(elem); ok {
								out = append(out, bv)
							}
						}
						if len(out) == 0 {
							return nil
						}
						return out
					default:
						if bv, ok := coerceSQLBool(res); ok {
							return bv
						}
						return nil
					}
				}
			}
			return res
		}
	}
	if strings.HasPrefix(asciiLowerSQLR90(colExpr), "array_size(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("array_size")) {
		inner := colExpr[len("array_size(") : len(colExpr)-1]
		val := resolveColumnValueMemoR85(row, inner, depth+1, memo)
		if val == nil {
			return int64(0)
		}
		if fSlice, ok := val.([]float64); ok {
			return int64(len(fSlice))
		}
		return int64(len(toStringSlice(val)))
	}
	if (strings.HasPrefix(colExpr, "SPLIT_PART(") || strings.HasPrefix(colExpr, "split_part(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("SPLIT_PART(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 3 {
			strVal := resolveColumnValueMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo)
			delim := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			idx, err := strconv.Atoi(strings.TrimSpace(args[2]))
			if strVal != nil && err == nil && idx >= 1 {
				rawStr := fmt.Sprintf("%v", strVal)
				if delim != "" && !strings.Contains(rawStr, delim) {
					if idx == 1 {
						return rawStr
					}
					return nil
				}
				parts := strings.Split(rawStr, delim)
				if idx <= len(parts) {
					return strings.TrimSpace(parts[idx-1])
				}
				return nil
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "LPAD(") || strings.HasPrefix(colExpr, "lpad(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("LPAD(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 3 {
			strVal := resolveColumnValueMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo)
			targetLen, err := strconv.Atoi(strings.TrimSpace(args[1]))
			padStr := unquoteSQLLiteral(strings.TrimSpace(args[2]))
			if strVal != nil && err == nil && targetLen >= 0 {
				s := fmt.Sprintf("%v", strVal)
				if len(s) >= targetLen {
					return s[:targetLen]
				}
				if padStr == "" {
					return s
				}
				need := targetLen - len(s)
				var sb strings.Builder
				sb.Grow(targetLen)
				for sb.Len() < need {
					rem := need - sb.Len()
					if rem >= len(padStr) {
						sb.WriteString(padStr)
					} else {
						sb.WriteString(padStr[:rem])
					}
				}
				sb.WriteString(s)
				return sb.String()
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "IF(") || strings.HasPrefix(colExpr, "if(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("IF(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 3 {
			chosen := strings.TrimSpace(args[2])
			if evalWhereExprMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo) {
				chosen = strings.TrimSpace(args[1])
			}
			if strings.EqualFold(chosen, "NULL") {
				return nil
			}
			return resolveColumnValueMemoR85(row, chosen, depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "LOCATE(") || strings.HasPrefix(colExpr, "locate(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("LOCATE(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			sub := unquoteSQLLiteral(strings.TrimSpace(args[0]))
			strVal := resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)
			if strVal != nil {
				idx := strings.Index(fmt.Sprintf("%v", strVal), sub)
				if idx < 0 {
					return int64(0)
				}
				return int64(idx + 1)
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "SUBSTRING(") || strings.HasPrefix(colExpr, "substring(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("SUBSTRING(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 || len(args) == 3 {
			strVal := resolveColumnValueMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo)
			if strVal != nil {
				s := fmt.Sprintf("%v", strVal)
				pos := int(evalNumericExprMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo))
				if pos < 1 {
					pos = 1
				}
				if pos > len(s) {
					return ""
				}
				sub := s[pos-1:]
				if len(args) == 3 {
					length := int(evalNumericExprMemoR85(row, strings.TrimSpace(args[2]), depth+1, memo))
					if length <= 0 {
						return ""
					}
					if length < len(sub) {
						sub = sub[:length]
					}
				}
				return sub
			}
		}
		return nil
	}
	if strings.HasPrefix(colExpr, "ST_Distance_Sphere(") && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("ST_Distance_Sphere(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 4 {
			tLon, errLon := strconv.ParseFloat(strings.TrimSpace(args[2]), 64)
			tLat, errLat := strconv.ParseFloat(strings.TrimSpace(args[3]), 64)
			if errLon == nil && errLat == nil {
				lonExpr := strings.TrimSpace(args[0])
				docIdx := strings.Index(lonExpr, "CAST(`_doc`")
				docPfxLen := len("CAST(`_doc`")
				if tryIdx := strings.Index(lonExpr, "TRY_CAST(`_doc`"); tryIdx >= 0 && (docIdx < 0 || tryIdx < docIdx) {
					docIdx = tryIdx
					docPfxLen = len("TRY_CAST(`_doc`")
				}
				if docIdx >= 0 {
					docSub := lonExpr[docIdx:]
					if asIdx := strings.Index(docSub, " AS "); asIdx > 0 {
						pathPart := docSub[docPfxLen:asIdx]
						var segs []string
						for _, p := range strings.Split(pathPart, "['") {
							p = strings.TrimSuffix(p, "']")
							if p != "" {
								p = strings.ReplaceAll(p, "''", "'")
								p = strings.ReplaceAll(p, `\\`, `\`)
								segs = append(segs, p)
							}
						}
						if len(segs) > 1 && segs[len(segs)-1] == "lon" {
							segs = segs[:len(segs)-1]
						}
						srcStr, _ := row["_source"].(string)
						if srcStr == "" {
							srcStr = string(memExtractRawDocJSON(row))
						}
						if srcStr != "" {
							var doc map[string]any
							if json.Unmarshal([]byte(srcStr), &doc) == nil {
								pts := collectGeoPointsAtPath(doc, segs)
								if len(pts) > 0 {
									minDist := math.MaxFloat64
									for _, pt := range pts {
										var d float64
										if pt[0] != tLat || pt[1] != tLon {
											qLat, qLon := painless.QuantizeLuceneGeoPoint(pt[0], pt[1])
											d = haversineDistanceMeters(tLat, tLon, qLat, qLon)
										}
										if d < minDist {
											minDist = d
										}
									}
									return minDist
								}
							}
						}
					}
				}
				lonVal := resolveColumnValueMemoR85(row, lonExpr, depth+1, memo)
				latVal := resolveColumnValueMemoR85(row, strings.TrimSpace(args[1]), depth+1, memo)
				if lonF, ok1 := toFloat(lonVal); ok1 {
					if latF, ok2 := toFloat(latVal); ok2 {
						if latF == tLat && lonF == tLon {
							return 0.0
						}
						qLat, qLon := painless.QuantizeLuceneGeoPoint(latF, lonF)
						return haversineDistanceMeters(tLat, tLon, qLat, qLon)
					}
				}
			}
		}
		return nil
	}
	upColExpr := asciiUpperSQLR89(colExpr)
	if (strings.HasPrefix(upColExpr, "COSINE_DISTANCE(") ||
		strings.HasPrefix(upColExpr, "L2_DISTANCE(") ||
		strings.HasPrefix(upColExpr, "INNER_PRODUCT(") ||
		strings.HasPrefix(upColExpr, "L2_DISTANCE_APPROXIMATE(") ||
		strings.HasPrefix(upColExpr, "INNER_PRODUCT_APPROXIMATE(")) && strings.HasSuffix(colExpr, ")") {
		isL2 := strings.HasPrefix(upColExpr, "L2_DISTANCE(") || strings.HasPrefix(upColExpr, "L2_DISTANCE_APPROXIMATE(")
		isIP := strings.HasPrefix(upColExpr, "INNER_PRODUCT(") || strings.HasPrefix(upColExpr, "INNER_PRODUCT_APPROXIMATE(")
		openParen := strings.IndexByte(colExpr, '(')
		inner := colExpr[openParen+1 : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			docVec := resolveVectorValue(row, args[0])
			qVec := parseVectorLiteral(args[1])
			if len(qVec) == 0 {
				qVec = resolveVectorValue(row, args[1])
			}
			if len(docVec) > 0 && len(docVec) == len(qVec) {
				if isL2 {
					return computeL2Distance(docVec, qVec)
				}
				if isIP {
					return computeInnerProduct(docVec, qVec)
				}
				return computeCosineDistance(docVec, qVec)
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "lower(") || strings.HasPrefix(colExpr, "LOWER(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("lower")) {
		inner := colExpr[len("lower(") : len(colExpr)-1]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					out = append(out, strings.ToLower(fmt.Sprintf("%v", elem)))
				}
				return out
			default:
				return strings.ToLower(fmt.Sprintf("%v", v))
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "upper(") || strings.HasPrefix(colExpr, "UPPER(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("upper(") : len(colExpr)-1]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					out = append(out, strings.ToUpper(fmt.Sprintf("%v", elem)))
				}
				return out
			default:
				return strings.ToUpper(fmt.Sprintf("%v", v))
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "trim(") || strings.HasPrefix(colExpr, "TRIM(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("trim(") : len(colExpr)-1]
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					out = append(out, strings.TrimSpace(fmt.Sprintf("%v", elem)))
				}
				return out
			default:
				return strings.TrimSpace(fmt.Sprintf("%v", v))
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "FROM_UNIXTIME(") || strings.HasPrefix(colExpr, "from_unixtime(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("FROM_UNIXTIME")) {
		inner := strings.TrimSpace(colExpr[len("FROM_UNIXTIME(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 1 {
			return memEvalFromUnixtime(row, args[0])
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "CONVERT_TZ(") || strings.HasPrefix(colExpr, "convert_tz(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("CONVERT_TZ")) {
		inner := strings.TrimSpace(colExpr[len("CONVERT_TZ(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 3 {
			return memEvalConvertTZMemoR85(row, args[0], args[1], args[2], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "DATE_TRUNC(") || strings.HasPrefix(colExpr, "date_trunc(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("DATE_TRUNC")) {
		inner := strings.TrimSpace(colExpr[len("DATE_TRUNC(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			return memEvalDateTruncMemoR85(row, args[0], args[1], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "DAYS_ADD(") || strings.HasPrefix(colExpr, "days_add(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("DAYS_ADD")) {
		inner := strings.TrimSpace(colExpr[len("DAYS_ADD(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			return memEvalDaysAddR79MemoR85(row, args[0], args[1], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "SECONDS_ADD(") || strings.HasPrefix(colExpr, "seconds_add(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("SECONDS_ADD")) {
		inner := strings.TrimSpace(colExpr[len("SECONDS_ADD(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			return memEvalSecondsAddMemoR85(row, args[0], args[1], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "TIMESTAMPDIFF(") || strings.HasPrefix(colExpr, "timestampdiff(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("TIMESTAMPDIFF")) {
		inner := strings.TrimSpace(colExpr[len("TIMESTAMPDIFF(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 3 {
			return memEvalTimestampDiffMemoR85(row, args[0], args[1], args[2], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "UNIX_TIMESTAMP(") || strings.HasPrefix(colExpr, "unix_timestamp(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("UNIX_TIMESTAMP")) {
		inner := strings.TrimSpace(colExpr[len("UNIX_TIMESTAMP(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 1 {
			return memEvalUnixTimestampMemoR85(row, args[0], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "MICROSECOND(") || strings.HasPrefix(colExpr, "microsecond(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("MICROSECOND")) {
		inner := strings.TrimSpace(colExpr[len("MICROSECOND(") : len(colExpr)-1])
		args := splitTopLevelArgs(inner)
		if len(args) == 1 {
			return memEvalMicrosecondMemoR85(row, args[0], depth+1, memo)
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "DATE_FORMAT(") || strings.HasPrefix(colExpr, "date_format(")) && strings.HasSuffix(colExpr, ")") {
		inner := colExpr[len("DATE_FORMAT(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		if len(args) == 2 {
			tsArg := strings.TrimSpace(args[0])
			fmtStr := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			if (strings.HasPrefix(tsArg, "FROM_UNIXTIME(") || strings.HasPrefix(tsArg, "from_unixtime(")) && strings.HasSuffix(tsArg, ")") {
				tsArg = strings.TrimSpace(tsArg[len("FROM_UNIXTIME(") : len(tsArg)-1])
			}
			rawVal := resolveColumnValueMemoR85(row, tsArg, depth+1, memo)
			if rawVal == nil && isArithmeticSQLExpr(tsArg) {
				rawVal = evalNumericExprMemoR85(row, tsArg, depth+1, memo)
			}
			if rawVal != nil {
				var t time.Time
				hasTime := false
				if fv, ok := toFloat(rawVal); ok {
					if fv > 1e11 || fv < -1e11 {
						t = time.UnixMilli(int64(fv)).UTC()
					} else {
						sec := int64(math.Floor(fv))
						nsec := int64(math.Round((fv - float64(sec)) * 1e9))
						t = time.Unix(sec, nsec).UTC()
					}
					hasTime = true
				} else if sv, ok := rawVal.(string); ok {
					if ms, ok := schema.ParseESDateToEpochMillis(sv, time.Now().UTC()); ok {
						t = time.UnixMilli(ms).UTC()
						hasTime = true
					}
				}
				if hasTime {
					var out strings.Builder
					for i := 0; i < len(fmtStr); i++ {
						if fmtStr[i] == '%' && i+1 < len(fmtStr) {
							i++
							switch fmtStr[i] {
							case 'Y':
								out.WriteString(t.Format("2006"))
							case 'm':
								out.WriteString(t.Format("01"))
							case 'd':
								out.WriteString(t.Format("02"))
							case 'H':
								out.WriteString(t.Format("15"))
							case 'i':
								out.WriteString(t.Format("04"))
							case 's':
								out.WriteString(t.Format("05"))
							case 'T':
								out.WriteString(t.Format("15:04:05"))
							case 'F':
								out.WriteString(t.Format("2006-01-02"))
							case 'f':
								_, _ = fmt.Fprintf(&out, "%06d", t.Nanosecond()/1000)
							case '%':
								out.WriteByte('%')
							default:
								out.WriteByte('%')
								out.WriteByte(fmtStr[i])
							}
						} else {
							out.WriteByte(fmtStr[i])
						}
					}
					return out.String()
				}
			}
		}
		return nil
	}
	if (strings.HasPrefix(colExpr, "CONCAT(") || strings.HasPrefix(colExpr, "concat(")) && strings.HasSuffix(colExpr, ")") && !strings.Contains(colExpr, "'\\x1f'") {
		inner := colExpr[len("CONCAT(") : len(colExpr)-1]
		args := splitTopLevelArgs(inner)
		var sb strings.Builder
		for _, a := range args {
			v := resolveColumnValueMemoR85(row, strings.TrimSpace(a), depth+1, memo)
			if v == nil {
				return nil
			}
			_, _ = fmt.Fprintf(&sb, "%v", v)
		}
		return sb.String()
	}
	if (strings.HasPrefix(colExpr, "LENGTH(") || strings.HasPrefix(colExpr, "CHAR_LENGTH(")) && strings.HasSuffix(colExpr, ")") {
		isCharLen := strings.HasPrefix(colExpr, "CHAR_LENGTH(")
		prefixLen := len("LENGTH(")
		if isCharLen {
			prefixLen = len("CHAR_LENGTH(")
		}
		inner := colExpr[prefixLen : len(colExpr)-1]
		measureStr := func(s string) int64 {
			if isCharLen {
				return int64(utf8.RuneCountInString(s))
			}
			return int64(len(s))
		}
		if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
			switch sliceVal := v.(type) {
			case []any, []string:
				var out []any
				for _, elem := range asSliceOrSingle(sliceVal) {
					if elem != nil {
						out = append(out, measureStr(fmt.Sprintf("%v", elem)))
					}
				}
				return out
			default:
				return measureStr(fmt.Sprintf("%v", v))
			}
		}
		return nil
	}
	jsonCastPfxLen := 0
	if strings.HasPrefix(colExpr, "CAST(") && !strings.HasPrefix(colExpr, "CAST(`_doc`") {
		jsonCastPfxLen = len("CAST(")
	} else if strings.HasPrefix(colExpr, "TRY_CAST(") && !strings.HasPrefix(colExpr, "TRY_CAST(`_doc`") {
		jsonCastPfxLen = len("TRY_CAST(")
	}
	if jsonCastPfxLen > 0 {
		if asJSONIdx := strings.Index(colExpr, " AS JSON)["); asJSONIdx > jsonCastPfxLen && strings.HasSuffix(colExpr, "]") && findTopLevelOp(colExpr, " AS ") < 0 {
			innerVar := strings.TrimSpace(colExpr[jsonCastPfxLen:asJSONIdx])
			pathPart := colExpr[asJSONIdx+len(" AS JSON)"):]
			rawVal := resolveColumnValueMemoR85(row, innerVar, depth+1, memo)
			if rawVal == nil {
				return nil
			}
			var rawStr string
			switch rv := rawVal.(type) {
			case string:
				rawStr = rv
			default:
				if jb, err := json.Marshal(rv); err == nil {
					rawStr = string(jb)
				}
			}
			var segs []string
			for _, p := range strings.Split(pathPart, "['") {
				p = strings.TrimSuffix(p, "']")
				if p != "" {
					p = strings.ReplaceAll(p, "''", "'")
					p = strings.ReplaceAll(p, `\\`, `\`)
					segs = append(segs, p)
				}
			}
			return extractJSONPathFromStr(rawStr, segs)
		}
	}
	isCastCol := strings.HasPrefix(colExpr, "CAST(") && !strings.HasPrefix(colExpr, "CAST(`_doc`") && hasMatchingOuterParens(colExpr, 4)
	isTryCastCol := strings.HasPrefix(colExpr, "TRY_CAST(") && !strings.HasPrefix(colExpr, "TRY_CAST(`_doc`") && hasMatchingOuterParens(colExpr, 8)
	if isCastCol || isTryCastCol {
		castPfxLen := len("CAST(")
		if isTryCastCol {
			castPfxLen = len("TRY_CAST(")
		}
		if innerDT, isDT := trimDateTimeCastInnerR64Mem(colExpr, castPfxLen); isDT {
			v := resolveColumnValueMemoR85(row, innerDT, depth+1, memo)
			if v == nil {
				return nil
			}
			y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(v)
			if !ok {
				return nil
			}
			return time.Date(y, m, d, hh, mm, ss, ns, time.UTC).Format("2006-01-02 15:04:05.000000")
		}
		if strings.HasSuffix(colExpr, " AS LARGEINT)") {
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS LARGEINT)")])
			if bi, ok := memParseExactBigInt(inner); ok {
				return memNormalizeExactIntValue(bi)
			}
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				return memCoerceSQLLargeInt(v)
			}
			return nil
		}
		if strings.HasSuffix(colExpr, " AS DOUBLE)") {
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS DOUBLE)")])
			if f, err := strconv.ParseFloat(inner, 64); err == nil {
				return f
			}
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				switch v.(type) {
				case []any, []string:
					var out []any
					for _, elem := range asSliceOrSingle(v) {
						if f, ok := toFloat(elem); ok {
							out = append(out, f)
						}
					}
					if len(out) == 0 {
						return nil
					}
					return out
				default:
					if f, ok := toFloat(v); ok {
						return f
					}
				}
			}
			if isArithmeticSQLExpr(inner) || strings.Contains(inner, "CASE WHEN") {
				if hasUnwrappedNullColumnRef(row, inner) || hasNullArithmeticOperandWithRowMemoR85(row, inner, depth+1, memo) {
					return nil
				}
				return evalNumericExprMemoR85(row, inner, depth+1, memo)
			}
			return nil
		}
		if strings.HasSuffix(colExpr, " AS BIGINT)") {
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS BIGINT)")])
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				switch v.(type) {
				case []any, []string:
					var out []any
					for _, elem := range asSliceOrSingle(v) {
						if iv, ok := toInt64(elem); ok {
							out = append(out, iv)
						} else if f, ok := toFloat(elem); ok {
							out = append(out, int64(f))
						} else if !isTryCastCol {
							if s, ok := elem.(string); ok {
								if ms, ok := schema.ParseESDateToEpochMillis(s, time.Now().UTC()); ok {
									out = append(out, ms)
								}
							}
						}
					}
					if len(out) == 0 {
						return nil
					}
					return out
				default:
					if iv, ok := toInt64(v); ok {
						return iv
					}
					if f, ok := toFloat(v); ok {
						if strings.Contains(inner, "UNIX_TIMESTAMP(") || strings.Contains(inner, "TIMESTAMPDIFF(") {
							return int64(math.Round(f))
						}
						return int64(f)
					}
					if !isTryCastCol {
						if s, ok := v.(string); ok {
							if ms, ok := schema.ParseESDateToEpochMillis(s, time.Now().UTC()); ok {
								return ms
							}
						}
					}
				}
			}
			if isArithmeticSQLExpr(inner) {
				if hasUnwrappedNullColumnRef(row, inner) || hasNullArithmeticOperandWithRowMemoR85(row, inner, depth+1, memo) {
					return nil
				}
				num := evalNumericExprMemoR85(row, inner, depth+1, memo)
				if strings.Contains(inner, "UNIX_TIMESTAMP(") || strings.Contains(inner, "TIMESTAMPDIFF(") {
					return int64(math.Round(num))
				}
				return int64(num)
			}
			return nil
		}
		if strings.HasSuffix(colExpr, " AS INT)") {
			if strings.HasPrefix(colExpr, "CAST(COALESCE(") && strings.HasSuffix(colExpr, ", FALSE) AS INT)") {
				innerCond := colExpr[len("CAST(COALESCE(") : len(colExpr)-len(", FALSE) AS INT)")]
				if evalWhereExpr(row, innerCond) {
					return int64(1)
				}
				return int64(0)
			}
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS INT)")])
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				switch v.(type) {
				case []any, []string:
					var out []any
					for _, elem := range asSliceOrSingle(v) {
						if f, ok := toFloat(elem); ok {
							out = append(out, int64(f))
						}
					}
					if len(out) == 0 {
						return nil
					}
					return out
				default:
					if f, ok := toFloat(v); ok {
						return int64(f)
					}
				}
			}
			if isArithmeticSQLExpr(inner) || strings.Contains(inner, "CASE WHEN") {
				if hasUnwrappedNullColumnRef(row, inner) || hasNullArithmeticOperandWithRowMemoR85(row, inner, depth+1, memo) {
					return nil
				}
				return int64(evalNumericExprMemoR85(row, inner, depth+1, memo))
			}
			return nil
		}
		if strings.HasSuffix(colExpr, " AS STRING)") {
			inner := colExpr[castPfxLen : len(colExpr)-len(" AS STRING)")]
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				switch tv := v.(type) {
				case []any, []string:
					var out []any
					for _, elem := range asSliceOrSingle(v) {
						if elem != nil {
							out = append(out, fmt.Sprintf("%v", elem))
						}
					}
					if len(out) == 0 {
						return nil
					}
					return out
				case float64:
					if isArithmeticSQLExpr(inner) && !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv == math.Trunc(tv) {
						return strconv.FormatInt(int64(tv), 10)
					}
					return fmt.Sprintf("%v", v)
				default:
					return fmt.Sprintf("%v", v)
				}
			}
			return nil
		}
		if strings.HasSuffix(colExpr, " AS ARRAY<STRING>)") {
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS ARRAY<STRING>)")])
			if inner == "[]" {
				return []string{}
			}
			return coerceCastArrayOfStringR62Mem(resolveColumnValueMemoR85(row, inner, depth+1, memo))
		}
		if strings.HasSuffix(colExpr, " AS ARRAY<LARGEINT>)") {
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(" AS ARRAY<LARGEINT>)")])
			return toStringSlice(memCoerceSQLLargeInt(resolveColumnValueMemoR85(row, inner, depth+1, memo)))
		}
		if strings.HasSuffix(colExpr, " AS ARRAY<FLOAT>)") || strings.HasSuffix(colExpr, " AS ARRAY<DOUBLE>)") {
			suffix := " AS ARRAY<FLOAT>)"
			if strings.HasSuffix(colExpr, " AS ARRAY<DOUBLE>)") {
				suffix = " AS ARRAY<DOUBLE>)"
			}
			inner := strings.TrimSpace(colExpr[castPfxLen : len(colExpr)-len(suffix)])
			if strings.HasPrefix(inner, "[") && strings.HasSuffix(inner, "]") {
				if vec := parseVectorLiteral(inner); len(vec) > 0 {
					return vec
				}
				return nil
			}
			return memCoerceArrayOfFloat(resolveColumnValueMemoR85(row, inner, depth+1, memo))
		}
		if strings.HasSuffix(colExpr, " AS BOOLEAN)") {
			inner := colExpr[castPfxLen : len(colExpr)-len(" AS BOOLEAN)")]
			if v := resolveColumnValueMemoR85(row, inner, depth+1, memo); v != nil {
				switch v.(type) {
				case []any, []string:
					var out []any
					for _, elem := range asSliceOrSingle(v) {
						if bv, ok := coerceSQLBool(elem); ok {
							out = append(out, bv)
						}
					}
					if len(out) == 0 {
						return nil
					}
					return out
				default:
					if bv, ok := coerceSQLBool(v); ok {
						return bv
					}
					return nil
				}
			}
			return nil
		}
	}
	if trimmedCase := trimOuterParens(colExpr); len(trimmedCase) > len("CASE WHEN ")+len(" END") && strings.HasPrefix(trimmedCase, "CASE WHEN ") && strings.HasSuffix(trimmedCase, " END") {
		return evalCaseWhenValueMemoR85(row, trimmedCase, depth+1, memo)
	}
	if v, handled := evalColumnFuncR63MemMemoR85(row, colExpr, depth+1, memo); handled {
		return v
	}
	if v, handled := evalColumnFuncR62Mem(row, colExpr); handled {
		return v
	}
	if isArithmeticSQLExpr(colExpr) {
		if hasUnwrappedNullColumnRefMemoR85(row, colExpr, depth+1, memo) || hasNullArithmeticOperandWithRowMemoR85(row, colExpr, depth+1, memo) {
			return nil
		}
		return evalNumericExprMemoR85(row, colExpr, depth+1, memo)
	}
	return nil
}

func evalCaseWhenBranchValMemoR85(row map[string]any, branchExpr string, depth int, memo *memExprEvalMemoR85) any {
	if depth > maxMemExprDepthR85 {
		return nil
	}
	branchExpr = strings.TrimSpace(branchExpr)
	if strings.EqualFold(branchExpr, "NULL") {
		return nil
	}
	if strings.HasPrefix(branchExpr, "'") && strings.HasSuffix(branchExpr, "'") {
		return unquoteSQLLiteral(branchExpr)
	}
	if memIsSignedASCIIDigits(branchExpr) {
		if bi, ok := memParseExactBigInt(branchExpr); ok {
			return memNormalizeExactIntValue(bi)
		}
	}
	if f, err := strconv.ParseFloat(branchExpr, 64); err == nil {
		return f
	}
	return resolveColumnValueMemoR85(row, branchExpr, depth+1, memo)
}

func evalCaseWhenValueMemoR85(row map[string]any, expr string, depth int, memo *memExprEvalMemoR85) any {
	if depth > maxMemExprDepthR85 {
		return nil
	}
	inner := expr[len("CASE WHEN ") : len(expr)-len(" END")]
	elseIdx := findTopLevelOp(inner, " ELSE ")
	var elseExpr string
	whenChain := inner
	if elseIdx > 0 {
		elseExpr = inner[elseIdx+6:]
		whenChain = inner[:elseIdx]
	}
	for {
		thenIdx := findTopLevelOp(whenChain, " THEN ")
		if thenIdx <= 0 {
			break
		}
		cond := whenChain[:thenIdx]
		rest := whenChain[thenIdx+6:]
		nextWhenIdx := findTopLevelOp(rest, " WHEN ")
		var thenExpr string
		if nextWhenIdx > 0 {
			thenExpr = rest[:nextWhenIdx]
		} else {
			thenExpr = rest
		}
		if evalWhereExprMemoR85(row, cond, depth+1, memo) {
			return evalCaseWhenBranchValMemoR85(row, thenExpr, depth+1, memo)
		}
		if nextWhenIdx <= 0 {
			break
		}
		whenChain = rest[nextWhenIdx+6:]
	}
	if elseIdx > 0 {
		return evalCaseWhenBranchValMemoR85(row, elseExpr, depth+1, memo)
	}
	return nil
}

var (
	reUnwrappedBacktickCol = regexp.MustCompile("`([a-zA-Z0-9_]+)`")
	reUnwrappedJSONExtract = regexp.MustCompile(`json_extract_string\([^,]+,\s*'(?:''|[^'])+'\)`)
	reUnwrappedDocExtract  = regexp.MustCompile("(?:TRY_)?CAST\\(`_doc`(?:\\['[^']+'\\])+ AS [A-Z]+\\)")
)

func stripCoalesceSubexprs(expr string) string {
	for {
		idx := strings.Index(expr, "COALESCE(")
		if idx < 0 {
			return expr
		}
		depth := 0
		end := -1
		for i := idx + len("COALESCE"); i < len(expr); i++ {
			if expr[i] == '(' {
				depth++
			} else if expr[i] == ')' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return expr
		}
		expr = expr[:idx] + "1" + expr[end+1:]
	}
}

func hasUnwrappedNullColumnRef(row map[string]any, expr string) bool {
	return hasUnwrappedNullColumnRefMemoR85(row, expr, 0, newMemExprEvalMemoR85())
}

func hasUnwrappedNullColumnRefMemoR85(row map[string]any, expr string, depth int, memo *memExprEvalMemoR85) (ret bool) {
	if depth > maxMemExprDepthR85 {
		return false
	}
	if strings.Contains(expr, "CASE ") {
		return false
	}
	if memo != nil && canMemoizeMemExprR85(expr) {
		target := memo.memoForExprR85(expr)
		if v, ok := target.unwrappedNulls[expr]; ok {
			return v
		}
		defer func() {
			target.unwrappedNulls[expr] = ret
		}()
	}
	if !isArithmeticSQLExpr(expr) && (strings.Contains(expr, "_el ->") || strings.Contains(expr, "_x ->") || strings.Contains(expr, "_nel ->")) {
		return resolveColumnValueMemoR85(row, expr, depth+1, memo) == nil
	}
	stripped := stripCoalesceSubexprs(expr)
	for step := 0; step < 16; step++ {
		ifIdx := -1
		for i := 0; i+3 <= len(stripped); i++ {
			if (stripped[i:i+3] == "IF(" || stripped[i:i+3] == "if(") && (i == 0 || !isIdentByteR63Mem(stripped[i-1])) {
				ifIdx = i
				break
			}
		}
		if ifIdx < 0 {
			break
		}
		end := memFindMatchingParen(stripped, ifIdx+2)
		if end < 0 {
			break
		}
		args := splitTopLevelArgs(stripped[ifIdx+3 : end])
		if len(args) != 3 {
			break
		}
		chosen := strings.TrimSpace(args[2])
		if evalWhereExprMemoR85(row, strings.TrimSpace(args[0]), depth+1, memo) {
			chosen = strings.TrimSpace(args[1])
		}
		stripped = stripped[:ifIdx] + "(" + chosen + ")" + stripped[end+1:]
	}
	for _, fnPfx := range []string{"ST_Distance_Sphere(", "L2_DISTANCE(", "COSINE_DISTANCE(", "INNER_PRODUCT(", "l2_distance_approximate(", "inner_product_approximate(", "L2_DISTANCE_APPROXIMATE(", "INNER_PRODUCT_APPROXIMATE("} {
		for {
			idx := strings.Index(stripped, fnPfx)
			if idx < 0 {
				break
			}
			end := memFindMatchingParen(stripped, idx+len(fnPfx)-1)
			if end < 0 {
				break
			}
			call := stripped[idx : end+1]
			if v := resolveColumnValueMemoR85(row, call, depth+1, memo); v == nil {
				return true
			}
			stripped = stripped[:idx] + "1" + stripped[end+1:]
		}
	}
	for _, m := range reUnwrappedDocExtract.FindAllString(stripped, -1) {
		if v := resolveColumnValueMemoR85(row, m, depth+1, memo); v == nil || fmt.Sprintf("%v", v) == "" {
			return true
		}
	}
	stripped = reUnwrappedDocExtract.ReplaceAllString(stripped, "1")
	for _, m := range reUnwrappedJSONExtract.FindAllString(stripped, -1) {
		if v := resolveColumnValueMemoR85(row, m, depth+1, memo); v == nil || fmt.Sprintf("%v", v) == "" {
			return true
		}
	}
	stripped = reUnwrappedJSONExtract.ReplaceAllString(stripped, "1")
	for _, m := range reUnwrappedBacktickCol.FindAllStringSubmatch(stripped, -1) {
		col := m[1]
		if col == "_doc" {
			continue
		}
		v, ok := row[col]
		if !ok || v == nil || fmt.Sprintf("%v", v) == "" {
			return true
		}
		switch sv := v.(type) {
		case []any:
			if len(sv) == 0 {
				return true
			}
		case []string:
			if len(sv) == 0 {
				return true
			}
		case []float64:
			if len(sv) == 0 {
				return true
			}
		}
	}
	return false
}

func isArithmeticSQLExpr(expr string) bool {
	trimmed := trimOuterParens(strings.TrimSpace(expr))
	if strings.EqualFold(trimmed, "PI()") {
		return true
	}
	if len(trimmed) > len("CASE WHEN ")+len(" END") && strings.HasPrefix(trimmed, "CASE WHEN ") && strings.HasSuffix(trimmed, " END") {
		return true
	}
	for _, fn := range []string{"ST_Distance_Sphere(", "GREATEST(", "LEAST(", "POW(", "LOG10(", "LN(", "EXP(", "SQRT(", "SIN(", "COS(", "TAN(", "ASIN(", "ACOS(", "ATAN2(", "ATAN(", "FLOOR(", "CEIL(", "ROUND(", "TRUNCATE(", "ABS(", "UNIX_TIMESTAMP(", "TIMESTAMPDIFF(", "MICROSECOND(", "MURMUR_HASH3_32("} {
		if strings.HasPrefix(trimmed, fn) && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len(fn)-1) {
			return true
		}
	}
	for _, op := range []byte{'&', '+', '-', '*', '/', '%'} {
		if len(splitTopLevelBinaryMath(trimmed, op)) > 1 {
			return true
		}
	}
	if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "+") {
		return true
	}
	return false
}

func extractJSONPathFromStr(rawJSON string, path []string) any {
	if rawJSON == "" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(rawJSON))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil
	}
	curr := doc
	for _, seg := range path {
		switch node := curr.(type) {
		case map[string]any:
			curr = node[seg]
		case []any:
			var collected []any
			for _, elem := range node {
				if m, ok := elem.(map[string]any); ok {
					if v, exists := m[seg]; exists {
						collected = append(collected, v)
					}
				}
			}
			curr = collected
		default:
			return nil
		}
	}
	return curr
}

var reDDLTableNameR85 = regexp.MustCompile("`[^`]+`\\.`([^`]+)`")

func extractTableNameFromDDL(ddl string) string {
	if m := reDDLTableNameR85.FindStringSubmatch(ddl); m != nil {
		return m[1]
	}
	return ""
}

func trimOuterParens(s string) string {
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		depth := 0
		inQuotes := false
		matchedAtEnd := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if inQuotes {
				if c == '\\' && i+1 < len(s) {
					i++
					continue
				}
				if c == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i++
						continue
					}
					inQuotes = false
				}
				continue
			}
			if c == '\'' {
				inQuotes = true
				continue
			}
			if c == '(' {
				depth++
			} else if c == ')' {
				depth--
				if depth == 0 {
					if i == len(s)-1 {
						matchedAtEnd = true
					}
					break
				}
			}
		}
		if matchedAtEnd {
			s = strings.TrimSpace(s[1 : len(s)-1])
		} else {
			break
		}
	}
	return s
}

func splitTopLevelLogicalOp(s, op string) []string {
	var parts []string
	depth := 0
	inQuotes := false
	lastStart := 0
	for i := 0; i <= len(s)-len(op); i++ {
		c := s[i]
		if inQuotes {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inQuotes = false
			}
			continue
		}
		if c == '\'' {
			inQuotes = true
			continue
		}
		switch c {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && s[i:i+len(op)] == op {
			parts = append(parts, s[lastStart:i])
			lastStart = i + len(op)
			i += len(op) - 1
		}
	}
	if len(parts) > 0 {
		parts = append(parts, s[lastStart:])
	}
	return parts
}

func isSQLKeywordBoundary(s string, pos, kwLen int) bool {
	if pos > 0 {
		prev := s[pos-1]
		if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '_' || prev == '`' {
			return false
		}
	}
	end := pos + kwLen
	if end < len(s) {
		next := s[end]
		if (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9') || next == '_' || next == '`' {
			return false
		}
	}
	return true
}

func endsWithSQLUnaryPrefixKeyword(prev string) bool {
	upper := strings.ToUpper(strings.TrimSpace(prev))
	for _, kw := range []string{"CASE", "WHEN", "THEN", "ELSE", "AND", "OR", "NOT"} {
		if strings.HasSuffix(upper, kw) && isSQLKeywordBoundary(upper, len(upper)-len(kw), len(kw)) {
			return true
		}
	}
	return false
}

func splitTopLevelBinaryMath(s string, op byte) []string {
	var parts []string
	depth := 0
	caseDepth := 0
	inQuotes := false
	inBackticks := false
	lastStart := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inQuotes = false
			}
			continue
		}
		if inBackticks {
			if c == '`' {
				inBackticks = false
			}
			continue
		}
		if c == '\'' {
			inQuotes = true
			continue
		}
		if c == '`' {
			inBackticks = true
			continue
		}
		if depth == 0 {
			if i+4 <= len(s) && strings.EqualFold(s[i:i+4], "CASE") && isSQLKeywordBoundary(s, i, 4) {
				caseDepth++
				i += 3
				continue
			}
			if caseDepth > 0 && i+3 <= len(s) && strings.EqualFold(s[i:i+3], "END") && isSQLKeywordBoundary(s, i, 3) {
				caseDepth--
				i += 2
				continue
			}
		}
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case op:
			if depth == 0 && caseDepth == 0 && i > 0 {
				if (op == '+' || op == '-') && (s[i-1] == 'e' || s[i-1] == 'E') && i >= 2 && ((s[i-2] >= '0' && s[i-2] <= '9') || s[i-2] == '.') {
					continue
				}
				prev := strings.TrimSpace(s[lastStart:i])
				if prev == "" {
					continue
				}
				if op == '+' || op == '-' {
					lastChar := prev[len(prev)-1]
					if lastChar == '+' || lastChar == '-' || lastChar == '*' || lastChar == '/' || lastChar == '%' || lastChar == '(' ||
						lastChar == ',' || lastChar == '?' || lastChar == ':' || lastChar == '=' || lastChar == '<' || lastChar == '>' || lastChar == '!' ||
						endsWithSQLUnaryPrefixKeyword(prev) {
						continue
					}
				}
				parts = append(parts, s[lastStart:i])
				lastStart = i + 1
			}
		}
	}
	if len(parts) > 0 {
		parts = append(parts, s[lastStart:])
	}
	return parts
}

func splitTopLevelArgs(s string) []string {
	var parts []string
	depth := 0
	inQuotes := false
	inBackticks := false
	lastStart := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inQuotes = false
			}
			continue
		}
		if inBackticks {
			if c == '`' {
				inBackticks = false
			}
			continue
		}
		if c == '\'' {
			inQuotes = true
			continue
		}
		if c == '`' {
			inBackticks = true
			continue
		}
		switch c {
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[lastStart:i])
				lastStart = i + 1
			}
		}
	}
	parts = append(parts, s[lastStart:])
	return parts
}

func findTopLevelOp(s, op string) int {
	depth := 0
	caseDepth := 0
	inQuotes := false
	inBackticks := false
	for i := 0; i <= len(s)-len(op); i++ {
		c := s[i]
		if inQuotes {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inQuotes = false
			}
			continue
		}
		if inBackticks {
			if c == '`' {
				inBackticks = false
			}
			continue
		}
		if c == '\'' {
			inQuotes = true
			continue
		}
		if c == '`' {
			inBackticks = true
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 {
			if i+4 <= len(s) && strings.EqualFold(s[i:i+4], "CASE") && isSQLKeywordBoundary(s, i, 4) {
				caseDepth++
			} else if caseDepth > 0 && i+3 <= len(s) && strings.EqualFold(s[i:i+3], "END") && isSQLKeywordBoundary(s, i, 3) {
				caseDepth--
			}
		}
		if depth == 0 && caseDepth == 0 && s[i:i+len(op)] == op {
			if op == ">" && i > 0 && s[i-1] == '-' {
				continue
			}
			return i
		}
	}
	return -1
}

func unquoteSQLLiteral(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, "''", "'")
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

func parseSQLLiteralValue(s string) any {
	s = strings.TrimSpace(s)
	litCastPfxLen := 0
	if strings.HasPrefix(s, "CAST(") && hasMatchingOuterParens(s, 4) {
		litCastPfxLen = len("CAST(")
	} else if strings.HasPrefix(s, "TRY_CAST(") && hasMatchingOuterParens(s, 8) {
		litCastPfxLen = len("TRY_CAST(")
	}
	if litCastPfxLen > 0 {
		for _, suffix := range []string{" AS LARGEINT)", " AS BIGINT)", " AS DOUBLE)", " AS INT)", " AS STRING)"} {
			if strings.HasSuffix(s, suffix) {
				inner := strings.TrimSpace(s[litCastPfxLen : len(s)-len(suffix)])
				return parseSQLLiteralValue(inner)
			}
		}
	}
	if strings.EqualFold(s, "TRUE") {
		return true
	}
	if strings.EqualFold(s, "FALSE") {
		return false
	}
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") {
		return unquoteSQLLiteral(s)
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return u
	}
	if memIsSignedASCIIDigits(s) {
		if bi, ok := new(big.Int).SetString(s, 10); ok {
			return memNormalizeExactIntValue(bi)
		}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return unquoteSQLLiteral(s)
}

func evalLikePattern(val, pat string, caseInsensitive bool) bool {
	if caseInsensitive {
		val = strings.ToLower(val)
		pat = strings.ToLower(pat)
	}
	var sb strings.Builder
	sb.WriteString("^")
	escaped := false
	for _, r := range pat {
		if escaped {
			sb.WriteString(regexp.QuoteMeta(string(r)))
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '%':
			sb.WriteString(".*")
		case '_':
			sb.WriteString(".")
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	sb.WriteString("$")
	re, err := painless.CompileBoundedRawRegex("(?s)" + sb.String())
	if err != nil {
		return false
	}
	return re.MatchString(val)
}

func toStringSlice(v any) []string {
	switch s := v.(type) {
	case string:
		if s != "" {
			return []string{s}
		}
		return nil
	case []string:
		return s
	case []int64:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, strconv.FormatInt(item, 10))
		}
		return out
	case []int:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, strconv.Itoa(item))
		}
		return out
	case []uint64:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, strconv.FormatUint(item, 10))
		}
		return out
	case []float64:
		out := make([]string, 0, len(s))
		for _, item := range s {
			out = append(out, strconv.FormatFloat(item, 'f', -1, 64))
		}
		return out
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			switch tv := item.(type) {
			case nil:
				continue
			case map[string]any, []any:
				if jb, err := json.Marshal(tv); err == nil {
					out = append(out, string(jb))
				}
			default:
				out = append(out, fmt.Sprintf("%v", item))
			}
		}
		return out
	default:
		return nil
	}
}

func memArrayMapCastType(expr string) (bool, string) {
	trimmed := strings.TrimSpace(expr)
	upper := asciiUpperSQLR89(trimmed)
	if strings.HasPrefix(upper, "ARRAY_REMOVE(") && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len("ARRAY_REMOVE")) {
		args := splitTopLevelArgs(trimmed[len("ARRAY_REMOVE(") : len(trimmed)-1])
		if len(args) >= 1 {
			trimmed = strings.TrimSpace(args[0])
			upper = asciiUpperSQLR89(trimmed)
		}
	}
	if !strings.HasPrefix(upper, "ARRAY_MAP(") || !strings.HasSuffix(trimmed, ")") || !hasMatchingOuterParens(trimmed, len("ARRAY_MAP")) {
		return false, ""
	}
	args := splitTopLevelArgs(trimmed[len("ARRAY_MAP(") : len(trimmed)-1])
	if len(args) == 0 {
		return false, ""
	}
	lambdaArg := strings.TrimSpace(args[0])
	arrowIdx := findTopLevelLambdaArrowR64(lambdaArg)
	if arrowIdx < 0 {
		return false, ""
	}
	body := strings.TrimSpace(lambdaArg[arrowIdx+2:])
	for step := 0; step < 4; step++ {
		ub := asciiUpperSQLR89(body)
		if strings.HasPrefix(ub, "IF(") && strings.HasSuffix(body, ")") && hasMatchingOuterParens(body, 2) {
			ifArgs := splitTopLevelArgs(body[3 : len(body)-1])
			if len(ifArgs) >= 2 {
				body = strings.TrimSpace(ifArgs[1])
				continue
			}
		}
		break
	}
	ub := asciiUpperSQLR89(body)
	if strings.HasPrefix(ub, "ST_DISTANCE_SPHERE(") {
		return true, "DOUBLE"
	}
	if strings.HasPrefix(ub, "CAST(") || strings.HasPrefix(ub, "TRY_CAST(") {
		switch {
		case strings.Contains(ub, " AS LARGEINT)"):
			return true, "LARGEINT"
		case strings.Contains(ub, " AS BIGINT)"):
			return true, "BIGINT"
		case strings.Contains(ub, " AS INT)"):
			return true, "INT"
		case strings.Contains(ub, " AS DOUBLE)"):
			return true, "DOUBLE"
		}
	}
	return false, ""
}

func resolveVectorValue(row map[string]any, expr string) []float64 {
	expr = strings.TrimSpace(expr)
	for step := 0; step < 8 && (strings.HasPrefix(expr, "IF(") || strings.HasPrefix(expr, "if(")) && strings.HasSuffix(expr, ")") && hasMatchingOuterParens(expr, 2); step++ {
		args := splitTopLevelArgs(expr[3 : len(expr)-1])
		if len(args) != 3 {
			break
		}
		if evalWhereExpr(row, strings.TrimSpace(args[0])) {
			expr = strings.TrimSpace(args[1])
		} else {
			expr = strings.TrimSpace(args[2])
		}
	}
	if strings.HasPrefix(expr, "COALESCE(") && strings.HasSuffix(expr, ")") && hasMatchingOuterParens(expr, len("COALESCE")) {
		for _, a := range splitTopLevelArgs(expr[len("COALESCE(") : len(expr)-1]) {
			if vec := resolveVectorValue(row, a); len(vec) > 0 {
				return vec
			}
		}
		return nil
	}
	if strings.HasPrefix(expr, "CAST([") || (strings.HasPrefix(expr, "[") && strings.HasSuffix(expr, "]")) {
		return parseVectorLiteral(expr)
	}
	val := resolveColumnValue(row, expr)
	switch s := val.(type) {
	case []float64:
		return s
	case []any:
		out := make([]float64, 0, len(s))
		for _, item := range s {
			if f, ok := toFloat(item); ok {
				out = append(out, f)
			}
		}
		return out
	case string:
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			return parseVectorLiteral(trimmed)
		}
		return nil
	default:
		return nil
	}
}

func parseVectorLiteral(expr string) []float64 {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "CAST([") && strings.HasSuffix(expr, "] AS ARRAY<FLOAT>)") {
		expr = expr[len("CAST([") : len(expr)-len("] AS ARRAY<FLOAT>)")]
	} else if strings.HasPrefix(expr, "[") && strings.HasSuffix(expr, "]") {
		expr = expr[1 : len(expr)-1]
	}
	var out []float64
	for _, part := range strings.Split(expr, ",") {
		if f, err := strconv.ParseFloat(strings.TrimSpace(part), 64); err == nil {
			out = append(out, f)
		}
	}
	return out
}

func computeCosineDistance(a, b []float64) float64 {
	var dot, normA, normB float64
	for i := range a {
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}
	if normA == 0 || normB == 0 {
		return 1.0
	}
	sim := dot / (math.Sqrt(normA) * math.Sqrt(normB))
	return 1.0 - sim
}

func computeL2Distance(a, b []float64) float64 {
	var sumSq float64
	for i := range a {
		d := a[i] - b[i]
		sumSq += d * d
	}
	return math.Sqrt(sumSq)
}

func computeInnerProduct(a, b []float64) float64 {
	var dot float64
	for i := range a {
		dot += a[i] * b[i]
	}
	return dot
}

func memIsSignedASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	}
	return esast.IsAllASCIIDigits(s)
}

func memNormalizeExactIntValue(bi *big.Int) any {
	if bi == nil {
		return nil
	}
	if bi.IsInt64() {
		return bi.Int64()
	}
	if bi.IsUint64() {
		return bi.Uint64()
	}
	return bi
}

func memParseExactBigInt(v any) (*big.Int, bool) {
	switch val := v.(type) {
	case int:
		return big.NewInt(int64(val)), true
	case int64:
		return big.NewInt(val), true
	case uint64:
		return new(big.Int).SetUint64(val), true
	case *big.Int:
		if val == nil {
			return nil, false
		}
		return val, true
	case json.Number:
		s := strings.TrimSpace(val.String())
		if !memIsSignedASCIIDigits(s) {
			return nil, false
		}
		bi, ok := new(big.Int).SetString(s, 10)
		return bi, ok
	case string:
		s := strings.TrimSpace(val)
		if !memIsSignedASCIIDigits(s) {
			return nil, false
		}
		bi, ok := new(big.Int).SetString(s, 10)
		return bi, ok
	default:
		return nil, false
	}
}

func memCoerceSQLLargeInt(res any) any {
	switch res.(type) {
	case []any, []string:
		var out []any
		for _, elem := range asSliceOrSingle(res) {
			if bi, ok := memParseExactBigInt(elem); ok {
				out = append(out, memNormalizeExactIntValue(bi))
			} else if f, okF := toFloat(elem); okF && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
				biF, _ := new(big.Float).SetFloat64(f).Int(nil)
				out = append(out, memNormalizeExactIntValue(biF))
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	default:
		if bi, ok := memParseExactBigInt(res); ok {
			return memNormalizeExactIntValue(bi)
		}
		if f, okF := toFloat(res); okF && !math.IsNaN(f) && !math.IsInf(f, 0) && f == math.Trunc(f) {
			biF, _ := new(big.Float).SetFloat64(f).Int(nil)
			return memNormalizeExactIntValue(biF)
		}
		return nil
	}
}

func memCoerceVariantToArrayOfString(res any) any {
	switch tv := res.(type) {
	case nil, map[string]any:
		return nil
	case []string:
		return tv
	case []any:
		var out []string
		var appendElem func(item any)
		appendElem = func(item any) {
			if item == nil {
				return
			}
			switch sub := item.(type) {
			case []any:
				for _, child := range sub {
					appendElem(child)
				}
			case map[string]any:
				if jb, err := json.Marshal(sub); err == nil {
					out = append(out, string(jb))
				}
			default:
				out = append(out, fmt.Sprintf("%v", sub))
			}
		}
		for _, item := range tv {
			appendElem(item)
		}
		return out
	default:
		return toStringSlice(fmt.Sprintf("%v", tv))
	}
}

func toInt64(v any) (int64, bool) {
	switch val := v.(type) {
	case int:
		return int64(val), true
	case int64:
		return val, true
	case uint64:
		if val <= math.MaxInt64 {
			return int64(val), true
		}
		return 0, false
	case float64:
		if !math.IsNaN(val) && !math.IsInf(val, 0) && val >= -9223372036854775808.0 && val < 9223372036854775808.0 {
			return int64(val), true
		}
		return 0, false
	case json.Number:
		i, err := val.Int64()
		return i, err == nil
	case string:
		i, err := strconv.ParseInt(val, 10, 64)
		return i, err == nil
	default:
		return 0, false
	}
}

func toFloat(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, true
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case uint64:
		return float64(val), true
	case *big.Int:
		if val == nil {
			return 0, false
		}
		f, _ := new(big.Float).SetInt(val).Float64()
		return f, true
	case json.Number:
		f, err := val.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(val, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func compareFloats(a, b float64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func coerceSQLBool(v any) (bool, bool) {
	switch tv := v.(type) {
	case nil:
		return false, false
	case bool:
		return tv, true
	case int:
		return tv != 0, true
	case int64:
		return tv != 0, true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return false, false
		}
		return tv != 0, true
	case json.Number:
		if f, err := tv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f != 0, true
		}
		return false, false
	case string:
		s := strings.TrimSpace(tv)
		if strings.EqualFold(s, "true") || s == "1" {
			return true, true
		}
		if strings.EqualFold(s, "false") || s == "0" {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}

func compareBools(a, b bool) int {
	if a == b {
		return 0
	}
	if !a && b {
		return -1
	}
	return 1
}

func hasMatchingOuterParens(expr string, openIdx int) bool {
	if openIdx < 0 || openIdx >= len(expr) || expr[openIdx] != '(' || expr[len(expr)-1] != ')' {
		return false
	}
	depth := 0
	inSingleQuote := false
	inBacktick := false
	for i := openIdx; i < len(expr); i++ {
		ch := expr[i]
		if ch == '\'' && !inBacktick {
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '`' && !inSingleQuote {
			inBacktick = !inBacktick
			continue
		}
		if inSingleQuote || inBacktick {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i == len(expr)-1
			}
		}
	}
	return false
}

func isHex32String(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		ch := s[i]
		if (ch < '0' || ch > '9') && (ch < 'A' || ch > 'F') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}

func compareAny(a, b any) int {
	if sa, okA := a.(string); okA {
		if sb, okB := b.(string); okB {
			if isHex32String(sa) && isHex32String(sb) {
				return strings.Compare(strings.ToUpper(sa), strings.ToUpper(sb))
			}
			return strings.Compare(sa, sb)
		}
	}
	if ab, aOk := a.(bool); aOk {
		if bb, bOk := coerceSQLBool(b); bOk {
			return compareBools(ab, bb)
		}
	} else if bb, bOk := b.(bool); bOk {
		if ab2, aOk2 := coerceSQLBool(a); aOk2 {
			return compareBools(ab2, bb)
		}
	}
	if biA, okA := memParseExactBigInt(a); okA {
		if biB, okB := memParseExactBigInt(b); okB {
			return biA.Cmp(biB)
		}
	}
	fa, aNum := toFloat(a)
	fb, bNum := toFloat(b)
	if aNum && bNum {
		return compareFloats(fa, fb)
	}
	if aNum && !bNum {
		if sb, ok := b.(string); ok {
			if ms, ok := schema.ParseESDateToEpochMillis(sb, time.Now().UTC()); ok {
				return compareFloats(fa, float64(ms))
			}
		}
	} else if !aNum && bNum {
		if sa, ok := a.(string); ok {
			if ms, ok := schema.ParseESDateToEpochMillis(sa, time.Now().UTC()); ok {
				return compareFloats(float64(ms), fb)
			}
		}
	}
	return strings.Compare(fmt.Sprintf("%v", a), fmt.Sprintf("%v", b))
}

func extractDynamicNestedJSONElementsFromRow(row map[string]any, rawNestedPath string) []string {
	srcStr, ok := row["_source"].(string)
	if !ok || srcStr == "" {
		srcStr = string(memExtractRawDocJSON(row))
	}
	if srcStr == "" {
		return nil
	}
	var docMap map[string]any
	dec := json.NewDecoder(strings.NewReader(srcStr))
	dec.UseNumber()
	if err := dec.Decode(&docMap); err != nil || docMap == nil {
		return nil
	}
	segs := strings.Split(rawNestedPath, "__")
	var out []string
	var walk func(curr any, idx int)
	walk = func(curr any, idx int) {
		if curr == nil {
			return
		}
		if idx >= len(segs) {
			switch tv := curr.(type) {
			case map[string]any:
				if b, err := json.Marshal(tv); err == nil {
					out = append(out, string(b))
				}
			case []any:
				for _, el := range tv {
					walk(el, idx)
				}
			}
			return
		}
		switch tv := curr.(type) {
		case map[string]any:
			if next, exists := tv[segs[idx]]; exists {
				walk(next, idx+1)
			}
		case []any:
			for _, el := range tv {
				walk(el, idx)
			}
		}
	}
	walk(docMap, 0)
	return out
}

func memParseDateTimeWallClock(raw any) (year int, month time.Month, day, hour, minute, sec, nsec int, ok bool) {
	if raw == nil {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", raw))
	if s == "" {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), true
		}
	}
	if ms, okMs := schema.ParseESDateToEpochMillis(s, time.Now().UTC()); okMs {
		t := time.UnixMilli(ms).UTC()
		return t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), true
	}
	return 0, 0, 0, 0, 0, 0, 0, false
}

func memEvalFromUnixtime(row map[string]any, arg string) any {
	arg = strings.TrimSpace(arg)
	if hasUnwrappedNullColumnRef(row, arg) {
		return nil
	}
	var sec float64
	if rv := resolveColumnValue(row, arg); rv != nil {
		fv, ok := toFloat(rv)
		if !ok {
			return nil
		}
		sec = fv
	} else if isArithmeticSQLExpr(arg) {
		sec = evalNumericExpr(row, arg)
	} else {
		return nil
	}
	if math.IsNaN(sec) || math.IsInf(sec, 0) {
		return nil
	}
	secInt := int64(math.Floor(sec))
	nsec := int64(math.Round((sec - float64(secInt)) * 1e9))
	if nsec >= 1_000_000_000 {
		secInt++
		nsec -= 1_000_000_000
	} else if nsec < 0 {
		secInt--
		nsec += 1_000_000_000
	}
	return time.Unix(secInt, nsec).UTC().Format("2006-01-02 15:04:05.000000")
}

func memEvalConvertTZMemoR85(row map[string]any, dtExpr, fromTZExpr, toTZExpr string, depth int, memo *memExprEvalMemoR85) any {
	dtVal := resolveColumnValueMemoR85(row, strings.TrimSpace(dtExpr), depth+1, memo)
	if dtVal == nil {
		return nil
	}
	y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	fromLoc, _, _, err1 := esast.ParseESTimeZone(unquoteSQLLiteral(strings.TrimSpace(fromTZExpr)))
	toLoc, _, _, err2 := esast.ParseESTimeZone(unquoteSQLLiteral(strings.TrimSpace(toTZExpr)))
	if err1 != nil || err2 != nil || fromLoc == nil || toLoc == nil {
		return nil
	}
	inst := time.Date(y, m, d, hh, mm, ss, ns, fromLoc)
	// Handle spring-forward DST gap where Go's time.Date rolls backward by 1 hour.
	if fromLoc != time.UTC && (inst.Year() != y || inst.Month() != m || inst.Day() != d || inst.Hour() != hh || inst.Minute() != mm) {
		wantWall := time.Date(y, m, d, hh, mm, ss, ns, time.UTC)
		gotWall := time.Date(inst.Year(), inst.Month(), inst.Day(), inst.Hour(), inst.Minute(), inst.Second(), inst.Nanosecond(), time.UTC)
		if gotWall.Before(wantWall) {
			for step := 15 * time.Minute; step <= 3*time.Hour; step += 15 * time.Minute {
				cand := inst.Add(step)
				cw := time.Date(cand.Year(), cand.Month(), cand.Day(), cand.Hour(), cand.Minute(), cand.Second(), cand.Nanosecond(), time.UTC)
				if !cw.Before(wantWall) {
					inst = cand
					break
				}
			}
		}
	}
	return inst.In(toLoc).Format("2006-01-02 15:04:05.000000")
}

func memEvalDateTruncMemoR85(row map[string]any, arg0, arg1 string, depth int, memo *memExprEvalMemoR85) any {
	a0 := strings.TrimSpace(arg0)
	a1 := strings.TrimSpace(arg1)
	dtExpr, unitLit := a0, a1
	a0Quoted := strings.HasPrefix(a0, "'") && strings.HasSuffix(a0, "'")
	a1Quoted := strings.HasPrefix(a1, "'") && strings.HasSuffix(a1, "'")
	if a0Quoted && !a1Quoted {
		unitLit, dtExpr = a0, a1
	}
	dtVal := resolveColumnValueMemoR85(row, dtExpr, depth+1, memo)
	if dtVal == nil {
		return nil
	}
	y, m, d, hh, mm, ss, _, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	var trunc time.Time
	switch strings.ToLower(strings.TrimSpace(unquoteSQLLiteral(unitLit))) {
	case "second":
		trunc = time.Date(y, m, d, hh, mm, ss, 0, time.UTC)
	case "minute":
		trunc = time.Date(y, m, d, hh, mm, 0, 0, time.UTC)
	case "hour":
		trunc = time.Date(y, m, d, hh, 0, 0, 0, time.UTC)
	case "day":
		trunc = time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	case "week":
		base := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
		daysBack := (int(base.Weekday()) + 6) % 7
		trunc = base.AddDate(0, 0, -daysBack)
	case "month":
		trunc = time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
	case "quarter":
		qm := time.Month(((int(m)-1)/3)*3 + 1)
		trunc = time.Date(y, qm, 1, 0, 0, 0, 0, time.UTC)
	case "year":
		trunc = time.Date(y, time.January, 1, 0, 0, 0, 0, time.UTC)
	default:
		return nil
	}
	return trunc.Format("2006-01-02 15:04:05.000000")
}

func memEvalMicrosecondMemoR85(row map[string]any, dtExpr string, depth int, memo *memExprEvalMemoR85) any {
	dtExpr = strings.TrimSpace(dtExpr)
	if hasUnwrappedNullColumnRef(row, dtExpr) {
		return nil
	}
	dtVal := resolveColumnValueMemoR85(row, dtExpr, depth+1, memo)
	if dtVal == nil {
		return nil
	}
	_, _, _, _, _, _, ns, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	return int64(ns / 1000)
}

func trimDateTimeCastInnerR64Mem(colExpr string, prefixLen int) (string, bool) {
	if strings.HasSuffix(colExpr, " AS DATETIME)") {
		return strings.TrimSpace(colExpr[prefixLen : len(colExpr)-len(" AS DATETIME)")]), true
	}
	if strings.HasSuffix(colExpr, " AS DATETIMEV2)") {
		return strings.TrimSpace(colExpr[prefixLen : len(colExpr)-len(" AS DATETIMEV2)")]), true
	}
	const marker = " AS DATETIMEV2("
	if idx := strings.LastIndex(colExpr, marker); idx > prefixLen && strings.HasSuffix(colExpr, "))") {
		scale := colExpr[idx+len(marker) : len(colExpr)-2]
		if scale != "" {
			allDigits := true
			for i := 0; i < len(scale); i++ {
				if scale[i] < '0' || scale[i] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				return strings.TrimSpace(colExpr[prefixLen:idx]), true
			}
		}
	}
	return "", false
}

func memEvalUnixTimestampMemoR85(row map[string]any, dtExpr string, depth int, memo *memExprEvalMemoR85) any {
	dtExpr = strings.TrimSpace(dtExpr)
	if hasUnwrappedNullColumnRef(row, dtExpr) {
		return nil
	}
	dtVal := resolveColumnValueMemoR85(row, dtExpr, depth+1, memo)
	if dtVal == nil {
		return nil
	}
	y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	t := time.Date(y, m, d, hh, mm, ss, ns, time.UTC)
	return float64(t.Unix()) + float64(t.Nanosecond())/1e9
}

func memEvalDaysAddR79MemoR85(row map[string]any, dtExpr, dayExpr string, depth int, memo *memExprEvalMemoR85) any {
	dtExpr = strings.TrimSpace(dtExpr)
	dayExpr = strings.TrimSpace(dayExpr)
	if hasUnwrappedNullColumnRef(row, dtExpr) || hasUnwrappedNullColumnRef(row, dayExpr) {
		return nil
	}
	dtVal := resolveColumnValueMemoR85(row, dtExpr, depth+1, memo)
	if dtVal == nil {
		return nil
	}
	y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	var days int64
	if rv := resolveColumnValueMemoR85(row, dayExpr, depth+1, memo); rv != nil {
		if iv, okI := toInt64(rv); okI {
			days = iv
		} else if fv, okF := toFloat(rv); okF && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			days = int64(math.Round(fv))
		} else {
			return nil
		}
	} else if isArithmeticSQLExpr(dayExpr) {
		fv := evalNumericExprMemoR85(row, dayExpr, depth+1, memo)
		if math.IsNaN(fv) || math.IsInf(fv, 0) {
			return nil
		}
		days = int64(math.Round(fv))
	} else {
		return nil
	}
	base := time.Date(y, m, d, hh, mm, ss, ns, time.UTC)
	return base.AddDate(0, 0, int(days)).UTC().Format("2006-01-02 15:04:05.000000")
}

func parseEpochSecondsAddFastPairR79(dtExpr, secExpr string) (baseDtExpr, rawSecExpr string, ok bool) {
	if (!strings.HasPrefix(dtExpr, "DAYS_ADD(") && !strings.HasPrefix(dtExpr, "days_add(")) ||
		!strings.HasSuffix(dtExpr, ")") || !hasMatchingOuterParens(dtExpr, len("DAYS_ADD")) {
		return "", "", false
	}
	dtArgs := splitTopLevelArgs(strings.TrimSpace(dtExpr[len("DAYS_ADD(") : len(dtExpr)-1]))
	if len(dtArgs) != 2 {
		return "", "", false
	}
	baseDtExpr = strings.TrimSpace(dtArgs[0])
	daysArg := strings.TrimSpace(dtArgs[1])
	const daysPfx = "TRY_CAST(TRUNCATE(("
	const daysSfx = ") / 86400.0, 0) AS INT)"
	if !strings.HasPrefix(daysArg, daysPfx) || !strings.HasSuffix(daysArg, daysSfx) {
		return "", "", false
	}
	s1 := daysArg[len(daysPfx) : len(daysArg)-len(daysSfx)]
	const remPfx = "TRY_CAST(("
	const remSfx = ") % 86400 AS INT)"
	if !strings.HasPrefix(secExpr, remPfx) || !strings.HasSuffix(secExpr, remSfx) {
		return "", "", false
	}
	s2 := secExpr[len(remPfx) : len(secExpr)-len(remSfx)]
	if s1 == "" || s1 != s2 {
		return "", "", false
	}
	return baseDtExpr, s1, true
}

func memEvalSecondsAddMemoR85(row map[string]any, dtExpr, secExpr string, depth int, memo *memExprEvalMemoR85) any {
	dtExpr = strings.TrimSpace(dtExpr)
	secExpr = strings.TrimSpace(secExpr)
	if baseDtExpr, rawSecExpr, fastOK := parseEpochSecondsAddFastPairR79(dtExpr, secExpr); fastOK {
		if hasUnwrappedNullColumnRef(row, baseDtExpr) || hasUnwrappedNullColumnRef(row, rawSecExpr) {
			return nil
		}
		dtVal := resolveColumnValueMemoR85(row, baseDtExpr, depth+1, memo)
		if dtVal == nil {
			return nil
		}
		y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(dtVal)
		if !ok {
			return nil
		}
		var sec int64
		if rv := resolveColumnValueMemoR85(row, rawSecExpr, depth+1, memo); rv != nil {
			if iv, okI := toInt64(rv); okI {
				sec = iv
			} else if fv, okF := toFloat(rv); okF && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
				sec = int64(math.Round(fv))
			} else {
				return nil
			}
		} else if isArithmeticSQLExpr(rawSecExpr) {
			if hasNullArithmeticOperandWithRowMemoR85(row, rawSecExpr, depth+1, memo) {
				return nil
			}
			fv := evalNumericExprMemoR85(row, rawSecExpr, depth+1, memo)
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil
			}
			sec = int64(math.Round(fv))
		} else {
			return nil
		}
		days := sec / 86400
		rem := sec % 86400
		base := time.Date(y, m, d, hh, mm, ss, ns, time.UTC)
		return base.AddDate(0, 0, int(days)).Add(time.Duration(rem) * time.Second).UTC().Format("2006-01-02 15:04:05.000000")
	}
	if hasUnwrappedNullColumnRef(row, dtExpr) || hasUnwrappedNullColumnRef(row, secExpr) {
		return nil
	}
	dtVal := resolveColumnValueMemoR85(row, dtExpr, depth+1, memo)
	if dtVal == nil {
		return nil
	}
	y, m, d, hh, mm, ss, ns, ok := memParseDateTimeWallClock(dtVal)
	if !ok {
		return nil
	}
	var sec int64
	if rv := resolveColumnValueMemoR85(row, secExpr, depth+1, memo); rv != nil {
		if iv, okI := toInt64(rv); okI {
			sec = iv
		} else if fv, okF := toFloat(rv); okF && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			sec = int64(math.Round(fv))
		} else {
			return nil
		}
	} else if isArithmeticSQLExpr(secExpr) {
		fv := evalNumericExprMemoR85(row, secExpr, depth+1, memo)
		if math.IsNaN(fv) || math.IsInf(fv, 0) {
			return nil
		}
		sec = int64(math.Round(fv))
	} else {
		return nil
	}
	base := time.Date(y, m, d, hh, mm, ss, ns, time.UTC)
	days := sec / 86400
	rem := sec % 86400
	return base.AddDate(0, 0, int(days)).Add(time.Duration(rem) * time.Second).UTC().Format("2006-01-02 15:04:05.000000")
}

func memEvalTimestampDiffMemoR85(row map[string]any, unitExpr, startExpr, endExpr string, depth int, memo *memExprEvalMemoR85) any {
	startExpr = strings.TrimSpace(startExpr)
	endExpr = strings.TrimSpace(endExpr)
	var t1, t2 time.Time
	fastMatched := false
	if (strings.HasPrefix(endExpr, "CONVERT_TZ(") || strings.HasPrefix(endExpr, "convert_tz(")) &&
		strings.HasSuffix(endExpr, ")") && hasMatchingOuterParens(endExpr, len("CONVERT_TZ")) {
		tzArgs := splitTopLevelArgs(strings.TrimSpace(endExpr[len("CONVERT_TZ(") : len(endExpr)-1]))
		if len(tzArgs) == 3 && strings.TrimSpace(tzArgs[0]) == startExpr &&
			strings.TrimSpace(unquoteSQLLiteral(strings.TrimSpace(tzArgs[1]))) == "+00:00" {
			toLoc, _, _, errTZ := esast.ParseESTimeZone(unquoteSQLLiteral(strings.TrimSpace(tzArgs[2])))
			if errTZ == nil && toLoc != nil {
				fastMatched = true
				if hasUnwrappedNullColumnRef(row, startExpr) {
					return nil
				}
				v1 := resolveColumnValueMemoR85(row, startExpr, depth+1, memo)
				if v1 == nil {
					return nil
				}
				y1, m1, d1, h1, min1, s1, ns1, ok1 := memParseDateTimeWallClock(v1)
				if !ok1 {
					return nil
				}
				t1 = time.Date(y1, m1, d1, h1, min1, s1, ns1, time.UTC)
				inTZ := t1.In(toLoc)
				t2 = time.Date(inTZ.Year(), inTZ.Month(), inTZ.Day(), inTZ.Hour(), inTZ.Minute(), inTZ.Second(), inTZ.Nanosecond(), time.UTC)
			}
		}
	}
	if !fastMatched {
		if hasUnwrappedNullColumnRef(row, startExpr) || hasUnwrappedNullColumnRef(row, endExpr) {
			return nil
		}
		v1 := resolveColumnValueMemoR85(row, startExpr, depth+1, memo)
		v2 := resolveColumnValueMemoR85(row, endExpr, depth+1, memo)
		if v1 == nil || v2 == nil {
			return nil
		}
		y1, m1, d1, h1, min1, s1, ns1, ok1 := memParseDateTimeWallClock(v1)
		y2, m2, d2, h2, min2, s2, ns2, ok2 := memParseDateTimeWallClock(v2)
		if !ok1 || !ok2 {
			return nil
		}
		t1 = time.Date(y1, m1, d1, h1, min1, s1, ns1, time.UTC)
		t2 = time.Date(y2, m2, d2, h2, min2, s2, ns2, time.UTC)
	}
	switch strings.ToUpper(strings.TrimSpace(unquoteSQLLiteral(strings.TrimSpace(unitExpr)))) {
	case "SECOND":
		return t2.Unix() - t1.Unix()
	case "MINUTE":
		return (t2.Unix() - t1.Unix()) / 60
	case "HOUR":
		return (t2.Unix() - t1.Unix()) / 3600
	case "DAY":
		return (t2.Unix() - t1.Unix()) / 86400
	default:
		return nil
	}
}

func memCoerceArrayOfFloat(v any) []float64 {
	if v == nil {
		return nil
	}
	switch s := v.(type) {
	case []float64:
		if len(s) == 0 {
			return nil
		}
		return s
	case []any:
		out := make([]float64, 0, len(s))
		for _, el := range s {
			f, ok := toFloat(el)
			if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil
			}
			out = append(out, f)
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []string:
		out := make([]float64, 0, len(s))
		for _, el := range s {
			f, err := strconv.ParseFloat(strings.TrimSpace(el), 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return nil
			}
			out = append(out, f)
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			if vec := parseVectorLiteral(trimmed); len(vec) > 0 {
				return vec
			}
		}
	}
	return nil
}

func splitTopLevelFromAndWhere(fromAndWhere string) (fromClause, whereClause string) {
	depth := 0
	inSingleQuote := false
	inBacktick := false
	wherePos := -1
	for i := 0; i <= len(fromAndWhere)-7; i++ {
		ch := fromAndWhere[i]
		if ch == '\\' && inSingleQuote && i+1 < len(fromAndWhere) {
			i++
			continue
		}
		if ch == '\'' && !inBacktick {
			if inSingleQuote && i+1 < len(fromAndWhere) && fromAndWhere[i+1] == '\'' {
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '`' && !inSingleQuote {
			inBacktick = !inBacktick
			continue
		}
		if inSingleQuote || inBacktick {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && fromAndWhere[i:i+7] == " WHERE " {
				wherePos = i
			}
		}
	}
	if wherePos < 0 {
		return strings.TrimSpace(fromAndWhere), ""
	}
	return strings.TrimSpace(fromAndWhere[:wherePos]), strings.TrimSpace(fromAndWhere[wherePos+7:])
}

func memFindMatchingParen(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return -1
	}
	depth := 0
	inSingleQuote := false
	inBacktick := false
	for i := openIdx; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && inSingleQuote && i+1 < len(s) {
			i++
			continue
		}
		if ch == '\'' && !inBacktick {
			if inSingleQuote && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '`' && !inSingleQuote {
			inBacktick = !inBacktick
			continue
		}
		if inSingleQuote || inBacktick {
			continue
		}
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// resolveKNNTopKSubqueries evaluates Doris 4.1.3 top-k kNN window subqueries:
//
//	`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY <scoreExpr> DESC, `_id` ASC) AS `_rn` FROM `<db>`.`<tbl>` WHERE `__DORIS_DELETE_SIGN__` = 0 AND <preFilter>) `_knn_top` WHERE `_rn` <= <topLimit>)
//
// against the in-memory table `tbl`, rewriting each subquery into a deterministic `_id IN (...)` list (or `FALSE`).
func hasKNNTopSubqueryMemR80(sqlExpr string) bool {
	return strings.Contains(sqlExpr, "ROW_NUMBER() OVER (ORDER BY ") || strings.Contains(sqlExpr, "`_knn_top`")
}

func resolveKNNTopKSubqueriesRowsR70(rows []map[string]any, isDup bool, sqlExpr string) string {
	sqlExpr = resolveDirectKNNTopKSubqueriesR80(rows, isDup, sqlExpr)
	const prefix = "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY "
	const overOffset = len("`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER ")
	const innerSelectOffset = len("`_id` IN (SELECT `_id` FROM ")
	const inParenOffset = len("`_id` IN ")
	const orderSuffix = " DESC, `_id` ASC"
	const deleteSignMarker = " WHERE `__DORIS_DELETE_SIGN__` = 0 AND "
	const rnLimitMarker = " WHERE `_rn` <= "

	for guard := 0; guard < 64; guard++ {
		idx := strings.Index(sqlExpr, prefix)
		if idx < 0 {
			break
		}
		closeIn := memFindMatchingParen(sqlExpr, idx+inParenOffset)
		closeInner := memFindMatchingParen(sqlExpr, idx+innerSelectOffset)
		closeOver := memFindMatchingParen(sqlExpr, idx+overOffset)
		if closeIn < 0 || closeInner < 0 || closeOver < 0 || closeOver >= closeInner || closeInner >= closeIn {
			break
		}
		orderBody := sqlExpr[idx+len(prefix) : closeOver]
		if !strings.HasSuffix(orderBody, orderSuffix) {
			break
		}
		scoreExpr := strings.TrimSpace(orderBody[:len(orderBody)-len(orderSuffix)])

		afterOver := sqlExpr[closeOver+1 : closeInner]
		delIdx := strings.Index(afterOver, deleteSignMarker)
		if delIdx < 0 {
			break
		}
		preFilter := strings.TrimSpace(afterOver[delIdx+len(deleteSignMarker):])

		tail := sqlExpr[closeInner+1 : closeIn]
		rnIdx := strings.LastIndex(tail, rnLimitMarker)
		if rnIdx < 0 {
			break
		}
		topLimit, err := strconv.Atoi(strings.TrimSpace(tail[rnIdx+len(rnLimitMarker):]))
		if err != nil || topLimit <= 0 {
			sqlExpr = sqlExpr[:idx] + "FALSE" + sqlExpr[closeIn+1:]
			continue
		}

		if strings.Contains(preFilter, prefix) {
			preFilter = resolveKNNTopKSubqueriesRowsR70(rows, isDup, preFilter)
		}
		if strings.Contains(scoreExpr, prefix) {
			scoreExpr = resolveKNNTopKSubqueriesRowsR70(rows, isDup, scoreExpr)
		}

		type knnCand struct {
			id    string
			score float64
		}
		var cands []knnCand
		for _, row := range rows {
			if !isDup && isTombstoneRow(row) {
				continue
			}
			if !evalWhereExpr(row, preFilter) {
				continue
			}
			sc := evalNumericExpr(row, scoreExpr)
			if math.IsNaN(sc) || math.IsInf(sc, 0) {
				sc = 0
			}
			cands = append(cands, knnCand{
				id:    fmt.Sprintf("%v", row["_id"]),
				score: sc,
			})
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].score != cands[j].score {
				return cands[i].score > cands[j].score
			}
			return cands[i].id < cands[j].id
		})
		if len(cands) > topLimit {
			cands = cands[:topLimit]
		}
		var replacement string
		if len(cands) == 0 {
			replacement = "FALSE"
		} else {
			quoted := make([]string, len(cands))
			for i, c := range cands {
				quoted[i] = "'" + transpiler.EscapeDorisSQLString(c.id) + "'"
			}
			replacement = "`_id` IN (" + strings.Join(quoted, ", ") + ")"
		}
		sqlExpr = sqlExpr[:idx] + replacement + sqlExpr[closeIn+1:]
	}
	return sqlExpr
}

func resolveTopTermsSemiJoinR80Mem(baseRows []map[string]any, sqlExpr string) string {
	const marker = " IN (SELECT `_bucket_key` FROM ("
	for guard := 0; guard < 32; guard++ {
		idx := strings.Index(sqlExpr, marker)
		if idx < 0 {
			break
		}
		inStart := idx + 1 // points to "IN ..."
		closeIn := memFindMatchingParen(sqlExpr, inStart+len("IN "))
		closeInner := memFindMatchingParen(sqlExpr, idx+len(marker)-1)
		if closeIn < 0 || closeInner < 0 || closeInner >= closeIn {
			break
		}
		aliasTail := strings.TrimSpace(sqlExpr[closeInner+1 : closeIn])
		if !strings.HasPrefix(aliasTail, "`_top_terms_") {
			break
		}
		innerSelect := strings.TrimSpace(sqlExpr[idx+len(marker) : closeInner])
		aggRows := evalAggBranch(baseRows, innerSelect)
		var litKeys []string
		for _, ar := range aggRows {
			litKeys = append(litKeys, "'"+transpiler.EscapeDorisSQLString(ar.BucketKey)+"'")
		}
		var replacement string
		if len(litKeys) == 0 {
			// Replace `<expr> IN (...)` safely inside surrounding parens
			replacement = " IN ('__es_no_top_terms_match__')"
		} else {
			replacement = " IN (" + strings.Join(litKeys, ", ") + ")"
		}
		sqlExpr = sqlExpr[:idx] + replacement + sqlExpr[closeIn+1:]
	}
	return sqlExpr
}

func resolveDirectKNNTopKSubqueriesR80(rows []map[string]any, isDup bool, sqlExpr string) string {
	const prefix = "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM "
	const innerSelectOffset = len("`_id` IN (SELECT `_id` FROM ")
	const inParenOffset = len("`_id` IN ")
	const deleteSignMarker = " WHERE `__DORIS_DELETE_SIGN__` = 0 AND "
	const orderByMarker = " ORDER BY "
	const orderSuffix = " DESC, `_id` ASC LIMIT "

	for guard := 0; guard < 64; guard++ {
		idx := strings.Index(sqlExpr, prefix)
		if idx < 0 {
			break
		}
		closeIn := memFindMatchingParen(sqlExpr, idx+inParenOffset)
		closeInner := memFindMatchingParen(sqlExpr, idx+innerSelectOffset)
		if closeIn < 0 || closeInner < 0 || closeInner >= closeIn {
			break
		}
		tail := strings.TrimSpace(sqlExpr[closeInner+1 : closeIn])
		if !strings.HasPrefix(tail, "`_knn_top`") {
			break
		}
		inner := sqlExpr[idx+len(prefix) : closeInner]
		delIdx := strings.Index(inner, deleteSignMarker)
		if delIdx < 0 {
			break
		}
		rest := inner[delIdx+len(deleteSignMarker):]
		ordIdx := strings.LastIndex(rest, orderByMarker)
		if ordIdx < 0 {
			break
		}
		preFilter := strings.TrimSpace(rest[:ordIdx])
		ordRest := rest[ordIdx+len(orderByMarker):]
		limIdx := strings.LastIndex(ordRest, orderSuffix)
		ascSort := false
		var topLimit int
		var err error
		if limIdx < 0 {
			const ascSuffix = " ASC, `_id` ASC LIMIT "
			limIdx = strings.LastIndex(ordRest, ascSuffix)
			if limIdx < 0 {
				break
			}
			ascSort = true
			topLimit, err = strconv.Atoi(strings.TrimSpace(ordRest[limIdx+len(ascSuffix):]))
		} else {
			topLimit, err = strconv.Atoi(strings.TrimSpace(ordRest[limIdx+len(orderSuffix):]))
		}
		scoreExpr := strings.TrimSpace(ordRest[:limIdx])
		if err != nil || topLimit <= 0 {
			sqlExpr = sqlExpr[:idx] + "FALSE" + sqlExpr[closeIn+1:]
			continue
		}
		if hasKNNTopSubqueryMemR80(preFilter) {
			preFilter = resolveKNNTopKSubqueriesRowsR70(rows, isDup, preFilter)
		}
		if hasKNNTopSubqueryMemR80(scoreExpr) {
			scoreExpr = resolveKNNTopKSubqueriesRowsR70(rows, isDup, scoreExpr)
		}
		type knnCand struct {
			id    string
			score float64
		}
		var cands []knnCand
		for _, row := range rows {
			if !isDup && isTombstoneRow(row) {
				continue
			}
			if !evalWhereExpr(row, preFilter) {
				continue
			}
			sc := evalNumericExpr(row, scoreExpr)
			if math.IsNaN(sc) || math.IsInf(sc, 0) {
				sc = 0
			}
			cands = append(cands, knnCand{id: fmt.Sprintf("%v", row["_id"]), score: sc})
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].score != cands[j].score {
				if ascSort {
					return cands[i].score < cands[j].score
				}
				return cands[i].score > cands[j].score
			}
			return cands[i].id < cands[j].id
		})
		if len(cands) > topLimit {
			cands = cands[:topLimit]
		}
		var replacement string
		if len(cands) == 0 {
			replacement = "FALSE"
		} else {
			quoted := make([]string, len(cands))
			for i, c := range cands {
				quoted[i] = "'" + transpiler.EscapeDorisSQLString(c.id) + "'"
			}
			replacement = "`_id` IN (" + strings.Join(quoted, ", ") + ")"
		}
		sqlExpr = sqlExpr[:idx] + replacement + sqlExpr[closeIn+1:]
	}
	return sqlExpr
}

// ----------------------------------------------------------------------------
// Round-62 MemoryBackend Pushdown Helpers (all symbols suffixed with `R62Mem`)
// ----------------------------------------------------------------------------

var (
	reWrappedOrderedAggSubR62Mem = regexp.MustCompile(`^SELECT ` + "`_agg_name`, `_bucket_key`, `_doc_count` FROM \\(SELECT '((?:''|[^'])+)' AS `_agg_name`, (.+?) AS `_bucket_key`, CAST\\((.+?) AS DOUBLE\\) AS `_doc_count`(?:, .+? AS `_ts_ord`)? FROM (.+) GROUP BY (.+?) ORDER BY (.+?) (ASC|DESC) LIMIT (\\d+)\\) `_agg_sub_\\d+`(?: ORDER BY `_ts_ord` (?:ASC|DESC) LIMIT \\d+)?$")
	reGroupedJoinEmptyAggR62Mem  = regexp.MustCompile(`^SELECT '((?:''|[^'])+)' AS ` + "`_agg_name`, .+ AS `_bucket_key`, CAST\\(0 AS DOUBLE\\) AS `_doc_count` FROM .+ WHERE FALSE GROUP BY `_bucket_key`$")
	reGroupedJoinCountAggR62Mem  = regexp.MustCompile(`^SELECT '((?:''|[^'])+)' AS ` + "`_agg_name`, (`_(?:jp|jc)_\\d+`\\.`_(?:jp|jc)_bkey_\\d+`) AS `_bucket_key`, CAST\\(COUNT\\(DISTINCT `base_matched`\\.`_id`\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) GROUP BY `_bucket_key`$")
	reTSTopSubSelectR62Mem       = regexp.MustCompile("^SELECT `__tsid` AS `(_ts_id_\\d+)`, (.+?) AS `(_ts_bkey_\\d+)` FROM `base_matched` WHERE (.+?) GROUP BY `__tsid`, `__tsid_key` ORDER BY (.+?) ASC LIMIT (\\d+)$")
	reTSTopJoinTailR62Mem        = regexp.MustCompile("^\\s*`_ts_top_\\d+` ON `base_matched`\\.`__tsid` = `_ts_top_\\d+`\\.`_ts_id_\\d+`(.*)$")
	reJPSubSelectR62Mem          = regexp.MustCompile("^SELECT DISTINCT `_id` AS `(_jp_id_\\d+)`, (.+?) AS `(_jp_bkey_\\d+)` FROM (.+)$")
	reJPJoinTailR62Mem           = regexp.MustCompile("^\\s*`(_jp_\\d+)`\\s+ON\\s+\\(")
	reJCSubSelectR62Mem          = regexp.MustCompile("^SELECT DISTINCT (.+?) AS `(_jc_pid_\\d+)`, (.+?) AS `(_jc_bkey_\\d+)` FROM (.+)$")
	reJCJoinTailR62Mem           = regexp.MustCompile("^\\s*`(_jc_\\d+)` ON `base_matched`\\.`_id` = `_jc_\\d+`\\.`_jc_pid_\\d+`(.*)$")
)

func rowDocCountWeightR62Mem(row map[string]any, useDocCount bool) int64 {
	if !useDocCount {
		return 1
	}
	srcJSON := extractRowJSONStringR62Mem(row, "_source")
	if srcJSON != "" {
		if v := extractJSONPathFromStr(srcJSON, []string{"_doc_count"}); v != nil {
			if iv, ok := toInt64(v); ok && iv >= 1 {
				return iv
			}
		}
	}
	return 1
}

func extractRowJSONStringR62Mem(row map[string]any, varName string) string {
	if rawElem, ok := row[varName]; ok && rawElem != nil {
		if s, okS := rawElem.(string); okS {
			return s
		}
		if jb, err := json.Marshal(rawElem); err == nil {
			return string(jb)
		}
	}
	if varName == "_source" {
		return string(memExtractRawDocJSON(row))
	}
	return ""
}

func evalJSONExtractArgsR67Mem(row map[string]any, varArg, pathArg string) any {
	varExpr := strings.TrimSpace(varArg)
	varName := strings.Trim(varExpr, "`")
	rawPathLit := unquoteSQLLiteral(strings.TrimSpace(pathArg))
	elemJSON := extractRowJSONStringR62Mem(row, varName)
	if elemJSON == "" {
		if resolved := resolveColumnValue(row, varExpr); resolved != nil {
			if s, okS := resolved.(string); okS {
				elemJSON = s
			} else if jb, err := json.Marshal(resolved); err == nil {
				elemJSON = string(jb)
			}
		}
	}
	return extractJSONPathRawR62Mem(elemJSON, rawPathLit)
}

func extractJSONPathRawR62Mem(rawJSON, rawPath string) any {
	if rawJSON == "" {
		return nil
	}
	trimmedPath := strings.TrimSpace(rawPath)
	if trimmedPath == "$" {
		return extractJSONPathFromStr(rawJSON, nil)
	}
	segs := parseDorisJSONPathSegmentsR63Mem(trimmedPath)
	if len(segs) == 0 {
		return nil
	}
	return extractJSONPathFromStr(rawJSON, segs)
}

func coerceCastArrayOfStringR62Mem(v any) []string {
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			var arr []any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&arr); err == nil {
				return toStringSlice(arr)
			}
		}
	}
	return toStringSlice(v)
}

func resolveRound62AggSubqueriesR62Mem(baseRows []map[string]any, sqlExpr string) string {
	// 1. Plain `sampler` top-N subquery
	const smpPrefix = "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE "
	for guard := 0; guard < 32; guard++ {
		idx := strings.Index(sqlExpr, smpPrefix)
		if idx < 0 {
			break
		}
		closeIn := memFindMatchingParen(sqlExpr, idx+len("`_id` IN "))
		closeInner := memFindMatchingParen(sqlExpr, idx+len("`_id` IN (SELECT `_id` FROM "))
		if closeIn < 0 || closeInner < 0 || closeInner >= closeIn {
			break
		}
		innerBody := sqlExpr[idx+len(smpPrefix) : closeInner]
		orderIdx := strings.LastIndex(innerBody, " ORDER BY CAST(")
		limitIdx := strings.LastIndex(innerBody, " LIMIT ")
		if orderIdx < 0 || limitIdx <= orderIdx {
			break
		}
		baseFilter := strings.TrimSpace(innerBody[:orderIdx])
		scoreHeader := innerBody[orderIdx+len(" ORDER BY CAST(") : limitIdx]
		const scoreSuffix = " AS DOUBLE) DESC, `_id` ASC"
		if !strings.HasSuffix(scoreHeader, scoreSuffix) {
			break
		}
		scoreExpr := strings.TrimSpace(scoreHeader[:len(scoreHeader)-len(scoreSuffix)])
		shardSize, err := strconv.Atoi(strings.TrimSpace(innerBody[limitIdx+len(" LIMIT "):]))
		if err != nil || shardSize <= 0 {
			sqlExpr = sqlExpr[:idx] + "FALSE" + sqlExpr[closeIn+1:]
			continue
		}
		baseFilter = resolveRound62AggSubqueriesR62Mem(baseRows, baseFilter)
		type smpDoc struct {
			id    string
			score float64
		}
		var docs []smpDoc
		evalSmpScore := prepareScoreEvaluatorFromRowSliceR63Mem(baseRows, scoreExpr)
		for _, r := range baseRows {
			if evalWhereExpr(r, baseFilter) {
				sc := evalSmpScore(r)
				if math.IsNaN(sc) || math.IsInf(sc, 0) {
					sc = 0
				}
				docs = append(docs, smpDoc{id: fmt.Sprintf("%v", r["_id"]), score: sc})
			}
		}
		sort.Slice(docs, func(i, j int) bool {
			if docs[i].score != docs[j].score {
				return docs[i].score > docs[j].score
			}
			return docs[i].id < docs[j].id
		})
		if len(docs) > shardSize {
			docs = docs[:shardSize]
		}
		ids := make([]string, len(docs))
		for i, d := range docs {
			ids[i] = d.id
		}
		sqlExpr = sqlExpr[:idx] + formatIDInListR62Mem("`_id`", ids) + sqlExpr[closeIn+1:]
	}

	// 2. `diversified_sampler` partitioned window subquery
	const divPrefix = "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, "
	for guard := 0; guard < 32; guard++ {
		idx := strings.Index(sqlExpr, divPrefix)
		if idx < 0 {
			break
		}
		closeIn := memFindMatchingParen(sqlExpr, idx+len("`_id` IN "))
		closeOuter := memFindMatchingParen(sqlExpr, idx+len("`_id` IN (SELECT `_id` FROM "))
		if closeIn < 0 || closeOuter < 0 {
			break
		}
		innerOpen := idx + len(divPrefix) - len("(SELECT `_id`, ")
		closeInner := memFindMatchingParen(sqlExpr, innerOpen)
		if closeInner < 0 || closeInner >= closeOuter || closeOuter >= closeIn {
			break
		}
		innerSelect := sqlExpr[idx+len(divPrefix) : closeInner]
		keySplit := strings.Index(innerSelect, " AS `_ds_key`, CAST(")
		fromSplit := strings.Index(innerSelect, " AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE ")
		orderSplit := strings.LastIndex(innerSelect, " ORDER BY `_ds_score` DESC, `_id` ASC LIMIT ")
		if keySplit < 0 || fromSplit <= keySplit || orderSplit <= fromSplit {
			break
		}
		partExpr := strings.TrimSpace(innerSelect[:keySplit])
		scoreExpr := strings.TrimSpace(innerSelect[keySplit+len(" AS `_ds_key`, CAST(") : fromSplit])
		baseFilter := strings.TrimSpace(innerSelect[fromSplit+len(" AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE ") : orderSplit])
		shardSize, err1 := strconv.Atoi(strings.TrimSpace(innerSelect[orderSplit+len(" ORDER BY `_ds_score` DESC, `_id` ASC LIMIT "):]))
		tail := sqlExpr[closeOuter+1 : closeIn]
		rnSplit := strings.LastIndex(tail, " WHERE `_ds_rn` <= ")
		if err1 != nil || rnSplit < 0 {
			break
		}
		maxDocs, err2 := strconv.Atoi(strings.TrimSpace(tail[rnSplit+len(" WHERE `_ds_rn` <= "):]))
		if err2 != nil || shardSize <= 0 || maxDocs <= 0 {
			sqlExpr = sqlExpr[:idx] + "FALSE" + sqlExpr[closeIn+1:]
			continue
		}
		baseFilter = resolveRound62AggSubqueriesR62Mem(baseRows, baseFilter)
		type divDoc struct {
			id    string
			key   string
			score float64
		}
		var docs []divDoc
		evalDivScore := prepareScoreEvaluatorFromRowSliceR63Mem(baseRows, scoreExpr)
		for _, r := range baseRows {
			if evalWhereExpr(r, baseFilter) {
				idStr := fmt.Sprintf("%v", r["_id"])
				kv := resolveColumnValue(r, partExpr)
				keyStr := "__null_id__:" + idStr
				if kv != nil && fmt.Sprintf("%v", kv) != "" {
					keyStr = fmt.Sprintf("%v", kv)
				}
				sc := evalDivScore(r)
				if math.IsNaN(sc) || math.IsInf(sc, 0) {
					sc = 0
				}
				docs = append(docs, divDoc{id: idStr, key: keyStr, score: sc})
			}
		}
		sort.Slice(docs, func(i, j int) bool {
			if docs[i].score != docs[j].score {
				return docs[i].score > docs[j].score
			}
			return docs[i].id < docs[j].id
		})
		if len(docs) > shardSize {
			docs = docs[:shardSize]
		}
		seenPerKey := make(map[string]int)
		var keptIDs []string
		for _, d := range docs {
			if seenPerKey[d.key] < maxDocs {
				seenPerKey[d.key]++
				keptIDs = append(keptIDs, d.id)
			}
		}
		sqlExpr = sqlExpr[:idx] + formatIDInListR62Mem("`_id`", keptIDs) + sqlExpr[closeIn+1:]
	}

	// 3. `children` agg parent-ID subquery: `<lhs> IN (SELECT `_id` FROM `base_matched` WHERE <pCond>)`
	const childMarker = " IN (SELECT `_id` FROM `base_matched` WHERE "
	for guard := 0; guard < 32; guard++ {
		mIdx := strings.Index(sqlExpr, childMarker)
		if mIdx < 0 {
			break
		}
		openParen := mIdx + len(" IN ")
		closeParen := memFindMatchingParen(sqlExpr, openParen)
		if closeParen < 0 {
			break
		}
		// Locate start of `<lhs>` (either start of string or after `(`, `AND `, `OR `)
		lhsStart := findComparisonLHSStartR62Mem(sqlExpr, mIdx)
		lhsExpr := strings.TrimSpace(sqlExpr[lhsStart:mIdx])
		pCond := strings.TrimSpace(sqlExpr[mIdx+len(childMarker) : closeParen])
		pCond = resolveRound62AggSubqueriesR62Mem(baseRows, pCond)
		var parentIDs []string
		for _, r := range baseRows {
			if evalWhereExpr(r, pCond) {
				parentIDs = append(parentIDs, fmt.Sprintf("%v", r["_id"]))
			}
		}
		sqlExpr = sqlExpr[:lhsStart] + formatIDInListR62Mem(lhsExpr, parentIDs) + sqlExpr[closeParen+1:]
	}

	// 4. `parent` agg child-parent-ID subquery: `` `_id` IN (SELECT DISTINCT <pExpr> FROM `base_matched` WHERE <cWhere>) ``
	const parentMarker = "`_id` IN (SELECT DISTINCT "
	for guard := 0; guard < 32; guard++ {
		pIdx := strings.Index(sqlExpr, parentMarker)
		if pIdx < 0 {
			break
		}
		openParen := pIdx + len("`_id` IN ")
		closeParen := memFindMatchingParen(sqlExpr, openParen)
		if closeParen < 0 {
			break
		}
		subBody := sqlExpr[pIdx+len(parentMarker) : closeParen]
		fromMarker := " FROM `base_matched` WHERE "
		fIdx := strings.Index(subBody, fromMarker)
		if fIdx < 0 {
			break
		}
		parentColExpr := strings.TrimSpace(subBody[:fIdx])
		cWhere := strings.TrimSpace(subBody[fIdx+len(fromMarker):])
		cWhere = resolveRound62AggSubqueriesR62Mem(baseRows, cWhere)
		seenPID := make(map[string]bool)
		var parentIDs []string
		for _, r := range baseRows {
			if evalWhereExpr(r, cWhere) {
				if pv := resolveColumnValue(r, parentColExpr); pv != nil {
					ps := fmt.Sprintf("%v", pv)
					if ps != "" && !seenPID[ps] {
						seenPID[ps] = true
						parentIDs = append(parentIDs, ps)
					}
				}
			}
		}
		sqlExpr = sqlExpr[:pIdx] + formatIDInListR62Mem("`_id`", parentIDs) + sqlExpr[closeParen+1:]
	}

	sqlExpr = resolveTopTermsSemiJoinR80Mem(baseRows, sqlExpr)
	return sqlExpr
}

func findComparisonLHSStartR62Mem(sqlExpr string, opIdx int) int {
	depth := 0
	inQuote := false
	inBacktick := false
	for i := opIdx - 1; i >= 0; i-- {
		ch := sqlExpr[i]
		if ch == '\'' && !inBacktick {
			inQuote = !inQuote
			continue
		}
		if ch == '`' && !inQuote {
			inBacktick = !inBacktick
			continue
		}
		if inQuote || inBacktick {
			continue
		}
		if ch == ')' {
			depth++
		} else if ch == '(' {
			if depth == 0 {
				return i + 1
			}
			depth--
		} else if depth == 0 {
			if i >= 4 && sqlExpr[i-4:i+1] == " AND " {
				return i + 1
			}
			if i >= 3 && sqlExpr[i-3:i+1] == " OR " {
				return i + 1
			}
		}
	}
	return 0
}

func sliceContainsNilR98(v any) bool {
	s, ok := v.([]any)
	if !ok {
		return false
	}
	for _, item := range s {
		if item == nil {
			return true
		}
	}
	return false
}

func extractDistinctCountExprR98(expr string) string {
	const pfx = "COUNT(DISTINCT "
	idx := strings.Index(expr, pfx)
	if idx < 0 {
		return ""
	}
	open := idx + len("COUNT")
	depth := 0
	inSingle, inBacktick := false, false
	for i := open; i < len(expr); i++ {
		c := expr[i]
		if c == '\'' && !inBacktick {
			if inSingle && i+1 < len(expr) && expr[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if c == '`' && !inSingle {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inBacktick {
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return strings.TrimSpace(expr[idx+len(pfx) : i])
			}
		}
	}
	return ""
}

func formatIDInListR62Mem(lhsExpr string, ids []string) string {
	if len(ids) == 0 {
		return "FALSE"
	}
	quoted := make([]string, len(ids))
	for i, id := range ids {
		quoted[i] = "'" + transpiler.EscapeDorisSQLString(id) + "'"
	}
	return lhsExpr + " IN (" + strings.Join(quoted, ", ") + ")"
}

func evalRound62AggBranchR62Mem(
	baseRows []map[string]any,
	branch string,
	filterHaving func([]AggRow) []AggRow,
) ([]AggRow, bool) {
	if reGroupedJoinEmptyAggR62Mem.MatchString(branch) {
		return nil, true
	}

	if m := reWrappedOrderedAggSubR62Mem.FindStringSubmatch(branch); m != nil {
		sortExpr := strings.TrimSpace(m[6])
		if reAggArrayExplode.MatchString(branch) || reAggArrayExplodeMissing.MatchString(branch) ||
			reAggScalarTerms.MatchString(branch) || reAggScalarTermsMissing.MatchString(branch) ||
			reAggSubTerms.MatchString(branch) ||
			(reAggComposite.MatchString(branch) && (len(splitTopLevelArgs(sortExpr)) > 1 || strings.HasPrefix(strings.ToUpper(sortExpr), "MIN("))) {
			return nil, false
		}
		aggName := strings.ReplaceAll(m[1], "''", "'")
		keySQL := strings.TrimSpace(m[2])
		cntExpr := strings.TrimSpace(m[3])
		fromAndWhere := strings.TrimSpace(m[4])
		dir := strings.ToUpper(strings.TrimSpace(m[7]))
		limit, _ := strconv.Atoi(m[8])

		fromClause, whereClause := splitTopLevelFromAndWhere(fromAndWhere)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)

		isDistinctID := strings.Contains(cntExpr, "COUNT(DISTINCT `_id`)")
		distinctExpr := extractDistinctCountExprR98(cntExpr)
		useDocCnt := distinctExpr == "" && (strings.Contains(cntExpr, "$._doc_count") || strings.Contains(cntExpr, `$."_doc_count"`))

		type ordBucket struct {
			key     string
			sortKey string
			count   int64
		}
		byKey := make(map[string]*ordBucket)
		seenDocKey := make(map[string]bool)

		for _, row := range expanded {
			w := rowDocCountWeightR62Mem(row, useDocCnt)
			bKeys := evalBucketKeyExprs(row, keySQL)
			for _, bKey := range bKeys {
				if bKey == "" {
					continue
				}
				if distinctExpr != "" {
					var dv any
					if isDistinctID && distinctExpr == "`_id`" {
						dv = row["_id"]
					} else {
						dv = resolveColumnValue(row, distinctExpr)
					}
					dk := fmt.Sprintf("%v\x00%s", dv, bKey)
					if seenDocKey[dk] {
						continue
					}
					seenDocKey[dk] = true
				}
				ob, exists := byKey[bKey]
				if !exists {
					sk := bKey
					if sv := resolveColumnValue(row, sortExpr); sv != nil {
						if s := fmt.Sprintf("%v", sv); s != "" {
							sk = s
						}
					}
					ob = &ordBucket{key: bKey, sortKey: sk}
					byKey[bKey] = ob
				}
				ob.count += w
			}
		}

		items := make([]*ordBucket, 0, len(byKey))
		for _, ob := range byKey {
			items = append(items, ob)
		}
		sort.Slice(items, func(i, j int) bool {
			if items[i].sortKey != items[j].sortKey {
				if dir == "DESC" {
					return items[i].sortKey > items[j].sortKey
				}
				return items[i].sortKey < items[j].sortKey
			}
			return items[i].key < items[j].key
		})

		rows := make([]AggRow, 0, len(items))
		for _, ob := range items {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: ob.key,
				DocCount:  ob.count,
				Value:     float64(ob.count),
			})
		}
		rows = filterHaving(rows)
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		return rows, true
	}

	if m := reGroupedJoinCountAggR62Mem.FindStringSubmatch(branch); m != nil {
		aggName := strings.ReplaceAll(m[1], "''", "'")
		bKeyCol := strings.TrimSpace(m[2])
		fromAndWhere := strings.TrimSpace(m[3])
		fromClause, whereClause := splitTopLevelFromAndWhere(fromAndWhere)
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)

		counts := make(map[string]int64)
		seen := make(map[string]bool)
		for _, row := range expanded {
			bKey := evalBucketKeyExpr(row, bKeyCol)
			if bKey == "" {
				continue
			}
			dk := fmt.Sprintf("%v\x00%s", row["_id"], bKey)
			if seen[dk] {
				continue
			}
			seen[dk] = true
			counts[bKey]++
		}
		keys := make([]string, 0, len(counts))
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		rows := make([]AggRow, 0, len(keys))
		for _, k := range keys {
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: k,
				DocCount:  counts[k],
				Value:     float64(counts[k]),
			})
		}
		return filterHaving(rows), true
	}

	return nil, false
}

func matchJPJoinTailR62Mem(afterParen string) (jpAlias, onCond, tailFrom string, ok bool) {
	pm := reJPJoinTailR62Mem.FindStringSubmatchIndex(afterParen)
	if pm == nil {
		return "", "", "", false
	}
	jpAlias = afterParen[pm[2]:pm[3]]
	onOpenIdx := pm[1] - 1
	onCloseIdx := memFindMatchingParen(afterParen, onOpenIdx)
	if onCloseIdx <= onOpenIdx {
		return "", "", "", false
	}
	return jpAlias, afterParen[onOpenIdx+1 : onCloseIdx], afterParen[onCloseIdx+1:], true
}

func expandRound62LeadingJoinR62Mem(
	baseRows []map[string]any,
	currRows []map[string]any,
	fromClause string,
) ([]map[string]any, string, bool) {
	trimmed, prefixLateral, openIdx, found := findLeadingBaseMatchedInnerJoin(fromClause)
	if !found {
		return nil, "", false
	}
	closeIdx := memFindMatchingParen(trimmed, openIdx)
	if closeIdx <= openIdx {
		return nil, "", false
	}
	subquery := trimmed[openIdx+1 : closeIdx]
	afterParen := trimmed[closeIdx+1:]

	// 1. `_ts_top_<N>` (`time_series` sub-aggregation series limiter)
	if tm := reTSTopJoinTailR62Mem.FindStringSubmatch(afterParen); tm != nil {
		if sm := reTSTopSubSelectR62Mem.FindStringSubmatch(subquery); sm != nil {
			bkeyAlias := sm[3]
			tsBucketExpr := sm[2]
			wCond := sm[4]
			sortExpr := sm[5]
			limit, _ := strconv.Atoi(sm[6])
			tailFrom := tm[1]

			type tsEntry struct {
				tsid    string
				bkey    string
				sortHex string
			}
			byTSID := make(map[string]tsEntry)
			for _, r := range baseRows {
				if !evalWhereExpr(r, wCond) {
					continue
				}
				tsidVal := r["__tsid"]
				if tsidVal == nil {
					continue
				}
				tsidStr := fmt.Sprintf("%v", tsidVal)
				if tsidStr == "" {
					continue
				}
				if _, exists := byTSID[tsidStr]; !exists {
					bk := evalBucketKeyExpr(r, tsBucketExpr)
					sh := tsidStr
					if sv := resolveColumnValue(r, sortExpr); sv != nil {
						sh = fmt.Sprintf("%v", sv)
					}
					byTSID[tsidStr] = tsEntry{tsid: tsidStr, bkey: bk, sortHex: sh}
				}
			}
			entries := make([]tsEntry, 0, len(byTSID))
			for _, e := range byTSID {
				entries = append(entries, e)
			}
			sort.Slice(entries, func(i, j int) bool {
				if entries[i].sortHex != entries[j].sortHex {
					return entries[i].sortHex < entries[j].sortHex
				}
				return entries[i].tsid < entries[j].tsid
			})
			if limit > 0 && len(entries) > limit {
				entries = entries[:limit]
			}
			allowed := make(map[string]string, len(entries))
			for _, e := range entries {
				allowed[e.tsid] = e.bkey
			}
			var joined []map[string]any
			for _, r := range currRows {
				tsidStr := fmt.Sprintf("%v", r["__tsid"])
				if bKey, ok := allowed[tsidStr]; ok {
					cp := copyRowMapR62Mem(r)
					cp[bkeyAlias] = bKey
					joined = append(joined, cp)
				}
			}
			return joined, combineJoinLateralTails(prefixLateral, tailFrom), true
		}
	}

	// 2. `_jp_<N>` (grouped `children` sub-agg join: child `base_matched` joined to parent `_jp_N`)
	if jpAlias, onCond, tailFrom, ok := matchJPJoinTailR62Mem(afterParen); ok {
		if sm := reJPSubSelectR62Mem.FindStringSubmatch(subquery); sm != nil {
			jpIDCol := sm[1]
			parentBucketExpr := sm[2]
			jpBKeyCol := sm[3]
			innerFrom, innerWhere := splitTopLevelFromAndWhere(sm[4])

			pRows := expandFromClauseRows(baseRows, innerFrom, innerWhere)
			type jpPair struct {
				pid  string
				bkey string
			}
			seenPair := make(map[string]bool)
			var pairs []jpPair
			for _, pr := range pRows {
				pid := fmt.Sprintf("%v", pr["_id"])
				for _, bk := range evalBucketKeyExprs(pr, parentBucketExpr) {
					if bk == "" {
						continue
					}
					pk := pid + "\x00" + bk
					if !seenPair[pk] {
						seenPair[pk] = true
						pairs = append(pairs, jpPair{pid: pid, bkey: bk})
					}
				}
			}

			qualID := fmt.Sprintf("`%s`.`%s`", jpAlias, jpIDCol)
			qualBKey := fmt.Sprintf("`%s`.`%s`", jpAlias, jpBKeyCol)
			var joined []map[string]any
			for _, cr := range currRows {
				for _, pp := range pairs {
					probe := copyRowMapR62Mem(cr)
					probe[jpIDCol] = pp.pid
					probe[qualID] = pp.pid
					probe[jpBKeyCol] = pp.bkey
					probe[qualBKey] = pp.bkey
					if evalWhereExpr(probe, onCond) {
						joined = append(joined, probe)
					}
				}
			}
			return joined, combineJoinLateralTails(prefixLateral, tailFrom), true
		}
	}

	// 3. `_jc_<N>` (grouped `parent` sub-agg join: parent `base_matched` joined to child `_jc_N`)
	if tm := reJCJoinTailR62Mem.FindStringSubmatch(afterParen); tm != nil {
		if sm := reJCSubSelectR62Mem.FindStringSubmatch(subquery); sm != nil {
			jcAlias := tm[1]
			tailFrom := tm[2]
			parentIDExpr := sm[1]
			jcPIDCol := sm[2]
			parentBucketExpr := sm[3]
			jcBKeyCol := sm[4]
			innerFrom, innerWhere := splitTopLevelFromAndWhere(sm[5])

			cRows := expandFromClauseRows(baseRows, innerFrom, innerWhere)
			byPID := make(map[string][]string)
			seenPair := make(map[string]bool)
			for _, cr := range cRows {
				pv := resolveColumnValue(cr, parentIDExpr)
				if pv == nil {
					continue
				}
				pid := fmt.Sprintf("%v", pv)
				if pid == "" {
					continue
				}
				for _, bk := range evalBucketKeyExprs(cr, parentBucketExpr) {
					if bk == "" {
						continue
					}
					pk := pid + "\x00" + bk
					if !seenPair[pk] {
						seenPair[pk] = true
						byPID[pid] = append(byPID[pid], bk)
					}
				}
			}

			qualPID := fmt.Sprintf("`%s`.`%s`", jcAlias, jcPIDCol)
			qualBKey := fmt.Sprintf("`%s`.`%s`", jcAlias, jcBKeyCol)
			var joined []map[string]any
			for _, pr := range currRows {
				pid := fmt.Sprintf("%v", pr["_id"])
				for _, bk := range byPID[pid] {
					cp := copyRowMapR62Mem(pr)
					cp[jcPIDCol] = pid
					cp[qualPID] = pid
					cp[jcBKeyCol] = bk
					cp[qualBKey] = bk
					joined = append(joined, cp)
				}
			}
			return joined, combineJoinLateralTails(prefixLateral, tailFrom), true
		}
	}

	return nil, "", false
}

func copyRowMapR62Mem(src map[string]any) map[string]any {
	cp := make(map[string]any, len(src)+4)
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func evalColumnFuncR62Mem(row map[string]any, colExpr string) (any, bool) {
	// 1. Table-qualified `base_matched`.<rest> and `CAST(`base_matched`.`_doc`... AS ...)`
	if strings.HasPrefix(colExpr, "`base_matched`.") {
		return resolveColumnValue(row, strings.TrimPrefix(colExpr, "`base_matched`.")), true
	}
	if strings.HasPrefix(colExpr, "CAST(`base_matched`.`_doc`") {
		rewritten := "CAST(`_doc`" + colExpr[len("CAST(`base_matched`.`_doc`"):]
		return resolveColumnValue(row, rewritten), true
	}
	if strings.HasPrefix(colExpr, "TRY_CAST(`base_matched`.`_doc`") {
		rewritten := "TRY_CAST(`_doc`" + colExpr[len("TRY_CAST(`base_matched`.`_doc`"):]
		return resolveColumnValue(row, rewritten), true
	}
	// Joined alias column lookup (`_jp_1`.`_jp_bkey_1`, `_jc_1`.`_jc_bkey_1`, `_ts_top_1`.`_ts_bkey_1`)
	if dotIdx := strings.Index(colExpr, "`.`"); dotIdx > 1 && strings.HasPrefix(colExpr, "`") && strings.HasSuffix(colExpr, "`") {
		if v, ok := row[colExpr]; ok {
			return v, true
		}
		shortCol := colExpr[dotIdx+3 : len(colExpr)-1]
		if v, ok := row[shortCol]; ok {
			return v, true
		}
	}

	// 2. Unwrapped `_doc`['a']['b'] path extraction (used in IS NOT NULL predicates)
	if strings.HasPrefix(colExpr, "`_doc`['") && strings.HasSuffix(colExpr, "']") {
		pathPart := colExpr[len("`_doc`"):]
		var segs []string
		for _, p := range strings.Split(pathPart, "['") {
			p = strings.TrimSuffix(p, "']")
			if p != "" {
				p = strings.ReplaceAll(p, "''", "'")
				p = strings.ReplaceAll(p, `\\`, `\`)
				segs = append(segs, p)
			}
		}
		srcStr := extractRowJSONStringR62Mem(row, "_doc")
		if srcStr == "" {
			srcStr = extractRowJSONStringR62Mem(row, "_source")
		}
		return extractJSONPathFromStr(srcStr, segs), true
	}

	// 3. Single-element / dynamic array literal `[expr]` or `ARRAY(expr, ...)` / `CAST(ARRAY(...) AS ARRAY<...>)`
	if (strings.HasPrefix(colExpr, "CAST(ARRAY(") || strings.HasPrefix(colExpr, "TRY_CAST(ARRAY(")) && strings.HasSuffix(colExpr, ")") {
		openIdx := strings.IndexByte(colExpr, '(')
		if openIdx >= 0 && hasMatchingOuterParens(colExpr, openIdx) {
			if asIdx := strings.LastIndex(colExpr, " AS ARRAY<"); asIdx > openIdx {
				colExpr = strings.TrimSpace(colExpr[openIdx+1 : asIdx])
			}
		}
	}
	if len(colExpr) >= 7 && strings.EqualFold(colExpr[:6], "ARRAY(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, 5) {
		inner := strings.TrimSpace(colExpr[6 : len(colExpr)-1])
		if inner == "" {
			return []any{}, true
		}
		args := splitTopLevelArgs(inner)
		if len(args) == 1 {
			v := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if v == nil {
				return []any{nil}, true
			}
			switch v.(type) {
			case []any, []string:
				return toStringSlice(v), true
			default:
				return []string{fmt.Sprintf("%v", v)}, true
			}
		}
		out := make([]any, 0, len(args))
		for _, a := range args {
			out = append(out, resolveColumnValue(row, strings.TrimSpace(a)))
		}
		return out, true
	}
	if strings.HasPrefix(colExpr, "[") && strings.HasSuffix(colExpr, "]") {
		inner := strings.TrimSpace(colExpr[1 : len(colExpr)-1])
		if inner == "" || strings.EqualFold(inner, "NULL") {
			return []any{nil}, true
		}
		args := splitTopLevelArgs(inner)
		if len(args) == 1 {
			v := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if v == nil {
				return nil, true
			}
			switch v.(type) {
			case []any, []string:
				return toStringSlice(v), true
			default:
				return []string{fmt.Sprintf("%v", v)}, true
			}
		}
	}

	// 4a. `LEFT(str, n)`
	if (strings.HasPrefix(colExpr, "LEFT(") || strings.HasPrefix(colExpr, "left(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("LEFT")) {
		args := splitTopLevelArgs(colExpr[len("LEFT(") : len(colExpr)-1])
		if len(args) == 2 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			n := int(evalNumericExpr(row, strings.TrimSpace(args[1])))
			if sv == nil || n <= 0 {
				if sv == nil {
					return nil, true
				}
				return "", true
			}
			s := fmt.Sprintf("%v", sv)
			if n >= len(s) {
				return s, true
			}
			return s[:n], true
		}
		return nil, true
	}

	// 4. `RIGHT(str, n)`
	if (strings.HasPrefix(colExpr, "RIGHT(") || strings.HasPrefix(colExpr, "right(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("RIGHT")) {
		args := splitTopLevelArgs(colExpr[len("RIGHT(") : len(colExpr)-1])
		if len(args) == 2 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			n := int(evalNumericExpr(row, strings.TrimSpace(args[1])))
			if sv == nil || n <= 0 {
				if sv == nil {
					return nil, true
				}
				return "", true
			}
			s := fmt.Sprintf("%v", sv)
			if n >= len(s) {
				return s, true
			}
			return s[len(s)-n:], true
		}
		return nil, true
	}

	// 5. `RPAD(str, len, pad)`
	if (strings.HasPrefix(colExpr, "RPAD(") || strings.HasPrefix(colExpr, "rpad(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("RPAD")) {
		args := splitTopLevelArgs(colExpr[len("RPAD(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			targetLen := int(evalNumericExpr(row, strings.TrimSpace(args[1])))
			padStr := unquoteSQLLiteral(strings.TrimSpace(args[2]))
			if sv == nil || targetLen < 0 {
				return nil, true
			}
			s := fmt.Sprintf("%v", sv)
			if len(s) >= targetLen {
				return s[:targetLen], true
			}
			if padStr == "" {
				return s, true
			}
			var sb strings.Builder
			sb.WriteString(s)
			for sb.Len() < targetLen {
				rem := targetLen - sb.Len()
				if rem >= len(padStr) {
					sb.WriteString(padStr)
				} else {
					sb.WriteString(padStr[:rem])
				}
			}
			return sb.String(), true
		}
		return nil, true
	}

	// 6. `REPLACE(str, old, new)`
	if (strings.HasPrefix(colExpr, "REPLACE(") || strings.HasPrefix(colExpr, "replace(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("REPLACE")) {
		args := splitTopLevelArgs(colExpr[len("REPLACE(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if sv == nil {
				return nil, true
			}
			oldSub := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			newSub := unquoteSQLLiteral(strings.TrimSpace(args[2]))
			return strings.ReplaceAll(fmt.Sprintf("%v", sv), oldSub, newSub), true
		}
		return nil, true
	}

	// 7. `CONV(str, fromBase, toBase)`
	if (strings.HasPrefix(colExpr, "CONV(") || strings.HasPrefix(colExpr, "conv(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("CONV")) {
		args := splitTopLevelArgs(colExpr[len("CONV(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			fromBase, err1 := strconv.Atoi(strings.TrimSpace(args[1]))
			toBase, err2 := strconv.Atoi(strings.TrimSpace(args[2]))
			if sv == nil || err1 != nil || err2 != nil || fromBase < 2 || fromBase > 36 || toBase < 2 || toBase > 36 {
				return nil, true
			}
			u, err := strconv.ParseUint(strings.TrimSpace(fmt.Sprintf("%v", sv)), fromBase, 64)
			if err != nil {
				return nil, true
			}
			return strings.ToUpper(strconv.FormatUint(u, toBase)), true
		}
		return nil, true
	}

	// 8. `UNHEX(hexStr)` and `FROM_BASE64(b64Str)`
	if (strings.HasPrefix(colExpr, "UNHEX(") || strings.HasPrefix(colExpr, "unhex(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("UNHEX")) {
		inner := strings.TrimSpace(colExpr[len("UNHEX(") : len(colExpr)-1])
		sv := resolveColumnValue(row, inner)
		if sv == nil {
			return nil, true
		}
		b, err := hex.DecodeString(strings.TrimSpace(fmt.Sprintf("%v", sv)))
		if err != nil {
			return nil, true
		}
		return b, true
	}
	if (strings.HasPrefix(colExpr, "FROM_BASE64(") || strings.HasPrefix(colExpr, "from_base64(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("FROM_BASE64")) {
		inner := strings.TrimSpace(colExpr[len("FROM_BASE64(") : len(colExpr)-1])
		sv := resolveColumnValue(row, inner)
		if sv == nil {
			return nil, true
		}
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(fmt.Sprintf("%v", sv)))
		if err != nil {
			return nil, true
		}
		return b, true
	}

	// 9. `IPV4_NUM_TO_STRING(num)` & `IPV6_NUM_TO_STRING(bytes)` & `IPV6_STRING_TO_NUM_OR_NULL(str)`
	if strings.HasPrefix(colExpr, "IPV4_NUM_TO_STRING(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("IPV4_NUM_TO_STRING")) {
		inner := strings.TrimSpace(colExpr[len("IPV4_NUM_TO_STRING(") : len(colExpr)-1])
		nv := resolveColumnValue(row, inner)
		if nv == nil && isArithmeticSQLExpr(inner) {
			nv = int64(math.Trunc(evalNumericExpr(row, inner)))
		}
		if iv, ok := toInt64(nv); ok && iv >= 0 && iv <= 0xffffffff {
			var b4 [4]byte
			// #nosec G115 -- explicit range guard `0 <= iv <= 0xffffffff` above
			binary.BigEndian.PutUint32(b4[:], uint32(iv))
			return netip.AddrFrom4(b4).String(), true
		}
		return nil, true
	}
	if strings.HasPrefix(colExpr, "IPV6_NUM_TO_STRING(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("IPV6_NUM_TO_STRING")) {
		inner := strings.TrimSpace(colExpr[len("IPV6_NUM_TO_STRING(") : len(colExpr)-1])
		bv := resolveColumnValue(row, inner)
		if rawBytes, ok := bv.([]byte); ok && len(rawBytes) == 16 {
			var b16 [16]byte
			copy(b16[:], rawBytes)
			return netip.AddrFrom16(b16).String(), true
		}
		return nil, true
	}
	if strings.HasPrefix(colExpr, "IPV6_STRING_TO_NUM_OR_NULL(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("IPV6_STRING_TO_NUM_OR_NULL")) {
		inner := strings.TrimSpace(colExpr[len("IPV6_STRING_TO_NUM_OR_NULL(") : len(colExpr)-1])
		sv := resolveColumnValue(row, inner)
		if sv != nil {
			s := strings.TrimSpace(fmt.Sprintf("%v", sv))
			if strings.Contains(s, ":") {
				if ip := net.ParseIP(s); ip != nil {
					if ip16 := ip.To16(); len(ip16) == 16 {
						out := make([]byte, 16)
						copy(out, ip16)
						return out, true
					}
				}
			}
		}
		return nil, true
	}

	// 10. `MURMUR_HASH3_32(arg1, arg2, ...)`
	if (strings.HasPrefix(colExpr, "MURMUR_HASH3_32(") || strings.HasPrefix(colExpr, "murmur_hash3_32(")) && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("MURMUR_HASH3_32")) {
		args := splitTopLevelArgs(colExpr[len("MURMUR_HASH3_32(") : len(colExpr)-1])
		var buf []byte
		for _, a := range args {
			av := resolveColumnValue(row, strings.TrimSpace(a))
			if av == nil {
				return nil, true
			}
			buf = append(buf, []byte(fmt.Sprintf("%v", av))...)
		}
		return int64(transpiler.LuceneMurmurHash3X8632(buf, 104729)), true
	}

	return nil, false
}

func parseQuotedListInHavingR79(listStr string) map[string]bool {
	out := make(map[string]bool)
	for _, tok := range splitTopLevelArgs(listStr) {
		tok = strings.TrimSpace(tok)
		if tok != "" {
			out[unquoteSQLLiteral(tok)] = true
		}
	}
	return out
}

func finalizeMemTermsBucketsR79(
	filterHaving func([]AggRow) []AggRow,
	aggName string,
	counts map[string]int64,
	havingClause string,
	orderClause string,
	limit int,
) []AggRow {
	var minDocCount int64
	var incSet, excSet map[string]bool
	if strings.TrimSpace(havingClause) != "" {
		for _, part := range splitTopLevelLogicalOp(havingClause, " AND ") {
			p := strings.TrimSpace(part)
			switch {
			case strings.Contains(p, ">= "):
				idx := strings.LastIndex(p, ">= ")
				if n, err := strconv.ParseInt(strings.TrimSpace(p[idx+3:]), 10, 64); err == nil {
					minDocCount = n
				}
			case strings.HasPrefix(p, "`_bucket_key` IN (") && strings.HasSuffix(p, ")"):
				incSet = parseQuotedListInHavingR79(p[len("`_bucket_key` IN (") : len(p)-1])
			case strings.HasPrefix(p, "`_bucket_key` NOT IN (") && strings.HasSuffix(p, ")"):
				excSet = parseQuotedListInHavingR79(p[len("`_bucket_key` NOT IN (") : len(p)-1])
			}
		}
	}

	rows := make([]AggRow, 0, len(counts))
	for k, c := range counts {
		if minDocCount > 0 && c < minDocCount {
			continue
		}
		if incSet != nil && !incSet[k] {
			continue
		}
		if excSet != nil && excSet[k] {
			continue
		}
		rows = append(rows, AggRow{
			AggName:   aggName,
			BucketKey: k,
			DocCount:  c,
			Value:     float64(c),
		})
	}
	rows = filterHaving(rows)

	type orderTerm struct {
		isCount   bool
		isNumeric bool
		desc      bool
	}
	var orderTerms []orderTerm
	for _, rawPart := range splitTopLevelArgs(orderClause) {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		up := strings.ToUpper(p)
		desc := strings.HasSuffix(up, " DESC")
		if strings.Contains(p, "`_doc_count`") {
			orderTerms = append(orderTerms, orderTerm{isCount: true, desc: desc})
		} else if strings.Contains(p, "`_bucket_key`") {
			orderTerms = append(orderTerms, orderTerm{isNumeric: strings.Contains(up, "TRY_CAST("), desc: desc})
		}
	}
	if len(orderTerms) == 0 {
		orderTerms = []orderTerm{{isCount: true, desc: true}, {desc: false}}
	}

	sort.Slice(rows, func(i, j int) bool {
		for _, ot := range orderTerms {
			var cmp int
			if ot.isCount {
				if rows[i].DocCount < rows[j].DocCount {
					cmp = -1
				} else if rows[i].DocCount > rows[j].DocCount {
					cmp = 1
				}
			} else if ot.isNumeric {
				fi, errI := strconv.ParseFloat(rows[i].BucketKey, 64)
				fj, errJ := strconv.ParseFloat(rows[j].BucketKey, 64)
				if errI == nil && errJ == nil {
					if fi < fj {
						cmp = -1
					} else if fi > fj {
						cmp = 1
					}
				} else if rows[i].BucketKey < rows[j].BucketKey {
					cmp = -1
				} else if rows[i].BucketKey > rows[j].BucketKey {
					cmp = 1
				}
			} else {
				if rows[i].BucketKey < rows[j].BucketKey {
					cmp = -1
				} else if rows[i].BucketKey > rows[j].BucketKey {
					cmp = 1
				}
			}
			if cmp != 0 {
				if ot.desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return rows[i].BucketKey < rows[j].BucketKey
	})

	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func sortMemCompositeBucketsWithPrefixR87(rows []AggRow, orderClause string, isSubComposite bool) {
	rawTerms := splitTopLevelArgs(orderClause)
	type compOrdSpec struct {
		isDocCount bool
		isBigInt   bool
		isFloat    bool
		desc       bool
	}
	specs := make([]compOrdSpec, 0, len(rawTerms))
	keySpecIdx := make([]int, 0, len(rawTerms))
	numKeySpecs := 0
	for _, rt := range rawTerms {
		up := strings.ToUpper(strings.TrimSpace(rt))
		spec := compOrdSpec{
			isDocCount: strings.Contains(up, "`_DOC_COUNT`"),
			isBigInt:   strings.Contains(up, "AS LARGEINT") || strings.Contains(up, "AS BIGINT"),
			isFloat:    strings.Contains(up, "AS DOUBLE"),
			desc:       strings.HasSuffix(up, " DESC"),
		}
		if spec.isDocCount {
			keySpecIdx = append(keySpecIdx, -1)
		} else {
			keySpecIdx = append(keySpecIdx, numKeySpecs)
			numKeySpecs++
		}
		specs = append(specs, spec)
	}
	sort.Slice(rows, func(i, j int) bool {
		pi := splitCompositeBucketKey(rows[i].BucketKey)
		pj := splitCompositeBucketKey(rows[j].BucketKey)
		offI, offJ := 0, 0
		if isSubComposite && numKeySpecs > 0 {
			if len(pi) > numKeySpecs {
				offI = len(pi) - numKeySpecs
			}
			if len(pj) > numKeySpecs {
				offJ = len(pj) - numKeySpecs
			}
			minPref := offI
			if offJ < minPref {
				minPref = offJ
			}
			for p := 0; p < minPref; p++ {
				if cmp := strings.Compare(pi[p], pj[p]); cmp != 0 {
					return cmp < 0
				}
			}
			if offI != offJ {
				return offI < offJ
			}
		}
		for tIdx, spec := range specs {
			var cmp int
			if spec.isDocCount {
				if rows[i].DocCount < rows[j].DocCount {
					cmp = -1
				} else if rows[i].DocCount > rows[j].DocCount {
					cmp = 1
				}
			} else {
				compIdx := keySpecIdx[tIdx]
				var si, sj string
				if offI+compIdx < len(pi) {
					si = pi[offI+compIdx]
				}
				if offJ+compIdx < len(pj) {
					sj = pj[offJ+compIdx]
				}
				if spec.isBigInt {
					bi, okI := parseMemBigIntR65(si)
					bj, okJ := parseMemBigIntR65(sj)
					if okI && okJ {
						cmp = bi.Cmp(bj)
					} else {
						cmp = strings.Compare(si, sj)
					}
				} else if spec.isFloat {
					fi, errI := strconv.ParseFloat(si, 64)
					fj, errJ := strconv.ParseFloat(sj, 64)
					if errI == nil && errJ == nil {
						if fi < fj {
							cmp = -1
						} else if fi > fj {
							cmp = 1
						}
					} else {
						cmp = strings.Compare(si, sj)
					}
				} else {
					cmp = strings.Compare(si, sj)
				}
			}
			if cmp != 0 {
				if spec.desc {
					return cmp > 0
				}
				return cmp < 0
			}
		}
		return rows[i].BucketKey < rows[j].BucketKey
	})
}

func evalDoris4SearchDSLR80Mem(row map[string]any, dsl, defaultCol, defaultOp string) bool {
	tokens := tokenizeSearchDSLR81Mem(dsl)
	if len(tokens) == 0 {
		return false
	}
	pos := 0
	evalTerm := func(tok, activeDefaultCol string) bool {
		polarity := byte(0)
		if strings.HasPrefix(tok, "+") || strings.HasPrefix(tok, "-") {
			polarity = tok[0]
			tok = tok[1:]
		}
		fieldCol := activeDefaultCol
		if colon := strings.IndexByte(tok, ':'); colon > 0 {
			prefix := tok[:colon]
			if !strings.HasPrefix(prefix, `"`) {
				fieldCol = prefix
				tok = tok[colon+1:]
			}
		}
		tok = strings.TrimSpace(tok)
		matchOp := "MATCH_ANY"
		if len(tok) >= 2 && strings.HasPrefix(tok, `"`) && strings.HasSuffix(tok, `"`) {
			tok = tok[1 : len(tok)-1]
			matchOp = "MATCH_PHRASE"
		} else if strings.EqualFold(defaultOp, "AND") {
			matchOp = "MATCH_ALL"
		}
		hit := evalFulltextMatch(row, "`"+fieldCol+"`", matchOp, tok)
		if polarity == '-' {
			return !hit
		}
		return hit
	}
	var parseOr func(depth int, curDefaultCol string) bool
	var parseNot func(depth int, curDefaultCol string) bool
	parseNot = func(depth int, curDefaultCol string) bool {
		if depth > 64 || pos >= len(tokens) {
			pos = len(tokens)
			return false
		}
		if tokens[pos] == "NOT" {
			pos++
			return !parseNot(depth+1, curDefaultCol)
		}
		negGroup := false
		if strings.HasPrefix(tokens[pos], "-(") || strings.HasPrefix(tokens[pos], "+(") {
			negGroup = tokens[pos][0] == '-'
			tokens[pos] = "("
		}
		if strings.HasPrefix(tokens[pos], "-") && strings.HasSuffix(tokens[pos], ":(") {
			fld := strings.TrimSuffix(strings.TrimPrefix(tokens[pos], "-"), ":(")
			pos++
			if fld == "" {
				fld = curDefaultCol
			}
			res := parseOr(depth+1, fld)
			if pos < len(tokens) && tokens[pos] == ")" {
				pos++
			}
			return !res
		}
		if strings.HasPrefix(tokens[pos], "+") && strings.HasSuffix(tokens[pos], ":(") {
			fld := strings.TrimSuffix(strings.TrimPrefix(tokens[pos], "+"), ":(")
			pos++
			if fld == "" {
				fld = curDefaultCol
			}
			res := parseOr(depth+1, fld)
			if pos < len(tokens) && tokens[pos] == ")" {
				pos++
			}
			return res
		}
		if strings.HasSuffix(tokens[pos], ":(") {
			fld := strings.TrimSuffix(tokens[pos], ":(")
			pos++
			if fld == "" {
				fld = curDefaultCol
			}
			res := parseOr(depth+1, fld)
			if pos < len(tokens) && tokens[pos] == ")" {
				pos++
			}
			return res
		}
		if tokens[pos] == "(" {
			pos++
			res := parseOr(depth+1, curDefaultCol)
			if pos < len(tokens) && tokens[pos] == ")" {
				pos++
			}
			if negGroup {
				return !res
			}
			return res
		}
		if tokens[pos] == ")" || tokens[pos] == "AND" || tokens[pos] == "OR" {
			pos++
			return false
		}
		tok := tokens[pos]
		pos++
		return evalTerm(tok, curDefaultCol)
	}
	parseAnd := func(depth int, curDefaultCol string) bool {
		if depth > 64 || pos >= len(tokens) {
			pos = len(tokens)
			return false
		}
		type item struct {
			required bool
			excluded bool
			val      bool
		}
		var clauses []item
		for pos < len(tokens) && tokens[pos] != ")" && tokens[pos] != "OR" {
			startPos := pos
			if tokens[pos] == "AND" {
				if len(clauses) == 0 {
					pos++
					continue
				}
				clauses[len(clauses)-1].required = true
				pos++
				rhs := parseNot(depth+1, curDefaultCol)
				clauses = append(clauses, item{required: true, val: rhs})
				continue
			}
			curTok := tokens[pos]
			req := strings.HasPrefix(curTok, "+") || strings.EqualFold(defaultOp, "AND")
			exc := strings.HasPrefix(curTok, "-")
			if curTok == "NOT" && pos+1 < len(tokens) {
				pos++
				val := parseNot(depth+1, curDefaultCol)
				clauses = append(clauses, item{required: true, excluded: true, val: !val})
				continue
			}
			val := parseNot(depth+1, curDefaultCol)
			clauses = append(clauses, item{required: req || exc, excluded: exc, val: val})
			if pos == startPos {
				pos = len(tokens)
				break
			}
		}
		if len(clauses) == 0 {
			return false
		}
		hasOpt := false
		optHit := false
		hasReqPos := false
		for _, c := range clauses {
			if c.required {
				if !c.excluded {
					hasReqPos = true
				}
				if !c.val {
					return false
				}
			} else {
				hasOpt = true
				if c.val {
					optHit = true
				}
			}
		}
		if hasReqPos {
			return true
		}
		if hasOpt {
			return optHit
		}
		return true
	}
	parseOr = func(depth int, curDefaultCol string) bool {
		if depth > 64 || pos >= len(tokens) {
			pos = len(tokens)
			return false
		}
		res := parseAnd(depth+1, curDefaultCol)
		for pos < len(tokens) && tokens[pos] == "OR" {
			pos++
			rhs := parseAnd(depth+1, curDefaultCol)
			res = res || rhs
		}
		return res
	}
	return parseOr(0, defaultCol)
}

func tokenizeSearchDSLR81Mem(dsl string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(dsl); i++ {
		ch := dsl[i]
		if ch == '\\' && inQuotes && i+1 < len(dsl) && (dsl[i+1] == '"' || dsl[i+1] == '\\') {
			cur.WriteByte(dsl[i+1])
			i++
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(ch)
			continue
		}
		if !inQuotes {
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				flush()
				continue
			}
			if ch == '(' {
				if cur.Len() > 0 && strings.HasSuffix(cur.String(), ":") {
					cur.WriteByte(ch)
					flush()
					continue
				}
				if cur.Len() == 1 && (cur.String() == "-" || cur.String() == "+") {
					cur.WriteByte(ch)
					flush()
					continue
				}
				flush()
				out = append(out, "(")
				continue
			}
			if ch == ')' {
				flush()
				out = append(out, ")")
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return out
}
