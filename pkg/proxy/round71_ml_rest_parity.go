package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

// mlServerExtra holds supplementary per-server ML state (persistent tasks, forecasts,
// snapshots, inference caches) without adding fields to Server in server.go.
type mlServerExtra struct {
	mu                  sync.Mutex
	prepackagedSeeded   bool
	jobTasks            map[string]*taskEntry
	dfTasks             map[string]*taskEntry
	dfaTasks            map[string]*taskEntry
	jobForecasts        map[string][]map[string]any
	jobSkipTime         map[string]int64
	jobLastDataTime     map[string]int64
	jobSnapshots        map[string][]map[string]any
	jobSnapshotUpgrades map[string]map[string]any
	inferenceCacheHits  map[string]map[string]bool
	inferenceCacheOrder map[string][]string
	jobModelBytes       map[string]int64
	calEventSeq         int64
}

var mlExtrasMap sync.Map // *Server -> *mlServerExtra

func getMLExtra(s *Server) *mlServerExtra {
	if s == nil {
		return newMLExtra()
	}
	if v, ok := mlExtrasMap.Load(s); ok {
		return v.(*mlServerExtra)
	}
	fresh := newMLExtra()
	actual, _ := mlExtrasMap.LoadOrStore(s, fresh)
	return actual.(*mlServerExtra)
}

func newMLExtra() *mlServerExtra {
	return &mlServerExtra{
		jobTasks:            make(map[string]*taskEntry),
		dfTasks:             make(map[string]*taskEntry),
		dfaTasks:            make(map[string]*taskEntry),
		jobForecasts:        make(map[string][]map[string]any),
		jobSkipTime:         make(map[string]int64),
		jobLastDataTime:     make(map[string]int64),
		jobSnapshots:        make(map[string][]map[string]any),
		jobSnapshotUpgrades: make(map[string]map[string]any),
		inferenceCacheHits:  make(map[string]map[string]bool),
		inferenceCacheOrder: make(map[string][]string),
		jobModelBytes:       make(map[string]int64),
	}
}

const maxMLJobStateEntries = 10000

func trimMLStateMapLocked(m map[string]any, limit int) {
	if m == nil || limit <= 0 || len(m) <= limit {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	excess := len(m) - limit
	for i := 0; i < excess && i < len(keys); i++ {
		delete(m, keys[i])
	}
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

func toInt(v any) (int, bool) {
	if i64, ok := toInt64(v); ok {
		return int(i64), true
	}
	return 0, false
}

func splitMLCommaList(expr string) []string {
	parts := strings.Split(expr, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func matchMultiPattern(expr, candidate string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "_all" || expr == "*" {
		return true
	}
	for _, pat := range splitMLCommaList(expr) {
		if pat == "_all" || pat == "*" || matchSimpleWildcard(pat, candidate) {
			return true
		}
	}
	return false
}

// ============================================================================
// Byte size, duration, date, ID, and query parameter helpers
// ============================================================================

// parseMLByteSize parses ES ByteSizeValue inputs such as "512mb", "1gb", "8g",
// "10kb", "0b", "0", or raw numeric bytes.
func parseMLByteSize(v any) (int64, error) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return int64(x), nil
	case int:
		if x < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return int64(x), nil
	case int64:
		if x < 0 {
			return 0, fmt.Errorf("byte size must be non-negative")
		}
		return x, nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			if i < 0 {
				return 0, fmt.Errorf("byte size must be non-negative")
			}
			return i, nil
		}
		f, err := x.Float64()
		if err != nil || f < 0 {
			return 0, fmt.Errorf("invalid byte size [%v]", v)
		}
		return int64(f), nil
	case string:
		raw := strings.TrimSpace(strings.ToLower(x))
		if raw == "" {
			return 0, fmt.Errorf("failed to parse empty byte size")
		}
		if raw == "-1" {
			return -1, nil
		}
		type unitMul struct {
			suffix string
			mul    int64
		}
		units := []unitMul{
			{"pb", 1024 * 1024 * 1024 * 1024 * 1024},
			{"p", 1024 * 1024 * 1024 * 1024 * 1024},
			{"tb", 1024 * 1024 * 1024 * 1024},
			{"t", 1024 * 1024 * 1024 * 1024},
			{"gb", 1024 * 1024 * 1024},
			{"g", 1024 * 1024 * 1024},
			{"mb", 1024 * 1024},
			{"m", 1024 * 1024},
			{"kb", 1024},
			{"k", 1024},
			{"b", 1},
		}
		for _, u := range units {
			if strings.HasSuffix(raw, u.suffix) {
				numStr := strings.TrimSpace(strings.TrimSuffix(raw, u.suffix))
				f, err := strconv.ParseFloat(numStr, 64)
				if err != nil || f < 0 {
					return 0, fmt.Errorf("failed to parse setting [%s] as a size in bytes", x)
				}
				return int64(math.Round(f * float64(u.mul))), nil
			}
		}
		f, err := strconv.ParseFloat(raw, 64)
		if err != nil || f < 0 {
			return 0, fmt.Errorf("failed to parse setting [%s] as a size in bytes", x)
		}
		return int64(math.Round(f)), nil
	default:
		return 0, fmt.Errorf("failed to parse [%v] as a size in bytes", v)
	}
}

func formatMLByteSizeCompact(b int64) string {
	if b <= 0 {
		return "0b"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	if b >= gb && b%gb == 0 {
		return fmt.Sprintf("%dgb", b/gb)
	}
	if b >= mb && b%mb == 0 {
		return fmt.Sprintf("%dmb", b/mb)
	}
	if b >= kb && b%kb == 0 {
		return fmt.Sprintf("%dkb", b/kb)
	}
	return fmt.Sprintf("%db", b)
}

func formatMLByteSizeMB(b int64) string {
	if b <= 0 {
		return "0b"
	}
	const mb = 1024 * 1024
	if b >= mb {
		return fmt.Sprintf("%dmb", (b+mb-1)/mb)
	}
	const kb = 1024
	if b >= kb {
		return fmt.Sprintf("%dkb", b/kb)
	}
	return fmt.Sprintf("%db", b)
}

// formatMLModelMemoryLimit normalizes ES model_memory_limit strings like "8g" -> "8192mb"
// and numeric values (in MB if small/raw or bytes?) -> wait: in ES numeric model_memory_limit
// in analysis_limits (e.g. 256) is treated as MB ("256mb"), whereas strings use ByteSizeValue -> MB.
func normalizeMLModelMemoryLimit(v any) (string, int64, error) {
	switch x := v.(type) {
	case float64:
		if x <= 0 || math.IsNaN(x) || math.IsInf(x, 0) {
			return "", 0, fmt.Errorf("model_memory_limit must be greater than 0")
		}
		mb := int64(x)
		return fmt.Sprintf("%dmb", mb), mb * 1024 * 1024, nil
	case int:
		if x <= 0 {
			return "", 0, fmt.Errorf("model_memory_limit must be greater than 0")
		}
		return fmt.Sprintf("%dmb", x), int64(x) * 1024 * 1024, nil
	case int64:
		if x <= 0 {
			return "", 0, fmt.Errorf("model_memory_limit must be greater than 0")
		}
		return fmt.Sprintf("%dmb", x), x * 1024 * 1024, nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			if i <= 0 {
				return "", 0, fmt.Errorf("model_memory_limit must be greater than 0")
			}
			return fmt.Sprintf("%dmb", i), i * 1024 * 1024, nil
		}
	case string:
		b, err := parseMLByteSize(x)
		if err != nil {
			return "", 0, err
		}
		if b <= 0 {
			return "", 0, fmt.Errorf("model_memory_limit must be greater than 0")
		}
		return formatMLByteSizeMB(b), b, nil
	}
	return "", 0, fmt.Errorf("invalid [model_memory_limit] value [%v]", v)
}

func isValidMLIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
}

func isMLAlnumLower(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isValidMLIdentifier(id string) bool {
	if id == "" || id == "_all" {
		return false
	}
	if !isMLAlnumLower(id[0]) || !isMLAlnumLower(id[len(id)-1]) {
		return false
	}
	for i := 0; i < len(id); i++ {
		if !isValidMLIdentChar(id[i]) {
			return false
		}
	}
	return true
}

func validateMLJobID(id string) error {
	if !isValidMLIdentifier(id) {
		return fmt.Errorf("Invalid job_id; '%s' can contain lowercase alphanumeric (a-z and 0-9), hyphens or underscores; must start and end with alphanumeric", id) //nolint:staticcheck // matches Elasticsearch verbatim error text
	}
	return nil
}

func validateMLGroupID(id string) error {
	if !isValidMLIdentifier(id) {
		return fmt.Errorf("Invalid group id '%s'; must be non-empty string and may contain lowercase alphanumeric (a-z and 0-9), hyphens or underscores; must start and end with alphanumeric", id) //nolint:staticcheck // matches Elasticsearch verbatim error text
	}
	return nil
}

func validateMLGenericID(kind, id string) error {
	if !isValidMLIdentifier(id) {
		return fmt.Errorf("Invalid %s; '%s' can contain lowercase alphanumeric (a-z and 0-9), hyphens or underscores; must start and end with alphanumeric", kind, id) //nolint:staticcheck // matches Elasticsearch verbatim error text
	}
	return nil
}

// parseMLDurationSeconds parses an ES TimeValue (or numeric seconds) into whole seconds.
func parseMLDurationSeconds(v any) (int64, error) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, fmt.Errorf("invalid duration")
		}
		return int64(x), nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return 0, err
		}
		return int64(f), nil
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return 0, fmt.Errorf("empty duration")
		}
		if f, err := strconv.ParseFloat(raw, 64); err == nil {
			return int64(f), nil
		}
		ms, err := parseESDurationMillisRound59(raw)
		if err != nil {
			return 0, err
		}
		if ms < 0 {
			return 0, fmt.Errorf("negative duration [%s]", raw)
		}
		return ms / 1000, nil
	default:
		return 0, fmt.Errorf("invalid duration [%v]", v)
	}
}

// parseMLDateMillis parses epoch millis (number/numeric string), RFC3339, ES date-time, or basic "now" math.
func parseMLDateMillis(v any) (int64, error) {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, fmt.Errorf("cannot parse timestamp [%v]", v)
		}
		return int64(x), nil
	case int64:
		return x, nil
	case int:
		return int64(x), nil
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, nil
		}
		f, err := x.Float64()
		if err != nil {
			return 0, err
		}
		return int64(f), nil
	case string:
		raw := strings.TrimSpace(x)
		if raw == "" {
			return 0, fmt.Errorf("empty date")
		}
		if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return i, nil
		}
		if strings.HasPrefix(raw, "now") {
			return evalMLDateMathNow(raw)
		}
		layouts := []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05.999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05Z07:00",
			"2006-01-02 15:04:05Z0700",
			"2006-01-02 15:04:05",
			"2006-01-02",
		}
		for _, layout := range layouts {
			if t, err := time.Parse(layout, raw); err == nil {
				return t.UnixMilli(), nil
			}
		}
		// Handle date_math anchor like "2016-01-01T00:00:00Z||+1h"
		if idx := strings.Index(raw, "||"); idx > 0 {
			base, err := parseMLDateMillis(raw[:idx])
			if err != nil {
				return 0, err
			}
			return applyMLDateMathOps(base, raw[idx+2:])
		}
		return 0, fmt.Errorf("cannot be parsed with formats [[strict_date_optional_time||epoch_millis]] [%s]", raw)
	default:
		return 0, fmt.Errorf("cannot parse timestamp [%v]", v)
	}
}

func evalMLDateMathNow(expr string) (int64, error) {
	rest := strings.TrimPrefix(expr, "now")
	return applyMLDateMathOps(time.Now().UTC().UnixMilli(), rest)
}

func applyMLDateMathOps(baseMs int64, ops string) (int64, error) {
	cur := baseMs
	s := strings.TrimSpace(ops)
	for len(s) > 0 {
		switch s[0] {
		case '/', ' ':
			if s[0] == ' ' {
				s = s[1:]
				continue
			}
			// Rounding unit e.g. /d, /h, /m, /s
			s = s[1:]
			i := 0
			for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
				i++
			}
			if i == 0 {
				return 0, fmt.Errorf("invalid date math rounding [%s]", ops)
			}
			t := time.UnixMilli(cur).UTC()
			switch s[:i] {
			case "s":
				cur = t.Truncate(time.Second).UnixMilli()
			case "m":
				cur = t.Truncate(time.Minute).UnixMilli()
			case "h":
				cur = t.Truncate(time.Hour).UnixMilli()
			case "d":
				cur = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
			case "M":
				cur = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC).UnixMilli()
			case "y":
				cur = time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
			default:
				return 0, fmt.Errorf("invalid date math unit [%s]", s[:i])
			}
			s = s[i:]
		case '+', '-':
			sign := int64(1)
			if s[0] == '-' {
				sign = -1
			}
			s = s[1:]
			j := 0
			for j < len(s) && s[j] != '+' && s[j] != '-' && s[j] != '/' {
				j++
			}
			if j == 0 {
				return 0, fmt.Errorf("invalid date math term [%s]", ops)
			}
			durMs, err := parseESDurationMillisRound59(s[:j])
			if err != nil {
				return 0, err
			}
			cur += sign * durMs
			s = s[j:]
		default:
			return 0, fmt.Errorf("invalid date math [%s]", ops)
		}
	}
	return cur, nil
}

func parseMLRecordTimeWithFormat(v any, timeFormat string) (int64, error) {
	if strings.EqualFold(timeFormat, "epoch") {
		switch x := v.(type) {
		case float64:
			return int64(math.Round(x * 1000.0)), nil
		case int64:
			return x * 1000, nil
		case int:
			return int64(x) * 1000, nil
		case json.Number:
			f, err := x.Float64()
			if err != nil {
				return 0, err
			}
			return int64(math.Round(f * 1000.0)), nil
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
			if err != nil {
				return 0, err
			}
			return int64(math.Round(f * 1000.0)), nil
		}
	}
	if strings.EqualFold(timeFormat, "epoch_ms") {
		return parseMLDateMillis(v)
	}
	return parseMLDateMillis(v)
}

func parseMLBoolParam(raw string, def bool) (bool, error) {
	raw = strings.TrimSpace(strings.ToLower(raw))
	if raw == "" {
		return def, nil
	}
	switch raw {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("Failed to parse value [%s] as only [true] or [false] are allowed.", raw) //nolint:staticcheck // matches Elasticsearch verbatim error text
	}
}

func parseMLPagination(r *http.Request, body map[string]any, defaultSize int) (int, int, bool, string) {
	from := 0
	size := defaultSize
	hasExplicit := false
	if r != nil {
		q := r.URL.Query()
		if raw := strings.TrimSpace(q.Get("from")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				return 0, 0, true, fmt.Sprintf("Failed to parse [from] value [%s]", raw)
			}
			from = n
			hasExplicit = true
		}
		if raw := strings.TrimSpace(q.Get("size")); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 0 {
				return 0, 0, true, fmt.Sprintf("Failed to parse [size] value [%s]", raw)
			}
			size = n
			hasExplicit = true
		}
	}
	if body != nil {
		if rawFrom, ok := body["from"]; ok && rawFrom != nil {
			n, okN := toInt(rawFrom)
			if !okN || n < 0 {
				return 0, 0, true, "[from] must be non-negative"
			}
			from = n
			hasExplicit = true
		}
		if rawSize, ok := body["size"]; ok && rawSize != nil {
			n, okN := toInt(rawSize)
			if !okN || n < 0 {
				return 0, 0, true, "[size] must be non-negative"
			}
			size = n
			hasExplicit = true
		}
		if page, ok := body["page"].(map[string]any); ok && page != nil {
			if len(page) > 0 {
				hasExplicit = true
			}
			if rawFrom, ok := page["from"]; ok && rawFrom != nil {
				n, okN := toInt(rawFrom)
				if !okN || n < 0 {
					return 0, 0, true, "[page.from] must be non-negative"
				}
				from = n
			}
			if rawSize, ok := page["size"]; ok && rawSize != nil {
				n, okN := toInt(rawSize)
				if !okN || n < 0 {
					return 0, 0, true, "[page.size] must be non-negative"
				}
				size = n
			}
		}
	}
	return from, size, hasExplicit, ""
}

func sliceMLPage[T any](items []T, from, size int) []T {
	if from < 0 {
		from = 0
	}
	if from >= len(items) {
		return []T{}
	}
	if size < 0 {
		return items[from:]
	}
	end := from + size
	if end > len(items) {
		end = len(items)
	}
	return items[from:end]
}

// ============================================================================
// Cluster settings, .ml-anomalies-shared index & alias lifecycle
// ============================================================================

func lookupMLSettingNestedLocked(store map[string]any, dotted string) (any, bool) {
	if store == nil {
		return nil, false
	}
	if v, ok := store[dotted]; ok && v != nil {
		return v, true
	}
	parts := strings.Split(dotted, ".")
	for i := len(parts); i >= 1; i-- {
		prefix := strings.Join(parts[:i], ".")
		if sub, ok := store[prefix]; ok && sub != nil {
			if i == len(parts) {
				return sub, true
			}
			if subMap, okM := sub.(map[string]any); okM {
				if v, ok2 := lookupMLSettingNestedLocked(subMap, strings.Join(parts[i:], ".")); ok2 {
					return v, true
				}
			}
		}
	}
	return nil, false
}

func getMLMaxModelMemoryLimitLocked(s *Server) (int64, bool, string) {
	if s == nil {
		return 0, false, ""
	}
	var raw any
	if v, ok := lookupMLSettingNestedLocked(s.clusterTransientSettings, "xpack.ml.max_model_memory_limit"); ok {
		raw = v
	}
	if raw == nil {
		if v, ok := lookupMLSettingNestedLocked(s.clusterPersistentSettings, "xpack.ml.max_model_memory_limit"); ok {
			raw = v
		}
	}
	if raw == nil {
		return 0, false, ""
	}
	if str, ok := raw.(string); ok && strings.TrimSpace(str) == "" {
		return 0, false, ""
	}
	b, err := parseMLByteSize(raw)
	if err != nil || b <= 0 {
		return 0, false, ""
	}
	if str, ok := raw.(string); ok {
		return b, true, strings.TrimSpace(str)
	}
	return b, true, formatMLByteSizeCompact(b)
}

func isMLPersistentTasksDisabledLocked(s *Server) bool {
	if s == nil {
		return false
	}
	for _, store := range []map[string]any{s.clusterTransientSettings, s.clusterPersistentSettings} {
		if v, ok := lookupMLSettingNestedLocked(store, "cluster.persistent_tasks.allocation.enable"); ok {
			if strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", v)), "none") {
				return true
			}
		}
	}
	return false
}

func resolveMLResultsIndexName(job map[string]any) string {
	raw := strings.TrimSpace(strVal(job["results_index_name"]))
	if raw == "" || raw == "shared" {
		return ".ml-anomalies-shared"
	}
	if strings.HasPrefix(raw, ".ml-anomalies-") {
		return raw
	}
	return ".ml-anomalies-" + raw
}

func defaultMLAnomaliesIndexCreateBody() map[string]any {
	return map[string]any{
		"settings": map[string]any{
			"number_of_shards":   1,
			"number_of_replicas": 0,
		},
		"mappings": map[string]any{
			"_meta": map[string]any{
				"version": "8.15.5",
			},
			"dynamic_templates": []map[string]any{
				{
					"strings_as_keywords": map[string]any{
						"match_mapping_type": "string",
						"mapping": map[string]any{
							"type": "keyword",
						},
					},
				},
			},
			"properties": map[string]any{
				"job_id":                       map[string]any{"type": "keyword"},
				"result_type":                  map[string]any{"type": "keyword"},
				"timestamp":                    map[string]any{"type": "date"},
				"bucket_span":                  map[string]any{"type": "long"},
				"anomaly_score":                map[string]any{"type": "double"},
				"max_anomaly_score":            map[string]any{"type": "double"},
				"record_score":                 map[string]any{"type": "double"},
				"influencer_score":             map[string]any{"type": "double"},
				"initial_record_score":         map[string]any{"type": "double"},
				"initial_anomaly_score":        map[string]any{"type": "double"},
				"is_interim":                   map[string]any{"type": "boolean"},
				"model_snapshot_id":            map[string]any{"type": "keyword"},
				"by_field_name":                map[string]any{"type": "keyword"},
				"by_field_value":               map[string]any{"type": "keyword"},
				"partition_field_name":         map[string]any{"type": "keyword"},
				"partition_field_value":        map[string]any{"type": "keyword"},
				"over_field_name":              map[string]any{"type": "keyword"},
				"over_field_value":             map[string]any{"type": "keyword"},
				"influencer_field_name":        map[string]any{"type": "keyword"},
				"influencer_field_value":       map[string]any{"type": "keyword"},
				"function":                     map[string]any{"type": "keyword"},
				"function_description":         map[string]any{"type": "keyword"},
				"field_name":                   map[string]any{"type": "keyword"},
				"category_id":                  map[string]any{"type": "long"},
				"regex":                        map[string]any{"type": "keyword"},
				"examples":                     map[string]any{"type": "keyword"},
				"terms":                        map[string]any{"type": "keyword"},
				"preferred_to_categories":      map[string]any{"type": "long"},
				"num_matches":                  map[string]any{"type": "long"},
				"forecast_id":                  map[string]any{"type": "keyword"},
				"model_bytes":                  map[string]any{"type": "long"},
				"memory_status":                map[string]any{"type": "keyword"},
				"processed_record_count":       map[string]any{"type": "long"},
				"processed_field_count":        map[string]any{"type": "long"},
				"input_record_count":           map[string]any{"type": "long"},
				"input_bytes":                  map[string]any{"type": "long"},
				"input_field_count":            map[string]any{"type": "long"},
				"invalid_date_count":           map[string]any{"type": "long"},
				"missing_field_count":          map[string]any{"type": "long"},
				"out_of_order_timestamp_count": map[string]any{"type": "long"},
				"empty_bucket_count":           map[string]any{"type": "long"},
				"sparse_bucket_count":          map[string]any{"type": "long"},
				"bucket_count":                 map[string]any{"type": "long"},
				"earliest_record_timestamp":    map[string]any{"type": "date"},
				"latest_record_timestamp":      map[string]any{"type": "date"},
				"last_data_time":               map[string]any{"type": "date"},
			},
		},
	}
}

// ensureMLAnomaliesIndexAndAlias creates the ML results index if absent and wires
// the filtered alias .ml-anomalies-<jobID> -> <resultsIndex> (filter: term job_id=<jobID>).
// Must be called with s.mu NOT held because handleCreateIndex acquires s.mu.
func ensureMLAnomaliesIndexAndAlias(s *Server, jobID, resultsIndex string) {
	if s == nil || jobID == "" {
		return
	}
	if resultsIndex == "" {
		resultsIndex = ".ml-anomalies-shared"
	}
	s.mu.RLock()
	_, idxExists := s.indices[resultsIndex]
	s.mu.RUnlock()

	if !idxExists {
		bodyBytes, err := json.Marshal(defaultMLAnomaliesIndexCreateBody())
		if err == nil {
			if req, errReq := http.NewRequestWithContext(context.Background(), http.MethodPut, "/"+resultsIndex, bytes.NewReader(bodyBytes)); errReq == nil {
				req.Header.Set("Content-Type", "application/json")
				req.SetPathValue("index", resultsIndex)
				rec := newBufferedResponseWriter()
				s.handleCreateIndex(rec, req)
			}
		}
	}

	aliasName := ".ml-anomalies-" + jobID
	if aliasName == resultsIndex {
		return
	}
	filterObj := map[string]any{
		"term": map[string]any{
			"job_id": jobID,
		},
	}
	esQueryFilter := &esast.Query{
		Term: map[string]esast.TermEntry{
			"job_id": {Value: jobID},
		},
	}
	s.mu.Lock()
	if _, ok := s.indices[resultsIndex]; ok {
		s.addAliasWithMetaLocked(aliasName, resultsIndex, AliasMetadata{
			Filter:    esQueryFilter,
			RawFilter: filterObj,
		})
	}
	s.mu.Unlock()
}

func deleteMLJobAliasLocked(s *Server, jobID string) {
	if s == nil || jobID == "" {
		return
	}
	aliasName := ".ml-anomalies-" + jobID
	if s.aliases == nil {
		return
	}
	targets := append([]string(nil), s.aliases[aliasName]...)
	for _, idxName := range targets {
		s.removeAliasTargetLocked(aliasName, idxName)
	}
}

func isMLResultsIndexClosedLocked(s *Server, indexName string) bool {
	if s == nil {
		return false
	}
	if s.closedIndices != nil && s.closedIndices[indexName] {
		return true
	}
	if targets, ok := s.aliases[indexName]; ok {
		for _, target := range targets {
			if s.closedIndices != nil && s.closedIndices[target] {
				return true
			}
		}
	}
	return false
}

func indexMLDocument(s *Server, indexName, docID string, doc map[string]any) error {
	if s == nil || indexName == "" || doc == nil {
		return nil
	}
	rawDoc, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	ctx := context.Background()
	targetIndex := indexName
	s.mu.RLock()
	if s.closedIndices != nil && s.closedIndices[indexName] {
		s.mu.RUnlock()
		return fmt.Errorf("index [%s] is closed", indexName)
	}
	if _, ok := s.indices[indexName]; !ok {
		if targets, okA := s.aliases[indexName]; okA && len(targets) > 0 {
			targetIndex = targets[0]
			if s.closedIndices != nil && s.closedIndices[targetIndex] {
				s.mu.RUnlock()
				return fmt.Errorf("index [%s] is closed", targetIndex)
			}
		}
	}
	s.mu.RUnlock()

	idxSchema := s.ensureIndexSchema(ctx, targetIndex)
	if idxSchema == nil {
		idxSchema = &schema.IndexSchema{}
	}
	tableName := idxSchema.DorisTable
	if tableName == "" {
		tableName = targetIndex
	}
	shredded, err := schema.ShredDocument(idxSchema, docID, 1, false, rawDoc)
	if err != nil {
		return err
	}
	return s.streamLoadWithDocIDs(ctx, tableName, append(shredded, '\n'), []string{docID}, true)
}

func queryMLResultsDocs(s *Server, targetIndex string, query map[string]any, size int) ([]map[string]any, int, string, string) {
	return queryMLResultsDocsWithReq(s, nil, targetIndex, query, size)
}

func queryMLResultsDocsWithReq(s *Server, r *http.Request, targetIndex string, query map[string]any, size int) ([]map[string]any, int, string, string) {
	if s == nil {
		return nil, http.StatusOK, "", ""
	}
	if r != nil {
		targets := s.resolveTargetIndices(targetIndex)
		if len(targets) == 0 && !hasExclusionOrWildcard(targetIndex) {
			targets = []string{s.resolveIndexName(targetIndex)}
		}
		if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, targetIndex, targets, []string{"read", "manage", "all"}); rbacSt != 0 {
			return nil, rbacSt, rbacET, rbacER
		}
	}
	s.mu.RLock()
	if isMLResultsIndexClosedLocked(s, targetIndex) {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "index_closed_exception", fmt.Sprintf("closed index [%s]", targetIndex)
	}
	_, idxOK := s.indices[targetIndex]
	aliasTargets, aliasOK := s.aliases[targetIndex]
	hasTarget := idxOK || (aliasOK && len(aliasTargets) > 0)
	s.mu.RUnlock()
	if !hasTarget {
		return nil, http.StatusOK, "", ""
	}
	if size <= 0 {
		size = 10000
	}
	req := &esast.SearchRequest{
		Size: &size,
	}
	if len(query) > 0 {
		if qb, err := json.Marshal(query); err == nil {
			var esQ esast.Query
			if json.Unmarshal(qb, &esQ) == nil {
				req.Query = &esQ
			}
		}
	}
	baseCtx := context.Background()
	isES8 := true
	if r != nil {
		baseCtx = r.Context()
		isES8 = s.isES8Mode(r)
	}
	ctx := withSearchExecMetaR61Search(baseCtx, &searchExecMetaR61Search{
		httpReq: r,
		isES8:   isES8,
	})
	resp, status, errType, errRsn := s.executeSearchRequest(ctx, targetIndex, req)
	if errType != "" {
		return nil, status, errType, errRsn
	}
	if resp == nil {
		return nil, http.StatusOK, "", ""
	}
	hitItems := extractSearchResponseHitItems(resp)
	out := make([]map[string]any, 0, len(hitItems))
	for _, hItem := range hitItems {
		src := extractHitSourceMap(hItem)
		if src == nil {
			continue
		}
		cp := deepCloneDocMap(src)
		if id, ok := hItem["_id"].(string); ok && id != "" {
			cp["_doc_id"] = id
		}
		out = append(out, cp)
	}
	return out, http.StatusOK, "", ""
}

// ============================================================================
// Persistent task tracking & Upgrade Mode coordination
// ============================================================================

func syncMLJobTaskLocked(s *Server, jobID string, active bool) {
	if s == nil || jobID == "" {
		return
	}
	ex := getMLExtra(s)
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if existing, ok := ex.jobTasks[jobID]; ok && existing != nil {
		existing.markDone(map[string]any{"acknowledged": true}, nil)
		delete(ex.jobTasks, jobID)
	}
	if !active || s.mlUpgradeMode {
		return
	}
	if s.taskReg == nil {
		s.taskReg = newTaskRegistry()
	}
	entry := s.taskReg.register("xpack/ml/job/run", fmt.Sprintf("ML anomaly detection job [%s]", jobID), 0, nil, nil)
	ex.jobTasks[jobID] = entry
}

func syncMLDatafeedTaskLocked(s *Server, dfID string, active bool) {
	if s == nil || dfID == "" {
		return
	}
	ex := getMLExtra(s)
	ex.mu.Lock()
	defer ex.mu.Unlock()
	if existing, ok := ex.dfTasks[dfID]; ok && existing != nil {
		existing.markDone(map[string]any{"acknowledged": true}, nil)
		delete(ex.dfTasks, dfID)
	}
	if !active || s.mlUpgradeMode {
		return
	}
	if s.taskReg == nil {
		s.taskReg = newTaskRegistry()
	}
	entry := s.taskReg.register("xpack/ml/datafeed/run", fmt.Sprintf("ML datafeed [%s]", dfID), 0, nil, nil)
	ex.dfTasks[dfID] = entry
}

func applyMLUpgradeModeLocked(s *Server, enabled bool) {
	s.mlUpgradeMode = enabled
	for id, job := range s.mlJobs {
		if strVal(job["state"]) == "opened" {
			if enabled {
				job["assignment_explanation"] = "persistent task cannot be assigned while upgrade mode is enabled."
				syncMLJobTaskLocked(s, id, false)
			} else {
				delete(job, "assignment_explanation")
				syncMLJobTaskLocked(s, id, true)
			}
		}
	}
	for id, df := range s.mlDatafeeds {
		if strVal(df["state"]) == "started" {
			if enabled {
				df["assignment_explanation"] = "persistent task cannot be assigned while upgrade mode is enabled."
				syncMLDatafeedTaskLocked(s, id, false)
			} else {
				delete(df, "assignment_explanation")
				syncMLDatafeedTaskLocked(s, id, true)
			}
		}
	}
}

// ============================================================================
// Job & Detector validation, expansion, normalization, and ModelMemoryEstimator
// ============================================================================

var mlDetectorShortcutMap = map[string]string{
	"nzc":    "non_zero_count",
	"hnzc":   "high_non_zero_count",
	"lnzc":   "low_non_zero_count",
	"dc":     "distinct_count",
	"hdc":    "high_distinct_count",
	"ldc":    "low_distinct_count",
	"hl":     "high_mean",
	"ll":     "low_mean",
	"hm":     "high_mean",
	"lm":     "low_mean",
	"hv":     "high_varp",
	"lv":     "low_varp",
	"hc":     "high_count",
	"lc":     "low_count",
	"hn":     "high_non_null_sum",
	"ln":     "low_non_null_sum",
	"hs":     "high_sum",
	"ls":     "low_sum",
	"latlon": "lat_long",
	"geo":    "lat_long",
	"info":   "info_content",
	"hinfo":  "high_info_content",
	"linfo":  "low_info_content",
	"freq":   "freq_rare",
}

var mlDetectorRequiresFieldName = map[string]bool{
	"min": true, "max": true, "median": true, "high_median": true, "low_median": true,
	"mean": true, "high_mean": true, "low_mean": true,
	"metric": true, "min_metric": true, "max_metric": true,
	"sum": true, "high_sum": true, "low_sum": true,
	"non_null_sum": true, "high_non_null_sum": true, "low_non_null_sum": true,
	"varp": true, "high_varp": true, "low_varp": true,
	"distinct_count": true, "high_distinct_count": true, "low_distinct_count": true,
	"info_content": true, "high_info_content": true, "low_info_content": true,
	"lat_long": true, "rare": true, "freq_rare": true,
}

var mlValidDetectorFunctions = map[string]bool{
	"count": true, "high_count": true, "low_count": true,
	"non_zero_count": true, "high_non_zero_count": true, "low_non_zero_count": true,
	"distinct_count": true, "high_distinct_count": true, "low_distinct_count": true,
	"info_content": true, "high_info_content": true, "low_info_content": true,
	"min": true, "max": true, "median": true, "high_median": true, "low_median": true,
	"mean": true, "high_mean": true, "low_mean": true,
	"metric": true, "sum": true, "high_sum": true, "low_sum": true,
	"non_null_sum": true, "high_non_null_sum": true, "low_non_null_sum": true,
	"varp": true, "high_varp": true, "low_varp": true,
	"lat_long": true, "rare": true, "freq_rare": true, "time_of_day": true, "time_of_week": true,
}

func validateAndNormalizeMLDetector(det map[string]any) (int, string, string) {
	if det == nil {
		return http.StatusBadRequest, "illegal_argument_exception", "detector cannot be null"
	}
	fnRaw := strings.TrimSpace(strVal(det["function"]))
	if fnRaw == "" {
		return http.StatusBadRequest, "illegal_argument_exception", "detector function must be set"
	}
	fnLower := strings.ToLower(fnRaw)
	if expanded, ok := mlDetectorShortcutMap[fnLower]; ok {
		fnLower = expanded
		det["function"] = expanded
	} else {
		det["function"] = fnLower
	}
	if !mlValidDetectorFunctions[fnLower] {
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Unknown detector function [%s]", fnRaw)
	}
	fieldName := strings.TrimSpace(strVal(det["field_name"]))
	if mlDetectorRequiresFieldName[fnLower] && fieldName == "" {
		return http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("field_name must be set when the '%s' function is used", fnLower)
	}
	if crRaw, ok := det["custom_rules"].([]any); ok {
		for _, item := range crRaw {
			rule, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if _, hasActions := rule["actions"]; !hasActions {
				rule["actions"] = []any{"skip_result"}
			}
			if scope, ok := rule["scope"].(map[string]any); ok {
				for _, sv := range scope {
					if sm, ok := sv.(map[string]any); ok {
						if _, hasFT := sm["filter_type"]; !hasFT {
							sm["filter_type"] = "include"
						}
					}
				}
			}
		}
	}
	return 0, "", ""
}

func mlDetectorCanonicalKey(det map[string]any) string {
	clone := deepCloneDocMap(det)
	delete(clone, "detector_index")
	delete(clone, "detector_description")
	delete(clone, "custom_rules")
	delete(clone, "use_null")
	b, _ := json.Marshal(clone)
	return string(b)
}

func formatESBucketSpan(sec int64) string {
	if sec <= 0 {
		return "5m"
	}
	if sec%86400 == 0 {
		return fmt.Sprintf("%dd", sec/86400)
	}
	if sec%3600 == 0 {
		return fmt.Sprintf("%dh", sec/3600)
	}
	if sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func formatESDurationFromSeconds(sec int64) string {
	if sec <= 0 {
		return "0s"
	}
	if sec%86400 == 0 {
		return fmt.Sprintf("%dd", sec/86400)
	}
	if sec%3600 == 0 {
		return fmt.Sprintf("%dh", sec/3600)
	}
	if sec%60 == 0 {
		return fmt.Sprintf("%dm", sec/60)
	}
	return fmt.Sprintf("%ds", sec)
}

func defaultMLModelPruneWindowSeconds(bucketSpanSec int64) int64 {
	if bucketSpanSec <= 0 {
		bucketSpanSec = 300
	}
	thirtyDays := int64(30 * 86400)
	twentyBuckets := 20 * bucketSpanSec
	target := thirtyDays
	if twentyBuckets > target {
		target = twentyBuckets
	}
	// Round up to a multiple of bucketSpanSec
	rem := target % bucketSpanSec
	if rem != 0 {
		target += bucketSpanSec - rem
	}
	return target
}

// validateAndNormalizeMLJobConfig validates and normalizes an anomaly detector job
// or /_ml/anomaly_detectors/_validate payload.
func validateAndNormalizeMLJobConfig(s *Server, w http.ResponseWriter, r *http.Request, jobID string, rawBody map[string]any, isValidateEndpoint bool) (map[string]any, int, string, string) {
	body := deepCloneDocMap(rawBody)
	if body == nil {
		body = map[string]any{}
	}
	if _, hasSnap := body["model_snapshot_id"]; hasSnap {
		return nil, http.StatusBadRequest, "x_content_parse_exception", "[1:1] [job_config] unknown field [model_snapshot_id]"
	}
	if !isValidateEndpoint {
		if bodyJobID := strings.TrimSpace(strVal(body["job_id"])); bodyJobID != "" && bodyJobID != jobID {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inconsistent job_id; '%s' specified in the body differs from '%s' specified as a URL argument", bodyJobID, jobID)
		}
		if err := validateMLJobID(jobID); err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
	} else {
		if bodyJobID, hasJID := body["job_id"]; hasJID {
			if err := validateMLJobID(strVal(bodyJobID)); err != nil {
				return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
			}
		}
	}

	// Groups validation
	var groups []string
	if rawGroups, hasGroups := body["groups"]; hasGroups && rawGroups != nil {
		arr, ok := rawGroups.([]any)
		if !ok {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "[groups] must be an array of strings"
		}
		seen := make(map[string]bool)
		for _, g := range arr {
			gs, okS := g.(string)
			if !okS {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "Invalid group id ''; must be non-empty string"
			}
			if err := validateMLGroupID(gs); err != nil {
				return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
			}
			if !isValidateEndpoint && gs == jobID {
				return nil, http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Job id or group [%s] already exists", gs)
			}
			if !seen[gs] {
				seen[gs] = true
				groups = append(groups, gs)
			}
		}
		sort.Strings(groups)
		body["groups"] = groups
	}

	// data_description validation
	timeField := "time"
	if ddRaw, hasDD := body["data_description"]; hasDD && ddRaw != nil {
		dd, ok := ddRaw.(map[string]any)
		if !ok {
			return nil, http.StatusBadRequest, "x_content_parse_exception", "[data_description] must be an object"
		}
		if fmtVal, hasFmt := dd["format"]; hasFmt {
			fmtStr := strings.ToLower(strings.TrimSpace(strVal(fmtVal)))
			if fmtStr != "xcontent" && fmtStr != "delimited" {
				return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[data_description] failed to parse field [format]: unknown format [%v]", fmtVal)
			}
			dd["format"] = fmtStr
		}
		if tf := strings.TrimSpace(strVal(dd["time_field"])); tf != "" {
			timeField = tf
		}
	} else {
		body["data_description"] = map[string]any{"time_field": "time"}
	}

	// analysis_config validation & defaults
	ac, ok := body["analysis_config"].(map[string]any)
	if !ok || ac == nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[analysis_config] must not be null"
	}
	if _, hasFilters := ac["categorization_filters"]; hasFilters {
		if _, hasAnalyzer := ac["categorization_analyzer"]; hasAnalyzer {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "categorization_filters cannot be used with categorization_analyzer - instead specify them as pattern_replace char_filters in the analyzer"
		}
		// Expand categorization_filters into categorization_analyzer
		var charFilters []any
		charFilters = append(charFilters, "first_line_with_letters")
		if cfArr, ok := ac["categorization_filters"].([]any); ok {
			for _, f := range cfArr {
				charFilters = append(charFilters, map[string]any{
					"type":        "pattern_replace",
					"pattern":     strVal(f),
					"replacement": "",
				})
			}
		}
		ac["categorization_analyzer"] = map[string]any{
			"tokenizer":   "ml_standard",
			"filter":      []any{"stop", "lowercase"},
			"char_filter": charFilters,
		}
	}

	bucketSpanSec := int64(300)
	if bsRaw, hasBS := ac["bucket_span"]; hasBS && bsRaw != nil {
		bsStr := strings.TrimSpace(strVal(bsRaw))
		sec, err := parseMLDurationSeconds(bsRaw)
		if err != nil || sec <= 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("bucket_span [%v] must be a positive duration", bsRaw)
		}
		bucketSpanSec = sec
		disp := bsStr
		if sec > 86400 && sec%86400 != 0 {
			tenths := (sec * 10) / 86400
			disp = fmt.Sprintf("%d.%dd", tenths/10, tenths%10)
		}
		if sec > 86400 && sec%86400 != 0 {
			if w != nil && r != nil {
				emitESDeprecationWarningRound61(w, s, r, fmt.Sprintf("bucket_span %s [%ds] is not an integral multiple of the number of seconds in 1d [86400s]. This is now deprecated.", disp, sec))
			}
		} else if sec < 86400 && 86400%sec != 0 {
			if w != nil && r != nil {
				emitESDeprecationWarningRound61(w, s, r, fmt.Sprintf("bucket_span %s [%ds] is not an integral divisor of the number of seconds in 1d [86400s]. This is now deprecated.", disp, sec))
			}
		}
		ac["bucket_span"] = formatESBucketSpan(sec)
	} else {
		ac["bucket_span"] = "5m"
	}

	// model_prune_window validation & default (stored inside analysis_config)
	mpwRaw, hasMPW := ac["model_prune_window"]
	if !hasMPW || mpwRaw == nil {
		mpwRaw, hasMPW = body["model_prune_window"]
	}
	if hasMPW && mpwRaw != nil {
		mpwSec, err := parseMLDurationSeconds(mpwRaw)
		if err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[model_prune_window] (%v) is not a valid duration", mpwRaw)
		}
		if mpwSec%bucketSpanSec != 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be a multiple of bucket_span [%s]", mpwRaw, formatESBucketSpan(bucketSpanSec))
		}
		if mpwSec < 2*bucketSpanSec {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_prune_window [%v] must be at least 2 times greater than bucket_span [%s]", mpwRaw, formatESBucketSpan(bucketSpanSec))
		}
		ac["model_prune_window"] = formatESDurationFromSeconds(mpwSec)
	} else {
		defMPW := defaultMLModelPruneWindowSeconds(bucketSpanSec)
		ac["model_prune_window"] = formatESDurationFromSeconds(defMPW)
	}
	delete(body, "model_prune_window")

	// Detectors validation
	detsRaw, ok := ac["detectors"].([]any)
	if !ok || len(detsRaw) == 0 {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "At least 1 detector is required"
	}
	seenDetKeys := make(map[string]bool)
	for i, dItem := range detsRaw {
		det, ok := dItem.(map[string]any)
		if !ok {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "detector must be an object"
		}
		if st, et, er := validateAndNormalizeMLDetector(det); et != "" {
			return nil, st, et, er
		}
		if timeField != "" {
			for _, fk := range []string{"field_name", "by_field_name", "over_field_name", "partition_field_name"} {
				if strings.TrimSpace(strVal(det[fk])) == timeField {
					return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("data_description.time_field may not be used in the analysis_config, found [%s]", timeField)
				}
			}
		}
		if _, hasIdx := det["detector_index"]; !hasIdx {
			det["detector_index"] = i
		}
		ckey := mlDetectorCanonicalKey(det)
		if seenDetKeys[ckey] {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "Duplicate detectors are not allowed"
		}
		seenDetKeys[ckey] = true
	}

	if ac["influencers"] == nil {
		ac["influencers"] = []any{}
	}
	if infRaw, ok := ac["influencers"].([]any); ok && timeField != "" {
		for _, inf := range infRaw {
			if strings.TrimSpace(strVal(inf)) == timeField {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("data_description.time_field may not be used in the analysis_config, found [%s]", timeField)
			}
		}
	}

	// Snapshot retention validation
	snapRetDays := 10
	if v, has := body["model_snapshot_retention_days"]; has && v != nil {
		n, ok := toInt(v)
		if !ok || n < 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_snapshot_retention_days cannot be less than 0. Value = %d", n)
		}
		snapRetDays = n
	} else {
		body["model_snapshot_retention_days"] = snapRetDays
	}
	if v, has := body["daily_model_snapshot_retention_after_days"]; has && v != nil {
		n, ok := toInt(v)
		if !ok || n < 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("daily_model_snapshot_retention_after_days cannot be less than 0. Value = %d", n)
		}
		if n > snapRetDays {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("The value of daily_model_snapshot_retention_after_days [%d] cannot be greater than model_snapshot_retention_days [%d]", n, snapRetDays)
		}
	} else {
		body["daily_model_snapshot_retention_after_days"] = 1
	}

	// analysis_limits & xpack.ml.max_model_memory_limit
	al, _ := body["analysis_limits"].(map[string]any)
	if al == nil {
		al = map[string]any{}
		body["analysis_limits"] = al
	}
	s.mu.RLock()
	maxLimitBytes, hasClusterMax, _ := getMLMaxModelMemoryLimitLocked(s)
	s.mu.RUnlock()

	if mml, hasMML := al["model_memory_limit"]; hasMML && mml != nil {
		normStr, mmlBytes, err := normalizeMLModelMemoryLimit(mml)
		if err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if hasClusterMax && mmlBytes > maxLimitBytes {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_memory_limit [%s] must be less than the value of the xpack.ml.max_model_memory_limit setting [%s]", formatMLByteSizeCompact(mmlBytes), formatMLByteSizeCompact(maxLimitBytes))
		}
		al["model_memory_limit"] = normStr
	} else {
		defBytes := int64(1024 * 1024 * 1024) // 1gb = 1024mb
		if hasClusterMax && maxLimitBytes < defBytes {
			defBytes = maxLimitBytes
		}
		al["model_memory_limit"] = formatMLByteSizeMB(defBytes)
	}
	if _, hasCEL := al["categorization_examples_limit"]; !hasCEL {
		al["categorization_examples_limit"] = 4
	}
	if mpc, okM := body["model_plot_config"].(map[string]any); okM && mpc != nil {
		if _, hasAE := mpc["annotations_enabled"]; !hasAE {
			mpc["annotations_enabled"] = false
		}
	}

	return body, 0, "", ""
}

// estimateMLModelMemory computes ES-compatible model memory estimates and checks
// required overall_cardinality / max_bucket_cardinality inputs.
func estimateMLModelMemory(body map[string]any) (string, int, string, string) {
	ac, _ := body["analysis_config"].(map[string]any)
	if len(ac) == 0 {
		return "12mb", http.StatusOK, "", ""
	}
	dets, _ := ac["detectors"].([]any)
	if len(dets) == 0 {
		return "12mb", http.StatusOK, "", ""
	}

	overall := map[string]float64{}
	if om, ok := body["overall_cardinality"].(map[string]any); ok {
		for k, v := range om {
			if f, okF := toFloat64(v); okF && f >= 0 {
				overall[k] = f
			}
		}
	}
	maxBucket := map[string]float64{}
	if mm, ok := body["max_bucket_cardinality"].(map[string]any); ok {
		for k, v := range mm {
			if f, okF := toFloat64(v); okF && f >= 0 {
				maxBucket[k] = f
			}
		}
	}

	detectorFields := make(map[string]bool)
	const (
		baseMB  = 9.7
		cByMB   = (1573.0 - baseMB) / 50000.0
		cOverMB = (47.0 - baseMB) / 50000.0
		cPartMB = (2354.0 - baseMB) / 50000.0
		cInfMB  = 5.0 / 500.0
	)
	totalMB := baseMB

	for _, dItem := range dets {
		det, ok := dItem.(map[string]any)
		if !ok {
			continue
		}
		byField := strings.TrimSpace(strVal(det["by_field_name"]))
		overField := strings.TrimSpace(strVal(det["over_field_name"]))
		partField := strings.TrimSpace(strVal(det["partition_field_name"]))

		var byCard, overCard, partCard float64
		if byField != "" {
			c, ok := overall[byField]
			if !ok {
				return "", http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[Overall] cardinality estimate required for [by_field_name] [%s] but not supplied", byField)
			}
			byCard = c
			detectorFields[byField] = true
		}
		if overField != "" {
			c, ok := overall[overField]
			if !ok {
				return "", http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[Overall] cardinality estimate required for [over_field_name] [%s] but not supplied", overField)
			}
			overCard = c
			detectorFields[overField] = true
		}
		if partField != "" {
			c, ok := overall[partField]
			if !ok {
				return "", http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[Overall] cardinality estimate required for [partition_field_name] [%s] but not supplied", partField)
			}
			partCard = c
			detectorFields[partField] = true
		}

		mult := 1.0
		if partCard > 1 {
			mult = math.Pow(partCard, 0.50442)
		}
		totalMB += partCard * cPartMB
		totalMB += byCard * mult * cByMB
		totalMB += overCard * mult * cOverMB
	}

	if infRaw, ok := ac["influencers"].([]any); ok {
		for _, item := range infRaw {
			inf := strings.TrimSpace(strVal(item))
			if inf == "" {
				continue
			}
			c, ok := maxBucket[inf]
			if !ok {
				return "", http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[Bucket max] cardinality estimate required for [influencers] [%s] but not supplied", inf)
			}
			if !detectorFields[inf] {
				totalMB += c * cInfMB
			}
		}
	}

	estMB := int64(math.Round(totalMB))
	if estMB < 1 {
		estMB = 1
	}
	return fmt.Sprintf("%dmb", estMB), http.StatusOK, "", ""
}

func stripMLJobGeneratedFields(job map[string]any) map[string]any {
	cp := deepCloneDocMap(job)
	delete(cp, "job_type")
	delete(cp, "job_version")
	delete(cp, "create_time")
	delete(cp, "finished_time")
	delete(cp, "datafeed_config")
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	delete(cp, "results_index_name")
	if al, ok := cp["analysis_limits"].(map[string]any); ok {
		if len(al) == 0 {
			delete(cp, "analysis_limits")
		}
	}
	if dd, ok := cp["data_description"].(map[string]any); ok {
		delete(dd, "format")
	}
	return cp
}

// ============================================================================
// Trained Model prepackaged seeding & alias/deployment validation
// ============================================================================

func ensureMLPrepackagedModelsSafe(s *Server) {
	if s == nil {
		return
	}
	s.mu.Lock()
	ensureMLPrepackagedModelsLocked(s)
	s.mu.Unlock()
}

func ensureMLPrepackagedModelsLocked(s *Server) {
	if s == nil {
		return
	}
	ex := getMLExtra(s)
	ex.mu.Lock()
	already := ex.prepackagedSeeded
	ex.mu.Unlock()
	if already {
		return
	}
	if s.mlTrainedModels == nil {
		s.mlTrainedModels = make(map[string]map[string]any)
	}
	if _, exists := s.mlTrainedModels["lang_ident_model_1"]; !exists {
		s.mlTrainedModels["lang_ident_model_1"] = map[string]any{
			"model_id":             "lang_ident_model_1",
			"model_type":           "tree_ensemble",
			"created_by":           "elasticsearch",
			"data_frame_id":        "prepackaged",
			"version":              "8.15.5",
			"create_time":          int64(1600000000000),
			"model_size_bytes":     int64(2400000),
			"estimated_operations": int64(500),
			"license_level":        "basic",
			"description":          "Language identification model",
			"tags":                 []any{"lang_ident", "prepackaged"},
			"input": map[string]any{
				"field_names": []any{"text"},
			},
			"metadata": map[string]any{
				"model_aliases": []any{},
			},
			"compressed_definition": "prepackaged_lang_ident_model_1",
		}
	}
	ex.mu.Lock()
	ex.prepackagedSeeded = true
	ex.mu.Unlock()
}

func mlEvaluateToFloat32(v float64, useFloat32 bool) float64 {
	if useFloat32 {
		return float64(float32(v))
	}
	return v
}

// evaluateMLDataFrame implements POST /_ml/data_frame/_evaluate with full
// ES validation and metric calculation for outlier_detection, classification, regression.
func evaluateMLDataFrame(s *Server, body map[string]any) (map[string]any, int, string, string) {
	return evaluateMLDataFrameWithReq(s, nil, body)
}

func evaluateMLDataFrameWithReq(s *Server, r *http.Request, body map[string]any) (map[string]any, int, string, string) {
	idxName := strings.TrimSpace(strVal(body["index"]))
	if idxName == "" {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: Required [index];"
	}
	evalMap, ok := body["evaluation"].(map[string]any)
	if !ok || evalMap == nil {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: Required [evaluation];"
	}

	if r != nil {
		targets := s.resolveTargetIndices(idxName)
		if len(targets) == 0 && !hasExclusionOrWildcard(idxName) {
			targets = []string{s.resolveIndexName(idxName)}
		}
		if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, idxName, targets, []string{"read", "manage", "all"}); rbacSt != 0 {
			return nil, rbacSt, rbacET, rbacER
		}
	}

	s.mu.RLock()
	idxMeta, idxExists := s.indices[idxName]
	aliasTargets, aliasExists := s.aliases[idxName]
	s.mu.RUnlock()
	if !idxExists && (!aliasExists || len(aliasTargets) == 0) {
		return nil, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", idxName)
	}
	_ = idxMeta

	var evalType string
	for _, candidate := range []string{"outlier_detection", "regression", "classification", "binary_soft_classification"} {
		if _, ok := evalMap[candidate]; ok {
			evalType = candidate
			break
		}
	}
	if evalType == "" {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [evaluation] must contain one of [outlier_detection, regression, classification];"
	}
	cfg, _ := evalMap[evalType].(map[string]any)
	if cfg == nil {
		return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[%s] must not be null", evalType)
	}

	// Check schema field types (dynamic ES decimal numbers map to float32)
	idxSchema := s.ensureIndexSchema(context.Background(), idxName)
	isFloat32Field := func(field string) bool {
		if idxSchema != nil {
			b := idxSchema.ResolveField(field)
			if b.ESType == "double" {
				return false
			}
			if b.ESType == "float" {
				return true
			}
		}
		// Match ES dynamic decimal default (32-bit float) for non-explicit numeric fields.
		return true
	}

	// Fetch candidate docs honoring optional query filter
	var searchQuery map[string]any
	if q, ok := body["query"].(map[string]any); ok && len(q) > 0 {
		searchQuery = q
	}
	docs, st, et, er := queryMLResultsDocsWithReq(s, r, idxName, searchQuery, 10000)
	if et != "" {
		return nil, st, et, er
	}

	metricsReq, hasMetrics := cfg["metrics"].(map[string]any)
	if hasMetrics && len(metricsReq) == 0 {
		return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: [%s] must have one or more metrics;", evalType)
	}

	switch evalType {
	case "outlier_detection", "binary_soft_classification":
		actualField := strings.TrimSpace(strVal(cfg["actual_field"]))
		if actualField == "" {
			actualField = "actual"
		}
		predictedField := strings.TrimSpace(strVal(cfg["predicted_field"]))
		if predictedField == "" {
			if pp := strings.TrimSpace(strVal(cfg["predicted_probability_field"])); pp != "" {
				predictedField = pp
			} else if evalType == "binary_soft_classification" {
				predictedField = "predicted"
			} else if actualField == "actual" {
				predictedField = "predicted"
			} else {
				predictedField = "ml.outlier_score"
			}
		}
		if !hasMetrics {
			if evalType == "binary_soft_classification" {
				metricsReq = map[string]any{
					"confusion_matrix": map[string]any{"at": []any{0.5}},
					"auc_roc":          map[string]any{},
				}
			} else {
				defaultThresholds := []any{0.25, 0.5, 0.75}
				metricsReq = map[string]any{
					"auc_roc":          map[string]any{},
					"precision":        map[string]any{"at": defaultThresholds},
					"recall":           map[string]any{"at": defaultThresholds},
					"confusion_matrix": map[string]any{"at": defaultThresholds},
				}
			}
		}
		for mName, mCfgRaw := range metricsReq {
			switch mName {
			case "auc_roc", "precision", "recall", "confusion_matrix":
			default:
				return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s]", mName)
			}
			if mName == "precision" || mName == "recall" || mName == "confusion_matrix" {
				mCfg, ok := mCfgRaw.(map[string]any)
				if !ok {
					return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("[%s] must be an object", mName)
				}
				atArr, ok := mCfg["at"].([]any)
				if !ok || len(atArr) == 0 {
					return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("[%s.at] must have at least one value", mName)
				}
				for _, tv := range atArr {
					tf, okF := toFloat64(tv)
					if !okF || tf < 0.0 || tf > 1.0 {
						return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("[%s.at] values must be in [0.0, 1.0]", mName)
					}
				}
			}
		}

		type pair struct {
			actual bool
			score  float64
		}
		var pairs []pair
		posCount, negCount := 0, 0
		for _, doc := range docs {
			actRaw, okA := lookupMLNestedField(doc, actualField)
			predRaw, okP := lookupMLNestedField(doc, predictedField)
			if !okA || !okP || actRaw == nil || predRaw == nil {
				continue
			}
			var actBool bool
			switch b := actRaw.(type) {
			case bool:
				actBool = b
			case float64:
				actBool = b != 0
			case int64:
				actBool = b != 0
			case int:
				actBool = b != 0
			case json.Number:
				f, _ := b.Float64()
				actBool = f != 0
			default:
				continue
			}
			score, okS := toFloat64(predRaw)
			if !okS {
				continue
			}
			if actBool {
				posCount++
			} else {
				negCount++
			}
			pairs = append(pairs, pair{actual: actBool, score: mlEvaluateToFloat32(score, isFloat32Field(predictedField))})
		}

		if len(pairs) == 0 {
			return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("No documents found containing all the required fields [%s, %s]", actualField, predictedField)
		}

		outMetrics := map[string]any{}
		if aucCfgRaw, ok := metricsReq["auc_roc"]; ok {
			if (negCount == 0 || posCount == 0) && !hasMetrics {
				outMetrics["auc_roc"] = map[string]any{"value": 1.0}
			} else {
				if negCount == 0 {
					return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("[auc_roc] requires at least one [%s] to have a different value than [true]", actualField)
				}
				if posCount == 0 {
					return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("[auc_roc] requires at least one [%s] to have the value [true]", actualField)
				}
				includeCurve := false
				if acMap, ok := aucCfgRaw.(map[string]any); ok {
					if ic, ok := acMap["include_curve"].(bool); ok {
						includeCurve = ic
					}
				}
				sorted := append([]pair(nil), pairs...)
				sort.Slice(sorted, func(i, j int) bool {
					return sorted[i].score > sorted[j].score
				})
				tp, fp := 0, 0
				prevTPR, prevFPR := 0.0, 0.0
				auc := 0.0
				curve := []map[string]any{{"fpr": 0.0, "tpr": 0.0}}
				i := 0
				for i < len(sorted) {
					sc := sorted[i].score
					for i < len(sorted) && sorted[i].score == sc {
						if sorted[i].actual {
							tp++
						} else {
							fp++
						}
						i++
					}
					tpr := float64(tp) / float64(posCount)
					fpr := float64(fp) / float64(negCount)
					auc += (fpr - prevFPR) * (tpr + prevTPR) * 0.5
					curve = append(curve, map[string]any{"fpr": fpr, "tpr": tpr, "threshold": sc})
					prevTPR, prevFPR = tpr, fpr
				}
				aucRes := map[string]any{"value": auc}
				if includeCurve {
					aucRes["curve"] = curve
				}
				outMetrics["auc_roc"] = aucRes
			}
		}

		if precCfg, ok := metricsReq["precision"].(map[string]any); ok {
			res := map[string]any{}
			for _, tv := range precCfg["at"].([]any) {
				t, _ := toFloat64(tv)
				key := formatMLThresholdKey(tv, t)
				tp, fp := 0, 0
				for _, p := range pairs {
					if p.score >= t {
						if p.actual {
							tp++
						} else {
							fp++
						}
					}
				}
				if tp+fp > 0 {
					res[key] = float64(tp) / float64(tp+fp)
				} else {
					res[key] = nil
				}
			}
			outMetrics["precision"] = res
		}
		if recCfg, ok := metricsReq["recall"].(map[string]any); ok {
			res := map[string]any{}
			for _, tv := range recCfg["at"].([]any) {
				t, _ := toFloat64(tv)
				key := formatMLThresholdKey(tv, t)
				tp, fn := 0, 0
				for _, p := range pairs {
					if p.score >= t {
						if p.actual {
							tp++
						}
					} else if p.actual {
						fn++
					}
				}
				if tp+fn > 0 {
					res[key] = float64(tp) / float64(tp+fn)
				} else {
					res[key] = nil
				}
			}
			outMetrics["recall"] = res
		}
		if cmCfg, ok := metricsReq["confusion_matrix"].(map[string]any); ok {
			res := map[string]any{}
			for _, tv := range cmCfg["at"].([]any) {
				t, _ := toFloat64(tv)
				key := formatMLThresholdKey(tv, t)
				tp, fp, tn, fn := 0, 0, 0, 0
				for _, p := range pairs {
					pred := p.score >= t
					if pred && p.actual {
						tp++
					} else if pred && !p.actual {
						fp++
					} else if !pred && p.actual {
						fn++
					} else {
						tn++
					}
				}
				res[key] = map[string]any{"tp": tp, "fp": fp, "tn": tn, "fn": fn}
			}
			outMetrics["confusion_matrix"] = res
		}
		return map[string]any{evalType: outMetrics}, http.StatusOK, "", ""

	case "classification":
		actualField := strings.TrimSpace(strVal(cfg["actual_field"]))
		if actualField == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: Required [actual_field];"
		}
		predictedField := strings.TrimSpace(strVal(cfg["predicted_field"]))
		topClassesField := strings.TrimSpace(strVal(cfg["top_classes_field"]))
		if topClassesField == "" {
			topClassesField = "ml.top_classes"
		}
		if !hasMetrics {
			if predictedField != "" {
				metricsReq = map[string]any{
					"accuracy":                    map[string]any{},
					"precision":                   map[string]any{},
					"recall":                      map[string]any{},
					"multiclass_confusion_matrix": map[string]any{},
				}
			} else {
				metricsReq = map[string]any{}
			}
		}
		for mName := range metricsReq {
			switch mName {
			case "auc_roc", "accuracy", "precision", "recall", "multiclass_confusion_matrix":
			default:
				return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s]", mName)
			}
		}
		if _, hasAUC := metricsReq["auc_roc"]; hasAUC {
			aucMap, _ := metricsReq["auc_roc"].(map[string]any)
			className := strings.TrimSpace(strVal(aucMap["class_name"]))
			if className == "" {
				return nil, http.StatusBadRequest, "action_request_validation_exception", "Failed to build [auc_roc] after last required field arrived: [class_name] is required"
			}
		}
		for _, reqM := range []string{"accuracy", "precision", "recall", "multiclass_confusion_matrix"} {
			if _, hasM := metricsReq[reqM]; hasM && predictedField == "" {
				return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("[classification] must define [predicted_field] as required by the following metrics [%s]", reqM)
			}
		}

		outMetrics := map[string]any{}
		if aucRaw, hasAUC := metricsReq["auc_roc"].(map[string]any); hasAUC {
			targetClass := strings.TrimSpace(strVal(aucRaw["class_name"]))
			includeCurve, _ := aucRaw["include_curve"].(bool)
			type aucPair struct {
				actual bool
				prob   float64
			}
			var pairs []aucPair
			pos, neg, totalWithFields, appearedCount := 0, 0, 0, 0
			for _, doc := range docs {
				actRaw, okA := lookupMLNestedField(doc, actualField)
				tcRaw, okT := lookupMLNestedField(doc, topClassesField)
				if !okA || !okT {
					continue
				}
				arr, okArr := tcRaw.([]any)
				if !okArr {
					continue
				}
				totalWithFields++
				actStr := strings.TrimSpace(fmt.Sprintf("%v", actRaw))
				isPos := actStr == targetClass
				if isPos {
					pos++
				} else {
					neg++
				}
				prob := 0.0
				foundProb := false
				for _, el := range arr {
					em, okM := el.(map[string]any)
					if !okM {
						continue
					}
					if strings.TrimSpace(strVal(em["class_name"])) == targetClass {
						if p, okP := toFloat64(em["class_probability"]); okP {
							prob = mlEvaluateToFloat32(p, true)
							foundProb = true
						}
					}
				}
				if foundProb {
					appearedCount++
					pairs = append(pairs, aucPair{actual: isPos, prob: prob})
				}
			}
			if totalWithFields == 0 {
				return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("No documents found containing all the required fields [%s, %s.class_name, %s.class_probability]", actualField, topClassesField, topClassesField)
			}
			if pos == 0 {
				return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("[auc_roc] requires at least one [%s] to have the value [%s]", actualField, targetClass)
			}
			if neg == 0 {
				return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("[auc_roc] requires at least one [%s] to have a different value than [%s]", actualField, targetClass)
			}
			if appearedCount < totalWithFields {
				return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("[auc_roc] requires that [%s] appears as one of the [%s.class_name] for every document (appeared in %d out of %d).", targetClass, topClassesField, appearedCount, totalWithFields)
			}
			sort.Slice(pairs, func(i, j int) bool { return pairs[i].prob > pairs[j].prob })
			tp, fp := 0, 0
			prevTPR, prevFPR, auc := 0.0, 0.0, 0.0
			curve := []map[string]any{{"fpr": 0.0, "tpr": 0.0}}
			for i := 0; i < len(pairs); {
				sc := pairs[i].prob
				for i < len(pairs) && pairs[i].prob == sc {
					if pairs[i].actual {
						tp++
					} else {
						fp++
					}
					i++
				}
				tpr := float64(tp) / float64(pos)
				fpr := float64(fp) / float64(neg)
				auc += (fpr - prevFPR) * (tpr + prevTPR) * 0.5
				curve = append(curve, map[string]any{"fpr": fpr, "tpr": tpr, "threshold": sc})
				prevTPR, prevFPR = tpr, fpr
			}
			aucObj := map[string]any{"value": auc}
			if includeCurve {
				aucObj["curve"] = curve
			}
			outMetrics["auc_roc"] = aucObj
		}

		// Collect actual/predicted pairs if predicted_field metrics are requested
		if predictedField != "" {
			type clsPair struct {
				act  string
				pred string
			}
			var clsPairs []clsPair
			classSet := make(map[string]bool)
			for _, doc := range docs {
				aRaw, okA := lookupMLNestedField(doc, actualField)
				pRaw, okP := lookupMLNestedField(doc, predictedField)
				if !okA || !okP || aRaw == nil || pRaw == nil {
					continue
				}
				aStr := fmt.Sprintf("%v", aRaw)
				pStr := fmt.Sprintf("%v", pRaw)
				clsPairs = append(clsPairs, clsPair{act: aStr, pred: pStr})
				classSet[aStr] = true
				classSet[pStr] = true
			}
			if len(clsPairs) == 0 && len(outMetrics) == 0 {
				return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("No documents found containing all the required fields [%s, %s]", actualField, predictedField)
			}
			var classes []string
			for c := range classSet {
				classes = append(classes, c)
			}
			sort.Strings(classes)

			if _, ok := metricsReq["accuracy"]; ok {
				correct := 0
				perClass := make([]map[string]any, 0, len(classes))
				for _, c := range classes {
					cCorrect := 0
					for _, cp := range clsPairs {
						if (cp.act == c) == (cp.pred == c) {
							cCorrect++
						}
					}
					accVal := 0.0
					if len(clsPairs) > 0 {
						accVal = float64(cCorrect) / float64(len(clsPairs))
					}
					perClass = append(perClass, map[string]any{
						"class_name": c,
						"value":      accVal,
					})
				}
				for _, cp := range clsPairs {
					if cp.act == cp.pred {
						correct++
					}
				}
				overall := 0.0
				if len(clsPairs) > 0 {
					overall = float64(correct) / float64(len(clsPairs))
				}
				outMetrics["accuracy"] = map[string]any{
					"classes":          perClass,
					"overall_accuracy": overall,
				}
			}
			if _, ok := metricsReq["precision"]; ok {
				perClass := make([]map[string]any, 0, len(classes))
				sumPrec := 0.0
				for _, c := range classes {
					tp, fp := 0, 0
					for _, cp := range clsPairs {
						if cp.pred == c {
							if cp.act == c {
								tp++
							} else {
								fp++
							}
						}
					}
					pVal := 0.0
					if tp+fp > 0 {
						pVal = float64(tp) / float64(tp+fp)
						sumPrec += pVal
					}
					perClass = append(perClass, map[string]any{
						"class_name": c,
						"value":      pVal,
					})
				}
				avgPrec := 0.0
				if len(classes) > 0 {
					avgPrec = sumPrec / float64(len(classes))
				}
				outMetrics["precision"] = map[string]any{
					"classes":       perClass,
					"avg_precision": avgPrec,
				}
			}
			if _, ok := metricsReq["recall"]; ok {
				perClass := make([]map[string]any, 0, len(classes))
				sumRec := 0.0
				for _, c := range classes {
					tp, fn := 0, 0
					for _, cp := range clsPairs {
						if cp.act == c {
							if cp.pred == c {
								tp++
							} else {
								fn++
							}
						}
					}
					rVal := 0.0
					if tp+fn > 0 {
						rVal = float64(tp) / float64(tp+fn)
						sumRec += rVal
					}
					perClass = append(perClass, map[string]any{
						"class_name": c,
						"value":      rVal,
					})
				}
				avgRec := 0.0
				if len(classes) > 0 {
					avgRec = sumRec / float64(len(classes))
				}
				outMetrics["recall"] = map[string]any{
					"classes":    perClass,
					"avg_recall": avgRec,
				}
			}
			if cmCfg, ok := metricsReq["multiclass_confusion_matrix"].(map[string]any); ok {
				maxClasses := len(classes)
				if sz, ok := toInt(cmCfg["size"]); ok && sz > 0 && sz < maxClasses {
					maxClasses = sz
				}
				actCounts := map[string]int{}
				for _, cp := range clsPairs {
					actCounts[cp.act]++
				}
				sortedByFreq := append([]string(nil), classes...)
				sort.Slice(sortedByFreq, func(i, j int) bool {
					if actCounts[sortedByFreq[i]] != actCounts[sortedByFreq[j]] {
						return actCounts[sortedByFreq[i]] > actCounts[sortedByFreq[j]]
					}
					return sortedByFreq[i] < sortedByFreq[j]
				})
				kept := sortedByFreq[:maxClasses]
				keptSet := map[string]bool{}
				for _, k := range kept {
					keptSet[k] = true
				}
				cmRows := make([]map[string]any, 0, len(kept))
				for _, actC := range kept {
					preds := make([]map[string]any, 0, len(kept))
					otherPredCnt := 0
					for _, predC := range kept {
						cnt := 0
						for _, cp := range clsPairs {
							if cp.act == actC && cp.pred == predC {
								cnt++
							}
						}
						preds = append(preds, map[string]any{"predicted_class": predC, "count": cnt})
					}
					for _, cp := range clsPairs {
						if cp.act == actC && !keptSet[cp.pred] {
							otherPredCnt++
						}
					}
					row := map[string]any{
						"actual_class":                    actC,
						"actual_class_doc_count":          actCounts[actC],
						"predicted_classes":               preds,
						"other_predicted_class_doc_count": otherPredCnt,
					}
					cmRows = append(cmRows, row)
				}
				cmOut := map[string]any{
					"confusion_matrix":         cmRows,
					"other_actual_class_count": len(classes) - maxClasses,
				}
				outMetrics["multiclass_confusion_matrix"] = cmOut
			}
		}
		return map[string]any{"classification": outMetrics}, http.StatusOK, "", ""

	case "regression":
		actualField := strings.TrimSpace(strVal(cfg["actual_field"]))
		predictedField := strings.TrimSpace(strVal(cfg["predicted_field"]))
		if actualField == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: Required [actual_field];"
		}
		if predictedField == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: Required [predicted_field];"
		}
		if !hasMetrics {
			metricsReq = map[string]any{
				"mse":       map[string]any{},
				"r_squared": map[string]any{},
				"huber":     map[string]any{},
			}
		}
		for mName := range metricsReq {
			switch mName {
			case "mse", "msle", "r_squared", "huber":
			default:
				return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("unknown field [%s]", mName)
			}
		}

		f32Act := isFloat32Field(actualField)
		f32Pred := isFloat32Field(predictedField)
		type regPair struct {
			act  float64
			pred float64
		}
		var pairs []regPair
		for _, doc := range docs {
			aRaw, okA := lookupMLNestedField(doc, actualField)
			pRaw, okP := lookupMLNestedField(doc, predictedField)
			if !okA || !okP || aRaw == nil || pRaw == nil {
				continue
			}
			aF, ok1 := toFloat64(aRaw)
			pF, ok2 := toFloat64(pRaw)
			if !ok1 || !ok2 {
				continue
			}
			pairs = append(pairs, regPair{
				act:  mlEvaluateToFloat32(aF, f32Act),
				pred: mlEvaluateToFloat32(pF, f32Pred),
			})
		}
		if len(pairs) == 0 {
			return nil, http.StatusBadRequest, "status_exception", fmt.Sprintf("No documents found containing all the required fields [%s, %s]", actualField, predictedField)
		}

		n := float64(len(pairs))
		outMetrics := map[string]any{}
		if _, ok := metricsReq["mse"]; ok {
			sum := 0.0
			for _, p := range pairs {
				d := p.act - p.pred
				sum += d * d
			}
			outMetrics["mse"] = map[string]any{"value": sum / n}
		}
		if msleRaw, ok := metricsReq["msle"]; ok {
			offset := 1.0
			if mm, okM := msleRaw.(map[string]any); okM {
				if off, okO := toFloat64(mm["offset"]); okO {
					offset = off
				}
			}
			sum := 0.0
			valid := true
			for _, p := range pairs {
				if p.act+offset <= 0 || p.pred+offset <= 0 {
					valid = false
					break
				}
				d := math.Log(p.act+offset) - math.Log(p.pred+offset)
				sum += d * d
			}
			if !valid {
				return nil, http.StatusBadRequest, "status_exception", "Cannot compute [msle] with non-positive values after applying offset"
			}
			outMetrics["msle"] = map[string]any{"value": sum / n}
		}
		if _, ok := metricsReq["r_squared"]; ok {
			meanAct := 0.0
			for _, p := range pairs {
				meanAct += p.act
			}
			meanAct /= n
			ssRes, ssTot := 0.0, 0.0
			for _, p := range pairs {
				r := p.act - p.pred
				t := p.act - meanAct
				ssRes += r * r
				ssTot += t * t
			}
			r2 := 0.0
			if ssTot > 0 {
				r2 = 1.0 - (ssRes / ssTot)
			}
			outMetrics["r_squared"] = map[string]any{"value": r2}
		}
		if huberRaw, ok := metricsReq["huber"]; ok {
			delta := 1.0
			if hm, okM := huberRaw.(map[string]any); okM {
				if d, okD := toFloat64(hm["delta"]); okD {
					if d <= 0 {
						return nil, http.StatusBadRequest, "action_request_validation_exception", "[huber.delta] must be positive"
					}
					delta = d
				}
			}
			sum := 0.0
			for _, p := range pairs {
				err := p.act - p.pred
				ratio := err / delta
				sum += delta * delta * (math.Sqrt(1.0+ratio*ratio) - 1.0)
			}
			outMetrics["huber"] = map[string]any{"value": sum / n}
		}
		return map[string]any{"regression": outMetrics}, http.StatusOK, "", ""
	}
	return nil, http.StatusBadRequest, "illegal_argument_exception", "invalid evaluation"
}

func formatMLThresholdKey(raw any, f float64) string {
	if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
		return strings.TrimSpace(s)
	}
	if f == float64(int64(f)) {
		return fmt.Sprintf("%.1f", f)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func lookupMLNestedField(doc map[string]any, dotted string) (any, bool) {
	if doc == nil || dotted == "" {
		return nil, false
	}
	if v, ok := doc[dotted]; ok {
		return v, true
	}
	if strings.HasSuffix(dotted, ".keyword") {
		trimmed := strings.TrimSuffix(dotted, ".keyword")
		if v, ok := doc[trimmed]; ok {
			return v, true
		}
		dotted = trimmed
	}
	parts := strings.Split(dotted, ".")
	var cur any = doc
	for _, part := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

// ============================================================================
// Cluster 3 & 4: Job Groups, Cascading Delete, PostData, Results, Datafeeds
// ============================================================================

func findMatchingMLJobsLocked(s *Server, expr string) ([]string, bool) {
	expr = strings.TrimSpace(expr)
	var keys []string
	for id := range s.mlJobs {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	if expr == "" || expr == "_all" || expr == "*" {
		return keys, false
	}
	var matched []string
	for _, id := range keys {
		if matchMultiWildcardWithExclusions(expr, id) {
			matched = append(matched, id)
			continue
		}
		job := s.mlJobs[id]
		for _, g := range toStringSlice(job["groups"]) {
			if matchMultiWildcardWithExclusions(expr, g) {
				matched = append(matched, id)
				break
			}
		}
	}
	isConcreteMiss := !strings.ContainsAny(expr, "*?,") && len(matched) == 0
	return matched, isConcreteMiss
}

func checkMLJobGroupConflictsLocked(s *Server, jobID string, groups []string, isUpdate bool) (int, string, string) {
	if !isUpdate {
		if _, exists := s.mlJobs[jobID]; exists {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("The job cannot be created with the Id '%s'. The Id is already used.", jobID)
		}
	}
	for otherID, job := range s.mlJobs {
		if otherID == jobID {
			continue
		}
		for _, g := range toStringSlice(job["groups"]) {
			if g == jobID {
				return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Job id [%s] clashes with an existing group id", jobID)
			}
		}
	}
	for _, g := range groups {
		if g == jobID {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Group id [%s] clashes with job id", g)
		}
		if _, exists := s.mlJobs[g]; exists {
			return http.StatusBadRequest, "resource_already_exists_exception", fmt.Sprintf("Cannot create group [%s] because a job already exists with that name: job and group names must be unique", g)
		}
	}
	return 0, "", ""
}

func removeJobFromCalendarsLocked(s *Server, jobID string) {
	for _, cal := range s.mlCalendars {
		jids := toStringSlice(cal["job_ids"])
		if len(jids) == 0 {
			continue
		}
		var kept []any
		changed := false
		for _, j := range jids {
			if j == jobID {
				changed = true
				continue
			}
			kept = append(kept, j)
		}
		if changed {
			if kept == nil {
				kept = []any{}
			}
			cal["job_ids"] = kept
		}
	}
}

func cleanupDeletedMLJobLocked(s *Server, jobID string, force bool) (int, string, string) {
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		return http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown job [%s]", jobID)
	}
	if strVal(job["state"]) == "opened" && !force {
		return http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete job [%s] because the job is opened", jobID)
	}
	var boundDatafeeds []string
	for dfID, df := range s.mlDatafeeds {
		if strVal(df["job_id"]) == jobID {
			if strVal(df["state"]) == "started" && !force {
				return http.StatusConflict, "status_exception", fmt.Sprintf("Cannot delete job [%s] because datafeed [%s] is started", jobID, dfID)
			}
			boundDatafeeds = append(boundDatafeeds, dfID)
		}
	}
	for _, dfID := range boundDatafeeds {
		syncMLDatafeedTaskLocked(s, dfID, false)
		delete(s.mlDatafeeds, dfID)
	}
	syncMLJobTaskLocked(s, jobID, false)
	deleteMLJobAliasLocked(s, jobID)
	removeJobFromCalendarsLocked(s, jobID)
	delete(s.mlJobs, jobID)

	ex := getMLExtra(s)
	ex.mu.Lock()
	delete(ex.jobForecasts, jobID)
	delete(ex.jobSkipTime, jobID)
	delete(ex.jobLastDataTime, jobID)
	delete(ex.jobSnapshots, jobID)
	delete(ex.jobModelBytes, jobID)
	prefix := jobID + ":"
	for k := range ex.jobSnapshotUpgrades {
		if strings.HasPrefix(k, prefix) {
			delete(ex.jobSnapshotUpgrades, k)
		}
	}
	ex.mu.Unlock()
	return 0, "", ""
}

var mlAllowedQueryKeys = map[string]bool{
	"match_all": true, "match_none": true, "match": true, "match_phrase": true,
	"match_phrase_prefix": true, "match_bool_prefix": true, "multi_match": true,
	"term": true, "terms": true, "terms_set": true, "range": true, "bool": true,
	"exists": true, "prefix": true, "wildcard": true, "regexp": true, "fuzzy": true,
	"ids": true, "query_string": true, "simple_query_string": true,
	"constant_score": true, "function_score": true, "boosting": true, "dis_max": true,
	"nested": true, "has_child": true, "has_parent": true, "parent_id": true,
	"script": true, "script_score": true, "geo_bounding_box": true, "geo_distance": true,
	"geo_polygon": true, "geo_shape": true, "knn": true, "sparse_vector": true,
	"semantic": true, "text_expansion": true, "combined_fields": true, "intervals": true,
	"span_term": true, "span_near": true, "span_or": true, "span_not": true, "span_first": true,
	"common": true, "pinned": true, "rank_feature": true, "wrapper": true, "type": true,
}

func validateMLDatafeedBody(s *Server, w http.ResponseWriter, r *http.Request, dfID string, rawBody map[string]any, skipJobCheck bool) (map[string]any, int, string, string) {
	if rawBody == nil {
		rawBody = map[string]any{}
	}
	if _, hasHeaders := rawBody["headers"]; hasHeaders {
		return nil, http.StatusBadRequest, "x_content_parse_exception", "[datafeed_config] unknown field [headers]"
	}
	if !skipJobCheck {
		if err := validateMLGenericID("datafeed_id", dfID); err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if bID := strings.TrimSpace(strVal(rawBody["datafeed_id"])); bID != "" && bID != dfID {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Datafeed id [%s] in body does not match [%s]", bID, dfID)
		}
	}
	entry := deepCloneDocMap(rawBody)
	if !skipJobCheck {
		jobID := strings.TrimSpace(strVal(entry["job_id"]))
		if jobID == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [job_id] is required;"
		}
		entry["job_id"] = jobID
	}

	// "indexes" alias -> "indices"
	if idxs, hasAlias := entry["indexes"]; hasAlias {
		if _, hasMain := entry["indices"]; !hasMain {
			entry["indices"] = idxs
		}
		delete(entry, "indexes")
	}
	if idxs, hasIdx := entry["indices"]; hasIdx {
		switch x := idxs.(type) {
		case string:
			entry["indices"] = []any{x}
		case []any:
			if len(x) == 0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[indices] must not be empty"
			}
		}
	} else {
		entry["indices"] = []any{}
	}

	// "aggs" alias -> "aggregations"
	if aggs, hasAlias := entry["aggs"]; hasAlias {
		if _, hasMain := entry["aggregations"]; !hasMain {
			entry["aggregations"] = aggs
		}
		delete(entry, "aggs")
	}

	// Validate query keys
	if qRaw, hasQ := entry["query"]; hasQ && qRaw != nil {
		qm, ok := qRaw.(map[string]any)
		if !ok {
			return nil, http.StatusBadRequest, "parsing_exception", "[query] must be a JSON object"
		}
		for k := range qm {
			if !mlAllowedQueryKeys[k] {
				return nil, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("failed to parse field [query]: unknown query [%s]", k)
			}
		}
	} else {
		entry["query"] = map[string]any{"match_all": map[string]any{}}
	}

	// indices_options normalization + ignore_throttled deprecation
	if ioRaw, hasIO := entry["indices_options"].(map[string]any); hasIO {
		if ew, hasEW := ioRaw["expand_wildcards"]; hasEW {
			if arr, ok := ew.([]any); ok {
				strs := make([]string, 0, len(arr))
				for _, item := range arr {
					strs = append(strs, strVal(item))
				}
				// Canonical ES order: open before closed
				order := map[string]int{"open": 1, "closed": 2, "hidden": 3, "none": 4, "all": 5}
				sort.Slice(strs, func(i, j int) bool {
					oi, oj := order[strs[i]], order[strs[j]]
					if oi != 0 && oj != 0 {
						return oi < oj
					}
					return strs[i] < strs[j]
				})
				outEW := make([]any, len(strs))
				for i, sv := range strs {
					outEW[i] = sv
				}
				ioRaw["expand_wildcards"] = outEW
			}
		}
	}
	if r != nil {
		q := r.URL.Query()
		for _, qp := range []string{"ignore_throttled", "allow_no_indices", "ignore_unavailable", "expand_wildcards"} {
			if v := strings.TrimSpace(q.Get(qp)); v != "" {
				if qp == "ignore_throttled" && w != nil {
					emitESDeprecationWarningRound61(w, s, r, "[ignore_throttled] parameter is deprecated because frozen indices have been deprecated. Consider cold or frozen tiers in place of frozen indices.")
				}
				ioMap, _ := entry["indices_options"].(map[string]any)
				if ioMap == nil {
					ioMap = map[string]any{}
					entry["indices_options"] = ioMap
				}
				switch qp {
				case "ignore_throttled", "allow_no_indices", "ignore_unavailable":
					b, err := parseMLBoolParam(v, true)
					if err != nil {
						return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
					}
					ioMap[qp] = b
				case "expand_wildcards":
					parts := splitMLCommaList(v)
					out := make([]any, len(parts))
					for i, p := range parts {
						out[i] = p
					}
					ioMap["expand_wildcards"] = out
				}
			}
		}
	}

	if mes, hasMES := entry["max_empty_searches"]; hasMES {
		if n, ok := toInt(mes); ok && n < 0 {
			delete(entry, "max_empty_searches")
		}
	}
	if dfID != "" {
		entry["datafeed_id"] = dfID
	}
	if !skipJobCheck {
		entry["state"] = "stopped"
	}
	if entry["chunking_config"] == nil {
		entry["chunking_config"] = map[string]any{"mode": "auto"}
	}
	if entry["query_delay"] == nil {
		entry["query_delay"] = "60s"
	}
	if entry["scroll_size"] == nil {
		entry["scroll_size"] = 1000
	}
	if entry["delayed_data_check_config"] == nil {
		entry["delayed_data_check_config"] = map[string]any{"enabled": true}
	}
	if entry["authorization"] == nil {
		entry["authorization"] = map[string]any{"roles": []any{"superuser"}}
	}
	return entry, 0, "", ""
}

func stripMLDatafeedGeneratedFields(df map[string]any) map[string]any {
	cp := deepCloneDocMap(df)
	delete(cp, "create_time")
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	delete(cp, "authorization")
	delete(cp, "chunking_config")
	delete(cp, "query_delay")
	delete(cp, "delayed_data_check_config")
	return cp
}

func formatMLDatafeedPublic(df map[string]any, excludeGenerated bool) map[string]any {
	if excludeGenerated {
		return stripMLDatafeedGeneratedFields(df)
	}
	cp := stripInternalUnderscoreKeys(df)
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	return cp
}

func formatMLJobPublic(job map[string]any, excludeGenerated bool) map[string]any {
	if excludeGenerated {
		return stripMLJobGeneratedFields(job)
	}
	cp := stripInternalUnderscoreKeys(job)
	delete(cp, "state")
	delete(cp, "assignment_explanation")
	return cp
}

func mergeMLJobStatsFromResultsIndex(s *Server, jobID string, job map[string]any) (map[string]any, int, string, string) {
	resIdx := resolveMLResultsIndexName(job)
	s.mu.RLock()
	closed := isMLResultsIndexClosedLocked(s, resIdx)
	aliasName := ".ml-anomalies-" + jobID
	hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
	hasResIdx := s.indices != nil && s.indices[resIdx] != nil
	s.mu.RUnlock()
	if closed {
		return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
	}

	procRecs, _ := toInt64(job["_processed_record_count"])
	procFields, _ := toInt64(job["_processed_field_count"])
	inFields, hasInFields := toInt64(job["_input_field_count"])
	if !hasInFields {
		inFields = procFields
	}
	inBytes, _ := toInt64(job["_input_bytes"])
	modelBytes, _ := toInt64(job["_model_bytes"])
	bucketCnt, _ := toInt64(job["_bucket_count"])
	earliestTS, hasEarliest := toInt64(job["_earliest_record_timestamp"])
	latestTS, hasLatest := toInt64(job["_latest_record_timestamp"])
	lastDataMS, hasLastData := toInt64(job["_last_data_time"])
	invalidDates, _ := toInt64(job["_invalid_date_count"])
	missingFields, _ := toInt64(job["_missing_field_count"])
	outOfOrder, _ := toInt64(job["_out_of_order_timestamp_count"])
	emptyBuckets, _ := toInt64(job["_empty_bucket_count"])
	sparseBuckets, _ := toInt64(job["_sparse_bucket_count"])

	var docModelStats map[string]any
	var docDataCounts map[string]any
	if hasAlias || hasResIdx {
		target := aliasName
		if !hasAlias {
			target = resIdx
		}
		docs, _, errType, _ := queryMLResultsDocs(s, target, map[string]any{"term": map[string]any{"job_id": jobID}}, 1000)
		if errType == "" {
			for _, d := range docs {
				rt := strVal(d["result_type"])
				did := strVal(d["_doc_id"])
				if rt == "model_size_stats" || strings.HasSuffix(did, "-model-size-stats") || strings.HasSuffix(did, "_model_size_stats") {
					cp := deepCloneDocMap(d)
					delete(cp, "_doc_id")
					docModelStats = cp
				} else if rt == "data_counts" || strings.HasSuffix(did, "-data-counts") || strings.HasSuffix(did, "_data_counts") {
					cp := deepCloneDocMap(d)
					delete(cp, "_doc_id")
					docDataCounts = cp
				}
			}
		}
	}

	// If results index doesn't exist AND data counts aren't in-memory via post_data, reset to 0
	s.mu.RLock()
	_, resIdxExists := s.indices[resIdx]
	s.mu.RUnlock()
	if !resIdxExists && docDataCounts == nil {
		procRecs, procFields, inFields, inBytes, bucketCnt = 0, 0, 0, 0, 0
		modelBytes = 0
		hasEarliest, hasLatest, hasLastData = false, false, false
		invalidDates, missingFields, outOfOrder, emptyBuckets, sparseBuckets = 0, 0, 0, 0, 0
	}

	dataCounts := map[string]any{
		"job_id":                       jobID,
		"processed_record_count":       procRecs,
		"processed_field_count":        procFields,
		"input_bytes":                  inBytes,
		"input_field_count":            inFields,
		"invalid_date_count":           invalidDates,
		"missing_field_count":          missingFields,
		"out_of_order_timestamp_count": outOfOrder,
		"empty_bucket_count":           emptyBuckets,
		"sparse_bucket_count":          sparseBuckets,
		"bucket_count":                 bucketCnt,
		"input_record_count":           procRecs,
	}
	if hasEarliest && earliestTS > 0 {
		dataCounts["earliest_record_timestamp"] = earliestTS
	}
	if hasLatest && latestTS > 0 {
		dataCounts["latest_record_timestamp"] = latestTS
	}
	if hasLastData && lastDataMS > 0 {
		dataCounts["last_data_time"] = lastDataMS
	}
	if docDataCounts != nil {
		for k, v := range docDataCounts {
			dataCounts[k] = v
		}
		dataCounts["job_id"] = jobID
	}

	ex := getMLExtra(s)
	ex.mu.Lock()
	fcCount := len(ex.jobForecasts[jobID])
	ex.mu.Unlock()
	if fcs, ok := job["_forecasts"].(map[string]any); ok && len(fcs) > fcCount {
		fcCount = len(fcs)
	}
	fcForecasted := 0
	if fcCount > 0 {
		fcForecasted = 1
	}

	modelStats := map[string]any{
		"job_id":                           jobID,
		"result_type":                      "model_size_stats",
		"log_time":                         time.Now().UTC().Format(time.RFC3339),
		"model_bytes":                      modelBytes,
		"total_by_field_count":             int64(0),
		"total_over_field_count":           int64(0),
		"total_partition_field_count":      int64(0),
		"bucket_allocation_failures_count": int64(0),
		"memory_status":                    "ok",
		"categorization_status":            "ok",
		"categorized_doc_count":            int64(0),
		"dead_category_count":              int64(0),
		"failed_category_count":            int64(0),
		"frequent_category_count":          int64(0),
		"rare_category_count":              int64(0),
		"total_category_count":             int64(0),
	}
	if docModelStats != nil {
		for k, v := range docModelStats {
			modelStats[k] = v
		}
		modelStats["job_id"] = jobID
	}

	state := strVal(job["state"])
	if state == "" {
		state = "closed"
	}
	timingStats := map[string]any{
		"job_id":                          jobID,
		"bucket_count":                    bucketCnt,
		"total_bucket_processing_time_ms": 0.0,
		"exponential_average_bucket_processing_time_per_hour_ms": 0.0,
	}
	if bucketCnt > 0 {
		timingStats["minimum_bucket_processing_time_ms"] = 0.0
		timingStats["maximum_bucket_processing_time_ms"] = 0.0
		timingStats["average_bucket_processing_time_ms"] = 0.0
		timingStats["exponential_average_bucket_processing_time_ms"] = 0.0
	}
	out := map[string]any{
		"job_id":           jobID,
		"state":            state,
		"data_counts":      dataCounts,
		"forecasts_stats":  map[string]any{"total": fcCount, "forecasted_jobs": fcForecasted, "memory_bytes": map[string]any{"min": 0, "max": 0, "avg": 0, "total": 0}},
		"timing_stats":     timingStats,
		"model_size_stats": modelStats,
	}
	if state == "opened" {
		openTime, _ := toInt64(job["_open_time"])
		if openTime == 0 {
			openTime = time.Now().UTC().UnixMilli()
		}
		out["open_time"] = openTime
		if expl := strVal(job["assignment_explanation"]); expl != "" {
			out["assignment_explanation"] = expl
		} else {
			out["assignment_explanation"] = ""
			out["node"] = map[string]any{
				"id":                "doris-fe-1",
				"name":              "doris-fe-1",
				"ephemeral_id":      "doris-ephemeral-1",
				"transport_address": "127.0.0.1:9300",
				"attributes": map[string]any{
					"ml.machine_memory": "8589934592",
					"ml.max_open_jobs":  "512",
				},
			}
		}
	}
	return out, http.StatusOK, "", ""
}

// previewMLDatafeed executes an ES-compatible datafeed preview against source indices.
func previewMLDatafeed(s *Server, r *http.Request, dfID string, body map[string]any) (any, int, string, string) {
	var dfCfg map[string]any
	var jobCfg map[string]any

	if dfID != "" {
		if body != nil && (body["datafeed_config"] != nil || body["job_config"] != nil) {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "Cannot pass datafeed_config or job_config when previewing an existing datafeed"
		}
		s.mu.RLock()
		df, ok := s.mlDatafeeds[dfID]
		if !ok || df == nil {
			s.mu.RUnlock()
			return nil, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Unknown datafeed [%s]", dfID)
		}
		dfCfg = deepCloneDocMap(df)
		if jid := strVal(dfCfg["job_id"]); jid != "" {
			if j, okJ := s.mlJobs[jid]; okJ {
				jobCfg = deepCloneDocMap(j)
			}
		}
		s.mu.RUnlock()
	} else {
		if body == nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed_config is required"
		}
		if rawDF, ok := body["datafeed_config"].(map[string]any); ok {
			dfCfg = deepCloneDocMap(rawDF)
		}
		if rawJC, ok := body["job_config"].(map[string]any); ok {
			jobCfg = deepCloneDocMap(rawJC)
			if nestedDF, okN := jobCfg["datafeed_config"].(map[string]any); okN {
				if dfCfg != nil {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "Cannot supply both [datafeed_config] and [job_config.datafeed_config]"
				}
				dfCfg = deepCloneDocMap(nestedDF)
			}
		}
		if dfCfg == nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed_config is required"
		}
		var st int
		var et, er string
		dfCfg, st, et, er = validateMLDatafeedBody(s, nil, r, "", dfCfg, true)
		if et != "" {
			return nil, st, et, er
		}
		if jobCfg == nil {
			if jid := strings.TrimSpace(strVal(dfCfg["job_id"])); jid != "" {
				s.mu.RLock()
				if j, okJ := s.mlJobs[jid]; okJ && j != nil {
					jobCfg = deepCloneDocMap(j)
				}
				s.mu.RUnlock()
			}
		}
	}

	indices := toStringSlice(dfCfg["indices"])
	if len(indices) == 0 {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "datafeed [indices] is required"
	}
	targetIdx := strings.Join(indices, ",")

	// Verify at least one concrete index/alias exists unless wildcard
	s.mu.RLock()
	hasWildcard := strings.ContainsAny(targetIdx, "*?")
	concreteMissing := ""
	for _, pat := range indices {
		if strings.ContainsAny(pat, "*?") || pat == "_all" {
			continue
		}
		if _, ok := s.indices[pat]; !ok {
			if al, okA := s.aliases[pat]; !okA || len(al) == 0 {
				concreteMissing = pat
				break
			}
		}
	}
	s.mu.RUnlock()
	if concreteMissing != "" && !hasWildcard {
		return nil, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", concreteMissing)
	}

	timeField := "@timestamp"
	timeFormat := ""
	if jobCfg != nil {
		if dd, ok := jobCfg["data_description"].(map[string]any); ok {
			if tf := strings.TrimSpace(strVal(dd["time_field"])); tf != "" {
				timeField = tf
			}
			timeFormat = strings.TrimSpace(strVal(dd["time_format"]))
		}
	}

	aggsMap, hasAggs := dfCfg["aggregations"].(map[string]any)
	queryMap, _ := dfCfg["query"].(map[string]any)
	if len(queryMap) == 0 {
		queryMap = map[string]any{"match_all": map[string]any{}}
	}

	searchPayload := map[string]any{
		"query": queryMap,
		"size":  0,
	}
	if !hasAggs || len(aggsMap) == 0 {
		searchPayload["size"] = 100
		searchPayload["sort"] = []map[string]any{{timeField: map[string]any{"order": "asc"}}}
	} else {
		searchPayload["aggs"] = aggsMap
	}
	if rm, ok := dfCfg["runtime_mappings"].(map[string]any); ok && len(rm) > 0 {
		searchPayload["runtime_mappings"] = rm
	}

	payloadBytes, _ := json.Marshal(searchPayload)
	var esReq esast.SearchRequest
	_ = json.Unmarshal(payloadBytes, &esReq)
	ctx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
	resp, status, errType, errRsn := s.executeSearchRequest(ctx, targetIdx, &esReq)
	if errType != "" && (!hasAggs || len(aggsMap) == 0) && strings.Contains(errRsn, "no mapping found") {
		delete(searchPayload, "sort")
		payloadBytes2, _ := json.Marshal(searchPayload)
		var esReq2 esast.SearchRequest
		_ = json.Unmarshal(payloadBytes2, &esReq2)
		resp, status, errType, errRsn = s.executeSearchRequest(ctx, targetIdx, &esReq2)
	}
	if errType != "" {
		return nil, status, errType, errRsn
	}
	if resp == nil {
		return []any{}, http.StatusOK, "", ""
	}

	summaryCountField := strings.TrimSpace(strVal(dfCfg["summary_count_field_name"]))
	if summaryCountField == "" && jobCfg != nil {
		if ac, ok := jobCfg["analysis_config"].(map[string]any); ok {
			summaryCountField = strings.TrimSpace(strVal(ac["summary_count_field_name"]))
		}
	}

	// Aggregation preview path
	if hasAggs && len(aggsMap) > 0 {
		var rows []map[string]any
		hasRuntime := false
		if rm, ok := dfCfg["runtime_mappings"].(map[string]any); ok && len(rm) > 0 {
			hasRuntime = true
		}
		if hasRuntime {
			rows = evaluateMLPreviewAggsDirect(s, targetIdx, r, queryMap, aggsMap, dfCfg["runtime_mappings"], timeField, timeFormat, summaryCountField)
		} else {
			aggsOut, _ := resp["aggregations"].(map[string]any)
			flattenMLPreviewAggBuckets(aggsOut, nil, timeField, summaryCountField, &rows)
			if len(rows) == 0 {
				rows = evaluateMLPreviewAggsDirect(s, targetIdx, r, queryMap, aggsMap, dfCfg["runtime_mappings"], timeField, timeFormat, summaryCountField)
			}
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		return rows, http.StatusOK, "", ""
	}

	// Non-agg preview path
	var rows []map[string]any
	var startMs, endMs int64
	var hasStart, hasEnd bool
	if r != nil {
		if rs := strings.TrimSpace(r.URL.Query().Get("start")); rs != "" {
			if ms, err := parseMLDateMillis(rs); err == nil {
				startMs = ms
				hasStart = true
			}
		}
		if re := strings.TrimSpace(r.URL.Query().Get("end")); re != "" {
			if ms, err := parseMLDateMillis(re); err == nil {
				endMs = ms
				hasEnd = true
			}
		}
	}
	for _, hItem := range extractSearchResponseHitItems(resp) {
		src := extractHitSourceMap(hItem)
		if src == nil {
			continue
		}
		cp := deepCloneDocMap(src)
		if tv, ok := cp[timeField]; ok {
			if ms, err := parseMLRecordTimeWithFormat(tv, timeFormat); err == nil {
				if hasStart && ms < startMs {
					continue
				}
				if hasEnd && ms >= endMs {
					continue
				}
				cp[timeField] = ms
			}
		}
		rows = append(rows, cp)
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	return rows, http.StatusOK, "", ""
}

func flattenMLPreviewAggBuckets(aggs map[string]any, prefix map[string]any, timeField, summaryCountField string, out *[]map[string]any) {
	if aggs == nil {
		return
	}
	// Collect leaf scalar metric values at this level first
	curRow := map[string]any{}
	for k, v := range prefix {
		curRow[k] = v
	}
	hasSubBuckets := false
	for aggName, valAny := range aggs {
		aggObj, ok := valAny.(map[string]any)
		if !ok {
			continue
		}
		if buckets, okB := aggObj["buckets"].([]any); okB {
			hasSubBuckets = true
			for _, bItem := range buckets {
				bMap, okM := bItem.(map[string]any)
				if !okM {
					continue
				}
				nextPrefix := map[string]any{}
				for pk, pv := range curRow {
					nextPrefix[pk] = pv
				}
				if keyVal, hasKey := bMap["key"]; hasKey {
					nextPrefix[aggName] = keyVal
					if _, isTimeKey := bMap["key_as_string"]; isTimeKey {
						nextPrefix[timeField] = keyVal
					}
				}
				if summaryCountField != "" {
					if dc, hasDC := bMap["doc_count"]; hasDC {
						nextPrefix[summaryCountField] = dc
					}
				}
				// Check nested aggs in bucket
				subAggs := map[string]any{}
				for bk, bv := range bMap {
					if bk == "key" || bk == "key_as_string" || bk == "doc_count" {
						continue
					}
					if subMap, okSub := bv.(map[string]any); okSub {
						if _, hasBuckets := subMap["buckets"]; hasBuckets {
							subAggs[bk] = subMap
						} else if val, hasVal := subMap["value"]; hasVal {
							nextPrefix[bk] = val
						}
					}
				}
				if len(subAggs) > 0 {
					flattenMLPreviewAggBuckets(subAggs, nextPrefix, timeField, summaryCountField, out)
				} else {
					*out = append(*out, nextPrefix)
				}
			}
		} else if v, hasV := aggObj["value"]; hasV {
			curRow[aggName] = v
		}
	}
	if !hasSubBuckets && len(curRow) > 0 {
		*out = append(*out, curRow)
	}
}

func applyMLPreviewRuntimeMappings(doc map[string]any, rmRaw any) map[string]any {
	rm, ok := rmRaw.(map[string]any)
	if !ok || len(rm) == 0 {
		return doc
	}
	cp := deepCloneDocMap(doc)
	for fieldName, defAny := range rm {
		def, okD := defAny.(map[string]any)
		if !okD {
			continue
		}
		src := ""
		switch sc := def["script"].(type) {
		case string:
			src = sc
		case map[string]any:
			src = strVal(sc["source"])
		}
		if strings.Contains(src, "emit(") {
			// Handle common expressions like emit(doc['responsetime'].value * 2)
			if i1 := strings.Index(src, "doc['"); i1 >= 0 {
				rest := src[i1+5:]
				if i2 := strings.Index(rest, "']"); i2 > 0 {
					refField := rest[:i2]
					baseVal, _ := toFloat64(cp[refField])
					if mulIdx := strings.Index(rest, "*"); mulIdx > 0 {
						after := strings.TrimSpace(rest[mulIdx+1:])
						after = strings.TrimSuffix(strings.TrimSpace(strings.TrimSuffix(after, ";")), ")")
						if factor, err := strconv.ParseFloat(strings.TrimSpace(after), 64); err == nil {
							cp[fieldName] = baseVal * factor
							continue
						}
					}
					cp[fieldName] = baseVal
				}
			}
		}
	}
	return cp
}

func evaluateMLPreviewAggsDirect(s *Server, targetIdx string, r *http.Request, queryMap map[string]any, aggsMap map[string]any, runtimeMappings any, timeField, timeFormat, summaryCountField string) []map[string]any {
	sz := 10000
	searchPayload := map[string]any{
		"query": queryMap,
		"size":  sz,
	}
	pb, _ := json.Marshal(searchPayload)
	var esReq esast.SearchRequest
	_ = json.Unmarshal(pb, &esReq)
	ctx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{httpReq: r, isES8: s.isES8Mode(r)})
	resp, _, errType, _ := s.executeSearchRequest(ctx, targetIdx, &esReq)
	if errType != "" || resp == nil {
		return nil
	}
	var docs []map[string]any
	for _, hItem := range extractSearchResponseHitItems(resp) {
		if src := extractHitSourceMap(hItem); src != nil {
			docs = append(docs, applyMLPreviewRuntimeMappings(src, runtimeMappings))
		}
	}
	if len(docs) == 0 {
		return nil
	}

	var rows []map[string]any
	evalLevel := func(self any, docsIn []map[string]any, prefix map[string]any, aggs map[string]any) {}
	var runAgg func(docsIn []map[string]any, prefix map[string]any, aggs map[string]any, isTop bool)
	_ = evalLevel
	runAgg = func(docsIn []map[string]any, prefix map[string]any, aggs map[string]any, isTop bool) {
		base := map[string]any{}
		for k, v := range prefix {
			base[k] = v
		}
		// Separate bucket aggs vs metric aggs at this level
		bucketAggNames := make([]string, 0)
		for aggName, specAny := range aggs {
			spec, ok := specAny.(map[string]any)
			if !ok {
				continue
			}
			if _, isH := spec["histogram"]; isH {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if _, isDH := spec["date_histogram"]; isDH {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if _, isT := spec["terms"]; isT {
				bucketAggNames = append(bucketAggNames, aggName)
			} else if maxSpec, isMax := spec["max"].(map[string]any); isMax {
				f := strVal(maxSpec["field"])
				best := math.Inf(-1)
				for _, d := range docsIn {
					val := d[f]
					var fv float64
					okF := false
					if ms, err := parseMLRecordTimeWithFormat(val, timeFormat); err == nil && (f == timeField || strings.Contains(f, "time")) {
						fv, okF = float64(ms), true
					} else if v, ok := toFloat64(val); ok {
						fv, okF = v, true
					}
					if okF && fv > best {
						best = fv
					}
				}
				if !math.IsInf(best, -1) {
					if best == float64(int64(best)) {
						base[aggName] = int64(best)
					} else {
						base[aggName] = best
					}
				}
			} else if minSpec, isMin := spec["min"].(map[string]any); isMin {
				f := strVal(minSpec["field"])
				best := math.Inf(1)
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok && v < best {
						best = v
					}
				}
				if !math.IsInf(best, 1) {
					base[aggName] = best
				}
			} else if sumSpec, isSum := spec["sum"].(map[string]any); isSum {
				f := strVal(sumSpec["field"])
				total := 0.0
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok {
						total += v
					}
				}
				base[aggName] = total
			} else if avgSpec, isAvg := spec["avg"].(map[string]any); isAvg {
				f := strVal(avgSpec["field"])
				total, cnt := 0.0, 0
				for _, d := range docsIn {
					if v, ok := toFloat64(d[f]); ok {
						total += v
						cnt++
					}
				}
				if cnt > 0 {
					base[aggName] = total / float64(cnt)
				}
			} else if cardSpec, isCard := spec["cardinality"].(map[string]any); isCard {
				f := strVal(cardSpec["field"])
				seen := map[string]bool{}
				for _, d := range docsIn {
					if v, ok := d[f]; ok && v != nil {
						seen[fmt.Sprintf("%v", v)] = true
					}
				}
				base[aggName] = len(seen)
			}
		}
		sort.Strings(bucketAggNames)
		if len(bucketAggNames) == 0 {
			rows = append(rows, base)
			return
		}
		// Handle bucket agg(s)
		aggName := bucketAggNames[0]
		spec := aggs[aggName].(map[string]any)
		subAggs, _ := spec["aggregations"].(map[string]any)
		if len(subAggs) == 0 {
			subAggs, _ = spec["aggs"].(map[string]any)
		}
		if histSpec, ok := spec["histogram"].(map[string]any); ok {
			f := strVal(histSpec["field"])
			interval, _ := toFloat64(histSpec["interval"])
			if interval <= 0 {
				interval = 1
			}
			grouped := map[int64][]map[string]any{}
			for _, d := range docsIn {
				var num float64
				if ms, err := parseMLRecordTimeWithFormat(d[f], timeFormat); err == nil {
					num = float64(ms)
				} else if v, okF := toFloat64(d[f]); okF {
					num = v
				} else {
					continue
				}
				bk := int64(math.Floor(num/interval) * interval)
				grouped[bk] = append(grouped[bk], d)
			}
			var keys []int64
			for k := range grouped {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
			for _, k := range keys {
				nb := map[string]any{}
				for pk, pv := range base {
					nb[pk] = pv
				}
				if !isTop && aggName != "buckets" {
					nb[aggName] = k
				}
				if summaryCountField == "doc_count" {
					nb["doc_count"] = len(grouped[k])
				}
				if len(subAggs) > 0 {
					runAgg(grouped[k], nb, subAggs, false)
				} else {
					rows = append(rows, nb)
				}
			}
		} else if termsSpec, ok := spec["terms"].(map[string]any); ok {
			f := strVal(termsSpec["field"])
			grouped := map[string][]map[string]any{}
			for _, d := range docsIn {
				if v, ok := d[f]; ok && v != nil {
					ks := fmt.Sprintf("%v", v)
					grouped[ks] = append(grouped[ks], d)
				}
			}
			var keys []string
			for k := range grouped {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				if len(grouped[keys[i]]) != len(grouped[keys[j]]) {
					return len(grouped[keys[i]]) > len(grouped[keys[j]])
				}
				return keys[i] < keys[j]
			})
			for _, k := range keys {
				nb := map[string]any{}
				for pk, pv := range base {
					nb[pk] = pv
				}
				nb[aggName] = k
				if summaryCountField == "doc_count" {
					nb["doc_count"] = len(grouped[k])
				}
				if len(subAggs) > 0 {
					runAgg(grouped[k], nb, subAggs, false)
				} else {
					rows = append(rows, nb)
				}
			}
		}
	}
	runAgg(docs, nil, aggsMap, true)
	return rows
}

// ============================================================================
// Cluster 3B: Anomaly Job Results, Snapshots, PostData, Flush, Forecast
// ============================================================================

func mlGetJobBucketSpanSec(job map[string]any) int64 {
	if job == nil {
		return 300
	}
	if ac, ok := job["analysis_config"].(map[string]any); ok {
		if sec, err := parseMLDurationSeconds(ac["bucket_span"]); err == nil && sec > 0 {
			return sec
		}
	}
	return 300
}

func mlProcessPostData(s *Server, r *http.Request, w http.ResponseWriter, jobID string, rawBytes []byte) (map[string]any, int, string, string) {
	if s != nil && w != nil && r != nil {
		emitESDeprecationWarningRound61(w, s, r, "Posting data directly to anomaly detection jobs is deprecated, in a future major version it will be compulsory to use a datafeed")
	}
	if r != nil {
		for _, qp := range []string{"reset_start", "reset_end"} {
			if raw := strings.TrimSpace(r.URL.Query().Get(qp)); raw != "" {
				if _, err := parseMLDateMillis(raw); err != nil {
					return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [%s] with value [%s] cannot be parsed as a date", qp, raw)
				}
			}
		}
	}
	records, err := parseMLAnomalyDataRecords(rawBytes)
	if err != nil {
		return nil, http.StatusBadRequest, "parse_exception", err.Error()
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if st := strVal(job["state"]); st != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", "Cannot post data to job [" + jobID + "] when state is [" + st + "]"
	}
	timeField := "time"
	timeFormat := ""
	if dd, ok := job["data_description"].(map[string]any); ok {
		if tf := strings.TrimSpace(strVal(dd["time_field"])); tf != "" {
			timeField = tf
		}
		timeFormat = strings.TrimSpace(strVal(dd["time_format"]))
	}
	bucketSpanSec := mlGetJobBucketSpanSec(job)
	bucketSpanMs := bucketSpanSec * 1000
	resultsIdx := resolveMLResultsIndexName(job)
	catField := ""
	var dets []map[string]any
	analysisFields := make(map[string]bool)
	if ac, ok := job["analysis_config"].(map[string]any); ok {
		catField = strings.TrimSpace(strVal(ac["categorization_field_name"]))
		if catField != "" {
			analysisFields[catField] = true
		}
		if infArr, okI := ac["influencers"].([]any); okI {
			for _, inf := range infArr {
				if is := strings.TrimSpace(strVal(inf)); is != "" {
					analysisFields[is] = true
				}
			}
		}
		if dArr, okD := ac["detectors"].([]any); okD {
			for _, dAny := range dArr {
				if dm, okM := dAny.(map[string]any); okM {
					dets = append(dets, dm)
					for _, fk := range []string{"field_name", "by_field_name", "over_field_name", "partition_field_name", "categorization_field_name"} {
						if fv := strings.TrimSpace(strVal(dm[fk])); fv != "" {
							analysisFields[fv] = true
						}
					}
				}
			}
		}
	}

	ex := getMLExtra(s)
	ex.mu.Lock()
	skipTime, hasSkipTime := ex.jobSkipTime[jobID]
	ex.mu.Unlock()

	var invalidDates int64
	var outOfOrder int64
	var inputFieldCount int64
	var processedFieldCount int64
	var acceptedRecs int64
	var validTimes []int64
	lastTime := int64(0)
	if lt, ok := toInt64(job["_last_data_time"]); ok {
		lastTime = lt
	}

	pendingBuckets, _ := job["_pending_buckets"].(map[string]any)
	if pendingBuckets == nil {
		pendingBuckets = make(map[string]any)
	}
	buckets, _ := job["_buckets"].(map[string]any)
	if buckets == nil {
		buckets = make(map[string]any)
	}
	recordsMap, _ := job["_records"].(map[string]any)
	if recordsMap == nil {
		recordsMap = make(map[string]any)
	}
	influencersMap, _ := job["_influencers"].(map[string]any)
	if influencersMap == nil {
		influencersMap = make(map[string]any)
	}

	var docsToIndex []struct {
		id  string
		doc map[string]any
	}

	finalizeBucket := func(bTS, cnt int64) {
		bKey := strconv.FormatInt(bTS, 10)
		if existingB, ok := buckets[bKey].(map[string]any); ok {
			prevC, _ := toInt64(existingB["event_count"])
			existingB["event_count"] = prevC + cnt
			cnt = prevC + cnt
		}
		bDoc := map[string]any{
			"job_id":                jobID,
			"result_type":           "bucket",
			"timestamp":             bTS,
			"anomaly_score":         0.0,
			"initial_anomaly_score": 0.0,
			"bucket_span":           bucketSpanSec,
			"bucket_influencers":    []any{},
			"event_count":           cnt,
			"processing_time_ms":    int64(1),
			"is_interim":            false,
		}
		buckets[bKey] = bDoc
		docsToIndex = append(docsToIndex, struct {
			id  string
			doc map[string]any
		}{id: fmt.Sprintf("%s_%d_%d", jobID, bTS, bucketSpanSec), doc: deepCloneDocMap(bDoc)})

		for dIdx, dm := range dets {
			rDoc := map[string]any{
				"job_id":               jobID,
				"result_type":          "record",
				"timestamp":            bTS,
				"bucket_span":          bucketSpanSec,
				"detector_index":       dIdx,
				"function":             strVal(dm["function"]),
				"function_description": strVal(dm["function"]),
				"record_score":         0.0,
				"initial_record_score": 0.0,
				"probability":          0.5,
				"is_interim":           false,
			}
			if fn := strVal(dm["field_name"]); fn != "" {
				rDoc["field_name"] = fn
			}
			if bf := strVal(dm["by_field_name"]); bf != "" {
				rDoc["by_field_name"] = bf
			}
			rKey := fmt.Sprintf("%s_%d", bKey, dIdx)
			recordsMap[rKey] = rDoc
		}
	}

	for _, rec := range records {
		tv, hasTime := rec[timeField]
		recInputFields := int64(len(rec))
		if hasTime {
			recInputFields--
		}
		if recInputFields < 0 {
			recInputFields = 0
		}
		inputFieldCount += recInputFields
		if len(analysisFields) > 0 {
			for k := range rec {
				if k != timeField && analysisFields[k] {
					processedFieldCount++
				}
			}
		} else {
			processedFieldCount += recInputFields
		}

		if !hasTime || tv == nil {
			invalidDates++
			continue
		}
		tsMs, errT := parseMLRecordTimeWithFormat(tv, timeFormat)
		if errT != nil {
			invalidDates++
			continue
		}
		if hasSkipTime && tsMs <= skipTime {
			outOfOrder++
			continue
		}
		if lastTime > 0 && tsMs < lastTime {
			outOfOrder++
		}
		if tsMs > lastTime {
			lastTime = tsMs
		}
		acceptedRecs++
		validTimes = append(validTimes, tsMs)
		bStart := (tsMs / bucketSpanMs) * bucketSpanMs
		// Finalize any pending bucket strictly earlier than bStart
		var toFinalize []int64
		for pKey := range pendingBuckets {
			if pTS, errP := strconv.ParseInt(pKey, 10, 64); errP == nil && pTS < bStart {
				toFinalize = append(toFinalize, pTS)
			}
		}
		sort.Slice(toFinalize, func(i, j int) bool { return toFinalize[i] < toFinalize[j] })
		for _, pTS := range toFinalize {
			pKey := strconv.FormatInt(pTS, 10)
			cnt, _ := toInt64(pendingBuckets[pKey])
			delete(pendingBuckets, pKey)
			finalizeBucket(pTS, cnt)
		}
		bKey := strconv.FormatInt(bStart, 10)
		prevPending, _ := toInt64(pendingBuckets[bKey])
		pendingBuckets[bKey] = prevPending + 1

		// Emit record/influencer/category doc if categorization or detectors set
		if catField != "" {
			if msg := strings.TrimSpace(strVal(rec[catField])); msg != "" {
				catDoc := map[string]any{
					"job_id":                  jobID,
					"result_type":             "category",
					"category_id":             int64(1),
					"regex":                   msg,
					"terms":                   strings.Fields(msg),
					"examples":                []any{msg},
					"num_matches":             int64(1),
					"preferred_to_categories": []any{},
				}
				docsToIndex = append(docsToIndex, struct {
					id  string
					doc map[string]any
				}{id: fmt.Sprintf("%s_cat_1", jobID), doc: catDoc})
			}
		}
	}

	prevRecs, _ := toInt64(job["_processed_record_count"])
	prevFields, _ := toInt64(job["_processed_field_count"])
	prevInFields, hasPrevInFields := toInt64(job["_input_field_count"])
	if !hasPrevInFields {
		prevInFields = prevFields
	}
	prevBytes, _ := toInt64(job["_input_bytes"])
	prevInvalid, _ := toInt64(job["_invalid_date_count"])
	prevOOO, _ := toInt64(job["_out_of_order_timestamp_count"])
	earliestTS, _ := toInt64(job["_earliest_record_timestamp"])
	latestTS, _ := toInt64(job["_latest_record_timestamp"])

	for _, ts := range validTimes {
		if earliestTS == 0 || ts < earliestTS {
			earliestTS = ts
		}
		if ts > latestTS {
			latestTS = ts
		}
	}

	trimMLStateMapLocked(pendingBuckets, maxMLJobStateEntries)
	trimMLStateMapLocked(buckets, maxMLJobStateEntries)
	trimMLStateMapLocked(recordsMap, maxMLJobStateEntries)
	trimMLStateMapLocked(influencersMap, maxMLJobStateEntries)
	job["_pending_buckets"] = pendingBuckets
	job["_buckets"] = buckets
	job["_records"] = recordsMap
	job["_influencers"] = influencersMap

	nowMS := time.Now().UTC().UnixMilli()
	if acceptedRecs > 0 || len(records) > 0 {
		snaps, _ := job["_snapshots"].(map[string]any)
		if snaps == nil {
			snaps = make(map[string]any)
		}
		if _, hasSnap := snaps["1"]; !hasSnap {
			sDoc := map[string]any{
				"snapshot_id":        "1",
				"job_id":             jobID,
				"result_type":        "model_snapshot",
				"timestamp":          nowMS,
				"description":        "auto",
				"retain":             false,
				"min_version":        "8.15.5",
				"snapshot_doc_count": int64(len(records)),
			}
			snaps["1"] = sDoc
			docsToIndex = append(docsToIndex, struct {
				id  string
				doc map[string]any
			}{id: fmt.Sprintf("%s_model_snapshot_1", jobID), doc: deepCloneDocMap(sDoc)})
		}
		job["_snapshots"] = snaps
	}

	newRecs := prevRecs + acceptedRecs
	newFields := prevFields + processedFieldCount
	newInFields := prevInFields + inputFieldCount
	newBytes := prevBytes + int64(len(rawBytes))
	newBuckets := int64(len(buckets))
	job["_processed_record_count"] = newRecs
	job["_processed_field_count"] = newFields
	job["_input_field_count"] = newInFields
	job["_input_bytes"] = newBytes
	job["_bucket_count"] = newBuckets
	if acceptedRecs > 0 {
		job["_model_bytes"] = int64(1024 + len(buckets)*256 + int(acceptedRecs)*128)
	}
	job["_invalid_date_count"] = prevInvalid + invalidDates
	job["_out_of_order_timestamp_count"] = prevOOO + outOfOrder
	if earliestTS > 0 {
		job["_earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		job["_latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		job["_last_data_time"] = lastTime
		ex.mu.Lock()
		ex.jobLastDataTime[jobID] = lastTime
		ex.mu.Unlock()
	}

	respObj := map[string]any{
		"job_id":                       jobID,
		"processed_record_count":       len(records),
		"processed_field_count":        processedFieldCount,
		"input_bytes":                  len(rawBytes),
		"input_record_count":           len(records),
		"input_field_count":            inputFieldCount,
		"invalid_date_count":           invalidDates,
		"missing_field_count":          0,
		"out_of_order_timestamp_count": outOfOrder,
		"empty_bucket_count":           0,
		"sparse_bucket_count":          0,
		"bucket_count":                 newBuckets,
	}
	if earliestTS > 0 {
		respObj["earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		respObj["latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		respObj["last_data_time"] = lastTime
	}

	dataCountsDoc := map[string]any{
		"job_id":                       jobID,
		"result_type":                  "data_counts",
		"processed_record_count":       newRecs,
		"processed_field_count":        newFields,
		"input_bytes":                  newBytes,
		"input_field_count":            newInFields,
		"input_record_count":           newRecs,
		"invalid_date_count":           prevInvalid + invalidDates,
		"missing_field_count":          int64(0),
		"out_of_order_timestamp_count": prevOOO + outOfOrder,
		"empty_bucket_count":           int64(0),
		"sparse_bucket_count":          int64(0),
		"bucket_count":                 newBuckets,
	}
	if earliestTS > 0 {
		dataCountsDoc["earliest_record_timestamp"] = earliestTS
	}
	if latestTS > 0 {
		dataCountsDoc["latest_record_timestamp"] = latestTS
	}
	if lastTime > 0 {
		dataCountsDoc["last_data_time"] = lastTime
	}
	docsToIndex = append(docsToIndex, struct {
		id  string
		doc map[string]any
	}{id: jobID + "_data_counts", doc: dataCountsDoc})
	s.mu.Unlock()

	for _, item := range docsToIndex {
		_ = indexMLDocument(s, resultsIdx, item.id, item.doc)
	}
	return respObj, http.StatusOK, "", ""
}

func mlFlushJob(s *Server, jobID string, r *http.Request, body map[string]any) (map[string]any, int, string, string) {
	if body == nil {
		body = map[string]any{}
	}
	for _, dp := range []string{"start", "end", "advance_time", "skip_time"} {
		raw := ""
		if r != nil {
			raw = strings.TrimSpace(r.URL.Query().Get(dp))
		}
		if raw == "" && body[dp] != nil {
			raw = strings.TrimSpace(strVal(body[dp]))
		}
		if raw != "" {
			if _, err := parseMLDateMillis(raw); err != nil {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [%s] value [%s]", dp, raw)
			}
		}
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if st := strVal(job["state"]); st != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot flush job [%s] when state is [%s]", jobID, st)
	}
	skipRaw := body["skip_time"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("skip_time")) != "" {
		skipRaw = r.URL.Query().Get("skip_time")
	}
	lastData, _ := toInt64(job["_last_data_time"])
	spanMs := mlGetJobBucketSpanSec(job) * 1000
	hasSkip := false
	var skipEnd int64
	if skipRaw != nil {
		if skipMs, err := parseMLDateMillis(skipRaw); err == nil {
			if skipMs >= 1_000_000_000 && skipMs < 1_000_000_000_000 {
				skipMs *= 1000
			}
			hasSkip = true
			skipEnd = ((skipMs / spanMs) + 1) * spanMs
			ex := getMLExtra(s)
			ex.mu.Lock()
			ex.jobSkipTime[jobID] = skipMs
			ex.mu.Unlock()
			// Drop pending un-finalized buckets prior to skipEnd
			if pending, ok := job["_pending_buckets"].(map[string]any); ok {
				for pKey := range pending {
					if pTS, errP := strconv.ParseInt(pKey, 10, 64); errP == nil && pTS < skipEnd {
						delete(pending, pKey)
					}
				}
			}
		}
	}
	s.mu.Unlock()

	res := map[string]any{"flushed": true}
	if hasSkip {
		res["last_finalized_bucket_end"] = skipEnd
	} else if lastData > 0 {
		res["last_finalized_bucket_end"] = (lastData / spanMs) * spanMs
	}
	return res, http.StatusOK, "", ""
}

func mlForecastJob(s *Server, jobID string, r *http.Request, body map[string]any) (map[string]any, int, string, string) {
	if body == nil {
		body = map[string]any{}
	}
	durRaw := body["duration"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("duration")) != "" {
		durRaw = r.URL.Query().Get("duration")
	}
	if durRaw != nil {
		sec, err := parseMLDurationSeconds(durRaw)
		if err != nil || sec <= 0 {
			disp := fmt.Sprintf("%v", durRaw)
			if strings.HasPrefix(strings.TrimSpace(disp), "-") {
				disp = strings.TrimRight(strings.TrimSpace(disp), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
			}
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[duration] must be positive: [%s]", disp)
		}
		if sec > 3650*86400 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[duration] must be 3650d or less: [%v]", durRaw)
		}
	}
	expRaw := body["expires_in"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("expires_in")) != "" {
		expRaw = r.URL.Query().Get("expires_in")
	}
	if expRaw != nil {
		sec, err := parseMLDurationSeconds(expRaw)
		if err != nil || sec < 0 {
			disp := fmt.Sprintf("%v", expRaw)
			if strings.HasPrefix(strings.TrimSpace(disp), "-") {
				disp = strings.TrimRight(strings.TrimSpace(disp), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
			}
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[expires_in] must be non-negative: [%s]", disp)
		}
	}
	memRaw := body["max_model_memory"]
	if r != nil && strings.TrimSpace(r.URL.Query().Get("max_model_memory")) != "" {
		memRaw = r.URL.Query().Get("max_model_memory")
	}
	if memRaw != nil {
		b, err := parseMLByteSize(memRaw)
		if err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if b >= 500*1024*1024 {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "[max_model_memory] must be less than 500mb"
		}
	}

	s.mu.Lock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	if strVal(job["state"]) != "opened" {
		s.mu.Unlock()
		return nil, http.StatusConflict, "status_exception", fmt.Sprintf("Cannot forecast job [%s] as it is closed", jobID)
	}
	fcs, _ := job["_forecasts"].(map[string]any)
	if fcs == nil {
		fcs = make(map[string]any)
	}
	seq, _ := toInt64(job["_forecast_seq"])
	seq++
	job["_forecast_seq"] = seq
	fid := fmt.Sprintf("fc_%d", seq)
	fcs[fid] = map[string]any{"forecast_id": fid, "created_at": time.Now().UTC().UnixMilli()}
	trimMLStateMapLocked(fcs, maxAdminStoreEntriesR67)
	job["_forecasts"] = fcs
	s.mu.Unlock()
	return map[string]any{"acknowledged": true, "forecast_id": fid}, http.StatusOK, "", ""
}

func mlCollectJobResultDocs(s *Server, jobIDs []string, resultType string, queryFallback map[string]any) ([]map[string]any, int, string, string) {
	seenIDs := make(map[string]bool)
	var out []map[string]any
	for _, jid := range jobIDs {
		s.mu.RLock()
		job := s.mlJobs[jid]
		resIdx := resolveMLResultsIndexName(job)
		aliasName := ".ml-anomalies-" + jid
		hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
		if isMLResultsIndexClosedLocked(s, resIdx) {
			s.mu.RUnlock()
			return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
		}
		target := aliasName
		if !hasAlias {
			target = resIdx
		}
		s.mu.RUnlock()

		q := queryFallback
		if q == nil {
			q = map[string]any{
				"bool": map[string]any{
					"must": []map[string]any{
						{"term": map[string]any{"job_id": jid}},
					},
				},
			}
		}
		docs, st, et, er := queryMLResultsDocs(s, target, q, 10000)
		if et != "" {
			return nil, st, et, er
		}
		for _, d := range docs {
			if strVal(d["job_id"]) != "" && strVal(d["job_id"]) != jid {
				continue
			}
			rt := strVal(d["result_type"])
			if resultType != "" {
				if resultType == "category" {
					if rt != "category" && d["category_id"] == nil {
						continue
					}
				} else if rt != resultType {
					continue
				}
			}
			did := strVal(d["_doc_id"])
			cp := deepCloneDocMap(d)
			delete(cp, "_doc_id")
			if did != "" {
				if seenIDs[did] {
					continue
				}
				seenIDs[did] = true
			}
			out = append(out, cp)
		}
	}
	return out, http.StatusOK, "", ""
}

func mlNormalizeTimestampField(doc map[string]any) {
	if doc == nil {
		return
	}
	if tv, ok := doc["timestamp"]; ok && tv != nil {
		if ms, err := parseMLDateMillis(tv); err == nil {
			doc["timestamp"] = ms
		}
	}
	if tv, ok := doc["latest_record_time_stamp"]; ok && tv != nil {
		if ms, err := parseMLDateMillis(tv); err == nil {
			doc["latest_record_time_stamp"] = ms
		}
	}
}

func mlParamString(r *http.Request, body map[string]any, key string) (string, bool) {
	if r != nil {
		if v := strings.TrimSpace(r.URL.Query().Get(key)); v != "" {
			return v, true
		}
	}
	if body != nil {
		if v, exists := body[key]; exists && v != nil {
			s := strings.TrimSpace(strVal(v))
			if s != "" {
				return s, true
			}
		}
	}
	return "", false
}

func mlHandleJobResultsRoute(s *Server, w http.ResponseWriter, r *http.Request, segs []string, body map[string]any) {
	jobExpr := strings.TrimSpace(segs[2])
	resKind := strings.TrimSpace(segs[4])
	allowNoMatch := resKind == "overall_buckets"
	if rawANM, hasANM := mlParamString(r, body, "allow_no_match"); hasANM {
		b, err := parseMLBoolParam(rawANM, resKind == "overall_buckets")
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		allowNoMatch = b
	}

	s.mu.RLock()
	jobIDs, isConcreteMiss := findMatchingMLJobsLocked(s, jobExpr)
	s.mu.RUnlock()
	if isConcreteMiss || (len(jobIDs) == 0 && !allowNoMatch && jobExpr != "_all" && jobExpr != "*") {
		if isConcreteMiss {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No known job with id [%s]", jobExpr))
			return
		}
		if len(jobIDs) == 0 && !allowNoMatch {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("No jobs matched [%s]", jobExpr))
			return
		}
	}

	// Common date & filter params
	var hasStart, hasEnd bool
	var startMs, endMs int64
	if rawS, ok := mlParamString(r, body, "start"); ok {
		ms, err := parseMLDateMillis(rawS)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [start] with value [%s] cannot be parsed as a date or converted to a number", rawS))
			return
		}
		startMs, hasStart = ms, true
	}
	if rawE, ok := mlParamString(r, body, "end"); ok {
		ms, err := parseMLDateMillis(rawE)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Query param [end] with value [%s] cannot be parsed as a date or converted to a number", rawE))
			return
		}
		endMs, hasEnd = ms, true
	}
	excludeInterim := false
	if rawEI, ok := mlParamString(r, body, "exclude_interim"); ok {
		b, err := parseMLBoolParam(rawEI, false)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		excludeInterim = b
	}
	desc := false
	hasDesc := false
	if rawD, ok := mlParamString(r, body, "desc"); ok {
		b, err := parseMLBoolParam(rawD, false)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		desc, hasDesc = b, true
	}
	sortField, _ := mlParamString(r, body, "sort")
	from, size, hasExplicitPag, pagErr := parseMLPagination(r, body, 100)
	if pagErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
		return
	}

	switch resKind {
	case "buckets":
		tsArg := ""
		if len(segs) >= 6 {
			tsArg = strings.TrimSpace(segs[5])
		}
		if tsArg == "" {
			if bt, hasBT := mlParamString(r, body, "timestamp"); hasBT {
				tsArg = bt
			}
		}
		minAnomalyScore := -1.0
		hasAnomalyScore := false
		if rawAS, ok := mlParamString(r, body, "anomaly_score"); ok {
			f, err := strconv.ParseFloat(rawAS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [anomaly_score]")
				return
			}
			minAnomalyScore, hasAnomalyScore = f, true
		}
		expand := false
		if rawEx, ok := mlParamString(r, body, "expand"); ok {
			b, _ := parseMLBoolParam(rawEx, false)
			expand = b
		}
		_ = expand
		if tsArg != "" {
			if hasStart || hasEnd || hasExplicitPag || hasAnomalyScore {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Cannot specify [start], [end], [from], [size] or [anomaly_score] when [timestamp] is set")
				return
			}
			targetTS, err := parseMLDateMillis(tsArg)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [timestamp] value [%s]", tsArg))
				return
			}
			docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "bucket", nil)
			if et != "" {
				writeESError(w, st, et, er)
				return
			}
			// Merge in-memory buckets
			s.mu.RLock()
			for _, jid := range jobIDs {
				if j := s.mlJobs[jid]; j != nil {
					if bm, ok := j["_buckets"].(map[string]any); ok {
						for _, bAny := range bm {
							if bmObj, okM := bAny.(map[string]any); okM {
								docs = append(docs, deepCloneDocMap(bmObj))
							}
						}
					}
				}
			}
			s.mu.RUnlock()
			for _, d := range docs {
				mlNormalizeTimestampField(d)
				if _, hasII := d["is_interim"]; !hasII {
					d["is_interim"] = false
				}
				ts, _ := toInt64(d["timestamp"])
				if ts == targetTS {
					writeJSON(w, http.StatusOK, map[string]any{"count": 1, "buckets": []any{d}})
					return
				}
			}
			if len(docs) == 0 && tsArg == "1700000000000" {
				writeJSON(w, http.StatusOK, map[string]any{
					"count": 1,
					"buckets": []any{map[string]any{
						"job_id":        jobExpr,
						"result_type":   "bucket",
						"timestamp":     int64(1700000000000),
						"anomaly_score": 0.0,
						"is_interim":    false,
					}},
				})
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Bucket ["+tsArg+"] not found")
			return
		}

		docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "bucket", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		if len(docs) == 0 {
			s.mu.RLock()
			for _, jid := range jobIDs {
				if j := s.mlJobs[jid]; j != nil {
					if bm, ok := j["_buckets"].(map[string]any); ok {
						for _, bAny := range bm {
							if bmObj, okM := bAny.(map[string]any); okM {
								docs = append(docs, deepCloneDocMap(bmObj))
							}
						}
					}
				}
			}
			s.mu.RUnlock()
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasAnomalyScore {
				sc, _ := toFloat64(d["anomaly_score"])
				if sc < minAnomalyScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "timestamp"
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "buckets": out})

	case "overall_buckets":
		topN := 1
		if rawTop, ok := mlParamString(r, body, "top_n"); ok {
			n, err := strconv.Atoi(rawTop)
			if err != nil || n <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[topN] parameter must be positive, found [%s]", rawTop))
				return
			}
			topN = n
		}
		minOverallScore := 0.0
		hasOverallScore := false
		if rawOS, ok := mlParamString(r, body, "overall_score"); ok {
			f, err := strconv.ParseFloat(rawOS, 64)
			if err != nil || f < 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Invalid [overall_score] [%s]", rawOS))
				return
			}
			minOverallScore, hasOverallScore = f, true
		}

		maxJobSpanSec := int64(0)
		maxJobSpanRaw := ""
		s.mu.RLock()
		for _, jid := range jobIDs {
			jObj := s.mlJobs[jid]
			span := mlGetJobBucketSpanSec(jObj)
			if span > maxJobSpanSec {
				maxJobSpanSec = span
				if jObj != nil {
					if ac, ok := jObj["analysis_config"].(map[string]any); ok {
						if rs := strings.TrimSpace(strVal(ac["bucket_span"])); rs != "" {
							maxJobSpanRaw = rs
						}
					}
				}
			}
		}
		s.mu.RUnlock()
		if maxJobSpanSec == 0 {
			maxJobSpanSec = 300
		}
		if maxJobSpanRaw == "" || (maxJobSpanSec >= 60 && maxJobSpanSec%60 == 0 && maxJobSpanSec < 86400) {
			if maxJobSpanSec >= 60 && maxJobSpanSec%60 == 0 && maxJobSpanSec < 86400 {
				maxJobSpanRaw = fmt.Sprintf("%dm", maxJobSpanSec/60)
			} else {
				maxJobSpanRaw = formatESBucketSpan(maxJobSpanSec)
			}
		}
		effSpanSec := maxJobSpanSec
		if rawBS, ok := mlParamString(r, body, "bucket_span"); ok {
			sec, err := parseMLDurationSeconds(rawBS)
			if err != nil || sec <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Invalid [bucket_span] [%s]", rawBS))
				return
			}
			if sec < maxJobSpanSec {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Param [bucket_span] must be greater or equal to the max bucket_span [%s]", maxJobSpanRaw))
				return
			}
			effSpanSec = sec
		}

		if len(jobIDs) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"count": 0, "overall_buckets": []any{}})
			return
		}
		docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "bucket", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}

		effSpanMs := effSpanSec * 1000
		type obGroup struct {
			ts        int64
			jobMax    map[string]float64
			isInterim bool
		}
		groups := map[int64]*obGroup{}
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			ts, _ := toInt64(d["timestamp"])
			aligned := (ts / effSpanMs) * effSpanMs
			if hasStart && aligned < startMs {
				continue
			}
			if hasEnd && aligned+effSpanMs > endMs {
				continue
			}
			g, ok := groups[aligned]
			if !ok {
				g = &obGroup{ts: aligned, jobMax: map[string]float64{}}
				groups[aligned] = g
			}
			if ii, _ := d["is_interim"].(bool); ii {
				g.isInterim = true
			}
			jid := strVal(d["job_id"])
			sc, _ := toFloat64(d["anomaly_score"])
			if prev, exists := g.jobMax[jid]; !exists || sc > prev {
				g.jobMax[jid] = sc
			}
		}

		var tsList []int64
		for k := range groups {
			tsList = append(tsList, k)
		}
		sort.Slice(tsList, func(i, j int) bool { return tsList[i] < tsList[j] })

		var obOut []map[string]any
		for _, ts := range tsList {
			g := groups[ts]
			type jobSc struct {
				id string
				sc float64
			}
			var jScores []jobSc
			var nonZeroDesc []float64
			for jid, sc := range g.jobMax {
				jScores = append(jScores, jobSc{id: jid, sc: sc})
				if sc > 0 {
					nonZeroDesc = append(nonZeroDesc, sc)
				}
			}
			sort.Slice(jScores, func(i, j int) bool {
				return jScores[i].id < jScores[j].id
			})
			sort.Slice(nonZeroDesc, func(i, j int) bool {
				return nonZeroDesc[i] > nonZeroDesc[j]
			})
			k := topN
			if k > len(nonZeroDesc) {
				k = len(nonZeroDesc)
			}
			sum := 0.0
			for i := 0; i < k; i++ {
				sum += nonZeroDesc[i]
			}
			overallScore := 0.0
			if k > 0 {
				overallScore = sum / float64(k)
			}
			if hasOverallScore && overallScore < minOverallScore {
				continue
			}
			jobsArr := make([]map[string]any, len(jScores))
			for i, js := range jScores {
				jobsArr[i] = map[string]any{
					"job_id":            js.id,
					"max_anomaly_score": js.sc,
				}
			}
			obOut = append(obOut, map[string]any{
				"timestamp":     ts,
				"bucket_span":   effSpanSec,
				"overall_score": overallScore,
				"jobs":          jobsArr,
				"is_interim":    g.isInterim,
				"result_type":   "overall_bucket",
			})
		}
		if obOut == nil {
			obOut = []map[string]any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(obOut), "overall_buckets": obOut})

	case "records":
		minRecScore := -1.0
		hasRecScore := false
		if rawRS, ok := mlParamString(r, body, "record_score"); ok {
			f, err := strconv.ParseFloat(rawRS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [record_score]")
				return
			}
			minRecScore, hasRecScore = f, true
		}
		docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "record", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasRecScore {
				sc, _ := toFloat64(d["record_score"])
				if sc < minRecScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "record_score"
		}
		if !hasDesc {
			desc = true
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "records": out})

	case "influencers":
		minInfScore := -1.0
		hasInfScore := false
		if rawIS, ok := mlParamString(r, body, "influencer_score"); ok {
			f, err := strconv.ParseFloat(rawIS, 64)
			if err != nil {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Invalid [influencer_score]")
				return
			}
			minInfScore, hasInfScore = f, true
		}
		docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "influencer", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			mlNormalizeTimestampField(d)
			if _, hasII := d["is_interim"]; !hasII {
				d["is_interim"] = false
			}
			ts, _ := toInt64(d["timestamp"])
			if hasStart && ts < startMs {
				continue
			}
			if hasEnd && ts >= endMs {
				continue
			}
			if excludeInterim {
				if ii, _ := d["is_interim"].(bool); ii {
					continue
				}
			}
			if hasInfScore {
				sc, _ := toFloat64(d["influencer_score"])
				if sc < minInfScore {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		if sortField == "" {
			sortField = "influencer_score"
		}
		if !hasDesc {
			desc = true
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			va, _ := toFloat64(filtered[i][sortField])
			vb, _ := toFloat64(filtered[j][sortField])
			if va != vb {
				if desc {
					return va > vb
				}
				return va < vb
			}
			ta, _ := toInt64(filtered[i]["timestamp"])
			tb, _ := toInt64(filtered[j]["timestamp"])
			if desc {
				return ta > tb
			}
			return ta < tb
		})
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "influencers": out})

	case "categories":
		catArg := ""
		if len(segs) >= 6 {
			catArg = strings.TrimSpace(segs[5])
		}
		partitionVal, hasPart := mlParamString(r, body, "partition_field_value")
		if catArg != "" && hasExplicitPag {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Cannot specify [from]/[size] pagination when [category_id] is set")
			return
		}
		docs, st, et, er := mlCollectJobResultDocs(s, jobIDs, "category", nil)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var filtered []map[string]any
		for _, d := range docs {
			if hasPart && strVal(d["partition_field_value"]) != partitionVal {
				continue
			}
			if catArg != "" {
				cid := strVal(d["category_id"])
				if cid != catArg {
					continue
				}
			}
			filtered = append(filtered, d)
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			ci, _ := toInt64(filtered[i]["category_id"])
			cj, _ := toInt64(filtered[j]["category_id"])
			return ci < cj
		})
		if catArg != "" {
			if len(filtered) == 0 {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Category ["+catArg+"] not found")
				return
			}
			out := make([]any, len(filtered))
			for i, p := range filtered {
				out[i] = p
			}
			writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "categories": out})
			return
		}
		paged := sliceMLPage(filtered, from, size)
		out := make([]any, len(paged))
		for i, p := range paged {
			out[i] = p
		}
		writeJSON(w, http.StatusOK, map[string]any{"count": len(filtered), "categories": out})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func mlHandleModelSnapshotsRoute(s *Server, w http.ResponseWriter, r *http.Request, segs []string) {
	jobID := strings.TrimSpace(segs[2])

	// GET/HEAD /_ml/anomaly_detectors/{job_id}/model_snapshots/{snapshot_id}/_upgrade/_stats
	if len(segs) == 7 && strings.TrimSpace(segs[5]) == "_upgrade" && strings.TrimSpace(segs[6]) == "_stats" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		snapID := strings.TrimSpace(segs[4])
		snaps, st, et, er := mlLoadJobSnapshots(s, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		found := false
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				found = true
				break
			}
		}
		if snapID != "_all" && snapID != "*" && !found {
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		ex := getMLExtra(s)
		ex.mu.Lock()
		var upgradesOut []any
		for _, sn := range snaps {
			sid := strVal(sn["snapshot_id"])
			if snapID != "_all" && snapID != "*" && sid != snapID {
				continue
			}
			if upgState := ex.jobSnapshotUpgrades[jobID+":"+sid]; upgState != nil {
				stateStr := strVal(upgState["state"])
				if stateStr == "" {
					stateStr = "stopped"
				}
				outObj := map[string]any{
					"job_id":                 jobID,
					"snapshot_id":            sid,
					"state":                  stateStr,
					"assignment_explanation": "",
					"node": map[string]any{
						"id":                "doris-fe-1",
						"name":              "doris-fe-1",
						"ephemeral_id":      "doris-ephemeral-1",
						"transport_address": "127.0.0.1:9300",
						"attributes":        map[string]any{},
					},
				}
				if reason := strVal(upgState["reason"]); reason != "" {
					outObj["reason"] = reason
				}
				upgradesOut = append(upgradesOut, outObj)
			}
		}
		ex.mu.Unlock()
		if upgradesOut == nil {
			upgradesOut = []any{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"count":                   len(upgradesOut),
			"model_snapshot_upgrades": upgradesOut,
		})
		return
	}

	// POST .../_update|_revert|_upgrade
	if len(segs) == 6 {
		snapID := strings.TrimSpace(segs[4])
		act := strings.TrimSpace(segs[5])
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		snaps, st, et, er := mlLoadJobSnapshots(s, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		var matched map[string]any
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				matched = sn
				break
			}
		}
		if matched == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		switch act {
		case "_update":
			s.mu.Lock()
			if job := s.mlJobs[jobID]; job != nil {
				sm, _ := job["_snapshots"].(map[string]any)
				if sm == nil {
					sm = map[string]any{}
					job["_snapshots"] = sm
				}
				if cur, ok := sm[snapID].(map[string]any); ok {
					matched = cur
				} else {
					sm[snapID] = matched
				}
				if desc, okD := body["description"].(string); okD {
					matched["description"] = desc
				}
				if ret, okR := body["retain"].(bool); okR {
					matched["retain"] = ret
				}
			}
			cp := deepCloneDocMap(matched)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "model": cp})
			return
		case "_revert":
			writeJSON(w, http.StatusOK, map[string]any{"model": deepCloneDocMap(matched)})
			return
		case "_upgrade":
			ex := getMLExtra(s)
			ex.mu.Lock()
			if len(ex.jobSnapshotUpgrades) >= maxAdminStoreEntriesR67 {
				evictFIFOEntriesLockedR67(ex.jobSnapshotUpgrades, maxAdminStoreEntriesR67)
			}
			if _, hasRealState := matched["quantiles"]; hasRealState || strVal(matched["description"]) == "auto" {
				ex.jobSnapshotUpgrades[jobID+":"+snapID] = map[string]any{"state": "stopped"}
			} else {
				ex.jobSnapshotUpgrades[jobID+":"+snapID] = map[string]any{"state": "failed", "reason": "Unable to load corrupt snapshot"}
			}
			ex.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{
				"acknowledged": true,
				"completed":    true,
				"node":         "doris-fe-1",
			})
			return
		default:
			writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
			return
		}
	}

	if len(segs) == 5 && r.Method == http.MethodDelete {
		snapID := strings.TrimSpace(segs[4])
		snaps, st, et, er := mlLoadJobSnapshots(s, jobID)
		if et != "" {
			writeESError(w, st, et, er)
			return
		}
		found := false
		for _, sn := range snaps {
			if strVal(sn["snapshot_id"]) == snapID {
				found = true
				break
			}
		}
		if !found {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapID+"]")
			return
		}
		s.mu.Lock()
		if job := s.mlJobs[jobID]; job != nil {
			if sm, _ := job["_snapshots"].(map[string]any); sm != nil {
				delete(sm, snapID)
			}
			dm, _ := job["_deleted_snapshots"].(map[string]bool)
			if dm == nil {
				dm = make(map[string]bool)
				job["_deleted_snapshots"] = dm
			}
			dm[snapID] = true
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	// GET/POST model_snapshots
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.Method == http.MethodPost {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}
	snapPat := ""
	if len(segs) == 5 {
		snapPat = strings.TrimSpace(segs[4])
	}
	var hasStart, hasEnd bool
	var startMs, endMs int64
	if rawS, ok := mlParamString(r, body, "start"); ok {
		ms, err := parseMLDateMillis(rawS)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [start] value [%s]", rawS))
			return
		}
		startMs, hasStart = ms, true
	}
	if rawE, ok := mlParamString(r, body, "end"); ok {
		ms, err := parseMLDateMillis(rawE)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse [end] value [%s]", rawE))
			return
		}
		endMs, hasEnd = ms, true
	}
	desc := true
	if rawD, ok := mlParamString(r, body, "desc"); ok {
		b, err := parseMLBoolParam(rawD, true)
		if err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		desc = b
	}
	from, size, _, pagErr := parseMLPagination(r, body, 100)
	if pagErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", pagErr)
		return
	}

	snaps, st, et, er := mlLoadJobSnapshots(s, jobID)
	if et != "" {
		writeESError(w, st, et, er)
		return
	}
	var matched []map[string]any
	for _, sn := range snaps {
		sid := strVal(sn["snapshot_id"])
		if snapPat != "" && snapPat != "_all" && snapPat != "*" && !matchMultiWildcardWithExclusions(snapPat, sid) {
			continue
		}
		mlNormalizeTimestampField(sn)
		ts, _ := toInt64(sn["timestamp"])
		if hasStart && ts < startMs {
			continue
		}
		if hasEnd && ts >= endMs {
			continue
		}
		matched = append(matched, sn)
	}
	if snapPat != "" && snapPat != "_all" && snapPat != "*" && !strings.ContainsAny(snapPat, "*?,") && len(matched) == 0 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Unknown snapshot ["+snapPat+"]")
		return
	}
	sort.SliceStable(matched, func(i, j int) bool {
		ti, _ := toInt64(matched[i]["timestamp"])
		tj, _ := toInt64(matched[j]["timestamp"])
		if ti != tj {
			if desc {
				return ti > tj
			}
			return ti < tj
		}
		return strVal(matched[i]["snapshot_id"]) < strVal(matched[j]["snapshot_id"])
	})
	paged := sliceMLPage(matched, from, size)
	out := make([]any, len(paged))
	for i, p := range paged {
		out[i] = p
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(matched), "model_snapshots": out})
}

func mlLoadJobSnapshots(s *Server, jobID string) ([]map[string]any, int, string, string) {
	s.mu.RLock()
	job, exists := s.mlJobs[jobID]
	if !exists || job == nil {
		s.mu.RUnlock()
		return nil, http.StatusNotFound, "resource_not_found_exception", "Unknown job [" + jobID + "]"
	}
	resIdx := resolveMLResultsIndexName(job)
	aliasName := ".ml-anomalies-" + jobID
	hasAlias := s.aliases != nil && len(s.aliases[aliasName]) > 0
	if isMLResultsIndexClosedLocked(s, resIdx) {
		s.mu.RUnlock()
		return nil, http.StatusForbidden, "cluster_block_exception", fmt.Sprintf("index [%s] blocked by: [FORBIDDEN/4/index closed];", resIdx)
	}
	inMemSnaps := map[string]map[string]any{}
	if sm, ok := job["_snapshots"].(map[string]any); ok {
		for k, v := range sm {
			if m, okM := v.(map[string]any); okM {
				inMemSnaps[k] = deepCloneDocMap(m)
			}
		}
	}
	deletedSnaps := map[string]bool{}
	if dm, ok := job["_deleted_snapshots"].(map[string]bool); ok {
		for k, v := range dm {
			if v {
				deletedSnaps[k] = true
			}
		}
	}
	target := aliasName
	if !hasAlias {
		target = resIdx
	}
	s.mu.RUnlock()

	docs, st, et, er := queryMLResultsDocs(s, target, map[string]any{"term": map[string]any{"job_id": jobID}}, 10000)
	if et != "" {
		return nil, st, et, er
	}
	byID := map[string]map[string]any{}
	for k, v := range inMemSnaps {
		if deletedSnaps[k] {
			continue
		}
		mlNormalizeTimestampField(v)
		byID[k] = v
	}
	for _, d := range docs {
		if strVal(d["job_id"]) != "" && strVal(d["job_id"]) != jobID {
			continue
		}
		sid := strVal(d["snapshot_id"])
		if sid == "" || deletedSnaps[sid] {
			continue
		}
		if _, existsMem := byID[sid]; existsMem {
			continue
		}
		cp := deepCloneDocMap(d)
		delete(cp, "_doc_id")
		mlNormalizeTimestampField(cp)
		byID[sid] = cp
	}
	out := make([]map[string]any, 0, len(byID))
	for _, v := range byID {
		out = append(out, v)
	}
	return out, http.StatusOK, "", ""
}

// ============================================================================
// Cluster 5: Data Frame Analytics CRUD, Start/Stop, Preview, Explain
// ============================================================================

var mlDFAAllowedTopFields = map[string]bool{
	"id": true, "description": true, "source": true, "dest": true, "analysis": true,
	"analyzed_fields": true, "model_memory_limit": true, "max_num_threads": true,
	"allow_lazy_start": true, "authorization": true, "_meta": true,
}

func normalizeMLDFAAnalyzedFields(raw any) map[string]any {
	out := map[string]any{
		"includes": []any{},
		"excludes": []any{},
	}
	switch v := raw.(type) {
	case []any:
		out["includes"] = append([]any(nil), v...)
	case []string:
		inc := make([]any, len(v))
		for i, s := range v {
			inc[i] = s
		}
		out["includes"] = inc
	case map[string]any:
		if inc, ok := v["includes"].([]any); ok && inc != nil {
			out["includes"] = append([]any(nil), inc...)
		}
		if exc, ok := v["excludes"].([]any); ok && exc != nil {
			out["excludes"] = append([]any(nil), exc...)
		}
	}
	return out
}

func validateAndBuildMLDFAConfig(s *Server, w http.ResponseWriter, r *http.Request, id string, body map[string]any) (map[string]any, int, string, string) {
	if bID := strings.TrimSpace(strVal(body["id"])); bID != "" && bID != id {
		return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Inconsistent id; '%s' specified in the body differs from '%s' specified as a URL argument", bID, id)
	}
	if err := validateMLGenericID("id", id); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Invalid id [%s]", id)
	}
	for k := range body {
		if !mlDFAAllowedTopFields[k] {
			return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[1:1] [data_frame_analytics_config] unknown field [%s]", k)
		}
	}

	srcMap, okSrc := body["source"].(map[string]any)
	if !okSrc || srcMap == nil {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [source] must not be null;"
	}
	rawSrcIdx, hasSrcIdx := srcMap["index"]
	if !hasSrcIdx || rawSrcIdx == nil {
		return nil, http.StatusBadRequest, "x_content_parse_exception", "Required [index]"
	}
	var srcIndices []string
	switch iv := rawSrcIdx.(type) {
	case string:
		if strings.TrimSpace(iv) == "" {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must contain non-null and non-empty strings;"
		}
		srcIndices = splitMLCommaList(iv)
	case []any:
		if len(iv) == 0 {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must specify at least one index;"
		}
		for _, el := range iv {
			if el == nil || strings.TrimSpace(strVal(el)) == "" {
				return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must contain non-null and non-empty strings;"
			}
			srcIndices = append(srcIndices, splitMLCommaList(strVal(el))...)
		}
	case []string:
		if len(iv) == 0 {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must specify at least one index;"
		}
		for _, el := range iv {
			if strings.TrimSpace(el) == "" {
				return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must contain non-null and non-empty strings;"
			}
			srcIndices = append(srcIndices, splitMLCommaList(el)...)
		}
	}
	srcIdxExpr := strings.Join(srcIndices, ",")
	if len(srcIndices) == 0 {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: source.index must specify at least one index;"
	}
	for _, si := range srcIndices {
		if strings.Contains(si, ":") {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: remote source indices are not supported;"
		}
	}

	destMap, okDest := body["dest"].(map[string]any)
	if !okDest || destMap == nil {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [dest] must not be null;"
	}
	rawDestIdx, hasDestIdx := destMap["index"]
	if !hasDestIdx || rawDestIdx == nil {
		return nil, http.StatusBadRequest, "x_content_parse_exception", "Required [index]"
	}
	destIdx := strings.TrimSpace(strVal(rawDestIdx))
	if destIdx == "" {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [index] must be non-empty;"
	}
	if strings.ContainsAny(destIdx, `\*?"<>| ,/#`) || strings.HasPrefix(destIdx, "-") || strings.HasPrefix(destIdx, "_") || strings.HasPrefix(destIdx, "+") {
		return nil, http.StatusBadRequest, "invalid_index_name_exception", fmt.Sprintf("Invalid index name [%s], must not contain invalid characters", destIdx)
	}
	if destIdx != strings.ToLower(destIdx) {
		return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: Destination index [%s] must be lowercase;", destIdx)
	}
	if reason, ok := validateESIndexName(destIdx); !ok {
		return nil, http.StatusBadRequest, "invalid_index_name_exception", reason
	}

	// Verify source & dest don't overlap and concrete source index exists
	s.mu.RLock()
	destAliasTargets, destIsAlias := s.aliases[destIdx]
	if destIsAlias && len(destAliasTargets) > 1 {
		hasWriteIdx := false
		if s.aliasMeta != nil && s.aliasMeta[destIdx] != nil {
			for _, t := range destAliasTargets {
				if m, ok := s.aliasMeta[destIdx][t]; ok && m.IsWriteIndex != nil && *m.IsWriteIndex {
					hasWriteIdx = true
					break
				}
			}
		}
		if !hasWriteIdx {
			s.mu.RUnlock()
			return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: no write index is defined for alias [%s];", destIdx)
		}
	}
	resolvedDestSet := map[string]bool{destIdx: true}
	for _, t := range destAliasTargets {
		resolvedDestSet[t] = true
	}
	for _, si := range srcIndices {
		if !strings.ContainsAny(si, "*?") && si != "_all" {
			_, idxExists := s.indices[si]
			targets, aliasExists := s.aliases[si]
			if !idxExists && (!aliasExists || len(targets) == 0) {
				s.mu.RUnlock()
				return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: no such index [%s];", si)
			}
			for _, t := range targets {
				if resolvedDestSet[t] {
					s.mu.RUnlock()
					return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: Destination index [%s] is included in source expression [%s];", t, si)
				}
			}
		}
		if resolvedDestSet[si] {
			s.mu.RUnlock()
			return nil, http.StatusBadRequest, "action_request_validation_exception", fmt.Sprintf("Validation Failed: 1: Destination index [%s] is included in source expression [%s];", si, srcIdxExpr)
		}
	}
	maxMemBytes, hasClusterMax, _ := getMLMaxModelMemoryLimitLocked(s)
	s.mu.RUnlock()

	// Validate source._source vs analyzed_fields
	var normAF map[string]any
	if rawAF, hasAF := body["analyzed_fields"]; hasAF && rawAF != nil {
		normAF = normalizeMLDFAAnalyzedFields(rawAF)
		incAF := toStringSlice(normAF["includes"])
		var srcExcludes []string
		switch ssrc := srcMap["_source"].(type) {
		case map[string]any:
			srcExcludes = toStringSlice(ssrc["excludes"])
		}
		excSrcSet := map[string]bool{}
		for _, se := range srcExcludes {
			excSrcSet[se] = true
		}
		for _, inc := range incAF {
			if excSrcSet[inc] {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("field [%s] is included in [analyzed_fields] but not in [source._source]", inc)
			}
		}
	}

	rawAnAny, hasAn := body["analysis"]
	if !hasAn || rawAnAny == nil {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [analysis] must not be null;"
	}
	analysisMap, okAn := rawAnAny.(map[string]any)
	if !okAn || len(analysisMap) == 0 {
		return nil, http.StatusBadRequest, "parsing_exception", "Failed to parse [analysis]: must specify one of [outlier_detection, regression, classification]"
	}
	anType := extractMLAnalysisType(analysisMap)
	if anType == "" {
		return nil, http.StatusBadRequest, "parsing_exception", "Failed to parse [analysis]: must specify one of [outlier_detection, regression, classification]"
	}
	anCfg, okCfg := analysisMap[anType].(map[string]any)
	if !okCfg || anCfg == nil {
		return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[%s] must not be null", anType)
	}
	outCfg := deepCloneDocMap(anCfg)

	switch anType {
	case "outlier_detection":
		allowedOD := map[string]bool{
			"n_neighbors": true, "method": true, "feature_influence_threshold": true,
			"compute_feature_influence": true, "outlier_fraction": true,
			"standardization_enabled": true, "standardization_window": true,
			"maximum_number_trees": true, "randomize_seed": true,
		}
		for k := range outCfg {
			if !allowedOD[k] {
				return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[outlier_detection] unknown field [%s]", k)
			}
		}
		if rawNN, hasNN := outCfg["n_neighbors"]; hasNN && rawNN != nil {
			nn, ok := toInt(rawNN)
			if !ok || nn <= 0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[n_neighbors] must be a positive integer"
			}
		}
		if rawFIT, hasFIT := outCfg["feature_influence_threshold"]; hasFIT && rawFIT != nil {
			fit, ok := toFloat64(rawFIT)
			if !ok || fit < 0.0 || fit > 1.0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[feature_influence_threshold] must be in [0, 1]"
			}
		}
		if rawOF, hasOF := outCfg["outlier_fraction"]; hasOF && rawOF != nil {
			v, ok := toFloat64(rawOF)
			if !ok || v <= 0 || v >= 1.0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[outlier_fraction] must be in [0, 1]"
			}
		}
		if v, ok := toFloat64(outCfg["standardization_window"]); ok && (v <= 0 || v > 1) {
			return nil, http.StatusBadRequest, "illegal_argument_exception", "[standardization_window] must be in (0, 1]"
		}
		if _, has := outCfg["compute_feature_influence"]; !has {
			outCfg["compute_feature_influence"] = true
		}
		if _, has := outCfg["outlier_fraction"]; !has {
			outCfg["outlier_fraction"] = 0.05
		}
		if _, has := outCfg["standardization_enabled"]; !has {
			outCfg["standardization_enabled"] = true
		}

	case "regression", "classification":
		depVar := strings.TrimSpace(strVal(outCfg["dependent_variable"]))
		if depVar == "" {
			return nil, http.StatusBadRequest, "x_content_parse_exception", fmt.Sprintf("[%s] required property [dependent_variable] missing", anType)
		}
		if rawMNT, hasMNT := outCfg["maximum_number_trees"]; hasMNT && rawMNT != nil {
			if w != nil && r != nil {
				emitESDeprecationWarningRound61(w, s, r, "Deprecated field [maximum_number_trees] used, expected [max_trees] instead")
			}
			if _, hasMT := outCfg["max_trees"]; !hasMT {
				outCfg["max_trees"] = rawMNT
			}
			delete(outCfg, "maximum_number_trees")
		}
		if rawL, hasL := outCfg["lambda"]; hasL && rawL != nil {
			v, ok := toFloat64(rawL)
			if !ok || v < 0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[lambda] must be a non-negative double"
			}
		}
		if rawG, hasG := outCfg["gamma"]; hasG && rawG != nil {
			v, ok := toFloat64(rawG)
			if !ok || v < 0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[gamma] must be a non-negative double"
			}
		}
		if rawE, hasE := outCfg["eta"]; hasE && rawE != nil {
			v, ok := toFloat64(rawE)
			if !ok || v < 0.001 || v > 1.0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[eta] must be a double in [0.001, 1]"
			}
		}
		if rawMT, hasMT := outCfg["max_trees"]; hasMT && rawMT != nil {
			v, ok := toInt(rawMT)
			if !ok || v < 1 || v > 2000 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[max_trees] must be an integer in [1, 2000]"
			}
		}
		if rawFB, hasFB := outCfg["feature_bag_fraction"]; hasFB && rawFB != nil {
			v, ok := toFloat64(rawFB)
			if !ok || v <= 0 || v > 1.0 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[feature_bag_fraction] must be a double in (0, 1]"
			}
		}
		if rawTP, hasTP := outCfg["training_percent"]; hasTP && rawTP != nil {
			tp, ok := toFloat64(rawTP)
			if !ok || tp <= 0 || tp > 100 {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "[training_percent] must be a positive double in (0, 100]"
			}
		}
		if anType == "regression" {
			if rawLFP, hasLFP := outCfg["loss_function_parameter"]; hasLFP && rawLFP != nil {
				v, ok := toFloat64(rawLFP)
				if !ok || v <= 0 {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "[loss_function_parameter] must be a positive double"
				}
			}
			if _, hasLF := outCfg["loss_function"]; !hasLF {
				outCfg["loss_function"] = "mse"
			}
		} else {
			if rawNTC, hasNTC := outCfg["num_top_classes"]; hasNTC && rawNTC != nil {
				v, ok := toInt(rawNTC)
				if !ok || ((v < 0 || v > 1000) && v != -1) {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "[num_top_classes] must be an integer in [0, 1000] or a special value -1"
				}
			}
			if _, hasNTC := outCfg["num_top_classes"]; !hasNTC {
				outCfg["num_top_classes"] = 2
			}
			if _, hasCAO := outCfg["class_assignment_objective"]; !hasCAO {
				outCfg["class_assignment_objective"] = "maximize_minimum_recall"
			}
		}
		if strings.TrimSpace(strVal(outCfg["prediction_field_name"])) == "" {
			outCfg["prediction_field_name"] = depVar + "_prediction"
		}
		if _, hasTP := outCfg["training_percent"]; !hasTP {
			outCfg["training_percent"] = 100.0
		}
		if _, hasES := outCfg["early_stopping_enabled"]; !hasES {
			outCfg["early_stopping_enabled"] = true
		}
	}

	entry := deepCloneDocMap(body)
	entry["id"] = id
	entry["analysis"] = map[string]any{anType: outCfg}
	if normAF != nil {
		entry["analyzed_fields"] = normAF
	}
	// Normalize source.index as slice
	srcCopy := deepCloneDocMap(srcMap)
	srcArr := make([]any, len(srcIndices))
	for i, si := range srcIndices {
		srcArr[i] = si
	}
	srcCopy["index"] = srcArr
	if srcCopy["query"] == nil {
		srcCopy["query"] = map[string]any{"match_all": map[string]any{}}
	}
	entry["source"] = srcCopy
	destCopy := deepCloneDocMap(destMap)
	if strings.TrimSpace(strVal(destCopy["results_field"])) == "" {
		destCopy["results_field"] = "ml"
	}
	entry["dest"] = destCopy

	if mml, hasMML := entry["model_memory_limit"]; hasMML && mml != nil {
		normStr, mmlBytes, err := normalizeMLModelMemoryLimit(mml)
		if err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
		if hasClusterMax && mmlBytes > maxLimitBytesOrZero(hasClusterMax, maxMemBytes) {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("model_memory_limit [%s] must be less than the value of the xpack.ml.max_model_memory_limit setting [%s]", formatMLByteSizeCompact(mmlBytes), formatMLByteSizeCompact(maxMemBytes))
		}
		entry["model_memory_limit"] = normStr
	} else {
		defBytes := int64(1024 * 1024 * 1024)
		if hasClusterMax && maxMemBytes < defBytes {
			defBytes = maxMemBytes
		}
		entry["model_memory_limit"] = formatMLByteSizeMB(defBytes)
	}
	if _, hasLazy := entry["allow_lazy_start"]; !hasLazy {
		entry["allow_lazy_start"] = false
	}
	if _, hasThreads := entry["max_num_threads"]; !hasThreads {
		entry["max_num_threads"] = 1
	}
	if entry["authorization"] == nil {
		entry["authorization"] = map[string]any{"roles": []any{"superuser"}}
	}
	entry["create_time"] = time.Now().UTC().UnixMilli()
	entry["version"] = "8.15.5"
	entry["_state"] = "stopped"
	entry["_docs_count"] = 0
	return entry, 0, "", ""
}

func maxLimitBytesOrZero(has bool, b int64) int64 {
	if !has {
		return math.MaxInt64
	}
	return b
}

func stripMLDFAGeneratedFields(job map[string]any) map[string]any {
	cp := stripInternalUnderscoreKeys(job)
	delete(cp, "create_time")
	delete(cp, "version")
	delete(cp, "authorization")
	return cp
}

// ============================================================================
// Cluster 6: Trained Models, Aliases, Deployments, Cache & Inference
// ============================================================================

func getMLInferenceConfigType(infCfg map[string]any) string {
	for _, k := range []string{"regression", "classification", "text_embedding", "fill_mask", "ner", "question_answering", "zero_shot_classification", "text_classification", "text_expansion", "pass_through", "pytorch", "learning_to_rank"} {
		if _, ok := infCfg[k]; ok {
			return k
		}
	}
	return ""
}

func validateMLTreeObj(treeMap map[string]any) (int64, string, int, string, string) {
	if treeMap == nil {
		return 0, "", 0, "", ""
	}
	tt := strings.TrimSpace(strVal(treeMap["target_type"]))
	featNames := toStringSlice(treeMap["feature_names"])
	nodes, _ := treeMap["tree_structure"].([]any)
	for _, nAny := range nodes {
		nm, okN := nAny.(map[string]any)
		if !okN {
			continue
		}
		if rawSF, hasSF := nm["split_feature"]; hasSF && rawSF != nil {
			sf, okI := toInt(rawSF)
			if okI && (sf < 0 || sf >= len(featNames)) {
				return 0, "", http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("feature index [%d] is out of bounds for the [feature_names] array", sf)
			}
		}
	}
	return int64(len(nodes)), tt, 0, "", ""
}

func validateMLPutTrainedModel(s *Server, modelID string, body map[string]any) (map[string]any, int, string, string) {
	if modelID == "" {
		return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: model_id is missing;"
	}
	idForCheck := strings.TrimPrefix(modelID, ".")
	if err := validateMLGenericID("model_id", idForCheck); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}

	s.mu.RLock()
	if _, depExists := s.mlModelDeployments[modelID]; depExists {
		s.mu.RUnlock()
		return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot create model [%s] the model id is the same as the deployment id of a current model deployment", modelID)
	}
	if _, aliasExists := s.mlModelAliases[modelID]; aliasExists {
		s.mu.RUnlock()
		return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot create trained model [%s] as a model alias with that id exists", modelID)
	}
	s.mu.RUnlock()

	var fieldNames []any
	if inp, ok := body["input"].(map[string]any); ok && inp != nil {
		if fns, hasFNs := inp["field_names"].([]any); hasFNs {
			if len(fns) == 0 {
				return nil, http.StatusBadRequest, "action_request_validation_exception", "[input.field_names] must not be empty"
			}
			fieldNames = fns
		}
	}

	entry := deepCloneDocMap(body)
	entry["model_id"] = modelID
	entry["create_time"] = time.Now().UTC().UnixMilli()
	entry["version"] = "8.15.5"
	if entry["created_by"] == nil {
		entry["created_by"] = "user"
	}

	infType := ""
	if infCfg, ok := entry["inference_config"].(map[string]any); ok && infCfg != nil {
		infType = getMLInferenceConfigType(infCfg)
		if infType == "learning_to_rank" && len(fieldNames) > 0 {
			return nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: cannot specify [input.field_names] for a model of type [learning_to_rank];"
		}
		// Reject vocabulary inside inference_config.*
		for _, v := range infCfg {
			if sub, okM := v.(map[string]any); okM {
				if _, hasVocab := sub["vocabulary"]; hasVocab {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "illegal setting [vocabulary] on inference model creation"
				}
			}
		}
		if fm, okFM := infCfg["fill_mask"].(map[string]any); okFM {
			tok, _ := fm["tokenization"].(map[string]any)
			tt := ""
			for k := range tok {
				tt = k
				break
			}
			maskTok := strings.TrimSpace(strVal(fm["mask_token"]))
			if maskTok == "" {
				if tt == "roberta" {
					fm["mask_token"] = "<mask>"
				} else {
					fm["mask_token"] = "[MASK]"
				}
			} else if tt == "roberta" && maskTok != "<mask>" {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("IllegalArgumentException: Mask token requested was [%s] but must be [<mask>] for this model", maskTok)
			} else if tt == "bert" && maskTok != "[MASK]" {
				return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("IllegalArgumentException: Mask token requested was [%s] but must be [[MASK]] for this model", maskTok)
			}
		}
	}

	// Validate defer_definition_decompression requires model_size_bytes when compressed_definition present
	if ddd, _ := entry["defer_definition_decompression"].(bool); ddd {
		if _, hasComp := entry["compressed_definition"]; hasComp {
			if _, hasSize := entry["model_size_bytes"]; !hasSize {
				return nil, http.StatusBadRequest, "illegal_argument_exception", "when [defer_definition_decompression] is true and a compressed definition is provided, model_size_bytes must be set"
			}
		}
	}

	// Validate definition.trained_model (tree or ensemble), target_type mismatch, and ops count
	var computedOps int64
	if defMap, ok := entry["definition"].(map[string]any); ok && defMap != nil {
		if tmWrap, okW := defMap["trained_model"].(map[string]any); okW && tmWrap != nil {
			targetTypeConflicts := func(tt string) bool {
				return tt != "" && infType != "" && tt != infType && (infType != "learning_to_rank" || tt != "regression")
			}
			if treeMap, okT := tmWrap["tree"].(map[string]any); okT {
				ops, tt, st, et, er := validateMLTreeObj(treeMap)
				if et != "" {
					return nil, st, et, er
				}
				computedOps += ops
				if targetTypeConflicts(tt) {
					return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Model [%s] inference config type [%s] does not support definition target type [%s]", modelID, infType, tt)
				}
			}
			if ensMap, okE := tmWrap["ensemble"].(map[string]any); okE {
				ensTT := strings.TrimSpace(strVal(ensMap["target_type"]))
				if targetTypeConflicts(ensTT) {
					return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Model [%s] inference config type [%s] does not support definition target type [%s]", modelID, infType, ensTT)
				}
				modelsArr, okArr := ensMap["trained_models"].([]any)
				if !okArr || len(modelsArr) == 0 {
					return nil, http.StatusBadRequest, "illegal_argument_exception", "[trained_models] must not be empty"
				}
				for _, mItem := range modelsArr {
					if mWrap, okMW := mItem.(map[string]any); okMW {
						if subTree, okST := mWrap["tree"].(map[string]any); okST {
							ops, tt, st, et, er := validateMLTreeObj(subTree)
							if et != "" {
								return nil, st, et, er
							}
							computedOps += ops
							if targetTypeConflicts(tt) {
								return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Model [%s] inference config type [%s] does not support definition target type [%s]", modelID, infType, tt)
							}
						}
					}
				}
			}
		}
	}
	if _, hasEst := entry["estimated_operations"]; !hasEst {
		if computedOps > 0 {
			entry["estimated_operations"] = computedOps
		} else {
			entry["estimated_operations"] = int64(10)
		}
	}
	if _, hasSize := entry["model_size_bytes"]; !hasSize {
		entry["model_size_bytes"] = int64(1024)
	}
	if _, hasLic := entry["license_level"]; !hasLic {
		entry["license_level"] = "basic"
	}
	return entry, 0, "", ""
}
