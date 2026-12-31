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

package transpiler

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func formatMissingScalar(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return "0"
		}
		if val == math.Trunc(val) {
			if val >= -9223372036854775808.0 && val < 9223372036854775808.0 {
				return strconv.FormatInt(int64(val), 10)
			}
			if val >= 9223372036854775808.0 && val < 18446744073709551616.0 {
				return strconv.FormatUint(uint64(val), 10)
			}
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		return val.String()
	default:
		return fmt.Sprintf("%v", val)
	}
}

func (t *Transpiler) resolveDateHistogramMissingMs(esType string, missing any) (int64, bool) {
	norm := func(ms int64) int64 {
		if nv, ok := normalizeDateNanosValue(esType, ms).(int64); ok {
			return nv
		}
		return ms
	}
	switch v := missing.(type) {
	case int:
		return norm(int64(v)), true
	case int64:
		return norm(v), true
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return norm(int64(v)), true
		}
	case json.Number:
		if i, err := v.Int64(); err == nil {
			return norm(i), true
		}
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return norm(int64(f)), true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			return norm(i), true
		}
		if ms, ok := schema.ParseESDateBoundToEpochMillis(v, time.Now().UTC(), false); ok {
			return norm(ms), true
		}
	}
	return 0, false
}

func resolveHistogramMissingFloat(missing any) (float64, bool) {
	switch v := missing.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) {
			return v, true
		}
	case json.Number:
		if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
		if ms, ok := schema.ParseESDateBoundToEpochMillis(v, time.Now().UTC(), false); ok {
			return float64(ms), true
		}
	}
	return 0, false
}

func parseCIDRBounds(s string) (int64, int64, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") || strings.Contains(s, ":") {
		return 0, 0, false
	}
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil || ipNet == nil {
		return 0, 0, false
	}
	ip4 := ipNet.IP.To4()
	if ip4 == nil || len(ipNet.Mask) != 4 {
		return 0, 0, false
	}
	maskNum := uint32(ipNet.Mask[0])<<24 | uint32(ipNet.Mask[1])<<16 | uint32(ipNet.Mask[2])<<8 | uint32(ipNet.Mask[3])
	startNum := (uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])) & maskNum
	endNum := startNum | ^maskNum
	return int64(startNum), int64(endNum), true
}

func parseIPv6CIDRHexBounds(s string) (string, string, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") || !strings.Contains(s, ":") {
		return "", "", false
	}
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil || ipNet == nil {
		return "", "", false
	}
	ip16 := ipNet.IP.To16()
	var mask16 [16]byte
	copy(mask16[:], ipNet.Mask)
	if len(ipNet.Mask) == 4 {
		for i := 0; i < 12; i++ {
			mask16[i] = 0xff
		}
		copy(mask16[12:], ipNet.Mask)
	}
	var start16, end16 [16]byte
	for i := 0; i < 16; i++ {
		start16[i] = ip16[i] & mask16[i]
		end16[i] = start16[i] | ^mask16[i]
	}
	return strings.ToUpper(hex.EncodeToString(start16[:])), strings.ToUpper(hex.EncodeToString(end16[:])), true
}

func sqlCanonicalIPHexExpr(colExpr string) string {
	v4Expr := fmt.Sprintf("IPV4_STRING_TO_NUM_OR_NULL(%s)", colExpr)
	return fmt.Sprintf("IF(%s IS NOT NULL, CONCAT('00000000000000000000FFFF', LPAD(HEX(%s), 8, '0')), HEX(IPV6_STRING_TO_NUM_OR_NULL(%s)))", v4Expr, v4Expr, colExpr)
}

func parseCanonicalIPCIDRHexBounds(s string) (string, string, bool) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		return "", "", false
	}
	if startNum, endNum, ok := parseCIDRBounds(s); ok {
		return fmt.Sprintf("00000000000000000000FFFF%08X", startNum&0xFFFFFFFF),
			fmt.Sprintf("00000000000000000000FFFF%08X", endNum&0xFFFFFFFF),
			true
	}
	return parseIPv6CIDRHexBounds(s)
}

func parseIPToUpperHex16(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	return schema.CanonicalIPToUpperHex16(s)
}

func parseDateNanosQueryScalar(v any, format string, tzOffsetMs int64, now time.Time, roundUp bool) (int64, bool) {
	if v == nil {
		return 0, false
	}
	adjustTZ := func(rawStr string, ns int64) int64 {
		if tzOffsetMs == 0 {
			return ns
		}
		lowerFmt := strings.ToLower(format)
		if strings.Contains(lowerFmt, "epoch") {
			return ns
		}
		datePart := strings.TrimSpace(rawStr)
		if idx := strings.Index(datePart, "||"); idx >= 0 {
			datePart = strings.TrimSpace(datePart[:idx])
		}
		if _, numErr := strconv.ParseFloat(datePart, 64); numErr != nil &&
			!strings.HasPrefix(datePart, "now") &&
			!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
			!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
			!strings.Contains(datePart[min(10, len(datePart)):], "-") {
			return ns - tzOffsetMs*1_000_000
		}
		return ns
	}
	switch tv := v.(type) {
	case string:
		ns, ok := schema.ParseESDateBoundWithFormatToEpochNanos(tv, format, now, roundUp)
		if !ok {
			return 0, false
		}
		return adjustTZ(tv, ns), true
	case int:
		return parseDateNanosNumericScalar(strconv.Itoa(tv), int64(tv), true, format, now, roundUp)
	case int64:
		return parseDateNanosNumericScalar(strconv.FormatInt(tv, 10), tv, true, format, now, roundUp)
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		if tv == math.Trunc(tv) && tv >= float64(math.MinInt64) && tv < 9223372036854775808.0 {
			iv := int64(tv)
			return parseDateNanosNumericScalar(strconv.FormatInt(iv, 10), iv, true, format, now, roundUp)
		}
		return parseDateNanosNumericScalar(strconv.FormatFloat(tv, 'f', -1, 64), 0, false, format, now, roundUp)
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return parseDateNanosNumericScalar(tv.String(), iv, true, format, now, roundUp)
		}
		return parseDateNanosNumericScalar(tv.String(), 0, false, format, now, roundUp)
	default:
		return 0, false
	}
}

func parseDateNanosNumericScalar(raw string, iv int64, isInt bool, format string, now time.Time, roundUp bool) (int64, bool) {
	if isInt && (iv > math.MaxInt64/1_000_000 || iv < math.MinInt64/1_000_000) {
		return iv, true
	}
	if ns, ok := schema.ParseESDateBoundWithFormatToEpochNanos(raw, format, now, roundUp); ok {
		return ns, true
	}
	if isInt {
		if strings.EqualFold(format, "epoch_second") {
			return iv * 1_000_000_000, true
		}
		if strings.EqualFold(format, "epoch_nanos") {
			return iv, true
		}
		if iv <= math.MaxInt64/1_000_000 && iv >= math.MinInt64/1_000_000 {
			return iv * 1_000_000, true
		}
		return iv, true
	}
	return 0, false
}

func (t *Transpiler) histogramArrayExpr(field string, b schema.FieldBinding, nctx *nestedCtx) string {
	effField := field
	if b.AliasTarget != "" {
		effField = b.AliasTarget
	}
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(effField, nctx.nestedPath+".")) {
		relPath := t.nestedRelativeJSONPath(field, false, nctx.nestedPath)
		return fmt.Sprintf("TRY_CAST(json_extract_string(%s, %s) AS ARRAY<STRING>)", nctx.elemVar, quoteStr(relPath+"."+QuoteDorisJSONPathSegment("_h")))
	}
	srcPath := b.SourceJSONPath
	if len(srcPath) == 0 && effField != "" {
		srcPath = strings.Split(effField, ".")
	}
	var pathBuilder strings.Builder
	for _, seg := range srcPath {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	return fmt.Sprintf("TRY_CAST(`_doc`%s['_h'] AS ARRAY<STRING>)", pathBuilder.String())
}

func topHitsNeedsRuntimeSort(sorts []esast.SortSpec) bool {
	if len(sorts) == 0 {
		return true
	}
	for _, s := range sorts {
		if s.Entry.Field == "_score" || s.Entry.Field == "_script" || s.Entry.Field == "_geo_distance" {
			return true
		}
	}
	return false
}

func (t *Transpiler) compileTopHitsOrderBy(sorts []esast.SortSpec) string {
	return t.compileTopHitsOrderByWithNested(sorts, nil)
}

func (t *Transpiler) compileTopHitsOrderByWithNested(sorts []esast.SortSpec, nctx *nestedCtx) string {
	var filtered []esast.SortSpec
	for _, s := range sorts {
		if s.Entry.Field == "" || s.Entry.Field == "_score" {
			continue
		}
		if s.Entry.Field == "_geo_distance" {
			if _, ok := t.compileGeoDistanceSortExpr(s); !ok {
				continue
			}
		}
		if s.Entry.Field == "_script" {
			if _, _, ok := t.compileScriptSortExpr(s); !ok {
				continue
			}
		}
		filtered = append(filtered, s)
	}
	if len(filtered) == 0 {
		return "`_id` ASC"
	}
	if nctx == nil || nctx.elemVar == "" {
		return t.compileOrderBy(filtered)
	}
	var parts []string
	for _, s := range filtered {
		dir := "ASC"
		if strings.EqualFold(s.Entry.Order, "desc") {
			dir = "DESC"
		}
		if s.Entry.Field == "_id" || s.Entry.Field == "_doc" {
			parts = append(parts, "`_id` "+dir)
			continue
		}
		resolvedField, b := t.resolveFieldInNestedCtx(s.Entry.Field, true, nctx)
		if (b.Kind == schema.StorageNestedSubfield && b.NestedPath == nctx.nestedPath) || strings.HasPrefix(resolvedField, nctx.nestedPath+".") {
			if b.ESType == "histogram" || b.ESType == "rank_feature" || b.ESType == "rank_features" {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: Fielddata is not supported on field [%s] of type [%s]", s.Entry.Field, b.ESType)
				}
			}
			t.checkFieldDocValues(resolvedField, b)
			relPath := t.nestedRelativeJSONPath(resolvedField, true, nctx.nestedPath)
			rawExtract := fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))
			effDT := effectiveDorisScalarType(b)
			col := rawExtract
			if b.ESType == "ip" || strings.EqualFold(s.Entry.Type, "ip") {
				col = sqlCanonicalIPHexExpr(rawExtract)
			} else {
				switch effDT {
				case schema.DorisLargeInt, schema.DorisLargeIntArray:
					col = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", rawExtract)
				case schema.DorisBigInt, schema.DorisInt:
					col = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", rawExtract)
				case schema.DorisDouble:
					col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawExtract)
				case schema.DorisBoolean:
					col = fmt.Sprintf("TRY_CAST(%s AS BOOLEAN)", rawExtract)
				default:
					if strings.EqualFold(s.Entry.Type, "number") || strings.EqualFold(s.Entry.Type, "double") || strings.EqualFold(s.Entry.Type, "float") {
						col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawExtract)
					} else if strings.EqualFold(s.Entry.Type, "unsigned_long") {
						col = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", rawExtract)
					} else if strings.EqualFold(s.Entry.Type, "long") || strings.EqualFold(s.Entry.Type, "integer") {
						col = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", rawExtract)
					} else if b.EffectiveLowercase(true) {
						col = fmt.Sprintf("lower(%s)", rawExtract)
					}
				}
			}
			_, missingSQL := t.resolveSortMissing(s, b)
			if missingSQL != "" {
				col = fmt.Sprintf("COALESCE(%s, %s)", col, missingSQL)
			}
			orderPart := col + " " + dir
			if strings.EqualFold(s.Entry.Missing, "_first") {
				orderPart += " NULLS FIRST"
			} else if missingSQL == "" {
				orderPart += " NULLS LAST"
			}
			parts = append(parts, orderPart)
			continue
		}
		parts = append(parts, t.compileOrderBy([]esast.SortSpec{s}))
	}
	if len(parts) == 0 {
		return "`_id` ASC"
	}
	return strings.Join(parts, ", ")
}

func (t *Transpiler) resolveRangeAggMissingFloat(field string, rngSpec *esast.RangeAggSpec, now time.Time) (float64, bool) {
	if rngSpec == nil || rngSpec.Missing == nil {
		return 0, false
	}
	coerced := t.coerceRangeAggBoundWithNow(field, rngSpec, rngSpec.Missing, now)
	return resolveHistogramMissingFloat(coerced)
}

func (t *Transpiler) coerceRangeAggBoundWithNow(field string, rngSpec *esast.RangeAggSpec, v any, now time.Time) any {
	b := t.Schema.ResolveField(field)
	var fmtSpec string
	if rngSpec != nil {
		fmtSpec = rngSpec.Format
	}
	if fmtSpec == "" {
		fmtSpec = b.Format
	}
	isEpochSecond := strings.EqualFold(fmtSpec, "epoch_second")
	var tzOffsetMs int64
	if rngSpec != nil {
		tzOffsetMs = esast.ParseTimeZoneOffsetMs(strings.TrimSpace(rngSpec.TimeZone))
	}
	if strVal, ok := v.(string); ok {
		trimmed := strings.TrimSpace(strVal)
		if isEpochSecond {
			if rawSec, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(rawSec) && !math.IsInf(rawSec, 0) {
				return int64(rawSec * 1000)
			}
		}
		if ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, fmtSpec, now); ok {
			datePart := trimmed
			if idx := strings.Index(datePart, "||"); idx >= 0 {
				datePart = strings.TrimSpace(datePart[:idx])
			}
			if _, intErr := strconv.ParseInt(datePart, 10, 64); intErr != nil &&
				tzOffsetMs != 0 && !strings.HasPrefix(datePart, "now") &&
				!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
				!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
				!strings.Contains(datePart[min(10, len(datePart)):], "-") {
				ms -= tzOffsetMs
			}
			return normalizeDateNanosValue(b.ESType, ms)
		}
		if b.ESType == "date_nanos" {
			if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
				return normalizeDateNanosValue(b.ESType, iv)
			}
		}
	}
	if isEpochSecond {
		switch nv := v.(type) {
		case int:
			return int64(nv) * 1000
		case int64:
			return nv * 1000
		case float64:
			return int64(nv * 1000)
		case json.Number:
			if i, err := nv.Int64(); err == nil {
				return i * 1000
			} else if f, err := nv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return int64(f * 1000)
			}
		}
	}
	return normalizeDateNanosValue(b.ESType, v)
}

func normalizeDateNanosValue(esType string, v any) any {
	if esType != "date_nanos" || v == nil {
		return v
	}
	switch nv := v.(type) {
	case int:
		if int64(nv) > 1_000_000_000_000_000 || int64(nv) < -1_000_000_000_000_000 {
			return int64(nv) / 1_000_000
		}
	case int64:
		if nv > 1_000_000_000_000_000 || nv < -1_000_000_000_000_000 {
			return nv / 1_000_000
		}
	case float64:
		if nv > 1e15 || nv < -1e15 {
			return int64(nv) / 1_000_000
		}
	case json.Number:
		if i, err := nv.Int64(); err == nil && (i > 1_000_000_000_000_000 || i < -1_000_000_000_000_000) {
			return i / 1_000_000
		}
		if f, err := nv.Float64(); err == nil && (f > 1e15 || f < -1e15) {
			return int64(f) / 1_000_000
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(nv), 10, 64); err == nil && (i > 1_000_000_000_000_000 || i < -1_000_000_000_000_000) {
			return i / 1_000_000
		}
	}
	return v
}

func (t *Transpiler) appendBucketScopedSubAggs(
	branches *[]string,
	subIdx *int,
	parentAggName string,
	parentBucketKey string,
	bucketWhere string,
	subAggs map[string]esast.AggSpec,
) {
	t.appendGroupedBucketSubAggs(branches, subIdx, parentAggName, quoteStr(parentBucketKey), "`base_matched`", bucketWhere, subAggs)
}

func normalizeScriptSourceAndParams(script any) (string, map[string]any, bool) {
	if script == nil {
		return "", nil, false
	}
	var scriptMap map[string]any
	switch sc := script.(type) {
	case string:
		scriptMap = map[string]any{"source": sc}
	case map[string]any:
		scriptMap = sc
	default:
		return "", nil, false
	}
	src, _ := scriptMap["source"].(string)
	if src == "" {
		src, _ = scriptMap["inline"].(string)
	}
	s := strings.TrimSpace(src)
	for strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	for strings.HasSuffix(s, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	}
	if strings.HasPrefix(s, "return") && (len(s) == 6 || s[6] == ' ' || s[6] == '\t' || s[6] == '(') {
		s = strings.TrimSpace(s[6:])
	}
	for strings.HasSuffix(s, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	}
	for hasMatchingThresholdParens(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", nil, false
	}
	params, _ := scriptMap["params"].(map[string]any)
	return s, params, true
}

func extractSimpleDocFieldFromScript(script any) (string, bool) {
	s, _, ok := normalizeScriptSourceAndParams(script)
	if !ok {
		return "", false
	}
	s = stripLeadingScriptCast(s)
	for hasMatchingThresholdParens(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if field, tail, ok := parseDocFieldAccess(s); ok && (tail == "" || tail == ".value") {
		return field, true
	}
	if strings.Contains(s, ".size()") || strings.Contains(s, ".length") {
		return "", false
	}
	var uniqueField string
	for i := 0; i < len(s); i++ {
		if strings.HasPrefix(s[i:], "doc[") {
			rest := s[i:]
			for _, quote := range []string{"'", `"`} {
				prefix := "doc[" + quote
				suffix := quote + "]"
				if strings.HasPrefix(rest, prefix) {
					afterPrefix := rest[len(prefix):]
					if end := strings.Index(afterPrefix, suffix); end > 0 {
						f := afterPrefix[:end]
						if uniqueField == "" {
							uniqueField = f
						} else if uniqueField != f {
							return "", false
						}
						i += len(prefix) + end + len(suffix) - 1
						break
					}
				}
			}
		}
	}
	if uniqueField != "" {
		return uniqueField, true
	}
	return "", false
}

func (t *Transpiler) sqlStringScalarColumnRef(field string, preferKeyword bool, nctx *nestedCtx) string {
	field, b := t.resolveFieldInNestedCtx(field, preferKeyword, nctx)
	effField := field
	if b.AliasTarget != "" {
		effField = b.AliasTarget
	}
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(effField, nctx.nestedPath+".")) {
		return t.sqlColumnRef(field, preferKeyword, nctx)
	}
	if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrCol := b.EffectiveArrayColumn(preferKeyword)
		if arrCol != "" {
			return fmt.Sprintf("element_at(`%s`, 1)", arrCol)
		}
	}
	return t.sqlColumnRef(field, preferKeyword, nctx)
}

func (t *Transpiler) sameScriptFieldInCtx(field, defaultField string, nctx *nestedCtx) bool {
	if field == "" || defaultField == "" {
		return false
	}
	if field == defaultField {
		return true
	}
	if nctx != nil {
		f1, _ := t.resolveFieldInNestedCtx(field, true, nctx)
		f2, _ := t.resolveFieldInNestedCtx(defaultField, true, nctx)
		return f1 != "" && f1 == f2
	}
	return false
}

func (t *Transpiler) compilePolymorphicScriptExpr(script any, defaultField string, fieldOverrideExpr string, nctx *nestedCtx) (string, bool) {
	s, params, ok := normalizeScriptSourceAndParams(script)
	if !ok {
		return "", false
	}
	sClean := stripLeadingScriptCast(s)
	for hasMatchingThresholdParens(sClean) {
		sClean = strings.TrimSpace(sClean[1 : len(sClean)-1])
	}
	if (sClean == "_value" || sClean == "params._value") && defaultField != "" {
		if fieldOverrideExpr != "" {
			return fieldOverrideExpr, true
		}
		return t.sqlStringScalarColumnRef(defaultField, true, nctx), true
	}
	if field, tail, ok := parseDocFieldAccess(sClean); ok && (tail == "" || tail == ".value") {
		resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
		t.checkFieldDocValues(resolved, b)
		if fieldOverrideExpr != "" && t.sameScriptFieldInCtx(field, defaultField, nctx) {
			return fieldOverrideExpr, true
		}
		return t.sqlStringScalarColumnRef(field, true, nctx), true
	}
	if strExpr, isStr, ok := t.parseStringScriptExpr(sClean, params, defaultField, fieldOverrideExpr, nctx, 0); ok && isStr {
		return strExpr, true
	}
	return t.compileMetricScriptExprWithOverride(script, defaultField, fieldOverrideExpr, nctx)
}

func (t *Transpiler) parseStringScriptExpr(s string, params map[string]any, defaultField string, fieldOverrideExpr string, nctx *nestedCtx, depth int) (string, bool, bool) {
	if depth > 16 {
		return "", false, false
	}
	s = stripLeadingScriptCast(s)
	for hasMatchingThresholdParens(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", false, false
	}
	// Check top-level '+' concatenation outside quotes/parens/brackets
	parenDepth := 0
	var inQuote byte
	var plusParts []string
	lastSplit := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		switch ch {
		case '(', '[':
			parenDepth++
		case ')', ']':
			parenDepth--
		case '+':
			if parenDepth == 0 && i > lastSplit && i < len(s)-1 {
				plusParts = append(plusParts, strings.TrimSpace(s[lastSplit:i]))
				lastSplit = i + 1
			}
		}
	}
	if len(plusParts) > 0 {
		plusParts = append(plusParts, strings.TrimSpace(s[lastSplit:]))
		compiledParts := make([]string, 0, len(plusParts))
		hasStringOperand := false
		allOK := true
		for _, part := range plusParts {
			cp, isStr, ok := t.parseStringScriptExpr(part, params, defaultField, fieldOverrideExpr, nctx, depth+1)
			if !ok {
				allOK = false
				break
			}
			if isStr {
				hasStringOperand = true
			}
			compiledParts = append(compiledParts, fmt.Sprintf("CAST(%s AS STRING)", cp))
		}
		if allOK && hasStringOperand {
			return fmt.Sprintf("CONCAT(%s)", strings.Join(compiledParts, ", ")), true, true
		}
	}
	for _, mSpec := range []struct{ suffix, sqlFn string }{
		{".toLowerCase()", "LOWER"},
		{".toUpperCase()", "UPPER"},
		{".trim()", "TRIM"},
	} {
		if strings.HasSuffix(s, mSpec.suffix) {
			recv := strings.TrimSpace(s[:len(s)-len(mSpec.suffix)])
			inner, _, ok := t.parseStringScriptExpr(recv, params, defaultField, fieldOverrideExpr, nctx, depth+1)
			if ok {
				return fmt.Sprintf("%s(CAST(%s AS STRING))", mSpec.sqlFn, inner), true, true
			}
		}
	}
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		qChar := s[0]
		innerRaw := s[1 : len(s)-1]
		var unescaped strings.Builder
		valid := true
		for i := 0; i < len(innerRaw); i++ {
			if innerRaw[i] == '\\' {
				if i+1 >= len(innerRaw) {
					valid = false
					break
				}
				i++
				switch innerRaw[i] {
				case '\\', '\'', '"':
					unescaped.WriteByte(innerRaw[i])
				case 'n':
					unescaped.WriteByte('\n')
				case 'r':
					unescaped.WriteByte('\r')
				case 't':
					unescaped.WriteByte('\t')
				default:
					unescaped.WriteByte(innerRaw[i])
				}
				continue
			}
			if innerRaw[i] == qChar {
				valid = false
				break
			}
			unescaped.WriteByte(innerRaw[i])
		}
		if valid {
			return quoteStr(unescaped.String()), true, true
		}
	}
	if (s == "_value" || s == "params._value") && defaultField != "" {
		_, b := t.resolveFieldInNestedCtx(defaultField, true, nctx)
		effDT := effectiveDorisScalarType(b)
		isStr := effDT == schema.DorisString || effDT == schema.DorisVarchar || b.Kind == schema.StorageDynamicVariant
		if fieldOverrideExpr != "" {
			return fieldOverrideExpr, isStr, true
		}
		return t.sqlStringScalarColumnRef(defaultField, true, nctx), isStr, true
	}
	if field, tail, ok := parseDocFieldAccess(s); ok && (tail == "" || tail == ".value") {
		resolved, b := t.resolveFieldInNestedCtx(field, true, nctx)
		t.checkFieldDocValues(resolved, b)
		effDT := effectiveDorisScalarType(b)
		isStr := effDT == schema.DorisString || effDT == schema.DorisVarchar || b.Kind == schema.StorageDynamicVariant
		if fieldOverrideExpr != "" && t.sameScriptFieldInCtx(field, defaultField, nctx) {
			return fieldOverrideExpr, isStr, true
		}
		return t.sqlStringScalarColumnRef(field, true, nctx), isStr, true
	}
	if paramKey, ok := parseScriptParamKey(s); ok {
		if params != nil {
			if rawVal, exists := params[paramKey]; exists {
				if strVal, ok := rawVal.(string); ok {
					return quoteStr(strVal), true, true
				}
				if fv, ok := resolveHistogramMissingFloat(rawVal); ok {
					return strconv.FormatFloat(fv, 'f', -1, 64), false, true
				}
			}
		}
	}
	return "", false, false
}

func (t *Transpiler) compileMetricScriptExpr(script any, defaultField string, nctx *nestedCtx) (string, bool) {
	return t.compileMetricScriptExprWithOverride(script, defaultField, "", nctx)
}

func (t *Transpiler) compileMetricScriptExprWithOverride(script any, defaultField string, fieldOverrideExpr string, nctx *nestedCtx) (string, bool) {
	s, params, ok := normalizeScriptSourceAndParams(script)
	if !ok {
		return "", false
	}
	compiled, ok := t.parseMetricScriptExpr(s, params, defaultField, fieldOverrideExpr, nctx, 0)
	if !ok || compiled == "" {
		return "", false
	}
	return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", compiled), true
}

func stripLeadingScriptCast(s string) string {
	s = strings.TrimSpace(s)
	for _, castPrefix := range []string{"(double)", "(float)", "(long)", "(int)", "(short)", "(byte)", "(String)", "(def)"} {
		if len(s) > len(castPrefix) && strings.EqualFold(s[:len(castPrefix)], castPrefix) {
			s = strings.TrimSpace(s[len(castPrefix):])
		}
	}
	return s
}

func parseDocFieldAccess(s string) (string, string, bool) {
	for _, quote := range []string{"'", `"`} {
		prefix := "doc[" + quote
		suffix := quote + "]"
		if strings.HasPrefix(s, prefix) {
			rest := s[len(prefix):]
			end := strings.Index(rest, suffix)
			if end > 0 {
				field := rest[:end]
				tail := strings.TrimSpace(rest[end+len(suffix):])
				return field, tail, true
			}
		}
	}
	return "", "", false
}

func parseScriptParamKey(s string) (string, bool) {
	if strings.HasPrefix(s, "params.") {
		return s[len("params."):], true
	}
	for _, quote := range []string{"'", `"`} {
		prefix := "params[" + quote
		suffix := quote + "]"
		if strings.HasPrefix(s, prefix) && strings.HasSuffix(s, suffix) {
			key := s[len(prefix) : len(s)-len(suffix)]
			key = strings.ReplaceAll(key, `\`+quote, quote)
			key = strings.ReplaceAll(key, `\\`, `\`)
			if key != "" {
				return key, true
			}
		}
	}
	return "", false
}

func (t *Transpiler) parseMetricScriptExpr(s string, params map[string]any, defaultField string, fieldOverrideExpr string, nctx *nestedCtx, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	s = stripLeadingScriptCast(s)
	if s == "" {
		return "", false
	}
	if hasMatchingThresholdParens(s) {
		inner, ok := t.parseMetricScriptExpr(s[1:len(s)-1], params, defaultField, fieldOverrideExpr, nctx, depth+1)
		if !ok {
			return "", false
		}
		return "(" + inner + ")", true
	}
	for _, ops := range []string{"+-", "*/%"} {
		parenDepth := 0
		var inQuote byte
		var opIndices []int
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if inQuote != 0 {
				if ch == '\\' {
					i++
					continue
				}
				if ch == inQuote {
					inQuote = 0
				}
				continue
			}
			if ch == '\'' || ch == '"' {
				inQuote = ch
				continue
			}
			switch ch {
			case '(', '[':
				parenDepth++
			case ')', ']':
				parenDepth--
			default:
				if i > 0 && parenDepth == 0 && strings.IndexByte(ops, ch) >= 0 {
					opIndices = append(opIndices, i)
				}
			}
		}
		for k := len(opIndices) - 1; k >= 0; k-- {
			i := opIndices[k]
			ch := s[i]
			lhs, ok1 := t.parseMetricScriptExpr(s[:i], params, defaultField, fieldOverrideExpr, nctx, depth+1)
			rhs, ok2 := t.parseMetricScriptExpr(s[i+1:], params, defaultField, fieldOverrideExpr, nctx, depth+1)
			if ok1 && ok2 {
				return fmt.Sprintf("(%s %c %s)", lhs, ch, rhs), true
			}
		}
	}
	if strings.HasPrefix(s, "+") {
		return t.parseMetricScriptExpr(s[1:], params, defaultField, fieldOverrideExpr, nctx, depth+1)
	}
	if strings.HasPrefix(s, "-") {
		inner, ok := t.parseMetricScriptExpr(s[1:], params, defaultField, fieldOverrideExpr, nctx, depth+1)
		if ok {
			return "(-" + inner + ")", true
		}
	}
	for _, fnSpec := range []struct{ prefix, sqlFn string }{
		{"Math.min(", "LEAST"},
		{"Math.max(", "GREATEST"},
		{"Math.pow(", "POW"},
		{"LEAST(", "LEAST"},
		{"GREATEST(", "GREATEST"},
		{"POW(", "POW"},
	} {
		if strings.HasPrefix(s, fnSpec.prefix) && strings.HasSuffix(s, ")") {
			inner := s[len(fnSpec.prefix) : len(s)-1]
			a1, a2, ok := splitTwoThresholdArgs(inner)
			if !ok {
				return "", false
			}
			c1, ok1 := t.parseMetricScriptExpr(a1, params, defaultField, fieldOverrideExpr, nctx, depth+1)
			c2, ok2 := t.parseMetricScriptExpr(a2, params, defaultField, fieldOverrideExpr, nctx, depth+1)
			if !ok1 || !ok2 {
				return "", false
			}
			return fmt.Sprintf("%s(%s, %s)", fnSpec.sqlFn, c1, c2), true
		}
	}
	for _, fnSpec := range []struct{ prefix, sqlFn string }{
		{"Math.floor(", "FLOOR"},
		{"Math.ceil(", "CEIL"},
		{"Math.abs(", "ABS"},
		{"Math.round(", "ROUND"},
		{"Math.sqrt(", "SQRT"},
		{"Math.log(", "LN"},
		{"Math.log10(", "LOG10"},
		{"Math.exp(", "EXP"},
	} {
		if strings.HasPrefix(s, fnSpec.prefix) && strings.HasSuffix(s, ")") {
			inner := s[len(fnSpec.prefix) : len(s)-1]
			c1, ok1 := t.parseMetricScriptExpr(inner, params, defaultField, fieldOverrideExpr, nctx, depth+1)
			if !ok1 {
				return "", false
			}
			return fmt.Sprintf("%s(%s)", fnSpec.sqlFn, c1), true
		}
	}
	if field, tail, ok := parseDocFieldAccess(s); ok {
		if tail != "" && tail != ".value" && tail != ".size()" && tail != ".length" {
			return "", false
		}
		effField, b := t.resolveFieldInNestedCtx(field, true, nctx)
		t.checkFieldDocValues(effField, b)
		if tail == ".size()" || tail == ".length" {
			if nctx != nil && nctx.elemVar != "" && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued {
				relPath := t.nestedRelativeJSONPath(effField, true, b.NestedPath)
				return sqlNestedMaybeArraySizeExprR97(nctx.elemVar, relPath, fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))), true
			}
			if b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.elemVar == "" || nctx.nestedPath != b.NestedPath)) {
				colName := b.EffectiveArrayColumn(true)
				if colName != "" {
					return fmt.Sprintf("COALESCE(array_size(`%s`), 0)", colName), true
				}
			}
			colRef := t.sqlColumnRef(field, true, nctx)
			return fmt.Sprintf("(CASE WHEN %s IS NOT NULL THEN 1 ELSE 0 END)", colRef), true
		}
		if fieldOverrideExpr != "" && t.sameScriptFieldInCtx(field, defaultField, nctx) {
			return fieldOverrideExpr, true
		}
		return t.sqlNumericColumnRef(field, nctx), true
	}
	if s == "_score" {
		if defaultField == "_score" && fieldOverrideExpr != "" {
			return "(" + fieldOverrideExpr + ")", true
		}
		return "1.0", true
	}
	if (s == "_value" || s == "params._value") && defaultField != "" {
		if fieldOverrideExpr != "" {
			return fieldOverrideExpr, true
		}
		return t.sqlNumericColumnRef(defaultField, nctx), true
	}
	if key, ok := parseScriptParamKey(s); ok {
		if pv, ok := params[key]; ok {
			switch v := pv.(type) {
			case int:
				return strconv.Itoa(v), true
			case int64:
				return strconv.FormatInt(v, 10), true
			case uint64:
				return strconv.FormatUint(v, 10), true
			case float64:
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					if v == math.Trunc(v) {
						if v >= -9223372036854775808.0 && v < 9223372036854775808.0 {
							return strconv.FormatInt(int64(v), 10), true
						}
						if v >= 9223372036854775808.0 && v < 18446744073709551616.0 {
							return strconv.FormatUint(uint64(v), 10), true
						}
					}
					return strconv.FormatFloat(v, 'f', -1, 64), true
				}
			case json.Number:
				if i, err := v.Int64(); err == nil {
					return strconv.FormatInt(i, 10), true
				}
				if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
					return strconv.FormatUint(u, 10), true
				}
				if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
					return strconv.FormatFloat(f, 'f', -1, 64), true
				}
			}
		}
		return "", false
	}
	if n, err := strconv.Atoi(s); err == nil {
		return strconv.Itoa(n), true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return strconv.FormatFloat(f, 'f', -1, 64), true
	}
	return "", false
}

// castScalarNumericAggColForDoris widens BIGINT/INT scalar columns to DOUBLE before SUM/AVG so
// Apache Doris 4.1.3 does not accumulate signed 64-bit SUM(BIGINT) and wrap around on overflow.
func castScalarNumericAggColForDoris(sqlFunc, colExpr string, b schema.FieldBinding) string {
	if sqlFunc != "SUM" && sqlFunc != "AVG" {
		return colExpr
	}
	if b.Kind == schema.StoragePromotedScalar && (b.DorisType == schema.DorisBigInt || b.DorisType == schema.DorisInt) {
		upper := strings.ToUpper(strings.TrimSpace(colExpr))
		if !strings.HasSuffix(upper, " AS DOUBLE)") {
			return fmt.Sprintf("CAST(%s AS DOUBLE)", colExpr)
		}
	}
	return colExpr
}

func (t *Transpiler) appendMetricAggBranchWithMissingAndScript(branches *[]string, fullAggName, sqlFunc, field, extraWhere string, missing any, script any) {
	effField := field
	if effField == "" && script != nil {
		if docF, ok := extractSimpleDocFieldFromScript(script); ok {
			effField = docF
		}
	}
	b := t.Schema.ResolveField(effField)
	if b.ESType == "histogram" {
		hArrExpr := t.histogramArrayExpr(effField, b, nil)
		wherePrefix := ""
		if extraWhere != "" {
			wherePrefix = fmt.Sprintf("(%s) AND ", extraWhere)
		}
		wClause := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
		hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
		hCnt := "TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)"
		var metricExpr string
		var havingClause string
		switch sqlFunc {
		case "MIN":
			metricExpr = fmt.Sprintf("COALESCE(MIN(%s), 0)", hVal)
			havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", hVal)
		case "MAX":
			metricExpr = fmt.Sprintf("COALESCE(MAX(%s), 0)", hVal)
			havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", hVal)
		case "SUM":
			metricExpr = fmt.Sprintf("COALESCE(SUM((%s) * (%s)), 0)", hVal, hCnt)
		case "AVG":
			metricExpr = fmt.Sprintf("COALESCE(SUM((%s) * (%s)) / NULLIF(SUM(%s), 0), 0)", hVal, hCnt, hCnt)
			havingClause = fmt.Sprintf(" HAVING SUM(%s) > 0", hCnt)
		default:
			metricExpr = fmt.Sprintf("COALESCE(%s(%s), 0)", sqlFunc, hVal)
		}
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
				"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s%s",
			quoteStr(fullAggName), metricExpr, hArrExpr, wClause, havingClause,
		))
		if sqlFunc == "AVG" {
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_avg_weight' AS `_bucket_key`, CAST(COALESCE(SUM(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s HAVING SUM(%s) > 0",
				quoteStr(fullAggName), hCnt, hArrExpr, wClause, hCnt,
			))
		}
		return
	}
	if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrCol := b.EffectiveArrayColumn(true)
		wherePrefix := ""
		if extraWhere != "" {
			wherePrefix = fmt.Sprintf("(%s) AND ", extraWhere)
		}
		valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
		if b.ESType == "date_nanos" {
			valExpr = "(TRY_CAST(`_nel` AS DOUBLE) / 1000000.0)"
		}
		explodeExpr := fmt.Sprintf("`%s`", arrCol)
		wClause := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
		if missing != nil {
			if mf, ok := resolveHistogramMissingFloat(missing); ok {
				valExpr = fmt.Sprintf("COALESCE(%s, %s)", valExpr, strconv.FormatFloat(mf, 'f', -1, 64))
				explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
				wClause = ""
				if extraWhere != "" {
					wClause = " WHERE " + extraWhere
				}
			}
		}
		if script != nil {
			if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, effField, valExpr, nil); ok {
				valExpr = scriptExpr
			}
		}
		havingClause := ""
		if sqlFunc == "AVG" || sqlFunc == "MIN" || sqlFunc == "MAX" {
			havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", valExpr)
		}
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
				"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s%s",
			quoteStr(fullAggName), sqlFunc, valExpr, explodeExpr, wClause, havingClause,
		))
		if sqlFunc == "AVG" {
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_avg_weight' AS `_bucket_key`, CAST(COALESCE(COUNT(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s HAVING COUNT(%s) > 0",
				quoteStr(fullAggName), valExpr, explodeExpr, wClause, valExpr,
			))
		}
		return
	}
	col := t.sqlNumericColumnRef(effField, nil)
	if missing != nil && effField != "" {
		if mf, ok := resolveHistogramMissingFloat(missing); ok {
			col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
		}
	}
	if script != nil {
		overrideExpr := ""
		if effField != "" {
			overrideExpr = col
		}
		if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, effField, overrideExpr, nil); ok {
			col = scriptExpr
		}
	}
	if missing != nil && effField == "" {
		if mf, ok := resolveHistogramMissingFloat(missing); ok {
			col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
		}
	}
	wClause := ""
	if extraWhere != "" {
		wClause = " WHERE " + extraWhere
	}
	havingClause := ""
	if sqlFunc == "AVG" || sqlFunc == "MIN" || sqlFunc == "MAX" {
		havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", col)
	}
	aggCol := castScalarNumericAggColForDoris(sqlFunc, col, b)
	*branches = append(*branches, fmt.Sprintf(
		"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
			"FROM `base_matched`%s%s",
		quoteStr(fullAggName), sqlFunc, aggCol, wClause, havingClause,
	))
	if sqlFunc == "AVG" {
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, '_avg_weight' AS `_bucket_key`, CAST(COALESCE(COUNT(%s), 0) AS DOUBLE) AS `_doc_count` "+
				"FROM `base_matched`%s HAVING COUNT(%s) > 0",
			quoteStr(fullAggName), col, wClause, col,
		))
	}
}

func (t *Transpiler) compileTermsSetScriptThreshold(script any, numTerms int, nctx *nestedCtx) string {
	s, params, ok := normalizeScriptSourceAndParams(script)
	if !ok || s == "" {
		return "1"
	}
	compiled, ok := t.parseSafeThresholdExpr(s, params, numTerms, nctx, 0)
	if !ok || compiled == "" {
		return "1"
	}
	return compiled
}

func hasMatchingThresholdParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	var inQuote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		switch ch {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && inQuote == 0
}

func (t *Transpiler) parseSafeThresholdExpr(s string, params map[string]any, numTerms int, nctx *nestedCtx, depth int) (string, bool) {
	if depth > 16 {
		return "", false
	}
	s = stripLeadingScriptCast(s)
	if s == "" {
		return "", false
	}
	if hasMatchingThresholdParens(s) {
		inner, ok := t.parseSafeThresholdExpr(s[1:len(s)-1], params, numTerms, nctx, depth+1)
		if !ok {
			return "", false
		}
		return "(" + inner + ")", true
	}
	for _, ops := range []string{"+-", "*/%"} {
		parenDepth := 0
		var inQuote byte
		var opIndices []int
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if inQuote != 0 {
				if ch == '\\' {
					i++
					continue
				}
				if ch == inQuote {
					inQuote = 0
				}
				continue
			}
			if ch == '\'' || ch == '"' {
				inQuote = ch
				continue
			}
			switch ch {
			case '(', '[':
				parenDepth++
			case ')', ']':
				parenDepth--
			default:
				if i > 0 && parenDepth == 0 && strings.IndexByte(ops, ch) >= 0 {
					opIndices = append(opIndices, i)
				}
			}
		}
		for k := len(opIndices) - 1; k >= 0; k-- {
			i := opIndices[k]
			ch := s[i]
			lhs, ok1 := t.parseSafeThresholdExpr(s[:i], params, numTerms, nctx, depth+1)
			rhs, ok2 := t.parseSafeThresholdExpr(s[i+1:], params, numTerms, nctx, depth+1)
			if ok1 && ok2 {
				return fmt.Sprintf("(%s %c %s)", lhs, ch, rhs), true
			}
		}
	}
	if strings.HasPrefix(s, "+") {
		return t.parseSafeThresholdExpr(s[1:], params, numTerms, nctx, depth+1)
	}
	if strings.HasPrefix(s, "-") {
		inner, ok := t.parseSafeThresholdExpr(s[1:], params, numTerms, nctx, depth+1)
		if ok {
			return "(-" + inner + ")", true
		}
	}
	for _, fnSpec := range []struct{ prefix, sqlFn string }{
		{"Math.min(", "LEAST"},
		{"Math.max(", "GREATEST"},
		{"Math.pow(", "POW"},
		{"LEAST(", "LEAST"},
		{"GREATEST(", "GREATEST"},
		{"POW(", "POW"},
	} {
		if strings.HasPrefix(s, fnSpec.prefix) && strings.HasSuffix(s, ")") {
			inner := s[len(fnSpec.prefix) : len(s)-1]
			a1, a2, ok := splitTwoThresholdArgs(inner)
			if !ok {
				return "", false
			}
			c1, ok1 := t.parseSafeThresholdExpr(a1, params, numTerms, nctx, depth+1)
			c2, ok2 := t.parseSafeThresholdExpr(a2, params, numTerms, nctx, depth+1)
			if !ok1 || !ok2 {
				return "", false
			}
			return fmt.Sprintf("%s(%s, %s)", fnSpec.sqlFn, c1, c2), true
		}
	}
	for _, fnSpec := range []struct{ prefix, sqlFn string }{
		{"Math.floor(", "FLOOR"},
		{"Math.ceil(", "CEIL"},
		{"Math.abs(", "ABS"},
		{"Math.round(", "ROUND"},
		{"Math.sqrt(", "SQRT"},
		{"Math.log(", "LN"},
		{"Math.log10(", "LOG10"},
		{"Math.exp(", "EXP"},
	} {
		if strings.HasPrefix(s, fnSpec.prefix) && strings.HasSuffix(s, ")") {
			inner := s[len(fnSpec.prefix) : len(s)-1]
			c1, ok1 := t.parseSafeThresholdExpr(inner, params, numTerms, nctx, depth+1)
			if !ok1 {
				return "", false
			}
			return fmt.Sprintf("%s(%s)", fnSpec.sqlFn, c1), true
		}
	}
	if field, tail, ok := parseDocFieldAccess(s); ok {
		if tail != "" && tail != ".value" && tail != ".size()" && tail != ".length" {
			return "", false
		}
		field, b := t.resolveFieldInNestedCtx(field, true, nctx)
		t.checkFieldDocValues(field, b)
		if tail == ".size()" || tail == ".length" {
			if b.Kind == schema.StoragePromotedArray || (b.Kind == schema.StorageNestedSubfield && (nctx == nil || nctx.nestedPath != b.NestedPath || b.IsMultiValued)) {
				if nctx != nil && b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath && b.IsMultiValued {
					col := t.sqlColumnRef(field, true, nctx)
					relPath := t.nestedRelativeJSONPath(field, true, nctx.nestedPath)
					return sqlNestedMaybeArraySizeExprR97(nctx.elemVar, relPath, col), true
				}
				colName := b.EffectiveArrayColumn(true)
				if colName != "" {
					return fmt.Sprintf("COALESCE(array_size(`%s`), 0)", colName), true
				}
			}
			col := t.sqlColumnRef(field, true, nctx)
			return fmt.Sprintf("(CASE WHEN %s IS NOT NULL THEN 1 ELSE 0 END)", col), true
		}
		return fmt.Sprintf("COALESCE(%s, 1)", t.sqlNumericColumnRef(field, nctx)), true
	}
	if s == "params.num_terms" {
		if numTerms > 0 {
			return strconv.Itoa(numTerms), true
		}
		return "1", true
	}
	if key, ok := parseScriptParamKey(s); ok {
		if key == "num_terms" {
			if numTerms > 0 {
				return strconv.Itoa(numTerms), true
			}
			return "1", true
		}
		if pv, ok := params[key]; ok {
			switch v := pv.(type) {
			case int:
				return strconv.Itoa(v), true
			case int64:
				return strconv.FormatInt(v, 10), true
			case uint64:
				return strconv.FormatUint(v, 10), true
			case float64:
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					if v == math.Trunc(v) {
						if v >= -9223372036854775808.0 && v < 9223372036854775808.0 {
							return strconv.FormatInt(int64(v), 10), true
						}
						if v >= 9223372036854775808.0 && v < 18446744073709551616.0 {
							return strconv.FormatUint(uint64(v), 10), true
						}
					}
					return strconv.FormatFloat(v, 'f', -1, 64), true
				}
			case json.Number:
				if i, err := v.Int64(); err == nil {
					return strconv.FormatInt(i, 10), true
				}
				if u, err := strconv.ParseUint(v.String(), 10, 64); err == nil {
					return strconv.FormatUint(u, 10), true
				}
				if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
					return strconv.FormatFloat(f, 'f', -1, 64), true
				}
			}
		}
		return "", false
	}
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return strconv.Itoa(n), true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 0 {
		return strconv.FormatFloat(f, 'f', -1, 64), true
	}
	return "", false
}

func splitTwoThresholdArgs(s string) (string, string, bool) {
	parenDepth := 0
	var inQuote byte
	commaIdx := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		switch ch {
		case '(', '[':
			parenDepth++
		case ')', ']':
			parenDepth--
			if parenDepth < 0 {
				return "", "", false
			}
		case ',':
			if parenDepth == 0 {
				if commaIdx >= 0 {
					return "", "", false
				}
				commaIdx = i
			}
		}
	}
	if parenDepth != 0 || inQuote != 0 || commaIdx <= 0 || commaIdx >= len(s)-1 {
		return "", "", false
	}
	return s[:commaIdx], s[commaIdx+1:], true
}

func sampleValForSortType(sortType string) any {
	switch strings.ToLower(strings.TrimSpace(sortType)) {
	case "long", "integer", "short", "byte", "date", "date_nanos":
		return int64(1)
	case "double", "float", "half_float", "scaled_float", "number":
		return float64(0.5)
	case "boolean":
		return true
	case "keyword", "text", "string":
		return ""
	}
	return nil
}

func effectiveSortESType(b schema.FieldBinding, sortType string, numericType ...string) string {
	st := strings.ToLower(strings.TrimSpace(sortType))
	nt := ""
	if len(numericType) > 0 {
		nt = strings.ToLower(strings.TrimSpace(numericType[0]))
	}
	if nt != "" && (b.ESType != "" || st != "") {
		return nt
	}
	if st == "date_nanos" || b.ESType == "date_nanos" {
		return "date_nanos"
	}
	if st == "date" || b.ESType == "date" {
		return "date"
	}
	if st == "ip" || b.ESType == "ip" {
		return "ip"
	}
	if b.ESType != "" {
		return b.ESType
	}
	return st
}

func parseGeoSortMissingMeters(missing, unit string) (float64, bool) {
	m := strings.TrimSpace(missing)
	if m == "" || strings.EqualFold(m, "_first") || strings.EqualFold(m, "_last") {
		return 0, false
	}
	if fv, err := strconv.ParseFloat(m, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		if mult, ok := esast.GeoDistanceUnitMultiplier(strings.TrimSpace(unit)); ok && mult > 0 {
			return fv * mult, true
		}
		return fv, true
	}
	if _, distM, err := esast.ParseGeoDistanceMeters(m); err == nil && !math.IsNaN(distM) && !math.IsInf(distM, 0) {
		return distM, true
	}
	return 0, false
}

func extractGeoSortUnit(s esast.SortSpec) string {
	if geoMap, ok := s.Entry.Script.(map[string]any); ok {
		if uStr, okU := geoMap["unit"].(string); okU {
			return strings.TrimSpace(uStr)
		}
	}
	return ""
}

func normalizeEpochSecondSortValue(effType, effFormat string, b schema.FieldBinding, val any) any {
	if val == nil {
		return nil
	}
	if _, isStr := val.(string); isStr {
		return val
	}
	if effType != "date" && effType != "date_nanos" && (effType != "" || b.DorisType != schema.DorisBigInt) {
		return val
	}
	explicitSortFmt := strings.ToLower(strings.TrimSpace(effFormat))
	if effFormat == "" {
		effFormat = b.Format
	}
	lowerFmt := strings.ToLower(effFormat)
	isNanos := effType == "date_nanos" || b.ESType == "date_nanos"
	if isNanos && explicitSortFmt == "epoch_millis" {
		switch v := val.(type) {
		case int:
			if int64(v) <= math.MaxInt64/1_000_000 && int64(v) >= math.MinInt64/1_000_000 {
				return int64(v) * 1_000_000
			}
		case int64:
			if v <= math.MaxInt64/1_000_000 && v >= math.MinInt64/1_000_000 {
				return v * 1_000_000
			}
		case json.Number:
			if iv, err := v.Int64(); err == nil && iv <= math.MaxInt64/1_000_000 && iv >= math.MinInt64/1_000_000 {
				return iv * 1_000_000
			}
		}
		return val
	}
	if !strings.Contains(lowerFmt, "epoch_second") || strings.Contains(lowerFmt, "epoch_millis") || strings.Contains(lowerFmt, "epoch_nanos") {
		return val
	}
	scale := int64(1000)
	scaleF := 1000.0
	if isNanos {
		scale = 1_000_000_000
		scaleF = 1_000_000_000.0
	}
	switch v := val.(type) {
	case int:
		if isNanos && (int64(v) > math.MaxInt64/scale || int64(v) < math.MinInt64/scale) {
			return int64(v)
		}
		return int64(v) * scale
	case int64:
		if isNanos && (v > math.MaxInt64/scale || v < math.MinInt64/scale) {
			return v
		}
		return v * scale
	case float64:
		return int64(math.Round(v * scaleF))
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			if isNanos && (iv > math.MaxInt64/scale || iv < math.MinInt64/scale) {
				return iv
			}
			return iv * scale
		}
		if fv, err := v.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return int64(math.Round(fv * scaleF))
		}
	}
	return val
}

func (t *Transpiler) compileOrderBy(sorts []esast.SortSpec) string {
	return t.compileOrderByWithAfter(sorts, nil)
}

func (t *Transpiler) resolveSortMissing(s esast.SortSpec, b schema.FieldBinding) (any, string) {
	if s.Entry.Missing == "" || strings.EqualFold(s.Entry.Missing, "_last") || strings.EqualFold(s.Entry.Missing, "_first") {
		return nil, ""
	}
	mStr := strings.TrimSpace(s.Entry.Missing)
	effType := effectiveSortESType(b, s.Entry.Type, s.Entry.NumericType)
	if effType == "boolean" || b.DorisType == schema.DorisBoolean {
		if bv, ok := normalizeBooleanQueryValue(mStr); ok {
			if bv {
				return true, "TRUE"
			}
			return false, "FALSE"
		}
	}
	if effType == "ip" || b.ESType == "ip" {
		if h, ok := schema.CanonicalIPToUpperHex16(mStr); ok {
			return h, quoteStr(h)
		}
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: '%s' is not an IP string literal", mStr)
		}
		return "", quoteStr("")
	}
	if effType == "date_nanos" || b.ESType == "date_nanos" {
		effFormat := s.Entry.Format
		if effFormat == "" {
			effFormat = b.Format
		}
		if ns, ok := schema.ParseESDateWithFormatToEpochNanos(mStr, effFormat, time.Now().UTC()); ok {
			return ns, strconv.FormatInt(ns, 10)
		}
		if iv, err := strconv.ParseInt(mStr, 10, 64); err == nil {
			return iv, strconv.FormatInt(iv, 10)
		}
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("parse_exception: failed to parse date field [%s] with format [%s]", mStr, effFormat)
		}
		return int64(0), "0"
	}
	if effType == "date" || (effType == "" && b.DorisType == schema.DorisBigInt) {
		effFormat := s.Entry.Format
		if effFormat == "" {
			effFormat = b.Format
		}
		if ms, ok := schema.ParseESDateWithFormatToEpochMillis(mStr, effFormat, time.Now().UTC()); ok {
			return ms, strconv.FormatInt(ms, 10)
		}
	}
	if effType != "scaled_float" {
		if iv, err := strconv.ParseInt(mStr, 10, 64); err == nil {
			return iv, strconv.FormatInt(iv, 10)
		}
		if effType == "unsigned_long" || b.ESType == "unsigned_long" {
			if uv, errU := strconv.ParseUint(mStr, 10, 64); errU == nil {
				return uv, strconv.FormatUint(uv, 10)
			}
		}
	}
	if fv, err := strconv.ParseFloat(mStr, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		if nfv, ok := normalizeScaledFloatValue(b, fv).(float64); ok {
			fv = nfv
		}
		return fv, strconv.FormatFloat(fv, 'f', -1, 64)
	}
	if b.EffectiveLowercase(true) {
		mStr = strings.ToLower(mStr)
	}
	return mStr, quoteStr(mStr)
}

func (t *Transpiler) compileScriptSortExpr(s esast.SortSpec) (string, schema.FieldBinding, bool) {
	var sortNCtx *nestedCtx
	if deepest := deepestNestedSortPath(s.Entry.Nested); deepest != "" {
		sortNCtx = &nestedCtx{nestedPath: deepest}
	}
	if strings.EqualFold(s.Entry.Type, "string") {
		if scriptExpr, ok := t.compilePolymorphicScriptExpr(s.Entry.Script, "", "", sortNCtx); ok {
			return fmt.Sprintf("CAST(%s AS STRING)", scriptExpr), schema.FieldBinding{DorisType: schema.DorisString, ESType: "keyword"}, true
		}
		return "", schema.FieldBinding{}, false
	}
	if scriptExpr, ok := t.compileMetricScriptExpr(s.Entry.Script, "", sortNCtx); ok {
		return scriptExpr, schema.FieldBinding{DorisType: schema.DorisDouble}, true
	}
	return "", schema.FieldBinding{}, false
}

// EffectiveSortsForRequest returns the effective sort specifications for a search request,
// automatically appending an `_id` tiebreaker sort when `pit` (Point-In-Time) is active.
func EffectiveSortsForRequest(req *esast.SearchRequest) []esast.SortSpec {
	if req == nil {
		return nil
	}
	if req.PIT == nil {
		return req.Sort
	}
	if len(req.Sort) == 0 {
		return []esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}},
			{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
		}
	}
	for _, s := range req.Sort {
		if s.Entry.Field == "_id" || s.Entry.Field == "_doc" || s.Entry.Field == "_shard_doc" {
			return req.Sort
		}
	}
	out := make([]esast.SortSpec, len(req.Sort), len(req.Sort)+1)
	copy(out, req.Sort)
	out = append(out, esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}})
	return out
}

func isConstantScoreQueryTreeR66(q *esast.Query) bool {
	if q == nil || q.MatchAll != nil || q.MatchNone != nil || q.Exists != nil ||
		len(q.Term) > 0 || q.Terms != nil || len(q.TermsSet) > 0 || len(q.Range) > 0 ||
		len(q.Prefix) > 0 || len(q.Wildcard) > 0 || len(q.Regexp) > 0 || q.Ids != nil ||
		q.GeoDistance != nil || q.GeoBoundingBox != nil || q.GeoPolygon != nil || q.GeoShape != nil || q.GeoGrid != nil ||
		q.ConstantScore != nil {
		return true
	}
	if q.Bool != nil {
		return len(q.Bool.Must) == 0 && len(q.Bool.Should) == 0
	}
	return false
}

func (t *Transpiler) effectiveSortsForRequest(req *esast.SearchRequest) []esast.SortSpec {
	base := EffectiveSortsForRequest(req)
	if t == nil || !t.Opts.ImplicitTimestampSort || req == nil || len(req.Sort) > 0 || len(req.SearchAfter) > 0 || t.Schema == nil {
		return base
	}
	tsB, ok := t.Schema.Fields["@timestamp"]
	if !ok || tsB.Kind == schema.StorageDynamicVariant || tsB.EnabledFalse || tsB.DocValuesFalse {
		return base
	}
	if tsB.ESType != "date" && tsB.ESType != "date_nanos" {
		return base
	}
	trackScores := req.TrackScores != nil && *req.TrackScores
	includeScore := trackScores || (req.Query != nil && !isConstantScoreQueryTreeR66(req.Query))
	if req.PIT != nil {
		if includeScore {
			return []esast.SortSpec{
				{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}},
				{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}},
				{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
			}
		}
		return []esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}},
			{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
		}
	}
	if includeScore {
		return []esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}},
			{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}},
		}
	}
	return []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}},
	}
}

func (t *Transpiler) compileGeoDistanceSortExpr(s esast.SortSpec) (string, bool) {
	geoMap, ok := s.Entry.Script.(map[string]any)
	if !ok || len(geoMap) == 0 {
		return "", false
	}
	reserved := map[string]bool{
		"order": true, "mode": true, "missing": true, "unit": true,
		"distance_type": true, "validation_method": true, "ignore_unmapped": true, "nested": true,
	}
	var geoField string
	var originRaw any
	for k, v := range geoMap {
		if !reserved[k] {
			geoField = k
			originRaw = v
			break
		}
	}
	if geoField == "" {
		return "", false
	}
	tLat, tLon, ok := parseSortGeoPointLatLon(originRaw)
	if !ok {
		return "", false
	}
	resolvedField, b := t.resolveSortFieldAndBinding(geoField, s.Entry.Nested)
	tLonStr := strconv.FormatFloat(tLon, 'f', -1, 64)
	tLatStr := strconv.FormatFloat(tLat, 'f', -1, 64)

	if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrExpr := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
		var distMapExpr string
		if b.Kind == schema.StorageNestedSubfield && s.Entry.Nested != nil && s.Entry.Nested.Filter != nil {
			nestedPath := deepestNestedSortPath(s.Entry.Nested)
			if nestedPath == "" {
				nestedPath = b.NestedPath
			}
			fCompiled := t.CompileQuery(s.Entry.Nested.Filter, false, &nestedCtx{nestedPath: nestedPath, elemVar: "_el", inLambda: true})
			if fCompiled.WhereSQL != "" && fCompiled.WhereSQL != "TRUE" && t.Schema != nil {
				corrCol, ok := t.Schema.NestedRoots[nestedPath]
				if !ok {
					corrCol = "n__" + schema.SanitizeDorisIdentifier(nestedPath)
				}
				relPath := t.nestedRelativeJSONPath(resolvedField, true, nestedPath)
				rawPtExpr := fmt.Sprintf("json_extract_string(_el, %s)", quoteStr(relPath))
				elemDistExpr := fmt.Sprintf("ST_Distance_Sphere(TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE), TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE), %s, %s)",
					rawPtExpr, rawPtExpr, tLonStr, tLatStr)
				distMapExpr = fmt.Sprintf("array_map(_el -> IF((%s), %s, CAST(NULL AS DOUBLE)), IFNULL(`%s`, CAST([] AS ARRAY<STRING>)))",
					fCompiled.WhereSQL, elemDistExpr, corrCol)
			}
		}
		if distMapExpr == "" {
			distMapExpr = fmt.Sprintf("array_map(_x -> ST_Distance_Sphere(TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE), TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE), %s, %s), %s)",
				tLonStr, tLatStr, arrExpr)
		}
		mode := strings.ToLower(strings.TrimSpace(s.Entry.Mode))
		if mode == "" {
			if strings.EqualFold(s.Entry.Order, "desc") {
				mode = "max"
			} else {
				mode = "min"
			}
		}
		switch mode {
		case "max":
			return fmt.Sprintf("array_max(%s)", distMapExpr), true
		case "avg":
			return fmt.Sprintf("array_avg(%s)", distMapExpr), true
		case "median":
			return sqlArrayMedianExprR96(distMapExpr), true
		default:
			return fmt.Sprintf("array_min(%s)", distMapExpr), true
		}
	}

	segs := strings.Split(resolvedField, ".")
	if len(b.SourceJSONPath) > 0 {
		segs = b.SourceJSONPath
	}
	var pathBuilder strings.Builder
	for _, seg := range segs {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	docRef := fmt.Sprintf("`_doc`%s", pathBuilder.String())
	lonExpr := fmt.Sprintf("COALESCE(TRY_CAST(%s['lon'] AS DOUBLE), TRY_CAST(SPLIT_PART(TRY_CAST(%s AS STRING), ',', 2) AS DOUBLE), TRY_CAST(element_at(TRY_CAST(%s AS ARRAY<DOUBLE>), 1) AS DOUBLE))", docRef, docRef, docRef)
	latExpr := fmt.Sprintf("COALESCE(TRY_CAST(%s['lat'] AS DOUBLE), TRY_CAST(SPLIT_PART(TRY_CAST(%s AS STRING), ',', 1) AS DOUBLE), TRY_CAST(element_at(TRY_CAST(%s AS ARRAY<DOUBLE>), 2) AS DOUBLE))", docRef, docRef, docRef)
	if b.Kind == schema.StoragePromotedScalar && b.ColumnName != "" {
		lonExpr = fmt.Sprintf("COALESCE(TRY_CAST(SPLIT_PART(`%s`, ',', 2) AS DOUBLE), %s)", b.ColumnName, lonExpr)
		latExpr = fmt.Sprintf("COALESCE(TRY_CAST(SPLIT_PART(`%s`, ',', 1) AS DOUBLE), %s)", b.ColumnName, latExpr)
	}
	return fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)",
		lonExpr, latExpr,
		tLonStr,
		tLatStr,
	), true
}

func parseSortGeoPointLatLon(v any) (lat, lon float64, ok bool) {
	toF := func(x any) (float64, bool) {
		switch nv := x.(type) {
		case float64:
			return nv, !math.IsNaN(nv) && !math.IsInf(nv, 0)
		case int:
			return float64(nv), true
		case int64:
			return float64(nv), true
		case json.Number:
			f, err := nv.Float64()
			return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(nv), 64)
			return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
		}
		return 0, false
	}
	switch tv := v.(type) {
	case map[string]any:
		latVal, okLat := toF(tv["lat"])
		lonVal, okLon := toF(tv["lon"])
		if okLat && okLon {
			return latVal, lonVal, true
		}
	case []any:
		if len(tv) >= 2 {
			lonVal, okLon := toF(tv[0])
			latVal, okLat := toF(tv[1])
			if okLat && okLon {
				return latVal, lonVal, true
			}
		}
	case string:
		str := strings.TrimSpace(tv)
		if len(str) >= 5 && strings.EqualFold(str[:5], "POINT") {
			openIdx := strings.IndexByte(str, '(')
			closeIdx := strings.LastIndexByte(str, ')')
			if openIdx > 0 && closeIdx > openIdx {
				fields := strings.Fields(str[openIdx+1 : closeIdx])
				if len(fields) == 2 {
					lonVal, err1 := strconv.ParseFloat(fields[0], 64)
					latVal, err2 := strconv.ParseFloat(fields[1], 64)
					if err1 == nil && err2 == nil {
						return latVal, lonVal, true
					}
				}
			}
		}
		if parts := strings.Split(str, ","); len(parts) == 2 {
			latVal, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			lonVal, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
			if err1 == nil && err2 == nil {
				return latVal, lonVal, true
			}
		}
		if latVal, lonVal, okHash := schema.DecodeGeohashLatLon(str); okHash {
			return latVal, lonVal, true
		}
	}
	return 0, 0, false
}

func (t *Transpiler) compileOrderByWithAfter(sorts []esast.SortSpec, after []any) string {
	if len(sorts) == 0 {
		return "`_score` DESC, `_id` ASC"
	}
	var parts []string
	afterIdx := 0
	for _, s := range sorts {
		if s.Entry.Field == "" {
			continue
		}
		dir := "ASC"
		if strings.EqualFold(s.Entry.Order, "desc") {
			dir = "DESC"
		}
		if s.Entry.Field == "_geo_distance" {
			if geoMap, ok := s.Entry.Script.(map[string]any); ok {
				reserved := map[string]bool{
					"order": true, "mode": true, "missing": true, "unit": true,
					"distance_type": true, "validation_method": true, "ignore_unmapped": true, "unmapped_type": true, "nested": true,
				}
				for k := range geoMap {
					if !reserved[k] {
						resolvedGeo, geoB := t.resolveSortFieldAndBinding(k, s.Entry.Nested)
						if t.Schema != nil && len(t.Schema.Fields) > 0 {
							if geoB.ESType != "" && geoB.ESType != "geo_point" {
								if t.searchErr == nil {
									t.searchErr = fmt.Errorf("failed to find mapper for [%s] for geo distance based sort", k)
								}
							} else if geoB.ESType == "" && !s.Entry.IgnoreUnmapped && s.Entry.Type == "" && len(after) == 0 && s.Entry.Missing == "" {
								if t.searchErr == nil {
									t.searchErr = fmt.Errorf("no mapping found for [%s] in order to sort on", k)
								}
							}
						}
						t.checkFieldDocValues(resolvedGeo, geoB)
						break
					}
				}
			}
			if geoExpr, ok := t.compileGeoDistanceSortExpr(s); ok {
				if missDist, okM := parseGeoSortMissingMeters(s.Entry.Missing, extractGeoSortUnit(s)); okM {
					geoExpr = fmt.Sprintf("COALESCE(%s, %g)", geoExpr, missDist)
				}
				orderPart := geoExpr + " " + dir
				if strings.EqualFold(s.Entry.Missing, "_first") {
					orderPart += " NULLS FIRST"
				} else {
					orderPart += " NULLS LAST"
				}
				parts = append(parts, orderPart)
			}
			afterIdx++
			continue
		}
		if s.Entry.Field == "_script" {
			var sortNCtx *nestedCtx
			if deepest := deepestNestedSortPath(s.Entry.Nested); deepest != "" {
				sortNCtx = &nestedCtx{nestedPath: deepest}
			}
			t.checkScriptDocValues(s.Entry.Script, sortNCtx)
			if scriptExpr, sb, ok := t.compileScriptSortExpr(s); ok {
				_, missingSQL := t.resolveSortMissing(s, sb)
				if missingSQL != "" {
					scriptExpr = fmt.Sprintf("COALESCE(%s, %s)", scriptExpr, missingSQL)
				}
				orderPart := scriptExpr + " " + dir
				if strings.EqualFold(s.Entry.Missing, "_first") {
					orderPart += " NULLS FIRST"
				} else if missingSQL == "" {
					orderPart += " NULLS LAST"
				}
				parts = append(parts, orderPart)
			}
			afterIdx++
			continue
		}
		switch s.Entry.Field {
		case "_score":
			parts = append(parts, "`_score` "+dir)
		case "_id", "_doc", "_shard_doc":
			parts = append(parts, "`_id` "+dir)
		case "_tsid":
			parts = append(parts, sqlTSIDBinarySortExpr("`__tsid`")+" "+dir)
		default:
			resolvedField, b := t.resolveSortFieldAndBinding(s.Entry.Field, s.Entry.Nested)
			if b.ESType == "histogram" || b.ESType == "rank_feature" || b.ESType == "rank_features" {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: Fielddata is not supported on field [%s] of type [%s]", s.Entry.Field, b.ESType)
				}
			}
			if s.Entry.IgnoreUnmapped && b.Kind == schema.StorageDynamicVariant && b.ESType == "" && s.Entry.Type == "" {
				if len(after) >= len(sorts) {
					afterIdx++
				}
				continue
			}
			hasSortSample := (afterIdx < len(after) && after[afterIdx] != nil) ||
				(s.Entry.Missing != "" && !strings.EqualFold(s.Entry.Missing, "_first") && !strings.EqualFold(s.Entry.Missing, "_last"))
			if t.Schema != nil && len(t.Schema.Fields) > 0 && !strings.HasPrefix(s.Entry.Field, "_") && b.Kind == schema.StorageDynamicVariant && b.ESType == "" && s.Entry.Type == "" && !s.Entry.IgnoreUnmapped && !hasSortSample {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("no mapping found for [%s] in order to sort on", s.Entry.Field)
				}
			}
			t.checkFieldDocValues(resolvedField, b)
			rawSortType := s.Entry.Type
			effDT := effectiveDorisScalarType(b)
			effType := effectiveSortESType(b, rawSortType, s.Entry.NumericType)
			sampleVal, missingSQL := t.resolveSortMissing(s, b)
			if sampleVal == nil && effType != "" {
				sampleVal = sampleValForSortType(effType)
			}
			if afterIdx < len(after) && after[afterIdx] != nil {
				sampleVal = after[afterIdx]
				if effType == "boolean" || effDT == schema.DorisBoolean {
					if bv, ok := normalizeBooleanQueryValue(sampleVal); ok {
						sampleVal = bv
					}
				} else if effType == "ip" || b.ESType == "ip" {
					if h, ok := parseIPToUpperHex16(sampleVal); ok {
						sampleVal = h
					}
				} else if effType == "date_nanos" || b.ESType == "date_nanos" {
					if strVal, ok := sampleVal.(string); ok {
						effFormat := s.Entry.Format
						if effFormat == "" {
							effFormat = b.Format
						}
						if ns, okN := schema.ParseESDateWithFormatToEpochNanos(strVal, effFormat, time.Now().UTC()); okN {
							sampleVal = ns
						} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
							sampleVal = iv
						}
					} else if nv, ok := sampleVal.(json.Number); ok {
						if iv, err := nv.Int64(); err == nil {
							sampleVal = iv
						}
					}
				} else if strVal, ok := sampleVal.(string); ok {
					if effType == "date" || (effType == "" && effDT == schema.DorisBigInt) {
						effFormat := s.Entry.Format
						if effFormat == "" {
							effFormat = b.Format
						}
						if ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, effFormat, time.Now().UTC()); ok {
							sampleVal = ms
						}
					} else if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
						if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
							sampleVal = iv
						} else if b.ESType == "unsigned_long" {
							if uv, errU := strconv.ParseUint(strings.TrimSpace(strVal), 10, 64); errU == nil {
								sampleVal = uv
							}
						}
					} else if effDT == schema.DorisDouble {
						if fv, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
							sampleVal = fv
						}
					}
				} else if nv, ok := sampleVal.(json.Number); ok {
					if iv, err := nv.Int64(); err == nil {
						sampleVal = iv
					} else if b.ESType == "unsigned_long" || effType == "unsigned_long" {
						if uv, errU := strconv.ParseUint(nv.String(), 10, 64); errU == nil {
							sampleVal = uv
						}
					}
				}
				sampleVal = normalizeEpochSecondSortValue(effType, s.Entry.Format, b, sampleVal)
				sampleVal = normalizeScaledFloatValue(b, sampleVal)
			}
			col := ""
			if s.Entry.Nested == nil && missingSQL == "" && s.Entry.Missing == "" && s.Entry.NumericType == "" && t.isAutoPartitionDateField(b) && b.ESType != "date_nanos" && effType != "date_nanos" {
				rawCol := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
				// AUTO PARTITION columns use NOT NULL DEFAULT '1970-01-01 00:00:00.000' sentinel; treat missing/epoch sentinel as NULL so ORDER BY respects NULLS LAST/FIRST.
				col = fmt.Sprintf("NULLIF(%s, CAST('1970-01-01 00:00:00.000' AS DATETIMEV2(3)))", rawCol)
			} else {
				col = t.sqlSortColumnRefWithType(s.Entry.Field, sampleVal, dir == "DESC", s.Entry.Mode, s.Entry.Nested, effType)
			}
			if b.ESType != "" && s.Entry.NumericType != "" && b.Kind == schema.StoragePromotedScalar {
				switch strings.ToLower(s.Entry.NumericType) {
				case "long", "date", "date_nanos":
					if b.ESType != "unsigned_long" {
						if strings.EqualFold(s.Entry.NumericType, "long") && b.ESType == "scaled_float" {
							col = fmt.Sprintf("TRY_CAST(TRUNCATE(%s, 0) AS BIGINT)", col)
						} else {
							col = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", col)
						}
					}
				case "double":
					col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", col)
				}
			}
			if missingSQL != "" {
				col = fmt.Sprintf("COALESCE(%s, %s)", col, missingSQL)
			}
			orderPart := col + " " + dir
			if strings.EqualFold(s.Entry.Missing, "_first") {
				orderPart += " NULLS FIRST"
			} else if missingSQL == "" {
				orderPart += " NULLS LAST"
			}
			parts = append(parts, orderPart)
		}
		afterIdx++
	}
	if len(parts) == 0 {
		return "`_score` DESC, `_id` ASC"
	}
	hasUniqueTieBreaker := false
	for _, s := range sorts {
		if s.Entry.Field == "_id" || s.Entry.Field == "_doc" || s.Entry.Field == "_shard_doc" {
			hasUniqueTieBreaker = true
			break
		}
	}
	if !hasUniqueTieBreaker {
		parts = append(parts, "`_id` ASC")
	}
	return strings.Join(parts, ", ")
}

// sqlArrayMedianExprR96 computes the median of a numeric array expression using pure Doris 4.1.x
// array functions (ARRAY_FILTER, ARRAY_SORT, ARRAY_SIZE, ELEMENT_AT) composed sequentially
// (no nested lambdas), returning CAST(NULL AS DOUBLE) when the array is NULL or has no non-NULL elements.
func sqlArrayMedianExprR96(arrExpr string) string {
	sorted := fmt.Sprintf("ARRAY_SORT(ARRAY_FILTER(_m -> _m IS NOT NULL, %s))", arrExpr)
	sz := fmt.Sprintf("COALESCE(ARRAY_SIZE(%s), 0)", sorted)
	return fmt.Sprintf(
		"CASE WHEN %s = 0 THEN CAST(NULL AS DOUBLE) "+
			"WHEN %s %% 2 = 1 THEN CAST(ELEMENT_AT(%s, CAST(FLOOR((%s + 1) / 2) AS INT)) AS DOUBLE) "+
			"ELSE (CAST(ELEMENT_AT(%s, CAST(FLOOR(%s / 2) AS INT)) AS DOUBLE) + CAST(ELEMENT_AT(%s, CAST(FLOOR(%s / 2) + 1 AS INT)) AS DOUBLE)) / 2.0 END",
		sz, sz, sorted, sz, sorted, sz, sorted, sz,
	)
}

func sqlArrayMedianStringExprR96(arrExpr string) string {
	sorted := fmt.Sprintf("ARRAY_SORT(ARRAY_FILTER(_m -> _m IS NOT NULL, %s))", arrExpr)
	sz := fmt.Sprintf("COALESCE(ARRAY_SIZE(%s), 0)", sorted)
	return fmt.Sprintf(
		"CASE WHEN %s = 0 THEN CAST(NULL AS STRING) ELSE ELEMENT_AT(%s, CAST(FLOOR((%s + 1) / 2) AS INT)) END",
		sz, sorted, sz,
	)
}
