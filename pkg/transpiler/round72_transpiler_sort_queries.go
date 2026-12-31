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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/spatial"
)

func deepestNestedSortPath(nested *esast.NestedSortSpec) string {
	return nested.DeepestPath()
}

func parseFiniteFloatValue(v any) (float64, bool) {
	switch nv := v.(type) {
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
	default:
		return 0, false
	}
}

func (t *Transpiler) resolveSortFieldAndBinding(field string, nested *esast.NestedSortSpec) (string, schema.FieldBinding) {
	var sortNCtx *nestedCtx
	if deepestNestedPath := deepestNestedSortPath(nested); deepestNestedPath != "" {
		sortNCtx = &nestedCtx{nestedPath: deepestNestedPath}
	}
	return t.resolveFieldInNestedCtx(field, true, sortNCtx)
}

func (t *Transpiler) compileSearchAfterPredicate(sorts []esast.SortSpec, after []any, scoreExpr string) string {
	var effectiveSorts []esast.SortSpec
	var effectiveAfter []any
	useOrigIdx := len(after) >= len(sorts)
	seqIdx := 0
	for origIdx, s := range sorts {
		if s.Entry.Field == "_geo_distance" {
			if _, ok := t.compileGeoDistanceSortExpr(s); !ok {
				break
			}
		}
		if s.Entry.Field == "_script" {
			if _, _, ok := t.compileScriptSortExpr(s); !ok {
				break
			}
		}
		if s.Entry.Field != "" && s.Entry.Field != "_score" && s.Entry.Field != "_id" && s.Entry.Field != "_doc" && s.Entry.Field != "_shard_doc" && s.Entry.Field != "_geo_distance" && s.Entry.Field != "_script" {
			_, b := t.resolveSortFieldAndBinding(s.Entry.Field, s.Entry.Nested)
			if s.Entry.IgnoreUnmapped && b.Kind == schema.StorageDynamicVariant && b.ESType == "" && s.Entry.Type == "" {
				continue
			}
		}
		if s.Entry.Field != "" {
			effectiveSorts = append(effectiveSorts, s)
			if useOrigIdx {
				if origIdx < len(after) {
					effectiveAfter = append(effectiveAfter, after[origIdx])
				}
			} else if seqIdx < len(after) {
				effectiveAfter = append(effectiveAfter, after[seqIdx])
				seqIdx++
			}
		}
	}
	if len(sorts) == 0 {
		effectiveSorts = []esast.SortSpec{
			{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}},
			{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}},
		}
		effectiveAfter = after
	}
	n := len(effectiveSorts)
	if len(effectiveAfter) < n {
		n = len(effectiveAfter)
	}
	if n == 0 {
		return "TRUE"
	}

	sortExpr := func(idx int) (string, any, bool, any) {
		field := effectiveSorts[idx].Entry.Field
		val := effectiveAfter[idx]
		desc := strings.EqualFold(effectiveSorts[idx].Entry.Order, "desc")
		switch field {
		case "_score":
			return fmt.Sprintf("CAST(%s AS DOUBLE)", scoreExpr), val, true, nil
		case "_id", "_doc", "_shard_doc":
			if val != nil {
				val = fmt.Sprintf("%v", val)
			}
			return "`_id`", val, true, nil
		case "_tsid":
			if val != nil {
				val = TranslateBase64URLOrderR63(fmt.Sprintf("%v", val))
			}
			return sqlTSIDBinarySortExpr("`__tsid`"), val, true, nil
		case "_geo_distance":
			geoExpr, _ := t.compileGeoDistanceSortExpr(effectiveSorts[idx])
			hasGeoMiss := false
			var geoMissSample any
			if missDist, okM := parseGeoSortMissingMeters(effectiveSorts[idx].Entry.Missing, extractGeoSortUnit(effectiveSorts[idx])); okM {
				geoExpr = fmt.Sprintf("COALESCE(%s, %g)", geoExpr, missDist)
				hasGeoMiss = true
				geoMissSample = missDist
			}
			if geoMap, ok := effectiveSorts[idx].Entry.Script.(map[string]any); ok {
				unit := "m"
				if uStr, okU := geoMap["unit"].(string); okU && uStr != "" {
					unit = strings.ToLower(strings.TrimSpace(uStr))
				}
				if fv, okF := parseFiniteFloatValue(val); okF {
					switch unit {
					case "km", "kilometers", "kilometer":
						val = fv * 1000.0
					case "mi", "miles", "mile":
						val = fv * 1609.344
					case "yd", "yards", "yard":
						val = fv * 0.9144
					case "ft", "feet", "foot":
						val = fv * 0.3048
					case "in", "inch", "inches":
						val = fv * 0.0254
					case "nmi", "nm":
						val = fv * 1852.0
					case "cm", "centimeters", "centimeter":
						val = fv * 0.01
					case "mm", "millimeters", "millimeter":
						val = fv * 0.001
					}
				}
			}
			return geoExpr, val, hasGeoMiss, geoMissSample
		case "_script":
			scriptExpr, sb, _ := t.compileScriptSortExpr(effectiveSorts[idx])
			missSample, missingSQL := t.resolveSortMissing(effectiveSorts[idx], sb)
			if missingSQL != "" {
				scriptExpr = fmt.Sprintf("COALESCE(%s, %s)", scriptExpr, missingSQL)
			}
			return scriptExpr, val, missingSQL != "", missSample
		default:
			_, b := t.resolveSortFieldAndBinding(field, effectiveSorts[idx].Entry.Nested)
			effDT := effectiveDorisScalarType(b)
			rawSortType := effectiveSorts[idx].Entry.Type
			effType := effectiveSortESType(b, rawSortType, effectiveSorts[idx].Entry.NumericType)
			missSample, missingSQL := t.resolveSortMissing(effectiveSorts[idx], b)
			if effType == "boolean" || effDT == schema.DorisBoolean {
				if bv, ok := normalizeBooleanQueryValue(val); ok {
					val = bv
				}
			} else if effType == "ip" || b.ESType == "ip" {
				if val != nil {
					if h, ok := parseIPToUpperHex16(val); ok {
						val = h
					} else {
						if t.searchErr == nil {
							t.searchErr = fmt.Errorf("illegal_argument_exception: '%v' is not an IP string literal", val)
						}
						val = ""
					}
				}
			} else if effType == "version" || b.ESType == "version" {
				if val != nil {
					val = formatSemverBoundKey(fmt.Sprintf("%v", val))
				}
			} else if effType == "date_nanos" || b.ESType == "date_nanos" {
				if strVal, ok := val.(string); ok {
					effFormat := effectiveSorts[idx].Entry.Format
					if effFormat == "" {
						effFormat = b.Format
					}
					if ns, okN := schema.ParseESDateWithFormatToEpochNanos(strVal, effFormat, time.Now().UTC()); okN {
						val = ns
					} else if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
						val = iv
					} else if t.searchErr == nil {
						t.searchErr = fmt.Errorf("parse_exception: failed to parse date field [%s] with format [%s]", strVal, effFormat)
					}
				} else if nv, ok := val.(json.Number); ok {
					if iv, err := nv.Int64(); err == nil {
						val = iv
					}
				}
			} else if strVal, ok := val.(string); ok {
				if b.EffectiveLowercase(true) && effType != "date" && effType != "date_nanos" && effDT != schema.DorisBigInt && effDT != schema.DorisLargeInt && effDT != schema.DorisInt && effDT != schema.DorisDouble {
					val = strings.ToLower(strVal)
				} else if effType == "date" || (effType == "" && effDT == schema.DorisBigInt) {
					effFormat := effectiveSorts[idx].Entry.Format
					if effFormat == "" {
						effFormat = b.Format
					}
					if ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, effFormat, time.Now().UTC()); ok {
						val = ms
					}
				} else if effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt {
					if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
						val = iv
					} else if b.ESType == "unsigned_long" {
						if uv, errU := strconv.ParseUint(strings.TrimSpace(strVal), 10, 64); errU == nil {
							val = uv
						}
					}
				} else if effDT == schema.DorisDouble {
					if fv, err := strconv.ParseFloat(strings.TrimSpace(strVal), 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
						val = fv
					}
				}
			} else if nv, ok := val.(json.Number); ok {
				if iv, err := nv.Int64(); err == nil {
					val = iv
				} else if b.ESType == "unsigned_long" || effType == "unsigned_long" {
					if uv, errU := strconv.ParseUint(nv.String(), 10, 64); errU == nil {
						val = uv
					}
				}
			}
			val = normalizeEpochSecondSortValue(effType, effectiveSorts[idx].Entry.Format, b, val)
			val = normalizeScaledFloatValue(b, val)
			sampleForCol := val
			if sampleForCol == nil {
				sampleForCol = missSample
			}
			if sampleForCol == nil && effType != "" {
				sampleForCol = sampleValForSortType(effType)
			}
			col := t.sqlSortColumnRefWithType(field, sampleForCol, desc, effectiveSorts[idx].Entry.Mode, effectiveSorts[idx].Entry.Nested, effType)
			if b.ESType != "" && effectiveSorts[idx].Entry.NumericType != "" && b.Kind == schema.StoragePromotedScalar {
				switch strings.ToLower(effectiveSorts[idx].Entry.NumericType) {
				case "long", "date", "date_nanos":
					if b.ESType != "unsigned_long" {
						if strings.EqualFold(effectiveSorts[idx].Entry.NumericType, "long") && b.ESType == "scaled_float" {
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
			return col, val, missingSQL != "", missSample
		}
	}

	var disjuncts []string
	for i := 0; i < n; i++ {
		var conjuncts []string
		for j := 0; j < i; j++ {
			colJ, valJ, hasCoalesceJ, missSampleJ := sortExpr(j)
			if valJ == nil {
				if hasCoalesceJ && missSampleJ != nil {
					conjuncts = append(conjuncts, fmt.Sprintf("%s = %s", colJ, quoteValue(missSampleJ)))
				} else {
					conjuncts = append(conjuncts, fmt.Sprintf("%s IS NULL", colJ))
				}
			} else {
				conjuncts = append(conjuncts, fmt.Sprintf("%s = %s", colJ, quoteValue(valJ)))
			}
		}
		colI, valI, hasCoalesce, _ := sortExpr(i)
		missingFirst := strings.EqualFold(effectiveSorts[i].Entry.Missing, "_first")
		if valI == nil {
			if !missingFirst {
				conjuncts = append(conjuncts, "FALSE")
			} else {
				conjuncts = append(conjuncts, fmt.Sprintf("%s IS NOT NULL", colI))
			}
		} else {
			op := ">"
			if strings.EqualFold(effectiveSorts[i].Entry.Order, "desc") {
				op = "<"
			}
			if !missingFirst && !hasCoalesce && effectiveSorts[i].Entry.Field != "_score" && effectiveSorts[i].Entry.Field != "_id" && effectiveSorts[i].Entry.Field != "_doc" {
				conjuncts = append(conjuncts, fmt.Sprintf("(%s %s %s OR %s IS NULL)", colI, op, quoteValue(valI), colI))
			} else {
				conjuncts = append(conjuncts, fmt.Sprintf("%s %s %s", colI, op, quoteValue(valI)))
			}
			// Pair AUTO PARTITION DATETIMEV2(3) cursor with a sargable partition-pruning bound
			// when sorting on the primary sort key (j==0) without missing-first/missing fallback.
			if i == 0 && !missingFirst && !hasCoalesce && effectiveSorts[i].Entry.Nested == nil {
				if _, sb := t.resolveSortFieldAndBinding(effectiveSorts[i].Entry.Field, nil); t.isAutoPartitionDateField(sb) && sb.ESType != "date_nanos" {
					if dtLit, _, okDT := formatAutoPartitionDateLiteral(sb, valI); okDT && dtLit != "1970-01-01 00:00:00.000" {
						partCol := "`" + schema.EscapeDorisBacktickIdent(sb.ColumnName) + "`"
						partOp := ">="
						if strings.EqualFold(effectiveSorts[i].Entry.Order, "desc") {
							partOp = "<="
						}
						conjuncts = append(conjuncts, fmt.Sprintf("(%s %s '%s' OR %s = '1970-01-01 00:00:00.000')", partCol, partOp, dtLit, partCol))
					}
				}
			}
		}
		if len(conjuncts) == 1 {
			disjuncts = append(disjuncts, conjuncts[0])
		} else {
			disjuncts = append(disjuncts, "("+strings.Join(conjuncts, " AND ")+")")
		}
	}
	return strings.Join(disjuncts, " OR ")
}

func (t *Transpiler) sqlSortColumnRefWithType(field string, sampleVal any, desc bool, mode string, nested *esast.NestedSortSpec, effType string) string {
	var sortNCtx *nestedCtx
	deepestNestedPath := ""
	for cur := nested; cur != nil; cur = cur.Nested {
		if cur.Path != "" {
			deepestNestedPath = cur.Path
		}
	}
	if deepestNestedPath != "" {
		sortNCtx = &nestedCtx{nestedPath: deepestNestedPath}
	}
	field, b := t.resolveFieldInNestedCtx(field, true, sortNCtx)
	if effType == "" {
		effType = b.ESType
	}
	buildNestedSortFilterParts := func(leafPath string) (leafCond string, ancChecks []struct {
		setExpr      string
		idLookupExpr string
	}) {
		var leafConds []string
		patLit := quoteStr(`\.[^.]+$`)
		for cur := nested; cur != nil; cur = cur.Nested {
			curPath := cur.Path
			if curPath == "" {
				curPath = leafPath
			}
			if curPath == leafPath {
				if cur.Filter == nil {
					continue
				}
				fCompiled := t.CompileQuery(cur.Filter, false, &nestedCtx{nestedPath: leafPath, elemVar: "_el", inLambda: true})
				if fCompiled.WhereSQL != "" && fCompiled.WhereSQL != "TRUE" {
					leafConds = append(leafConds, fCompiled.WhereSQL)
				}
			} else if cur.Filter != nil && strings.HasPrefix(leafPath, curPath+".") {
				ancCorrCol, ok := t.Schema.NestedRoots[curPath]
				if !ok {
					ancCorrCol = "n__" + schema.SanitizeDorisIdentifier(curPath)
				}
				fCompiled := t.CompileQuery(cur.Filter, false, &nestedCtx{nestedPath: curPath, elemVar: "_el", inLambda: true})
				ancIDs := flatNestedIDsExpr(ancCorrCol, fCompiled.WhereSQL, "$._nested_id")
				idLookup := "json_extract_string(_el, '$._parent_id')"
				hops := t.countNestedHops(curPath, leafPath)
				for h := 1; h < hops; h++ {
					idLookup = fmt.Sprintf("REGEXP_REPLACE(%s, %s, '')", idLookup, patLit)
				}
				ancChecks = append(ancChecks, struct {
					setExpr      string
					idLookupExpr string
				}{
					setExpr:      fmt.Sprintf("CONCAT('|', COALESCE(ARRAY_JOIN(%s, '|'), ''), '|')", ancIDs),
					idLookupExpr: idLookup,
				})
			}
		}
		return strings.Join(leafConds, " AND "), ancChecks
	}
	resolveArraySortFn := func() string {
		switch strings.ToLower(strings.TrimSpace(mode)) {
		case "avg":
			return "array_avg"
		case "sum":
			return "array_sum"
		case "median":
			return "__median__"
		case "max":
			return "array_max"
		case "min":
			return "array_min"
		default:
			if desc {
				return "array_max"
			}
			return "array_min"
		}
	}
	fn := resolveArraySortFn()
	applyArraySortFn := func(arrExpr string) string {
		if fn == "__median__" {
			if effType == "ip" || b.ESType == "ip" || effType == "version" || b.ESType == "version" {
				return sqlArrayMedianStringExprR96(arrExpr)
			}
			return sqlArrayMedianExprR96(arrExpr)
		}
		return fmt.Sprintf("%s(%s)", fn, arrExpr)
	}
	sortElemTransform := func(valExpr string) (expr, nullExpr string, isNumeric bool) {
		if effType == "ip" || b.ESType == "ip" {
			return sqlCanonicalIPHexExpr(valExpr), "", false
		}
		if effType == "version" || b.ESType == "version" {
			return sqlSemverSortKeyExpr(valExpr), "", false
		}
		effDT := effectiveDorisScalarType(b)
		switch strings.ToLower(strings.TrimSpace(effType)) {
		case "long", "integer", "short", "byte", "date", "date_nanos":
			effDT = schema.DorisBigInt
		case "double", "float", "half_float", "scaled_float", "number":
			effDT = schema.DorisDouble
		case "boolean":
			effDT = schema.DorisBoolean
		}
		switch fn {
		case "array_min", "array_max":
			if effType == "unsigned_long" || b.ESType == "unsigned_long" {
				return fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", valExpr), "TRY_CAST(NULL AS LARGEINT)", true
			}
			if effDT == schema.DorisBigInt || effDT == schema.DorisInt {
				return fmt.Sprintf("TRY_CAST(%s AS BIGINT)", valExpr), "TRY_CAST(NULL AS BIGINT)", true
			}
			if effDT == schema.DorisDouble {
				return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", valExpr), "TRY_CAST(NULL AS DOUBLE)", true
			}
		case "array_avg", "array_sum", "__median__":
			if effDT == schema.DorisBigInt || effDT == schema.DorisInt {
				return fmt.Sprintf("TRY_CAST(%s AS BIGINT)", valExpr), "TRY_CAST(NULL AS BIGINT)", true
			}
			return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", valExpr), "TRY_CAST(NULL AS DOUBLE)", true
		}
		return valExpr, "", false
	}
	formatArraySortExpr := func(arrRef string) string {
		elemExpr, _, _ := sortElemTransform("_x")
		if elemExpr == "_x" {
			return applyArraySortFn(arrRef)
		}
		return applyArraySortFn(fmt.Sprintf("array_map(_x -> %s, %s)", elemExpr, arrRef))
	}
	// Emit one flat array_map (fusing ancestor filter, leaf filter, and element cast/transform)
	// so Doris 4.1.3 BE never evaluates a nested lambda inside formatArraySortExpr.
	formatNestedArraySortExpr := func(corrCol, relPath, leafCond string, ancChecks []struct {
		setExpr      string
		idLookupExpr string
	}) string {
		safeArr := fmt.Sprintf("IFNULL(`%s`, CAST([] AS ARRAY<STRING>))", corrCol)
		rawVal := fmt.Sprintf("json_extract_string(_el, %s)", quoteStr(relPath))
		elemExpr, nullExpr, isNumeric := sortElemTransform(rawVal)
		if b.IsMultiValued {
			arrType := "STRING"
			if isNumeric {
				switch {
				case strings.Contains(nullExpr, "LARGEINT"):
					arrType = "LARGEINT"
				case strings.Contains(nullExpr, "BIGINT"):
					arrType = "BIGINT"
				default:
					arrType = "DOUBLE"
				}
			}
			elemArrExpr := fmt.Sprintf("TRY_CAST(%s AS ARRAY<%s>)", sqlNestedMaybeArrayExprR97("_el", relPath, rawVal), arrType)
			if leafCond == "" && len(ancChecks) == 0 {
				return applyArraySortFn(fmt.Sprintf("ARRAY_FLATTEN(array_map(_el -> %s, %s))", elemArrExpr, safeArr))
			}
			params := []string{"_el"}
			args := []string{safeArr}
			var elemConds []string
			for idx, ac := range ancChecks {
				p := fmt.Sprintf("_anc_set_%d", idx)
				params = append(params, p)
				args = append(args, fmt.Sprintf("ARRAY_REPEAT(%s, ARRAY_SIZE(%s))", ac.setExpr, safeArr))
				elemConds = append(elemConds, fmt.Sprintf("(%s IS NOT NULL AND INSTR(%s, CONCAT('|', %s, '|')) > 0)", ac.idLookupExpr, p, ac.idLookupExpr))
			}
			if leafCond != "" {
				elemConds = append(elemConds, fmt.Sprintf("(%s)", leafCond))
			}
			paramSig := "_el"
			if len(params) > 1 {
				paramSig = "(" + strings.Join(params, ", ") + ")"
			}
			condExpr := strings.Join(elemConds, " AND ")
			return applyArraySortFn(fmt.Sprintf("ARRAY_FLATTEN(array_map(%s -> IF((%s), %s, CAST([] AS ARRAY<%s>)), %s))",
				paramSig, condExpr, elemArrExpr, arrType, strings.Join(args, ", ")))
		}
		if leafCond == "" && len(ancChecks) == 0 {
			return applyArraySortFn(fmt.Sprintf("array_map(_el -> %s, %s)", elemExpr, safeArr))
		}
		params := []string{"_el"}
		args := []string{safeArr}
		var elemConds []string
		for idx, ac := range ancChecks {
			p := fmt.Sprintf("_anc_set_%d", idx)
			params = append(params, p)
			args = append(args, fmt.Sprintf("ARRAY_REPEAT(%s, ARRAY_SIZE(%s))", ac.setExpr, safeArr))
			elemConds = append(elemConds, fmt.Sprintf("(%s IS NOT NULL AND INSTR(%s, CONCAT('|', %s, '|')) > 0)", ac.idLookupExpr, p, ac.idLookupExpr))
		}
		if leafCond != "" {
			elemConds = append(elemConds, fmt.Sprintf("(%s)", leafCond))
		}
		paramSig := "_el"
		if len(params) > 1 {
			paramSig = "(" + strings.Join(params, ", ") + ")"
		}
		condExpr := strings.Join(elemConds, " AND ")
		if isNumeric {
			return applyArraySortFn(fmt.Sprintf("array_map(%s -> IF((%s), %s, %s), %s)",
				paramSig, condExpr, elemExpr, nullExpr, strings.Join(args, ", ")))
		}
		return applyArraySortFn(fmt.Sprintf("ARRAY_REMOVE(array_map(%s -> IF((%s), %s, '__DORIS_NESTED_SKIP__'), %s), '__DORIS_NESTED_SKIP__')",
			paramSig, condExpr, elemExpr, strings.Join(args, ", ")))
	}
	switch b.Kind {
	case schema.StoragePromotedArray:
		return formatArraySortExpr(fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true)))
	case schema.StorageNestedSubfield:
		if deepestNestedPath == "" {
			switch b.DorisType {
			case schema.DorisBigInt, schema.DorisLargeInt, schema.DorisInt:
				return "TRY_CAST(NULL AS BIGINT)"
			case schema.DorisDouble:
				return "TRY_CAST(NULL AS DOUBLE)"
			default:
				return "CAST(NULL AS STRING)"
			}
		}
		nestedPath := deepestNestedPath
		if leafCond, ancChecks := buildNestedSortFilterParts(nestedPath); leafCond != "" || len(ancChecks) > 0 {
			corrCol, ok := t.Schema.NestedRoots[nestedPath]
			if !ok {
				corrCol = "n__" + schema.SanitizeDorisIdentifier(nestedPath)
			}
			relPath := t.nestedRelativeJSONPath(field, true, nestedPath)
			return formatNestedArraySortExpr(corrCol, relPath, leafCond, ancChecks)
		}
		colName := b.EffectiveArrayColumn(true)
		if colName != "" {
			return formatArraySortExpr(fmt.Sprintf("`%s`", colName))
		}
		if nestedPath != "" {
			corrCol, ok := t.Schema.NestedRoots[nestedPath]
			if !ok {
				corrCol = "n__" + schema.SanitizeDorisIdentifier(nestedPath)
			}
			relPath := t.nestedRelativeJSONPath(field, true, nestedPath)
			return formatNestedArraySortExpr(corrCol, relPath, "", nil)
		}
	case schema.StoragePromotedVector:
		return fmt.Sprintf("element_at(`%s`, 1)", b.ColumnName)
	}
	if b.Kind == schema.StorageDynamicVariant && deepestNestedPath != "" {
		nestedPath := deepestNestedPath
		corrCol, ok := t.Schema.NestedRoots[nestedPath]
		if !ok {
			corrCol = "n__" + schema.SanitizeDorisIdentifier(nestedPath)
		}
		relPath := t.nestedRelativeJSONPath(field, true, nestedPath)
		if leafCond, ancChecks := buildNestedSortFilterParts(nestedPath); leafCond != "" || len(ancChecks) > 0 {
			return formatNestedArraySortExpr(corrCol, relPath, leafCond, ancChecks)
		}
		return formatNestedArraySortExpr(corrCol, relPath, "", nil)
	}
	if effType == "ip" || b.ESType == "ip" {
		return sqlCanonicalIPHexExpr(t.sqlColumnRef(field, true, nil))
	}
	if effType == "version" || b.ESType == "version" {
		return sqlSemverSortKeyExpr(t.sqlColumnRef(field, true, nil))
	}
	if deepestNestedPath == "" && t.isAutoPartitionDateField(b) {
		msExpr := t.autoPartitionEpochMillisSQLExpr(field, b)
		if (effType == "date_nanos" || b.ESType == "date_nanos") && !strings.EqualFold(effType, "date") {
			return fmt.Sprintf("(%s * 1000000)", msExpr)
		}
		return msExpr
	}
	if (effType == "unsigned_long" || b.ESType == "unsigned_long") && sampleVal == nil {
		sampleVal = uint64(math.MaxUint64)
	}
	colRef := t.sqlTypedColumnRef(field, sampleVal, true, nil)
	if effType == "unsigned_long" || b.ESType == "unsigned_long" {
		return fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", colRef)
	}
	return colRef
}

func (t *Transpiler) sqlColumnRef(field string, preferKeyword bool, nctx *nestedCtx) string {
	return t.sqlTypedColumnRef(field, nil, preferKeyword, nctx)
}

func (t *Transpiler) sqlNumericColumnRef(field string, nctx *nestedCtx) string {
	if nctx == nil {
		if _, effType, isRT := t.resolveScriptlessRuntimeField(field); isRT {
			expr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", sqlRuntimeSourceTypedExpr(field, effType))
			if effType == "date_nanos" {
				return fmt.Sprintf("(%s / 1000000.0)", expr)
			}
			return expr
		}
	}
	field, b := t.resolveFieldInNestedCtx(field, true, nctx)
	if nctx == nil && t.isAutoPartitionDateField(b) {
		return t.autoPartitionEpochMillisSQLExpr(field, b)
	}
	if b.ESType == "aggregate_metric_double" {
		if sb, ok := ResolveAggregateMetricDefaultBindingR63(b); ok {
			b = sb
		}
	}
	var expr string
	switch b.Kind {
	case schema.StoragePromotedScalar:
		if b.DorisType == schema.DorisBigInt || b.DorisType == schema.DorisInt || b.DorisType == schema.DorisDouble {
			expr = fmt.Sprintf("`%s`", b.ColumnName)
		} else {
			expr = fmt.Sprintf("TRY_CAST(`%s` AS DOUBLE)", b.ColumnName)
		}
	case schema.StoragePromotedArray, schema.StoragePromotedVector:
		if !t.isBoundToNestedCtx(field, b, nctx) {
			expr = fmt.Sprintf("TRY_CAST(element_at(`%s`, 1) AS DOUBLE)", b.EffectiveArrayColumn(true))
		}
	case schema.StorageNestedSubfield:
		if (nctx == nil || nctx.elemVar == "" || nctx.nestedPath != b.NestedPath) && b.EffectiveArrayColumn(true) != "" {
			expr = fmt.Sprintf("TRY_CAST(element_at(`%s`, 1) AS DOUBLE)", b.EffectiveArrayColumn(true))
		}
	}
	if expr == "" {
		expr = t.sqlTypedColumnRef(field, float64(0.5), false, nctx)
	}
	if b.ESType == "date_nanos" {
		return fmt.Sprintf("(TRY_CAST(%s AS DOUBLE) / 1000000.0)", expr)
	}
	return expr
}

func (t *Transpiler) isAutoPartitionDateField(b schema.FieldBinding) bool {
	return t != nil && t.Schema != nil && b.Kind == schema.StoragePromotedScalar && b.ColumnName != "" &&
		t.Schema.AutoPartitionDateColumn() == b.ColumnName
}

func (t *Transpiler) sourceJSONExistsSQLR70(field string, b schema.FieldBinding) string {
	pathField := field
	if len(b.SourceJSONPath) > 0 {
		pathField = strings.Join(b.SourceJSONPath, ".")
	}
	nestedPath, dottedPath, hasDot := BuildQuotedDorisJSONPaths(pathField)
	jsonTypeExists := func(jp string) string {
		ql := quoteStr(jp)
		return fmt.Sprintf("(JSON_TYPE(TRY_CAST(`_source` AS JSON), %s) IS NOT NULL AND LOWER(JSON_TYPE(TRY_CAST(`_source` AS JSON), %s)) != 'null' AND (LOWER(JSON_TYPE(TRY_CAST(`_source` AS JSON), %s)) != 'array' OR JSON_LENGTH(TRY_CAST(`_source` AS JSON), %s) > 0))", ql, ql, ql, ql)
	}
	if !hasDot {
		return jsonTypeExists(nestedPath)
	}
	return fmt.Sprintf("(%s OR %s)", jsonTypeExists(nestedPath), jsonTypeExists(dottedPath))
}

func (t *Transpiler) autoPartitionDatePresenceSQL(field string, b schema.FieldBinding) string {
	colIdent := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
	if t.Schema != nil && !t.Schema.SourceDisabled() {
		return fmt.Sprintf("(%s != '1970-01-01 00:00:00.000' OR %s)", colIdent, t.sourceJSONExistsSQLR70(field, b))
	}
	return fmt.Sprintf("%s IS NOT NULL", colIdent)
}

func (t *Transpiler) autoPartitionEpochMillisSQLExpr(field string, b schema.FieldBinding) string {
	return t.autoPartitionEpochScaledSQLExpr(field, b, 1)
}

func (t *Transpiler) autoPartitionEpochScaledSQLExpr(field string, b schema.FieldBinding, scale int64) string {
	colIdent := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
	epochSecExpr := fmt.Sprintf("CAST(TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(%s, 'second')) AS BIGINT)", colIdent)
	msExpr := fmt.Sprintf(
		"(%s * 1000 + CAST(FLOOR(MICROSECOND(%s) / 1000.0) AS BIGINT))",
		epochSecExpr, colIdent,
	)
	if scale > 1 {
		msExpr = fmt.Sprintf("(%s * %d)", msExpr, scale)
	}
	if t.Schema != nil && !t.Schema.SourceDisabled() {
		return fmt.Sprintf("IF(%s, %s, CAST(NULL AS BIGINT))", t.autoPartitionDatePresenceSQL(field, b), msExpr)
	}
	return msExpr
}

func formatAutoPartitionDateLiteral(b schema.FieldBinding, v any) (string, int64, bool) {
	var raw int64
	switch nv := v.(type) {
	case int:
		raw = int64(nv)
	case int64:
		raw = nv
	case uint64:
		if nv > math.MaxInt64 {
			return "", 0, false
		}
		raw = int64(nv)
	case float64:
		if math.IsNaN(nv) || math.IsInf(nv, 0) || nv < float64(math.MinInt64) || nv >= 9223372036854775808.0 {
			return "", 0, false
		}
		raw = int64(nv)
	case json.Number:
		iv, err := nv.Int64()
		if err != nil {
			fv, errF := nv.Float64()
			if errF != nil || math.IsNaN(fv) || math.IsInf(fv, 0) || fv < float64(math.MinInt64) || fv >= 9223372036854775808.0 {
				return "", 0, false
			}
			raw = int64(fv)
		} else {
			raw = iv
		}
	default:
		return "", 0, false
	}
	var tm time.Time
	if b.ESType == "date_nanos" {
		tm = time.Unix(0, raw).UTC()
	} else {
		tm = time.UnixMilli(raw).UTC()
	}
	if tm.Year() < 0 {
		return "0000-01-01 00:00:00.000", tm.UnixMilli(), true
	}
	if tm.Year() > 9999 {
		return "9999-12-31 23:59:59.999", tm.UnixMilli(), true
	}
	return tm.Format("2006-01-02 15:04:05.000"), tm.UnixMilli(), true
}

func epochZeroMatchesAutoPartRange(gt, gte, lt, lte *int64) bool {
	if gt != nil && *gt >= 0 {
		return false
	}
	if gte != nil && *gte > 0 {
		return false
	}
	if lt != nil && *lt <= 0 {
		return false
	}
	if lte != nil && *lte < 0 {
		return false
	}
	return true
}

func (t *Transpiler) isANNVectorColumnR70(b schema.FieldBinding) bool {
	if t == nil || t.Schema == nil || !t.Schema.VectorANNActive || b.Kind != schema.StoragePromotedVector || b.ColumnName == "" || b.NotIndexed || b.AutoDims || b.VectorDims <= 0 {
		return false
	}
	elemType := strings.ToLower(strings.TrimSpace(b.VectorElementType))
	if elemType != "" && elemType != "float" {
		return false
	}
	if (t.Schema.LayoutFinalized || len(t.Schema.VectorANNColumns) > 0) && !t.Schema.VectorANNColumns[b.ColumnName] {
		return false
	}
	return true
}

func (t *Transpiler) vectorFieldExistsPredR70(field string, b schema.FieldBinding) string {
	col := "`" + schema.EscapeDorisBacktickIdent(b.ColumnName) + "`"
	if !t.isANNVectorColumnR70(b) {
		return fmt.Sprintf("%s IS NOT NULL", col)
	}
	zeroVecLit := buildZeroVectorLiteralR61(b.VectorDims)
	safeDimCol := fmt.Sprintf("IF(%s IS NOT NULL AND array_size(%s) = %d, %s, %s)", col, col, b.VectorDims, col, zeroVecLit)
	nonZeroCond := fmt.Sprintf("L2_DISTANCE(%s, %s) > 0", safeDimCol, zeroVecLit)
	if !strings.EqualFold(strings.TrimSpace(b.VectorMetric), "cosine") && t.Schema != nil && !t.Schema.SourceDisabled() {
		return fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) = %d AND (%s OR %s))", col, col, b.VectorDims, nonZeroCond, t.sourceJSONExistsSQLR70(field, b))
	}
	return fmt.Sprintf("(%s IS NOT NULL AND array_size(%s) = %d AND %s)", col, col, b.VectorDims, nonZeroCond)
}

func (t *Transpiler) nestedRelativeJSONPath(field string, preferKeyword bool, nestedPath string) string {
	resolvedField, b := t.resolveFieldInNestedCtx(field, preferKeyword, &nestedCtx{nestedPath: nestedPath})
	effField := resolvedField
	if b.AliasTarget != "" {
		effField = b.AliasTarget
		if strings.HasSuffix(resolvedField, ".keyword") && !strings.HasSuffix(effField, ".keyword") {
			effField += ".keyword"
		}
		if t.Schema != nil {
			b = t.Schema.ResolveEffectiveField(effField, preferKeyword)
		}
	}
	relKey := strings.TrimSuffix(strings.TrimPrefix(effField, nestedPath+"."), ".keyword")
	if len(b.RelativeJSONPath) > 0 {
		relKey = strings.Join(b.RelativeJSONPath, ".")
	} else if len(b.SourceJSONPath) > 0 {
		srcPath := strings.Join(b.SourceJSONPath, ".")
		if strings.HasPrefix(srcPath, nestedPath+".") {
			relKey = strings.TrimPrefix(srcPath, nestedPath+".")
		}
	}
	if t.Schema != nil {
		if _, isShreddedNested := t.Schema.NestedRoots[nestedPath]; isShreddedNested {
			srcDotPath := strings.Join(b.SourceJSONPath, ".")
			if srcDotPath == "" {
				srcDotPath = strings.TrimSuffix(effField, ".keyword")
			}
			subKey := ""
			if strings.HasPrefix(effField, srcDotPath+".") {
				subKey = strings.TrimPrefix(effField, srcDotPath+".")
			} else if preferKeyword && b.ESType == "keyword" && effField == srcDotPath {
				subKey = "keyword"
			}
			if subKey != "" && !strings.Contains(subKey, ".") {
				if baseB, hasBase := t.Schema.Fields[srcDotPath]; hasBase {
					if subKey != "keyword" || baseB.ESType == "text" || strings.HasSuffix(effField, ".keyword") {
						if b.IgnoreAbove > 0 || b.LowercaseNormalizer || b.IsMultiValued || b.NullValue != nil ||
							baseB.IgnoreAbove > 0 || baseB.LowercaseNormalizer || baseB.NullValue != nil ||
							b.ESType != baseB.ESType || b.Format != baseB.Format || b.ScalingFactor != baseB.ScalingFactor {
							relKey += "__" + subKey
						}
					}
				}
			}
		}
	}
	segs := strings.Split(relKey, ".")
	quoted := make([]string, len(segs))
	for i, seg := range segs {
		quoted[i] = QuoteDorisJSONPathSegment(seg)
	}
	return "$." + strings.Join(quoted, ".")
}

func (t *Transpiler) resolveFieldInNestedCtx(field string, preferKeyword bool, nctx *nestedCtx) (string, schema.FieldBinding) {
	if field == "_ignored" && nctx == nil {
		return field, ignoredMetadataBinding()
	}
	if field == "_size" && nctx == nil {
		if t.Schema != nil && schema.IsSizeMetadataEnabled(t.Schema.RawMapping) {
			if fb, ok := t.Schema.Fields["_size"]; ok && fb.ColumnName != "" {
				return field, fb
			}
			return field, schema.FieldBinding{
				ESFieldPath: "_size",
				ColumnName:  "f___size",
				Kind:        schema.StoragePromotedScalar,
				DorisType:   schema.DorisBigInt,
				ESType:      "long",
			}
		}
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = esTranspilerError("all_shards_failed|query_shard_exception|failed to find [_size] field, Mapping Metadata [_size] is not enabled")
		}
		return field, schema.FieldBinding{ESFieldPath: "_size", EnabledFalse: true}
	}
	if nctx == nil {
		if fp, effType, isRT := t.resolveScriptlessRuntimeField(field); isRT {
			return field, runtimeFieldBinding(field, effType, fp)
		}
	}
	if t.Schema == nil {
		return field, schema.FieldBinding{ESFieldPath: field, Kind: schema.StorageDynamicVariant}
	}
	b := t.Schema.ResolveEffectiveField(field, preferKeyword)
	if nctx != nil && nctx.nestedPath != "" && b.Kind == schema.StorageDynamicVariant && b.NestedPath != nctx.nestedPath && !strings.HasPrefix(field, nctx.nestedPath+".") {
		prefixed := nctx.nestedPath + "." + field
		if nb := t.Schema.ResolveEffectiveField(prefixed, preferKeyword); nb.Kind == schema.StorageNestedSubfield || nb.NestedPath == nctx.nestedPath {
			return prefixed, nb
		}
		if nb := t.Schema.ResolveField(prefixed); nb.Kind == schema.StorageNestedSubfield || nb.NestedPath == nctx.nestedPath {
			return prefixed, nb
		}
	}
	return field, b
}

func (t *Transpiler) sqlTypedColumnRef(field string, sampleVal any, preferKeyword bool, nctx *nestedCtx) string {
	if field == "_all_text" || field == "*" {
		return "`_all_text`"
	}
	if field == "_id" || field == "_doc" {
		return "`_id`"
	}
	if field == "_version" {
		return "`_version`"
	}
	if field == "_routing" {
		return "`_routing`"
	}
	if field == "_source" {
		return "`_source`"
	}
	if field == "_ignored" {
		return "`_ignored`"
	}
	if field == "_size" && nctx == nil {
		if t.Schema != nil && schema.IsSizeMetadataEnabled(t.Schema.RawMapping) {
			return "COALESCE(`f___size`, OCTET_LENGTH(`_source`))"
		}
		if !t.inLenientQuery && t.searchErr == nil {
			t.searchErr = esTranspilerError("all_shards_failed|query_shard_exception|failed to find [_size] field, Mapping Metadata [_size] is not enabled")
		}
		return "NULL"
	}
	if field == "_tsid" && nctx == nil {
		return "`__tsid`"
	}
	if field == "_index" {
		if t.Schema != nil && t.Schema.IndexName != "" {
			return quoteStr(t.Schema.IndexName)
		}
		if t.Schema != nil && t.Schema.DorisTable != "" {
			return quoteStr(t.Schema.DorisTable)
		}
		return "'_index'"
	}
	if nctx == nil {
		if _, effType, isRT := t.resolveScriptlessRuntimeField(field); isRT {
			return sqlRuntimeSourceTypedExpr(field, effType)
		}
	}
	castType := "STRING"
	sampleIsInt := false
	switch v := sampleVal.(type) {
	case uint64:
		sampleIsInt = true
		if v > math.MaxInt64 {
			castType = "LARGEINT"
		} else {
			castType = "BIGINT"
		}
	case int, int64:
		sampleIsInt = true
		if iv, ok := v.(int64); ok && (iv < -(1<<53) || iv > (1<<53)) {
			castType = "BIGINT"
		} else {
			castType = "DOUBLE"
		}
	case float64:
		if v == math.Trunc(v) && (v < -float64(1<<53) || v > float64(1<<53)) {
			castType = "BIGINT"
		} else {
			castType = "DOUBLE"
		}
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			sampleIsInt = true
			if iv >= -(1<<53) && iv <= (1<<53) {
				castType = "DOUBLE"
			} else {
				castType = "BIGINT"
			}
		} else if _, errU := strconv.ParseUint(v.String(), 10, 64); errU == nil {
			sampleIsInt = true
			castType = "LARGEINT"
		} else {
			castType = "DOUBLE"
		}
	case bool:
		castType = "BOOLEAN"
	}

	field, b := t.resolveFieldInNestedCtx(field, preferKeyword, nctx)
	if b.ESType == "aggregate_metric_double" {
		if sb, ok := ResolveAggregateMetricDefaultBindingR63(b); ok {
			b = sb
		}
	}
	if b.ESType == "unsigned_long" && (castType == "BIGINT" || castType == "LARGEINT") {
		castType = "LARGEINT"
	} else if effectiveDorisScalarType(b) == schema.DorisDouble && castType == "BIGINT" {
		castType = "DOUBLE"
	}
	effField := field
	if b.AliasTarget != "" {
		effField = b.AliasTarget
	}
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(effField, nctx.nestedPath+".") || b.Kind == schema.StorageDynamicVariant) {
		relPath := t.nestedRelativeJSONPath(field, preferKeyword, nctx.nestedPath)
		extractExpr := fmt.Sprintf("json_extract_string(%s, %s)", nctx.elemVar, quoteStr(relPath))
		if castType != "STRING" {
			extractExpr = fmt.Sprintf("TRY_CAST(%s AS %s)", extractExpr, castType)
		}
		return extractExpr
	}

	switch b.Kind {
	case schema.StoragePromotedScalar:
		if t.isAutoPartitionDateField(b) {
			msExpr := t.autoPartitionEpochExprForBinding(field, b)
			if castType != "" && castType != "BIGINT" && (!sampleIsInt || castType != "DOUBLE") {
				return fmt.Sprintf("TRY_CAST(%s AS %s)", msExpr, castType)
			}
			return msExpr
		}
		if b.ESType == "unsigned_long" && b.DorisType != schema.DorisLargeInt && (castType == "LARGEINT" || castType == "DOUBLE") && effField != "" {
			break
		}
		if b.DorisType == schema.DorisLargeInt && castType == "DOUBLE" && !sampleIsInt {
			return fmt.Sprintf("TRY_CAST(`%s` AS DOUBLE)", b.ColumnName)
		}
		if preferKeyword && b.KeywordCompanion != "" && (b.ESType == "text" || b.ESType == "match_only_text" || b.ESType == "") {
			return fmt.Sprintf("`%s`", b.KeywordCompanion)
		}
		rawCol := fmt.Sprintf("`%s`", b.ColumnName)
		if b.ESType == "constant_keyword" && b.HasConstantValue && b.ConstantValue != nil {
			return ConstantKeywordScalarExprR63(rawCol, field, b)
		}
		return rawCol
	case schema.StoragePromotedArray:
		return fmt.Sprintf("`%s`", b.EffectiveArrayColumn(preferKeyword))
	case schema.StoragePromotedVector:
		return fmt.Sprintf("`%s`", b.ColumnName)
	case schema.StorageNestedSubfield:
		if b.PrefilterArrayCol != "" {
			return fmt.Sprintf("`%s`", b.EffectiveArrayColumn(preferKeyword))
		}
	}
	if b.Kind != schema.StoragePromotedScalar && t.unindexedFields != nil && field != "" && !strings.HasPrefix(field, "_") && !strings.ContainsAny(field, "*?") {
		t.unindexedFields[strings.TrimSuffix(field, ".keyword")] = true
	}
	srcPath := b.SourceJSONPath
	if len(srcPath) == 0 && effField != "" {
		srcPath = strings.Split(strings.TrimSuffix(effField, ".keyword"), ".")
	}
	var pathBuilder strings.Builder
	for _, seg := range srcPath {
		_, _ = fmt.Fprintf(&pathBuilder, "[%s]", quoteStr(seg))
	}
	return fmt.Sprintf("TRY_CAST(`_doc`%s AS %s)", pathBuilder.String(), castType)
}

func parseMinShouldMatch(v any, numClauses int, defaultOne bool) int {
	normalizeCount := func(n int) int {
		if n < 0 {
			if numClauses <= 0 {
				return 0
			}
			res := numClauses + n
			if res < 1 {
				return 1
			}
			return res
		}
		return n
	}
	switch val := v.(type) {
	case float64:
		return normalizeCount(int(val))
	case int:
		return normalizeCount(val)
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return normalizeCount(int(i))
		}
	case string:
		s := strings.TrimSpace(val)
		if strings.Contains(s, "<") {
			parts := strings.Fields(s)
			activeSpec := ""
			bestThresh := math.MinInt
			minThresh := math.MaxInt
			hasValidThresh := false
			for _, part := range parts {
				if idx := strings.IndexByte(part, '<'); idx > 0 {
					if thresh, err := strconv.Atoi(strings.TrimSpace(part[:idx])); err == nil {
						hasValidThresh = true
						if thresh < minThresh {
							minThresh = thresh
						}
						if numClauses > thresh && thresh >= bestThresh {
							bestThresh = thresh
							activeSpec = strings.TrimSpace(part[idx+1:])
						}
					}
				}
			}
			if hasValidThresh && numClauses <= minThresh {
				return numClauses
			}
			if activeSpec != "" {
				s = activeSpec
			}
		}
		if strings.HasSuffix(s, "%") {
			if pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64); err == nil && numClauses > 0 {
				if pct < 0 {
					drop := int(math.Floor(float64(numClauses) * (-pct) / 100.0))
					res := numClauses - drop
					if res < 1 {
						res = 1
					}
					return res
				}
				req := int(math.Floor(float64(numClauses) * pct / 100.0))
				if req < 1 && pct > 0 {
					req = 1
				}
				return req
			}
		}
		if n, err := strconv.Atoi(s); err == nil {
			return normalizeCount(n)
		}
	}
	if defaultOne {
		return 1
	}
	return 0
}

func quoteStr(s string) string {
	return "'" + EscapeDorisSQLString(s) + "'"
}

func quoteValue(v any) string {
	switch val := v.(type) {
	case nil:
		return "NULL"
	case string:
		return quoteStr(val)
	case bool:
		if val {
			return "TRUE"
		}
		return "FALSE"
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return "NULL"
		}
		if val == math.Trunc(val) {
			if val >= -9223372036854775808.0 && val < 9223372036854775808.0 {
				return strconv.FormatInt(int64(val), 10)
			}
			if val >= 9223372036854775808.0 && val < 18446744073709551616.0 {
				return strconv.FormatUint(uint64(val), 10)
			}
		}
		if math.Abs(val) >= 1e18 {
			return strconv.FormatFloat(val, 'g', -1, 64)
		}
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		s := strings.TrimSpace(val.String())
		if IsSafeJSONNumberLiteral(s) {
			return s
		}
		return quoteStr(s)
	default:
		return quoteStr(fmt.Sprintf("%v", val))
	}
}

func typedArrayExistsArg(b schema.FieldBinding, arrExpr string) string {
	if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
		return fmt.Sprintf("IFNULL(%s, CAST([] AS ARRAY<LARGEINT>))", arrExpr)
	}
	if b.DorisType == schema.DorisFloatArray {
		return fmt.Sprintf("IFNULL(%s, CAST([] AS ARRAY<FLOAT>))", arrExpr)
	}
	return arrExpr
}

func nullSingletonArraySQL(b schema.FieldBinding) string {
	if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
		return "CAST([NULL] AS ARRAY<LARGEINT>)"
	}
	if b.DorisType == schema.DorisFloatArray {
		return "CAST([NULL] AS ARRAY<FLOAT>)"
	}
	return "CAST([NULL] AS ARRAY<STRING>)"
}

func normalizeUnsignedLongRangeBounds(gt, gte, lt, lte any) (outGT, outGTE, outLT, outLTE any, ok bool) {
	return NormalizeUnsignedLongRangeBoundsExactR63(gt, gte, lt, lte)
}

func (t *Transpiler) validateHistogramBoundsSpec(hb *esast.HistogramBoundsSpec, paramName, aggName string) {
	if hb == nil {
		return
	}
	var minF, maxF float64
	hasMin, hasMax := false, false
	if hb.Min != nil {
		v, ok := resolveHistogramMissingFloat(hb.Min)
		if !ok {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: failed to parse numeric [%s.min] in histogram aggregation [%s]", paramName, aggName)
			}
			return
		}
		minF, hasMin = v, true
	}
	if hb.Max != nil {
		v, ok := resolveHistogramMissingFloat(hb.Max)
		if !ok {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: failed to parse numeric [%s.max] in histogram aggregation [%s]", paramName, aggName)
			}
			return
		}
		maxF, hasMax = v, true
	}
	if hasMin && hasMax && minF > maxF {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: [%s.min] [%v] cannot be greater than [%s.max] [%v] in histogram aggregation [%s]", paramName, minF, paramName, maxF, aggName)
		}
	}
}

func (t *Transpiler) validateDateHistogramSpec(dh *esast.DateHistogramAggSpec, aggName string, nctx *nestedCtx) {
	if dh == nil {
		return
	}
	if strings.TrimSpace(dh.TimeZone) != "" {
		if _, _, _, err := esast.ParseESTimeZone(dh.TimeZone); err != nil {
			if t.searchErr == nil {
				t.searchErr = err
			}
			return
		}
	}
	effField := dh.Field
	if effField == "" && dh.Script != nil {
		if docF, ok := extractSimpleDocFieldFromScript(dh.Script); ok {
			effField = docF
		}
	}
	_, b := t.resolveFieldInNestedCtx(effField, false, nctx)
	checkBounds := func(hb *esast.HistogramBoundsSpec, paramName string) {
		if hb == nil {
			return
		}
		var minMs, maxMs int64
		hasMin, hasMax := false, false
		if hb.Min != nil {
			ms, ok := t.resolveDateHistogramBoundMs(b, dh.Format, hb.Min)
			if !ok {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("parse_exception: failed to parse date [%v] for [%s.min] in date_histogram aggregation [%s]", hb.Min, paramName, aggName)
				}
				return
			}
			minMs, hasMin = ms, true
		}
		if hb.Max != nil {
			ms, ok := t.resolveDateHistogramBoundMs(b, dh.Format, hb.Max)
			if !ok {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("parse_exception: failed to parse date [%v] for [%s.max] in date_histogram aggregation [%s]", hb.Max, paramName, aggName)
				}
				return
			}
			maxMs, hasMax = ms, true
		}
		if hasMin && hasMax && minMs > maxMs {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("illegal_argument_exception: [%s.min] [%d] cannot be greater than [%s.max] [%d] in date_histogram aggregation [%s]", paramName, minMs, paramName, maxMs, aggName)
			}
		}
	}
	checkBounds(dh.ExtendedBounds, "extended_bounds")
	checkBounds(dh.HardBounds, "hard_bounds")
}

func (t *Transpiler) resolveDateHistogramBoundMs(b schema.FieldBinding, aggFormat string, raw any) (int64, bool) {
	if raw == nil {
		return 0, false
	}
	effFmt := aggFormat
	if effFmt == "" {
		effFmt = b.Format
	}
	if strVal, isStr := raw.(string); isStr {
		if effFmt != "" {
			if ms, ok := schema.ParseESDateWithFormatToEpochMillis(strVal, effFmt, time.Now().UTC()); ok {
				return ms, true
			}
		}
		if ms, ok := schema.ParseESDateToEpochMillis(strVal, time.Now().UTC()); ok {
			return ms, true
		}
		if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
			return iv, true
		}
		return 0, false
	}
	return t.resolveDateHistogramMissingMs(b.ESType, raw)
}

func formatFixedOffsetDorisTZ(offsetMs int64) string {
	sign := "+"
	absMs := offsetMs
	if absMs < 0 {
		sign = "-"
		absMs = -absMs
	}
	totalMins := absMs / 60_000
	hours := totalMins / 60
	mins := totalMins % 60
	return fmt.Sprintf("%s%02d:%02d", sign, hours, mins)
}

func buildEpochSecondsAddSQLR79(epoch0SQL, secExpr string) string {
	daysExpr := fmt.Sprintf("TRY_CAST(TRUNCATE((%s) / 86400.0, 0) AS INT)", secExpr)
	remSecExpr := fmt.Sprintf("TRY_CAST((%s) %% 86400 AS INT)", secExpr)
	return fmt.Sprintf("SECONDS_ADD(DAYS_ADD(%s, %s), %s)", epoch0SQL, daysExpr, remSecExpr)
}

func (t *Transpiler) buildDateHistogramBucketKeySQL(dh *esast.DateHistogramAggSpec, colMillisExpr string) string {
	if dh == nil {
		return fmt.Sprintf("CAST(TRY_CAST(%s AS BIGINT) AS STRING)", colMillisExpr)
	}
	intervalMs := dh.EffectiveIntervalMs()
	offsetMs := dh.EffectiveOffsetMs()
	tzRaw := strings.TrimSpace(dh.TimeZone)
	_, fixedOffMs, isFixed, tzErr := esast.ParseESTimeZone(tzRaw)
	if tzErr != nil {
		isFixed = true
		fixedOffMs = 0
	}

	if dh.IsCalendarInterval() {
		unit := dh.EffectiveCalendarUnit()
		isVarCalendar := unit == "week" || unit == "month" || unit == "quarter" || unit == "year"
		isDayOrLarger := unit == "day" || isVarCalendar
		if isVarCalendar || (isDayOrLarger && !isFixed) {
			shiftedMs := colMillisExpr
			if offsetMs != 0 {
				shiftedMs = fmt.Sprintf("((%s) - %d)", colMillisExpr, offsetMs)
			}
			const epoch0 = "CAST('1970-01-01 00:00:00' AS DATETIME)"
			secExpr := fmt.Sprintf("TRY_CAST(FLOOR((%s) / 1000) AS BIGINT)", shiftedMs)
			utcDt := buildEpochSecondsAddSQLR79(epoch0, secExpr)
			var epochMsExpr string
			if isFixed && fixedOffMs == 0 {
				truncDt := fmt.Sprintf("DATE_TRUNC(%s, %s)", utcDt, quoteStr(unit))
				epochMsExpr = fmt.Sprintf("(TIMESTAMPDIFF(SECOND, %s, %s) * 1000)", epoch0, truncDt)
			} else {
				dorisTZ := tzRaw
				if isFixed {
					dorisTZ = formatFixedOffsetDorisTZ(fixedOffMs)
				}
				localDt := fmt.Sprintf("CONVERT_TZ(%s, '+00:00', %s)", utcDt, quoteStr(dorisTZ))
				truncLocal := fmt.Sprintf("DATE_TRUNC(%s, %s)", localDt, quoteStr(unit))
				backToUTC := fmt.Sprintf("CONVERT_TZ(%s, %s, '+00:00')", truncLocal, quoteStr(dorisTZ))
				epochMsExpr = fmt.Sprintf("(TIMESTAMPDIFF(SECOND, %s, %s) * 1000)", epoch0, backToUTC)
			}
			if offsetMs != 0 {
				epochMsExpr = fmt.Sprintf("(%s + %d)", epochMsExpr, offsetMs)
			}
			return fmt.Sprintf("CAST(TRY_CAST(%s AS BIGINT) AS STRING)", epochMsExpr)
		}
	}

	if !isFixed {
		const epoch0 = "CAST('1970-01-01 00:00:00' AS DATETIME)"
		secExpr := fmt.Sprintf("TRY_CAST(FLOOR((%s) / 1000) AS BIGINT)", colMillisExpr)
		utcDt := buildEpochSecondsAddSQLR79(epoch0, secExpr)
		dynOffMs := fmt.Sprintf("(TIMESTAMPDIFF(SECOND, %s, CONVERT_TZ(%s, '+00:00', %s)) * 1000)", utcDt, utcDt, quoteStr(tzRaw))
		shiftExpr := dynOffMs
		if offsetMs != 0 {
			shiftExpr = fmt.Sprintf("(%s - %d)", dynOffMs, offsetMs)
		}
		flooredLocalMs := fmt.Sprintf("(FLOOR(((%s) + %s) / %d) * %d)", colMillisExpr, shiftExpr, intervalMs, intervalMs)
		if offsetMs != 0 {
			flooredLocalMs = fmt.Sprintf("(FLOOR(((%s) + %s) / %d) * %d + %d)", colMillisExpr, shiftExpr, intervalMs, intervalMs, offsetMs)
		}
		flooredLocalSec := fmt.Sprintf("TRY_CAST(FLOOR(%s / 1000) AS BIGINT)", flooredLocalMs)
		flooredLocalDt := buildEpochSecondsAddSQLR79(epoch0, flooredLocalSec)
		backToUTC := fmt.Sprintf("CONVERT_TZ(%s, %s, '+00:00')", flooredLocalDt, quoteStr(tzRaw))
		utcMsExpr := fmt.Sprintf("(TIMESTAMPDIFF(SECOND, %s, %s) * 1000)", epoch0, backToUTC)
		if intervalMs%1000 != 0 || offsetMs%1000 != 0 {
			subMsExpr := fmt.Sprintf("(TRY_CAST(%s AS BIGINT) - (%s * 1000))", flooredLocalMs, flooredLocalSec)
			utcMsExpr = fmt.Sprintf("(%s + %s)", utcMsExpr, subMsExpr)
		}
		return fmt.Sprintf("CAST(TRY_CAST(%s AS BIGINT) AS STRING)", utcMsExpr)
	}

	tzShiftMs := fixedOffMs - offsetMs
	if tzShiftMs != 0 {
		return fmt.Sprintf("CAST(TRY_CAST(FLOOR((%s + %d) / %d) * %d - %d AS BIGINT) AS STRING)", colMillisExpr, tzShiftMs, intervalMs, intervalMs, tzShiftMs)
	}
	return fmt.Sprintf("CAST(TRY_CAST(FLOOR(%s / %d) * %d AS BIGINT) AS STRING)", colMillisExpr, intervalMs, intervalMs)
}

func escapeLikeLiteral(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func wildcardToLike(w string) string {
	var sb strings.Builder
	escaped := false
	for _, r := range w {
		if escaped {
			switch r {
			case '%':
				sb.WriteString(`\%`)
			case '_':
				sb.WriteString(`\_`)
			case '\\':
				sb.WriteString(`\\`)
			default:
				sb.WriteRune(r)
			}
			escaped = false
			continue
		}
		switch r {
		case '\\':
			escaped = true
		case '*':
			sb.WriteByte('%')
		case '?':
			sb.WriteByte('_')
		case '%':
			sb.WriteString(`\%`)
		case '_':
			sb.WriteString(`\_`)
		default:
			sb.WriteRune(r)
		}
	}
	if escaped {
		sb.WriteString(`\\`)
	}
	return sb.String()
}

func normalizeScaledFloatValue(b schema.FieldBinding, val any) any {
	if b.ESType != "scaled_float" || b.ScalingFactor <= 0 || val == nil {
		return val
	}
	var fv float64
	var ok bool
	switch v := val.(type) {
	case float64:
		fv, ok = v, true
	case int:
		fv, ok = float64(v), true
	case int64:
		fv, ok = float64(v), true
	case json.Number:
		if f, err := v.Float64(); err == nil {
			fv, ok = f, true
		}
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
			fv, ok = f, true
		}
	}
	if ok && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		return math.Round(fv*b.ScalingFactor) / b.ScalingFactor
	}
	return val
}

func normalizeBooleanQueryValue(val any) (bool, bool) {
	switch v := val.(type) {
	case bool:
		return v, true
	case int:
		return v != 0, true
	case int64:
		return v != 0, true
	case float64:
		return v != 0 && !math.IsNaN(v), true
	case json.Number:
		if f, err := v.Float64(); err == nil {
			return f != 0 && !math.IsNaN(f), true
		}
		return v.String() != "0" && v.String() != "", true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
	}
	return false, false
}

func coerceRangeFieldQueryScalar(v any, b schema.FieldBinding, format string, tzOffsetMs int64, isExclusive bool, isUpper bool) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch b.ESType {
	case "integer_range", "long_range":
		fv, ok := parseFiniteFloatValue(v)
		if !ok {
			return 0, false
		}
		var iv int64
		if isUpper {
			iv = int64(math.Floor(fv))
		} else {
			iv = int64(math.Ceil(fv))
		}
		if isExclusive {
			if isUpper {
				iv--
			} else {
				iv++
			}
		}
		return float64(iv), true
	case "float_range", "double_range":
		return parseFiniteFloatValue(v)
	case "date_range":
		now := time.Now().UTC()
		roundUp := isUpper != isExclusive
		var ms int64
		if s, isStr := v.(string); isStr {
			parsedMs, ok := schema.ParseESDateBoundWithFormatAndLocaleToEpochMillis(s, format, b.Locale, now, roundUp)
			if !ok {
				return 0, false
			}
			ms = parsedMs
			datePart := strings.TrimSpace(s)
			if idx := strings.Index(datePart, "||"); idx >= 0 {
				datePart = strings.TrimSpace(datePart[:idx])
			}
			if _, numErr := strconv.ParseFloat(datePart, 64); numErr != nil &&
				tzOffsetMs != 0 && !strings.HasPrefix(datePart, "now") &&
				!strings.HasSuffix(datePart, "Z") && !strings.HasSuffix(datePart, "z") &&
				!strings.Contains(datePart[min(10, len(datePart)):], "+") &&
				!strings.Contains(datePart[min(10, len(datePart)):], "-") {
				ms -= tzOffsetMs
			}
		} else if fv, ok := parseFiniteFloatValue(v); ok {
			ms = int64(fv)
		} else {
			return 0, false
		}
		if isExclusive {
			if isUpper {
				ms--
			} else {
				ms++
			}
		}
		return float64(ms), true
	case "ip_range":
		s := strings.TrimSpace(fmt.Sprintf("%v", v))
		if lo, hi, isCIDR := parseCIDRBounds(s); isCIDR {
			if isUpper {
				return float64(hi), true
			}
			return float64(lo), true
		}
		fv, ok := schema.IPToSortableFloat(s)
		if !ok {
			return 0, false
		}
		if isExclusive && net.ParseIP(s) != nil && net.ParseIP(s).To4() != nil {
			if isUpper {
				fv--
			} else {
				fv++
			}
		}
		return fv, true
	}
	return 0, false
}

func rangeObjectBoundsSQLFromBase(baseExpr string) (string, string, string, string) {
	rawLower := fmt.Sprintf("COALESCE(TRY_CAST(%s['_gte'] AS DOUBLE), TRY_CAST(%s['gte'] AS DOUBLE), TRY_CAST(%s['_gt'] AS DOUBLE), TRY_CAST(%s['gt'] AS DOUBLE))", baseExpr, baseExpr, baseExpr, baseExpr)
	rawUpper := fmt.Sprintf("COALESCE(TRY_CAST(%s['_lte'] AS DOUBLE), TRY_CAST(%s['lte'] AS DOUBLE), TRY_CAST(%s['_lt'] AS DOUBLE), TRY_CAST(%s['lt'] AS DOUBLE))", baseExpr, baseExpr, baseExpr, baseExpr)
	lower := fmt.Sprintf("COALESCE(%s, -1e100)", rawLower)
	upper := fmt.Sprintf("COALESCE(%s, 1e100)", rawUpper)
	return lower, upper, rawLower, rawUpper
}

func rangeDocBaseExpr(field string, b schema.FieldBinding) string {
	parts := b.SourceJSONPath
	if len(parts) == 0 {
		parts = strings.Split(field, ".")
	}
	var base strings.Builder
	base.WriteString("`_doc`")
	for _, p := range parts {
		base.WriteString("[" + quoteStr(p) + "]")
	}
	return base.String()
}

func (t *Transpiler) rangeFieldBoundsAndRawSQL(field string, b schema.FieldBinding, nctx *nestedCtx) (string, string, string, string) {
	if b.ESType == "date_range" {
		return dateRangeObjectBoundsSQLR63(field, b, nctx)
	}
	if nctx != nil && nctx.elemVar != "" && (b.Kind == schema.StorageNestedSubfield || b.NestedPath == nctx.nestedPath) && nctx.nestedPath == b.NestedPath {
		relPath := t.nestedRelativeJSONPath(field, false, b.NestedPath)
		gtePath := relPath + "." + QuoteDorisJSONPathSegment("_gte")
		ltePath := relPath + "." + QuoteDorisJSONPathSegment("_lte")
		rawGtePath := relPath + "." + QuoteDorisJSONPathSegment("gte")
		rawLtePath := relPath + "." + QuoteDorisJSONPathSegment("lte")
		gtPath := relPath + "." + QuoteDorisJSONPathSegment("_gt")
		ltPath := relPath + "." + QuoteDorisJSONPathSegment("_lt")
		rawGtPath := relPath + "." + QuoteDorisJSONPathSegment("gt")
		rawLtPath := relPath + "." + QuoteDorisJSONPathSegment("lt")
		rawLower := fmt.Sprintf("COALESCE(TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE))",
			nctx.elemVar, quoteStr(gtePath), nctx.elemVar, quoteStr(rawGtePath), nctx.elemVar, quoteStr(gtPath), nctx.elemVar, quoteStr(rawGtPath))
		rawUpper := fmt.Sprintf("COALESCE(TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE), TRY_CAST(json_extract_string(%s, %s) AS DOUBLE))",
			nctx.elemVar, quoteStr(ltePath), nctx.elemVar, quoteStr(rawLtePath), nctx.elemVar, quoteStr(ltPath), nctx.elemVar, quoteStr(rawLtPath))
		lower := fmt.Sprintf("COALESCE(%s, -1e100)", rawLower)
		upper := fmt.Sprintf("COALESCE(%s, 1e100)", rawUpper)
		return lower, upper, rawLower, rawUpper
	}
	return rangeObjectBoundsSQLFromBase(rangeDocBaseExpr(field, b))
}

func (t *Transpiler) compileRangeOnRangeField(field string, b schema.FieldBinding, rc esast.RangeCond, nctx *nestedCtx) string {
	if b.ESType == "long_range" && nctx == nil {
		return t.compileLongRangeOnRangeFieldR65(field, b, rc)
	}
	gt, gte, lt, lte := rc.NormalizedBounds()
	effFormat := rc.Format
	if effFormat == "" {
		effFormat = b.Format
	}
	tzOffsetMs := esast.ParseTimeZoneOffsetMs(strings.TrimSpace(rc.TimeZone))

	var hasLower, hasUpper bool
	var qLower, qUpper float64
	var qLowerExclusive, qUpperExclusive bool

	if gte != nil {
		v, ok := coerceRangeFieldQueryScalar(gte, b, effFormat, tzOffsetMs, false, false)
		if !ok {
			return "FALSE"
		}
		qLower = v
		hasLower = true
	} else if gt != nil {
		isIntLike := b.ESType == "integer_range" || b.ESType == "long_range" || b.ESType == "date_range" || b.ESType == "ip_range"
		v, ok := coerceRangeFieldQueryScalar(gt, b, effFormat, tzOffsetMs, isIntLike, false)
		if !ok {
			return "FALSE"
		}
		qLower = v
		hasLower = true
		qLowerExclusive = !isIntLike
	}

	if lte != nil {
		v, ok := coerceRangeFieldQueryScalar(lte, b, effFormat, tzOffsetMs, false, true)
		if !ok {
			return "FALSE"
		}
		qUpper = v
		hasUpper = true
	} else if lt != nil {
		isIntLike := b.ESType == "integer_range" || b.ESType == "long_range" || b.ESType == "date_range" || b.ESType == "ip_range"
		v, ok := coerceRangeFieldQueryScalar(lt, b, effFormat, tzOffsetMs, isIntLike, true)
		if !ok {
			return "FALSE"
		}
		qUpper = v
		hasUpper = true
		qUpperExclusive = !isIntLike
	}

	if hasLower && hasUpper {
		if qLower > qUpper || (qLower == qUpper && (qLowerExclusive || qUpperExclusive)) {
			return "FALSE"
		}
	}

	rel := strings.ToUpper(strings.TrimSpace(rc.Relation))
	if rel == "" {
		rel = "INTERSECTS"
	}

	qLowLit := strconv.FormatFloat(qLower, 'f', -1, 64)
	qUpLit := strconv.FormatFloat(qUpper, 'f', -1, 64)
	containsLow := qLower
	if qLowerExclusive && (b.ESType == "float_range" || b.ESType == "double_range") {
		containsLow = math.Nextafter(qLower, math.Inf(1))
	}
	containsUp := qUpper
	if qUpperExclusive && (b.ESType == "float_range" || b.ESType == "double_range") {
		containsUp = math.Nextafter(qUpper, math.Inf(-1))
	}
	containsLowLit := strconv.FormatFloat(containsLow, 'f', -1, 64)
	containsUpLit := strconv.FormatFloat(containsUp, 'f', -1, 64)

	buildConds := func(lowerSQL, upperSQL string) []string {
		var conds []string
		switch rel {
		case "CONTAINS":
			if hasLower || hasUpper {
				if hasLower {
					conds = append(conds, fmt.Sprintf("%s <= %s", lowerSQL, containsLowLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s <= -1e99", lowerSQL))
				}
				if hasUpper {
					conds = append(conds, fmt.Sprintf("%s >= %s", upperSQL, containsUpLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s >= 1e99", upperSQL))
				}
			}
		case "WITHIN":
			if hasLower {
				if qLowerExclusive {
					conds = append(conds, fmt.Sprintf("%s > %s", lowerSQL, qLowLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s >= %s", lowerSQL, qLowLit))
				}
			}
			if hasUpper {
				if qUpperExclusive {
					conds = append(conds, fmt.Sprintf("%s < %s", upperSQL, qUpLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s <= %s", upperSQL, qUpLit))
				}
			}
		default: // INTERSECTS
			if hasUpper {
				if qUpperExclusive {
					conds = append(conds, fmt.Sprintf("%s < %s", lowerSQL, qUpLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s <= %s", lowerSQL, qUpLit))
				}
			}
			if hasLower {
				if qLowerExclusive {
					conds = append(conds, fmt.Sprintf("%s > %s", upperSQL, qLowLit))
				} else {
					conds = append(conds, fmt.Sprintf("%s >= %s", upperSQL, qLowLit))
				}
			}
		}
		return conds
	}

	return t.compileRangePredOnRangeField(field, b, nctx, buildConds)
}

func clampFloat64ToInt64RangeBoundR65(fv float64, isUpper bool) (int64, bool) {
	if math.IsNaN(fv) || math.IsInf(fv, 0) {
		return 0, false
	}
	if fv >= float64(math.MaxInt64) {
		return math.MaxInt64, true
	}
	if fv <= float64(math.MinInt64) {
		return math.MinInt64, true
	}
	if isUpper {
		res := math.Floor(fv)
		if res >= float64(math.MaxInt64) {
			return math.MaxInt64, true
		}
		return int64(res), true
	}
	res := math.Ceil(fv)
	if res <= float64(math.MinInt64) {
		return math.MinInt64, true
	}
	return int64(res), true
}

func parseExactInt64RangeBoundR65(v any, isUpper bool) (int64, bool) {
	switch nv := v.(type) {
	case int:
		return int64(nv), true
	case int64:
		return nv, true
	case uint64:
		if nv <= math.MaxInt64 {
			return int64(nv), true
		}
		return 0, false
	case json.Number:
		s := strings.TrimSpace(nv.String())
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return clampFloat64ToInt64RangeBoundR65(fv, isUpper)
		}
		return 0, false
	case string:
		s := strings.TrimSpace(nv)
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return clampFloat64ToInt64RangeBoundR65(fv, isUpper)
		}
		return 0, false
	case float64:
		return clampFloat64ToInt64RangeBoundR65(nv, isUpper)
	default:
		return 0, false
	}
}

func evalInt64CmpR65(lhs int64, op string, rhs int64) bool {
	switch op {
	case "<=":
		return lhs <= rhs
	case ">=":
		return lhs >= rhs
	case "<":
		return lhs < rhs
	case ">":
		return lhs > rhs
	case "=":
		return lhs == rhs
	}
	return false
}

func (t *Transpiler) compileLongRangeOnRangeFieldR65(field string, b schema.FieldBinding, rc esast.RangeCond) string {
	gt, gte, lt, lte := rc.NormalizedBounds()
	var hasLower, hasUpper bool
	var qLower, qUpper int64

	if gte != nil {
		iv, ok := parseExactInt64RangeBoundR65(gte, false)
		if !ok {
			return "FALSE"
		}
		qLower = iv
		hasLower = true
	} else if gt != nil {
		iv, ok := parseExactInt64RangeBoundR65(gt, true)
		if !ok {
			return "FALSE"
		}
		if iv == math.MaxInt64 {
			return "FALSE"
		}
		qLower = iv + 1
		hasLower = true
	}

	if lte != nil {
		iv, ok := parseExactInt64RangeBoundR65(lte, true)
		if !ok {
			return "FALSE"
		}
		qUpper = iv
		hasUpper = true
	} else if lt != nil {
		iv, ok := parseExactInt64RangeBoundR65(lt, false)
		if !ok {
			return "FALSE"
		}
		if iv == math.MinInt64 {
			return "FALSE"
		}
		qUpper = iv - 1
		hasUpper = true
	}

	if hasLower && hasUpper && qLower > qUpper {
		return "FALSE"
	}

	rel := strings.ToUpper(strings.TrimSpace(rc.Relation))
	if rel == "" {
		rel = "INTERSECTS"
	}

	baseExpr := rangeDocBaseExpr(field, b)
	srcPath := b.SourceJSONPath
	if len(srcPath) == 0 {
		srcPath = strings.Split(field, ".")
	}
	var srcPathBuf strings.Builder
	srcPathBuf.WriteByte('$')
	for _, seg := range srcPath {
		srcPathBuf.WriteByte('.')
		srcPathBuf.WriteString(QuoteDorisJSONPathSegment(seg))
	}
	srcObjExpr := fmt.Sprintf("json_extract_string(`_source`, %s)", quoteStr(srcPathBuf.String()))

	cmpNullAware := func(colExpr string, nullGTVal, nullGTEVal int64, nullKeyPat, op string, qVal int64) string {
		resSpec := evalInt64CmpR65(nullGTVal, op, qVal)
		resOpen := evalInt64CmpR65(nullGTEVal, op, qVal)
		qStr := strconv.FormatInt(qVal, 10)
		if resSpec && resOpen {
			return fmt.Sprintf("(%s IS NULL OR %s %s %s)", colExpr, colExpr, op, qStr)
		}
		if !resSpec && !resOpen {
			return fmt.Sprintf("(%s IS NOT NULL AND %s %s %s)", colExpr, colExpr, op, qStr)
		}
		if resSpec {
			return fmt.Sprintf("((%s IS NOT NULL AND %s %s %s) OR (%s IS NULL AND (%s LIKE %s OR %s LIKE %s)))",
				colExpr, colExpr, op, qStr, colExpr,
				srcObjExpr, quoteStr(`%"`+nullKeyPat+`":null%`),
				srcObjExpr, quoteStr(`%"`+nullKeyPat+`": null%`))
		}
		return fmt.Sprintf("((%s IS NOT NULL AND %s %s %s) OR (%s IS NULL AND NOT (%s LIKE %s OR %s LIKE %s)))",
			colExpr, colExpr, op, qStr, colExpr,
			srcObjExpr, quoteStr(`%"`+nullKeyPat+`":null%`),
			srcObjExpr, quoteStr(`%"`+nullKeyPat+`": null%`))
	}

	buildConds := func(loExpr, hiExpr string) []string {
		var conds []string
		switch rel {
		case "CONTAINS":
			if hasLower || hasUpper {
				if hasLower {
					conds = append(conds, cmpNullAware(loExpr, math.MinInt64+1, math.MinInt64, "gt", "<=", qLower))
				} else {
					conds = append(conds, cmpNullAware(loExpr, math.MinInt64+1, math.MinInt64, "gt", "<=", math.MinInt64))
				}
				if hasUpper {
					conds = append(conds, cmpNullAware(hiExpr, math.MaxInt64-1, math.MaxInt64, "lt", ">=", qUpper))
				} else {
					conds = append(conds, cmpNullAware(hiExpr, math.MaxInt64-1, math.MaxInt64, "lt", ">=", math.MaxInt64))
				}
			}
		case "WITHIN":
			if hasLower {
				conds = append(conds, cmpNullAware(loExpr, math.MinInt64+1, math.MinInt64, "gt", ">=", qLower))
			}
			if hasUpper {
				conds = append(conds, cmpNullAware(hiExpr, math.MaxInt64-1, math.MaxInt64, "lt", "<=", qUpper))
			}
		default: // INTERSECTS
			if hasUpper {
				conds = append(conds, cmpNullAware(loExpr, math.MinInt64+1, math.MinInt64, "gt", "<=", qUpper))
			}
			if hasLower {
				conds = append(conds, cmpNullAware(hiExpr, math.MaxInt64-1, math.MaxInt64, "lt", ">=", qLower))
			}
		}
		return conds
	}

	rawLo := fmt.Sprintf("COALESCE(TRY_CAST(%s['_gte'] AS BIGINT), TRY_CAST(%s['gte'] AS BIGINT))", baseExpr, baseExpr)
	rawHi := fmt.Sprintf("COALESCE(TRY_CAST(%s['_lte'] AS BIGINT), TRY_CAST(%s['lte'] AS BIGINT))", baseExpr, baseExpr)
	existsCond := fmt.Sprintf("(%s IS NOT NULL OR %s IS NOT NULL OR TRY_CAST(%s['_gte'] AS DOUBLE) IS NOT NULL OR TRY_CAST(%s['_lte'] AS DOUBLE) IS NOT NULL)",
		rawLo, rawHi, baseExpr, baseExpr)
	singleConds := buildConds(rawLo, rawHi)
	singlePred := existsCond
	if len(singleConds) > 0 {
		singlePred = "(" + strings.Join(append([]string{existsCond}, singleConds...), " AND ") + ")"
	}
	rArrExpr := fmt.Sprintf("TRY_CAST(%s['_r'] AS ARRAY<STRING>)", baseExpr)
	elemLo := "TRY_CAST(SPLIT_PART(_x, ',', 1) AS BIGINT)"
	elemHi := "TRY_CAST(SPLIT_PART(_x, ',', 2) AS BIGINT)"
	elemConds := append([]string{"_x IS NOT NULL", "_x != ''"}, buildConds(elemLo, elemHi)...)
	elemPred := "(" + strings.Join(elemConds, " AND ") + ")"
	return fmt.Sprintf("(array_exists(_x -> %s, %s) OR %s)", elemPred, rArrExpr, singlePred)
}

func (t *Transpiler) compileRangePredOnRangeField(field string, b schema.FieldBinding, nctx *nestedCtx, buildConds func(lowerSQL, upperSQL string) []string) string {
	lowerSQL, upperSQL, rawLower, rawUpper := t.rangeFieldBoundsAndRawSQL(field, b, nctx)
	existsCond := fmt.Sprintf("(%s IS NOT NULL OR %s IS NOT NULL)", rawLower, rawUpper)
	singleConds := buildConds(lowerSQL, upperSQL)
	singlePred := existsCond
	if len(singleConds) > 0 {
		singlePred = "(" + strings.Join(append([]string{existsCond}, singleConds...), " AND ") + ")"
	}
	var rArrExpr string
	if nctx != nil && nctx.elemVar != "" && (b.Kind == schema.StorageNestedSubfield || b.NestedPath == nctx.nestedPath) && nctx.nestedPath == b.NestedPath {
		relPath := t.nestedRelativeJSONPath(field, false, b.NestedPath)
		rArrExpr = fmt.Sprintf("TRY_CAST(json_extract_string(%s, %s) AS ARRAY<STRING>)", nctx.elemVar, quoteStr(relPath+"."+QuoteDorisJSONPathSegment("_r")))
	} else {
		baseExpr := rangeDocBaseExpr(field, b)
		rArrExpr = fmt.Sprintf("TRY_CAST(%s['_r'] AS ARRAY<STRING>)", baseExpr)
	}
	if isInLambdaCtxR67(nctx) {
		return singlePred
	}
	elemLower := "TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE)"
	elemUpper := "TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE)"
	elemConds := append([]string{"_x IS NOT NULL", "_x != ''"}, buildConds(elemLower, elemUpper)...)
	elemPred := "(" + strings.Join(elemConds, " AND ") + ")"
	return fmt.Sprintf("(array_exists(_x -> %s, %s) OR %s)", elemPred, rArrExpr, singlePred)
}

func (t *Transpiler) compileGeoPolygon(gp *esast.GeoPolygonQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if gp == nil || gp.Field == "" || len(gp.Points) < 3 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	minLat, maxLat := 90.0, -90.0
	minLon, maxLon := 180.0, -180.0
	for _, pt := range gp.Points {
		if pt[0] < minLat {
			minLat = pt[0]
		}
		if pt[0] > maxLat {
			maxLat = pt[0]
		}
		if pt[1] < minLon {
			minLon = pt[1]
		}
		if pt[1] > maxLon {
			maxLon = pt[1]
		}
	}
	bboxQ := t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
		Field:            gp.Field,
		Top:              maxLat,
		Bottom:           minLat,
		Left:             minLon,
		Right:            maxLon,
		ValidationMethod: gp.ValidationMethod,
		IgnoreUnmapped:   gp.IgnoreUnmapped,
		Boost:            gp.Boost,
		Name:             gp.Name,
	}, scoring, nctx)
	if bboxQ.WhereSQL == "FALSE" || t.searchErr != nil {
		return bboxQ
	}
	resolvedField, b := t.resolveFieldInNestedCtx(gp.Field, false, nctx)
	var whereSQL string
	if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(resolvedField, nctx.nestedPath+".")) {
		elemExpr := t.sqlColumnRef(resolvedField, true, nctx)
		latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
		lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
		whereSQL = fmt.Sprintf("(%s AND %s)", bboxQ.WhereSQL, buildPointInPolygonSQL(latExpr, lonExpr, gp.Points))
	} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
		if isInLambdaCtxR67(nctx) {
			elemExpr := fmt.Sprintf("element_at(%s, 1)", arrCol)
			latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
			lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
			whereSQL = fmt.Sprintf("(%s AND %s IS NOT NULL AND %s)", bboxQ.WhereSQL, elemExpr, buildPointInPolygonSQL(latExpr, lonExpr, gp.Points))
		} else {
			latExpr := "TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE)"
			lonExpr := "TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE)"
			whereSQL = fmt.Sprintf("array_exists(_x -> _x IS NOT NULL AND %s, %s)", buildPointInPolygonSQL(latExpr, lonExpr, gp.Points), arrCol)
		}
	} else {
		latExpr, lonExpr, _ := t.extractGeoPointExprs(resolvedField, b)
		whereSQL = fmt.Sprintf("(%s AND %s)", bboxQ.WhereSQL, buildPointInPolygonSQL(latExpr, lonExpr, gp.Points))
	}
	return CompiledQuery{
		WhereSQL:          whereSQL,
		SafeWhereSQL:      whereSQL,
		ScoreSQL:          bboxQ.ScoreSQL,
		UsesFulltextMatch: bboxQ.UsesFulltextMatch,
	}
}

func (t *Transpiler) compileGeoGrid(gg *esast.GeoGridQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if gg == nil || strings.TrimSpace(gg.Field) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	resolvedField, b := t.resolveFieldInNestedCtx(gg.Field, false, nctx)
	if b.EnabledFalse {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.NotIndexed && b.DocValuesFalse {
		if t.searchErr == nil {
			t.searchErr = esTranspilerError(fmt.Sprintf("all_shards_failed|query_shard_exception|failed to create query: Cannot search on field [%s] since it is not indexed nor has doc values.", gg.Field))
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	prevInGG := t.inGeoGridQuery
	t.inGeoGridQuery = true
	defer func() { t.inGeoGridQuery = prevInGG }()
	if !t.checkFieldSearchable(resolvedField, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "" && gg.IgnoreUnmapped {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType != "" && b.ESType != "geo_point" && b.ESType != "geo_shape" && b.ESType != "point" && b.ESType != "shape" {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: failed to find geo_point or geo_shape field [%s]", resolvedField)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	switch gg.GridType() {
	case "geohash":
		bot, top, left, right, ok := decodeGeohashBBoxR64(gg.Geohash)
		if !ok {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		return t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
			Field:          gg.Field,
			Top:            top,
			Bottom:         bot,
			Left:           left,
			Right:          right,
			IgnoreUnmapped: gg.IgnoreUnmapped,
			Boost:          gg.Boost,
			Name:           gg.Name,
		}, scoring, nctx)
	case "geotile":
		top, left, bot, right, ok := decodeGeotileBoundsR64(gg.Geotile)
		if !ok {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		return t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
			Field:          gg.Field,
			Top:            top,
			Bottom:         bot,
			Left:           left,
			Right:          right,
			IgnoreUnmapped: gg.IgnoreUnmapped,
			Boost:          gg.Boost,
			Name:           gg.Name,
		}, scoring, nctx)
	case "geohex":
		cell, err := spatial.StringToCell(strings.TrimSpace(gg.Geohex))
		if err != nil || !spatial.IsValidCell(cell) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		boundary := spatial.CellToBoundary(cell)
		if len(boundary) < 3 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		return t.compileGeoPolygon(&esast.GeoPolygonQuery{
			Field:          gg.Field,
			Points:         boundary,
			IgnoreUnmapped: gg.IgnoreUnmapped,
			Boost:          gg.Boost,
			Name:           gg.Name,
		}, scoring, nctx)
	default:
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
}

func decodeGeohashBBoxR64(hash string) (bot, top, left, right float64, ok bool) {
	s := strings.ToLower(strings.TrimSpace(hash))
	if s == "" || len(s) > 12 {
		return 0, 0, 0, 0, false
	}
	const base32 = "0123456789bcdefghjkmnpqrstuvwxyz"
	minLat, maxLat := -90.0, 90.0
	minLon, maxLon := -180.0, 180.0
	evenBit := true
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base32, s[i])
		if idx < 0 {
			return 0, 0, 0, 0, false
		}
		for bit := 4; bit >= 0; bit-- {
			if evenBit {
				mid := (minLon + maxLon) / 2.0
				if (idx>>bit)&1 == 1 {
					minLon = mid
				} else {
					maxLon = mid
				}
			} else {
				mid := (minLat + maxLat) / 2.0
				if (idx>>bit)&1 == 1 {
					minLat = mid
				} else {
					maxLat = mid
				}
			}
			evenBit = !evenBit
		}
	}
	return minLat, maxLat, minLon, maxLon, true
}

func decodeGeotileBoundsR64(tile string) (top, left, bot, right float64, ok bool) {
	parts := strings.Split(strings.TrimSpace(tile), "/")
	if len(parts) != 3 {
		return 0, 0, 0, 0, false
	}
	zoom, errZ := strconv.Atoi(parts[0])
	xtile, errX := strconv.Atoi(parts[1])
	ytile, errY := strconv.Atoi(parts[2])
	if errZ != nil || errX != nil || errY != nil || zoom < 0 || zoom > 29 {
		return 0, 0, 0, 0, false
	}
	maxCoord := 1 << zoom
	if xtile < 0 || xtile >= maxCoord || ytile < 0 || ytile >= maxCoord {
		return 0, 0, 0, 0, false
	}
	n := float64(maxCoord)
	left = float64(xtile)/n*360.0 - 180.0
	right = float64(xtile+1)/n*360.0 - 180.0
	top = math.Atan(math.Sinh(math.Pi*(1.0-2.0*float64(ytile)/n))) * 180.0 / math.Pi
	bot = math.Atan(math.Sinh(math.Pi*(1.0-2.0*float64(ytile+1)/n))) * 180.0 / math.Pi
	return top, left, bot, right, true
}

func ensureDoubleHistogramExprR64(expr string, b schema.FieldBinding) string {
	if b.ESType == "unsigned_long" || b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray {
		if (strings.HasPrefix(expr, "CAST(") || strings.HasPrefix(expr, "TRY_CAST(")) && strings.HasSuffix(expr, " AS DOUBLE)") {
			return expr
		}
		return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr)
	}
	return expr
}

var (
	dorisLargeIntMinR66 = func() *big.Int {
		v, _ := new(big.Int).SetString("-170141183460469231731687303715884105728", 10)
		return v
	}()
	dorisLargeIntMaxR66 = func() *big.Int {
		v, _ := new(big.Int).SetString("170141183460469231731687303715884105727", 10)
		return v
	}()
)

func isExactSignedIntLiteralR65(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' || s[0] == '+' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	bi, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return false
	}
	return bi.Cmp(dorisLargeIntMinR66) >= 0 && bi.Cmp(dorisLargeIntMaxR66) <= 0
}

func isPositiveExactSignedIntLiteralR66(s string) bool {
	if !isExactSignedIntLiteralR65(s) {
		return false
	}
	bi, ok := new(big.Int).SetString(s, 10)
	return ok && bi.Sign() > 0
}

func (t *Transpiler) formatHistogramBucketKeySQLWithRawR65(colDiv, aggPath string, offset, interval float64, b schema.FieldBinding) string {
	var raw RawHistParamStrings
	if t != nil && t.Opts.RawHistBounds != nil {
		raw = t.Opts.RawHistBounds[aggPath]
	}
	return formatHistogramBucketKeySQLWithRawParamsR65(colDiv, offset, interval, raw, b)
}

func isIntegralHistogramTypeR66(b schema.FieldBinding) bool {
	switch b.ESType {
	case "unsigned_long", "long", "integer", "short", "byte":
		return true
	}
	switch b.DorisType {
	case schema.DorisLargeInt, schema.DorisLargeIntArray,
		schema.DorisBigInt, schema.DorisInt:
		return true
	}
	return false
}

func formatHistogramBucketKeySQLWithRawParamsR65(colDiv string, offset, interval float64, raw RawHistParamStrings, b schema.FieldBinding) string {
	if math.IsNaN(offset) || math.IsInf(offset, 0) {
		offset = 0
	}
	if math.IsNaN(interval) || math.IsInf(interval, 0) || interval <= 0 {
		interval = 1.0
	}
	offStr := FormatSQLFloatR63(offset)
	intStr := FormatSQLFloatR63(interval)
	isIntHist := isIntegralHistogramTypeR66(b)
	rawInt := strings.TrimSpace(raw.Interval)
	if isIntHist && isPositiveExactSignedIntLiteralR66(rawInt) {
		intStr = rawInt
		rawOff := strings.TrimSpace(raw.Offset)
		if isExactSignedIntLiteralR65(rawOff) {
			offStr = rawOff
		} else if offset == 0 {
			offStr = "0"
		}
		return fmt.Sprintf("CAST((TRY_CAST(FLOOR((%s - %s) / %s) AS LARGEINT) * %s + %s) AS STRING)", colDiv, offStr, intStr, intStr, offStr)
	}
	if isIntHist && interval > 0 && !math.IsNaN(offset) && !math.IsInf(offset, 0) && !math.IsNaN(interval) && !math.IsInf(interval, 0) &&
		interval == math.Trunc(interval) && offset == math.Trunc(offset) &&
		math.Abs(interval) <= 1e20 && math.Abs(offset) <= 1e20 {
		return fmt.Sprintf("CAST((TRY_CAST(FLOOR((%s - %s) / %s) AS LARGEINT) * %s + %s) AS STRING)", colDiv, offStr, intStr, intStr, offStr)
	}
	return fmt.Sprintf("CAST(FLOOR((%s - %s) / %s) * %s + %s AS STRING)", colDiv, offStr, intStr, intStr, offStr)
}

func schemaHasMappedNonNestedPathR66(sc *schema.IndexSchema, targetPath string) bool {
	if sc == nil || targetPath == "" {
		return false
	}
	if _, ok := sc.Fields[targetPath]; ok {
		return true
	}
	prefix := targetPath + "."
	for fp, fb := range sc.Fields {
		if strings.HasPrefix(fp, prefix) && fb.NestedPath != targetPath {
			return true
		}
	}
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		segs := strings.Split(targetPath, ".")
		props := sc.RawMapping.Properties
		for i, seg := range segs {
			prop, exists := props[seg]
			if !exists {
				return false
			}
			if i == len(segs)-1 {
				return !strings.EqualFold(strings.TrimSpace(prop.Type), "nested")
			}
			props = prop.Properties
			if len(props) == 0 {
				return true
			}
		}
	}
	return false
}

func schemaHasNestedObjectPathR65(sc *schema.IndexSchema, nestedPath string) bool {
	if sc == nil || nestedPath == "" {
		return false
	}
	if sc.RawMapping != nil && len(sc.RawMapping.Properties) > 0 {
		segs := strings.Split(nestedPath, ".")
		props := sc.RawMapping.Properties
		for i, seg := range segs {
			fp, ok := props[seg]
			if !ok {
				break
			}
			if i == len(segs)-1 {
				if fp.Type == "nested" {
					return true
				}
			} else {
				props = fp.Properties
			}
		}
	}
	prefix := nestedPath + "."
	for _, b := range sc.Fields {
		if b.NestedPath == nestedPath || strings.HasPrefix(b.NestedPath, prefix) {
			return true
		}
	}
	return false
}

func (t *Transpiler) resolveUnsignedLongRangeAggMissingExact(effField string, spec *esast.RangeAggSpec) (uint64, bool) {
	if spec == nil || spec.Missing == nil || effField == "" || t.Schema == nil {
		return 0, false
	}
	b := t.Schema.ResolveEffectiveField(effField, true)
	if b.ESType != "unsigned_long" && b.DorisType != schema.DorisLargeInt && b.DorisType != schema.DorisLargeIntArray {
		return 0, false
	}
	switch v := spec.Missing.(type) {
	case uint64:
		return v, true
	case int:
		if v >= 0 {
			return uint64(v), true
		}
	case int64:
		if v >= 0 {
			return uint64(v), true
		}
	case json.Number:
		if u, err := strconv.ParseUint(strings.TrimSpace(v.String()), 10, 64); err == nil {
			return u, true
		}
	case string:
		if u, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
			return u, true
		}
	case float64:
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v < 18446744073709551616.0 {
			return uint64(v), true
		}
	}
	return 0, false
}

func buildPointInPolygonSQL(latExpr, lonExpr string, pts [][2]float64) string {
	if len(pts) < 3 {
		return "FALSE"
	}
	minLat, maxLat := 90.0, -90.0
	minLon, maxLon := 180.0, -180.0
	for _, pt := range pts {
		if pt[0] < minLat {
			minLat = pt[0]
		}
		if pt[0] > maxLat {
			maxLat = pt[0]
		}
		if pt[1] < minLon {
			minLon = pt[1]
		}
		if pt[1] > maxLon {
			maxLon = pt[1]
		}
	}
	bboxCond := fmt.Sprintf("(%s >= %s AND %s <= %s AND %s >= %s AND %s <= %s)",
		latExpr, strconv.FormatFloat(minLat, 'f', -1, 64),
		latExpr, strconv.FormatFloat(maxLat, 'f', -1, 64),
		lonExpr, strconv.FormatFloat(minLon, 'f', -1, 64),
		lonExpr, strconv.FormatFloat(maxLon, 'f', -1, 64))
	var edgeCases []string
	n := len(pts)
	for i := 0; i < n; i++ {
		j := (i + n - 1) % n
		latI, lonI := pts[i][0], pts[i][1]
		latJ, lonJ := pts[j][0], pts[j][1]
		if latI == latJ {
			continue
		}
		latIStr := strconv.FormatFloat(latI, 'f', -1, 64)
		lonIStr := strconv.FormatFloat(lonI, 'f', -1, 64)
		latJStr := strconv.FormatFloat(latJ, 'f', -1, 64)
		dLonStr := strconv.FormatFloat(lonJ-lonI, 'f', -1, 64)
		dLatStr := strconv.FormatFloat(latJ-latI, 'f', -1, 64)
		edgeCases = append(edgeCases, fmt.Sprintf(
			"CASE WHEN ((%s > %s) != (%s > %s)) AND (%s <= (%s * (%s - %s) / %s + %s)) THEN 1 ELSE 0 END",
			latIStr, latExpr, latJStr, latExpr, lonExpr, dLonStr, latExpr, latIStr, dLatStr, lonIStr))
	}
	if len(edgeCases) == 0 {
		return bboxCond
	}
	return fmt.Sprintf("(%s AND ((%s) %% 2 = 1))", bboxCond, strings.Join(edgeCases, " + "))
}

func extractGeoShapePolygons(coords any, shapeType string) [][][][2]float64 {
	parseRing := func(rawRing any) [][2]float64 {
		arr, ok := rawRing.([]any)
		if !ok {
			return nil
		}
		var pts [][2]float64
		for _, item := range arr {
			ptArr, ok := item.([]any)
			if !ok || len(ptArr) < 2 {
				continue
			}
			lon, ok1 := toFloat64ForGeo(ptArr[0])
			lat, ok2 := toFloat64ForGeo(ptArr[1])
			if ok1 && ok2 {
				pts = append(pts, [2]float64{lat, lon})
			}
		}
		if len(pts) >= 2 && pts[0][0] == pts[len(pts)-1][0] && pts[0][1] == pts[len(pts)-1][1] {
			pts = pts[:len(pts)-1]
		}
		return pts
	}
	parsePoly := func(polyArr []any) [][][2]float64 {
		if len(polyArr) == 0 {
			return nil
		}
		ext := parseRing(polyArr[0])
		if len(ext) < 3 {
			return nil
		}
		rings := [][][2]float64{ext}
		for _, rawHole := range polyArr[1:] {
			if hole := parseRing(rawHole); len(hole) >= 3 {
				rings = append(rings, hole)
			}
		}
		return rings
	}
	arr, ok := coords.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	var polys [][][][2]float64
	switch shapeType {
	case "polygon":
		if p := parsePoly(arr); len(p) > 0 {
			polys = append(polys, p)
		}
	case "multipolygon":
		for _, polyRaw := range arr {
			if polyArr, ok := polyRaw.([]any); ok {
				if p := parsePoly(polyArr); len(p) > 0 {
					polys = append(polys, p)
				}
			}
		}
	}
	return polys
}

func (t *Transpiler) compileGeoShape(gs *esast.GeoShapeQuery, scoring bool, nctx *nestedCtx) CompiledQuery {
	if gs == nil || gs.Field == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	resolvedField, b := t.resolveFieldInNestedCtx(gs.Field, false, nctx)
	if !t.checkFieldSearchable(resolvedField, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType == "" && gs.IgnoreUnmapped {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if b.ESType != "" && b.ESType != "geo_shape" && b.ESType != "geo_point" && b.ESType != "shape" && b.ESType != "point" {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: failed to find geo_shape field [%s]", resolvedField)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	prevInGG := t.inGeoGridQuery
	t.inGeoGridQuery = true
	defer func() { t.inGeoGridQuery = prevInGG }()
	boost := 1.0
	if gs.Boost != nil {
		boost = *gs.Boost
	}
	scoreSQL := "1.0"
	if scoring && gs.Boost != nil {
		scoreSQL = fmt.Sprintf("%.4f", boost)
	}
	if len(gs.IndexedShape) > 0 {
		w := t.compileExistsPredicate(gs.Field, nctx)
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
	}
	if gs.Shape == nil {
		w := t.compileExistsPredicate(gs.Field, nctx)
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
	}
	rel := strings.ToUpper(strings.TrimSpace(gs.Relation))
	if rel == "" {
		rel = "INTERSECTS"
	}
	shapeType, _ := gs.Shape["type"].(string)
	shapeType = strings.ToLower(strings.TrimSpace(shapeType))

	if shapeType == "geometrycollection" {
		var childShapes []map[string]any
		switch geoms := gs.Shape["geometries"].(type) {
		case []any:
			for _, g := range geoms {
				if gm, ok := g.(map[string]any); ok {
					childShapes = append(childShapes, gm)
				}
			}
		case []map[string]any:
			childShapes = geoms
		}
		if len(childShapes) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		childRel := "INTERSECTS"
		if rel == "CONTAINS" {
			childRel = "CONTAINS"
		}
		var childPreds []string
		for _, cs := range childShapes {
			cp := t.compileGeoShape(&esast.GeoShapeQuery{
				Field:    gs.Field,
				Shape:    cs,
				Relation: childRel,
			}, false, nctx)
			if cp.WhereSQL != "FALSE" {
				childPreds = append(childPreds, cp.WhereSQL)
			} else if rel == "CONTAINS" {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
		}
		if len(childPreds) == 0 {
			if rel == "DISJOINT" {
				w := t.compileExistsPredicate(gs.Field, nctx)
				return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		joinOp := " OR "
		if rel == "CONTAINS" {
			joinOp = " AND "
		}
		combined := childPreds[0]
		if len(childPreds) > 1 {
			combined = "(" + strings.Join(childPreds, joinOp) + ")"
		}
		if rel == "DISJOINT" {
			w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), combined)
			return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
		}
		return CompiledQuery{WhereSQL: combined, SafeWhereSQL: combined, ScoreSQL: scoreSQL}
	}

	if shapeType == "circle" {
		coords, ok := gs.Shape["coordinates"].([]any)
		if !ok || len(coords) < 2 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		cLon, ok1 := toFloat64ForGeo(coords[0])
		cLat, ok2 := toFloat64ForGeo(coords[1])
		if !ok1 || !ok2 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		radiusMeters := 0.0
		if rawRad, hasRad := gs.Shape["radius"]; hasRad && rawRad != nil {
			if _, rm, err := esast.ParseGeoDistanceMeters(rawRad); err == nil {
				radiusMeters = rm
			}
		}
		if rel == "CONTAINS" && radiusMeters > 0 {
			if b.ESType != "geo_shape" && b.ESType != "shape" {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			w := t.compileExistsPredicate(gs.Field, nctx)
			return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
		}
		cLonStr := strconv.FormatFloat(cLon, 'f', -1, 64)
		cLatStr := strconv.FormatFloat(cLat, 'f', -1, 64)
		radStr := strconv.FormatFloat(radiusMeters, 'f', -1, 64)
		posWhere := t.evalGeoPointPredForFieldWithRelationR63(gs.Field, rel, nctx, func(latExpr, lonExpr string) string {
			return fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s) <= %s", lonExpr, latExpr, cLonStr, cLatStr, radStr)
		})
		if rel == "DISJOINT" {
			w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), posWhere)
			return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
		}
		return CompiledQuery{WhereSQL: posWhere, SafeWhereSQL: posWhere, ScoreSQL: scoreSQL}
	}

	if shapeType == "polygon" || shapeType == "multipolygon" {
		polys := extractGeoShapePolygons(gs.Shape["coordinates"], shapeType)
		if len(polys) > 0 {
			if rel == "CONTAINS" {
				if b.ESType != "geo_shape" && b.ESType != "shape" {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
				w := t.compileExistsPredicate(gs.Field, nctx)
				return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
			}
			posWhere := t.evalGeoPointPredForFieldWithRelationR63(gs.Field, rel, nctx, func(latExpr, lonExpr string) string {
				var polyPreds []string
				for _, poly := range polys {
					extCond := buildPointInPolygonSQL(latExpr, lonExpr, poly[0])
					if len(poly) == 1 {
						polyPreds = append(polyPreds, extCond)
					} else {
						var holeConds []string
						holeConds = append(holeConds, extCond)
						for _, hole := range poly[1:] {
							holeConds = append(holeConds, "NOT "+buildPointInPolygonSQL(latExpr, lonExpr, hole))
						}
						polyPreds = append(polyPreds, "("+strings.Join(holeConds, " AND ")+")")
					}
				}
				if len(polyPreds) == 1 {
					return polyPreds[0]
				}
				return "(" + strings.Join(polyPreds, " OR ") + ")"
			})
			if rel == "DISJOINT" {
				w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), posWhere)
				return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
			}
			return CompiledQuery{WhereSQL: posWhere, SafeWhereSQL: posWhere, ScoreSQL: scoreSQL}
		}
	}

	if shapeType == "envelope" {
		if arr, ok := gs.Shape["coordinates"].([]any); ok && len(arr) >= 2 {
			pt0, ok0 := arr[0].([]any)
			pt1, ok1 := arr[1].([]any)
			if ok0 && ok1 && len(pt0) >= 2 && len(pt1) >= 2 {
				lon0, okLon0 := toFloat64ForGeo(pt0[0])
				lat0, okLat0 := toFloat64ForGeo(pt0[1])
				lon1, okLon1 := toFloat64ForGeo(pt1[0])
				lat1, okLat1 := toFloat64ForGeo(pt1[1])
				if okLon0 && okLat0 && okLon1 && okLat1 {
					top, bottom := lat0, lat1
					if top < bottom {
						top, bottom = bottom, top
					}
					if rel == "CONTAINS" && (top != bottom || lon0 != lon1) {
						if b.ESType != "geo_shape" && b.ESType != "shape" {
							return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
						}
						w := t.compileExistsPredicate(gs.Field, nctx)
						return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
					}
					if rel == "WITHIN" {
						topStr := strconv.FormatFloat(top, 'f', -1, 64)
						bottomStr := strconv.FormatFloat(bottom, 'f', -1, 64)
						leftStr := strconv.FormatFloat(lon0, 'f', -1, 64)
						rightStr := strconv.FormatFloat(lon1, 'f', -1, 64)
						withinWhere := t.evalGeoPointPredForFieldWithRelationR63(gs.Field, "WITHIN", nctx, func(latExpr, lonExpr string) string {
							latCond := fmt.Sprintf("%s >= %s AND %s <= %s", latExpr, bottomStr, latExpr, topStr)
							var lonCond string
							if lon0 <= lon1 {
								lonCond = fmt.Sprintf("%s >= %s AND %s <= %s", lonExpr, leftStr, lonExpr, rightStr)
							} else {
								lonCond = fmt.Sprintf("(%s >= %s OR %s <= %s)", lonExpr, leftStr, lonExpr, rightStr)
							}
							return fmt.Sprintf("%s AND %s", latCond, lonCond)
						})
						return CompiledQuery{WhereSQL: withinWhere, SafeWhereSQL: withinWhere, ScoreSQL: scoreSQL}
					}
					bp := t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
						Field:  gs.Field,
						Top:    top,
						Bottom: bottom,
						Left:   lon0,
						Right:  lon1,
						Boost:  gs.Boost,
					}, scoring, nctx)
					if rel == "DISJOINT" {
						w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), bp.WhereSQL)
						return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
					}
					return bp
				}
			}
		}
	}

	if shapeType == "multipoint" {
		if arr, ok := gs.Shape["coordinates"].([]any); ok && len(arr) > 0 {
			var ptPreds []string
			for _, item := range arr {
				ptArr, okPt := item.([]any)
				if !okPt || len(ptArr) < 2 {
					continue
				}
				lon, ok1 := toFloat64ForGeo(ptArr[0])
				lat, ok2 := toFloat64ForGeo(ptArr[1])
				if !ok1 || !ok2 {
					continue
				}
				bp := t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
					Field:  gs.Field,
					Top:    lat,
					Bottom: lat,
					Left:   lon,
					Right:  lon,
				}, false, nctx)
				if bp.WhereSQL != "FALSE" {
					ptPreds = append(ptPreds, bp.WhereSQL)
				} else if rel == "CONTAINS" {
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
			}
			if len(ptPreds) == 0 {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			joinOp := " OR "
			if rel == "CONTAINS" {
				joinOp = " AND "
			}
			combined := ptPreds[0]
			if len(ptPreds) > 1 {
				combined = "(" + strings.Join(ptPreds, joinOp) + ")"
			}
			if rel == "DISJOINT" {
				w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), combined)
				return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
			}
			return CompiledQuery{WhereSQL: combined, SafeWhereSQL: combined, ScoreSQL: scoreSQL}
		}
	}

	var minLat, maxLat, minLon, maxLon float64
	hasCoords := false
	var visitCoords func(v any)
	visitCoords = func(v any) {
		switch arr := v.(type) {
		case []any:
			if len(arr) >= 2 {
				if lon, ok1 := toFloat64ForGeo(arr[0]); ok1 {
					if lat, ok2 := toFloat64ForGeo(arr[1]); ok2 {
						if !hasCoords {
							minLat, maxLat = lat, lat
							minLon, maxLon = lon, lon
							hasCoords = true
							return
						}
						if lat < minLat {
							minLat = lat
						}
						if lat > maxLat {
							maxLat = lat
						}
						if lon < minLon {
							minLon = lon
						}
						if lon > maxLon {
							maxLon = lon
						}
						return
					}
				}
			}
			for _, child := range arr {
				visitCoords(child)
			}
		}
	}
	visitCoords(gs.Shape["coordinates"])
	if hasCoords {
		if rel == "CONTAINS" && (minLat != maxLat || minLon != maxLon) {
			if b.ESType != "geo_shape" && b.ESType != "shape" {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			w := t.compileExistsPredicate(gs.Field, nctx)
			return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
		}
		bp := t.compileGeoBoundingBox(&esast.GeoBoundingBoxQuery{
			Field:  gs.Field,
			Top:    maxLat,
			Bottom: minLat,
			Left:   minLon,
			Right:  maxLon,
			Boost:  gs.Boost,
		}, scoring, nctx)
		if rel == "DISJOINT" {
			w := fmt.Sprintf("(%s AND NOT (%s))", t.compileExistsPredicate(gs.Field, nctx), bp.WhereSQL)
			return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
		}
		return bp
	}
	w := t.compileExistsPredicate(gs.Field, nctx)
	return CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: scoreSQL}
}

func toFloat64ForGeo(v any) (float64, bool) {
	switch nv := v.(type) {
	case float64:
		return nv, !math.IsNaN(nv) && !math.IsInf(nv, 0)
	case int:
		return float64(nv), true
	case int64:
		return float64(nv), true
	case json.Number:
		if f, err := nv.Float64(); err == nil {
			return f, !math.IsNaN(f) && !math.IsInf(f, 0)
		}
	}
	return 0, false
}

func (t *Transpiler) compileWrapperQuery(w *esast.WrapperQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if w == nil || (w.Decoded == nil && strings.TrimSpace(w.Query) == "") {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	var inner *esast.Query
	if w.Decoded != nil {
		inner = w.Decoded
	} else {
		qTrim := strings.TrimSpace(w.Query)
		decoded, err := base64.StdEncoding.DecodeString(qTrim)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(qTrim)
			if err != nil {
				if strings.HasPrefix(qTrim, "{") {
					decoded = []byte(qTrim)
				} else {
					if t.searchErr == nil {
						t.searchErr = fmt.Errorf("parsing_exception: [wrapper] failed to decode base64 query: %w", err)
					}
					return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
				}
			}
		}
		var parsed esast.Query
		if err := json.Unmarshal(decoded, &parsed); err != nil {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("wrapper query decoded payload is invalid query JSON: %w", err)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		inner = &parsed
	}
	cp := t.CompileQuery(inner, inScoring, nctx)
	if w.Boost != nil && inScoring {
		if *w.Boost == 0 {
			cp.ScoreSQL = "0.0"
		} else if *w.Boost != 1.0 && cp.ScoreSQL != "0.0" {
			cp.ScoreSQL = fmt.Sprintf("(%s * %g)", cp.ScoreSQL, *w.Boost)
		}
	}
	return cp
}

func (t *Transpiler) compilePinnedQuery(p *esast.PinnedQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if p == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	var pinnedIDs []any
	var pinnedRanks []int
	if len(p.Docs) > 0 && t.Schema != nil && t.Schema.IndexName != "" {
		rankIdx := 0
		for _, id := range p.IDs {
			if id != "" {
				pinnedIDs = append(pinnedIDs, id)
				pinnedRanks = append(pinnedRanks, rankIdx)
			}
			rankIdx++
		}
		for _, d := range p.Docs {
			idxVal, okIdx := d["_index"]
			if (!okIdx || idxVal == nil) || strings.TrimSpace(fmt.Sprintf("%v", idxVal)) == t.Schema.IndexName {
				if idVal, okID := d["_id"]; okID && idVal != nil {
					if s := strings.TrimSpace(fmt.Sprintf("%v", idVal)); s != "" {
						pinnedIDs = append(pinnedIDs, s)
						pinnedRanks = append(pinnedRanks, rankIdx)
					}
				}
			}
			rankIdx++
		}
	} else {
		for idx, id := range p.EffectiveIDs() {
			if id != "" {
				pinnedIDs = append(pinnedIDs, id)
				pinnedRanks = append(pinnedRanks, idx)
			}
		}
	}
	pinnedPred := "FALSE"
	if len(pinnedIDs) > 0 {
		pinnedPred = t.compileTermsPredicateWithCI("_id", pinnedIDs, false, nctx)
	}
	orgCP := CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	if p.Organic != nil {
		orgCP = t.CompileQuery(p.Organic, inScoring, nctx)
	}
	var whereSQL, safeWhereSQL string
	switch {
	case pinnedPred == "FALSE":
		whereSQL = orgCP.WhereSQL
		safeWhereSQL = orgCP.EffectiveSafeWhere()
	case orgCP.WhereSQL == "FALSE":
		whereSQL = pinnedPred
		safeWhereSQL = pinnedPred
	case orgCP.WhereSQL == "1=1" || orgCP.WhereSQL == "TRUE":
		whereSQL = "TRUE"
		safeWhereSQL = "TRUE"
	default:
		whereSQL = fmt.Sprintf("(%s OR %s)", pinnedPred, orgCP.WhereSQL)
		safeWhereSQL = fmt.Sprintf("(%s OR %s)", pinnedPred, orgCP.EffectiveSafeWhere())
	}
	scoreSQL := "0.0"
	if inScoring {
		boost := 1.0
		if p.Boost != nil {
			boost = *p.Boost
		}
		if boost == 0 {
			scoreSQL = "0.0"
		} else if pinnedPred != "FALSE" {
			var rankCases []string
			for i, id := range pinnedIDs {
				rankWeight := 1000000.0 - float64(pinnedRanks[i])*1000.0
				if rankWeight < 1000.0 {
					rankWeight = 1000.0
				}
				rankCases = append(rankCases, fmt.Sprintf("WHEN `_id` = %s THEN %g", quoteValue(id), rankWeight*boost))
			}
			fallbackScore := orgCP.ScoreSQL
			if fallbackScore == "" {
				fallbackScore = "0.0"
			}
			scoreSQL = fmt.Sprintf("(CASE %s ELSE %s END)", strings.Join(rankCases, " "), fallbackScore)
		} else {
			scoreSQL = orgCP.ScoreSQL
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreSQL, UsesFulltextMatch: orgCP.UsesFulltextMatch}
}

func resolvePathInMLTMap(m map[string]any, path string) (any, bool) {
	if v, ok := m[path]; ok {
		return v, true
	}
	parts := strings.Split(path, ".")
	if len(parts) <= 1 {
		return nil, false
	}
	var cur any = m
	for _, p := range parts {
		cm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := cm[p]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func extractMLTLikeTexts(v any, fields []string) ([]string, []string) {
	var texts []string
	var excludedIDs []string
	seenIDs := make(map[string]bool)

	var appendValueTexts func(val any)
	appendValueTexts = func(val any) {
		switch tv := val.(type) {
		case string:
			if strings.TrimSpace(tv) != "" {
				texts = append(texts, tv)
			}
		case []string:
			for _, s := range tv {
				if strings.TrimSpace(s) != "" {
					texts = append(texts, s)
				}
			}
		case []any:
			for _, item := range tv {
				appendValueTexts(item)
			}
		case map[string]any:
			keys := sortedMapKeys(tv)
			for _, k := range keys {
				appendValueTexts(tv[k])
			}
		}
	}

	hasExplicitFields := len(fields) > 0 && (len(fields) != 1 || (fields[0] != "_all_text" && fields[0] != "*"))

	var collect func(item any)
	collect = func(item any) {
		switch lv := item.(type) {
		case string:
			if strings.TrimSpace(lv) != "" {
				texts = append(texts, lv)
			}
		case []string:
			for _, s := range lv {
				collect(s)
			}
		case []any:
			for _, sub := range lv {
				collect(sub)
			}
		case map[string]any:
			if rawID, hasID := lv["_id"]; hasID && rawID != nil {
				idStr := strings.TrimSpace(fmt.Sprintf("%v", rawID))
				if idStr != "" && !seenIDs[idStr] {
					seenIDs[idStr] = true
					excludedIDs = append(excludedIDs, idStr)
				}
			}
			var docMap map[string]any
			if dm, ok := lv["doc"].(map[string]any); ok {
				docMap = dm
			} else if sm, ok := lv["_source"].(map[string]any); ok {
				docMap = sm
			}
			if docMap != nil {
				itemFields := fields
				itemHasExplicit := hasExplicitFields
				if rawF, hasF := lv["fields"]; hasF && rawF != nil {
					var overrideFields []string
					switch fv := rawF.(type) {
					case []string:
						for _, s := range fv {
							if strings.TrimSpace(s) != "" {
								overrideFields = append(overrideFields, strings.TrimSpace(s))
							}
						}
					case []any:
						for _, elem := range fv {
							if s, ok := elem.(string); ok && strings.TrimSpace(s) != "" {
								overrideFields = append(overrideFields, strings.TrimSpace(s))
							}
						}
					case string:
						if strings.TrimSpace(fv) != "" {
							overrideFields = append(overrideFields, strings.TrimSpace(fv))
						}
					}
					if len(overrideFields) > 0 {
						itemFields = overrideFields
						itemHasExplicit = len(itemFields) > 0 && (len(itemFields) != 1 || (itemFields[0] != "_all_text" && itemFields[0] != "*"))
					}
				}
				if itemHasExplicit {
					for _, f := range itemFields {
						cleanF, _ := parseFieldBoost(f, 1.0)
						if fv, ok := resolvePathInMLTMap(docMap, cleanF); ok {
							appendValueTexts(fv)
						}
					}
				} else {
					appendValueTexts(docMap)
				}
			}
		}
	}
	collect(v)
	return texts, excludedIDs
}

func (t *Transpiler) compileMoreLikeThis(mlt *esast.MoreLikeThisQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	return t.compileMoreLikeThisRound61(mlt, inScoring, nctx)
}

func (t *Transpiler) compileIntervalsQuery(iq map[string]esast.IntervalsRule, inScoring bool, nctx *nestedCtx) CompiledQuery {
	keys := sortedMapKeys(iq)
	var preds, safePreds, scores []string
	usesFT := false
	for _, field := range keys {
		rule := iq[field]
		cp := t.compileIntervalsRule(field, rule, inScoring, nctx)
		preds = append(preds, cp.WhereSQL)
		safePreds = append(safePreds, cp.EffectiveSafeWhere())
		usesFT = usesFT || cp.UsesFulltextMatch
		if inScoring && cp.ScoreSQL != "0.0" {
			scores = append(scores, cp.ScoreSQL)
		}
	}
	if len(preds) == 0 {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	whereSQL := preds[0]
	safeWhereSQL := safePreds[0]
	if len(preds) > 1 {
		whereSQL = "(" + strings.Join(preds, " AND ") + ")"
		safeWhereSQL = "(" + strings.Join(safePreds, " AND ") + ")"
	}
	scoreSQL := "0.0"
	if inScoring {
		if len(scores) == 1 {
			scoreSQL = scores[0]
		} else if len(scores) > 1 {
			scoreSQL = "(" + strings.Join(scores, " + ") + ")"
		} else if whereSQL != "FALSE" {
			scoreSQL = "1.0"
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreSQL, UsesFulltextMatch: usesFT}
}

func (t *Transpiler) compileIntervalsRule(field string, rule esast.IntervalsRule, inScoring bool, nctx *nestedCtx) CompiledQuery {
	boost := 1.0
	if rule.Boost != nil {
		boost = *rule.Boost
	}
	var cp CompiledQuery
	switch {
	case rule.Match != nil:
		targetField := field
		hasUseField := strings.TrimSpace(rule.Match.UseField) != ""
		if hasUseField {
			targetField = strings.TrimSpace(rule.Match.UseField)
		}
		rf, rb := t.resolveFieldInNestedCtx(targetField, false, nctx)
		if !t.checkFieldPositionalSearchable(rf, rb) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		effAn := t.effectiveQueryAnalyzerName(rb, rule.Match.Analyzer)
		if t.hasCustomQueryAnalysis(effAn) {
			// `EvaluateIntervalsRuleWithFieldLookup` evaluates exact stemmed/custom token streams in Go;
			// avoid rejecting un-stemmed column text (e.g. `"dogs"` vs stemmed `"dog"` in `70_intervals.yml :: Test use_field`).
			w := t.compileExistsPredicate(targetField, nctx)
			sc := "0.0"
			if inScoring && boost != 0 && w != "FALSE" {
				sc = fmt.Sprintf("%g", boost)
			}
			cp = CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: sc}
		} else {
			op := "and"
			if !rule.Match.Ordered && rule.Match.MaxGaps != nil && *rule.Match.MaxGaps != 0 {
				op = "or"
			}
			if rule.Match.Ordered && rule.Match.MaxGaps != nil && *rule.Match.MaxGaps >= 0 {
				slop := 0
				if *rule.Match.MaxGaps > 0 {
					slop = *rule.Match.MaxGaps
				}
				cp = t.compileMatchPhraseField(targetField, rule.Match.Query, slop, boost, false, inScoring, nctx)
			} else {
				cp = t.compileMatchField(targetField, rule.Match.Query, op, boost, inScoring, nctx)
			}
		}
		if rule.Match.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.Match.Filter, inScoring, nctx)
		}
	case rule.Prefix != nil:
		targetField := field
		if strings.TrimSpace(rule.Prefix.UseField) != "" {
			targetField = strings.TrimSpace(rule.Prefix.UseField)
		}
		rf, rb := t.resolveFieldInNestedCtx(targetField, false, nctx)
		if !t.checkFieldPositionalSearchable(rf, rb) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		cp = t.compileMatchPhraseField(targetField, rule.Prefix.Prefix, 0, boost, true, inScoring, nctx)
		if rule.Prefix.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.Prefix.Filter, inScoring, nctx)
		}
	case rule.Wildcard != nil:
		targetField := field
		if strings.TrimSpace(rule.Wildcard.UseField) != "" {
			targetField = strings.TrimSpace(rule.Wildcard.UseField)
		}
		rf, rb := t.resolveFieldInNestedCtx(targetField, false, nctx)
		if !t.checkFieldPositionalSearchable(rf, rb) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		w := t.compileWildcardPredicate(targetField, rule.Wildcard.Pattern, true, nctx)
		sc := "0.0"
		if inScoring && boost != 0 && w != "FALSE" {
			sc = fmt.Sprintf("%g", boost)
		}
		cp = CompiledQuery{WhereSQL: w, SafeWhereSQL: w, ScoreSQL: sc}
		if rule.Wildcard.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.Wildcard.Filter, inScoring, nctx)
		}
	case rule.Fuzzy != nil:
		targetField := field
		if strings.TrimSpace(rule.Fuzzy.UseField) != "" {
			targetField = strings.TrimSpace(rule.Fuzzy.UseField)
		}
		rf, rb := t.resolveFieldInNestedCtx(targetField, false, nctx)
		if !t.checkFieldPositionalSearchable(rf, rb) {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		fuzz := any("AUTO")
		if rule.Fuzzy.Fuzziness != nil {
			fuzz = rule.Fuzzy.Fuzziness
		}
		cp = t.compileFuzzyFieldWithOpts(targetField, rule.Fuzzy.Term, "or", fuzz, false, rule.Fuzzy.PrefixLength, rule.Fuzzy.Transpositions, boost, inScoring, nctx)
		if rule.Fuzzy.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.Fuzzy.Filter, inScoring, nctx)
		}
	case rule.AllOf != nil:
		var subPreds, safePreds []string
		usesFT := false
		for _, sub := range rule.AllOf.Intervals {
			scp := t.compileIntervalsRule(field, sub, false, nctx)
			subPreds = append(subPreds, scp.WhereSQL)
			safePreds = append(safePreds, scp.EffectiveSafeWhere())
			usesFT = usesFT || scp.UsesFulltextMatch
		}
		w, sw := "FALSE", "FALSE"
		if len(subPreds) == 1 {
			w, sw = subPreds[0], safePreds[0]
		} else if len(subPreds) > 1 {
			w = "(" + strings.Join(subPreds, " AND ") + ")"
			sw = "(" + strings.Join(safePreds, " AND ") + ")"
		}
		sc := "0.0"
		if inScoring && boost != 0 && w != "FALSE" {
			sc = fmt.Sprintf("%g", boost)
		}
		cp = CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: usesFT}
		if rule.AllOf.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.AllOf.Filter, inScoring, nctx)
		}
	case rule.AnyOf != nil:
		var subPreds, safePreds []string
		usesFT := false
		for _, sub := range rule.AnyOf.Intervals {
			scp := t.compileIntervalsRule(field, sub, false, nctx)
			if scp.WhereSQL != "FALSE" {
				subPreds = append(subPreds, scp.WhereSQL)
				safePreds = append(safePreds, scp.EffectiveSafeWhere())
				usesFT = usesFT || scp.UsesFulltextMatch
			}
		}
		w, sw := "FALSE", "FALSE"
		if len(subPreds) == 1 {
			w, sw = subPreds[0], safePreds[0]
		} else if len(subPreds) > 1 {
			w = "(" + strings.Join(subPreds, " OR ") + ")"
			sw = "(" + strings.Join(safePreds, " OR ") + ")"
		}
		sc := "0.0"
		if inScoring && boost != 0 && w != "FALSE" {
			sc = fmt.Sprintf("%g", boost)
		}
		cp = CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: usesFT}
		if rule.AnyOf.Filter != nil {
			cp = t.applyIntervalsFilter(field, cp, rule.AnyOf.Filter, inScoring, nctx)
		}
	default:
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	return cp
}

func (t *Transpiler) applyIntervalsFilter(field string, base CompiledQuery, f *esast.IntervalsFilter, _ bool, nctx *nestedCtx) CompiledQuery {
	if f == nil || base.WhereSQL == "FALSE" {
		return base
	}
	conds := []string{base.WhereSQL}
	safeConds := []string{base.EffectiveSafeWhere()}
	for _, posRule := range []*esast.IntervalsRule{f.Containing, f.ContainedBy, f.Overlapping, f.After, f.Before} {
		if posRule != nil {
			p := t.compileIntervalsRule(field, *posRule, false, nctx)
			conds = append(conds, p.WhereSQL)
			safeConds = append(safeConds, p.EffectiveSafeWhere())
			base.UsesFulltextMatch = base.UsesFulltextMatch || p.UsesFulltextMatch
		}
	}
	// Validate any nested field references inside negative rules (`not_containing`, `not_contained_by`, `not_overlapping`),
	// without emitting document-level `NOT (...)` in the SQL prefilter (since another span in the same document may satisfy the rule!).
	for _, negRule := range []*esast.IntervalsRule{f.NotContaining, f.NotContainedBy, f.NotOverlapping} {
		if negRule != nil {
			_ = t.compileIntervalsRule(field, *negRule, false, nctx)
		}
	}
	if len(conds) > 1 {
		base.WhereSQL = "(" + strings.Join(conds, " AND ") + ")"
		base.SafeWhereSQL = "(" + strings.Join(safeConds, " AND ") + ")"
	}
	return base
}

func (t *Transpiler) compileSpanQuery(q *esast.Query, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if q == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	prevSpan := t.inSpanQuery
	t.inSpanQuery = true
	defer func() { t.inSpanQuery = prevSpan }()
	switch {
	case len(q.SpanTerm) > 0:
		keys := sortedMapKeys(q.SpanTerm)
		var preds, safePreds, scores []string
		usesFT := false
		for _, field := range keys {
			st := q.SpanTerm[field]
			boost := st.Boost
			_, b := t.resolveFieldInNestedCtx(field, false, nctx)
			if !t.checkSpanFieldNotMatchOnlyText(field, b) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			var w, sw string
			if b.ESType == "text" || b.ESType == "match_only_text" || b.ESType == "search_as_you_type" || b.ESType == "annotated-text" {
				mc := t.compileMatchField(field, fmt.Sprintf("%v", st.Value), "and", boost, false, nctx)
				w = mc.WhereSQL
				sw = mc.EffectiveSafeWhere()
				usesFT = usesFT || mc.UsesFulltextMatch
			} else {
				w = t.compileTermPredicate(field, st.Value, st.CaseInsensitive, nctx)
				sw = w
			}
			preds = append(preds, w)
			safePreds = append(safePreds, sw)
			if inScoring && boost != 0 && w != "FALSE" {
				scores = append(scores, fmt.Sprintf("%g", boost))
			}
		}
		whereSQL := strings.Join(preds, " AND ")
		safeWhereSQL := strings.Join(safePreds, " AND ")
		scoreSQL := "0.0"
		if inScoring && len(scores) > 0 {
			scoreSQL = strings.Join(scores, " + ")
		}
		return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: safeWhereSQL, ScoreSQL: scoreSQL, UsesFulltextMatch: usesFT}

	case q.SpanNear != nil:
		if len(q.SpanNear.Clauses) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		boost := 1.0
		if q.SpanNear.Boost != nil {
			boost = *q.SpanNear.Boost
		}
		commonField := ""
		allSameFieldTerms := true
		var termStrs []string
		for _, cl := range q.SpanNear.Clauses {
			if len(cl.SpanTerm) != 1 {
				allSameFieldTerms = false
				break
			}
			for f, st := range cl.SpanTerm {
				if f == "" || (commonField != "" && f != commonField) {
					allSameFieldTerms = false
					break
				}
				commonField = f
				termStrs = append(termStrs, fmt.Sprintf("%v", st.Value))
			}
			if !allSameFieldTerms {
				break
			}
		}
		if allSameFieldTerms && commonField != "" && len(termStrs) > 0 {
			_, b := t.resolveFieldInNestedCtx(commonField, false, nctx)
			if !t.checkSpanFieldNotMatchOnlyText(commonField, b) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
			slop := q.SpanNear.Slop
			if q.SpanNear.InOrder != nil && !*q.SpanNear.InOrder && slop == 0 {
				slop = 1
			}
			cp := t.compileMatchPhraseField(commonField, strings.Join(termStrs, " "), slop, boost, false, inScoring, nctx)
			if q.SpanNear.Boost != nil && *q.SpanNear.Boost == 0 {
				cp.ScoreSQL = "0.0"
			}
			return cp
		}
		var preds, safePreds []string
		usesFT := false
		for _, cl := range q.SpanNear.Clauses {
			clCopy := cl
			cp := t.compileSpanQuery(&clCopy, false, nctx)
			preds = append(preds, cp.WhereSQL)
			safePreds = append(safePreds, cp.EffectiveSafeWhere())
			usesFT = usesFT || cp.UsesFulltextMatch
		}
		w := "(" + strings.Join(preds, " AND ") + ")"
		sw := "(" + strings.Join(safePreds, " AND ") + ")"
		if len(preds) == 1 {
			w, sw = preds[0], safePreds[0]
		}
		sc := "0.0"
		if inScoring && boost != 0 && w != "FALSE" {
			sc = fmt.Sprintf("%g", boost)
		}
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: usesFT}

	case q.SpanOr != nil:
		var preds, safePreds []string
		usesFT := false
		for _, cl := range q.SpanOr.Clauses {
			clCopy := cl
			cp := t.compileSpanQuery(&clCopy, false, nctx)
			if cp.WhereSQL != "FALSE" {
				preds = append(preds, cp.WhereSQL)
				safePreds = append(safePreds, cp.EffectiveSafeWhere())
				usesFT = usesFT || cp.UsesFulltextMatch
			}
		}
		if len(preds) == 0 {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		w := "(" + strings.Join(preds, " OR ") + ")"
		sw := "(" + strings.Join(safePreds, " OR ") + ")"
		if len(preds) == 1 {
			w, sw = preds[0], safePreds[0]
		}
		boost := 1.0
		if q.SpanOr.Boost != nil {
			boost = *q.SpanOr.Boost
		}
		sc := "0.0"
		if inScoring && boost != 0 && w != "FALSE" {
			sc = fmt.Sprintf("%g", boost)
		}
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: usesFT}

	case q.SpanNot != nil:
		if q.SpanNot.Include == nil || q.SpanNot.Exclude == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		inc := t.compileSpanQuery(q.SpanNot.Include, false, nctx)
		exc := t.compileSpanQuery(q.SpanNot.Exclude, false, nctx)
		if inc.WhereSQL == "FALSE" {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		w, sw := inc.WhereSQL, inc.EffectiveSafeWhere()
		if exc.WhereSQL != "FALSE" {
			var negExc string
			if exc.UsesFulltextMatch || strings.Contains(exc.WhereSQL, "MATCH_") || strings.Contains(exc.WhereSQL, "SEARCH(") {
				negExc = negateFulltextWhereSQL(exc.WhereSQL)
			} else {
				negExc = fmt.Sprintf("NOT COALESCE(%s, FALSE)", exc.WhereSQL)
			}
			var negSafeExc string
			excSafe := exc.EffectiveSafeWhere()
			if strings.Contains(excSafe, "MATCH_") || strings.Contains(excSafe, "SEARCH(") {
				negSafeExc = negateFulltextWhereSQL(excSafe)
			} else {
				negSafeExc = fmt.Sprintf("NOT COALESCE(%s, FALSE)", excSafe)
			}
			w = fmt.Sprintf("(%s AND %s)", inc.WhereSQL, negExc)
			sw = fmt.Sprintf("(%s AND %s)", inc.EffectiveSafeWhere(), negSafeExc)
		}
		boost := 1.0
		if q.SpanNot.Boost != nil {
			boost = *q.SpanNot.Boost
		}
		sc := "0.0"
		if inScoring && boost != 0 {
			sc = fmt.Sprintf("%g", boost)
		}
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: inc.UsesFulltextMatch || exc.UsesFulltextMatch}

	case q.SpanFirst != nil:
		if q.SpanFirst.Match == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		cp := t.compileSpanQuery(q.SpanFirst.Match, inScoring, nctx)
		if q.SpanFirst.Boost != nil && inScoring {
			if *q.SpanFirst.Boost == 0 {
				cp.ScoreSQL = "0.0"
			} else {
				cp.ScoreSQL = fmt.Sprintf("%g", *q.SpanFirst.Boost)
			}
		}
		return cp

	case q.SpanMulti != nil:
		if q.SpanMulti.Match == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		for _, fld := range spanMultiTargetFields(q.SpanMulti.Match) {
			_, b := t.resolveFieldInNestedCtx(fld, false, nctx)
			if !t.checkSpanFieldNotMatchOnlyText(fld, b) {
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
		}
		cp := t.CompileQuery(q.SpanMulti.Match, inScoring, nctx)
		if q.SpanMulti.Boost != nil && inScoring {
			if *q.SpanMulti.Boost == 0 {
				cp.ScoreSQL = "0.0"
			} else {
				cp.ScoreSQL = fmt.Sprintf("%g", *q.SpanMulti.Boost)
			}
		}
		return cp

	case q.SpanContaining != nil:
		if q.SpanContaining.Big == nil || q.SpanContaining.Little == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		big := t.compileSpanQuery(q.SpanContaining.Big, false, nctx)
		lit := t.compileSpanQuery(q.SpanContaining.Little, false, nctx)
		if big.WhereSQL == "FALSE" || lit.WhereSQL == "FALSE" {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		w := fmt.Sprintf("(%s AND %s)", big.WhereSQL, lit.WhereSQL)
		sw := fmt.Sprintf("(%s AND %s)", big.EffectiveSafeWhere(), lit.EffectiveSafeWhere())
		boost := 1.0
		if q.SpanContaining.Boost != nil {
			boost = *q.SpanContaining.Boost
		}
		sc := "0.0"
		if inScoring && boost != 0 {
			sc = fmt.Sprintf("%g", boost)
		}
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: big.UsesFulltextMatch || lit.UsesFulltextMatch}

	case q.SpanWithin != nil:
		if q.SpanWithin.Big == nil || q.SpanWithin.Little == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		big := t.compileSpanQuery(q.SpanWithin.Big, false, nctx)
		lit := t.compileSpanQuery(q.SpanWithin.Little, false, nctx)
		if big.WhereSQL == "FALSE" || lit.WhereSQL == "FALSE" {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		w := fmt.Sprintf("(%s AND %s)", big.WhereSQL, lit.WhereSQL)
		sw := fmt.Sprintf("(%s AND %s)", big.EffectiveSafeWhere(), lit.EffectiveSafeWhere())
		boost := 1.0
		if q.SpanWithin.Boost != nil {
			boost = *q.SpanWithin.Boost
		}
		sc := "0.0"
		if inScoring && boost != 0 {
			sc = fmt.Sprintf("%g", boost)
		}
		return CompiledQuery{WhereSQL: w, SafeWhereSQL: sw, ScoreSQL: sc, UsesFulltextMatch: big.UsesFulltextMatch || lit.UsesFulltextMatch}

	case q.FieldMaskingSpan != nil:
		if q.FieldMaskingSpan.Query == nil {
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		return t.compileSpanQuery(q.FieldMaskingSpan.Query, inScoring, nctx)
	}
	return t.CompileQuery(q, inScoring, nctx)
}

func (t *Transpiler) compileRankFeature(rf *esast.RankFeatureQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if rf == nil || strings.TrimSpace(rf.Field) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	field, b, nullVal := t.resolveRankFeatureBindingAndNullValue(rf.Field, nctx)
	if !t.checkFieldSearchable(field, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if t.Schema != nil && len(t.Schema.Fields) > 0 && b.ESType != "" && b.ESType != "rank_feature" && b.ESType != "rank_features" {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: [rank_feature] query only works on [rank_feature] or [rank_features] fields, not [%s]", b.ESType)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	positiveImpact := b.EffectivePositiveScoreImpact()
	if !positiveImpact && rf.Log != nil {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("illegal_argument_exception: [rank_feature] Function [log] cannot be used when [positive_score_impact] is false on field [%s]", rf.Field)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if rf.Log != nil {
		if rawSF, hasSF := rf.Log["scaling_factor"]; hasSF {
			if s, ok := toFloat64ForGeo(rawSF); !ok || s < 1.0 || math.IsNaN(s) || math.IsInf(s, 0) {
				if t.searchErr == nil {
					t.searchErr = fmt.Errorf("illegal_argument_exception: [rank_feature.log.scaling_factor] must be >= 1, got [%v]", rawSF)
				}
				return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
			}
		}
	}
	col := t.sqlTypedColumnRef(field, 0.5, false, nctx)
	whereSQL := fmt.Sprintf("(%s IS NOT NULL AND %s > 0)", col, col)
	effDoubleExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", col)
	if nullVal != nil && *nullVal > 0 {
		nvLit := strconv.FormatFloat(*nullVal, 'g', -1, 64)
		whereSQL = fmt.Sprintf("(%s IS NULL OR %s > 0)", col, col)
		effDoubleExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", col, nvLit)
	}
	scoreSQL := "0.0"
	if inScoring {
		boost := 1.0
		if rf.Boost != nil {
			boost = *rf.Boost
		}
		if boost != 0 {
			if positiveImpact {
				numExpr := fmt.Sprintf("GREATEST(COALESCE(%s, 0.0), 0.0)", effDoubleExpr)
				var posFormula string
				switch {
				case rf.Saturation != nil:
					pivot := 1.0
					if p, ok := toFloat64ForGeo(rf.Saturation["pivot"]); ok && p > 0 {
						pivot = p
					}
					posFormula = fmt.Sprintf("(%g * (%s / (%s + %g)))", boost, numExpr, numExpr, pivot)
				case rf.Log != nil:
					sf := 1.0
					if s, ok := toFloat64ForGeo(rf.Log["scaling_factor"]); ok && s >= 1.0 {
						sf = s
					}
					posFormula = fmt.Sprintf("(%g * LN(%g + %s))", boost, sf, numExpr)
				case rf.Sigmoid != nil:
					pivot := 1.0
					if p, ok := toFloat64ForGeo(rf.Sigmoid["pivot"]); ok && p > 0 {
						pivot = p
					}
					exp := 1.0
					if e, ok := toFloat64ForGeo(rf.Sigmoid["exponent"]); ok && e > 0 {
						exp = e
					}
					posFormula = fmt.Sprintf("(%g * (POW(%s, %g) / (POW(%s, %g) + POW(%g, %g))))", boost, numExpr, exp, numExpr, exp, pivot, exp)
				case rf.Linear != nil:
					posFormula = fmt.Sprintf("(%g * %s)", boost, numExpr)
				default:
					posFormula = fmt.Sprintf("(%g * (%s / (%s + 1.0)))", boost, numExpr, numExpr)
				}
				if nullVal != nil && *nullVal > 0 {
					scoreSQL = fmt.Sprintf("(CASE WHEN %s > 0 THEN %s ELSE 0.0 END)", effDoubleExpr, posFormula)
				} else {
					scoreSQL = fmt.Sprintf("(CASE WHEN %s IS NOT NULL AND %s > 0 THEN %s ELSE 0.0 END)", col, effDoubleExpr, posFormula)
				}
			} else {
				valExpr := effDoubleExpr
				var invFormula string
				switch {
				case rf.Saturation != nil:
					pivot := 1.0
					if p, ok := toFloat64ForGeo(rf.Saturation["pivot"]); ok && p > 0 {
						pivot = p
					}
					invFormula = fmt.Sprintf("(%g * (%g / (%s + %g)))", boost, pivot, valExpr, pivot)
				case rf.Sigmoid != nil:
					pivot := 1.0
					if p, ok := toFloat64ForGeo(rf.Sigmoid["pivot"]); ok && p > 0 {
						pivot = p
					}
					exp := 1.0
					if e, ok := toFloat64ForGeo(rf.Sigmoid["exponent"]); ok && e > 0 {
						exp = e
					}
					invFormula = fmt.Sprintf("(%g * (POW(%g, %g) / (POW(%s, %g) + POW(%g, %g))))", boost, pivot, exp, valExpr, exp, pivot, exp)
				case rf.Linear != nil:
					invFormula = fmt.Sprintf("(%g * (1.0 / %s))", boost, valExpr)
				default:
					invFormula = fmt.Sprintf("(%g * (1.0 / (%s + 1.0)))", boost, valExpr)
				}
				if nullVal != nil && *nullVal > 0 {
					scoreSQL = fmt.Sprintf("(CASE WHEN %s > 0 THEN %s ELSE 0.0 END)", valExpr, invFormula)
				} else {
					scoreSQL = fmt.Sprintf("(CASE WHEN %s IS NOT NULL AND %s > 0 THEN %s ELSE 0.0 END)", col, valExpr, invFormula)
				}
			}
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: whereSQL, ScoreSQL: scoreSQL}
}

func (t *Transpiler) compileDistanceFeature(df *esast.DistanceFeatureQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if df == nil || strings.TrimSpace(df.Field) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	field, b := t.resolveFieldInNestedCtx(df.Field, false, nctx)
	if !t.checkFieldSearchable(field, b) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if t.Schema != nil && len(t.Schema.Fields) > 0 && b.ESType != "" && b.ESType != "date" && b.ESType != "date_nanos" && b.ESType != "geo_point" {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("query_shard_exception: [distance_feature] query only works on [date], [date_nanos], or [geo_point] fields, not [%s]", b.ESType)
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	whereSQL := t.compileExistsPredicate(df.Field, nctx)
	scoreSQL := "0.0"
	if inScoring {
		boost := 1.0
		if df.Boost != nil {
			boost = *df.Boost
		}
		if boost != 0 {
			isGeo := b.ESType == "geo_point"
			if !isGeo && b.ESType == "" {
				if _, _, errG := esast.ParseGeoPoint(df.Origin); errG == nil {
					if _, _, errP := esast.ParseGeoDistanceMeters(df.Pivot); errP == nil {
						isGeo = true
					}
				}
			}
			if isGeo {
				if origLat, origLon, err := esast.ParseGeoPoint(df.Origin); err == nil {
					_, pivotM, err2 := esast.ParseGeoDistanceMeters(df.Pivot)
					if err2 != nil || pivotM <= 0 {
						pivotM = 1000.0
					}
					tLonStr := strconv.FormatFloat(origLon, 'f', -1, 64)
					tLatStr := strconv.FormatFloat(origLat, 'f', -1, 64)
					var distExpr string
					if nctx != nil && nctx.elemVar != "" && ((b.Kind == schema.StorageNestedSubfield && nctx.nestedPath == b.NestedPath) || strings.HasPrefix(field, nctx.nestedPath+".")) {
						elemExpr := t.sqlColumnRef(field, true, nctx)
						latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
						lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
						distExpr = fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)", lonExpr, latExpr, tLonStr, tLatStr)
					} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
						arrCol := fmt.Sprintf("`%s`", b.EffectiveArrayColumn(true))
						if isInLambdaCtxR67(nctx) {
							elemExpr := fmt.Sprintf("element_at(%s, 1)", arrCol)
							latExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", elemExpr)
							lonExpr := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", elemExpr)
							distExpr = fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)", lonExpr, latExpr, tLonStr, tLatStr)
						} else {
							distExpr = fmt.Sprintf("array_min(array_map(_x -> ST_Distance_Sphere(TRY_CAST(SPLIT_PART(_x, ',', 2) AS DOUBLE), TRY_CAST(SPLIT_PART(_x, ',', 1) AS DOUBLE), %s, %s), %s))", tLonStr, tLatStr, arrCol)
						}
					} else {
						latExpr, lonExpr, _ := t.extractGeoPointExprs(field, b)
						distExpr = fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)", lonExpr, latExpr, tLonStr, tLatStr)
					}
					boostStr := FormatSQLFloatR63(boost)
					pivotStr := FormatSQLFloatR63(pivotM)
					scoreSQL = fmt.Sprintf("(%s * (%s / (%s + GREATEST(%s, 0.0))))", boostStr, pivotStr, pivotStr, distExpr)
					return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: whereSQL, ScoreSQL: scoreSQL}
				}
			}
			now := time.Now().UTC()
			originMs := float64(now.UnixMilli())
			switch ov := df.Origin.(type) {
			case string:
				if ms, ok := schema.ParseESDateWithFormatToEpochMillis(ov, b.Format, now); ok {
					originMs = float64(ms)
				} else if f, err := strconv.ParseFloat(strings.TrimSpace(ov), 64); err == nil {
					if b.ESType == "date_nanos" {
						if niv, okN := normalizeDateNanosValue(b.ESType, int64(f)).(int64); okN {
							f = float64(niv)
						}
					}
					originMs = f
				}
			case float64:
				if b.ESType == "date_nanos" {
					if niv, okN := normalizeDateNanosValue(b.ESType, int64(ov)).(int64); okN {
						ov = float64(niv)
					}
				}
				originMs = ov
			case int64:
				if b.ESType == "date_nanos" {
					if niv, okN := normalizeDateNanosValue(b.ESType, ov).(int64); okN {
						ov = niv
					}
				}
				originMs = float64(ov)
			case int:
				iv := int64(ov)
				if b.ESType == "date_nanos" {
					if niv, okN := normalizeDateNanosValue(b.ESType, iv).(int64); okN {
						iv = niv
					}
				}
				originMs = float64(iv)
			case json.Number:
				if f, err := ov.Float64(); err == nil {
					if b.ESType == "date_nanos" {
						if niv, okN := normalizeDateNanosValue(b.ESType, int64(f)).(int64); okN {
							f = float64(niv)
						}
					}
					originMs = f
				}
			}
			pivotVal := parseDurationOrDistancePivotMs(df.Pivot)
			if pivotVal <= 0 {
				pivotVal = 1.0
			}
			col := t.sqlNumericColumnRef(field, nctx)
			colDouble := col
			if !strings.HasSuffix(strings.TrimSpace(colDouble), " AS DOUBLE)") {
				colDouble = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", colDouble)
			}
			originStr := FormatSQLFloatR63(originMs)
			pivotStr := FormatSQLFloatR63(pivotVal)
			boostStr := FormatSQLFloatR63(boost)
			distExpr := fmt.Sprintf("ABS(COALESCE(%s, %s) - %s)", colDouble, originStr, originStr)
			scoreSQL = fmt.Sprintf("(%s * (%s / (%s + %s)))", boostStr, pivotStr, pivotStr, distExpr)
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: whereSQL, ScoreSQL: scoreSQL}
}

func parseDurationOrDistancePivotMs(v any) float64 {
	switch pv := v.(type) {
	case float64:
		return pv
	case int:
		return float64(pv)
	case int64:
		return float64(pv)
	case json.Number:
		if f, err := pv.Float64(); err == nil {
			return f
		}
	case string:
		s := strings.TrimSpace(strings.ToLower(pv))
		for _, unit := range []struct {
			suffix string
			mult   float64
		}{
			{"ms", 1},
			{"nanos", 1e-6},
			{"micros", 1e-3},
			{"s", 1000},
			{"m", 60 * 1000},
			{"h", 3600 * 1000},
			{"d", 86400 * 1000},
			{"w", 7 * 86400 * 1000},
		} {
			if strings.HasSuffix(s, unit.suffix) {
				numStr := strings.TrimSpace(strings.TrimSuffix(s, unit.suffix))
				if f, err := strconv.ParseFloat(numStr, 64); err == nil {
					return f * unit.mult
				}
			}
		}
		if _, m, err := esast.ParseGeoDistanceMeters(s); err == nil {
			return m
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
	}
	return 1.0
}

func joinFieldHasParent(fb schema.FieldBinding, parentType string) bool {
	if len(fb.Relations) == 0 {
		return true
	}
	_, ok := fb.Relations[parentType]
	return ok
}

func joinFieldDocExpr(jf string) string {
	parts := strings.Split(jf, ".")
	var base strings.Builder
	base.WriteString("`_doc`")
	for _, p := range parts {
		base.WriteString("[" + quoteStr(p) + "]")
	}
	return base.String()
}

func joinFieldParentRoleConds(jf string, fb schema.FieldBinding, childType string) []string {
	if len(fb.Relations) == 0 {
		return nil
	}
	baseExpr := joinFieldDocExpr(jf)
	var parentNames []string
	for pName, v := range fb.Relations {
		matched := false
		switch cv := v.(type) {
		case string:
			matched = cv == childType
		case []string:
			for _, s := range cv {
				if s == childType {
					matched = true
					break
				}
			}
		case []any:
			for _, elem := range cv {
				if s, ok := elem.(string); ok && s == childType {
					matched = true
					break
				}
			}
		}
		if matched {
			parentNames = append(parentNames, pName)
		}
	}
	sort.Strings(parentNames)
	var conds []string
	for _, pName := range parentNames {
		qName := quoteStr(pName)
		conds = append(conds, fmt.Sprintf("(TRY_CAST(%s AS STRING) = %s OR TRY_CAST(%s['name'] AS STRING) = %s)", baseExpr, qName, baseExpr, qName))
	}
	return conds
}

func joinFieldChildRoleConds(jf string, fb schema.FieldBinding, parentType string) []string {
	if len(fb.Relations) == 0 {
		return nil
	}
	v, ok := fb.Relations[parentType]
	if !ok {
		return nil
	}
	baseExpr := joinFieldDocExpr(jf)
	var childNames []string
	switch cv := v.(type) {
	case string:
		if cv != "" {
			childNames = append(childNames, cv)
		}
	case []string:
		childNames = append(childNames, cv...)
	case []any:
		for _, elem := range cv {
			if s, ok := elem.(string); ok && s != "" {
				childNames = append(childNames, s)
			}
		}
	}
	sort.Strings(childNames)
	var conds []string
	for _, cName := range childNames {
		qName := quoteStr(cName)
		conds = append(conds, fmt.Sprintf("(TRY_CAST(%s['name'] AS STRING) = %s AND %s['parent'] IS NOT NULL)", baseExpr, qName, baseExpr))
	}
	return conds
}

func (t *Transpiler) compileHasChild(hc *esast.HasChildQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if hc == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if (hc.MinChildren != nil && hc.MaxChildren != nil && *hc.MinChildren > *hc.MaxChildren) || (hc.MaxChildren != nil && *hc.MaxChildren <= 0) {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	var roleConds []string
	if t.Schema != nil && len(t.Schema.Fields) > 0 {
		hasMatchingJoin := false
		var joinFieldNames []string
		for fname, fb := range t.Schema.Fields {
			if fb.ESType == "join" && fb.HasChild(hc.Type) {
				hasMatchingJoin = true
				joinFieldNames = append(joinFieldNames, fname)
			}
		}
		if !hasMatchingJoin {
			if !hc.IgnoreUnmapped && t.searchErr == nil {
				t.searchErr = fmt.Errorf("[has_child] no join field has been configured for type [%s]", hc.Type)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if hc.Query.Ids == nil {
			sort.Strings(joinFieldNames)
			for _, jf := range joinFieldNames {
				roleConds = append(roleConds, joinFieldParentRoleConds(jf, t.Schema.Fields[jf], hc.Type)...)
			}
		}
	}
	cp := t.CompileQuery(&hc.Query, inScoring, nctx)
	if len(roleConds) > 0 && cp.WhereSQL != "FALSE" {
		roleSQL := strings.Join(roleConds, " OR ")
		cp.WhereSQL = fmt.Sprintf("(%s AND (%s))", cp.WhereSQL, roleSQL)
		cp.SafeWhereSQL = fmt.Sprintf("(%s AND (%s))", cp.EffectiveSafeWhere(), roleSQL)
	}
	if hc.Boost != nil && inScoring {
		if *hc.Boost == 0 || strings.EqualFold(hc.ScoreMode, "none") {
			cp.ScoreSQL = "0.0"
		} else if *hc.Boost != 1.0 && cp.ScoreSQL != "0.0" {
			cp.ScoreSQL = fmt.Sprintf("(%s * %g)", cp.ScoreSQL, *hc.Boost)
		}
	} else if inScoring && strings.EqualFold(hc.ScoreMode, "none") {
		cp.ScoreSQL = "0.0"
	}
	return cp
}

func (t *Transpiler) compileHasParent(hp *esast.HasParentQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if hp == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	var roleConds []string
	if t.Schema != nil && len(t.Schema.Fields) > 0 {
		hasMatchingJoin := false
		var joinFieldNames []string
		for fname, fb := range t.Schema.Fields {
			if fb.ESType == "join" && joinFieldHasParent(fb, hp.ParentType) {
				hasMatchingJoin = true
				joinFieldNames = append(joinFieldNames, fname)
			}
		}
		if !hasMatchingJoin {
			if !hp.IgnoreUnmapped && t.searchErr == nil {
				t.searchErr = fmt.Errorf("[has_parent] no join field has been configured for parent_type [%s]", hp.ParentType)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if hp.Query.Ids == nil {
			sort.Strings(joinFieldNames)
			for _, jf := range joinFieldNames {
				roleConds = append(roleConds, joinFieldChildRoleConds(jf, t.Schema.Fields[jf], hp.ParentType)...)
			}
		}
	}
	scoreOn := hp.Score != nil && *hp.Score && inScoring
	cp := t.CompileQuery(&hp.Query, scoreOn, nctx)
	if len(roleConds) > 0 && cp.WhereSQL != "FALSE" {
		roleSQL := strings.Join(roleConds, " OR ")
		cp.WhereSQL = fmt.Sprintf("(%s AND (%s))", cp.WhereSQL, roleSQL)
		cp.SafeWhereSQL = fmt.Sprintf("(%s AND (%s))", cp.EffectiveSafeWhere(), roleSQL)
	}
	if !scoreOn {
		cp.ScoreSQL = "0.0"
	} else if hp.Boost != nil {
		if *hp.Boost == 0 {
			cp.ScoreSQL = "0.0"
		} else if *hp.Boost != 1.0 && cp.ScoreSQL != "0.0" {
			cp.ScoreSQL = fmt.Sprintf("(%s * %g)", cp.ScoreSQL, *hp.Boost)
		}
	}
	return cp
}

func (t *Transpiler) compileParentID(pid *esast.ParentIDQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if pid == nil || strings.TrimSpace(pid.Type) == "" || pid.ID == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	parentIDStr := fmt.Sprintf("%v", pid.ID)
	var joinFields []string
	if t.Schema != nil {
		for fname, fb := range t.Schema.Fields {
			if fb.ESType == "join" && fb.HasChild(pid.Type) {
				joinFields = append(joinFields, fname)
			}
		}
		sort.Strings(joinFields)
		if len(t.Schema.Fields) > 0 && len(joinFields) == 0 {
			if !pid.IgnoreUnmapped && t.searchErr == nil {
				t.searchErr = fmt.Errorf("[parent_id] no join field has been configured for type [%s]", pid.Type)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
	}
	var disjuncts []string
	for _, jf := range joinFields {
		baseExpr := joinFieldDocExpr(jf)
		disjuncts = append(disjuncts, fmt.Sprintf("(TRY_CAST(%s['name'] AS STRING) = %s AND TRY_CAST(%s['parent'] AS STRING) = %s)",
			baseExpr, quoteStr(pid.Type), baseExpr, quoteStr(parentIDStr)))
	}
	if len(joinFields) == 0 {
		disjuncts = append(disjuncts, fmt.Sprintf("(`_routing` = %s)", quoteStr(parentIDStr)))
	}
	whereSQL := "(" + strings.Join(disjuncts, " OR ") + ")"
	scoreSQL := "0.0"
	if inScoring {
		boost := 1.0
		if pid.Boost != nil {
			boost = *pid.Boost
		}
		if boost != 0 {
			scoreSQL = fmt.Sprintf("%g", boost)
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: whereSQL, ScoreSQL: scoreSQL}
}

func (t *Transpiler) compilePercolate(pq *esast.PercolateQuery, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if pq == nil || strings.TrimSpace(pq.Field) == "" {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if t.Schema != nil && len(t.Schema.Fields) > 0 {
		_, b := t.resolveFieldInNestedCtx(pq.Field, false, nctx)
		if b.ESType == "" {
			if !pq.IgnoreUnmapped && t.searchErr == nil {
				t.searchErr = fmt.Errorf("query_shard_exception: no mapping found for field [%s]", pq.Field)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
		if b.ESType != "percolator" {
			if t.searchErr == nil {
				t.searchErr = fmt.Errorf("field [%s] is not of type [percolator]", pq.Field)
			}
			return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
		}
	}
	whereSQL := t.compileExistsPredicate(pq.Field, nctx)
	scoreSQL := "0.0"
	if inScoring {
		boost := 1.0
		if pq.Boost != nil {
			boost = *pq.Boost
		}
		if boost != 0 && whereSQL != "FALSE" {
			scoreSQL = fmt.Sprintf("%g", boost)
		}
	}
	return CompiledQuery{WhereSQL: whereSQL, SafeWhereSQL: whereSQL, ScoreSQL: scoreSQL}
}

func (t *Transpiler) compileRuleQuery(rq *esast.RuleQuerySpec, inScoring bool, nctx *nestedCtx) CompiledQuery {
	if rq == nil {
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	if rq.Organic == nil {
		if t.searchErr == nil {
			t.searchErr = fmt.Errorf("parsing_exception: [rule] requires [organic] query")
		}
		return CompiledQuery{WhereSQL: "FALSE", SafeWhereSQL: "FALSE", ScoreSQL: "0.0"}
	}
	cp := t.CompileQuery(rq.Organic, inScoring, nctx)
	if rq.Boost != nil && inScoring {
		if *rq.Boost == 0 {
			cp.ScoreSQL = "0.0"
		} else if *rq.Boost != 1.0 && cp.ScoreSQL != "" && cp.ScoreSQL != "0.0" {
			cp.ScoreSQL = fmt.Sprintf("((%s) * %.4f)", cp.ScoreSQL, *rq.Boost)
		}
	}
	return cp
}

func (t *Transpiler) compileSparseVectorQuery(sv *esast.SparseVectorQuerySpec, inScoring bool, nctx *nestedCtx) CompiledQuery {
	return t.compileSparseVectorQueryR71(sv, inScoring, nctx)
}

// hasASCIIFoldPrefixAt reports whether s[idx:] starts with upperPrefix (pure ASCII uppercase/spaces)
// using byte-accurate ASCII case folding so non-ASCII Unicode case expansion/contraction never drifts offsets.
func hasASCIIFoldPrefixAt(s string, idx int, upperPrefix string) bool {
	if idx < 0 || idx+len(upperPrefix) > len(s) {
		return false
	}
	for j := 0; j < len(upperPrefix); j++ {
		b := s[idx+j]
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		if b != upperPrefix[j] {
			return false
		}
	}
	return true
}

func isASCIIWhitespaceByteR67(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// appendLateralViewToFromClause inserts a LATERAL VIEW EXPLODE clause on the base relation
// BEFORE the first top-level JOIN clause (Doris 4.1.3 Nereids forbids LATERAL VIEW after JOIN ON).
func appendLateralViewToFromClause(fromClause, lateralView string) string {
	trimmed := strings.TrimSpace(fromClause)
	depth := 0
	inSingle, inDouble, inBacktick := false, false, false
	joinKeywords := []string{
		"INNER JOIN",
		"LEFT OUTER JOIN",
		"LEFT JOIN",
		"RIGHT OUTER JOIN",
		"RIGHT JOIN",
		"FULL OUTER JOIN",
		"FULL JOIN",
		"CROSS JOIN",
		"JOIN",
	}
	for i := 0; i < len(trimmed); i++ {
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
			if depth == 0 && isASCIIWhitespaceByteR67(c) {
				for _, kw := range joinKeywords {
					if hasASCIIFoldPrefixAt(trimmed, i+1, kw) && i+1+len(kw) < len(trimmed) && isASCIIWhitespaceByteR67(trimmed[i+1+len(kw)]) {
						left := strings.TrimRight(trimmed[:i], " \t\r\n")
						right := strings.TrimLeft(trimmed[i:], " \t\r\n")
						return left + " " + strings.TrimSpace(lateralView) + " " + right
					}
				}
			}
		}
	}
	return trimmed + " " + strings.TrimSpace(lateralView)
}

// compileHistogramRangeBucketSQLR65 builds the LATERAL VIEW EXPLODE clause, matching entry
// predicate, and weighted `SUM(count)` expression for `range` aggregations on ES `histogram` fields.
func compileHistogramRangeBucketSQLR65(baseFrom, hArrExpr, tblAlias, elemAlias, valExpr, fromLit, toLit string) (fromClause, predSQL, countExpr string) {
	fromClause = appendLateralViewToFromClause(baseFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, tblAlias, elemAlias))
	conds := []string{
		fmt.Sprintf("%s IS NOT NULL", elemAlias),
		fmt.Sprintf("%s != ''", elemAlias),
		fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", elemAlias),
	}
	if fromLit != "" {
		conds = append(conds, fmt.Sprintf("%s >= %s", valExpr, fromLit))
	}
	if toLit != "" {
		conds = append(conds, fmt.Sprintf("%s < %s", valExpr, toLit))
	}
	predSQL = strings.Join(conds, " AND ")
	countExpr = fmt.Sprintf("COALESCE(SUM(TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)), 0)", elemAlias)
	return fromClause, predSQL, countExpr
}

// compileMultiTermsOrderByR65 converts a `multi_terms.order` spec into SQL `ORDER BY` clauses
// for `_count` / `_key` ordering and reports whether custom sub-agg post-sorting is needed.
func compileMultiTermsOrderByR65(order any) (orderBySQL string, needsPostSort bool) {
	const defaultOrder = "`_doc_count` DESC, `_bucket_key` ASC"
	if order == nil {
		return defaultOrder, false
	}
	var orderMaps []map[string]any
	switch o := order.(type) {
	case map[string]any:
		orderMaps = append(orderMaps, o)
	case []map[string]any:
		orderMaps = append(orderMaps, o...)
	case []any:
		for _, item := range o {
			if m, ok := item.(map[string]any); ok {
				orderMaps = append(orderMaps, m)
			}
		}
	}
	var parts []string
	hasBucketKey := false
	for _, m := range orderMaps {
		for _, k := range sortedMapKeys(m) {
			dir := "ASC"
			if strings.EqualFold(strings.TrimSpace(fmt.Sprint(m[k])), "desc") {
				dir = "DESC"
			}
			switch k {
			case "_count":
				parts = append(parts, "`_doc_count` "+dir)
			case "_key":
				parts = append(parts, "`_bucket_key` "+dir)
				hasBucketKey = true
			default:
				needsPostSort = true
			}
		}
	}
	if needsPostSort || len(parts) == 0 {
		return defaultOrder, needsPostSort
	}
	if !hasBucketKey {
		parts = append(parts, "`_bucket_key` ASC")
	}
	return strings.Join(parts, ", "), false
}

func formatMultiTermValueExprR65(expr string, mt esast.MultiTermTermSpec, mtField string, b schema.FieldBinding, alreadyTypedUL bool) (valExpr string, isExplicitCast bool) {
	vt := strings.ToLower(strings.TrimSpace(mt.ValueType))
	isUL := vt == "unsigned_long" || (vt == "" && (b.ESType == "unsigned_long" || b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray))
	isBool := vt == "boolean" || (vt == "" && effectiveDorisScalarType(b) == schema.DorisBoolean)
	switch {
	case isBool:
		return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", expr, expr), false
	case isUL:
		if alreadyTypedUL {
			return expr, false
		}
		return fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", expr), vt != ""
	case vt == "long" || vt == "integer" || vt == "short" || vt == "byte":
		return fmt.Sprintf("TRY_CAST(%s AS BIGINT)", expr), true
	case vt == "double" || vt == "float" || vt == "half_float" || vt == "scaled_float":
		return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr), true
	case vt == "" && mtField != "" && b.EffectiveLowercase(!strings.HasSuffix(mtField, ".keyword")):
		return fmt.Sprintf("LOWER(CAST(%s AS STRING))", expr), false
	default:
		return expr, false
	}
}

func (t *Transpiler) compileMultiTermsTermExprsR65(mtTerms []esast.MultiTermTermSpec, baseFrom string, nctx *nestedCtx, explodeDepth int) (termExprs, notNulls []string, outFrom string, explodedAny bool) {
	outFrom = baseFrom
	for i, mt := range mtTerms {
		mtField, b := t.resolveFieldInNestedCtx(mt.Field, true, nctx)
		if nctx == nil && mt.Script == nil && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && b.EffectiveArrayColumn(true) != "" {
			explodedAny = true
			arrCol := b.EffectiveArrayColumn(true)
			tblAlias := fmt.Sprintf("`_mt_t_%d`", i)
			elemAlias := fmt.Sprintf("`_mt_elem_%d`", i)
			if strings.Contains(outFrom, "`_mt_elem_") {
				tblAlias = fmt.Sprintf("`_mt_t_%d_%d`", explodeDepth, i)
				elemAlias = fmt.Sprintf("`_mt_elem_%d_%d`", explodeDepth, i)
			}
			elemValExpr, explicitCast := formatMultiTermValueExprR65(elemAlias, mt, mtField, b, false)
			if mt.Missing != nil {
				outFrom = appendLateralViewToFromClause(outFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, tblAlias, elemAlias))
				termExprs = append(termExprs, fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, quoteStr(formatMissingScalar(mt.Missing))))
			} else {
				outFrom = appendLateralViewToFromClause(outFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, tblAlias, elemAlias))
				nullTarget := elemAlias
				if explicitCast {
					nullTarget = elemValExpr
				}
				notNulls = append(notNulls, fmt.Sprintf("%s IS NOT NULL", nullTarget))
				termExprs = append(termExprs, fmt.Sprintf("CAST(%s AS STRING)", elemValExpr))
			}
			continue
		}

		if nctx != nil && mt.Script == nil && b.Kind == schema.StorageNestedSubfield && b.NestedPath == nctx.nestedPath && b.IsMultiValued {
			explodedAny = true
			mvIdx := explodeDepth + i + 1
			tblAlias := fmt.Sprintf("`_mv_%d`", mvIdx)
			elemAlias := fmt.Sprintf("`_mvel_%d`", mvIdx)
			for strings.Contains(outFrom, tblAlias) || strings.Contains(outFrom, elemAlias) {
				mvIdx++
				tblAlias = fmt.Sprintf("`_mv_%d`", mvIdx)
				elemAlias = fmt.Sprintf("`_mvel_%d`", mvIdx)
			}
			rawCol := t.sqlColumnRef(mtField, true, nctx)
			relPath := t.nestedRelativeJSONPath(mtField, true, nctx.nestedPath)
			arrExpr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol)
			elemValExpr, explicitCast := formatMultiTermValueExprR65(elemAlias, mt, mtField, b, false)
			if mt.Missing != nil {
				outFrom = appendLateralViewToFromClause(outFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, arrExpr, arrExpr, tblAlias, elemAlias))
				termExprs = append(termExprs, fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, quoteStr(formatMissingScalar(mt.Missing))))
			} else {
				outFrom = appendLateralViewToFromClause(outFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", arrExpr, tblAlias, elemAlias))
				nullTarget := elemAlias
				if explicitCast {
					nullTarget = elemValExpr
				}
				notNulls = append(notNulls, fmt.Sprintf("%s IS NOT NULL", nullTarget))
				termExprs = append(termExprs, fmt.Sprintf("CAST(%s AS STRING)", elemValExpr))
			}
			continue
		}

		rawCol := t.sqlColumnRef(mtField, true, nctx)
		alreadyTypedUL := false
		isUL := strings.EqualFold(mt.ValueType, "unsigned_long") || (mt.ValueType == "" && b.ESType == "unsigned_long")
		if mt.Script == nil && (nctx == nil || nctx.elemVar == "") && mtField != "" && t.isAutoPartitionDateField(b) {
			rawCol = t.autoPartitionEpochExprForBinding(mtField, b)
		} else if mt.Script == nil && isUL && mtField != "" {
			rawCol = t.sqlTypedColumnRef(mtField, uint64(math.MaxUint64), true, nctx)
			alreadyTypedUL = true
		}
		col := rawCol
		explicitCast := false
		if mt.Script != nil {
			if se, ok := t.compilePolymorphicScriptExpr(mt.Script, mtField, col, nctx); ok {
				col = se
				rawCol = se
				if mt.ValueType != "" {
					col, explicitCast = formatMultiTermValueExprR65(col, mt, mtField, b, false)
				}
			}
		} else if mtField != "" {
			col, explicitCast = formatMultiTermValueExprR65(rawCol, mt, mtField, b, alreadyTypedUL)
		}
		if mt.Missing != nil {
			termExprs = append(termExprs, fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(mt.Missing))))
		} else {
			nullTarget := rawCol
			if explicitCast {
				nullTarget = col
			}
			notNulls = append(notNulls, fmt.Sprintf("%s IS NOT NULL", nullTarget))
			termExprs = append(termExprs, fmt.Sprintf("CAST(%s AS STRING)", col))
		}
	}
	return termExprs, notNulls, outFrom, explodedAny
}
