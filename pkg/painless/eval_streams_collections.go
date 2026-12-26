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

package painless

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
	"unicode/utf16"
)

func stringUTF16UnitsToInt64SliceBoundedR94(s string, params map[string]any) ([]any, error) {
	units := utf16.Encode([]rune(s))
	budget := getOrInitEvalBudget(params)
	if err := chargeBoundedSliceAllocationR78(budget, len(units), "IntStream"); err != nil {
		return nil, err
	}
	out := make([]any, len(units))
	for i, u := range units {
		out[i] = int64(u)
	}
	return out, nil
}

func painlessTruthyBoolR78(v any) bool {
	b, ok := v.(bool)
	return ok && b
}

func evalPainlessGroovyLambdaR78(body string, pNames []string, el any, sourceMap, params map[string]any, depth int) (any, error) {
	restoreVar := func(name string, had bool, prev any, hadVT bool, prevVT any, hadUC bool, prevUC any) {
		if had {
			params[name] = prev
		} else {
			delete(params, name)
		}
		if hadVT {
			params["__var_type_"+name] = prevVT
		} else {
			delete(params, "__var_type_"+name)
		}
		if hadUC {
			params["__user_var_class_"+name] = prevUC
		} else {
			delete(params, "__user_var_class_"+name)
		}
	}
	if len(pNames) == 2 {
		if em, okM := el.(map[string]any); okM {
			p0, p1 := pNames[0], pNames[1]
			pv0, hv0 := params[p0]
			pvt0, hvt0 := params["__var_type_"+p0]
			puc0, huc0 := params["__user_var_class_"+p0]
			pv1, hv1 := params[p1]
			pvt1, hvt1 := params["__var_type_"+p1]
			puc1, huc1 := params["__user_var_class_"+p1]
			params[p0] = em["key"]
			delete(params, "__var_type_"+p0)
			delete(params, "__user_var_class_"+p0)
			params[p1] = em["value"]
			delete(params, "__var_type_"+p1)
			delete(params, "__user_var_class_"+p1)
			res, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
			restoreVar(p1, hv1, pv1, hvt1, pvt1, huc1, puc1)
			restoreVar(p0, hv0, pv0, hvt0, pvt0, huc0, puc0)
			return res, err
		}
	}
	if len(pNames) >= 1 && pNames[0] != "" {
		p0 := pNames[0]
		pv0, hv0 := params[p0]
		pvt0, hvt0 := params["__var_type_"+p0]
		puc0, huc0 := params["__user_var_class_"+p0]
		params[p0] = el
		delete(params, "__var_type_"+p0)
		delete(params, "__user_var_class_"+p0)
		res, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
		restoreVar(p0, hv0, pv0, hvt0, pvt0, huc0, puc0)
		return res, err
	}
	return evalPainlessLambdaBody(body, sourceMap, params, depth+1)
}

func evalPainlessGroovyCollectionMethodR78(mName string, recVal any, argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	if mName == ".sum(" {
		return sumPainlessSliceR78(recVal, argExpr, sourceMap, params, depth)
	}
	budget := getOrInitEvalBudget(params)
	var items []any
	switch rv := recVal.(type) {
	case nil:
		return nil, &painlessExceptionError{exType: "NullPointerException", message: "cannot invoke method on null"}
	case []any:
		items = rv
	case []string:
		items = make([]any, len(rv))
		for i, s := range rv {
			items[i] = s
		}
	case []int64:
		items = make([]any, len(rv))
		for i, v := range rv {
			items[i] = v
		}
	case []float64:
		items = make([]any, len(rv))
		for i, v := range rv {
			items[i] = v
		}
	case map[string]any:
		keys := make([]string, 0, len(rv))
		for k := range rv {
			if !strings.HasPrefix(k, "__") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		items = make([]any, 0, len(keys))
		for _, k := range keys {
			items = append(items, map[string]any{"key": k, "value": rv[k], "__is_entry": true})
		}
	default:
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("unsupported receiver for %s", mName)}
	}
	lam := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(argExpr), 1)
	arrowIdx := findNextUnquotedSubstr(lam, "->", 0)
	if arrowIdx <= 0 {
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("expected lambda argument in %s", mName)}
	}
	pNames := parsePainlessLambdaHeader(lam[:arrowIdx])
	if err := checkLambdaParamNamesR89(pNames); err != nil {
		return nil, err
	}
	body := strings.TrimSpace(lam[arrowIdx+2:])
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		body = strings.TrimSpace(body[1 : len(body)-1])
	}
	evalOne := func(el any) (any, error) {
		return evalPainlessGroovyLambdaR78(body, pNames, el, sourceMap, params, depth)
	}
	switch mName {
	case ".find(":
		for _, el := range items {
			res, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			if painlessTruthyBoolR78(res) {
				return el, nil
			}
		}
		return nil, nil
	case ".findAll(":
		if _, isMap := recVal.(map[string]any); isMap {
			outMap := make(map[string]any)
			for _, el := range items {
				res, err := evalOne(el)
				if err != nil {
					return nil, err
				}
				if painlessTruthyBoolR78(res) {
					if err := chargeBoundedSliceAllocationR78(budget, 1, "Map"); err != nil {
						return nil, err
					}
					if entryMap, okE := el.(map[string]any); okE {
						kStr, _ := entryMap["key"].(string)
						outMap[kStr] = entryMap["value"]
					}
				}
			}
			return outMap, nil
		}
		out := make([]any, 0)
		for _, el := range items {
			res, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			if painlessTruthyBoolR78(res) {
				if err := chargeBoundedSliceAllocationR78(budget, 1, "List"); err != nil {
					return nil, err
				}
				out = append(out, el)
			}
		}
		return out, nil
	case ".collect(":
		if err := chargeBoundedSliceAllocationR78(budget, len(items), "List"); err != nil {
			return nil, err
		}
		out := make([]any, 0, len(items))
		for _, el := range items {
			res, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			out = append(out, res)
		}
		return out, nil
	case ".any(":
		for _, el := range items {
			res, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			if painlessTruthyBoolR78(res) {
				return true, nil
			}
		}
		return false, nil
	case ".every(":
		for _, el := range items {
			res, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			if !painlessTruthyBoolR78(res) {
				return false, nil
			}
		}
		return true, nil
	case ".groupBy(":
		_, isMapRecv := recVal.(map[string]any)
		groups := make(map[string]any)
		for _, el := range items {
			keyVal, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			kStr := encodePainlessMapKeyRound57(keyVal)
			if err := chargeBoundedSliceAllocationR78(budget, 1, "groupBy"); err != nil {
				return nil, err
			}
			if isMapRecv {
				entryMap, okE := el.(map[string]any)
				if okE {
					subMap, okS := groups[kStr].(map[string]any)
					if !okS {
						subMap = make(map[string]any)
						groups[kStr] = subMap
					}
					subMap[FormatValueSafe(entryMap["key"])] = entryMap["value"]
					continue
				}
			}
			bucket, _ := groups[kStr].([]any)
			groups[kStr] = append(bucket, el)
		}
		return groups, nil
	}
	return nil, nil
}

func sumPainlessSliceR78(recVal any, argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	if recVal == nil {
		return nil, &painlessExceptionError{exType: "NullPointerException", message: "cannot invoke sum on null"}
	}
	argTrim := strings.TrimSpace(argExpr)
	items, ok := recVal.([]any)
	if !ok {
		switch rv := recVal.(type) {
		case []int64:
			if argTrim == "" {
				budget := getOrInitEvalBudget(params)
				var total int64
				for _, v := range rv {
					if err := budget.step(); err != nil {
						return nil, err
					}
					total += v
				}
				return total, nil
			}
			items = make([]any, len(rv))
			for i, v := range rv {
				items[i] = v
			}
		case []float64:
			if argTrim == "" {
				budget := getOrInitEvalBudget(params)
				var total float64
				for _, v := range rv {
					if err := budget.step(); err != nil {
						return nil, err
					}
					total += v
				}
				return total, nil
			}
			items = make([]any, len(rv))
			for i, v := range rv {
				items[i] = v
			}
		case map[string]any:
			keys := make([]string, 0, len(rv))
			for k := range rv {
				if !strings.HasPrefix(k, "__") {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			items = make([]any, 0, len(keys))
			for _, k := range keys {
				items = append(items, map[string]any{"key": k, "value": rv[k], "__is_entry": true})
			}
		default:
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "unsupported receiver for sum"}
		}
	}
	budget := getOrInitEvalBudget(params)
	var sumInt int64
	var sumFloat float64
	hasFloat := false
	var pNames []string
	var body string
	if argTrim != "" {
		lam := normalizeMethodReferenceToLambdaPainless(argTrim, 1)
		arrowIdx := findNextUnquotedSubstr(lam, "->", 0)
		if arrowIdx <= 0 {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "expected lambda argument in sum"}
		}
		pNames = parsePainlessLambdaHeader(lam[:arrowIdx])
		if err := checkLambdaParamNamesR89(pNames); err != nil {
			return nil, err
		}
		body = strings.TrimSpace(lam[arrowIdx+2:])
		if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
			body = strings.TrimSpace(body[1 : len(body)-1])
		}
	}
	for _, el := range items {
		if err := budget.step(); err != nil {
			return nil, err
		}
		v := el
		if argTrim != "" {
			var err error
			v, err = evalPainlessGroovyLambdaR78(body, pNames, el, sourceMap, params, depth)
			if err != nil {
				return nil, err
			}
		}
		if v == nil {
			continue
		}
		switch nv := v.(type) {
		case float64:
			if !hasFloat {
				sumFloat = float64(sumInt)
				hasFloat = true
			}
			sumFloat += nv
		case float32:
			if !hasFloat {
				sumFloat = float64(sumInt)
				hasFloat = true
			}
			sumFloat += float64(nv)
		default:
			if iv, okI := toInt64Painless(nv); okI && !hasFloat {
				sumInt += iv
			} else if fv, okF := toFloat64(nv); okF {
				if !hasFloat {
					sumFloat = float64(sumInt)
					hasFloat = true
				}
				sumFloat += fv
			}
		}
	}
	if hasFloat {
		return sumFloat, nil
	}
	return sumInt, nil
}

func execPainlessForEachWithRec(recExpr, argExpr string, preRecVal any, hasPreRec bool, sourceMap, params map[string]any, depth int) error {
	argExpr = normalizeMethodReferenceToLambdaPainless(argExpr, 1)
	arrowIdx := findNextUnquotedSubstr(argExpr, "->", 0)
	if arrowIdx <= 0 {
		return nil
	}
	pNames := parsePainlessLambdaHeader(argExpr[:arrowIdx])
	if len(pNames) == 0 {
		return nil
	}
	if err := checkLambdaParamNamesR89(pNames); err != nil {
		return err
	}
	body := strings.TrimSpace(argExpr[arrowIdx+2:])
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		body = strings.TrimSpace(body[1 : len(body)-1])
	}

	var recVal any
	if hasPreRec {
		recVal = preRecVal
	} else {
		expRec := strings.TrimSpace(expandDynamicBrackets(recExpr, sourceMap, params, depth+1))
		if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
			recVal = sourceMap
		} else if (strings.HasPrefix(expRec, "doc.") || strings.HasPrefix(expRec, "doc?.")) &&
			!strings.HasSuffix(expRec, ".value") && !strings.Contains(expRec, ".value.") && !strings.Contains(expRec, ".values.") && !strings.Contains(expRec, "(") {
			docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(expRec, "doc?."), "doc."), ".values")
			recVal = resolveDocValuesSlice(sourceMap, docPath)
		} else {
			var err error
			recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
			if err != nil {
				return err
			}
		}
	}

	ctxOp := ""
	budget := getOrInitEvalBudget(params)
	preExistingKeys := make(map[string]bool, len(params))
	loopParams := make(map[string]any, len(params)+2)
	for k, v := range params {
		if k == "_return_val" || k == "_last_expr_val" {
			continue
		}
		preExistingKeys[k] = true
		loopParams[k] = v
	}
	excludedVars := make(map[string]bool, len(pNames))
	loopDeclared := make(map[string]bool)
	for _, n := range pNames {
		excludedVars[n] = true
		if !preExistingKeys[n] {
			loopDeclared[n] = true
		}
	}
	loopParams["__loop_declared"] = loopDeclared
	registerScopeMapR91(budget, loopParams)
	var loopErr error

	switch tv := recVal.(type) {
	case []any:
		snapshot := make([]any, len(tv))
		copy(snapshot, tv)
		for _, item := range snapshot {
			if err := budget.step(); err != nil {
				loopErr = err
				break
			}
			loopParams[pNames[0]] = item
			if err := execBlock(sourceMap, body, loopParams, &ctxOp, budget); err != nil {
				if errors.Is(err, errPainlessReturn) {
					delete(loopParams, "_return_val")
					continue
				}
				loopErr = err
				break
			}
		}
	case map[string]any:
		keys := visiblePainlessMapKeys(tv)
		for _, k := range keys {
			if err := budget.step(); err != nil {
				loopErr = err
				break
			}
			v := tv[k]
			if len(pNames) >= 2 {
				loopParams[pNames[0]] = k
				loopParams[pNames[1]] = v
			} else {
				loopParams[pNames[0]] = map[string]any{"key": k, "value": v, "__parent_map": tv}
			}
			if err := execBlock(sourceMap, body, loopParams, &ctxOp, budget); err != nil {
				if errors.Is(err, errPainlessReturn) {
					delete(loopParams, "_return_val")
					continue
				}
				loopErr = err
				break
			}
		}
	}
	delete(loopParams, "_return_val")
	delete(loopParams, "_last_expr_val")
	syncLoopScopeBack(params, loopParams, preExistingKeys, excludedVars, loopDeclared)
	if ctxOp != "" {
		params["_ctx_op"] = ctxOp
	}
	return loopErr
}

func resolveMutableReceiverPainless(sourceMap map[string]any, recExpr string, params map[string]any, depth int) (any, func(any), error) {
	recExpr = strings.TrimSpace(recExpr)
	for len(recExpr) >= 2 && recExpr[0] == '(' && recExpr[len(recExpr)-1] == ')' && findMatchingDelimiter(recExpr, 0, '(', ')') == len(recExpr)-1 {
		recExpr = strings.TrimSpace(recExpr[1 : len(recExpr)-1])
	}
	if strings.HasSuffix(recExpr, ")") {
		openP := -1
		inQuotes := byte(0)
		inRegexClass := false
		for i := 0; i < len(recExpr)-1; i++ {
			if stepQuoteState(recExpr, i, &inQuotes, &inRegexClass) {
				continue
			}
			if recExpr[i] == '(' && findMatchingDelimiter(recExpr, i, '(', ')') == len(recExpr)-1 {
				openP = i
				break
			}
		}
		if openP > 1 {
			identEnd := openP
			identStart := identEnd
			for identStart > 0 && isIdentByte(recExpr[identStart-1]) {
				identStart--
			}
			if identStart < identEnd && identStart > 0 && recExpr[identStart-1] == '.' {
				dotIdx := identStart - 1
				if dotIdx > 0 && recExpr[dotIdx-1] == '?' {
					dotIdx--
				}
				mName := "." + recExpr[identStart:identEnd] + "("
				parentExpr := strings.TrimSpace(strings.TrimSuffix(recExpr[:dotIdx], "?"))
				argStr := strings.TrimSpace(recExpr[openP+1 : len(recExpr)-1])
				args := splitTopLevelCommaPainless(argStr)
				switch mName {
				case ".computeIfAbsent(", ".compute(", ".computeIfPresent(", ".merge(", ".get(", ".getOrDefault(":
					if len(args) >= 1 && parentExpr != "" {
						var parentVal any
						var err error
						if (parentExpr == "ctx" || parentExpr == "ctx?") && params["ctx"] == nil {
							parentVal = sourceMap
						} else if strings.Contains(parentExpr, "(") {
							parentVal, _, err = resolveMutableReceiverPainless(sourceMap, parentExpr, params, depth+1)
						} else {
							parentVal, err = evalRHSExprDepth(sourceMap, parentExpr, params, depth+1)
						}
						if err != nil {
							return nil, nil, err
						}
						kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, nil, err
						}
						if parentMap, isMap := parentVal.(map[string]any); isMap && parentMap != nil && kVal != nil {
							keyStr := FormatValueSafe(kVal)
							val, err := evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
							if err != nil {
								return nil, nil, err
							}
							writeBack := func(updated any) {
								parentMap[keyStr] = updated
								if parentExpr == "ctx" || parentExpr == "ctx?" || parentExpr == "ctx._source" || parentExpr == "ctx?._source" || parentExpr == "ctx._source?" || parentExpr == "ctx?._source?" {
									syncSourceAliasToLocalVars(sourceMap, params, keyStr)
									return
								}
								for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
									if strings.HasPrefix(parentExpr, pfx) {
										relPath := strings.TrimSuffix(strings.TrimPrefix(parentExpr, pfx), "?")
										syncSourceAliasToLocalVars(sourceMap, params, relPath)
										syncSourceAliasToLocalVars(sourceMap, params, relPath+"."+keyStr)
										return
									}
								}
								cleanPar := strings.TrimSuffix(parentExpr, "?")
								if !strings.Contains(cleanPar, "(") {
									rawPath := normalizeLocalLHSPath(strings.Split(cleanPar, "."), params)
									if len(rawPath) > 0 {
										syncLocalVarAlias(sourceMap, params, decodeBracketSeg(rawPath[0]))
									}
								}
							}
							return val, writeBack, nil
						}
						if parentSlice, isSlice := parentVal.([]any); isSlice && mName == ".get(" {
							if idxF, okF := toFloat64(kVal); okF {
								idx := int(idxF)
								if idx >= 0 && idx < len(parentSlice) {
									val := parentSlice[idx]
									writeBack := func(updated any) {
										parentSlice[idx] = updated
									}
									return val, writeBack, nil
								}
							}
						}
					}
				}
			}
		}
	}
	val, err := evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
	return val, nil, err
}

func evalPainlessMapComputeWithRec(mName, recExpr, argExpr string, preRecVal any, hasPreRec bool, sourceMap, params map[string]any, depth int) (any, error) {
	args := splitTopLevelCommaPainless(argExpr)
	var recVal any
	if hasPreRec {
		recVal = preRecVal
	} else if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
		recVal = sourceMap
	} else {
		var err error
		recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
		if err != nil {
			return nil, err
		}
	}
	m, ok := recVal.(map[string]any)
	if !ok || m == nil {
		return nil, nil
	}
	if err := checkMutableContainerPainless(getOrInitEvalBudget(params), m); err != nil {
		return nil, err
	}
	syncMutatedMap := func(mutatedKey string) {
		if recExpr == "ctx" || recExpr == "ctx?" || recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
			if mutatedKey != "" {
				syncSourceAliasToLocalVars(sourceMap, params, mutatedKey)
			}
			return
		}
		for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
			if strings.HasPrefix(recExpr, pfx) {
				relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
				syncSourceAliasToLocalVars(sourceMap, params, relPath)
				if mutatedKey != "" {
					syncSourceAliasToLocalVars(sourceMap, params, relPath+"."+mutatedKey)
				}
				return
			}
		}
		cleanRec := strings.TrimSuffix(recExpr, "?")
		if !strings.Contains(cleanRec, "(") {
			rawPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
			if len(rawPath) > 0 {
				syncLocalVarAlias(sourceMap, params, decodeBracketSeg(rawPath[0]))
			}
		}
	}

	switch mName {
	case ".computeIfAbsent(":
		if len(args) != 2 {
			return nil, nil
		}
		kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, err
		}
		fnExpr, arrowIdx, err := validateAndNormalizeMapLambdaRound57(args[1], 1, "mappingFunction", sourceMap, params, depth)
		if err != nil {
			return nil, err
		}
		keyStr := encodePainlessMapKeyRound57(kVal)
		if isProtectedParamsMapR91(m, params, nil) {
			if err := rejectInternalParamsKeyR87(keyStr, "modify"); err != nil {
				return nil, err
			}
		}
		if cur, exists := m[keyStr]; exists && cur != nil {
			return cur, nil
		}
		if arrowIdx <= 0 {
			return nil, nil
		}
		pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
		if err := checkLambdaParamNamesR89(pNames); err != nil {
			return nil, err
		}
		var pName string
		if len(pNames) > 0 {
			pName = pNames[0]
		}
		prev, hadPrev := params[pName]
		prevVT, hadVT := params["__var_type_"+pName]
		prevUC, hadUC := params["__user_var_class_"+pName]
		if pName != "" {
			params[pName] = kVal
			delete(params, "__var_type_"+pName)
			delete(params, "__user_var_class_"+pName)
		}
		newVal, err := evalPainlessLambdaBody(fnExpr[arrowIdx+2:], sourceMap, params, depth+1)
		if pName != "" {
			if hadPrev {
				params[pName] = prev
			} else {
				delete(params, pName)
			}
			if hadVT {
				params["__var_type_"+pName] = prevVT
			} else {
				delete(params, "__var_type_"+pName)
			}
			if hadUC {
				params["__user_var_class_"+pName] = prevUC
			} else {
				delete(params, "__user_var_class_"+pName)
			}
		}
		if err != nil {
			return nil, err
		}
		if newVal != nil {
			m[keyStr] = newVal
			syncMutatedMap(keyStr)
		}
		return newVal, nil

	case ".compute(", ".computeIfPresent(":
		if len(args) != 2 {
			return nil, nil
		}
		kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, err
		}
		fnExpr, arrowIdx, err := validateAndNormalizeMapLambdaRound57(args[1], 2, "remappingFunction", sourceMap, params, depth)
		if err != nil {
			return nil, err
		}
		keyStr := encodePainlessMapKeyRound57(kVal)
		if isProtectedParamsMapR91(m, params, nil) {
			if err := rejectInternalParamsKeyR87(keyStr, "modify"); err != nil {
				return nil, err
			}
		}
		cur, exists := m[keyStr]
		if mName == ".computeIfPresent(" && (!exists || cur == nil) {
			return nil, nil
		}
		if arrowIdx <= 0 {
			return cur, nil
		}
		pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
		if err := checkLambdaParamNamesR89(pNames); err != nil {
			return nil, err
		}
		if len(pNames) < 2 {
			return cur, nil
		}
		prevK, hadK := params[pNames[0]]
		prevKVT, hadKVT := params["__var_type_"+pNames[0]]
		prevKUC, hadKUC := params["__user_var_class_"+pNames[0]]
		prevV, hadV := params[pNames[1]]
		prevVVT, hadVVT := params["__var_type_"+pNames[1]]
		prevVUC, hadVUC := params["__user_var_class_"+pNames[1]]
		params[pNames[0]] = kVal
		delete(params, "__var_type_"+pNames[0])
		delete(params, "__user_var_class_"+pNames[0])
		params[pNames[1]] = cur
		delete(params, "__var_type_"+pNames[1])
		delete(params, "__user_var_class_"+pNames[1])
		newVal, err := evalPainlessLambdaBody(fnExpr[arrowIdx+2:], sourceMap, params, depth+1)
		if hadK {
			params[pNames[0]] = prevK
		} else {
			delete(params, pNames[0])
		}
		if hadKVT {
			params["__var_type_"+pNames[0]] = prevKVT
		} else {
			delete(params, "__var_type_"+pNames[0])
		}
		if hadKUC {
			params["__user_var_class_"+pNames[0]] = prevKUC
		} else {
			delete(params, "__user_var_class_"+pNames[0])
		}
		if hadV {
			params[pNames[1]] = prevV
		} else {
			delete(params, pNames[1])
		}
		if hadVVT {
			params["__var_type_"+pNames[1]] = prevVVT
		} else {
			delete(params, "__var_type_"+pNames[1])
		}
		if hadVUC {
			params["__user_var_class_"+pNames[1]] = prevVUC
		} else {
			delete(params, "__user_var_class_"+pNames[1])
		}
		if err != nil {
			return nil, err
		}
		if newVal == nil {
			if exists {
				delete(m, keyStr)
				syncMutatedMap(keyStr)
			}
			return nil, nil
		}
		m[keyStr] = newVal
		syncMutatedMap(keyStr)
		return newVal, nil

	case ".merge(":
		if len(args) != 3 {
			return nil, nil
		}
		kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, err
		}
		vVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
		if err != nil {
			return nil, err
		}
		fnExpr, arrowIdx, err := validateAndNormalizeMapLambdaRound57(args[2], 2, "remappingFunction", sourceMap, params, depth)
		if err != nil {
			return nil, err
		}
		if isEmptyOptionalOrNilPainless(vVal) {
			return nil, &painlessExceptionError{
				exType:  "NullPointerException",
				message: "merge value cannot be null",
			}
		}
		keyStr := encodePainlessMapKeyRound57(kVal)
		if isProtectedParamsMapR91(m, params, nil) {
			if err := rejectInternalParamsKeyR87(keyStr, "modify"); err != nil {
				return nil, err
			}
		}
		cur, exists := m[keyStr]
		if !exists || cur == nil {
			m[keyStr] = vVal
			syncMutatedMap(keyStr)
			return vVal, nil
		}
		if arrowIdx <= 0 {
			return vVal, nil
		}
		pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
		if err := checkLambdaParamNamesR89(pNames); err != nil {
			return nil, err
		}
		if len(pNames) < 2 {
			return vVal, nil
		}
		prev1, had1 := params[pNames[0]]
		prev1VT, had1VT := params["__var_type_"+pNames[0]]
		prev1UC, had1UC := params["__user_var_class_"+pNames[0]]
		prev2, had2 := params[pNames[1]]
		prev2VT, had2VT := params["__var_type_"+pNames[1]]
		prev2UC, had2UC := params["__user_var_class_"+pNames[1]]
		params[pNames[0]] = cur
		delete(params, "__var_type_"+pNames[0])
		delete(params, "__user_var_class_"+pNames[0])
		params[pNames[1]] = vVal
		delete(params, "__var_type_"+pNames[1])
		delete(params, "__user_var_class_"+pNames[1])
		mergedVal, err := evalPainlessLambdaBody(fnExpr[arrowIdx+2:], sourceMap, params, depth+1)
		if had1 {
			params[pNames[0]] = prev1
		} else {
			delete(params, pNames[0])
		}
		if had1VT {
			params["__var_type_"+pNames[0]] = prev1VT
		} else {
			delete(params, "__var_type_"+pNames[0])
		}
		if had1UC {
			params["__user_var_class_"+pNames[0]] = prev1UC
		} else {
			delete(params, "__user_var_class_"+pNames[0])
		}
		if had2 {
			params[pNames[1]] = prev2
		} else {
			delete(params, pNames[1])
		}
		if had2VT {
			params["__var_type_"+pNames[1]] = prev2VT
		} else {
			delete(params, "__var_type_"+pNames[1])
		}
		if had2UC {
			params["__user_var_class_"+pNames[1]] = prev2UC
		} else {
			delete(params, "__user_var_class_"+pNames[1])
		}
		if err != nil {
			return nil, err
		}
		if mergedVal == nil {
			delete(m, keyStr)
			syncMutatedMap(keyStr)
			return nil, nil
		}
		m[keyStr] = mergedVal
		syncMutatedMap(keyStr)
		return mergedVal, nil
	}
	return nil, nil
}

type painlessStreamStep struct {
	name string
	args string
}

func findTopLevelSubstrPainless(s, sub string) int {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i <= len(s)-len(sub); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && s[i:i+len(sub)] == sub {
				return i
			}
		}
	}
	return -1
}

func parseStreamChainStepsPainless(chain string) ([]painlessStreamStep, string, bool) {
	var steps []painlessStreamStep
	rem := strings.TrimSpace(chain)
	for strings.HasPrefix(rem, ".") || strings.HasPrefix(rem, "?.") {
		rem = strings.TrimPrefix(rem, "?")
		rem = strings.TrimPrefix(rem, ".")
		rem = strings.TrimSpace(rem)
		openP := strings.IndexByte(rem, '(')
		if openP <= 0 {
			return steps, "." + rem, len(steps) > 0
		}
		name := strings.TrimSpace(rem[:openP])
		for i := 0; i < len(name); i++ {
			if !isIdentByte(name[i]) {
				return nil, "", false
			}
		}
		closeP := findMatchingDelimiter(rem, openP, '(', ')')
		if closeP < 0 {
			return nil, "", false
		}
		argStr := strings.TrimSpace(rem[openP+1 : closeP])
		steps = append(steps, painlessStreamStep{name: name, args: argStr})
		rem = strings.TrimSpace(rem[closeP+1:])
	}
	if rem != "" {
		return steps, rem, len(steps) > 0
	}
	return steps, "", len(steps) > 0
}

func findStreamStartOutsideQuotesPainless(s string) (int, string) {
	bestIdx := -1
	bestSub := ""
	for _, sub := range []string{".stream()", ".lines()", ".chars()", ".codePoints()", ".results()"} {
		idx := findTopLevelSubstrPainless(s, sub)
		if idx > 0 {
			rest := strings.TrimSpace(s[idx+len(sub):])
			if strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, "?.") {
				if bestIdx < 0 || idx < bestIdx {
					bestIdx = idx
					bestSub = sub
				}
			}
		}
	}
	return bestIdx, bestSub
}

func evalStreamPipelinePainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	streamIdx, streamSub := findStreamStartOutsideQuotesPainless(rhs)
	var steps []painlessStreamStep
	var tailRest string
	var srcStream any
	streamKind := "Stream"
	if streamIdx > 0 {
		recExpr := strings.TrimSpace(strings.TrimSuffix(rhs[:streamIdx], "?"))
		chainRest := strings.TrimSpace(rhs[streamIdx+len(streamSub):])
		if chainRest == "" {
			return nil, false, nil
		}
		var ok bool
		steps, tailRest, ok = parseStreamChainStepsPainless(chainRest)
		if !ok || len(steps) == 0 {
			return nil, false, nil
		}

		var recVal any
		expRec := strings.TrimSpace(expandDynamicBrackets(recExpr, sourceMap, params, depth+1))
		if streamSub == ".stream()" && (strings.HasPrefix(expRec, "doc.") || strings.HasPrefix(expRec, "doc?.")) &&
			!strings.HasSuffix(expRec, ".value") && !strings.Contains(expRec, ".value.") && !strings.Contains(expRec, ".values.") && !strings.Contains(expRec, "(") {
			docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(expRec, "doc?."), "doc."), ".values")
			recVal = resolveDocValuesSlice(sourceMap, docPath)
		} else {
			var err error
			recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
			if err != nil {
				return nil, true, err
			}
		}
		switch streamSub {
		case ".lines()":
			if recVal != nil {
				var lErr error
				srcStream, lErr = splitLinesBoundedPainlessR78(FormatValueSafe(recVal), params)
				if lErr != nil {
					return nil, true, lErr
				}
			}
		case ".chars()":
			streamKind = "IntStream"
			if recVal != nil {
				var rErr error
				srcStream, rErr = stringUTF16UnitsToInt64SliceBoundedR94(FormatValueSafe(recVal), params)
				if rErr != nil {
					return nil, true, rErr
				}
			}
		case ".codePoints()":
			streamKind = "IntStream"
			if recVal != nil {
				var rErr error
				srcStream, rErr = stringRunesToInt64SliceBoundedR78(FormatValueSafe(recVal), params)
				if rErr != nil {
					return nil, true, rErr
				}
			}
		case ".results()":
			res, handled, err := evalRound54ZeroArgMethodPainless(".results()", recExpr, recVal, sourceMap, params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if handled {
				if s, isSlice := res.([]any); isSlice {
					srcStream = s
				}
			}
		default:
			if bs, isBS := recVal.(*painlessBitSet); isBS {
				streamKind = "IntStream"
				var bsErr error
				srcStream, bsErr = bs.streamSliceBudgeted(getOrInitEvalBudget(params))
				if bsErr != nil {
					return nil, true, bsErr
				}
			} else if opt, isOpt := recVal.(*painlessOptional); isOpt {
				switch opt.kind {
				case "OptionalInt":
					streamKind = "IntStream"
				case "OptionalLong":
					streamKind = "LongStream"
				case "OptionalDouble":
					streamKind = "DoubleStream"
				}
				if opt.present {
					srcStream = []any{opt.val}
				} else {
					srcStream = []any{}
				}
			} else if rs, isRS := recVal.(*painlessRangeStream); isRS {
				srcStream = rs
			} else if cs, isCS := recVal.(*painlessConcatStream); isCS {
				srcStream = cs
			} else if s, ok := recVal.([]any); ok {
				srcStream = s
			} else if !isEmptyOptionalOrNilPainless(recVal) {
				srcStream = []any{recVal}
			} else {
				srcStream = []any{}
			}
		}
	} else {
		matchedStaticStream := false
		for _, subCall := range []string{".datesUntil(", ".splitAsStream("} {
			if duIdx := findTopLevelSubstrPainless(rhs, subCall); duIdx > 0 {
				openP := duIdx + len(subCall) - 1
				closeP := findMatchingDelimiter(rhs, openP, '(', ')')
				if closeP > openP && closeP < len(rhs)-1 {
					chainRest := strings.TrimSpace(rhs[closeP+1:])
					st, tr, ok := parseStreamChainStepsPainless(chainRest)
					if ok && len(st) > 0 && isStreamStepMethodPainless(st[0].name) {
						duVal, duErr := evalRHSExprDepth(sourceMap, rhs[:closeP+1], params, depth+1)
						if duErr != nil {
							return nil, true, duErr
						}
						if s, isSlice := duVal.([]any); isSlice {
							srcStream = s
						} else {
							srcStream = []any{}
						}
						steps = st
						tailRest = tr
						matchedStaticStream = true
						break
					}
				}
			}
		}
		for _, pfx := range []string{
			"Arrays.stream(", "Stream.of(", "IntStream.of(", "LongStream.of(", "DoubleStream.of(",
			"Stream.empty(", "IntStream.empty(", "LongStream.empty(", "DoubleStream.empty(",
			"Stream.concat(", "IntStream.concat(", "LongStream.concat(", "DoubleStream.concat(",
			"IntStream.rangeClosed(", "IntStream.range(", "LongStream.rangeClosed(", "LongStream.range(",
			"Stream.iterate(", "IntStream.iterate(", "LongStream.iterate(", "DoubleStream.iterate(",
			"Stream.generate(", "IntStream.generate(", "LongStream.generate(", "DoubleStream.generate(",
		} {
			if strings.HasPrefix(rhs, pfx) {
				switch {
				case strings.HasPrefix(pfx, "IntStream."):
					streamKind = "IntStream"
				case strings.HasPrefix(pfx, "LongStream."):
					streamKind = "LongStream"
				case strings.HasPrefix(pfx, "DoubleStream."):
					streamKind = "DoubleStream"
				}
				openP := len(pfx) - 1
				closeP := findMatchingDelimiter(rhs, openP, '(', ')')
				if closeP > openP && closeP < len(rhs)-1 {
					chainRest := strings.TrimSpace(rhs[closeP+1:])
					var ok bool
					steps, tailRest, ok = parseStreamChainStepsPainless(chainRest)
					if ok && len(steps) > 0 {
						if strings.HasSuffix(pfx, ".iterate(") || strings.HasSuffix(pfx, ".generate(") {
							genSlice, gErr := evalStreamIterateOrGeneratePainless(pfx, rhs[openP+1:closeP], steps, sourceMap, params, depth+1)
							if gErr != nil {
								return nil, true, gErr
							}
							srcStream = genSlice
							matchedStaticStream = true
						} else {
							initVal, sOk, sErr := evalStaticCallPainless(sourceMap, rhs[:closeP+1], params, depth+1)
							if sErr != nil {
								return nil, true, sErr
							}
							if sOk {
								srcStream = initVal
								matchedStaticStream = true
							}
						}
					}
				}
				break
			}
		}
		if !matchedStaticStream {
			dotIdx := strings.IndexByte(rhs, '.')
			if dotIdx > 0 {
				varIdent := strings.TrimSuffix(strings.TrimSpace(rhs[:dotIdx]), "?")
				if params != nil {
					if vVal, exists := params[varIdent]; exists {
						switch vVal.(type) {
						case []any, *painlessRangeStream, *painlessConcatStream:
							st, tr, ok := parseStreamChainStepsPainless(rhs[dotIdx:])
							if ok && len(st) > 0 && isStreamStepMethodPainless(st[0].name) && (st[0].name != "peek" || strings.TrimSpace(st[0].args) != "") {
								_, isSliceRec := vVal.([]any)
								isGroovyDirect := isSliceRec && ((st[0].name == "collect" && (findNextUnquotedSubstr(st[0].args, "->", 0) > 0 || findTopLevelSubstrPainless(st[0].args, "::") > 0)) ||
									(st[0].name == "sum" && strings.TrimSpace(st[0].args) != ""))
								if !isGroovyDirect {
									steps = st
									tailRest = tr
									srcStream = vVal
									matchedStaticStream = true
								}
							}
						}
					}
				}
			}
		}
		if !matchedStaticStream {
			return nil, false, nil
		}
	}
	budget := getOrInitEvalBudget(params)
	curIter, inferredKind := streamSourceToIterRound59(srcStream, budget)
	if streamKind == "Stream" && inferredKind != "" && inferredKind != "Stream" {
		streamKind = inferredKind
	}

	var terminalVal any
	hasTerminal := false
	isOptional := false
	optKind := "Optional"
	streamKindToOptKind := func(sk string) string {
		switch sk {
		case "IntStream":
			return "OptionalInt"
		case "LongStream":
			return "OptionalLong"
		case "DoubleStream":
			return "OptionalDouble"
		default:
			return "Optional"
		}
	}
	wrapTerminalOptional := func(v any, kind string) *painlessOptional {
		if o, ok := v.(*painlessOptional); ok {
			return o
		}
		if isEmptyOptionalOrNilPainless(v) {
			return newPainlessOptional(kind, false, nil)
		}
		if kind != "Optional" {
			if coerced, err := coerceOptionalPrimitivePainless(kind, v); err == nil {
				return newPainlessOptional(kind, true, coerced)
			}
		}
		return newPainlessOptional(kind, true, v)
	}

	for idx, step := range steps {
		if hasTerminal {
			if isOptional {
				switch step.name {
				case "map", "flatMap":
					if isEmptyOptionalOrNilPainless(terminalVal) {
						optKind = "Optional"
						continue
					}
					normArg := normalizeMethodReferenceToLambdaPainless(step.args, 1)
					if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx > 0 {
						pNames := parsePainlessLambdaHeader(normArg[:arrowIdx])
						if err := checkLambdaParamNamesR89(pNames); err != nil {
							return nil, true, err
						}
						if len(pNames) > 0 {
							pName := pNames[0]
							prev, hadPrev := params[pName]
							params[pName] = unwrapPainlessInternalValue(terminalVal)
							mv, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							if err != nil {
								return nil, true, err
							}
							terminalVal = mv
							optKind = "Optional"
						}
					}
					continue
				case "filter":
					if isEmptyOptionalOrNilPainless(terminalVal) {
						continue
					}
					matched, err := evalPredicateArgOnItemPainless(step.args, unwrapPainlessInternalValue(terminalVal), sourceMap, params, depth+1)
					if err != nil {
						return nil, true, err
					}
					if !matched {
						terminalVal = newPainlessOptional(optKind, false, nil)
					}
					continue
				case "ifPresent":
					if !isEmptyOptionalOrNilPainless(terminalVal) {
						normArg := normalizeMethodReferenceToLambdaPainless(step.args, 1)
						if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx > 0 {
							pNames := parsePainlessLambdaHeader(normArg[:arrowIdx])
							if err := checkLambdaParamNamesR89(pNames); err != nil {
								return nil, true, err
							}
							if len(pNames) > 0 {
								pName := pNames[0]
								prev, hadPrev := params[pName]
								params[pName] = unwrapPainlessInternalValue(terminalVal)
								_, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
								if hadPrev {
									params[pName] = prev
								} else {
									delete(params, pName)
								}
								if err != nil {
									return nil, true, err
								}
							}
						}
					}
					terminalVal = nil
					isOptional = false
					continue
				case "ifPresentOrElse":
					ieArgs := splitTopLevelCommaPainless(step.args)
					if !isEmptyOptionalOrNilPainless(terminalVal) {
						if len(ieArgs) >= 1 {
							normArg := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(ieArgs[0]), 1)
							if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx > 0 {
								pNames := parsePainlessLambdaHeader(normArg[:arrowIdx])
								if err := checkLambdaParamNamesR89(pNames); err != nil {
									return nil, true, err
								}
								if len(pNames) > 0 {
									pName := pNames[0]
									prev, hadPrev := params[pName]
									params[pName] = unwrapPainlessInternalValue(terminalVal)
									_, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
									if hadPrev {
										params[pName] = prev
									} else {
										delete(params, pName)
									}
									if err != nil {
										return nil, true, err
									}
								}
							}
						}
					} else if len(ieArgs) >= 2 {
						normArg := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(ieArgs[1]), 0)
						if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx >= 0 {
							if _, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1); err != nil {
								return nil, true, err
							}
						}
					}
					terminalVal = nil
					isOptional = false
					continue
				case "or":
					if isEmptyOptionalOrNilPainless(terminalVal) {
						normArg := normalizeMethodReferenceToLambdaPainless(step.args, 0)
						if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx >= 0 {
							defVal, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
							if err != nil {
								return nil, true, err
							}
							terminalVal = defVal
						}
					}
					continue
				case "stream":
					var nextItems []any
					if !isEmptyOptionalOrNilPainless(terminalVal) {
						nextItems = []any{unwrapPainlessInternalValue(terminalVal)}
					}
					curIter = sliceStreamIterRound59(nextItems, budget)
					hasTerminal = false
					isOptional = false
					continue
				case "orElseThrow":
					if isEmptyOptionalOrNilPainless(terminalVal) {
						if strings.TrimSpace(step.args) != "" {
							_, err := evalOptionalOrElseThrowSupplierPainless(step.args, sourceMap, params, depth+1)
							return nil, true, err
						}
						return nil, true, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
					}
					terminalVal = unwrapPainlessInternalValue(terminalVal)
					isOptional = false
					continue
				case "orElse":
					if !isEmptyOptionalOrNilPainless(terminalVal) {
						terminalVal = unwrapPainlessInternalValue(terminalVal)
						isOptional = false
						continue
					}
					defVal, err := evalRHSExprDepth(sourceMap, step.args, params, depth+1)
					if err != nil {
						return nil, true, err
					}
					terminalVal = defVal
					isOptional = false
					continue
				case "orElseGet":
					if !isEmptyOptionalOrNilPainless(terminalVal) {
						terminalVal = unwrapPainlessInternalValue(terminalVal)
						isOptional = false
						continue
					}
					normArg := normalizeMethodReferenceToLambdaPainless(step.args, 0)
					if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx >= 0 {
						defVal, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
						if err != nil {
							return nil, true, err
						}
						terminalVal = defVal
					}
					isOptional = false
					continue
				case "get", "getAsInt", "getAsLong", "getAsDouble":
					if isEmptyOptionalOrNilPainless(terminalVal) {
						return nil, true, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
					}
					terminalVal = unwrapPainlessInternalValue(terminalVal)
					isOptional = false
					continue
				case "isPresent":
					terminalVal = !isEmptyOptionalOrNilPainless(terminalVal)
					isOptional = false
					continue
				case "isEmpty":
					terminalVal = isEmptyOptionalOrNilPainless(terminalVal)
					isOptional = false
					continue
				}
				terminalVal = wrapTerminalOptional(terminalVal, optKind)
			}
			// Delegate remaining chained method calls on `terminalVal` via a temporary param
			var sb strings.Builder
			sb.WriteString("__stream_res")
			for _, remStep := range steps[idx:] {
				sb.WriteByte('.')
				sb.WriteString(remStep.name)
				sb.WriteByte('(')
				sb.WriteString(remStep.args)
				sb.WriteByte(')')
			}
			sb.WriteString(tailRest)
			prevTmp, hadTmp := params["__stream_res"]
			params["__stream_res"] = terminalVal
			res, err := evalRHSExprDepth(sourceMap, sb.String(), params, depth+1)
			if hadTmp {
				params["__stream_res"] = prevTmp
			} else {
				delete(params, "__stream_res")
			}
			return res, true, err
		}

		if nextIter, handledStep, stepErr := applyLazyStreamIntermediateRound59(curIter, step, &streamKind, sourceMap, params, budget, depth); handledStep {
			if stepErr != nil {
				return nil, true, stepErr
			}
			curIter = nextIter
			continue
		}

		switch step.name {
		case "collect":
			hasTerminal = true
			items, dErr := drainStreamIterBoundedRound59(curIter, MaxPainlessSliceItems)
			if dErr != nil {
				return nil, true, dErr
			}
			cVal, cErr := evalStreamCollectorPainless(step.args, items, sourceMap, params, depth+1)
			if cErr != nil {
				return nil, true, cErr
			}
			if isOptionalCollectorExprPainless(step.args) {
				isOptional = true
				optKind = "Optional"
			}
			terminalVal = cVal
		case "summaryStatistics":
			hasTerminal = true
			statType := "IntSummaryStatistics"
			switch streamKind {
			case "LongStream":
				statType = "LongSummaryStatistics"
			case "DoubleStream":
				statType = "DoubleSummaryStatistics"
			}
			stats, sErr := newSummaryStatisticsMapPainless(statType, false, 0, 0, 0, 0)
			if sErr != nil {
				return nil, true, sErr
			}
			for {
				it, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				if aErr := summaryStatisticsAcceptPainless(stats, it); aErr != nil {
					return nil, true, aErr
				}
			}
			terminalVal = stats
		case "toList":
			hasTerminal = true
			items, dErr := drainStreamIterBoundedRound59(curIter, MaxPainlessSliceItems)
			if dErr != nil {
				return nil, true, dErr
			}
			terminalVal = shallowCopyUnmodSlicePainless(budget, items)
		case "toArray":
			hasTerminal = true
			items, dErr := drainStreamIterBoundedRound59(curIter, MaxPainlessSliceItems)
			if dErr != nil {
				return nil, true, dErr
			}
			arrType := "Object[]"
			switch streamKind {
			case "IntStream":
				arrType = "int[]"
			case "LongStream":
				arrType = "long[]"
			case "DoubleStream":
				arrType = "double[]"
			}
			if sArg := strings.TrimSpace(step.args); strings.HasSuffix(sArg, "::new") {
				candArr := strings.TrimSpace(strings.TrimSuffix(sArg, "::new"))
				if normArr, valid := normalizeCastTypeCandidateRound59(candArr, budget); valid && strings.HasSuffix(normArr, "[]") {
					arrType = normArr
				}
			}
			cp := make([]any, len(items), max(1, len(items)))
			copy(cp, items)
			terminalVal = markTypedArraySliceRound59(budget, cp, arrType)
		case "count":
			hasTerminal = true
			var cnt int64
			for {
				_, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				cnt++
			}
			terminalVal = cnt
		case "sum":
			hasTerminal = true
			var intSum int64
			sum := 0.0
			allInt := streamKind != "DoubleStream"
			for {
				it, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				if allInt {
					if iv, okI := extractExactIntegralPainless(it, true); okI {
						intSum += iv
						sum += float64(iv)
						continue
					}
					allInt = false
				}
				if f, okF := toFloat64WithRawPainless(it); okF {
					sum += f
					if math.IsNaN(f) || math.IsInf(f, 0) || f != float64(int64(f)) {
						allInt = false
					} else {
						intSum += int64(f)
					}
				}
			}
			if allInt && !math.IsNaN(sum) && !math.IsInf(sum, 0) {
				terminalVal = intSum
			} else {
				terminalVal = sum
			}
		case "average":
			hasTerminal = true
			isOptional = true
			optKind = "OptionalDouble"
			bigSum := new(big.Int)
			sum := 0.0
			allInt := streamKind != "DoubleStream"
			var cnt int64
			for {
				it, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				cnt++
				if allInt {
					if iv, okI := extractExactIntegralPainless(it, true); okI {
						bigSum.Add(bigSum, big.NewInt(iv))
						sum += float64(iv)
						continue
					}
					allInt = false
				}
				if f, okF := toFloat64WithRawPainless(it); okF {
					sum += f
				}
			}
			if cnt == 0 {
				terminalVal = nil
			} else if allInt {
				avg, _ := new(big.Rat).SetFrac(bigSum, big.NewInt(cnt)).Float64()
				terminalVal = avg
			} else {
				terminalVal = sum / float64(cnt)
			}
		case "min", "max":
			hasTerminal = true
			isOptional = true
			optKind = streamKindToOptKind(streamKind)
			hasBest := false
			var best any
			cmpArg := strings.TrimSpace(step.args)
			for {
				it, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				if !hasBest {
					best = it
					hasBest = true
					continue
				}
				if cmpArg == "" {
					if streamKind == "DoubleStream" {
						if fIt, okIt := toFloat64WithRawPainless(it); okIt {
							if fBest, okBest := toFloat64WithRawPainless(best); okBest {
								if step.name == "min" {
									best = javaFloatingMinPainless(fBest, fIt)
								} else {
									best = javaFloatingMaxPainless(fBest, fIt)
								}
								continue
							}
						}
					}
					cmp := comparePainlessValues(it, best)
					if (step.name == "min" && cmp < 0) || (step.name == "max" && cmp > 0) {
						best = it
					}
				} else {
					cmp, err := evalPainlessComparatorPair(cmpArg, it, best, sourceMap, params, depth+1)
					if err != nil {
						return nil, true, err
					}
					if (step.name == "min" && cmp < 0) || (step.name == "max" && cmp > 0) {
						best = it
					}
				}
			}
			if !hasBest {
				terminalVal = nil
			} else {
				terminalVal = best
			}
		case "findFirst", "findAny":
			hasTerminal = true
			isOptional = true
			optKind = streamKindToOptKind(streamKind)
			firstVal, ok, err := curIter()
			if err != nil {
				return nil, true, err
			}
			if ok {
				terminalVal = firstVal
			} else {
				terminalVal = nil
			}
		case "anyMatch", "allMatch", "noneMatch":
			hasTerminal = true
			resBool := step.name != "anyMatch"
			predSteps := 0
			for {
				it, ok, err := curIter()
				if err != nil {
					return nil, true, err
				}
				if !ok {
					break
				}
				if budget != nil && (predSteps&63) == 0 {
					if err := budget.step(); err != nil {
						return nil, true, err
					}
				}
				predSteps++
				matched, err := evalPredicateArgOnItemPainless(step.args, it, sourceMap, params, depth+1)
				if err != nil {
					return nil, true, err
				}
				if step.name == "anyMatch" && matched {
					resBool = true
					break
				}
				if step.name == "allMatch" && !matched {
					resBool = false
					break
				}
				if step.name == "noneMatch" && matched {
					resBool = false
					break
				}
			}
			terminalVal = resBool
		case "reduce":
			hasTerminal = true
			rArgs := splitTopLevelCommaPainless(step.args)
			var acc any
			hasAcc := false
			fnExpr := step.args
			if len(rArgs) >= 2 {
				initVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(rArgs[0]), params, depth+1)
				if err != nil {
					return nil, true, err
				}
				acc = initVal
				hasAcc = true
				fnExpr = strings.TrimSpace(rArgs[1])
			} else {
				isOptional = true
				optKind = streamKindToOptKind(streamKind)
			}
			fnExpr = normalizeMethodReferenceToLambdaPainless(fnExpr, 2)
			arrowIdx := findNextUnquotedSubstr(fnExpr, "->", 0)
			if arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
				if err := checkLambdaParamNamesR89(pNames); err != nil {
					return nil, true, err
				}
				if len(pNames) >= 2 {
					p1, p2 := pNames[0], pNames[1]
					body := fnExpr[arrowIdx+2:]
					prev1, had1 := params[p1]
					prev2, had2 := params[p2]
					for {
						it, ok, err := curIter()
						if err != nil {
							if had1 {
								params[p1] = prev1
							} else {
								delete(params, p1)
							}
							if had2 {
								params[p2] = prev2
							} else {
								delete(params, p2)
							}
							return nil, true, err
						}
						if !ok {
							break
						}
						if !hasAcc {
							acc = it
							hasAcc = true
							continue
						}
						params[p1] = acc
						params[p2] = it
						nextAcc, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
						if err != nil {
							if had1 {
								params[p1] = prev1
							} else {
								delete(params, p1)
							}
							if had2 {
								params[p2] = prev2
							} else {
								delete(params, p2)
							}
							return nil, true, err
						}
						acc = nextAcc
					}
					if had1 {
						params[p1] = prev1
					} else {
						delete(params, p1)
					}
					if had2 {
						params[p2] = prev2
					} else {
						delete(params, p2)
					}
				}
			}
			terminalVal = acc
		case "forEach", "forEachOrdered":
			hasTerminal = true
			if err := execStreamIterForEachRound59(curIter, step.args, sourceMap, params, budget, depth); err != nil {
				return nil, true, err
			}
			terminalVal = nil
		}
	}

	if !hasTerminal {
		drained, dErr := drainStreamIterBoundedRound59(curIter, MaxPainlessSliceItems)
		if dErr != nil {
			return nil, true, dErr
		}
		terminalVal = drained
	} else if isOptional {
		terminalVal = wrapTerminalOptional(terminalVal, optKind)
	}
	if tailRest != "" {
		prevTmp, hadTmp := params["__stream_res"]
		params["__stream_res"] = terminalVal
		res, err := evalRHSExprDepth(sourceMap, "__stream_res"+tailRest, params, depth+1)
		if hadTmp {
			params["__stream_res"] = prevTmp
		} else {
			delete(params, "__stream_res")
		}
		return res, true, err
	}
	return terminalVal, true, nil
}

func evalStreamCollectorPainless(collectorExpr string, items []any, sourceMap, params map[string]any, depth int) (any, error) {
	cExpr := strings.TrimPrefix(strings.TrimSpace(collectorExpr), "java.util.stream.")
	if strings.HasPrefix(cExpr, "Collectors.joining(") && strings.HasSuffix(cExpr, ")") {
		joinArgStr := strings.TrimSpace(cExpr[len("Collectors.joining(") : len(cExpr)-1])
		joinArgs := splitTopLevelCommaPainless(joinArgStr)
		delim, prefix, suffix := "", "", ""
		if len(joinArgs) >= 1 && strings.TrimSpace(joinArgs[0]) != "" {
			dv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[0]), params, depth+1)
			if err != nil {
				return nil, err
			}
			if isEmptyOptionalOrNilPainless(dv) {
				return nil, &painlessExceptionError{exType: "NullPointerException", message: "The delimiter must not be null"}
			}
			delim = FormatValueSafe(dv)
		}
		if len(joinArgs) >= 3 {
			pv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[1]), params, depth+1)
			if err != nil {
				return nil, err
			}
			if isEmptyOptionalOrNilPainless(pv) {
				return nil, &painlessExceptionError{exType: "NullPointerException", message: "The prefix must not be null"}
			}
			prefix = FormatValueSafe(pv)
			sv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[2]), params, depth+1)
			if err != nil {
				return nil, err
			}
			if isEmptyOptionalOrNilPainless(sv) {
				return nil, &painlessExceptionError{exType: "NullPointerException", message: "The suffix must not be null"}
			}
			suffix = FormatValueSafe(sv)
		}
		totalLen := int64(len(prefix)) + int64(len(suffix))
		if totalLen > int64(MaxPainlessStringBytes) {
			return nil, fmt.Errorf("joining output exceeds max length (%d bytes)", MaxPainlessStringBytes)
		}
		parts := make([]string, 0, min(len(items), MaxPainlessSliceItems))
		for i, it := range items {
			part := formatValueForStringPainless(it)
			totalLen += int64(len(part))
			if i > 0 {
				totalLen += int64(len(delim))
			}
			if totalLen > int64(MaxPainlessStringBytes) {
				return nil, fmt.Errorf("joining output exceeds max length (%d bytes)", MaxPainlessStringBytes)
			}
			parts = append(parts, part)
		}
		if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(totalLen), "Collectors.joining"); err != nil {
			return nil, err
		}
		return prefix + strings.Join(parts, delim) + suffix, nil
	}
	if cExpr == "Collectors.toUnmodifiableList()" {
		out := allocUnmodSlicePainless(len(items))
		for _, it := range items {
			if it == nil || it == painlessEmptyOptional {
				return nil, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Collectors.toUnmodifiableList does not permit null elements",
				}
			}
			out = append(out, it)
		}
		markUnmodSlicePainless(getOrInitEvalBudget(params), out)
		return out, nil
	}
	if cExpr == "Collectors.toSet()" || cExpr == "Collectors.toUnmodifiableSet()" {
		isUnmodSet := cExpr == "Collectors.toUnmodifiableSet()"
		var dedup []any
		if isUnmodSet {
			dedup = allocUnmodSlicePainless(len(items))
		} else {
			dedup = make([]any, 0, len(items))
		}
		budget := getOrInitEvalBudget(params)
		for _, it := range items {
			if err := budget.step(); err != nil {
				return nil, err
			}
			if isUnmodSet && (it == nil || it == painlessEmptyOptional) {
				return nil, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Collectors.toUnmodifiableSet does not permit null elements",
				}
			}
			seen := false
			for _, ex := range dedup {
				if err := budget.step(); err != nil {
					return nil, err
				}
				if painlessJavaObjectEquals(it, ex) {
					seen = true
					break
				}
			}
			if !seen {
				dedup = append(dedup, it)
			}
		}
		if isUnmodSet {
			markUnmodSlicePainless(getOrInitEvalBudget(params), dedup)
		}
		dedup = markSetSliceRound59(getOrInitEvalBudget(params), dedup)
		return dedup, nil
	}
	if strings.HasPrefix(cExpr, "Collectors.toCollection(") && strings.HasSuffix(cExpr, ")") {
		supArg := strings.TrimSpace(cExpr[len("Collectors.toCollection(") : len(cExpr)-1])
		isSet := strings.Contains(supArg, "Set")
		isTreeSet := strings.Contains(supArg, "TreeSet")
		budget := getOrInitEvalBudget(params)
		out := make([]any, 0, len(items))
		for _, it := range items {
			if err := budget.step(); err != nil {
				return nil, err
			}
			if isSet {
				seen := false
				for _, ex := range out {
					if err := budget.step(); err != nil {
						return nil, err
					}
					if painlessJavaObjectEquals(it, ex) {
						seen = true
						break
					}
				}
				if seen {
					continue
				}
			}
			out = append(out, it)
		}
		if isTreeSet {
			sort.SliceStable(out, func(i, j int) bool {
				return comparePainlessValues(out[i], out[j]) < 0
			})
		}
		if isSet {
			out = markSetSliceRound59(getOrInitEvalBudget(params), out)
		}
		return out, nil
	}
	if cExpr == "Collectors.counting()" {
		return int64(len(items)), nil
	}
	for _, sumPfx := range []string{"Collectors.summingInt(", "Collectors.summingLong(", "Collectors.summingDouble(", "Collectors.averagingInt(", "Collectors.averagingLong(", "Collectors.averagingDouble("} {
		if strings.HasPrefix(cExpr, sumPfx) && strings.HasSuffix(cExpr, ")") {
			fnExpr := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(cExpr[len(sumPfx):len(cExpr)-1]), 1)
			arrowIdx := findNextUnquotedSubstr(fnExpr, "->", 0)
			isIntSum := sumPfx == "Collectors.summingInt(" || sumPfx == "Collectors.summingLong("
			isIntAvg := sumPfx == "Collectors.averagingInt(" || sumPfx == "Collectors.averagingLong("
			sum := 0.0
			var sumInt int64
			var sumBig *big.Int
			addLong := func(iv int64) {
				if sumBig != nil {
					sumBig.Add(sumBig, big.NewInt(iv))
					return
				}
				next := sumInt + iv
				if (iv > 0 && next < sumInt) || (iv < 0 && next > sumInt) {
					sumBig = new(big.Int).Add(big.NewInt(sumInt), big.NewInt(iv))
					return
				}
				sumInt = next
			}
			if arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
				if err := checkLambdaParamNamesR89(pNames); err != nil {
					return nil, err
				}
				if len(pNames) > 0 {
					pName := pNames[0]
					body := fnExpr[arrowIdx+2:]
					prev, hadPrev := params[pName]
					for _, it := range items {
						params[pName] = it
						mv, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						if isIntSum || isIntAvg {
							if iv, ok := toInt64Painless(mv); ok {
								if isIntAvg {
									addLong(iv)
								} else {
									sumInt += iv
								}
							} else if f, ok := toFloat64(mv); ok {
								if isIntAvg {
									addLong(int64(f))
								} else {
									sumInt += int64(f)
								}
							}
						} else if sumPfx == "Collectors.summingDouble(" || sumPfx == "Collectors.averagingDouble(" {
							if f, ok := toFloat64WithRawPainless(mv); ok {
								sum += f
							}
						} else if f, ok := toFloat64(mv); ok {
							sum += f
						}
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
				}
			}
			if strings.HasPrefix(sumPfx, "Collectors.averaging") {
				if len(items) == 0 {
					return float64(0), nil
				}
				if isIntAvg {
					const maxExactFloatInt = int64(1) << 53
					if sumBig != nil {
						f, _ := new(big.Rat).SetFrac(sumBig, big.NewInt(int64(len(items)))).Float64()
						return f, nil
					}
					if sumInt > maxExactFloatInt || sumInt < -maxExactFloatInt {
						f, _ := new(big.Rat).SetFrac(big.NewInt(sumInt), big.NewInt(int64(len(items)))).Float64()
						return f, nil
					}
					return float64(sumInt) / float64(len(items)), nil
				}
				return sum / float64(len(items)), nil
			}
			if sumPfx == "Collectors.summingDouble(" {
				return sum, nil
			}
			return sumInt, nil
		}
	}
	if (strings.HasPrefix(cExpr, "Collectors.toMap(") || strings.HasPrefix(cExpr, "Collectors.toUnmodifiableMap(")) && strings.HasSuffix(cExpr, ")") {
		isUnmod := strings.HasPrefix(cExpr, "Collectors.toUnmodifiableMap(")
		pfxLen := len("Collectors.toMap(")
		if isUnmod {
			pfxLen = len("Collectors.toUnmodifiableMap(")
		}
		mapArgStr := strings.TrimSpace(cExpr[pfxLen : len(cExpr)-1])
		mapArgs := splitTopLevelCommaPainless(mapArgStr)
		resMap := make(map[string]any, len(items))
		if len(mapArgs) >= 2 {
			kFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(mapArgs[0]), 1)
			vFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(mapArgs[1]), 1)
			kArrow := findNextUnquotedSubstr(kFn, "->", 0)
			vArrow := findNextUnquotedSubstr(vFn, "->", 0)
			if kArrow > 0 && vArrow > 0 {
				kp := parsePainlessLambdaHeader(kFn[:kArrow])
				if err := checkLambdaParamNamesR89(kp); err != nil {
					return nil, err
				}
				vp := parsePainlessLambdaHeader(vFn[:vArrow])
				if err := checkLambdaParamNamesR89(vp); err != nil {
					return nil, err
				}
				if len(kp) > 0 && len(vp) > 0 {
					for _, it := range items {
						prevK, hadK := params[kp[0]]
						params[kp[0]] = it
						kVal, err := evalPainlessLambdaBody(kFn[kArrow+2:], sourceMap, params, depth+1)
						if hadK {
							params[kp[0]] = prevK
						} else {
							delete(params, kp[0])
						}
						if err != nil {
							return nil, err
						}
						prevV, hadV := params[vp[0]]
						params[vp[0]] = it
						vVal, err := evalPainlessLambdaBody(vFn[vArrow+2:], sourceMap, params, depth+1)
						if hadV {
							params[vp[0]] = prevV
						} else {
							delete(params, vp[0])
						}
						if err != nil {
							return nil, err
						}
						if isUnmod && (kVal == nil || kVal == painlessEmptyOptional) {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "toUnmodifiableMap does not permit null keys"}
						}
						if vVal == nil || vVal == painlessEmptyOptional {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "toMap does not permit null values"}
						}
						kStr := encodePainlessMapKeyRound57(kVal)
						if prevEntry, exists := resMap[kStr]; exists {
							if len(mapArgs) < 3 {
								return nil, &painlessExceptionError{
									exType:  "IllegalStateException",
									message: fmt.Sprintf("Duplicate key %s (attempted merging values %s and %s)", formatValueForStringPainless(kVal), FormatValueSafe(prevEntry), FormatValueSafe(vVal)),
								}
							}
							mFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(mapArgs[2]), 2)
							if mArrow := findNextUnquotedSubstr(mFn, "->", 0); mArrow > 0 {
								mp := parsePainlessLambdaHeader(mFn[:mArrow])
								if err := checkLambdaParamNamesR89(mp); err != nil {
									return nil, err
								}
								if len(mp) >= 2 {
									prev1, had1 := params[mp[0]]
									prev2, had2 := params[mp[1]]
									params[mp[0]] = prevEntry
									params[mp[1]] = vVal
									merged, mErr := evalPainlessLambdaBody(mFn[mArrow+2:], sourceMap, params, depth+1)
									if had1 {
										params[mp[0]] = prev1
									} else {
										delete(params, mp[0])
									}
									if had2 {
										params[mp[1]] = prev2
									} else {
										delete(params, mp[1])
									}
									if mErr != nil {
										return nil, mErr
									}
									vVal = merged
								}
							}
						}
						if isUnmod && (vVal == nil || vVal == painlessEmptyOptional) {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "toUnmodifiableMap merge function returned null"}
						}
						if vVal == nil || vVal == painlessEmptyOptional {
							delete(resMap, kStr)
						} else {
							resMap[kStr] = vVal
						}
					}
				}
			}
		}
		if isUnmod {
			markUnmodMapPainless(getOrInitEvalBudget(params), resMap)
		}
		return resMap, nil
	}
	if strings.HasPrefix(cExpr, "Collectors.groupingBy(") && strings.HasSuffix(cExpr, ")") {
		grpArgStr := strings.TrimSpace(cExpr[len("Collectors.groupingBy(") : len(cExpr)-1])
		grpArgs := splitTopLevelCommaPainless(grpArgStr)
		groups := make(map[string][]any)
		var keyOrder []string
		if len(grpArgs) >= 1 {
			cFn, cArrow, cErr := validateAndNormalizeMapLambdaRound57(grpArgs[0], 1, "classifier", sourceMap, params, depth)
			if cErr != nil {
				return nil, cErr
			}
			if cArrow > 0 {
				cp := parsePainlessLambdaHeader(cFn[:cArrow])
				if err := checkLambdaParamNamesR89(cp); err != nil {
					return nil, err
				}
				if len(cp) > 0 {
					pName := cp[0]
					prev, hadPrev := params[pName]
					prevVT, hadVT := params["__var_type_"+pName]
					prevUC, hadUC := params["__user_var_class_"+pName]
					delete(params, "__var_type_"+pName)
					delete(params, "__user_var_class_"+pName)
					restoreGrpParam := func() {
						if hadPrev {
							params[pName] = prev
						} else {
							delete(params, pName)
						}
						if hadVT {
							params["__var_type_"+pName] = prevVT
						} else {
							delete(params, "__var_type_"+pName)
						}
						if hadUC {
							params["__user_var_class_"+pName] = prevUC
						} else {
							delete(params, "__user_var_class_"+pName)
						}
					}
					for _, it := range items {
						params[pName] = it
						kVal, err := evalPainlessLambdaBody(cFn[cArrow+2:], sourceMap, params, depth+1)
						if err != nil {
							restoreGrpParam()
							return nil, err
						}
						if isEmptyOptionalOrNilPainless(kVal) {
							restoreGrpParam()
							return nil, &painlessExceptionError{
								exType:  "NullPointerException",
								message: "element cannot be mapped to a null key",
							}
						}
						kStr := encodePainlessMapKeyRound57(kVal)
						if _, exists := groups[kStr]; !exists {
							keyOrder = append(keyOrder, kStr)
						}
						groups[kStr] = append(groups[kStr], it)
					}
					restoreGrpParam()
				}
			}
		}
		resMap := make(map[string]any, len(groups))
		downstream := "Collectors.toList()"
		if len(grpArgs) >= 3 {
			downstream = strings.TrimSpace(grpArgs[2])
		} else if len(grpArgs) >= 2 {
			downstream = strings.TrimSpace(grpArgs[1])
		}
		for _, kStr := range keyOrder {
			dsVal, err := evalStreamCollectorPainless(downstream, groups[kStr], sourceMap, params, depth+1)
			if err != nil {
				return nil, err
			}
			resMap[kStr] = dsVal
		}
		return resMap, nil
	}
	if strings.HasPrefix(cExpr, "Collectors.partitioningBy(") && strings.HasSuffix(cExpr, ")") {
		partArgStr := strings.TrimSpace(cExpr[len("Collectors.partitioningBy(") : len(cExpr)-1])
		partArgs := splitTopLevelCommaPainless(partArgStr)
		trueSlice := []any{}
		falseSlice := []any{}
		if len(partArgs) >= 1 {
			pFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(partArgs[0]), 1)
			if pArrow := findNextUnquotedSubstr(pFn, "->", 0); pArrow > 0 {
				pp := parsePainlessLambdaHeader(pFn[:pArrow])
				if err := checkLambdaParamNamesR89(pp); err != nil {
					return nil, err
				}
				if len(pp) > 0 {
					pName := pp[0]
					prev, hadPrev := params[pName]
					for _, it := range items {
						params[pName] = it
						matched, err := evalPainlessPredicateLambda(pFn[pArrow+2:], sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						if matched {
							trueSlice = append(trueSlice, it)
						} else {
							falseSlice = append(falseSlice, it)
						}
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
				}
			}
		}
		if len(partArgs) >= 2 {
			ds := strings.TrimSpace(partArgs[1])
			tv, err := evalStreamCollectorPainless(ds, trueSlice, sourceMap, params, depth+1)
			if err != nil {
				return nil, err
			}
			fv, err := evalStreamCollectorPainless(ds, falseSlice, sourceMap, params, depth+1)
			if err != nil {
				return nil, err
			}
			return map[string]any{"true": tv, "false": fv}, nil
		}
		return map[string]any{"true": trueSlice, "false": falseSlice}, nil
	}
	for _, statPfx := range []string{"Collectors.summarizingInt(", "Collectors.summarizingLong(", "Collectors.summarizingDouble("} {
		if strings.HasPrefix(cExpr, statPfx) && strings.HasSuffix(cExpr, ")") {
			fnExpr := strings.TrimSpace(cExpr[len(statPfx) : len(cExpr)-1])
			statType := "IntSummaryStatistics"
			switch statPfx {
			case "Collectors.summarizingLong(":
				statType = "LongSummaryStatistics"
			case "Collectors.summarizingDouble(":
				statType = "DoubleSummaryStatistics"
			}
			return computeSummaryStatsWithKindPainless(items, fnExpr, statType, sourceMap, params, depth+1)
		}
	}
	if strings.HasPrefix(cExpr, "Collectors.collectingAndThen(") && strings.HasSuffix(cExpr, ")") {
		catArgStr := strings.TrimSpace(cExpr[len("Collectors.collectingAndThen(") : len(cExpr)-1])
		catArgs := splitTopLevelCommaPainless(catArgStr)
		if len(catArgs) >= 2 {
			dsVal, err := evalStreamCollectorPainless(strings.TrimSpace(catArgs[0]), items, sourceMap, params, depth+1)
			if err != nil {
				return nil, err
			}
			finExpr := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(catArgs[1]), 1)
			if arrowIdx := findNextUnquotedSubstr(finExpr, "->", 0); arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(finExpr[:arrowIdx])
				if err := checkLambdaParamNamesR89(pNames); err != nil {
					return nil, err
				}
				if len(pNames) > 0 {
					pName := pNames[0]
					prev, hadPrev := params[pName]
					params[pName] = dsVal
					res, err := evalPainlessLambdaBody(finExpr[arrowIdx+2:], sourceMap, params, depth+1)
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
					return res, err
				}
			}
			return dsVal, nil
		}
	}
	if strings.HasPrefix(cExpr, "Collectors.reducing(") && strings.HasSuffix(cExpr, ")") {
		redArgStr := strings.TrimSpace(cExpr[len("Collectors.reducing(") : len(cExpr)-1])
		redArgs := splitTopLevelCommaPainless(redArgStr)
		var acc any
		hasAcc := false
		var mapExpr, opExpr string
		switch len(redArgs) {
		case 1:
			opExpr = strings.TrimSpace(redArgs[0])
		case 2:
			initVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(redArgs[0]), params, depth+1)
			if err != nil {
				return nil, err
			}
			acc = initVal
			hasAcc = true
			opExpr = strings.TrimSpace(redArgs[1])
		default:
			if len(redArgs) >= 3 {
				initVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(redArgs[0]), params, depth+1)
				if err != nil {
					return nil, err
				}
				acc = initVal
				hasAcc = true
				mapExpr = strings.TrimSpace(redArgs[1])
				opExpr = strings.TrimSpace(redArgs[2])
			}
		}
		workItems := items
		if mapExpr != "" {
			mapExpr = normalizeMethodReferenceToLambdaPainless(mapExpr, 1)
			if mArrow := findNextUnquotedSubstr(mapExpr, "->", 0); mArrow > 0 {
				mp := parsePainlessLambdaHeader(mapExpr[:mArrow])
				if err := checkLambdaParamNamesR89(mp); err != nil {
					return nil, err
				}
				if len(mp) > 0 {
					pName := mp[0]
					prev, hadPrev := params[pName]
					mapped := make([]any, 0, len(items))
					for _, it := range items {
						params[pName] = it
						mv, err := evalPainlessLambdaBody(mapExpr[mArrow+2:], sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						mapped = append(mapped, mv)
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
					workItems = mapped
				}
			}
		}
		opExpr = normalizeMethodReferenceToLambdaPainless(opExpr, 2)
		if oArrow := findNextUnquotedSubstr(opExpr, "->", 0); oArrow > 0 {
			opNames := parsePainlessLambdaHeader(opExpr[:oArrow])
			if err := checkLambdaParamNamesR89(opNames); err != nil {
				return nil, err
			}
			if len(opNames) >= 2 {
				p1, p2 := opNames[0], opNames[1]
				body := opExpr[oArrow+2:]
				prev1, had1 := params[p1]
				prev2, had2 := params[p2]
				for _, it := range workItems {
					if !hasAcc {
						acc = it
						hasAcc = true
						continue
					}
					params[p1] = acc
					params[p2] = it
					nextAcc, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
					if err != nil {
						if had1 {
							params[p1] = prev1
						} else {
							delete(params, p1)
						}
						if had2 {
							params[p2] = prev2
						} else {
							delete(params, p2)
						}
						return nil, err
					}
					acc = nextAcc
				}
				if had1 {
					params[p1] = prev1
				} else {
					delete(params, p1)
				}
				if had2 {
					params[p2] = prev2
				} else {
					delete(params, p2)
				}
			}
		}
		if len(redArgs) == 1 {
			return newPainlessOptional("Optional", hasAcc && !isEmptyOptionalOrNilPainless(acc), acc), nil
		}
		return acc, nil
	}
	if strings.HasPrefix(cExpr, "Collectors.mapping(") && strings.HasSuffix(cExpr, ")") {
		mapArgStr := strings.TrimSpace(cExpr[len("Collectors.mapping(") : len(cExpr)-1])
		mapArgs := splitTopLevelCommaPainless(mapArgStr)
		if len(mapArgs) >= 2 {
			mFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(mapArgs[0]), 1)
			ds := strings.TrimSpace(mapArgs[1])
			mapped := make([]any, 0, len(items))
			if mArrow := findNextUnquotedSubstr(mFn, "->", 0); mArrow > 0 {
				mp := parsePainlessLambdaHeader(mFn[:mArrow])
				if err := checkLambdaParamNamesR89(mp); err != nil {
					return nil, err
				}
				if len(mp) > 0 {
					pName := mp[0]
					prev, hadPrev := params[pName]
					for _, it := range items {
						params[pName] = it
						mv, err := evalPainlessLambdaBody(mFn[mArrow+2:], sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						mapped = append(mapped, mv)
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
				}
			}
			return evalStreamCollectorPainless(ds, mapped, sourceMap, params, depth+1)
		}
	}
	if strings.HasPrefix(cExpr, "Collectors.filtering(") && strings.HasSuffix(cExpr, ")") {
		fArgStr := strings.TrimSpace(cExpr[len("Collectors.filtering(") : len(cExpr)-1])
		fArgs := splitTopLevelCommaPainless(fArgStr)
		if len(fArgs) >= 2 {
			pFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(fArgs[0]), 1)
			ds := strings.TrimSpace(fArgs[1])
			filtered := make([]any, 0, len(items))
			if pArrow := findNextUnquotedSubstr(pFn, "->", 0); pArrow > 0 {
				pp := parsePainlessLambdaHeader(pFn[:pArrow])
				if err := checkLambdaParamNamesR89(pp); err != nil {
					return nil, err
				}
				if len(pp) > 0 {
					pName := pp[0]
					prev, hadPrev := params[pName]
					for _, it := range items {
						params[pName] = it
						matched, err := evalPainlessPredicateLambda(pFn[pArrow+2:], sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						if matched {
							filtered = append(filtered, it)
						}
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
				}
			}
			return evalStreamCollectorPainless(ds, filtered, sourceMap, params, depth+1)
		}
	}
	if strings.HasPrefix(cExpr, "Collectors.flatMapping(") && strings.HasSuffix(cExpr, ")") {
		fmArgStr := strings.TrimSpace(cExpr[len("Collectors.flatMapping(") : len(cExpr)-1])
		fmArgs := splitTopLevelCommaPainless(fmArgStr)
		if len(fmArgs) >= 2 {
			mFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(fmArgs[0]), 1)
			ds := strings.TrimSpace(fmArgs[1])
			var flattened []any
			if mArrow := findNextUnquotedSubstr(mFn, "->", 0); mArrow > 0 {
				mp := parsePainlessLambdaHeader(mFn[:mArrow])
				if err := checkLambdaParamNamesR89(mp); err != nil {
					return nil, err
				}
				if len(mp) > 0 {
					pName := mp[0]
					body := strings.TrimSpace(mFn[mArrow+2:])
					body = strings.TrimSuffix(body, ".stream()")
					prev, hadPrev := params[pName]
					for _, it := range items {
						params[pName] = it
						mv, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
						if err != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, err
						}
						if opt, isOpt := mv.(*painlessOptional); isOpt {
							if opt != nil && opt.present && len(flattened) < MaxPainlessSliceItems {
								flattened = append(flattened, opt.val)
							}
						} else if mv == painlessEmptyOptional {
							// Empty Optional.stream() produces no elements
						} else if rs, isRS := mv.(*painlessRangeStream); isRS {
							if rs != nil {
								if remaining := MaxPainlessSliceItems - len(flattened); remaining > 0 {
									iter, _ := streamSourceToIterRound59(rs, getOrInitEvalBudget(params))
									drained, dErr := drainStreamIterBoundedRound59(iter, remaining)
									if dErr != nil {
										if hadPrev {
											params[pName] = prev
										} else {
											delete(params, pName)
										}
										return nil, dErr
									}
									flattened = append(flattened, drained...)
								}
							}
						} else if cs, isCS := mv.(*painlessConcatStream); isCS {
							if cs != nil {
								if remaining := MaxPainlessSliceItems - len(flattened); remaining > 0 {
									iter, _ := streamSourceToIterRound59(cs, getOrInitEvalBudget(params))
									drained, dErr := drainStreamIterBoundedRound59(iter, remaining)
									if dErr != nil {
										if hadPrev {
											params[pName] = prev
										} else {
											delete(params, pName)
										}
										return nil, dErr
									}
									flattened = append(flattened, drained...)
								}
							}
						} else if subArr, ok := mv.([]any); ok {
							for _, el := range subArr {
								if len(flattened) >= MaxPainlessSliceItems {
									break
								}
								flattened = append(flattened, el)
							}
						} else if subStr, ok := mv.([]string); ok {
							for _, el := range subStr {
								if len(flattened) >= MaxPainlessSliceItems {
									break
								}
								flattened = append(flattened, el)
							}
						} else if subI64, ok := mv.([]int64); ok {
							for _, el := range subI64 {
								if len(flattened) >= MaxPainlessSliceItems {
									break
								}
								flattened = append(flattened, el)
							}
						} else if subF64, ok := mv.([]float64); ok {
							for _, el := range subF64 {
								if len(flattened) >= MaxPainlessSliceItems {
									break
								}
								flattened = append(flattened, el)
							}
						} else if mv != nil && len(flattened) < MaxPainlessSliceItems {
							flattened = append(flattened, mv)
						}
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
				}
			}
			return evalStreamCollectorPainless(ds, flattened, sourceMap, params, depth+1)
		}
	}
	if strings.HasPrefix(cExpr, "Collectors.teeing(") && strings.HasSuffix(cExpr, ")") {
		tArgStr := strings.TrimSpace(cExpr[len("Collectors.teeing(") : len(cExpr)-1])
		tArgs := splitTopLevelCommaPainless(tArgStr)
		if len(tArgs) >= 3 {
			r1, err1 := evalStreamCollectorPainless(strings.TrimSpace(tArgs[0]), items, sourceMap, params, depth+1)
			if err1 != nil {
				return nil, err1
			}
			r2, err2 := evalStreamCollectorPainless(strings.TrimSpace(tArgs[1]), items, sourceMap, params, depth+1)
			if err2 != nil {
				return nil, err2
			}
			mFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(tArgs[2]), 2)
			if mArrow := findNextUnquotedSubstr(mFn, "->", 0); mArrow > 0 {
				mp := parsePainlessLambdaHeader(mFn[:mArrow])
				if err := checkLambdaParamNamesR89(mp); err != nil {
					return nil, err
				}
				if len(mp) >= 2 {
					prev1, had1 := params[mp[0]]
					prev2, had2 := params[mp[1]]
					params[mp[0]] = r1
					params[mp[1]] = r2
					merged, err := evalPainlessLambdaBody(mFn[mArrow+2:], sourceMap, params, depth+1)
					if had1 {
						params[mp[0]] = prev1
					} else {
						delete(params, mp[0])
					}
					if had2 {
						params[mp[1]] = prev2
					} else {
						delete(params, mp[1])
					}
					return merged, err
				}
			}
		}
	}
	for _, mmPfx := range []string{"Collectors.minBy(", "Collectors.maxBy("} {
		if strings.HasPrefix(cExpr, mmPfx) && strings.HasSuffix(cExpr, ")") {
			if len(items) == 0 {
				return newPainlessOptional("Optional", false, nil), nil
			}
			cmpArg := strings.TrimSpace(cExpr[len(mmPfx) : len(cExpr)-1])
			best := items[0]
			for i := 1; i < len(items); i++ {
				cmpRes, err := evalPainlessComparatorPair(cmpArg, items[i], best, sourceMap, params, depth+1)
				if err != nil {
					return nil, err
				}
				if (mmPfx == "Collectors.minBy(" && cmpRes < 0) || (mmPfx == "Collectors.maxBy(" && cmpRes > 0) {
					best = items[i]
				}
			}
			return newPainlessOptional("Optional", !isEmptyOptionalOrNilPainless(best), best), nil
		}
	}
	if strings.Contains(cExpr, "toSet") {
		return evalStreamCollectorPainless("Collectors.toSet()", items, sourceMap, params, depth)
	}
	return items, nil
}

func isOptionalCollectorExprPainless(collectorExpr string) bool {
	cExpr := strings.TrimPrefix(strings.TrimSpace(collectorExpr), "java.util.stream.")
	if strings.HasPrefix(cExpr, "Collectors.minBy(") || strings.HasPrefix(cExpr, "Collectors.maxBy(") {
		return true
	}
	if strings.HasPrefix(cExpr, "Collectors.reducing(") && strings.HasSuffix(cExpr, ")") {
		redArgStr := strings.TrimSpace(cExpr[len("Collectors.reducing(") : len(cExpr)-1])
		return len(splitTopLevelCommaPainless(redArgStr)) == 1
	}
	return false
}

func isStreamStepMethodPainless(name string) bool {
	switch name {
	case "filter", "takeWhile", "dropWhile", "map", "mapToObj", "mapToInt", "mapToLong", "mapToDouble",
		"flatMap", "flatMapToInt", "flatMapToLong", "flatMapToDouble",
		"distinct", "sorted", "limit", "skip", "peek", "boxed", "asDoubleStream", "asLongStream",
		"collect", "toList", "toArray", "count", "sum", "average", "min", "max", "findFirst", "findAny",
		"anyMatch", "allMatch", "noneMatch", "reduce", "summaryStatistics", "forEach", "forEachOrdered":
		return true
	}
	return false
}

func sortedNavigableMapKeysPainless(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if isInternalPainlessMapKey(m, k) {
			continue
		}
		keys = append(keys, k)
	}
	desc := m != nil && m["__descending"] == true
	sort.Slice(keys, func(i, j int) bool {
		cmp := comparePainlessValues(keys[i], keys[j])
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
	return keys
}

func syncMutatedMapExprPainless(recExpr string, sourceMap, params map[string]any) {
	recExpr = strings.TrimSpace(recExpr)
	if recExpr == "" {
		return
	}
	for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
		if strings.HasPrefix(recExpr, pfx) {
			relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
			syncSourceAliasToLocalVars(sourceMap, params, relPath)
			return
		}
	}
	cleanRec := strings.TrimSuffix(recExpr, "?")
	mapPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
	if len(mapPath) > 0 {
		syncLocalVarAlias(sourceMap, params, decodeBracketSeg(mapPath[0]))
	}
}

func evalCollectionZeroArgMethodPainless(mSuffix, recExpr string, recVal any, sourceMap, params map[string]any) (any, error) {
	switch tv := recVal.(type) {
	case map[string]any:
		keys := sortedNavigableMapKeysPainless(tv)
		switch mSuffix {
		case ".firstKey()":
			if len(keys) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "TreeMap is empty"}
			}
			return keys[0], nil
		case ".lastKey()":
			if len(keys) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "TreeMap is empty"}
			}
			return keys[len(keys)-1], nil
		case ".firstEntry()":
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[0]
			return map[string]any{"key": k, "value": tv[k], "__parent_map": tv}, nil
		case ".lastEntry()":
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[len(keys)-1]
			return map[string]any{"key": k, "value": tv[k], "__parent_map": tv}, nil
		case ".pollFirstEntry()":
			budget := getOrInitEvalBudget(params)
			if err := checkMutableContainerPainless(budget, tv); err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[0]
			bm, hasBM := tv["__backing_map"].(map[string]any)
			if hasBM && bm != nil {
				if err := checkMutableContainerPainless(budget, bm); err != nil {
					return nil, err
				}
				if isProtectedParamsMapR91(bm, params, budget) {
					if err := rejectInternalParamsKeyR87(k, "modify"); err != nil {
						return nil, err
					}
				}
			}
			v := tv[k]
			delete(tv, k)
			if hasBM && bm != nil {
				delete(bm, k)
			}
			syncMutatedMapExprPainless(recExpr, sourceMap, params)
			return map[string]any{"key": k, "value": v}, nil
		case ".pollLastEntry()":
			budget := getOrInitEvalBudget(params)
			if err := checkMutableContainerPainless(budget, tv); err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[len(keys)-1]
			bm, hasBM := tv["__backing_map"].(map[string]any)
			if hasBM && bm != nil {
				if err := checkMutableContainerPainless(budget, bm); err != nil {
					return nil, err
				}
				if isProtectedParamsMapR91(bm, params, budget) {
					if err := rejectInternalParamsKeyR87(k, "modify"); err != nil {
						return nil, err
					}
				}
			}
			v := tv[k]
			delete(tv, k)
			if hasBM && bm != nil {
				delete(bm, k)
			}
			syncMutatedMapExprPainless(recExpr, sourceMap, params)
			return map[string]any{"key": k, "value": v}, nil
		case ".navigableKeySet()":
			out := make([]any, len(keys))
			for i, k := range keys {
				out[i] = k
			}
			return out, nil
		case ".descendingKeySet()":
			out := make([]any, len(keys))
			for i, k := range keys {
				out[len(keys)-1-i] = k
			}
			return out, nil
		case ".descendingMap()":
			cp := make(map[string]any, len(tv)+2)
			for k, v := range tv {
				if !isInternalPainlessMapKey(tv, k) {
					cp[k] = v
				}
			}
			desc, _ := tv["__descending"].(bool)
			cp["__descending"] = !desc
			if bm, ok := tv["__backing_map"].(map[string]any); ok && bm != nil {
				cp["__backing_map"] = bm
			} else {
				cp["__backing_map"] = tv
			}
			return cp, nil
		}
	case []any:
		switch mSuffix {
		case ".first()", ".getFirst()", ".element()":
			if len(tv) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "Collection is empty"}
			}
			return tv[0], nil
		case ".last()", ".getLast()":
			if len(tv) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "Collection is empty"}
			}
			return tv[len(tv)-1], nil
		case ".peekFirst()", ".peek()":
			if len(tv) == 0 {
				return nil, nil
			}
			return tv[0], nil
		case ".peekLast()":
			if len(tv) == 0 {
				return nil, nil
			}
			return tv[len(tv)-1], nil
		case ".pollFirst()", ".poll()":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(tv) == 0 {
				return nil, nil
			}
			first := tv[0]
			next := make([]any, len(tv)-1)
			copy(next, tv[1:])
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			return first, nil
		case ".pollLast()":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(tv) == 0 {
				return nil, nil
			}
			last := tv[len(tv)-1]
			next := make([]any, len(tv)-1)
			copy(next, tv[:len(tv)-1])
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			return last, nil
		case ".removeFirst()", ".pop()":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(tv) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "Collection is empty"}
			}
			first := tv[0]
			next := make([]any, len(tv)-1)
			copy(next, tv[1:])
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			return first, nil
		case ".removeLast()":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(tv) == 0 {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "Collection is empty"}
			}
			last := tv[len(tv)-1]
			next := make([]any, len(tv)-1)
			copy(next, tv[:len(tv)-1])
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			return last, nil
		case ".descendingSet()":
			out := make([]any, len(tv))
			for i, el := range tv {
				out[len(tv)-1-i] = el
			}
			out = markSetSliceRound59(getOrInitEvalBudget(params), out)
			return out, nil
		}
	}
	return nil, nil
}

func evalNavigableOrDequeMethodPainless(mName, recExpr string, recVal any, argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	args := splitTopLevelCommaPainless(argExpr)
	evalArg := func(idx int) (any, error) {
		if idx >= len(args) {
			return nil, nil
		}
		return evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
	}
	switch tv := recVal.(type) {
	case map[string]any:
		keys := sortedNavigableMapKeysPainless(tv)
		desc := tv != nil && tv["__descending"] == true
		switch mName {
		case ".floorKey(", ".ceilingKey(", ".lowerKey(", ".higherKey(",
			".floorEntry(", ".ceilingEntry(", ".lowerEntry(", ".higherEntry(":
			targetVal, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			isEntry := strings.HasSuffix(mName, "Entry(")
			matchedKey := ""
			found := false
			for _, k := range keys {
				cmp := comparePainlessValues(k, targetVal)
				if desc {
					cmp = -cmp
				}
				switch mName {
				case ".lowerKey(", ".lowerEntry(":
					if cmp < 0 {
						matchedKey = k
						found = true
					}
				case ".floorKey(", ".floorEntry(":
					if cmp <= 0 {
						matchedKey = k
						found = true
					}
				case ".ceilingKey(", ".ceilingEntry(":
					if cmp >= 0 && !found {
						matchedKey = k
						found = true
					}
				case ".higherKey(", ".higherEntry(":
					if cmp > 0 && !found {
						matchedKey = k
						found = true
					}
				}
			}
			if !found {
				return nil, nil
			}
			if isEntry {
				return map[string]any{"key": matchedKey, "value": tv[matchedKey], "__parent_map": tv}, nil
			}
			return matchedKey, nil
		case ".headMap(":
			toKey, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			inclusive := false
			if len(args) >= 2 {
				incVal, err2 := evalArg(1)
				if err2 != nil {
					return nil, err2
				}
				inclusive, _ = incVal.(bool)
			}
			out := map[string]any{}
			if desc {
				out["__descending"] = true
			}
			for _, k := range keys {
				cmp := comparePainlessValues(k, toKey)
				if desc {
					cmp = -cmp
				}
				if cmp < 0 || (inclusive && cmp == 0) {
					out[k] = tv[k]
				}
			}
			return out, nil
		case ".tailMap(":
			fromKey, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			inclusive := true
			if len(args) >= 2 {
				incVal, err2 := evalArg(1)
				if err2 != nil {
					return nil, err2
				}
				inclusive, _ = incVal.(bool)
			}
			out := map[string]any{}
			if desc {
				out["__descending"] = true
			}
			for _, k := range keys {
				cmp := comparePainlessValues(k, fromKey)
				if desc {
					cmp = -cmp
				}
				if cmp > 0 || (inclusive && cmp == 0) {
					out[k] = tv[k]
				}
			}
			return out, nil
		case ".subMap(":
			var fromKey, toKey any
			fromInc, toInc := true, false
			if len(args) >= 4 {
				var err error
				if fromKey, err = evalArg(0); err != nil {
					return nil, err
				}
				inc1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				fromInc, _ = inc1.(bool)
				if toKey, err = evalArg(2); err != nil {
					return nil, err
				}
				inc2, err2 := evalArg(3)
				if err2 != nil {
					return nil, err2
				}
				toInc, _ = inc2.(bool)
			} else if len(args) >= 2 {
				var err error
				if fromKey, err = evalArg(0); err != nil {
					return nil, err
				}
				if toKey, err = evalArg(1); err != nil {
					return nil, err
				}
			}
			out := map[string]any{}
			if desc {
				out["__descending"] = true
			}
			for _, k := range keys {
				cFrom := comparePainlessValues(k, fromKey)
				cTo := comparePainlessValues(k, toKey)
				if desc {
					cFrom = -cFrom
					cTo = -cTo
				}
				okFrom := cFrom > 0 || (fromInc && cFrom == 0)
				okTo := cTo < 0 || (toInc && cTo == 0)
				if okFrom && okTo {
					out[k] = tv[k]
				}
			}
			return out, nil
		}
	case []any:
		switch mName {
		case ".floor(", ".ceiling(", ".lower(", ".higher(":
			targetVal, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			sorted := make([]any, len(tv))
			copy(sorted, tv)
			_ = sortPainlessSliceInPlace(sorted, "", sourceMap, params, depth+1)
			var matched any
			found := false
			for _, item := range sorted {
				cmp := comparePainlessValues(item, targetVal)
				switch mName {
				case ".lower(":
					if cmp < 0 {
						matched = item
						found = true
					}
				case ".floor(":
					if cmp <= 0 {
						matched = item
						found = true
					}
				case ".ceiling(":
					if cmp >= 0 && !found {
						matched = item
						found = true
					}
				case ".higher(":
					if cmp > 0 && !found {
						matched = item
						found = true
					}
				}
			}
			if !found {
				return nil, nil
			}
			return matched, nil
		case ".headSet(":
			toVal, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			inclusive := false
			if len(args) >= 2 {
				incVal, err2 := evalArg(1)
				if err2 != nil {
					return nil, err2
				}
				inclusive, _ = incVal.(bool)
			}
			out := []any{}
			for _, item := range tv {
				cmp := comparePainlessValues(item, toVal)
				if cmp < 0 || (inclusive && cmp == 0) {
					out = append(out, item)
				}
			}
			return out, nil
		case ".tailSet(":
			fromVal, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			inclusive := true
			if len(args) >= 2 {
				incVal, err2 := evalArg(1)
				if err2 != nil {
					return nil, err2
				}
				inclusive, _ = incVal.(bool)
			}
			out := []any{}
			for _, item := range tv {
				cmp := comparePainlessValues(item, fromVal)
				if cmp > 0 || (inclusive && cmp == 0) {
					out = append(out, item)
				}
			}
			return out, nil
		case ".subSet(":
			var fromVal, toVal any
			fromInc, toInc := true, false
			if len(args) >= 4 {
				var err error
				if fromVal, err = evalArg(0); err != nil {
					return nil, err
				}
				inc1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				fromInc, _ = inc1.(bool)
				if toVal, err = evalArg(2); err != nil {
					return nil, err
				}
				inc2, err2 := evalArg(3)
				if err2 != nil {
					return nil, err2
				}
				toInc, _ = inc2.(bool)
			} else if len(args) >= 2 {
				var err error
				if fromVal, err = evalArg(0); err != nil {
					return nil, err
				}
				if toVal, err = evalArg(1); err != nil {
					return nil, err
				}
			}
			out := []any{}
			for _, item := range tv {
				cFrom := comparePainlessValues(item, fromVal)
				cTo := comparePainlessValues(item, toVal)
				okFrom := cFrom > 0 || (fromInc && cFrom == 0)
				okTo := cTo < 0 || (toInc && cTo == 0)
				if okFrom && okTo {
					out = append(out, item)
				}
			}
			return out, nil
		case ".offerFirst(", ".addFirst(", ".push(":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return false, err
			}
			v, err := evalArg(0)
			if err != nil {
				return false, err
			}
			next := make([]any, 0, len(tv)+1)
			next = append(next, v)
			next = append(next, tv...)
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			if mName == ".offerFirst(" {
				return true, nil
			}
			return nil, nil
		case ".offerLast(", ".offer(", ".addLast(":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return false, err
			}
			v, err := evalArg(0)
			if err != nil {
				return false, err
			}
			next := make([]any, len(tv), len(tv)+1)
			copy(next, tv)
			next = append(next, v)
			if params != nil && params["__col_kind_"+strings.TrimSpace(recExpr)] == "PriorityQueue" && len(next) > 1 {
				_ = sortPainlessSliceInPlace(next, "", sourceMap, params, depth+1)
			}
			syncMutatedListExprPainless(recExpr, next, sourceMap, params)
			if mName == ".addLast(" {
				return nil, nil
			}
			return true, nil
		case ".removeFirstOccurrence(":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return false, err
			}
			v, err := evalArg(0)
			if err != nil {
				return false, err
			}
			for i, item := range tv {
				if painlessValuesEqual(item, v) {
					next := make([]any, 0, len(tv)-1)
					next = append(next, tv[:i]...)
					next = append(next, tv[i+1:]...)
					syncMutatedListExprPainless(recExpr, next, sourceMap, params)
					return true, nil
				}
			}
			return false, nil
		case ".removeLastOccurrence(":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return false, err
			}
			v, err := evalArg(0)
			if err != nil {
				return false, err
			}
			for i := len(tv) - 1; i >= 0; i-- {
				if painlessValuesEqual(tv[i], v) {
					next := make([]any, 0, len(tv)-1)
					next = append(next, tv[:i]...)
					next = append(next, tv[i+1:]...)
					syncMutatedListExprPainless(recExpr, next, sourceMap, params)
					return true, nil
				}
			}
			return false, nil
		}
	}
	return nil, nil
}

func evalStreamIterateOrGeneratePainless(pfx, argStr string, steps []painlessStreamStep, sourceMap, params map[string]any, depth int) ([]any, error) {
	maxItems := MaxPainlessSliceItems
	skipAccum := 0
	for _, st := range steps {
		if st.name == "skip" {
			if sv, err := evalRHSExprDepth(sourceMap, st.args, params, depth+1); err == nil {
				if sk, ok := toInt64Painless(sv); ok && sk > 0 {
					rem := int64(MaxPainlessSliceItems - skipAccum)
					if sk >= rem {
						skipAccum = MaxPainlessSliceItems
					} else {
						skipAccum += int(sk)
					}
					continue
				}
			}
			break
		} else if st.name == "limit" {
			if lv, err := evalRHSExprDepth(sourceMap, st.args, params, depth+1); err == nil {
				if lim, ok := toInt64Painless(lv); ok && lim >= 0 {
					rem := int64(MaxPainlessSliceItems - skipAccum)
					if lim < rem && skipAccum+int(lim) < maxItems {
						maxItems = skipAccum + int(lim)
					}
					break
				}
			}
		} else if st.name == "filter" || st.name == "takeWhile" || st.name == "dropWhile" {
			break
		}
	}
	budget := getOrInitEvalBudget(params)
	if strings.HasSuffix(pfx, ".generate(") {
		normSup := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(argStr), 0)
		arrowIdx := findNextUnquotedSubstr(normSup, "->", 0)
		if arrowIdx < 0 {
			return []any{}, nil
		}
		body := normSup[arrowIdx+2:]
		out := make([]any, 0, maxItems)
		for len(out) < maxItems {
			if err := budget.step(); err != nil {
				return nil, err
			}
			v, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	iArgs := splitTopLevelCommaPainless(argStr)
	if len(iArgs) < 2 {
		return []any{}, nil
	}
	seedVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(iArgs[0]), params, depth+1)
	if err != nil {
		return nil, err
	}
	var hasNextExpr, nextExpr string
	if len(iArgs) >= 3 {
		hasNextExpr = normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(iArgs[1]), 1)
		nextExpr = normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(iArgs[2]), 1)
	} else {
		nextExpr = normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(iArgs[1]), 1)
	}
	nextArrow := findNextUnquotedSubstr(nextExpr, "->", 0)
	if nextArrow <= 0 {
		return []any{seedVal}, nil
	}
	nextParams := parsePainlessLambdaHeader(nextExpr[:nextArrow])
	if err := checkLambdaParamNamesR89(nextParams); err != nil {
		return nil, err
	}
	if len(nextParams) == 0 {
		return []any{seedVal}, nil
	}
	nextParam := nextParams[0]
	nextBody := nextExpr[nextArrow+2:]

	var hasNextParam, hasNextBody string
	if hasNextExpr != "" {
		if hnArrow := findNextUnquotedSubstr(hasNextExpr, "->", 0); hnArrow > 0 {
			if hnp := parsePainlessLambdaHeader(hasNextExpr[:hnArrow]); len(hnp) > 0 {
				if err := checkLambdaParamNamesR89(hnp); err != nil {
					return nil, err
				}
				hasNextParam = hnp[0]
				hasNextBody = hasNextExpr[hnArrow+2:]
			}
		}
	}

	out := make([]any, 0, 16)
	cur := seedVal
	for len(out) < maxItems {
		if err := budget.step(); err != nil {
			return nil, err
		}
		if hasNextParam != "" {
			prevHN, hadHN := params[hasNextParam]
			params[hasNextParam] = cur
			okNext, pErr := evalPainlessPredicateLambda(hasNextBody, sourceMap, params, depth+1)
			if hadHN {
				params[hasNextParam] = prevHN
			} else {
				delete(params, hasNextParam)
			}
			if pErr != nil {
				return nil, pErr
			}
			if !okNext {
				break
			}
		}
		out = append(out, cur)
		if len(out) >= maxItems {
			break
		}
		prevN, hadN := params[nextParam]
		params[nextParam] = cur
		nextVal, nErr := evalPainlessLambdaBody(nextBody, sourceMap, params, depth+1)
		if hadN {
			params[nextParam] = prevN
		} else {
			delete(params, nextParam)
		}
		if nErr != nil {
			return nil, nErr
		}
		cur = nextVal
	}
	return out, nil
}
