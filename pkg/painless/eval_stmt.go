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
	"strings"
)

func execBlock(sourceMap map[string]any, block string, params map[string]any, ctxOp *string, budget *evalBudget) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if pEx, ok := r.(*painlessExceptionError); ok {
				err = pEx
			} else {
				panic(r)
			}
		}
	}()
	if params != nil && budget != nil {
		params["__eval_budget"] = budget
	}
	budget.depth++
	defer func() { budget.depth-- }()
	if budget.depth > MaxPainlessDepth {
		return fmt.Errorf("painless script exceeded maximum recursion depth (%d)", MaxPainlessDepth)
	}

	stmts := splitTopLevelStatements(block)
	for _, stmt := range stmts {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if err := budget.step(); err != nil {
			return err
		}
		if loopLabel, strippedStmt, hasLabel := stripLeadingLoopLabelPainless(stmt); hasLabel {
			stmt = strippedStmt
			if params != nil {
				params["__next_loop_label"] = loopLabel
			}
		}
		if strings.HasPrefix(stmt, "if") && (len(stmt) == 2 || stmt[2] == ' ' || stmt[2] == '(') {
			if err := execIfStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "for") && (len(stmt) == 3 || stmt[3] == ' ' || stmt[3] == '(') {
			if err := execForStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "while") && (len(stmt) == 5 || stmt[5] == ' ' || stmt[5] == '(') {
			if err := execWhileStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "do") && (len(stmt) == 2 || stmt[2] == ' ' || stmt[2] == '\t' || stmt[2] == '\n' || stmt[2] == '{') {
			if err := execDoWhileStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "try") && (len(stmt) == 3 || stmt[3] == ' ' || stmt[3] == '\t' || stmt[3] == '\n' || stmt[3] == '{') {
			if err := execTryStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "switch") && (len(stmt) == 6 || stmt[6] == ' ' || stmt[6] == '\t' || stmt[6] == '\n' || stmt[6] == '(') {
			if err := execSwitchStatement(sourceMap, stmt, params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(stmt, "{") && strings.HasSuffix(stmt, "}") && findMatchingDelimiter(stmt, 0, '{', '}') == len(stmt)-1 {
			if err := execScopedSubBlockRound57(sourceMap, stmt[1:len(stmt)-1], params, ctxOp, budget); err != nil {
				return err
			}
			continue
		}
		if clsDecl, ok := parseUserClassDecl(stmt); ok {
			registerUserClassRound54(budget, clsDecl, sourceMap, params)
			continue
		}
		if fnDecl, ok := parseUserFuncDecl(stmt); ok {
			if err := registerUserFuncRound59(budget, fnDecl); err != nil {
				return err
			}
			continue
		}
		if err := execSimpleStmt(sourceMap, stmt, params, ctxOp, budget); err != nil {
			return err
		}
	}
	return nil
}

type painlessSwitchClause struct {
	isDefault bool
	isArrow   bool
	hadBraces bool
	caseExprs []string
	body      string
}

func findSwitchLabelEndPainless(s string) (endIdx int, isArrow bool) {
	pDepth := 0
	inQuotes := byte(0)
	inRegexClass := false
	qCount := 0
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		switch s[i] {
		case '(', '[', '{':
			pDepth++
		case ')', ']', '}':
			if pDepth > 0 {
				pDepth--
			}
		case '-':
			if pDepth == 0 && i+1 < len(s) && s[i+1] == '>' {
				return i, true
			}
		case '?':
			if pDepth == 0 {
				if i+1 < len(s) && (s[i+1] == ':' || s[i+1] == '.') {
					i++
					continue
				}
				qCount++
			}
		case ':':
			if pDepth == 0 {
				if i+1 < len(s) && s[i+1] == ':' {
					i++
					continue
				}
				if qCount > 0 {
					qCount--
					continue
				}
				return i, false
			}
		}
	}
	return -1, false
}

func parseSwitchClauses(body string) []painlessSwitchClause {
	type labelSpan struct {
		isDefault  bool
		isArrow    bool
		caseExpr   string
		labelStart int
		labelAfter int
	}
	var spans []labelSpan
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(body); i++ {
		if stepQuoteState(body, i, &inQuotes, &inRegexClass) {
			continue
		}
		switch body[i] {
		case '(', '[', '{':
			depth++
			continue
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
			continue
		}
		if depth != 0 {
			continue
		}
		if i > 0 && (isIdentByte(body[i-1]) || body[i-1] == '.') {
			continue
		}
		if strings.HasPrefix(body[i:], "case") && len(body) > i+4 && !isIdentByte(body[i+4]) {
			rest := body[i+4:]
			cIdx, isArrow := findSwitchLabelEndPainless(rest)
			if cIdx >= 0 {
				afterIdx := i + 4 + cIdx + 1
				if isArrow {
					afterIdx = i + 4 + cIdx + 2
				}
				spans = append(spans, labelSpan{
					isDefault:  false,
					isArrow:    isArrow,
					caseExpr:   strings.TrimSpace(rest[:cIdx]),
					labelStart: i,
					labelAfter: afterIdx,
				})
				i = afterIdx - 1
				continue
			}
		}
		if strings.HasPrefix(body[i:], "default") && len(body) > i+7 && !isIdentByte(body[i+7]) {
			j := i + 7
			for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n' || body[j] == '\r') {
				j++
			}
			if j < len(body) && body[j] == ':' {
				spans = append(spans, labelSpan{
					isDefault:  true,
					isArrow:    false,
					labelStart: i,
					labelAfter: j + 1,
				})
				i = j
				continue
			}
			if j+1 < len(body) && body[j] == '-' && body[j+1] == '>' {
				spans = append(spans, labelSpan{
					isDefault:  true,
					isArrow:    true,
					labelStart: i,
					labelAfter: j + 2,
				})
				i = j + 1
				continue
			}
		}
	}
	clauses := make([]painlessSwitchClause, 0, len(spans))
	for idx, sp := range spans {
		endIdx := len(body)
		if idx+1 < len(spans) {
			endIdx = spans[idx+1].labelStart
		}
		cBody := strings.TrimSpace(body[sp.labelAfter:endIdx])
		hadBraces := false
		trimmedForBrace := strings.TrimSpace(strings.TrimSuffix(cBody, ";"))
		if strings.HasPrefix(trimmedForBrace, "{") && findMatchingDelimiter(trimmedForBrace, 0, '{', '}') == len(trimmedForBrace)-1 {
			hadBraces = true
			cBody = strings.TrimSpace(trimmedForBrace[1 : len(trimmedForBrace)-1])
		}
		var caseExprs []string
		if !sp.isDefault {
			for _, part := range splitTopLevelCommaPainless(sp.caseExpr) {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					caseExprs = append(caseExprs, trimmed)
				}
			}
		}
		clauses = append(clauses, painlessSwitchClause{
			isDefault: sp.isDefault,
			isArrow:   sp.isArrow,
			hadBraces: hadBraces,
			caseExprs: caseExprs,
			body:      cBody,
		})
	}
	return clauses
}

func matchSwitchClauseIndexPainless(sourceMap map[string]any, switchVal any, switchExpr string, clauses []painlessSwitchClause, params map[string]any, depth int) (int, error) {
	return matchSwitchClauseIndexRound59(sourceMap, switchVal, switchExpr, clauses, params, depth)
}

func execSwitchStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	openParen := strings.IndexByte(stmt, '(')
	closeParen := findMatchingDelimiter(stmt, openParen, '(', ')')
	if openParen < 0 || closeParen < 0 {
		return nil
	}
	switchExpr := strings.TrimSpace(stmt[openParen+1 : closeParen])
	rest := strings.TrimSpace(stmt[closeParen+1:])
	if !strings.HasPrefix(rest, "{") {
		return nil
	}
	closeBrace := findMatchingDelimiter(rest, 0, '{', '}')
	if closeBrace < 0 {
		return nil
	}
	switchVal, err := evalRHSExpr(sourceMap, switchExpr, params)
	if err != nil {
		return err
	}
	if switchVal == nil {
		return &painlessExceptionError{exType: "NullPointerException", message: "Cannot switch on null value"}
	}
	clauses := parseSwitchClauses(rest[1:closeBrace])
	if len(clauses) == 0 {
		return nil
	}
	matchIdx, err := matchSwitchClauseIndexPainless(sourceMap, switchVal, switchExpr, clauses, params, 0)
	if err != nil {
		return err
	}
	if matchIdx < 0 {
		return nil
	}
	snap := captureSwitchScopeRound59(params)
	defer restoreSwitchScopeRound59(params, snap)
	if clauses[matchIdx].isArrow {
		if clauses[matchIdx].body == "" {
			return nil
		}
		if err := execBlock(sourceMap, clauses[matchIdx].body, params, ctxOp, budget); err != nil {
			if errors.Is(err, errPainlessBreak) || errors.Is(err, errPainlessYield) {
				return nil
			}
			return err
		}
		return nil
	}
	for i := matchIdx; i < len(clauses); i++ {
		if clauses[i].body == "" {
			continue
		}
		if err := execBlock(sourceMap, clauses[i].body, params, ctxOp, budget); err != nil {
			if errors.Is(err, errPainlessBreak) || errors.Is(err, errPainlessYield) {
				return nil
			}
			return err
		}
	}
	return nil
}

func evalSwitchExprPainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	if !strings.HasPrefix(rhs, "switch ") && !strings.HasPrefix(rhs, "switch(") {
		return nil, false, nil
	}
	openParen := strings.IndexByte(rhs, '(')
	if openParen < 0 {
		return nil, false, nil
	}
	closeParen := findMatchingDelimiter(rhs, openParen, '(', ')')
	if closeParen < 0 {
		return nil, false, nil
	}
	rest := strings.TrimSpace(rhs[closeParen+1:])
	if !strings.HasPrefix(rest, "{") || findMatchingDelimiter(rest, 0, '{', '}') != len(rest)-1 {
		return nil, false, nil
	}
	switchExpr := strings.TrimSpace(rhs[openParen+1 : closeParen])
	switchVal, err := evalRHSExprDepth(sourceMap, switchExpr, params, depth+1)
	if err != nil {
		return nil, true, err
	}
	if switchVal == nil {
		return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "Cannot switch on null value"}
	}
	clauses := parseSwitchClauses(rest[1 : len(rest)-1])
	if len(clauses) == 0 {
		return nil, true, nil
	}
	matchIdx, err := matchSwitchClauseIndexPainless(sourceMap, switchVal, switchExpr, clauses, params, depth+1)
	if err != nil {
		return nil, true, err
	}
	if matchIdx < 0 {
		return nil, true, nil
	}
	if params == nil {
		params = make(map[string]any)
	}
	snap := captureSwitchScopeRound59(params)
	defer restoreSwitchScopeRound59(params, snap)
	prevYield, hadPrevYield := params["__switch_yield_val"]
	delete(params, "__switch_yield_val")
	defer func() {
		if hadPrevYield {
			params["__switch_yield_val"] = prevYield
		} else {
			delete(params, "__switch_yield_val")
		}
	}()
	budget, ok := params["__eval_budget"].(*evalBudget)
	if !ok || budget == nil {
		budget = &evalBudget{}
	}
	cl := clauses[matchIdx]
	if cl.isArrow {
		cBody := strings.TrimSpace(cl.body)
		if !cl.hadBraces {
			exprStr := strings.TrimSpace(strings.TrimSuffix(cBody, ";"))
			if strings.HasPrefix(exprStr, "throw ") || strings.HasPrefix(exprStr, "throw(") {
				if err := execBlock(sourceMap, cBody, params, nil, budget); err != nil {
					return nil, true, err
				}
				return nil, true, nil
			}
			if strings.HasPrefix(exprStr, "yield ") || strings.HasPrefix(exprStr, "yield(") {
				val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(exprStr[5:]), params, depth+1)
				return val, true, err
			}
			val, err := evalRHSExprDepth(sourceMap, exprStr, params, depth+1)
			return val, true, err
		}
		if err := execBlock(sourceMap, cBody, params, nil, budget); err != nil {
			if errors.Is(err, errPainlessYield) || errors.Is(err, errPainlessBreak) {
				return params["__switch_yield_val"], true, nil
			}
			return nil, true, err
		}
		return params["__switch_yield_val"], true, nil
	}
	for i := matchIdx; i < len(clauses); i++ {
		if clauses[i].body == "" {
			continue
		}
		if err := execBlock(sourceMap, clauses[i].body, params, nil, budget); err != nil {
			if errors.Is(err, errPainlessYield) || errors.Is(err, errPainlessBreak) {
				return params["__switch_yield_val"], true, nil
			}
			return nil, true, err
		}
	}
	return params["__switch_yield_val"], true, nil
}

func syncLoopScopeBack(params, loopParams map[string]any, preExistingKeys, excludedVars, loopDeclared map[string]bool) {
	ep, _ := loopParams["__explicit_params_keys"].(map[string]bool)
	for k, v := range loopParams {
		if k == "__loop_declared" {
			continue
		}
		if (((ep != nil && ep[k]) || preExistingKeys[k]) && !excludedVars[k] && !loopDeclared[k]) || k == "_return_val" || k == "__has_value_return" || k == "__has_empty_return" || k == "_ctx_op" || k == "_ctx_id" || k == "_ctx_index" || k == "_ctx_routing" || k == "_ctx_version" {
			params[k] = v
		} else if strings.HasPrefix(k, "__alias_") {
			baseVar := strings.TrimPrefix(k, "__alias_")
			if preExistingKeys[baseVar] && !excludedVars[baseVar] && !loopDeclared[baseVar] {
				params[k] = v
			}
		} else if strings.HasPrefix(k, "__var_type_") {
			baseVar := strings.TrimPrefix(k, "__var_type_")
			if preExistingKeys[baseVar] && !excludedVars[baseVar] && !loopDeclared[baseVar] {
				params[k] = v
			}
		} else if strings.HasPrefix(k, "__user_var_class_") {
			baseVar := strings.TrimPrefix(k, "__user_var_class_")
			if preExistingKeys[baseVar] && !excludedVars[baseVar] && !loopDeclared[baseVar] {
				params[k] = v
			}
		}
	}
	for k := range preExistingKeys {
		if k == "__loop_declared" || k == "__script_locals" || k == "__explicit_params_keys" || k == "__eval_budget" || k == "__user_funcs" || k == "__reassigned_vars" {
			continue
		}
		if strings.HasPrefix(k, "__alias_") {
			baseVar := strings.TrimPrefix(k, "__alias_")
			if !excludedVars[baseVar] && !loopDeclared[baseVar] {
				if _, stillExists := loopParams[k]; !stillExists {
					delete(params, k)
				}
			}
			continue
		}
		if strings.HasPrefix(k, "__var_type_") {
			baseVar := strings.TrimPrefix(k, "__var_type_")
			if !excludedVars[baseVar] && !loopDeclared[baseVar] {
				if _, stillExists := loopParams[k]; !stillExists {
					delete(params, k)
				}
			}
			continue
		}
		if strings.HasPrefix(k, "__user_var_class_") {
			baseVar := strings.TrimPrefix(k, "__user_var_class_")
			if !excludedVars[baseVar] && !loopDeclared[baseVar] {
				if _, stillExists := loopParams[k]; !stillExists {
					delete(params, k)
				}
			}
			continue
		}
		if !excludedVars[k] && !loopDeclared[k] {
			if _, stillExists := loopParams[k]; !stillExists {
				delete(params, k)
			}
		}
	}
}

func execWhileStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	var myLabel string
	if params != nil {
		myLabel, _ = params["__next_loop_label"].(string)
		delete(params, "__next_loop_label")
	}
	openParen := strings.IndexByte(stmt, '(')
	closeParen := findMatchingDelimiter(stmt, openParen, '(', ')')
	if openParen < 0 || closeParen < 0 {
		return nil
	}
	cond := strings.TrimSpace(stmt[openParen+1 : closeParen])
	body := strings.TrimSpace(stmt[closeParen+1:])
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		body = body[1 : len(body)-1]
	}
	preExistingKeys := make(map[string]bool, len(params))
	loopParams := make(map[string]any, len(params)+2)
	for k, v := range params {
		preExistingKeys[k] = true
		loopParams[k] = v
	}
	loopDeclared := make(map[string]bool)
	loopParams["__loop_declared"] = loopDeclared
	registerScopeMapR91(budget, loopParams)
	var loopErr error
	for {
		if err := budget.step(); err != nil {
			loopErr = err
			break
		}
		if cond != "" {
			condVal, condErr := evalConditionErr(sourceMap, cond, loopParams)
			if condErr != nil {
				loopErr = condErr
				break
			}
			if !condVal {
				break
			}
		}
		if err := execBlock(sourceMap, body, loopParams, ctxOp, budget); err != nil {
			if errors.Is(err, errPainlessBreak) {
				break
			}
			if errors.Is(err, errPainlessContinue) {
				continue
			}
			var lblJump *painlessLabeledJumpError
			if errors.As(err, &lblJump) && myLabel != "" && lblJump.label == myLabel {
				if lblJump.isBreak {
					break
				}
				continue
			}
			loopErr = err
			break
		}
	}
	syncLoopScopeBack(params, loopParams, preExistingKeys, nil, loopDeclared)
	return loopErr
}

func execDoWhileStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	var myLabel string
	if params != nil {
		myLabel, _ = params["__next_loop_label"].(string)
		delete(params, "__next_loop_label")
	}
	rest := strings.TrimSpace(stmt[2:])
	if !strings.HasPrefix(rest, "{") {
		return nil
	}
	closeBrace := findMatchingDelimiter(rest, 0, '{', '}')
	if closeBrace < 0 {
		return nil
	}
	body := rest[1:closeBrace]
	after := strings.TrimSpace(rest[closeBrace+1:])
	if !strings.HasPrefix(after, "while") {
		return nil
	}
	openParen := strings.IndexByte(after, '(')
	closeParen := findMatchingDelimiter(after, openParen, '(', ')')
	if openParen < 0 || closeParen < 0 {
		return nil
	}
	cond := strings.TrimSpace(after[openParen+1 : closeParen])
	preExistingKeys := make(map[string]bool, len(params))
	loopParams := make(map[string]any, len(params)+2)
	for k, v := range params {
		preExistingKeys[k] = true
		loopParams[k] = v
	}
	loopDeclared := make(map[string]bool)
	loopParams["__loop_declared"] = loopDeclared
	registerScopeMapR91(budget, loopParams)
	var loopErr error
	for {
		if err := budget.step(); err != nil {
			loopErr = err
			break
		}
		if err := execBlock(sourceMap, body, loopParams, ctxOp, budget); err != nil {
			if errors.Is(err, errPainlessBreak) {
				break
			}
			if !errors.Is(err, errPainlessContinue) {
				var lblJump *painlessLabeledJumpError
				if errors.As(err, &lblJump) && myLabel != "" && lblJump.label == myLabel {
					if lblJump.isBreak {
						break
					}
				} else {
					loopErr = err
					break
				}
			}
		}
		if cond != "" {
			condVal, condErr := evalConditionErr(sourceMap, cond, loopParams)
			if condErr != nil {
				loopErr = condErr
				break
			}
			if !condVal {
				break
			}
		}
	}
	syncLoopScopeBack(params, loopParams, preExistingKeys, nil, loopDeclared)
	return loopErr
}

type painlessCatchClause struct {
	excTypes []string
	varName  string
	body     string
}

func parseTryStatement(stmt string) (tryBody string, catches []painlessCatchClause, finallyBody string, hasFinally bool, ok bool) {
	rest := strings.TrimSpace(stmt[3:])
	if !strings.HasPrefix(rest, "{") {
		return "", nil, "", false, false
	}
	closeBrace := findMatchingDelimiter(rest, 0, '{', '}')
	if closeBrace < 0 {
		return "", nil, "", false, false
	}
	tryBody = rest[1:closeBrace]
	rem := strings.TrimSpace(rest[closeBrace+1:])
	for rem != "" {
		if strings.HasPrefix(rem, "catch") && (len(rem) == 5 || rem[5] == ' ' || rem[5] == '\t' || rem[5] == '\n' || rem[5] == '(') {
			rem = strings.TrimSpace(rem[5:])
			if !strings.HasPrefix(rem, "(") {
				break
			}
			cp := findMatchingDelimiter(rem, 0, '(', ')')
			if cp < 0 {
				break
			}
			header := strings.TrimSpace(rem[1:cp])
			rem = strings.TrimSpace(rem[cp+1:])
			if !strings.HasPrefix(rem, "{") {
				break
			}
			cb := findMatchingDelimiter(rem, 0, '{', '}')
			if cb < 0 {
				break
			}
			cBody := rem[1:cb]
			rem = strings.TrimSpace(rem[cb+1:])
			var excTypes []string
			varName := "e"
			if header != "" {
				fields := strings.Fields(header)
				if len(fields) == 1 {
					varName = fields[0]
				} else if len(fields) >= 2 {
					varName = fields[len(fields)-1]
					typePart := strings.TrimSpace(header[:strings.LastIndex(header, varName)])
					for _, tp := range strings.Split(typePart, "|") {
						tp = strings.TrimSpace(tp)
						if tp != "" {
							excTypes = append(excTypes, tp)
						}
					}
				}
			}
			catches = append(catches, painlessCatchClause{
				excTypes: excTypes,
				varName:  varName,
				body:     cBody,
			})
			continue
		}
		if strings.HasPrefix(rem, "finally") && (len(rem) == 7 || rem[7] == ' ' || rem[7] == '\t' || rem[7] == '\n' || rem[7] == '{') {
			rem = strings.TrimSpace(rem[7:])
			if strings.HasPrefix(rem, "{") {
				cb := findMatchingDelimiter(rem, 0, '{', '}')
				if cb >= 0 {
					finallyBody = rem[1:cb]
					hasFinally = true
				}
			}
			break
		}
		break
	}
	return tryBody, catches, finallyBody, hasFinally, len(catches) > 0 || hasFinally
}

func isUnrecoverableSandboxError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "exceeded maximum step budget") ||
		strings.Contains(msg, "exceeded maximum recursion depth") ||
		strings.Contains(msg, "exceeded maximum size") ||
		strings.Contains(msg, "exceeded maximum pinned container")
}

func execTryStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	tryBody, catches, finallyBody, hasFinally, ok := parseTryStatement(stmt)
	if !ok {
		return nil
	}
	tryErr := execScopedSubBlockRound57(sourceMap, tryBody, params, ctxOp, budget)
	if isUnrecoverableSandboxError(tryErr) {
		return tryErr
	}
	if tryErr != nil && !isAbruptControlFlowPainless(tryErr) {
		for _, clause := range catches {
			if matchesCatchExceptionRound57(tryErr, clause.excTypes, budget) {
				if err := rejectInternalParamsKeyR87(clause.varName, "bind catch variable"); err != nil {
					return err
				}
				prevVal, hadPrev := params[clause.varName]
				prevVarType, hadPrevVarType := params["__var_type_"+clause.varName]
				prevUserCls, hadPrevUserCls := params["__user_var_class_"+clause.varName]
				delete(params, "__var_type_"+clause.varName)
				delete(params, "__user_var_class_"+clause.varName)
				sl, _ := params["__script_locals"].(map[string]bool)
				hadSL := sl != nil && sl[clause.varName]
				if sl != nil && !hadPrev {
					sl[clause.varName] = true
				}
				exType, msg := extractThrownExceptionTypeAndMsgRound57(tryErr)
				params[clause.varName] = map[string]any{
					"message":    msg,
					"type":       exType,
					"__exc_type": exType,
				}
				tryErr = execScopedSubBlockRound57(sourceMap, clause.body, params, ctxOp, budget)
				if hadPrev {
					params[clause.varName] = prevVal
				} else {
					delete(params, clause.varName)
					if sl != nil && !hadSL {
						delete(sl, clause.varName)
					}
				}
				if hadPrevVarType {
					params["__var_type_"+clause.varName] = prevVarType
				} else {
					delete(params, "__var_type_"+clause.varName)
				}
				if hadPrevUserCls {
					params["__user_var_class_"+clause.varName] = prevUserCls
				} else {
					delete(params, "__user_var_class_"+clause.varName)
				}
				if isUnrecoverableSandboxError(tryErr) {
					return tryErr
				}
				break
			}
		}
	}
	if hasFinally {
		savedRet, hadRet := params["_return_val"]
		savedYield, hadYield := params["__switch_yield_val"]
		savedLast, hadLast := params["_last_expr_val"]
		delete(params, "_return_val")
		delete(params, "__switch_yield_val")
		delete(params, "_last_expr_val")
		finErr := execScopedSubBlockRound57(sourceMap, finallyBody, params, ctxOp, budget)
		if finErr != nil {
			tryErr = finErr
			if !errors.Is(finErr, errPainlessReturn) {
				delete(params, "_return_val")
			}
			if !errors.Is(finErr, errPainlessYield) {
				delete(params, "__switch_yield_val")
			}
		} else {
			if hadRet {
				params["_return_val"] = savedRet
			}
			if hadYield {
				params["__switch_yield_val"] = savedYield
			}
			if hadLast {
				params["_last_expr_val"] = savedLast
			} else {
				delete(params, "_last_expr_val")
			}
		}
	}
	return tryErr
}

func execIfStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	cond, thenBody, elseBody, ok := parseIfBlocks(stmt)
	if !ok {
		return nil
	}
	condVal, condErr := evalConditionErr(sourceMap, cond, params)
	if condErr != nil {
		return condErr
	}
	if condVal {
		return execScopedSubBlockRound57(sourceMap, thenBody, params, ctxOp, budget)
	}
	if strings.TrimSpace(elseBody) != "" {
		return execScopedSubBlockRound57(sourceMap, elseBody, params, ctxOp, budget)
	}
	return nil
}

func execForStatement(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	var myLabel string
	if params != nil {
		myLabel, _ = params["__next_loop_label"].(string)
		delete(params, "__next_loop_label")
	}
	openParen := strings.IndexByte(stmt, '(')
	closeParen := findMatchingDelimiter(stmt, openParen, '(', ')')
	if openParen < 0 || closeParen < 0 {
		return nil
	}
	header := strings.TrimSpace(stmt[openParen+1 : closeParen])
	rest := strings.TrimSpace(stmt[closeParen+1:])
	body := strings.TrimSpace(rest)
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		body = body[1 : len(body)-1]
	}

	var varName, iterExpr string
	if clauses := splitTopLevelSemicolonPainless(header); len(clauses) == 3 {
		preExistingKeys := make(map[string]bool, len(params))
		loopParams := make(map[string]any, len(params)+3)
		for k, v := range params {
			preExistingKeys[k] = true
			loopParams[k] = v
		}
		loopDeclared := make(map[string]bool)
		loopParams["__loop_declared"] = loopDeclared
		registerScopeMapR91(budget, loopParams)
		initVars := make(map[string]bool)
		if initStmt := strings.TrimSpace(clauses[0]); initStmt != "" {
			var initTypePrefix string
			initRest := initStmt
			if tm := reVarTypeDeclPrefix.FindStringSubmatch(initStmt); tm != nil {
				initTypePrefix = tm[1]
				initRest = tm[2]
			}
			for _, subInit := range splitTopLevelCommaPainless(initRest) {
				subInit = strings.TrimSpace(subInit)
				if subInit == "" {
					continue
				}
				fullSubInit := subInit
				if initTypePrefix != "" && !reVarTypeDeclPrefix.MatchString(subInit) {
					fullSubInit = initTypePrefix + " " + subInit
				}
				if m := reLocalVarAssign.FindStringSubmatch(fullSubInit); m != nil {
					if initTypePrefix != "" || reVarTypeDeclPrefix.MatchString(fullSubInit) {
						initVars[m[1]] = true
						loopDeclared[m[1]] = true
					} else if _, existed := params[m[1]]; !existed {
						initVars[m[1]] = true
						loopDeclared[m[1]] = true
					}
				} else if m := reNullVarDecl.FindStringSubmatch(fullSubInit); m != nil {
					initVars[m[1]] = true
					loopDeclared[m[1]] = true
				}
				if err := execSimpleStmt(sourceMap, fullSubInit, loopParams, ctxOp, budget); err != nil {
					return err
				}
			}
		}
		condExpr := strings.TrimSpace(clauses[1])
		postStmt := strings.TrimSpace(clauses[2])
		var loopErr error
		for {
			if err := budget.step(); err != nil {
				loopErr = err
				break
			}
			if condExpr != "" {
				condVal, condErr := evalConditionErr(sourceMap, condExpr, loopParams)
				if condErr != nil {
					loopErr = condErr
					break
				}
				if !condVal {
					break
				}
			}
			if err := execBlock(sourceMap, body, loopParams, ctxOp, budget); err != nil {
				if errors.Is(err, errPainlessBreak) {
					break
				}
				if !errors.Is(err, errPainlessContinue) {
					var lblJump *painlessLabeledJumpError
					if errors.As(err, &lblJump) && myLabel != "" && lblJump.label == myLabel {
						if lblJump.isBreak {
							break
						}
					} else {
						loopErr = err
						break
					}
				}
			}
			if postStmt != "" {
				for _, subPost := range splitTopLevelCommaPainless(postStmt) {
					subPost = strings.TrimSpace(subPost)
					if subPost == "" {
						continue
					}
					if err := execSimpleStmt(sourceMap, subPost, loopParams, ctxOp, budget); err != nil {
						loopErr = err
						break
					}
				}
				if loopErr != nil {
					break
				}
			}
		}
		syncLoopScopeBack(params, loopParams, preExistingKeys, initVars, loopDeclared)
		return loopErr
	} else if idx, sepLen := findTopLevelForInOrColon(header); idx >= 0 {
		varName = strings.TrimSpace(header[:idx])
		iterExpr = strings.TrimSpace(header[idx+sepLen:])
	} else {
		return nil
	}
	if closeIdx := strings.LastIndexAny(varName, ">]"); closeIdx >= 0 && closeIdx+1 < len(varName) {
		varName = strings.TrimSpace(varName[closeIdx+1:])
	}
	fields := strings.Fields(varName)
	loopPrimType := ""
	if len(fields) > 0 {
		varName = fields[len(fields)-1]
		if len(fields) >= 2 {
			candType := fields[len(fields)-2]
			switch candType {
			case "byte", "short", "char", "int", "long", "float", "double", "boolean":
				loopPrimType = candType
			}
		}
	}
	if err := rejectInternalParamsKeyR87(varName, "bind loop variable"); err != nil {
		return err
	}

	var iterVal any
	expIter := strings.TrimSpace(expandDynamicBrackets(iterExpr, sourceMap, params, 0))
	if (strings.HasPrefix(expIter, "doc.") || strings.HasPrefix(expIter, "doc?.")) &&
		!strings.HasSuffix(expIter, ".value") && !strings.Contains(expIter, ".value.") && !strings.Contains(expIter, ".values.") && !strings.Contains(expIter, "(") {
		docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(expIter, "doc?."), "doc."), ".values")
		dv, dvErr := resolveDocValuesSliceWithParamsRound60(sourceMap, params, docPath)
		if dvErr != nil {
			return dvErr
		}
		iterVal = dv
	} else {
		var err error
		iterVal, err = evalRHSExpr(sourceMap, iterExpr, params)
		if err != nil {
			return err
		}
	}
	slice, ok := iterVal.([]any)
	if !ok {
		if _, isDVF := iterVal.(*DenseVectorFieldVal); isDVF {
			return &painlessExceptionError{
				exType:  "UnsupportedOperationException",
				message: DenseVectorIterateErrorMessage,
			}
		}
		if fv, isFV := iterVal.(*FieldVal); isFV && fv != nil {
			slice = fv.Values
		} else if dv, isDV := iterVal.(*DenseVectorVal); isDV && dv != nil {
			if dv.isMissingVectorRound62() {
				return newMissingDenseVectorDocValueErrorRound62()
			}
			slice = make([]any, len(dv.Floats))
			for i, f := range dv.Floats {
				if dv.ElemType == "byte" || dv.ElemType == "bit" {
					slice[i] = int64(dv.Bytes[i])
				} else {
					slice[i] = f
				}
			}
		} else if fSlice, isFS := iterVal.([]float64); isFS {
			slice = make([]any, len(fSlice))
			for i, f := range fSlice {
				slice[i] = f
			}
		} else if mVal, isMap := iterVal.(map[string]any); isMap {
			keys := visiblePainlessMapKeys(mVal)
			slice = make([]any, len(keys))
			for i, k := range keys {
				slice[i] = map[string]any{"key": decodePainlessMapKeyRound57(k), "value": mVal[k], "__parent_map": mVal}
			}
		} else {
			return nil
		}
	}
	// Copy slice header + elements so in-loop mutations do not mutate the iteration snapshot
	snapshot := make([]any, len(slice))
	copy(snapshot, slice)

	preExistingKeys := make(map[string]bool, len(params))
	loopParams := make(map[string]any, len(params)+2)
	for k, v := range params {
		preExistingKeys[k] = true
		loopParams[k] = v
	}
	loopDeclared := make(map[string]bool)
	if !preExistingKeys[varName] || len(fields) > 1 {
		loopDeclared[varName] = true
	}
	if loopPrimType != "" {
		loopParams["__var_type_"+varName] = loopPrimType
	} else if len(fields) > 1 {
		delete(loopParams, "__var_type_"+varName)
	}
	loopParams["__loop_declared"] = loopDeclared
	registerScopeMapR91(budget, loopParams)
	var loopErr error
	for _, item := range snapshot {
		if err := budget.step(); err != nil {
			loopErr = err
			break
		}
		if loopPrimType != "" {
			item = coerceTypedVarRound57Painless(loopPrimType, item)
		}
		loopParams[varName] = item
		if err := execBlock(sourceMap, body, loopParams, ctxOp, budget); err != nil {
			if errors.Is(err, errPainlessBreak) {
				break
			}
			if errors.Is(err, errPainlessContinue) {
				continue
			}
			var lblJump *painlessLabeledJumpError
			if errors.As(err, &lblJump) && myLabel != "" && lblJump.label == myLabel {
				if lblJump.isBreak {
					break
				}
				continue
			}
			loopErr = err
			break
		}
	}
	syncLoopScopeBack(params, loopParams, preExistingKeys, map[string]bool{varName: true}, loopDeclared)
	return loopErr
}

func expandStmtTargetsOnly(stmt string, sourceMap, params map[string]any) string {
	stmt = strings.TrimSpace(stmt)
	if stmt == "return" || strings.HasPrefix(stmt, "return ") || strings.HasPrefix(stmt, "return;") ||
		strings.HasPrefix(stmt, "return(") || strings.HasPrefix(stmt, "return[") ||
		strings.HasPrefix(stmt, "return'") || strings.HasPrefix(stmt, "return\"") || strings.HasPrefix(stmt, "return/") ||
		stmt == "yield" || strings.HasPrefix(stmt, "yield ") || strings.HasPrefix(stmt, "yield(") ||
		strings.HasPrefix(stmt, "yield[") || strings.HasPrefix(stmt, "yield'") || strings.HasPrefix(stmt, "yield\"") ||
		stmt == "break" || strings.HasPrefix(stmt, "break ") || stmt == "continue" || strings.HasPrefix(stmt, "continue ") ||
		stmt == "throw" || strings.HasPrefix(stmt, "throw ") || strings.HasPrefix(stmt, "throw(") ||
		reVarTypeDeclPrefix.MatchString(stmt) {
		return stmt
	}
	_, hasRawSrc := rawSourceFromSourceMapPainless(sourceMap)
	if opStart := findTopLevelAssignOpStartPainless(stmt); opStart > 0 {
		lhs := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(expandDynamicBrackets(stmt[:opStart]+" =", sourceMap, params, 0)), "="))
		if !hasRawSrc {
			for _, pfx := range []string{"params?._source?.", "params?._source.", "params._source?.", "params._source."} {
				if strings.HasPrefix(lhs, pfx) {
					lhs = "ctx._source." + strings.TrimPrefix(lhs, pfx)
					break
				}
			}
		}
		return strings.TrimSpace(lhs + " " + stmt[opStart:])
	}
	if strings.HasPrefix(stmt, "++") || strings.HasPrefix(stmt, "--") ||
		strings.HasSuffix(stmt, "++") || strings.HasSuffix(stmt, "--") ||
		(strings.HasSuffix(stmt, ")") && !strings.HasPrefix(stmt, "(")) {
		exp := strings.TrimSpace(expandDynamicBrackets(stmt, sourceMap, params, 0))
		if !hasRawSrc {
			for _, pfx := range []string{"params?._source?.", "params?._source.", "params._source?.", "params._source."} {
				if strings.HasPrefix(exp, pfx) {
					exp = "ctx._source." + strings.TrimPrefix(exp, pfx)
					break
				}
				if strings.HasPrefix(exp, "++"+pfx) {
					exp = "++ctx._source." + strings.TrimPrefix(exp, "++"+pfx)
					break
				}
				if strings.HasPrefix(exp, "--"+pfx) {
					exp = "--ctx._source." + strings.TrimPrefix(exp, "--"+pfx)
					break
				}
			}
		}
		return exp
	}
	return stmt
}

func normalizeUserClassVarDeclPainless(stmt string, budget *evalBudget) string {
	if budget == nil || len(budget.userClasses) == 0 {
		return stmt
	}
	t := strings.TrimSpace(stmt)
	endIdent := 0
	for endIdent < len(t) && isIdentByte(t[endIdent]) {
		endIdent++
	}
	if endIdent == 0 {
		return stmt
	}
	clsName := t[:endIdent]
	if _, exists := budget.userClasses[clsName]; !exists {
		return stmt
	}
	pos := endIdent
	for pos < len(t) {
		wsPos := pos
		for wsPos < len(t) && (t[wsPos] == ' ' || t[wsPos] == '\t') {
			wsPos++
		}
		if wsPos < len(t) && t[wsPos] == '[' {
			closeBr := findMatchingDelimiter(t, wsPos, '[', ']')
			if closeBr > wsPos && strings.TrimSpace(t[wsPos+1:closeBr]) == "" {
				pos = closeBr + 1
				continue
			}
		}
		break
	}
	wsEnd := pos
	for wsEnd < len(t) && (t[wsEnd] == ' ' || t[wsEnd] == '\t') {
		wsEnd++
	}
	if wsEnd == pos || wsEnd >= len(t) || !isIdentByte(t[wsEnd]) {
		return stmt
	}
	return "def" + t[endIdent:]
}

func execSimpleStmt(sourceMap map[string]any, stmt string, params map[string]any, ctxOp *string, budget *evalBudget) error {
	delete(params, "_last_expr_val")
	rawDeclPrimitive := extractExplicitPrimitiveVarTypeRound57(stmt)
	rawDeclUserCls := extractDeclaredUserClassTypeRound57(stmt, budget)
	stmt = normalizeUserClassVarDeclPainless(stmt, budget)
	stmt = expandStmtTargetsOnly(stmt, sourceMap, params)
	if stmt == "return" || strings.HasPrefix(stmt, "return ") || strings.HasPrefix(stmt, "return;") || strings.HasPrefix(stmt, "return(") || strings.HasPrefix(stmt, "return[") || strings.HasPrefix(stmt, "return'") || strings.HasPrefix(stmt, "return\"") || strings.HasPrefix(stmt, "return/") {
		retExpr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(stmt, "return")), ";"))
		if retExpr == "" {
			params["_return_val"] = nil
			params["__has_empty_return"] = true
			return errPainlessReturn
		}
		val, err := evalRHSExpr(sourceMap, retExpr, params)
		if err != nil {
			return err
		}
		params["_return_val"] = val
		params["__has_value_return"] = true
		return errPainlessReturn
	}
	if stmt == "break" {
		return errPainlessBreak
	}
	if strings.HasPrefix(stmt, "break ") {
		lbl := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt[6:]), ";"))
		if reIdentOnly.MatchString(lbl) {
			return &painlessLabeledJumpError{label: lbl, isBreak: true}
		}
	}
	if stmt == "continue" {
		return errPainlessContinue
	}
	if strings.HasPrefix(stmt, "continue ") {
		lbl := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt[9:]), ";"))
		if reIdentOnly.MatchString(lbl) {
			return &painlessLabeledJumpError{label: lbl, isBreak: false}
		}
	}
	if strings.HasPrefix(stmt, "yield ") || strings.HasPrefix(stmt, "yield(") || strings.HasPrefix(stmt, "yield[") || strings.HasPrefix(stmt, "yield'") || strings.HasPrefix(stmt, "yield\"") {
		yieldExpr := strings.TrimSpace(stmt[5:])
		val, err := evalRHSExpr(sourceMap, yieldExpr, params)
		if err != nil {
			return err
		}
		if params != nil {
			params["__switch_yield_val"] = val
		}
		return errPainlessYield
	}
	if stmt == "throw" || strings.HasPrefix(stmt, "throw ") || strings.HasPrefix(stmt, "throw(") {
		throwExpr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(stmt, "throw")), ";"))
		if strings.HasPrefix(throwExpr, "new ") {
			rest := strings.TrimSpace(throwExpr[4:])
			openP := strings.IndexByte(rest, '(')
			closeP := findMatchingDelimiter(rest, openP, '(', ')')
			if openP > 0 && closeP == len(rest)-1 {
				exType := strings.TrimSpace(rest[:openP])
				argExpr := strings.TrimSpace(rest[openP+1 : closeP])
				msg := ""
				if argExpr != "" {
					if v, err := evalRHSExpr(sourceMap, argExpr, params); err == nil && v != nil {
						msg = FormatValueSafe(v)
					} else {
						msg = argExpr
					}
				}
				return &painlessExceptionError{exType: exType, message: msg}
			}
		}
		if v, err := evalRHSExpr(sourceMap, throwExpr, params); err == nil && v != nil {
			if m, ok := v.(map[string]any); ok {
				exType, _ := m["__exc_type"].(string)
				msg, _ := m["message"].(string)
				return &painlessExceptionError{exType: exType, message: msg}
			}
			return &painlessExceptionError{exType: "RuntimeException", message: FormatValueSafe(v)}
		}
		return &painlessExceptionError{exType: "RuntimeException", message: throwExpr}
	}
	if m := reCtxOp.FindStringSubmatch(stmt); m != nil && !strings.HasPrefix(strings.TrimSpace(m[1]), "=") && !strings.HasPrefix(strings.TrimSpace(m[1]), "~") {
		val, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[1]), params)
		if err != nil {
			return err
		}
		if val == nil {
			*ctxOp = ""
		} else {
			*ctxOp = FormatValueSafe(val)
		}
		params["_ctx_op"] = *ctxOp
		if budget != nil {
			budget.ctxOp = *ctxOp
			budget.hasCtxOp = true
		}
		return nil
	}
	if m := reCtxIncDec.FindStringSubmatch(stmt); m != nil {
		isPrefix := m[1] != ""
		op := m[1]
		pathStr := m[2]
		if op == "" {
			pathStr = m[3]
			op = m[4]
		}
		lhsPath := strings.Split(pathStr, ".")
		curVal := resolveParamPath(sourceMap, lhsPath)
		nextVal, prevVal := applyIncDecRound57Painless(curVal, op == "++", "")
		setValueAtPath(sourceMap, lhsPath, nextVal)
		syncSourceAliasToLocalVars(sourceMap, params, pathStr)
		if isPrefix {
			params["_last_expr_val"] = nextVal
		} else {
			params["_last_expr_val"] = prevVal
		}
		return nil
	}
	if m := reLocalIncDec.FindStringSubmatch(stmt); m != nil {
		isPrefix := m[1] != ""
		op := m[1]
		lhs := m[2]
		if op == "" {
			lhs = m[3]
			op = m[4]
		}
		rawPath := strings.Split(lhs, ".")
		if _, err := checkCtxMetaLHS(rawPath, sourceMap, params); err != nil {
			return err
		}
		path := normalizeLocalLHSPath(rawPath, params)
		if len(path) > 0 {
			if len(path) > 1 {
				if err := checkMutableParentAtPathPainless(budget, params, path); err != nil {
					return err
				}
			}
			declType := ""
			var fieldOwner *painlessUserObject
			if len(path) == 1 && (len(rawPath) == 0 || decodeBracketSeg(rawPath[0]) != "params") {
				varSeg := decodeBracketSeg(path[0])
				declType = getLocalVarPrimitiveTypeRound57(params, varSeg)
				if declType == "" {
					fieldOwner, declType = resolveUnshadowedThisFieldTypeRound57(params, varSeg)
				}
			} else if len(path) == 2 {
				if uo, isUO := params[decodeBracketSeg(path[0])].(*painlessUserObject); isUO && uo != nil {
					declType = findUserFieldDeclaredTypeRound57(uo.class, decodeBracketSeg(path[1]))
				}
			}
			if len(path) == 1 {
				if err := rejectInternalParamsModifyR92(rawPath, path); err != nil {
					return err
				}
			} else if len(path) >= 2 {
				if tm, ok := resolveParamPath(params, path[:len(path)-1]).(map[string]any); ok && isProtectedParamsMapR91(tm, params, budget) {
					if err := rejectInternalParamsKeyR87(decodeBracketSeg(path[len(path)-1]), "modify"); err != nil {
						return err
					}
				}
			}
			curVal := resolveParamPath(params, path)
			nextVal, prevVal := applyIncDecRound57Painless(curVal, op == "++", declType)
			setValueAtPath(params, path, nextVal)
			if fieldOwner != nil {
				fieldOwner.fields[decodeBracketSeg(path[0])] = nextVal
			}
			if len(rawPath) > 0 && decodeBracketSeg(rawPath[0]) == "params" && len(path) == 1 {
				markExplicitParamsKey(params, decodeBracketSeg(path[0]))
			}
			latchCtxMetaOnBudget(budget, path, nextVal)
			if isPrefix {
				params["_last_expr_val"] = nextVal
			} else {
				params["_last_expr_val"] = prevVal
			}
			if len(path) > 1 {
				syncLocalVarAlias(sourceMap, params, decodeBracketSeg(path[0]))
			}
		}
		return nil
	}

	// 1. Check `removeIf` on array of objects or scalars
	if m := reArrayRemoveIf.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		arrPath := strings.Split(cleanM1, ".")
		curTarget := resolveParamPath(sourceMap, arrPath)
		if curTarget == nil && isNullSafe {
			params["_last_expr_val"] = nil
			return nil
		}
		if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "removeIf", stmt, sourceMap, params); handled {
			return err
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
			return err
		}
		changed, err := removeIfCondFromSlice(sourceMap, sourceMap, arrPath, m[2], strings.TrimSpace(m[3]), params)
		if err != nil {
			return err
		}
		params["_last_expr_val"] = changed
		syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		return nil
	}

	// 2. Check `.addAll(...)` on array
	if m := reArrayAddAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		arrPath := strings.Split(cleanM1, ".")
		curTarget := resolveParamPath(sourceMap, arrPath)
		if curTarget == nil && isNullSafe {
			params["_last_expr_val"] = nil
			return nil
		}
		if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "addAll", stmt, sourceMap, params); handled {
			return err
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
			return err
		}
		if addAllArgs := splitTopLevelCommaPainless(m[2]); len(addAllArgs) == 2 {
			idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(addAllArgs[0]), params)
			if err != nil {
				return err
			}
			valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(addAllArgs[1]), params)
			if err != nil {
				return err
			}
			changed, err := insertAllIntoSliceAtPathRound59(sourceMap, arrPath, idxVal, valToAdd, budget)
			if err != nil {
				return err
			}
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			params["_last_expr_val"] = changed
			return nil
		}
		valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		items, err := requireNonNullCollectionArgRound59(valToAdd, "addAll")
		if err != nil {
			return err
		}
		changed := false
		// Snapshot items before appending to prevent self-aliasing issues
		itemsCopy := make([]any, len(items))
		copy(itemsCopy, items)
		for _, item := range itemsCopy {
			if err := budget.step(); err != nil {
				return err
			}
			if err := appendToSlice(sourceMap, arrPath, item); err != nil {
				return err
			}
			changed = true
		}
		syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		params["_last_expr_val"] = changed
		return nil
	}

	if m := reArrayRemoveAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		arrPath := strings.Split(cleanM1, ".")
		curTarget := resolveParamPath(sourceMap, arrPath)
		if curTarget == nil && isNullSafe {
			params["_last_expr_val"] = nil
			return nil
		}
		if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "removeAll", stmt, sourceMap, params); handled {
			return err
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
			return err
		}
		argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		changed, err := mutateSliceRemoveOrRetainAtPathRound59(sourceMap, arrPath, argVal, false, budget)
		if err != nil {
			return err
		}
		params["_last_expr_val"] = changed
		syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		return nil
	}
	if m := reArrayRetainAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		arrPath := strings.Split(cleanM1, ".")
		curTarget := resolveParamPath(sourceMap, arrPath)
		if curTarget == nil && isNullSafe {
			params["_last_expr_val"] = nil
			return nil
		}
		if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "retainAll", stmt, sourceMap, params); handled {
			return err
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
			return err
		}
		argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		changed, err := mutateSliceRemoveOrRetainAtPathRound59(sourceMap, arrPath, argVal, true, budget)
		if err != nil {
			return err
		}
		params["_last_expr_val"] = changed
		syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		return nil
	}

	// 3. Check `.add(...)` / `.set(idx, val)` on array
	if m := reArrayAdd.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		arrPath := strings.Split(cleanM1, ".")
		curTarget := resolveParamPath(sourceMap, arrPath)
		if curTarget == nil && isNullSafe {
			params["_last_expr_val"] = nil
			return nil
		}
		if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "add", stmt, sourceMap, params); handled {
			return err
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
			return err
		}
		if addArgs := splitTopLevelCommaPainless(m[2]); len(addArgs) == 2 {
			idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(addArgs[0]), params)
			if err != nil {
				return err
			}
			valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(addArgs[1]), params)
			if err != nil {
				return err
			}
			if err := insertIntoSliceAtPathRound59(sourceMap, arrPath, idxVal, valToAdd, budget); err != nil {
				return err
			}
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			params["_last_expr_val"] = true
			return nil
		}
		valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		if err := appendToSlice(sourceMap, arrPath, valToAdd); err != nil {
			return err
		}
		syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		params["_last_expr_val"] = true
		return nil
	}
	if m := reArraySet.FindStringSubmatch(stmt); m != nil {
		if setArgs := splitTopLevelCommaPainless(m[2]); len(setArgs) == 2 {
			isNullSafe := strings.HasSuffix(m[1], "?")
			cleanM1 := strings.TrimSuffix(m[1], "?")
			arrPath := strings.Split(cleanM1, ".")
			curTarget := resolveParamPath(sourceMap, arrPath)
			if curTarget == nil && isNullSafe {
				params["_last_expr_val"] = nil
				return nil
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "set", stmt, sourceMap, params); handled {
				return err
			}
			if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
				return err
			}
			idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(setArgs[0]), params)
			if err != nil {
				return err
			}
			newVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(setArgs[1]), params)
			if err != nil {
				return err
			}
			prev, err := setSliceElementAtPathRound59(sourceMap, arrPath, idxVal, newVal, budget)
			if err != nil {
				return err
			}
			params["_last_expr_val"] = prev
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			return nil
		}
	}

	// 4. Check `.putAll(...)` on map
	if m := reMapPutAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		var targetPath []string
		if cleanM1 != "" {
			targetPath = strings.Split(cleanM1, ".")
		}
		if len(targetPath) > 0 {
			curTarget := resolveParamPath(sourceMap, targetPath)
			if curTarget == nil && isNullSafe {
				params["_last_expr_val"] = nil
				return nil
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "putAll", stmt, sourceMap, params); handled {
				return err
			}
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
			return err
		}
		mapVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		subMap, err := requireNonNullMapArgRound59(mapVal, "putAll")
		if err != nil {
			return err
		}
		putAllAtPath(sourceMap, targetPath, subMap)
		if cleanM1 != "" {
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			for k := range subMap {
				syncSourceAliasToLocalVars(sourceMap, params, cleanM1+"."+k)
			}
		} else {
			for k := range subMap {
				syncSourceAliasToLocalVars(sourceMap, params, k)
			}
		}
		params["_last_expr_val"] = nil
		return nil
	}

	// 5. Check `.put(k, v)` on map
	if m := reMapPut.FindStringSubmatch(stmt); m != nil {
		if putArgs := splitTopLevelCommaPainless(m[2]); len(putArgs) == 2 {
			isNullSafe := strings.HasSuffix(m[1], "?")
			cleanM1 := strings.TrimSuffix(m[1], "?")
			var targetPath []string
			if cleanM1 != "" {
				targetPath = strings.Split(cleanM1, ".")
			}
			if len(targetPath) > 0 {
				curTarget := resolveParamPath(sourceMap, targetPath)
				if curTarget == nil && isNullSafe {
					params["_last_expr_val"] = nil
					return nil
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "put", stmt, sourceMap, params); handled {
					return err
				}
			}
			if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
				return err
			}
			kVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(putArgs[0]), params)
			if err != nil {
				return err
			}
			vVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(putArgs[1]), params)
			if err != nil {
				return err
			}
			keyStr := encodeBracketKey(FormatValueSafe(kVal))
			fullKeyPath := append(targetPath, keyStr)
			params["_last_expr_val"] = resolveParamPath(sourceMap, fullKeyPath)
			setValueAtPath(sourceMap, fullKeyPath, vVal)
			if cleanM1 != "" {
				syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			}
			syncSourceAliasToLocalVars(sourceMap, params, strings.Join(fullKeyPath, "."))
			return nil
		}
	}

	// 6. Check `.remove('field')` or `.remove(params.key)` or `.remove(0)` or `.clear()`
	if m := reRemoveField.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		var parentPath []string
		if cleanM1 != "" {
			parentPath = strings.Split(cleanM1, ".")
		}
		if len(parentPath) > 0 {
			curTarget := resolveParamPath(sourceMap, parentPath)
			if curTarget == nil && isNullSafe {
				params["_last_expr_val"] = nil
				return nil
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "remove", stmt, sourceMap, params); handled {
				return err
			}
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, parentPath); err != nil {
			return err
		}
		if remArgs := splitTopLevelCommaPainless(m[2]); len(remArgs) == 2 {
			kVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(remArgs[0]), params)
			if err != nil {
				return err
			}
			vVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(remArgs[1]), params)
			if err != nil {
				return err
			}
			params["_last_expr_val"] = removeKeyValueAtPath(sourceMap, parentPath, kVal, vVal)
			if cleanM1 != "" {
				syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
			}
			return nil
		}
		argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
		if err != nil {
			return err
		}
		removed, err := removeKeyOrIndexAtPathRound59(sourceMap, parentPath, argVal, m[2], params, budget)
		if err != nil {
			return err
		}
		params["_last_expr_val"] = removed
		if cleanM1 != "" {
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		}
		return nil
	}
	if m := reClearField.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		cleanM1 := strings.TrimSuffix(m[1], "?")
		var targetPath []string
		if cleanM1 != "" {
			targetPath = strings.Split(cleanM1, ".")
		}
		if len(targetPath) > 0 {
			curTarget := resolveParamPath(sourceMap, targetPath)
			if curTarget == nil && isNullSafe {
				params["_last_expr_val"] = nil
				return nil
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(curTarget, "clear", stmt, sourceMap, params); handled {
				return err
			}
		}
		if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
			return err
		}
		clearAtPath(sourceMap, targetPath)
		if cleanM1 != "" {
			syncSourceAliasToLocalVars(sourceMap, params, cleanM1)
		}
		params["_last_expr_val"] = nil
		return nil
	}

	// 6b. Check `.removeIf`, `.addAll`, `.add`, `.putAll`, `.put`, `.remove`, `.clear` on local/loop variables
	if m := reLocalArrayRemoveIf.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
		if len(arrPath) > 0 {
			rootVar := decodeBracketSeg(arrPath[0])
			if _, ok := params[rootVar]; ok {
				targetVal := resolveParamPath(params, arrPath)
				if targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method removeIf() on null object"}
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "removeIf", stmt, sourceMap, params); handled {
					return err
				}
				if _, isUO := targetVal.(*painlessUserObject); !isUO {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					changed, err := removeIfCondFromSlice(sourceMap, params, arrPath, m[2], strings.TrimSpace(m[3]), params)
					if err != nil {
						return err
					}
					params["_last_expr_val"] = changed
					syncLocalVarAlias(sourceMap, params, rootVar)
					return nil
				}
			}
		}
	}
	if m := reLocalArrayAddAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
		if len(arrPath) > 0 {
			rootVar := decodeBracketSeg(arrPath[0])
			if _, ok := params[rootVar]; ok {
				targetVal := resolveParamPath(params, arrPath)
				if targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method addAll() on null object"}
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "addAll", stmt, sourceMap, params); handled {
					return err
				}
				if _, isUO := targetVal.(*painlessUserObject); !isUO {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					if addAllArgs := splitTopLevelCommaPainless(m[2]); len(addAllArgs) == 2 {
						idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(addAllArgs[0]), params)
						if err != nil {
							return err
						}
						valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(addAllArgs[1]), params)
						if err != nil {
							return err
						}
						changed, err := insertAllIntoSliceAtPathRound59(params, arrPath, idxVal, valToAdd, budget)
						if err != nil {
							return err
						}
						params["_last_expr_val"] = changed
						syncLocalVarAlias(sourceMap, params, rootVar)
						return nil
					}
					valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
					if err != nil {
						return err
					}
					items, err := requireNonNullCollectionArgRound59(valToAdd, "addAll")
					if err != nil {
						return err
					}
					changed := false
					itemsCopy := make([]any, len(items))
					copy(itemsCopy, items)
					for _, item := range itemsCopy {
						if err := budget.step(); err != nil {
							return err
						}
						if err := appendToSlice(params, arrPath, item); err != nil {
							return err
						}
						changed = true
					}
					params["_last_expr_val"] = changed
					syncLocalVarAlias(sourceMap, params, rootVar)
					return nil
				}
			}
		}
	}
	if m := reLocalArrayRemoveAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
		if len(arrPath) > 0 {
			rootVar := decodeBracketSeg(arrPath[0])
			if _, ok := params[rootVar]; ok {
				targetVal := resolveParamPath(params, arrPath)
				if targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method removeAll() on null object"}
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "removeAll", stmt, sourceMap, params); handled {
					return err
				}
				if _, isUO := targetVal.(*painlessUserObject); !isUO {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
					if err != nil {
						return err
					}
					changed, err := mutateSliceRemoveOrRetainAtPathRound59(params, arrPath, argVal, false, budget)
					if err != nil {
						return err
					}
					params["_last_expr_val"] = changed
					syncLocalVarAlias(sourceMap, params, rootVar)
					return nil
				}
			}
		}
	}
	if m := reLocalArrayRetainAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
		if len(arrPath) > 0 {
			rootVar := decodeBracketSeg(arrPath[0])
			if _, ok := params[rootVar]; ok {
				targetVal := resolveParamPath(params, arrPath)
				if targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method retainAll() on null object"}
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "retainAll", stmt, sourceMap, params); handled {
					return err
				}
				if _, isUO := targetVal.(*painlessUserObject); !isUO {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
					if err != nil {
						return err
					}
					changed, err := mutateSliceRemoveOrRetainAtPathRound59(params, arrPath, argVal, true, budget)
					if err != nil {
						return err
					}
					params["_last_expr_val"] = changed
					syncLocalVarAlias(sourceMap, params, rootVar)
					return nil
				}
			}
		}
	}
	if m := reLocalArrayAdd.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
		if len(arrPath) > 0 {
			rootVar := decodeBracketSeg(arrPath[0])
			if _, ok := params[rootVar]; ok {
				targetVal := resolveParamPath(params, arrPath)
				if targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method add() on null object"}
				}
				_, isBD := targetVal.(*painlessBigDecimal)
				_, isBI := targetVal.(*painlessBigInteger)
				_, isSJ := targetVal.(*painlessStringJoiner)
				_, isUO := targetVal.(*painlessUserObject)
				_, isFV := targetVal.(*FieldVal)
				_, isFD := targetVal.(*FieldDocVal)
				_, isPL := targetVal.(*PainlessLambda)
				if !isBD && !isBI && !isSJ && !isUO && !isFV && !isFD && !isPL {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					if addArgs := splitTopLevelCommaPainless(m[2]); len(addArgs) == 2 {
						idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(addArgs[0]), params)
						if err != nil {
							return err
						}
						valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(addArgs[1]), params)
						if err != nil {
							return err
						}
						if err := insertIntoSliceAtPathRound59(params, arrPath, idxVal, valToAdd, budget); err != nil {
							return err
						}
						params["_last_expr_val"] = true
						syncLocalVarAlias(sourceMap, params, rootVar)
						return nil
					}
					valToAdd, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
					if err != nil {
						return err
					}
					if err := appendToSlice(params, arrPath, valToAdd); err != nil {
						return err
					}
					params["_last_expr_val"] = true
					syncLocalVarAlias(sourceMap, params, rootVar)
					return nil
				}
			}
		}
	}
	if m := reLocalArraySet.FindStringSubmatch(stmt); m != nil {
		if setArgs := splitTopLevelCommaPainless(m[2]); len(setArgs) == 2 {
			isNullSafe := strings.HasSuffix(m[1], "?")
			arrPath := normalizeLocalLHSPath(strings.Split(strings.TrimSuffix(m[1], "?"), "."), params)
			if len(arrPath) > 0 {
				rootVar := decodeBracketSeg(arrPath[0])
				if _, ok := params[rootVar]; ok {
					targetVal := resolveParamPath(params, arrPath)
					if targetVal == nil {
						if isNullSafe {
							params["_last_expr_val"] = nil
							return nil
						}
						return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method set() on null object"}
					}
					_, isBS := targetVal.(*painlessBitSet)
					_, isUO := targetVal.(*painlessUserObject)
					_, isFV := targetVal.(*FieldVal)
					_, isFD := targetVal.(*FieldDocVal)
					_, isPL := targetVal.(*PainlessLambda)
					if !isBS && !isUO && !isFV && !isFD && !isPL {
						if err := checkMutableContainerPainless(budget, targetVal); err != nil {
							return err
						}
						idxVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(setArgs[0]), params)
						if err != nil {
							return err
						}
						newVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(setArgs[1]), params)
						if err != nil {
							return err
						}
						prev, err := setSliceElementAtPathRound59(params, arrPath, idxVal, newVal, budget)
						if err != nil {
							return err
						}
						params["_last_expr_val"] = prev
						syncLocalVarAlias(sourceMap, params, rootVar)
						return nil
					}
				}
			}
		}
	}
	if m := reLocalMapPutAll.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		rawPath := strings.Split(strings.TrimSuffix(m[1], "?"), ".")
		targetPath := normalizeLocalLHSPath(rawPath, params)
		isRootParams := len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params"
		rootVar := ""
		hasRoot := isRootParams
		if len(targetPath) > 0 {
			rootVar = decodeBracketSeg(targetPath[0])
			_, hasRoot = params[rootVar]
		}
		if hasRoot {
			targetVal := resolveParamPath(params, targetPath)
			if !isRootParams && targetVal == nil {
				if isNullSafe {
					params["_last_expr_val"] = nil
					return nil
				}
				return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method putAll() on null object"}
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "putAll", stmt, sourceMap, params); handled {
				return err
			}
			if _, isUO := targetVal.(*painlessUserObject); !isUO {
				if err := checkMutableContainerPainless(budget, targetVal); err != nil {
					return err
				}
				mapVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
				if err != nil {
					return err
				}
				subMap, err := requireNonNullMapArgRound59(mapVal, "putAll")
				if err != nil {
					return err
				}
				targetMap, targetIsMap := targetVal.(map[string]any)
				guardsRootParams := isRootParams || (targetIsMap && isProtectedParamsMapR91(targetMap, params, budget))
				if guardsRootParams {
					for k := range subMap {
						if err := rejectInternalParamsKeyR87(k, "modify"); err != nil {
							return err
						}
					}
				}
				putAllAtPath(params, targetPath, subMap)
				if isRootParams {
					for k := range subMap {
						markExplicitParamsKey(params, k)
					}
				}
				if rootVar != "" {
					syncLocalVarAlias(sourceMap, params, rootVar)
				}
				params["_last_expr_val"] = nil
				return nil
			}
		}
	}
	if m := reLocalMapPut.FindStringSubmatch(stmt); m != nil {
		if putArgs := splitTopLevelCommaPainless(m[2]); len(putArgs) == 2 {
			isNullSafe := strings.HasSuffix(m[1], "?")
			rawPath := strings.Split(strings.TrimSuffix(m[1], "?"), ".")
			targetPath := normalizeLocalLHSPath(rawPath, params)
			isRootParams := len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params"
			rootVar := ""
			hasRoot := isRootParams
			if len(targetPath) > 0 {
				rootVar = decodeBracketSeg(targetPath[0])
				_, hasRoot = params[rootVar]
			}
			if hasRoot {
				targetVal := resolveParamPath(params, targetPath)
				if !isRootParams && targetVal == nil {
					if isNullSafe {
						params["_last_expr_val"] = nil
						return nil
					}
					return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method put() on null object"}
				}
				if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "put", stmt, sourceMap, params); handled {
					return err
				}
				if _, isUO := targetVal.(*painlessUserObject); !isUO {
					if err := checkMutableContainerPainless(budget, targetVal); err != nil {
						return err
					}
					kVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(putArgs[0]), params)
					if err != nil {
						return err
					}
					vVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(putArgs[1]), params)
					if err != nil {
						return err
					}
					keyStr := FormatValueSafe(kVal)
					targetMap, targetIsMap := targetVal.(map[string]any)
					guardsRootParams := isRootParams || (targetIsMap && isProtectedParamsMapR91(targetMap, params, budget))
					if guardsRootParams {
						if err := rejectInternalParamsKeyR87(keyStr, "modify"); err != nil {
							return err
						}
					}
					if !isRootParams {
						keyStr = encodePainlessMapKeyRound57(kVal)
					}
					encKey := encodeBracketKey(keyStr)
					fullKeyPath := append(targetPath, encKey)
					if tm, ok := targetVal.(map[string]any); ok && tm != nil && len(targetPath) > 0 {
						params["_last_expr_val"] = tm[keyStr]
						tm[keyStr] = vVal
					} else {
						params["_last_expr_val"] = resolveParamPath(params, fullKeyPath)
						setValueAtPath(params, fullKeyPath, vVal)
					}
					if isRootParams {
						markExplicitParamsKey(params, keyStr)
					}
					if rootVar != "" {
						syncLocalVarAlias(sourceMap, params, rootVar)
					}
					return nil
				}
			}
		}
	}
	if m := reLocalRemoveField.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		rawPath := strings.Split(strings.TrimSuffix(m[1], "?"), ".")
		parentPath := normalizeLocalLHSPath(rawPath, params)
		isRootParams := len(parentPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params"
		rootVar := ""
		hasRoot := isRootParams
		if len(parentPath) > 0 {
			rootVar = decodeBracketSeg(parentPath[0])
			_, hasRoot = params[rootVar]
		}
		if hasRoot {
			targetVal := resolveParamPath(params, parentPath)
			if !isRootParams && targetVal == nil {
				if isNullSafe {
					params["_last_expr_val"] = nil
					return nil
				}
				return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method remove() on null object"}
			}
			if handled, err := tryExecUserObjectStmtMethodPainless(targetVal, "remove", stmt, sourceMap, params); handled {
				return err
			}
			if _, isUO := targetVal.(*painlessUserObject); !isUO {
				if err := checkMutableContainerPainless(budget, targetVal); err != nil {
					return err
				}
				if remArgs := splitTopLevelCommaPainless(m[2]); len(remArgs) == 2 {
					kVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(remArgs[0]), params)
					if err != nil {
						return err
					}
					vVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(remArgs[1]), params)
					if err != nil {
						return err
					}
					targetMap, targetIsMap := targetVal.(map[string]any)
					guardsRootParams := isRootParams || (targetIsMap && isProtectedParamsMapR91(targetMap, params, budget))
					if guardsRootParams && kVal != nil {
						if err := rejectInternalParamsKeyR87(FormatValueSafe(kVal), "remove"); err != nil {
							return err
						}
					}
					removed := removeKeyValueAtPath(params, parentPath, kVal, vVal)
					if isRootParams && removed && kVal != nil {
						unmarkExplicitParamsKey(params, FormatValueSafe(kVal))
					}
					params["_last_expr_val"] = removed
					if rootVar != "" {
						syncLocalVarAlias(sourceMap, params, rootVar)
					}
					return nil
				}
				argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(m[2]), params)
				if err != nil {
					return err
				}
				targetMap, targetIsMap := targetVal.(map[string]any)
				guardsRootParams := isRootParams || (targetIsMap && isProtectedParamsMapR91(targetMap, params, budget))
				if guardsRootParams && argVal != nil {
					if err := rejectInternalParamsKeyR87(FormatValueSafe(argVal), "remove"); err != nil {
						return err
					}
				}
				removed, err := removeKeyOrIndexAtPathRound59(params, parentPath, argVal, m[2], params, budget)
				if err != nil {
					return err
				}
				params["_last_expr_val"] = removed
				if isRootParams && argVal != nil {
					unmarkExplicitParamsKey(params, FormatValueSafe(argVal))
				}
				if rootVar != "" {
					syncLocalVarAlias(sourceMap, params, rootVar)
				}
				return nil
			}
		}
	}
	if m := reLocalClearField.FindStringSubmatch(stmt); m != nil {
		isNullSafe := strings.HasSuffix(m[1], "?")
		rawPath := strings.Split(strings.TrimSuffix(m[1], "?"), ".")
		targetPath := normalizeLocalLHSPath(rawPath, params)
		isRootParams := len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params"
		rootVar := ""
		hasRoot := isRootParams
		if len(targetPath) > 0 {
			rootVar = decodeBracketSeg(targetPath[0])
			_, hasRoot = params[rootVar]
		}
		if hasRoot {
			targetVal := resolveParamPath(params, targetPath)
			if !isRootParams && targetVal == nil {
				if isNullSafe {
					params["_last_expr_val"] = nil
					return nil
				}
				return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method clear() on null object"}
			}
			if _, isUO := targetVal.(*painlessUserObject); !isUO {
				if err := checkMutableContainerPainless(budget, targetVal); err != nil {
					return err
				}
				if tm, ok := targetVal.(map[string]any); isRootParams || (ok && isProtectedParamsMapR91(tm, params, budget)) {
					clearTarget := params
					if !isRootParams && tm != nil {
						clearTarget = tm
					}
					for k := range clearTarget {
						if !isInternalPainlessMapKey(clearTarget, k) {
							delete(clearTarget, k)
							unmarkExplicitParamsKey(clearTarget, k)
						}
					}
				} else {
					clearAtPath(params, targetPath)
					if rootVar != "" {
						syncLocalVarAlias(sourceMap, params, rootVar)
					}
				}
				params["_last_expr_val"] = nil
				return nil
			}
		}
	}
	if !isTopLevelAssignmentStmt(stmt) && !strings.HasPrefix(stmt, "return ") && !strings.HasPrefix(stmt, "return(") {
		if handled, err := execRound60StatementCall(sourceMap, stmt, params); handled {
			return err
		}
		if handled, err := execRound54StatementCallPainless(sourceMap, stmt, params, budget); handled {
			return err
		}
		if recExpr, argExpr, isNullSafe, ok := matchTrailingMethodCallWithNullSafePainless(stmt, ".setValue("); ok {
			recVal, err := evalRHSExpr(sourceMap, recExpr, params)
			if err != nil {
				return err
			}
			if recVal == nil {
				if isNullSafe {
					params["_last_expr_val"] = nil
					return nil
				}
				return &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method setValue() on null object"}
			}
			argVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(argExpr), params)
			if err != nil {
				return err
			}
			if m, ok := recVal.(map[string]any); ok {
				if err := checkMutableContainerPainless(budget, m); err != nil {
					return err
				}
				if pm, ok := m["__parent_map"].(map[string]any); ok {
					if err := checkMutableContainerPainless(budget, pm); err != nil {
						return err
					}
					parentKey := encodePainlessMapKeyRound57(m["key"])
					if isProtectedParamsMapR91(pm, params, budget) {
						if err := rejectInternalParamsKeyR87(parentKey, "modify"); err != nil {
							return err
						}
					}
					pm[parentKey] = argVal
				}
				oldVal := m["value"]
				m["value"] = argVal
				params["_last_expr_val"] = oldVal
			}
			return nil
		}
	}

	// 7. Check compound assignment `+=` / `-=` / `*=` / `/=` / `%=` / `&=` / `|=` / `^=` / `<<=` / `>>=` / `>>>=`
	if m := reCompoundAssign.FindStringSubmatch(stmt); m != nil {
		lhsPath := strings.Split(m[1], ".")
		if err := checkMutableParentAtPathPainless(budget, sourceMap, lhsPath); err != nil {
			return err
		}
		curVal := resolveParamPath(sourceMap, lhsPath)
		op := m[2]
		rhsExpr := strings.TrimSpace(m[3])
		rhsVal, err := evalRHSExpr(sourceMap, rhsExpr, params)
		if err != nil {
			return err
		}
		nextVal, err := evalCompoundAssignRound57Painless(curVal, rhsVal, op, "ctx._source."+m[1], rhsExpr, "", sourceMap, params, 0)
		if err != nil {
			return err
		}
		setValueAtPath(sourceMap, lhsPath, nextVal)
		syncSourceAliasToLocalVars(sourceMap, params, m[1])
		params["_last_expr_val"] = nextVal
		return nil
	}

	// 8. Check field assignment (`ctx._source.deleted = params.deleted`, arithmetic, or literal)
	if m := reAssignParam.FindStringSubmatch(stmt); m != nil && !strings.HasPrefix(strings.TrimSpace(m[2]), "=") && !strings.HasPrefix(strings.TrimSpace(m[2]), "~") {
		lhsPath := strings.Split(m[1], ".")
		if err := checkMutableParentAtPathPainless(budget, sourceMap, lhsPath); err != nil {
			return err
		}
		rhsExpr := strings.TrimSpace(m[2])
		val, err := evalRHSExpr(sourceMap, rhsExpr, params)
		if err != nil {
			return err
		}
		setValueAtPath(sourceMap, lhsPath, val)
		for k, v := range params {
			if strings.HasPrefix(k, "__alias_") {
				if aliasPath, ok := v.(string); ok && (aliasPath == m[1] || strings.HasPrefix(aliasPath, m[1]+".")) {
					delete(params, k)
				}
			}
		}
		if reSimpleFieldPath.MatchString(rhsExpr) && !strings.Contains(rhsExpr, ".") {
			if _, exists := params[rhsExpr]; exists {
				switch val.(type) {
				case []any, map[string]any:
					params["__alias_"+rhsExpr] = m[1]
				}
			}
		}
		params["_last_expr_val"] = val
		return nil
	}

	// 9. Check local/loop variable compound assignment (`sum += x`, `item.count += 1`, `items[0].qty += 2`)
	if m := reLocalCompoundAssign.FindStringSubmatch(stmt); m != nil {
		lhs := m[1]
		op := m[2]
		rawPath := strings.Split(lhs, ".")
		if _, err := checkCtxMetaLHS(rawPath, sourceMap, params); err != nil {
			return err
		}
		if len(rawPath) >= 2 && decodeBracketSeg(rawPath[0]) == "ctx" && params["ctx"] == nil {
			firstSeg := decodeBracketSeg(rawPath[1])
			if firstSeg != "_id" && firstSeg != "_index" && firstSeg != "_routing" && firstSeg != "_version" && firstSeg != "op" {
				targetPath := rawPath[1:]
				if firstSeg == "_source" {
					targetPath = rawPath[2:]
				} else if isUpdateDoc, _ := params["__is_update_doc"].(bool); isUpdateDoc {
					return fmt.Errorf("illegal_argument_exception: Operation [ctx.%s] is not supported", firstSeg)
				}
				if sourceMap != nil && len(targetPath) > 0 {
					if err := checkMutableParentAtPathPainless(budget, sourceMap, targetPath); err != nil {
						return err
					}
					curVal := resolveParamPath(sourceMap, targetPath)
					rhsExpr := strings.TrimSpace(m[3])
					rhsVal, err := evalRHSExpr(sourceMap, rhsExpr, params)
					if err != nil {
						return err
					}
					nextVal, err := evalCompoundAssignRound57Painless(curVal, rhsVal, op, lhs, rhsExpr, "", sourceMap, params, 0)
					if err != nil {
						return err
					}
					setValueAtPath(sourceMap, targetPath, nextVal)
					syncSourceAliasToLocalVars(sourceMap, params, strings.Join(targetPath, "."))
					params["_last_expr_val"] = nextVal
					return nil
				}
			}
		}
		path := normalizeLocalLHSPath(rawPath, params)
		if len(path) == 0 {
			return nil
		}
		if len(path) == 2 && params != nil {
			if umv, isUMV := params[decodeBracketSeg(path[0])].(*UpdateMetadataVal); isUMV && umv != nil {
				prop := decodeBracketSeg(path[1])
				curVal, _, gErr := umv.getField(prop)
				if gErr != nil {
					return gErr
				}
				rhsExpr := strings.TrimSpace(m[3])
				rhsVal, err := evalRHSExpr(sourceMap, rhsExpr, params)
				if err != nil {
					return err
				}
				nextVal, err := evalCompoundAssignRound57Painless(curVal, rhsVal, op, lhs, rhsExpr, "", sourceMap, params, 0)
				if err != nil {
					return err
				}
				if err := umv.setField(prop, nextVal); err != nil {
					return err
				}
				params["_last_expr_val"] = nextVal
				return nil
			}
		}
		if len(path) > 1 {
			if err := checkMutableParentAtPathPainless(budget, params, path); err != nil {
				return err
			}
		}
		declType := ""
		var fieldOwner *painlessUserObject
		if len(path) == 1 && (len(rawPath) == 0 || decodeBracketSeg(rawPath[0]) != "params") {
			varSeg := decodeBracketSeg(path[0])
			declType = getLocalVarPrimitiveTypeRound57(params, varSeg)
			if declType == "" {
				fieldOwner, declType = resolveUnshadowedThisFieldTypeRound57(params, varSeg)
			}
		} else if len(path) == 2 {
			if uo, isUO := params[decodeBracketSeg(path[0])].(*painlessUserObject); isUO && uo != nil {
				declType = findUserFieldDeclaredTypeRound57(uo.class, decodeBracketSeg(path[1]))
			}
		}
		if len(path) == 1 {
			if err := rejectInternalParamsModifyR92(rawPath, path); err != nil {
				return err
			}
		} else if len(path) >= 2 {
			if tm, ok := resolveParamPath(params, path[:len(path)-1]).(map[string]any); ok && isProtectedParamsMapR91(tm, params, budget) {
				if err := rejectInternalParamsKeyR87(decodeBracketSeg(path[len(path)-1]), "modify"); err != nil {
					return err
				}
			}
		}
		curVal := resolveParamPath(params, path)
		rhsExpr := strings.TrimSpace(m[3])
		rhsVal, err := evalRHSExpr(sourceMap, rhsExpr, params)
		if err != nil {
			return err
		}
		nextVal, err := evalCompoundAssignRound57Painless(curVal, rhsVal, op, lhs, rhsExpr, declType, sourceMap, params, 0)
		if err != nil {
			return err
		}
		setValueAtPath(params, path, nextVal)
		if fieldOwner != nil {
			fieldOwner.fields[decodeBracketSeg(path[0])] = nextVal
		}
		if len(rawPath) > 0 && decodeBracketSeg(rawPath[0]) == "params" && len(path) == 1 {
			markExplicitParamsKey(params, decodeBracketSeg(path[0]))
		}
		latchCtxMetaOnBudget(budget, path, nextVal)
		params["_last_expr_val"] = nextVal
		if len(path) > 1 {
			syncLocalVarAlias(sourceMap, params, decodeBracketSeg(path[0]))
		}
		return nil
	}

	// 10. Check local/loop variable property/index assignment (`tag.status = 'active'`, `items[0] = 'x'`)
	if m := reLocalPropAssign.FindStringSubmatch(stmt); m != nil && m[1] != "doc" && !strings.HasPrefix(strings.TrimSpace(m[3]), "=") && !strings.HasPrefix(strings.TrimSpace(m[3]), "~") {
		varName := m[1]
		propPath := strings.Split(m[2], ".")
		if _, err := checkCtxMetaLHS(append([]string{varName}, propPath...), sourceMap, params); err != nil {
			return err
		}
		rhsExpr := strings.TrimSpace(m[3])
		val, err := evalRHSExpr(sourceMap, rhsExpr, params)
		if err != nil {
			return err
		}
		if varName == "super" && len(propPath) == 1 {
			if uo, isThis := params["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil {
				if ft := findUserFieldDeclaredTypeRound57(uo.class, propPath[0]); ft != "" {
					val = coerceTypedVarRound57Painless(ft, val)
				}
				uo.fields[propPath[0]] = val
				params["_last_expr_val"] = val
				return nil
			}
		}
		if len(propPath) == 1 && params != nil {
			if umv, isUMV := params[decodeBracketSeg(varName)].(*UpdateMetadataVal); isUMV && umv != nil {
				if err := umv.setField(decodeBracketSeg(propPath[0]), val); err != nil {
					return err
				}
				params["_last_expr_val"] = val
				return nil
			}
		}
		if budget != nil && len(budget.userClasses) > 0 && len(propPath) == 1 {
			if uCls := budget.userClasses[varName]; uCls != nil {
				if uCls.setStaticField(propPath[0], val) {
					params["_last_expr_val"] = val
					return nil
				}
			}
		}
		if decodeBracketSeg(varName) == "ctx" && len(propPath) == 1 && decodeBracketSeg(propPath[0]) == "_source" && params["ctx"] == nil {
			if _, err := mutateCtxDirectMapKey("_source", val, false, false, sourceMap, params); err != nil {
				return err
			}
			params["_last_expr_val"] = sourceMap
			return nil
		}
		if decodeBracketSeg(varName) == "ctx" && len(propPath) >= 1 && params["ctx"] == nil {
			firstSeg := decodeBracketSeg(propPath[0])
			if firstSeg != "_id" && firstSeg != "_index" && firstSeg != "_routing" && firstSeg != "_version" && firstSeg != "op" {
				targetPath := propPath
				if firstSeg == "_source" {
					targetPath = propPath[1:]
				} else if isUpdateOrUBQCtxGuardActiveRound61(params) {
					isUBQ, _ := params["__is_ubq"].(bool)
					isES8, _ := params["__is_es8"].(bool)
					return FormatUnknownCtxKeyError(firstSeg, val, isUBQ, isES8)
				}
				if sourceMap != nil && len(targetPath) > 0 {
					if err := checkMutableParentAtPathPainless(budget, sourceMap, targetPath); err != nil {
						return err
					}
					setValueAtPath(sourceMap, targetPath, val)
					syncSourceAliasToLocalVars(sourceMap, params, strings.Join(targetPath, "."))
					params["_last_expr_val"] = val
					return nil
				}
			}
		}
		fullPath := normalizeLocalLHSPath(append([]string{varName}, propPath...), params)
		if len(fullPath) > 0 {
			if len(fullPath) > 1 {
				if err := checkMutableParentAtPathPainless(budget, params, fullPath); err != nil {
					return err
				}
			}
			if len(propPath) == 1 && propPath[0] == "value" {
				if entryMap, ok := params[varName].(map[string]any); ok {
					if err := checkMutableContainerPainless(budget, entryMap); err != nil {
						return err
					}
					if pm, ok := entryMap["__parent_map"].(map[string]any); ok {
						if err := checkMutableContainerPainless(budget, pm); err != nil {
							return err
						}
						parentKey := encodePainlessMapKeyRound57(entryMap["key"])
						if isProtectedParamsMapR91(pm, params, budget) {
							if err := rejectInternalParamsKeyR87(parentKey, "modify"); err != nil {
								return err
							}
						}
					}
				}
			}
			if len(fullPath) == 2 {
				if uo, isUO := params[decodeBracketSeg(fullPath[0])].(*painlessUserObject); isUO && uo != nil {
					if ft := findUserFieldDeclaredTypeRound57(uo.class, decodeBracketSeg(fullPath[1])); ft != "" {
						val = coerceTypedVarRound57Painless(ft, val)
					}
				}
			}
			var targetMap map[string]any
			if len(fullPath) == 1 && decodeBracketSeg(varName) == "params" {
				targetMap = params
			} else if len(fullPath) > 1 {
				targetMap, _ = resolveParamPath(params, fullPath[:len(fullPath)-1]).(map[string]any)
			}
			isParamsTarget := isProtectedParamsMapR91(targetMap, params, budget)
			if isParamsTarget {
				if err := rejectInternalParamsKeyR87(decodeBracketSeg(fullPath[len(fullPath)-1]), "modify"); err != nil {
					return err
				}
			}
			setValueAtPath(params, fullPath, val)
			if isParamsTarget {
				markExplicitParamsKey(params, decodeBracketSeg(fullPath[len(fullPath)-1]))
			}
			latchCtxMetaOnBudget(budget, fullPath, val)
			if len(propPath) == 1 && propPath[0] == "value" {
				if entryMap, ok := params[varName].(map[string]any); ok {
					if pm, ok := entryMap["__parent_map"].(map[string]any); ok {
						pm[encodePainlessMapKeyRound57(entryMap["key"])] = val
					}
				}
			}
			syncLocalVarAlias(sourceMap, params, decodeBracketSeg(fullPath[0]))
		}
		params["_last_expr_val"] = val
		return nil
	}
	if eqIdx := findTopLevelOpPainless(stmt, "="); eqIdx > 0 && (eqIdx+1 >= len(stmt) || (stmt[eqIdx+1] != '=' && stmt[eqIdx+1] != '~')) && stmt[eqIdx-1] != '!' && stmt[eqIdx-1] != '<' && stmt[eqIdx-1] != '>' {
		lhsExpr := strings.TrimSpace(stmt[:eqIdx])
		if callExpr, tailPath, ok := splitPostCallPropertyAccess(lhsExpr); ok {
			callVal, err := evalRHSExpr(sourceMap, callExpr, params)
			if err != nil {
				return err
			}
			rhsVal, err := evalRHSExpr(sourceMap, strings.TrimSpace(stmt[eqIdx+1:]), params)
			if err != nil {
				return err
			}
			if callVal != nil {
				if um, isUM := callVal.(*UpdateMetadataVal); isUM && um != nil {
					if err := um.setField(tailPath, rhsVal); err != nil {
						return err
					}
					params["_last_expr_val"] = rhsVal
					return nil
				}
				wrapRoot := map[string]any{"_v": callVal}
				wrapPath := append([]string{"_v"}, strings.Split(tailPath, ".")...)
				if err := checkMutableParentAtPathPainless(budget, wrapRoot, wrapPath); err != nil {
					return err
				}
				for i := 1; i < len(wrapPath); i++ {
					if parentMap, _ := resolveParamPath(wrapRoot, wrapPath[:i]).(map[string]any); parentMap != nil && isProtectedParamsMapR91(parentMap, params, budget) {
						if err := rejectInternalParamsKeyR87(decodeBracketSeg(wrapPath[i]), "modify"); err != nil {
							return err
						}
					}
				}
				setValueAtPath(wrapRoot, wrapPath, rhsVal)
				params["_last_expr_val"] = rhsVal
			}
			return nil
		}
	}

	// 11. Check local variable declaration/assignment (`def x = ...`, `boolean ok = ...`, `int a = 1, b = 2`, `x = ...`)
	if tm := reVarTypeDeclPrefix.FindStringSubmatch(stmt); tm != nil {
		typePrefix := tm[1]
		decls := splitTopLevelCommaPainless(tm[2])
		if len(decls) > 1 {
			allValid := true
			for _, d := range decls {
				d = strings.TrimSpace(d)
				if !reIdentAssign.MatchString(d) && !reIdentOnly.MatchString(d) {
					allValid = false
					break
				}
			}
			if allValid {
				effPrefix := typePrefix
				if rawDeclUserCls != "" && typePrefix == "def" {
					effPrefix = rawDeclUserCls
				}
				for _, d := range decls {
					d = strings.TrimSpace(d)
					if err := execSimpleStmt(sourceMap, effPrefix+" "+d, params, ctxOp, budget); err != nil {
						return err
					}
				}
				return nil
			}
		}
	} else if commaStmts := splitTopLevelCommaPainless(stmt); len(commaStmts) > 1 {
		allSimple := true
		for _, cs := range commaStmts {
			cs = strings.TrimSpace(cs)
			if cs == "" || (!isTopLevelAssignmentStmt(cs) && !strings.HasPrefix(cs, "++") && !strings.HasPrefix(cs, "--") && !strings.HasSuffix(cs, "++") && !strings.HasSuffix(cs, "--")) {
				allSimple = false
				break
			}
		}
		if allSimple {
			for _, cs := range commaStmts {
				if err := execSimpleStmt(sourceMap, strings.TrimSpace(cs), params, ctxOp, budget); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if m := reLocalVarAssign.FindStringSubmatch(stmt); m != nil && !strings.HasPrefix(strings.TrimSpace(m[2]), "=") && !strings.HasPrefix(strings.TrimSpace(m[2]), "~") {
		varName := m[1]
		if isInternalPainlessMapKey(nil, varName) {
			return rejectInternalParamsKeyR87(varName, "assign")
		}
		_, existed := params[varName]
		var isLocalDecl bool
		if reVarTypeDeclPrefix.MatchString(stmt) {
			isLocalDecl = true
			if oos, ok := params["__out_of_scope_vars"].(map[string]bool); ok {
				delete(oos, varName)
			}
			if ld, ok := params["__loop_declared"].(map[string]bool); ok {
				ld[varName] = true
			}
			if sl, ok := params["__script_locals"].(map[string]bool); ok && !existed {
				sl[varName] = true
			}
		} else {
			if oos, ok := params["__out_of_scope_vars"].(map[string]bool); ok && oos[varName] {
				return &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("Variable [%s] is not defined", varName)}
			}
			if !existed {
				hasImplicitField := false
				if uo, isThis := params["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil {
					_, hasImplicitField = uo.fields[varName]
				}
				if !hasImplicitField {
					if params["__in_user_func"] == true {
						return &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("Variable [%s] is not defined", varName)}
					}
					if sl, ok := params["__script_locals"].(map[string]bool); ok {
						sl[varName] = true
					}
				}
			}
		}
		rhsExpr := strings.TrimSpace(m[2])
		val, writeBack, err := resolveMutableReceiverPainless(sourceMap, rhsExpr, params, 0)
		if err != nil {
			return err
		}
		if isLocalDecl {
			if rawDeclPrimitive != "" {
				params["__var_type_"+varName] = rawDeclPrimitive
			} else {
				delete(params, "__var_type_"+varName)
			}
			if rawDeclUserCls != "" {
				params["__user_var_class_"+varName] = rawDeclUserCls
			} else {
				delete(params, "__user_var_class_"+varName)
			}
		}
		if err := validateUserClassVarValueRound59(varName, val, params, budget); err != nil {
			return err
		}
		if declType := getLocalVarPrimitiveTypeRound57(params, varName); declType != "" {
			val, err = coerceAndValidateLocalAssignRound59(declType, rhsExpr, val, params)
			if err != nil {
				return err
			}
		} else if !isLocalDecl {
			if _, ft := resolveUnshadowedThisFieldTypeRound57(params, varName); ft != "" {
				val, err = coerceAndValidateLocalAssignRound59(ft, rhsExpr, val, params)
				if err != nil {
					return err
				}
			}
		}
		params[varName] = val
		if writeBack != nil {
			params["__wb_"+varName] = writeBack
		} else {
			delete(params, "__wb_"+varName)
		}
		if !isLocalDecl {
			if fieldOwner, _ := resolveUnshadowedThisFieldTypeRound57(params, varName); fieldOwner != nil {
				fieldOwner.fields[varName] = val
			}
		}
		if rv, ok := params["__reassigned_vars"].(map[string]bool); ok {
			rv[varName] = true
		}
		trimmedCtor := strings.TrimSpace(rhsExpr)
		for _, pkgPfx := range []string{"new java.util.", "new "} {
			if strings.HasPrefix(trimmedCtor, pkgPfx) {
				restCtor := strings.TrimSpace(strings.TrimPrefix(trimmedCtor, pkgPfx))
				switch {
				case strings.HasPrefix(restCtor, "TreeSet"):
					params["__col_kind_"+varName] = "TreeSet"
				case strings.HasPrefix(restCtor, "HashSet"), strings.HasPrefix(restCtor, "LinkedHashSet"):
					params["__col_kind_"+varName] = "Set"
				case strings.HasPrefix(restCtor, "PriorityQueue"):
					params["__col_kind_"+varName] = "PriorityQueue"
				default:
					delete(params, "__col_kind_"+varName)
				}
				break
			}
		}
		if isInstantVarDeclOrExprPainless(stmt, rhsExpr, params) {
			params["__temporal_kind_"+varName] = "Instant"
		} else {
			delete(params, "__temporal_kind_"+varName)
		}
		matchedAlias := false
		_, hasRawSrcAlias := rawSourceFromSourceMapPainless(sourceMap)
		expRHS := strings.TrimSpace(expandDynamicBrackets(rhsExpr, sourceMap, params, 0))
		if expRHS == "ctx._source" || expRHS == "ctx?._source" || expRHS == "ctx._source?" || expRHS == "ctx?._source?" ||
			(!hasRawSrcAlias && (expRHS == "params._source" || expRHS == "params?._source" || expRHS == "params._source?" || expRHS == "params?._source?")) {
			params["__alias_"+varName] = "@root"
			matchedAlias = true
		}
		for _, pfx := range []string{
			"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source.",
			"params?._source?.", "params?._source.", "params._source?.", "params._source.",
		} {
			if hasRawSrcAlias && strings.HasPrefix(pfx, "params") {
				continue
			}
			if strings.HasPrefix(expRHS, pfx) {
				tail := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(expRHS, pfx)), "?")
				if reSimpleFieldPath.MatchString(tail) && !strings.HasSuffix(tail, ".size()") && !strings.HasSuffix(tail, ".length()") {
					switch val.(type) {
					case []any, map[string]any:
						params["__alias_"+varName] = tail
						matchedAlias = true
					}
				}
				break
			}
		}
		if !matchedAlias && reSimpleFieldPath.MatchString(expRHS) && !strings.HasSuffix(expRHS, ".size()") && !strings.HasSuffix(expRHS, ".length()") {
			rhsParts := normalizeLocalLHSPath(strings.Split(expRHS, "."), params)
			if len(rhsParts) > 0 {
				rootVar := decodeBracketSeg(rhsParts[0])
				if baseAlias, ok := params["__alias_"+rootVar].(string); ok && baseAlias != "" {
					switch val.(type) {
					case []any, map[string]any:
						if baseAlias == "@root" {
							if len(rhsParts) > 1 {
								params["__alias_"+varName] = strings.Join(rhsParts[1:], ".")
							} else {
								params["__alias_"+varName] = "@root"
							}
						} else {
							params["__alias_"+varName] = strings.Join(append([]string{baseAlias}, rhsParts[1:]...), ".")
						}
						matchedAlias = true
					}
				}
			}
		}
		if !matchedAlias {
			delete(params, "__alias_"+varName)
		}
		if !reVarTypeDeclPrefix.MatchString(stmt) {
			params["_last_expr_val"] = val
		}
		return nil
	}
	if m := reNullVarDecl.FindStringSubmatch(stmt); m != nil {
		if isInternalPainlessMapKey(nil, m[1]) {
			return rejectInternalParamsKeyR87(m[1], "declare")
		}
		if oos, ok := params["__out_of_scope_vars"].(map[string]bool); ok {
			delete(oos, m[1])
		}
		if ld, ok := params["__loop_declared"].(map[string]bool); ok {
			ld[m[1]] = true
		}
		if _, existed := params[m[1]]; !existed {
			if sl, ok := params["__script_locals"].(map[string]bool); ok {
				sl[m[1]] = true
			}
		}
		if rawDeclPrimitive != "" {
			params["__var_type_"+m[1]] = rawDeclPrimitive
		} else {
			delete(params, "__var_type_"+m[1])
		}
		if rawDeclUserCls != "" {
			params["__user_var_class_"+m[1]] = rawDeclUserCls
		} else {
			delete(params, "__user_var_class_"+m[1])
		}
		params[m[1]] = defaultZeroForPrimitiveTypeRound57(rawDeclPrimitive)
		if rv, ok := params["__reassigned_vars"].(map[string]bool); ok {
			rv[m[1]] = true
		}
		delete(params, "__alias_"+m[1])
		return nil
	}

	// Fallback for compound / chained / dynamic-bracket assignment expressions (`a += b += 4`, `m[k] += 1`, `(x = 5)`)
	if !reVarTypeDeclPrefix.MatchString(stmt) {
		if aLHS, aOp, aRHS, aOk := findFirstTopLevelAssignOpRound59(stmt); aOk {
			val, err := evalAssignExprRound59Painless(sourceMap, aLHS, aOp, aRHS, params, 0)
			if err != nil {
				return err
			}
			params["_last_expr_val"] = val
			return nil
		}
	}

	if strings.HasSuffix(stmt, ")") {
		val, err := evalRHSExpr(sourceMap, stmt, params)
		if err != nil {
			return err
		}
		params["_last_expr_val"] = val
		return nil
	}
	if stmt != "" && !isTopLevelAssignmentStmt(stmt) {
		val, err := evalRHSExpr(sourceMap, stmt, params)
		if err != nil {
			var pEx *painlessExceptionError
			if errors.As(err, &pEx) {
				return err
			}
		}
		if err == nil && (val != nil || findTopLevelOpPainless(stmt, "?") > 0 || findTopLevelOpPainless(stmt, "?:") > 0) {
			params["_last_expr_val"] = val
			return nil
		}
		if strings.ContainsAny(stmt, "><=!&|") || strings.Contains(stmt, ".empty") || strings.Contains(stmt, ".contains(") || strings.Contains(stmt, ".startsWith(") || strings.Contains(stmt, ".endsWith(") || strings.Contains(stmt, ".isEmpty()") || strings.Contains(stmt, ".matches(") || strings.Contains(stmt, ".containsKey(") || strings.Contains(stmt, ".equals(") || strings.Contains(stmt, ".equalsIgnoreCase(") {
			condRes, condErr := evalConditionErr(sourceMap, stmt, params)
			if condErr != nil {
				return condErr
			}
			params["_last_expr_val"] = condRes
			return nil
		}
	}

	return nil
}

func isControlBlockStmt(s string) bool {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "{") {
		return true
	}
	if _, stripped, ok := stripLeadingLoopLabelPainless(t); ok {
		t = stripped
	}
	for _, kw := range []string{"if", "for", "while", "try", "do", "switch", "class"} {
		if strings.HasPrefix(t, kw) && (len(t) == len(kw) || t[len(kw)] == ' ' || t[len(kw)] == '\t' || t[len(kw)] == '\n' || t[len(kw)] == '(' || t[len(kw)] == '{') {
			return true
		}
	}
	if openP := strings.IndexByte(t, '('); openP > 0 && reUserFuncHeaderPrefix.MatchString(strings.TrimSpace(t[:openP])) {
		return true
	}
	return false
}

func isIncompleteControlHeader(s string) bool {
	t := strings.TrimSpace(s)
	if _, stripped, ok := stripLeadingLoopLabelPainless(t); ok {
		t = stripped
	}
	if t == "" || !isControlBlockStmt(t) || strings.HasPrefix(t, "{") {
		return false
	}
	openP := strings.IndexByte(t, '(')
	closeP := findMatchingDelimiter(t, openP, '(', ')')
	if openP > 0 && closeP == len(t)-1 {
		return true
	}
	if strings.HasSuffix(t, "else") && len(t) > 4 && !isIdentByte(t[len(t)-5]) {
		return true
	}
	if strings.HasSuffix(t, ")") {
		// Check trailing `else if (...)`
		if idx := strings.LastIndex(t, "else"); idx > 0 && !isIdentByte(t[idx-1]) {
			tail := strings.TrimSpace(t[idx+4:])
			if strings.HasPrefix(tail, "if") && (len(tail) == 2 || tail[2] == ' ' || tail[2] == '\t' || tail[2] == '(') {
				op := strings.IndexByte(tail, '(')
				cp := findMatchingDelimiter(tail, op, '(', ')')
				if op > 0 && cp == len(tail)-1 {
					return true
				}
			}
		}
	}
	return false
}

func parseIfBlocks(stmt string) (cond, thenBody, elseBody string, ok bool) {
	openParen := strings.IndexByte(stmt, '(')
	closeParen := findMatchingDelimiter(stmt, openParen, '(', ')')
	if openParen < 0 || closeParen < 0 {
		return "", "", "", false
	}
	cond = strings.TrimSpace(stmt[openParen+1 : closeParen])
	rest := strings.TrimSpace(stmt[closeParen+1:])
	if strings.HasPrefix(rest, "{") {
		closeBrace := findMatchingDelimiter(rest, 0, '{', '}')
		if closeBrace < 0 {
			return "", "", "", false
		}
		thenBody = rest[1:closeBrace]
		afterThen := strings.TrimSpace(rest[closeBrace+1:])
		if hasElseKeywordPrefix(afterThen) {
			elseRest := strings.TrimSpace(afterThen[4:])
			if strings.HasPrefix(elseRest, "{") && findMatchingDelimiter(elseRest, 0, '{', '}') == len(elseRest)-1 {
				elseBody = elseRest[1 : len(elseRest)-1]
			} else {
				elseBody = elseRest
			}
		}
		return cond, thenBody, elseBody, true
	}
	// Braceless `if (cond) thenStmt; else elseStmt`
	braceDepth := 0
	parenDepth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(rest); i++ {
		if stepQuoteState(rest, i, &inQuotes, &inRegexClass) {
			continue
		}
		switch rest[i] {
		case '(', '[':
			parenDepth++
		case ')', ']':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		case ';', '\n':
			if braceDepth == 0 && parenDepth == 0 {
				after := strings.TrimSpace(rest[i+1:])
				if hasElseKeywordPrefix(after) {
					thenBody = strings.TrimSpace(rest[:i])
					elseRest := strings.TrimSpace(after[4:])
					if strings.HasPrefix(elseRest, "{") && findMatchingDelimiter(elseRest, 0, '{', '}') == len(elseRest)-1 {
						elseBody = elseRest[1 : len(elseRest)-1]
					} else {
						elseBody = elseRest
					}
					return cond, thenBody, elseBody, true
				}
			}
		}
	}
	return cond, rest, "", true
}

func findMatchingDelimiter(s string, openIdx int, openChar, closeChar byte) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != openChar {
		return -1
	}
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := openIdx; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case openChar:
			depth++
		case closeChar:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func splitTopLevelStatements(s string) []string {
	var out []string
	var curr strings.Builder
	braceDepth := 0
	parenDepth := 0
	inQuotes := byte(0)
	inRegexClass := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			curr.WriteByte(c)
			continue
		}
		switch c {
		case '(', '[':
			parenDepth++
			curr.WriteByte(c)
		case ')', ']':
			if parenDepth > 0 {
				parenDepth--
			}
			curr.WriteByte(c)
		case '{':
			braceDepth++
			curr.WriteByte(c)
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
			curr.WriteByte(c)
			if braceDepth == 0 && parenDepth == 0 && isControlBlockStmt(curr.String()) {
				rem := strings.TrimSpace(s[i+1:])
				if !hasElseKeywordPrefix(rem) && !hasCatchOrFinallyPrefix(rem) && !hasDoWhileContinuation(curr.String(), rem) {
					out = append(out, curr.String())
					curr.Reset()
				}
			}
		case ';', '\n':
			if braceDepth == 0 && parenDepth == 0 {
				rem := strings.TrimSpace(s[i+1:])
				if c == '\n' && (hasElseKeywordPrefix(rem) || hasCatchOrFinallyPrefix(rem) || hasDoWhileContinuation(curr.String(), rem) || isIncompleteControlHeader(curr.String()) || hasTrailingContinuationOp(curr.String()) || strings.HasPrefix(rem, ".") || strings.HasPrefix(rem, "?.")) {
					curr.WriteByte(c)
					continue
				}
				if c == ';' && isControlBlockStmt(curr.String()) && hasElseKeywordPrefix(rem) {
					curr.WriteByte(c)
					continue
				}
				if strings.TrimSpace(curr.String()) != "" {
					out = append(out, curr.String())
				}
				curr.Reset()
			} else {
				curr.WriteByte(c)
			}
		default:
			curr.WriteByte(c)
		}
	}
	if strings.TrimSpace(curr.String()) != "" {
		out = append(out, curr.String())
	}
	return out
}
