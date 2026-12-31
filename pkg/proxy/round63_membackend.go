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
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

// ----------------------------------------------------------------------------
// Round 63 F10: Apache Doris 4.1.3 Strict-Cast & Nereids Typing in MemoryBackend
// ----------------------------------------------------------------------------

var (
	reNereidsFromBaseMatchedR65 = regexp.MustCompile("(?i)\\bFROM\\s+`?base_matched`?(?:\\s|$|\\)|,|;)")
	reNereidsMatchFuncR65       = regexp.MustCompile(`(?i)\bMATCH_(?:ALL|ANY|PHRASE|PHRASE_PREFIX|REGEXP|BOOL_PREFIX)\b`)
	reNereidsScoreCallR65       = regexp.MustCompile(`(?i)\bscore\s*\(\s*\)`)
	reNereidsOrderByR65         = regexp.MustCompile(`(?i)\bORDER\s+BY\b`)
	reNereidsCastCoalesceR65    = regexp.MustCompile(`(?i)\bCAST\s*\(\s*COALESCE\s*\(`)
	reNereidsCountOverR97       = regexp.MustCompile(`(?i)\bCOUNT\s*\(\s*\*\s*\)\s+OVER\s*\(`)
)

// checkStrictNereidsSQLTypesR63Mem rejects SQL expressions that Apache Doris 4.1.3 Nereids
// rejects at analysis time (`C-07`: `CONV(...) & mask` or `'literal' & mask` without an
// explicit `CAST(... AS BIGINT/INT/LARGEINT)` around the `VARCHAR` operand), 1-arg `JSON_TYPE`,
// `MATCH_*` in projections/`CAST(COALESCE(...))`/`FROM base_matched`, `score()` in `base_matched`
// consumers, unparenthesized `ORDER BY` inside `UNION ALL` branches, and invalid strict scalar casts.
func checkStrictNereidsSQLTypesR63Mem(sqlStr string) error {
	// Scan outside SQL string literals and backticks for top-level `CONV(...)` directly
	// participating in `&` without an enclosing `CAST(` / `TRY_CAST(`.
	upper := asciiUpperSQLR89(sqlStr)
	searchFrom := 0
	for {
		idx := strings.Index(upper[searchFrom:], "CONV(")
		if idx < 0 {
			break
		}
		absIdx := searchFrom + idx
		searchFrom = absIdx + len("CONV(")
		if absIdx > 0 && isIdentByteR63Mem(upper[absIdx-1]) {
			continue
		}
		if isOffsetInsideQuotesOrBackticksR63Mem(sqlStr, absIdx) {
			continue
		}
		closeParen := memFindMatchingParen(sqlStr, absIdx+len("CONV"))
		if closeParen < 0 {
			continue
		}
		// Check immediate non-space token after `CONV(...)` (skipping closing parens ONLY if
		// those parens were not preceded by `AS BIGINT)` / `AS LARGEINT)` / `AS INT)`).
		after := strings.TrimSpace(sqlStr[closeParen+1:])
		if strings.HasPrefix(after, "&") {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: cannot resolve bitand(VARCHAR, BIGINT) in Doris 4.1.3 Nereids; wrap CONV(...) in CAST(... AS BIGINT)")
		}
		// Also check `mask & CONV(...)` before `absIdx`.
		before := strings.TrimSpace(sqlStr[:absIdx])
		for strings.HasSuffix(before, "(") {
			before = strings.TrimSpace(before[:len(before)-1])
		}
		if strings.HasSuffix(before, "&") {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: cannot resolve bitand(BIGINT, VARCHAR) in Doris 4.1.3 Nereids; wrap CONV(...) in CAST(... AS BIGINT)")
		}
	}
	// Enforce Doris 4.1.3 2-argument `JSON_TYPE(doc, path)` signature across all SQL expressions.
	searchFrom = 0
	for {
		idx := strings.Index(upper[searchFrom:], "JSON_TYPE(")
		if idx < 0 {
			break
		}
		absIdx := searchFrom + idx
		searchFrom = absIdx + len("JSON_TYPE(")
		if absIdx > 0 && isIdentByteR63Mem(upper[absIdx-1]) {
			continue
		}
		if isOffsetInsideQuotesOrBackticksR63Mem(sqlStr, absIdx) {
			continue
		}
		argCount := countTopLevelSQLCallArgsR64Mem(sqlStr, absIdx+len("JSON_TYPE"))
		if argCount >= 0 && argCount != 2 {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: Can not found function 'json_type' with %d arguments in Doris 4.1.3 Nereids; use JSON_TYPE(doc, path)", argCount)
		}
	}
	// Reject `MATCH_*` inside `CAST(COALESCE(...))` and `SELECT` projections.
	if hasMatchInCastCoalesceR65Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: MATCH predicate cannot appear inside CAST(COALESCE(...)) in Doris 4.1.3 Nereids")
	}
	if hasMatchInSelectProjectionR65Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: MATCH predicate is not allowed in SELECT projection list in Doris 4.1.3 Nereids")
	}
	// Reject `MATCH_*`, `SEARCH()`, and `score()` inside `FROM base_matched` consumers.
	for _, seg := range extractFromBaseMatchedSegmentsR65Mem(sqlStr) {
		if reNereidsMatchFuncR65.MatchString(seg) {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: MATCH predicate cannot reference CTE base_matched in Doris 4.1.3 Nereids")
		}
		if strings.Contains(strings.ToUpper(seg), "SEARCH(") {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: SEARCH() predicate cannot reference CTE base_matched in Doris 4.1.3 Nereids")
		}
		if reNereidsScoreCallR65.MatchString(seg) {
			return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: score() cannot reference CTE base_matched in Doris 4.1.3 Nereids")
		}
	}
	// Reject unparenthesized `ORDER BY` inside `UNION ALL` branches.
	if hasUnparenthesizedOrderByInUnionAllR65Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Syntax error: unparenthesized ORDER BY inside UNION ALL branch in Doris 4.1.3 Nereids")
	}
	// Reject invalid string literals inside strict scalar `CAST('<lit>' AS DOUBLE|FLOAT|LARGEINT|BIGINT|INT)`.
	if err := checkStaticStrictCastLiteralsR65Mem(sqlStr); err != nil {
		return err
	}
	// Reject nested higher-order lambda expressions (lambda `->` inside another lambda body), which
	// trigger SIGSEGV in Apache Doris 4.1.3 BE `VLambdaFunctionExpr::execute_column`.
	if hasNestedLambdaExprR66Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: nested lambda expressions are forbidden on Apache Doris 4.1.3 BE")
	}
	// Reject `LATERAL VIEW` appearing after a `JOIN` within the same `SELECT` scope (Doris Nereids syntax error).
	if hasLateralViewAfterJoinR66Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Syntax error: LATERAL VIEW cannot follow JOIN in Doris 4.1.3 Nereids")
	}
	// Doris 4.1.3 `score()` TopN pushdown requires exactly one ordering expression.
	if hasMultiExprOrderByWithDorisScoreR91Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = TopN must have exactly one ordering expression for score() push down optimization")
	}
	// Doris 4.1.3 Nereids rejects IFNULL(CASE ... THEN ARRAY<STRING> ... END, CAST([] AS ARRAY<non-STRING>)).
	if hasIfNullCaseArrayTypeMismatchR92Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: IFNULL array element type mismatch in Doris 4.1.3 Nereids")
	}
	// Doris 4.1.3 Nereids ANTLR parser rejects non-constant expressions inside `[...]` array literals.
	if hasNonConstantBracketArrayLiteralR93Mem(sqlStr) {
		return fmt.Errorf("errCode = 2, detailMessage = no viable alternative at input '[': non-constant expression in array literal")
	}
	// Doris 4.1.3 BE removed/does not expose `array_median(...)`; transpiler must emit ARRAY_SORT/ARRAY_FILTER/ELEMENT_AT.
	if strings.Contains(asciiUpperSQLR89(sqlStr), "ARRAY_MEDIAN(") {
		return fmt.Errorf("errCode = 2, detailMessage = Can not found function 'array_median' in Doris 4.1.3")
	}
	// Doris 4.1.3 does not expose `FROM_BASE64_BINARY(...)` (only `FROM_BASE64(...)`).
	if strings.Contains(upper, "FROM_BASE64_BINARY(") {
		for search := 0; ; {
			pos := strings.Index(upper[search:], "FROM_BASE64_BINARY(")
			if pos < 0 {
				break
			}
			abs := search + pos
			search = abs + len("FROM_BASE64_BINARY(")
			if abs > 0 && isIdentByteR63Mem(upper[abs-1]) {
				continue
			}
			if !isOffsetInsideQuotesOrBackticksR63Mem(sqlStr, abs) {
				return fmt.Errorf("errCode = 2, detailMessage = Can not found function 'from_base64_binary' in Doris 4.1.3; use FROM_BASE64")
			}
		}
	}
	// Doris 4.1.3 Nereids rejects `score()` paired with `COUNT(*) OVER()` in the same SELECT block.
	if reNereidsScoreCallR65.MatchString(sqlStr) && reNereidsCountOverR97.MatchString(sqlStr) {
		for _, selSeg := range strings.Split(upper, "SELECT ") {
			if reNereidsScoreCallR65.MatchString(selSeg) && reNereidsCountOverR97.MatchString(selSeg) {
				return fmt.Errorf("errCode = 2, detailMessage = Unexpected exception: score() cannot be combined with COUNT(*) OVER() in the same SELECT block in Doris 4.1.3 Nereids")
			}
		}
	}
	return nil
}

// CheckStrictNereidsNormalizedSQLR94 verifies post-normalization SQL sent to Apache Doris 4.1.3
// has no multi-consumer CTE lambda references, no non-constant bracket array literals introduced
// by rewriteDorisUnitSepLiterals (e.g. [CONCAT(..., CHAR(31), ...)]), and no non-literal MATCH_*
// or SEARCH(...) CONCAT/CHAR(...) arguments.
var (
	reNonLiteralMatchConcatR95  = regexp.MustCompile(`(?i)\bMATCH_(?:ANY|ALL|PHRASE|PHRASE_PREFIX|REGEXP|BOOL_PREFIX)\s+(?:CONCAT|CHAR)\s*\(`)
	reNonLiteralSearchConcatR95 = regexp.MustCompile(`(?i)\bSEARCH\s*\(\s*(?:CONCAT|CHAR)\s*\(`)
)

func hasNonLiteralFulltextConcatOutsideLiteralsR95(sqlStr string) bool {
	upperSQL := asciiUpperSQLR89(sqlStr)
	if !strings.Contains(upperSQL, "CONCAT") && !strings.Contains(upperSQL, "CHAR") {
		return false
	}
	var stripped strings.Builder
	stripped.Grow(len(sqlStr))
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(sqlStr); i++ {
		c := sqlStr[i]
		if inSingle {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '\'' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			stripped.WriteByte(' ')
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '"' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			stripped.WriteByte(' ')
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '`' {
					i++
				} else {
					inBacktick = false
				}
			}
			stripped.WriteByte(' ')
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			stripped.WriteByte(' ')
		case '"':
			inDouble = true
			stripped.WriteByte(' ')
		case '`':
			inBacktick = true
			stripped.WriteByte(' ')
		default:
			stripped.WriteByte(c)
		}
	}
	s := stripped.String()
	return reNonLiteralMatchConcatR95.MatchString(s) || reNonLiteralSearchConcatR95.MatchString(s)
}

func hasUnboundNelLateralViewBeforeInnerJoinR96(sqlStr string) bool {
	upper := asciiUpperSQLR89(sqlStr)
	if !strings.Contains(upper, "LATERAL VIEW EXPLODE") || !strings.Contains(upper, "_NEL") || !strings.Contains(upper, "INNER JOIN") {
		return false
	}
	// Strip single/double-quoted string literals while keeping backticks and identifiers intact.
	var stripped strings.Builder
	stripped.Grow(len(sqlStr))
	inSingle, inDouble := false, false
	for i := 0; i < len(sqlStr); i++ {
		c := sqlStr[i]
		if inSingle {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '\'' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			stripped.WriteByte(' ')
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '"' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			stripped.WriteByte(' ')
			continue
		}
		if c == '\'' {
			inSingle = true
			stripped.WriteByte(' ')
			continue
		}
		if c == '"' {
			inDouble = true
			stripped.WriteByte(' ')
			continue
		}
		stripped.WriteByte(c)
	}
	s := stripped.String()
	su := asciiUpperSQLR89(s)
	// Walk every LATERAL VIEW EXPLODE(...) occurring before an INNER JOIN at the same level.
	// Check segments delimited by INNER JOIN
	searchPos := 0
	for {
		ijIdx := strings.Index(su[searchPos:], "INNER JOIN")
		if ijIdx < 0 {
			break
		}
		ijAbs := searchPos + ijIdx
		lhs := s[searchPos:ijAbs]
		// Track aliases produced by prior LATERAL VIEWs on this LHS segment using a balanced-paren scanner.
		producedNel := make(map[string]bool)
		lhsUpper := asciiUpperSQLR89(lhs)
		pos := 0
		for pos < len(lhs) {
			lvRel := strings.Index(lhsUpper[pos:], "LATERAL VIEW")
			if lvRel < 0 {
				break
			}
			cur := pos + lvRel + len("LATERAL VIEW")
			for cur < len(lhs) && (lhs[cur] == ' ' || lhs[cur] == '\t' || lhs[cur] == '\n' || lhs[cur] == '\r') {
				cur++
			}
			var fnLen int
			if strings.HasPrefix(lhsUpper[cur:], "EXPLODE_OUTER") {
				fnLen = len("EXPLODE_OUTER")
			} else if strings.HasPrefix(lhsUpper[cur:], "EXPLODE") {
				fnLen = len("EXPLODE")
			} else {
				pos = cur
				continue
			}
			cur += fnLen
			for cur < len(lhs) && (lhs[cur] == ' ' || lhs[cur] == '\t' || lhs[cur] == '\n' || lhs[cur] == '\r') {
				cur++
			}
			if cur >= len(lhs) || lhs[cur] != '(' {
				pos = cur
				continue
			}
			closeIdx := memFindMatchingParen(lhs, cur)
			if closeIdx < 0 {
				break
			}
			arg := lhs[cur+1 : closeIdx]
			after := closeIdx + 1
			// Skip whitespace and table alias
			for after < len(lhs) && (lhs[after] == ' ' || lhs[after] == '\t' || lhs[after] == '\n' || lhs[after] == '\r') {
				after++
			}
			if after < len(lhs) && lhs[after] == '`' {
				endTick := strings.IndexByte(lhs[after+1:], '`')
				if endTick >= 0 {
					after = after + 1 + endTick + 1
				}
			} else {
				for after < len(lhs) && (lhs[after] == '_' || (lhs[after] >= 'a' && lhs[after] <= 'z') || (lhs[after] >= 'A' && lhs[after] <= 'Z') || (lhs[after] >= '0' && lhs[after] <= '9')) {
					after++
				}
			}
			for after < len(lhs) && (lhs[after] == ' ' || lhs[after] == '\t' || lhs[after] == '\n' || lhs[after] == '\r') {
				after++
			}
			alias := ""
			if strings.HasPrefix(lhsUpper[after:], "AS") && after+2 < len(lhs) && (lhs[after+2] == ' ' || lhs[after+2] == '\t' || lhs[after+2] == '\n' || lhs[after+2] == '\r' || lhs[after+2] == '`') {
				after += 2
				for after < len(lhs) && (lhs[after] == ' ' || lhs[after] == '\t' || lhs[after] == '\n' || lhs[after] == '\r') {
					after++
				}
				if after < len(lhs) && lhs[after] == '`' {
					if endTick := strings.IndexByte(lhs[after+1:], '`'); endTick >= 0 {
						alias = strings.ToLower(lhs[after+1 : after+1+endTick])
						after = after + 1 + endTick + 1
					}
				} else {
					aStart := after
					for after < len(lhs) && (lhs[after] == '_' || (lhs[after] >= 'a' && lhs[after] <= 'z') || (lhs[after] >= 'A' && lhs[after] <= 'Z') || (lhs[after] >= '0' && lhs[after] <= '9')) {
						after++
					}
					alias = strings.ToLower(lhs[aStart:after])
				}
			}
			argLower := strings.ToLower(arg)
			for idxArg := 0; idxArg < len(argLower); {
				nPos := strings.Index(argLower[idxArg:], "_nel")
				if nPos < 0 {
					break
				}
				nAbs := idxArg + nPos
				prevOK := nAbs == 0 || (!isSQLIdentCharR98(argLower[nAbs-1]))
				nEnd := nAbs + len("_nel")
				if nEnd < len(argLower) && argLower[nEnd] == '_' {
					j := nEnd + 1
					for j < len(argLower) && argLower[j] >= '0' && argLower[j] <= '9' {
						j++
					}
					if j > nEnd+1 {
						nEnd = j
					}
				}
				nextOK := nEnd >= len(argLower) || !isSQLIdentCharR98(argLower[nEnd])
				if prevOK && nextOK {
					refAlias := argLower[nAbs:nEnd]
					if !producedNel[refAlias] {
						return true
					}
				}
				idxArg = nEnd
			}
			if isNelAliasR98(alias) {
				producedNel[alias] = true
			}
			pos = after
		}
		searchPos = ijAbs + len("INNER JOIN")
	}
	return false
}

func isSQLIdentCharR98(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isNelAliasR98(alias string) bool {
	if alias == "_nel" {
		return true
	}
	if strings.HasPrefix(alias, "_nel_") && len(alias) > len("_nel_") {
		for i := len("_nel_"); i < len(alias); i++ {
			if alias[i] < '0' || alias[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

func CheckStrictNereidsNormalizedSQLR94(normalizedSQL string) error {
	for _, seg := range extractFromBaseMatchedSegmentsR65Mem(normalizedSQL) {
		if hasLambdaArrowOutsideLiteralsR94(seg) {
			return fmt.Errorf("errCode = 2, detailMessage = Required producerslot doesn't exist: lambda inside multi-consumer CTE base_matched")
		}
	}
	if hasNonConstantBracketArrayLiteralR93Mem(normalizedSQL) {
		return fmt.Errorf("errCode = 2, detailMessage = no viable alternative at input '[': non-constant expression in normalized array literal")
	}
	if hasNonLiteralFulltextConcatOutsideLiteralsR95(normalizedSQL) {
		return fmt.Errorf("errCode = 2, detailMessage = MATCH/SEARCH requires constant string literal, got CONCAT/CHAR(...)")
	}
	if hasUnboundNelLateralViewBeforeInnerJoinR96(normalizedSQL) {
		return fmt.Errorf("errCode = 2, detailMessage = Unknown column '_nel' in LATERAL VIEW EXPLODE before INNER JOIN")
	}
	return nil
}

func hasNonConstantBracketArrayLiteralR93Mem(sqlStr string) bool {
	if strings.IndexByte(sqlStr, '[') < 0 {
		return false
	}
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(sqlStr); i++ {
		c := sqlStr[i]
		if inSingle {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '\'' {
				if i+1 < len(sqlStr) && sqlStr[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(sqlStr) {
				i++
			} else if c == '"' {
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
		case '[':
			// Skip subscripting like `_doc['field']` or `col[1]`.
			prev := i - 1
			for prev >= 0 && (sqlStr[prev] == ' ' || sqlStr[prev] == '\t' || sqlStr[prev] == '\n' || sqlStr[prev] == '\r') {
				prev--
			}
			if prev >= 0 && (sqlStr[prev] == '`' || sqlStr[prev] == ')' || sqlStr[prev] == ']' || isIdentByteR63Mem(sqlStr[prev])) {
				// Keywords/conjunctions followed by `[...]` start an array literal, not a subscript.
				wordEnd := prev + 1
				wordStart := wordEnd
				for wordStart > 0 && isIdentByteR63Mem(sqlStr[wordStart-1]) {
					wordStart--
				}
				kw := asciiUpperSQLR89(sqlStr[wordStart:wordEnd])
				if kw != "THEN" && kw != "ELSE" && kw != "IN" && kw != "AS" && kw != "SELECT" && kw != "AND" && kw != "OR" && kw != "WHEN" && kw != "CAST" && kw != "ARRAY" {
					continue
				}
			}
			depth := 1
			subInSingle, subInDouble, subInBacktick := false, false, false
			hasNonConst := false
			for j := i + 1; j < len(sqlStr) && depth > 0; j++ {
				sc := sqlStr[j]
				if subInSingle {
					if sc == '\\' && j+1 < len(sqlStr) {
						j++
					} else if sc == '\'' {
						if j+1 < len(sqlStr) && sqlStr[j+1] == '\'' {
							j++
						} else {
							subInSingle = false
						}
					}
					continue
				}
				if subInDouble {
					if sc == '\\' && j+1 < len(sqlStr) {
						j++
					} else if sc == '"' {
						subInDouble = false
					}
					continue
				}
				if subInBacktick {
					if sc == '`' {
						subInBacktick = false
					}
					continue
				}
				switch sc {
				case '\'':
					subInSingle = true
				case '"':
					subInDouble = true
				case '`':
					hasNonConst = true
					subInBacktick = true
				case '(':
					hasNonConst = true
				case '[':
					depth++
				case ']':
					depth--
				}
			}
			if depth == 0 && hasNonConst {
				return true
			}
		}
	}
	return false
}

func hasIfNullCaseArrayTypeMismatchR92Mem(sqlStr string) bool {
	upper := asciiUpperSQLR89(sqlStr)
	if !strings.Contains(upper, "IFNULL(") || !strings.Contains(upper, "CAST([] AS ARRAY<") {
		return false
	}
	pos := 0
	for {
		idx := strings.Index(upper[pos:], "IFNULL(CASE ")
		if idx < 0 {
			break
		}
		start := pos + idx + len("IFNULL(")
		endIdx := strings.Index(upper[start:], ", CAST([] AS ARRAY<")
		if endIdx < 0 {
			pos = start
			continue
		}
		caseExpr := upper[start : start+endIdx]
		rest := upper[start+endIdx+len(", CAST([] AS ARRAY<"):]
		closeIdx := strings.IndexByte(rest, '>')
		if closeIdx > 0 {
			fbType := strings.TrimSpace(rest[:closeIdx])
			if fbType != "STRING" && fbType != "VARCHAR" && strings.Contains(caseExpr, "THEN TRY_CAST(") && strings.Contains(caseExpr, "AS ARRAY<STRING>)") {
				return true
			}
		}
		pos = start + endIdx
	}
	return false
}

func hasMultiExprOrderByWithDorisScoreR91Mem(sqlStr string) bool {
	if !reNereidsScoreCallR65.MatchString(sqlStr) {
		return false
	}
	upper := asciiUpperSQLR89(sqlStr)
	inSingle, inDouble, inBacktick := false, false, false
	depth := 0
	orderByStart := -1
	for i := 0; i < len(upper); i++ {
		c := upper[i]
		if inSingle {
			if c == '\\' && i+1 < len(upper) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(upper) && upper[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(upper) {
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
		default:
			if depth == 0 && strings.HasPrefix(upper[i:], "ORDER BY") &&
				(i == 0 || !isIdentByteR63Mem(upper[i-1])) &&
				(i+8 >= len(upper) || !isIdentByteR63Mem(upper[i+8])) {
				orderByStart = i + 8
			}
		}
	}
	if orderByStart < 0 {
		return false
	}
	clause := upper[orderByStart:]
	inSingle, inDouble, inBacktick = false, false, false
	depth = 0
	for i := 0; i < len(clause); i++ {
		c := clause[i]
		if inSingle {
			if c == '\\' && i+1 < len(clause) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(clause) && clause[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(clause) {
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
		case ',':
			if depth == 0 {
				return true
			}
		default:
			if depth == 0 && strings.HasPrefix(clause[i:], "LIMIT") &&
				(i == 0 || !isIdentByteR63Mem(clause[i-1])) &&
				(i+5 >= len(clause) || !isIdentByteR63Mem(clause[i+5])) {
				return false
			}
		}
	}
	return false
}

func containsSQLArrowOutsideLiteralsR66Mem(s string) bool {
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(s)-1; i++ {
		c := s[i]
		if inSingle {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(s) {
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
				if i+1 < len(s) && s[i+1] == '`' {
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
		case '-':
			if s[i+1] == '>' {
				return true
			}
		}
	}
	return false
}

func hasNestedLambdaExprR66Mem(sqlStr string) bool {
	if !strings.Contains(sqlStr, "->") {
		return false
	}
	upper := asciiUpperSQLR89(sqlStr)
	for _, kw := range []string{"ARRAY_EXISTS(", "ARRAY_MAP(", "ARRAY_FILTER(", "ARRAY_SORT(", "ARRAY_FIRST(", "ARRAY_LAST("} {
		searchFrom := 0
		for {
			idx := strings.Index(upper[searchFrom:], kw)
			if idx < 0 {
				break
			}
			absIdx := searchFrom + idx
			searchFrom = absIdx + len(kw)
			if absIdx > 0 && isIdentByteR63Mem(upper[absIdx-1]) {
				continue
			}
			if isOffsetInsideQuotesOrBackticksR63Mem(sqlStr, absIdx) {
				continue
			}
			openParen := absIdx + len(kw) - 1
			closeParen := memFindMatchingParen(sqlStr, openParen)
			if closeParen <= openParen {
				continue
			}
			callBody := sqlStr[openParen+1 : closeParen]
			parts := splitTopLevelArgs(callBody)
			if len(parts) == 0 {
				continue
			}
			lambdaArg := parts[0]
			if arrowIdx := findTopLevelLambdaArrowR64(lambdaArg); arrowIdx > 0 {
				lambdaBody := lambdaArg[arrowIdx+2:]
				if containsSQLArrowOutsideLiteralsR66Mem(lambdaBody) {
					return true
				}
			}
		}
	}
	return false
}

var (
	reLateralViewAfterJoinR66 = regexp.MustCompile(`(?is)\bJOIN\b.*\bLATERAL\s+VIEW\b`)
	reUnionAllSplitR66        = regexp.MustCompile(`(?i)\bUNION\s+ALL\b`)
)

func hasLateralViewAfterJoinR66Mem(sqlStr string) bool {
	if !strings.Contains(strings.ToUpper(sqlStr), "LATERAL VIEW") {
		return false
	}
	cleaned := blankQuotedAndBacktickedR65Mem(sqlStr, false)
	// Strip parenthesized subqueries iteratively from inside out so we only check JOIN ... LATERAL VIEW
	// within the same SELECT FROM scope.
	var checkScope func(seg string) bool
	checkScope = func(seg string) bool {
		var topLevel strings.Builder
		depth := 0
		subStart := -1
		for i := 0; i < len(seg); i++ {
			ch := seg[i]
			if ch == '(' {
				if depth == 0 {
					subStart = i + 1
					topLevel.WriteByte(' ')
				}
				depth++
				continue
			}
			if ch == ')' {
				if depth > 0 {
					depth--
					if depth == 0 && subStart >= 0 {
						if checkScope(seg[subStart:i]) {
							return true
						}
						subStart = -1
					}
				}
				continue
			}
			if depth == 0 {
				topLevel.WriteByte(ch)
			}
		}
		topStr := topLevel.String()
		for _, unionPart := range reUnionAllSplitR66.Split(topStr, -1) {
			if reLateralViewAfterJoinR66.MatchString(unionPart) {
				return true
			}
		}
		return false
	}
	return checkScope(cleaned)
}

func blankQuotedAndBacktickedR65Mem(s string, keepBackticks bool) string {
	var b strings.Builder
	b.Grow(len(s))
	inS, inD, inB := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inS {
			b.WriteByte(' ')
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(' ')
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte(' ')
					i++
					continue
				}
				inS = false
			}
			continue
		}
		if inD {
			b.WriteByte(' ')
			if c == '\\' && i+1 < len(s) {
				b.WriteByte(' ')
				i++
				continue
			}
			if c == '"' {
				inD = false
			}
			continue
		}
		if inB {
			if keepBackticks {
				b.WriteByte(c)
			} else {
				b.WriteByte(' ')
			}
			if c == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
					if keepBackticks {
						b.WriteByte('`')
					} else {
						b.WriteByte(' ')
					}
					i++
					continue
				}
				inB = false
			}
			continue
		}
		switch c {
		case '\'':
			inS = true
			b.WriteByte(' ')
		case '"':
			inD = true
			b.WriteByte(' ')
		case '`':
			inB = true
			if keepBackticks {
				b.WriteByte(c)
			} else {
				b.WriteByte(' ')
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func findSelectStartBackwardR65Mem(masked string, fromPos int) int {
	depth := 0
	for i := fromPos - 1; i >= 0; i-- {
		switch masked[i] {
		case ')':
			depth++
		case '(':
			if depth == 0 {
				return i + 1
			}
			depth--
		default:
			if depth == 0 && i+6 <= fromPos && strings.EqualFold(masked[i:i+6], "SELECT") {
				prevOK := i == 0 || !isIdentByteR63Mem(masked[i-1])
				nextOK := i+6 == fromPos || !isIdentByteR63Mem(masked[i+6])
				if prevOK && nextOK {
					return i
				}
			}
		}
	}
	return 0
}

func extractFromBaseMatchedSegmentsR65Mem(sqlStr string) []string {
	maskedNoStrings := blankQuotedAndBacktickedR65Mem(sqlStr, true)
	locs := reNereidsFromBaseMatchedR65.FindAllStringIndex(maskedNoStrings, -1)
	if len(locs) == 0 {
		return nil
	}
	maskedAll := blankQuotedAndBacktickedR65Mem(sqlStr, false)
	segs := make([]string, 0, len(locs))
	for _, loc := range locs {
		startIdx := findSelectStartBackwardR65Mem(maskedAll, loc[0])
		depth := 0
		endIdx := len(maskedAll)
		for i := loc[1]; i < len(maskedAll); i++ {
			switch maskedAll[i] {
			case '(':
				depth++
			case ')':
				if depth == 0 {
					endIdx = i
					goto doneSeg
				}
				depth--
			}
		}
	doneSeg:
		segs = append(segs, maskedAll[startIdx:loc[0]]+" "+maskedAll[loc[1]:endIdx])
	}
	return segs
}

func hasMatchInCastCoalesceR65Mem(sqlStr string) bool {
	if !reNereidsMatchFuncR65.MatchString(sqlStr) {
		return false
	}
	masked := blankQuotedAndBacktickedR65Mem(sqlStr, false)
	searchFrom := 0
	for searchFrom < len(masked) {
		loc := reNereidsCastCoalesceR65.FindStringIndex(masked[searchFrom:])
		if loc == nil {
			return false
		}
		castStart := searchFrom + loc[0]
		openIdx := strings.IndexByte(masked[castStart:], '(')
		if openIdx < 0 {
			return false
		}
		closeIdx := memFindMatchingParen(sqlStr, castStart+openIdx)
		if closeIdx < 0 {
			searchFrom = castStart + openIdx + 1
			continue
		}
		if reNereidsMatchFuncR65.MatchString(masked[castStart : closeIdx+1]) {
			return true
		}
		searchFrom = castStart + openIdx + 1
	}
	return false
}

func hasMatchInSelectProjectionR65Mem(sqlStr string) bool {
	if !reNereidsMatchFuncR65.MatchString(sqlStr) {
		return false
	}
	masked := blankQuotedAndBacktickedR65Mem(sqlStr, false)
	inProjByDepth := make(map[int]bool)
	depth := 0
	for i := 0; i < len(masked); {
		c := masked[i]
		switch c {
		case '(':
			depth++
			i++
		case ')':
			delete(inProjByDepth, depth)
			if depth > 0 {
				depth--
			}
			i++
		default:
			if isIdentByteR63Mem(c) {
				j := i + 1
				for j < len(masked) && isIdentByteR63Mem(masked[j]) {
					j++
				}
				tok := masked[i:j]
				switch {
				case strings.EqualFold(tok, "SELECT"):
					inProjByDepth[depth] = true
				case strings.EqualFold(tok, "FROM"):
					inProjByDepth[depth] = false
				case strings.EqualFold(tok, "WHERE") || strings.EqualFold(tok, "GROUP") || strings.EqualFold(tok, "HAVING") || strings.EqualFold(tok, "UNION"):
					inProjByDepth[depth] = false
				case reNereidsMatchFuncR65.MatchString(tok):
					if inProjByDepth[depth] {
						return true
					}
				}
				i = j
			} else {
				i++
			}
		}
	}
	return false
}

func hasUnparenthesizedOrderByInUnionAllR65Mem(sqlStr string) bool {
	if !strings.Contains(strings.ToUpper(sqlStr), "UNION ALL") {
		return false
	}
	masked := blankQuotedAndBacktickedR65Mem(sqlStr, false)
	body := skipLeadingWithCTEsForUnionR65Mem(masked)
	branches := splitTopLevelUnionAllR65Mem(body)
	if len(branches) <= 1 {
		return false
	}
	for idx, br := range branches {
		trimmed := strings.TrimSpace(br)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "(") {
			closeIdx := memFindMatchingParen(trimmed, 0)
			if closeIdx == len(trimmed)-1 {
				continue
			}
			// Allow a trailing union-wide `ORDER BY` only after a closing `)` on the final branch.
			if idx == len(branches)-1 && closeIdx > 0 {
				afterClose := strings.TrimSpace(trimmed[closeIdx+1:])
				if strings.HasPrefix(strings.ToUpper(afterClose), "ORDER ") {
					continue
				}
			}
			if closeIdx > 0 && hasTopLevelOrderByR65Mem(trimmed[closeIdx+1:]) {
				return true
			}
			continue
		}
		if hasTopLevelOrderByR65Mem(trimmed) {
			return true
		}
	}
	return false
}

func skipLeadingWithCTEsForUnionR65Mem(masked string) string {
	trimmed := strings.TrimSpace(masked)
	if len(trimmed) < 5 || !strings.EqualFold(trimmed[:4], "WITH") || isIdentByteR63Mem(trimmed[4]) {
		return trimmed
	}
	depth := 0
	sawParen := false
	for i := 4; i < len(trimmed); i++ {
		switch trimmed[i] {
		case '(':
			depth++
			sawParen = true
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if sawParen && depth == 0 {
				rest := strings.TrimSpace(trimmed[i:])
				if strings.HasPrefix(rest, ",") {
					continue
				}
				if strings.HasPrefix(rest, "(") || (len(rest) >= 6 && strings.EqualFold(rest[:6], "SELECT") && (len(rest) == 6 || !isIdentByteR63Mem(rest[6]))) {
					return rest
				}
			}
		}
	}
	return trimmed
}

func splitTopLevelUnionAllR65Mem(masked string) []string {
	var branches []string
	depth := 0
	start := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && i+len("UNION ALL") <= len(masked) && strings.EqualFold(masked[i:i+len("UNION ALL")], "UNION ALL") {
				prevOK := i == 0 || !isIdentByteR63Mem(masked[i-1])
				nextPos := i + len("UNION ALL")
				nextOK := nextPos == len(masked) || !isIdentByteR63Mem(masked[nextPos])
				if prevOK && nextOK {
					branches = append(branches, masked[start:i])
					start = nextPos
					i = nextPos - 1
				}
			}
		}
	}
	if start < len(masked) {
		branches = append(branches, masked[start:])
	}
	return branches
}

func hasTopLevelOrderByR65Mem(masked string) bool {
	var top strings.Builder
	top.Grow(len(masked))
	depth := 0
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				top.WriteByte(masked[i])
			}
		}
	}
	return reNereidsOrderByR65.MatchString(top.String())
}

func validateStrictCastValueR65Mem(val any, targetType string) error {
	if val == nil {
		return nil
	}
	switch targetType {
	case "DOUBLE", "FLOAT":
		if _, ok := toFloat(val); !ok {
			return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Can not parse value %v as %s in strict cast mode", val, targetType)
		}
	case "LARGEINT":
		if memCoerceSQLLargeInt(val) == nil {
			return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Can not parse value %v as LARGEINT in strict cast mode", val)
		}
	case "BIGINT", "INT":
		switch tv := val.(type) {
		case int, int32, int64:
			return nil
		case uint64:
			if targetType == "BIGINT" && tv > math.MaxInt64 {
				return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Out of range value %v for %s in strict cast mode", val, targetType)
			}
			return nil
		case float64:
			if math.IsNaN(tv) || math.IsInf(tv, 0) {
				return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Invalid float value %v for %s in strict cast mode", val, targetType)
			}
		case json.Number:
			if _, err := tv.Int64(); err != nil {
				return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Can not parse value %q as %s in strict cast mode", tv.String(), targetType)
			}
		case string:
			trimmed := strings.TrimSpace(tv)
			if trimmed == "" {
				return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Can not parse empty string as %s in strict cast mode", targetType)
			}
			bitSize := 64
			if targetType == "INT" {
				bitSize = 32
			}
			if _, err := strconv.ParseInt(trimmed, 10, bitSize); err != nil {
				return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Can not parse value %q as %s in strict cast mode", trimmed, targetType)
			}
		default:
			return fmt.Errorf("errCode = 2, detailMessage = [DATA_QUALITY_ERROR] Unsupported value %T for CAST AS %s in strict cast mode", val, targetType)
		}
	}
	return nil
}

type strictCastSiteR65Mem struct {
	absStart   int
	inner      string
	targetType string
}

func extractStrictNumericCastSitesR65Mem(sqlStr string) []strictCastSiteR65Mem {
	upper := strings.ToUpper(sqlStr)
	if !strings.Contains(upper, "CAST(") {
		return nil
	}
	var sites []strictCastSiteR65Mem
	inSingle, inDouble, inBacktick := false, false, false
	n := len(sqlStr)
	for i := 0; i < n; i++ {
		c := sqlStr[i]
		if inSingle {
			if c == '\\' && i+1 < n {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < n && sqlStr[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < n {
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
			continue
		case '"':
			inDouble = true
			continue
		case '`':
			inBacktick = true
			continue
		}
		if c != 'C' && c != 'c' {
			continue
		}
		if i+5 > n || upper[i:i+5] != "CAST(" {
			continue
		}
		if i > 0 && isIdentByteR63Mem(upper[i-1]) {
			continue
		}
		closeParen := memFindMatchingParen(sqlStr, i+len("CAST"))
		if closeParen < 0 {
			continue
		}
		body := sqlStr[i+len("CAST(") : closeParen]
		asIdx := findTopLevelLastAsR63Mem(body)
		if asIdx <= 0 {
			continue
		}
		inner := strings.TrimSpace(body[:asIdx])
		targetType := strings.ToUpper(strings.TrimSpace(body[asIdx+4:]))
		switch targetType {
		case "DOUBLE", "FLOAT", "LARGEINT", "BIGINT", "INT":
		default:
			continue
		}
		innerUpper := strings.ToUpper(inner)
		if strings.HasPrefix(innerUpper, "`_DOC`") || strings.HasPrefix(innerUpper, "_DOC") ||
			strings.HasPrefix(innerUpper, "`BASE_MATCHED`.`_DOC`") {
			continue
		}
		if targetType == "INT" && strings.HasPrefix(innerUpper, "COALESCE(") &&
			(strings.HasSuffix(innerUpper, ", FALSE)") || strings.HasSuffix(innerUpper, ", TRUE)")) {
			continue
		}
		sites = append(sites, strictCastSiteR65Mem{
			absStart:   i,
			inner:      inner,
			targetType: targetType,
		})
	}
	return sites
}

func checkStaticStrictCastLiteralsR65Mem(sqlStr string) error {
	for _, site := range extractStrictNumericCastSitesR65Mem(sqlStr) {
		if strings.HasPrefix(site.inner, "'") && strings.HasSuffix(site.inner, "'") && len(site.inner) >= 2 {
			if err := validateStrictCastValueR65Mem(unquoteSQLLiteral(site.inner), site.targetType); err != nil {
				return err
			}
		}
	}
	return nil
}

func isStrictCastRowExprCandidateR65Mem(inner string) bool {
	u := strings.ToUpper(strings.TrimSpace(inner))
	if strings.Contains(u, "JSON_EXTRACT_STRING(") || strings.Contains(u, "SPLIT_PART(") || strings.Contains(u, "REGEXP_EXTRACT(") {
		return true
	}
	if strings.HasPrefix(inner, "`") && strings.HasSuffix(inner, "`") && strings.Count(inner, "`") == 2 {
		col := inner[1 : len(inner)-1]
		return col != "_id" && col != "_version" && col != "_score" && col != "_total_hits" && col != "_doc" && col != "_source"
	}
	return false
}

// dorisRE2ReplToGoR91 translates Doris RE2 replacement backreferences (\1..\9)
// into Go regexp replacement syntax ($1..$9), escaping literal '$' as '$$'.
func dorisRE2ReplToGoR91(repl string) string {
	var b strings.Builder
	b.Grow(len(repl) + 4)
	for i := 0; i < len(repl); i++ {
		c := repl[i]
		if c == '$' {
			b.WriteString("$$")
			continue
		}
		if c == '\\' && i+1 < len(repl) {
			next := repl[i+1]
			if next >= '0' && next <= '9' {
				b.WriteByte('$')
				b.WriteByte(next)
				i++
				continue
			}
			if next == '\\' {
				b.WriteByte('\\')
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func extractEnclosingArrayMapColForCastR65Mem(sqlStr string, castPos int) (string, string, bool) {
	upperPfx := asciiUpperSQLR89(sqlStr[:castPos])
	bestStart := -1
	bestLen := 0
	for _, kw := range []string{"ARRAY_MAP(", "ARRAY_EXISTS(", "ARRAY_FILTER("} {
		if idx := strings.LastIndex(upperPfx, kw); idx > bestStart && !isOffsetInsideQuotesOrBackticksR63Mem(sqlStr, idx) {
			bestStart = idx
			bestLen = len(kw)
		}
	}
	if bestStart < 0 {
		return "", "", false
	}
	closeAM := memFindMatchingParen(sqlStr, bestStart+bestLen-1)
	if closeAM <= castPos {
		return "", "", false
	}
	amBody := sqlStr[bestStart+bestLen : closeAM]
	parts := splitTopLevelArgs(amBody)
	if len(parts) != 2 {
		return "", "", false
	}
	paramName := "_x"
	if arrow := strings.Index(parts[0], "->"); arrow > 0 {
		if p := strings.TrimSpace(parts[0][:arrow]); p != "" {
			paramName = p
		}
	}
	return strings.TrimSpace(parts[1]), paramName, true
}

func innerRefsSyntheticExplodeAliasR85(inner string) bool {
	for _, alias := range []string{"`_off`", "`_elem`", "`_nel`", "`_helem`"} {
		if strings.Contains(inner, alias) {
			return true
		}
	}
	return false
}

// checkStrictCastRowsR65Mem enforces Doris 4.1.3 strict cast semantics (`enable_strict_cast=true`)
// on row-level `CAST(... AS DOUBLE|FLOAT|LARGEINT|BIGINT|INT)` expressions when executing against MemoryBackend.
func checkStrictCastRowsR65Mem(tbl map[string]map[string]any, sqlStr string) error {
	if len(tbl) == 0 {
		return nil
	}
	sites := extractStrictNumericCastSitesR65Mem(sqlStr)
	if len(sites) == 0 {
		return nil
	}
	var rowSites []strictCastSiteR65Mem
	seenRowSites := make(map[string]struct{}, len(sites))
	for _, site := range sites {
		if arrExpr, paramName, okAM := extractEnclosingArrayMapColForCastR65Mem(sqlStr, site.absStart); okAM {
			innerTrim := strings.Trim(strings.TrimSpace(site.inner), "`")
			if innerTrim == strings.Trim(paramName, "`") || innerTrim == "_x" || innerTrim == "_el" {
				for _, row := range tbl {
					if isTombstoneRow(row) {
						continue
					}
					arrVal := resolveColumnValue(row, arrExpr)
					if arrVal == nil {
						continue
					}
					for _, elem := range asSliceOrSingle(arrVal) {
						if err := validateStrictCastValueR65Mem(elem, site.targetType); err != nil {
							return err
						}
					}
				}
				continue
			}
		}
		if !isStrictCastRowExprCandidateR65Mem(site.inner) {
			continue
		}
		if innerRefsSyntheticExplodeAliasR85(site.inner) {
			continue
		}
		dedupKey := site.targetType + "\x00" + site.inner
		if _, dup := seenRowSites[dedupKey]; dup {
			continue
		}
		seenRowSites[dedupKey] = struct{}{}
		rowSites = append(rowSites, site)
	}
	if len(rowSites) == 0 {
		return nil
	}
	for _, row := range tbl {
		if isTombstoneRow(row) {
			continue
		}
		rowMemo := newMemExprEvalMemoR85()
		for _, site := range rowSites {
			val := resolveColumnValueMemoR85(row, site.inner, 0, rowMemo)
			if err := validateStrictCastValueR65Mem(val, site.targetType); err != nil {
				return err
			}
		}
	}
	return nil
}

func countTopLevelSQLCallArgsR64Mem(s string, openParenIdx int) int {
	if openParenIdx < 0 || openParenIdx >= len(s) || s[openParenIdx] != '(' {
		return -1
	}
	depth := 1
	topCommas := 0
	hasContent := false
	inSingle, inDouble, inBacktick := false, false, false
	for i := openParenIdx + 1; i < len(s); i++ {
		c := s[i]
		if inSingle {
			hasContent = true
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			hasContent = true
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			hasContent = true
			if c == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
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
			hasContent = true
		case '"':
			inDouble = true
			hasContent = true
		case '`':
			inBacktick = true
			hasContent = true
		case '(':
			depth++
			hasContent = true
		case ')':
			depth--
			if depth == 0 {
				if !hasContent {
					return 0
				}
				return topCommas + 1
			}
		case ',':
			if depth == 1 {
				topCommas++
			}
			hasContent = true
		default:
			if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
				hasContent = true
			}
		}
	}
	return -1
}

func isIdentByteR63Mem(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func isOffsetInsideQuotesOrBackticksR63Mem(s string, target int) bool {
	inSingle := false
	inBacktick := false
	for i := 0; i < target && i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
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
		case '`':
			inBacktick = true
		}
	}
	return inSingle || inBacktick
}

// evalBitwiseAndStrictR63Mem evaluates `a & b [& c ...]` in `MemoryBackend`, rejecting raw
// `string` (`VARCHAR`) operands unless explicitly cast to an integer type (`C-07`).
func evalBitwiseAndStrictR63Mem(row map[string]any, parts []string) (float64, bool) {
	var acc int64
	for i, rawPart := range parts {
		p := trimOuterParens(strings.TrimSpace(rawPart))
		val, ok := evalStrictBitwiseOperandInt64R63Mem(row, p)
		if !ok {
			return math.NaN(), false
		}
		if i == 0 {
			acc = val
		} else {
			acc &= val
		}
	}
	return float64(acc), true
}

func evalStrictBitwiseOperandInt64R63Mem(row map[string]any, p string) (int64, bool) {
	p = trimOuterParens(strings.TrimSpace(p))
	if p == "" {
		return 0, false
	}
	if strings.HasPrefix(p, "'") && strings.HasSuffix(p, "'") {
		// Raw string literal in bitwise `&` is a Nereids type error!
		return 0, false
	}
	if iv, err := strconv.ParseInt(p, 10, 64); err == nil {
		return iv, true
	}
	if u, err := strconv.ParseUint(p, 10, 64); err == nil && u <= math.MaxInt64 {
		return int64(u), true
	}
	// Resolve as column/function expression first so `CONV(...)` returns `string` and gets rejected!
	v := resolveColumnValue(row, p)
	if v != nil {
		switch tv := v.(type) {
		case string:
			// Doris 4.1.3 Nereids rejects `VARCHAR & BIGINT` unless explicitly CAST!
			return 0, false
		case int:
			return int64(tv), true
		case int32:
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
			return int64(math.Trunc(tv)), true
		case json.Number:
			if iv, err := tv.Int64(); err == nil {
				return iv, true
			}
			return 0, false
		}
	}
	if isArithmeticSQLExpr(p) && !strings.HasPrefix(strings.ToUpper(p), "CONV(") {
		fv := evalNumericExpr(row, p)
		if math.IsNaN(fv) || math.IsInf(fv, 0) {
			return 0, false
		}
		return int64(math.Trunc(fv)), true
	}
	return 0, false
}

// parseDorisJSONPathSegmentsR63Mem parses a Doris JSONPath (`$."a"."b"`, `$."a\"b\\c"`, `$.a.b`)
// into unescaped path segments (`C-13`).
func parseDorisJSONPathSegmentsR63Mem(rawPath string) []string {
	s := strings.TrimSpace(rawPath)
	if !strings.HasPrefix(s, "$") {
		if s == "" {
			return nil
		}
		return strings.Split(s, ".")
	}
	s = s[1:]
	if s == "" {
		return nil
	}
	var segs []string
	i := 0
	for i < len(s) {
		if s[i] == '.' {
			i++
			if i >= len(s) {
				break
			}
		}
		if s[i] == '"' {
			i++
			var sb strings.Builder
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					sb.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				sb.WriteByte(s[i])
				i++
			}
			segs = append(segs, sb.String())
		} else {
			start := i
			for i < len(s) && s[i] != '.' {
				i++
			}
			segs = append(segs, s[start:i])
		}
	}
	return segs
}

// extractJSONTypedValueFromStrR63Mem extracts the raw JSON-typed Go value (`[]any`, `map[string]any`,
// `string`, `json.Number`, `bool`, or `nil`) at `segs` WITHOUT flattening parent arrays, matching
// Doris 4.1.3 `json_extract(doc, path)` + `JSON_TYPE(...)` (`C-08`, `C-13`).
func extractJSONTypedValueFromStrR63Mem(rawJSON string, segs []string) (any, bool) {
	if strings.TrimSpace(rawJSON) == "" {
		return nil, false
	}
	dec := json.NewDecoder(strings.NewReader(rawJSON))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false
	}
	curr := root
	for _, seg := range segs {
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		curr = next
	}
	return curr, true
}

// dorisJSONTypeNameR63Mem returns Apache Doris 4.1.3 `JSON_TYPE(doc, path)` lowercase string
// (`'array'`, `'object'`, `'string'`, `'int'`, `'double'`, `'bool'`, `'null'`), or `nil` when SQL input is `NULL`.
func dorisJSONTypeNameR63Mem(v any, exists bool) any {
	if !exists {
		return nil
	}
	if v == nil {
		return "null"
	}
	switch tv := v.(type) {
	case []any, []string, []float64:
		return "array"
	case map[string]any:
		return "object"
	case bool:
		return "bool"
	case int, int32, int64, uint64:
		return "int"
	case float64:
		return "double"
	case json.Number:
		raw := tv.String()
		if strings.ContainsAny(raw, ".eE") {
			return "double"
		}
		return "int"
	case string:
		return "string"
	default:
		return "string"
	}
}

func evalColumnFuncR63MemMemoR85(row map[string]any, colExpr string, depth int, memo *memExprEvalMemoR85) (any, bool) {
	if depth > maxMemExprDepthR85 {
		return nil, false
	}
	if len(colExpr) > 65536 {
		return nil, false
	}
	upper := asciiUpperSQLR89(colExpr)

	// 1. `TRY_CAST(expr AS TYPE)` & `CAST(expr AS DATETIMEV2(p))`
	if strings.HasPrefix(upper, "TRY_CAST(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("TRY_CAST")) {
		innerAll := colExpr[len("TRY_CAST(") : len(colExpr)-1]
		return evalTryCastBodyR63MemMemoR85(row, innerAll, depth+1, memo), true
	}
	if strings.HasPrefix(upper, "CAST(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("CAST")) {
		innerAll := colExpr[len("CAST(") : len(colExpr)-1]
		asIdx := findTopLevelLastAsR63Mem(innerAll)
		if asIdx > 0 {
			targetType := strings.ToUpper(strings.TrimSpace(innerAll[asIdx+4:]))
			if strings.HasPrefix(targetType, "DATETIMEV2") || targetType == "DATETIME" {
				return evalCastDateTimeV2R63MemMemoR85(row, strings.TrimSpace(innerAll[:asIdx]), targetType, depth+1, memo), true
			}
		}
	}

	// 2. `JSON_TYPE(doc, path)` (strict 2-arg Doris 4.1.3 signature; 1-arg returns nil)
	if strings.HasPrefix(upper, "JSON_TYPE(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("JSON_TYPE")) {
		args := splitTopLevelArgs(colExpr[len("JSON_TYPE(") : len(colExpr)-1])
		if len(args) != 2 {
			return nil, true
		}
		return evalDorisJSONTypeTwoArgR63Mem(row, args[0], args[1]), true
	}

	// 2b. `JSON_LENGTH(doc[, path])`
	if strings.HasPrefix(upper, "JSON_LENGTH(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("JSON_LENGTH")) {
		args := splitTopLevelArgs(colExpr[len("JSON_LENGTH(") : len(colExpr)-1])
		switch len(args) {
		case 1:
			return evalDorisJSONLengthR66Mem(row, args[0], ""), true
		case 2:
			return evalDorisJSONLengthR66Mem(row, args[0], args[1]), true
		default:
			return nil, true
		}
	}

	// 3. `MICROSECOND(dt)`
	if strings.HasPrefix(upper, "MICROSECOND(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("MICROSECOND")) {
		arg := strings.TrimSpace(colExpr[len("MICROSECOND(") : len(colExpr)-1])
		dtVal := resolveColumnValueMemoR85(row, arg, depth+1, memo)
		if dtVal == nil {
			return nil, true
		}
		_, _, _, _, _, _, ns, ok := memParseDateTimeWallClock(dtVal)
		if !ok {
			return nil, true
		}
		return int64(ns / 1000), true
	}

	// 4. `TRANSLATE(src, fromChars, toChars)`
	if strings.HasPrefix(upper, "TRANSLATE(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("TRANSLATE")) {
		args := splitTopLevelArgs(colExpr[len("TRANSLATE(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if sv == nil {
				return nil, true
			}
			fromRunes := []rune(unquoteSQLLiteral(strings.TrimSpace(args[1])))
			toRunes := []rune(unquoteSQLLiteral(strings.TrimSpace(args[2])))
			srcStr := fmt.Sprintf("%v", sv)
			var sb strings.Builder
			sb.Grow(len(srcStr))
			for _, r := range srcStr {
				mapped := false
				replaced := rune(0)
				for idx, fr := range fromRunes {
					if fr == r {
						mapped = true
						if idx < len(toRunes) {
							replaced = toRunes[idx]
						}
						break
					}
				}
				if !mapped {
					sb.WriteRune(r)
				} else if replaced != 0 {
					sb.WriteRune(replaced)
				}
			}
			return sb.String(), true
		}
		return nil, true
	}

	// 5. `REGEXP_EXTRACT(str, pat, idx)`
	if strings.HasPrefix(upper, "REGEXP_EXTRACT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("REGEXP_EXTRACT")) {
		args := splitTopLevelArgs(colExpr[len("REGEXP_EXTRACT(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if sv == nil {
				return nil, true
			}
			pat := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			grpIdx := int(evalNumericExpr(row, strings.TrimSpace(args[2])))
			re, err := painless.CompileBoundedRawRegex(pat)
			if err != nil {
				return "", true
			}
			sub := re.FindStringSubmatch(fmt.Sprintf("%v", sv))
			if grpIdx >= 0 && grpIdx < len(sub) {
				return sub[grpIdx], true
			}
			return "", true
		}
		return nil, true
	}

	// 7. `REGEXP_REPLACE(str, pat, repl)`
	if strings.HasPrefix(upper, "REGEXP_REPLACE(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("REGEXP_REPLACE")) {
		args := splitTopLevelArgs(colExpr[len("REGEXP_REPLACE(") : len(colExpr)-1])
		if len(args) == 3 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if sv == nil {
				return nil, true
			}
			pat := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			repl := unquoteSQLLiteral(strings.TrimSpace(args[2]))
			re, err := painless.CompileBoundedRawRegex(pat)
			if err != nil {
				return fmt.Sprintf("%v", sv), true
			}
			goRepl := dorisRE2ReplToGoR91(repl)
			return re.ReplaceAllString(fmt.Sprintf("%v", sv), goRepl), true
		}
		return nil, true
	}

	// 8. `ARRAY_JOIN(arrExpr, sepLit)`
	if strings.HasPrefix(upper, "ARRAY_JOIN(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_JOIN")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_JOIN(") : len(colExpr)-1])
		if len(args) >= 2 {
			av := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if av == nil {
				return nil, true
			}
			sep := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			return strings.Join(toStringSlice(av), sep), true
		}
		return nil, true
	}

	// 8b. `SPLIT_BY_STRING(strExpr, sepLit)`
	if strings.HasPrefix(upper, "SPLIT_BY_STRING(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("SPLIT_BY_STRING")) {
		args := splitTopLevelArgs(colExpr[len("SPLIT_BY_STRING(") : len(colExpr)-1])
		if len(args) >= 2 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if sv == nil {
				return nil, true
			}
			sep := unquoteSQLLiteral(strings.TrimSpace(args[1]))
			return strings.Split(fmt.Sprintf("%v", sv), sep), true
		}
		return nil, true
	}

	// 9. `OCTET_LENGTH(strExpr)` (byte length for `_size` metadata mapper)
	if strings.HasPrefix(upper, "OCTET_LENGTH(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("OCTET_LENGTH")) {
		arg := strings.TrimSpace(colExpr[len("OCTET_LENGTH(") : len(colExpr)-1])
		sv := resolveColumnValue(row, arg)
		if sv == nil {
			return nil, true
		}
		return int64(len(fmt.Sprintf("%v", sv))), true
	}

	// 10. `TRUNCATE(numExpr, scaleExpr)` (used by `scaled_float` sort `numeric_type: "long"`)
	if strings.HasPrefix(upper, "TRUNCATE(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("TRUNCATE")) {
		args := splitTopLevelArgs(colExpr[len("TRUNCATE(") : len(colExpr)-1])
		if len(args) == 2 {
			nv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			if nv == nil && isArithmeticSQLExpr(strings.TrimSpace(args[0])) {
				if !hasUnwrappedNullColumnRef(row, strings.TrimSpace(args[0])) {
					nv = evalNumericExpr(row, strings.TrimSpace(args[0]))
				}
			}
			if nv == nil {
				return nil, true
			}
			fv, ok := toFloat(nv)
			if !ok || math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, true
			}
			scale := int(evalNumericExpr(row, strings.TrimSpace(args[1])))
			if scale == 0 {
				return math.Trunc(fv), true
			}
			pow := math.Pow(10, float64(scale))
			return math.Trunc(fv*pow) / pow, true
		}
		return nil, true
	}

	// 11. `IFNULL(expr, fallback)`
	if strings.HasPrefix(upper, "IFNULL(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("IFNULL")) {
		args := splitTopLevelArgs(colExpr[len("IFNULL(") : len(colExpr)-1])
		if len(args) == 2 {
			if v := resolveColumnValue(row, strings.TrimSpace(args[0])); v != nil {
				return v, true
			}
			return resolveColumnValue(row, strings.TrimSpace(args[1])), true
		}
		return nil, true
	}

	// 12. `ARRAY_REMOVE(arrExpr, targetExpr)`
	if strings.HasPrefix(upper, "ARRAY_REMOVE(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_REMOVE")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_REMOVE(") : len(colExpr)-1])
		if len(args) == 2 {
			arrVal := resolveColumnValue(row, strings.TrimSpace(args[0]))
			targetArg := strings.TrimSpace(args[1])
			if arrVal == nil || strings.EqualFold(targetArg, "NULL") {
				return nil, true
			}
			targetVal := resolveColumnValue(row, targetArg)
			if targetVal == nil {
				return nil, true
			}
			targetStr := fmt.Sprintf("%v", targetVal)
			var elems []any
			switch v := arrVal.(type) {
			case []any:
				elems = v
			case []string:
				elems = make([]any, len(v))
				for i, s := range v {
					elems[i] = s
				}
			default:
				elems = asSliceOrSingle(arrVal)
			}
			out := make([]any, 0, len(elems))
			for _, el := range elems {
				if el == nil {
					out = append(out, nil)
					continue
				}
				if fmt.Sprintf("%v", el) != targetStr {
					out = append(out, el)
				}
			}
			return out, true
		}
		return nil, true
	}

	// 13. `ARRAY_INTERSECT(arr1, arr2, ...)`
	if strings.HasPrefix(upper, "ARRAY_INTERSECT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_INTERSECT")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_INTERSECT(") : len(colExpr)-1])
		if len(args) >= 2 {
			sets := make([]map[string]bool, 0, len(args))
			var firstElems []string
			for idx, arg := range args {
				av := resolveColumnValue(row, strings.TrimSpace(arg))
				if av == nil {
					return nil, true
				}
				ss := toStringSlice(av)
				m := make(map[string]bool, len(ss))
				for _, s := range ss {
					m[s] = true
				}
				sets = append(sets, m)
				if idx == 0 {
					firstElems = ss
				}
			}
			seen := make(map[string]bool)
			out := make([]any, 0, len(firstElems))
			for _, el := range firstElems {
				if seen[el] {
					continue
				}
				inAll := true
				for _, m := range sets[1:] {
					if !m[el] {
						inAll = false
						break
					}
				}
				if inAll {
					seen[el] = true
					out = append(out, el)
				}
			}
			return out, true
		}
		return nil, true
	}

	// 14. `ARRAY_UNION(arr1, arr2, ...)`
	if strings.HasPrefix(upper, "ARRAY_UNION(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_UNION")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_UNION(") : len(colExpr)-1])
		if len(args) >= 2 {
			seen := make(map[string]bool)
			out := make([]any, 0)
			for _, arg := range args {
				av := resolveColumnValue(row, strings.TrimSpace(arg))
				if av == nil {
					return nil, true
				}
				for _, el := range toStringSlice(av) {
					if !seen[el] {
						seen[el] = true
						out = append(out, el)
					}
				}
			}
			return out, true
		}
		return nil, true
	}

	// 15. `ARRAY_EXCEPT(arr1, arr2)`
	if strings.HasPrefix(upper, "ARRAY_EXCEPT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_EXCEPT")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_EXCEPT(") : len(colExpr)-1])
		if len(args) == 2 {
			av1 := resolveColumnValue(row, strings.TrimSpace(args[0]))
			av2 := resolveColumnValue(row, strings.TrimSpace(args[1]))
			if av1 == nil || av2 == nil {
				return nil, true
			}
			excl := make(map[string]bool)
			for _, el := range toStringSlice(av2) {
				excl[el] = true
			}
			seen := make(map[string]bool)
			out := make([]any, 0)
			for _, el := range toStringSlice(av1) {
				if !excl[el] && !seen[el] {
					seen[el] = true
					out = append(out, el)
				}
			}
			return out, true
		}
		return nil, true
	}

	// 16. `ARRAY_REPEAT(elemExpr, countExpr)`
	if strings.HasPrefix(upper, "ARRAY_REPEAT(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("ARRAY_REPEAT")) {
		args := splitTopLevelArgs(colExpr[len("ARRAY_REPEAT(") : len(colExpr)-1])
		if len(args) == 2 {
			elemVal := resolveColumnValue(row, strings.TrimSpace(args[0]))
			cnt := int(evalNumericExpr(row, strings.TrimSpace(args[1])))
			if cnt <= 0 {
				return []any{}, true
			}
			if cnt > 100000 {
				cnt = 100000
			}
			out := make([]any, cnt)
			for i := 0; i < cnt; i++ {
				out[i] = elemVal
			}
			return out, true
		}
		return nil, true
	}

	// 17. `INSTR(strExpr, subExpr)` (1-based UTF-8 character index, 0 when not found)
	if strings.HasPrefix(upper, "INSTR(") && strings.HasSuffix(colExpr, ")") && hasMatchingOuterParens(colExpr, len("INSTR")) {
		args := splitTopLevelArgs(colExpr[len("INSTR(") : len(colExpr)-1])
		if len(args) == 2 {
			sv := resolveColumnValue(row, strings.TrimSpace(args[0]))
			subv := resolveColumnValue(row, strings.TrimSpace(args[1]))
			if sv == nil || subv == nil {
				return nil, true
			}
			strS := fmt.Sprintf("%v", sv)
			subS := fmt.Sprintf("%v", subv)
			byteIdx := strings.Index(strS, subS)
			if byteIdx < 0 {
				return int64(0), true
			}
			return int64(utf8.RuneCountInString(strS[:byteIdx]) + 1), true
		}
		return nil, true
	}

	return nil, false
}

func findTopLevelLastAsR63Mem(s string) int {
	depth := 0
	inSingle := false
	inBacktick := false
	lastIdx := -1
	for i := 0; i <= len(s)-4; i++ {
		c := s[i]
		if inSingle {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				inBacktick = false
			}
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c == '`' {
			inBacktick = true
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
		if depth == 0 && strings.EqualFold(s[i:i+4], " AS ") {
			lastIdx = i
		}
	}
	return lastIdx
}

func evalTryCastBodyR63MemMemoR85(row map[string]any, innerAll string, depth int, memo *memExprEvalMemoR85) any {
	if depth > maxMemExprDepthR85 {
		return nil
	}
	asIdx := findTopLevelLastAsR63Mem(innerAll)
	if asIdx <= 0 {
		return nil
	}
	srcExpr := strings.TrimSpace(innerAll[:asIdx])
	targetType := strings.ToUpper(strings.TrimSpace(innerAll[asIdx+4:]))

	if strings.HasPrefix(targetType, "DATETIMEV2") || targetType == "DATETIME" {
		return evalCastDateTimeV2R63MemMemoR85(row, srcExpr, targetType, depth+1, memo)
	}

	v := resolveColumnValueMemoR85(row, srcExpr, depth+1, memo)
	if v == nil {
		if raw := extractRowJSONStringR62Mem(row, strings.Trim(srcExpr, "`")); raw != "" {
			v = raw
		} else if strings.HasPrefix(srcExpr, "'") && strings.HasSuffix(srcExpr, "'") {
			v = unquoteSQLLiteral(srcExpr)
		} else if f, err := strconv.ParseFloat(srcExpr, 64); err == nil {
			v = f
		} else {
			return nil
		}
	}

	switch targetType {
	case "BIGINT", "INT":
		// Strict Doris `TRY_CAST(str AS BIGINT)`: ONLY valid signed integers (or exact integral numbers) succeed;
		// ISO-8601 date strings like `"2026-05-01T12:00:00Z"` return `NULL` cleanly without error!
		tryBigIntScalar := func(val any) (int64, bool) {
			switch tv := val.(type) {
			case int:
				return int64(tv), true
			case int32:
				return int64(tv), true
			case int64:
				return tv, true
			case uint64:
				if tv <= math.MaxInt64 {
					return int64(tv), true
				}
				return 0, false
			case float64:
				if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < float64(math.MinInt64) || tv >= 9223372036854775808.0 {
					return 0, false
				}
				return int64(math.Trunc(tv)), true
			case json.Number:
				if iv, err := tv.Int64(); err == nil {
					return iv, true
				}
				return 0, false
			case string:
				trimmed := strings.TrimSpace(tv)
				if trimmed == "" {
					return 0, false
				}
				if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
					return iv, true
				}
				return 0, false
			default:
				return 0, false
			}
		}
		switch v.(type) {
		case []any, []string:
			var out []any
			for _, elem := range asSliceOrSingle(v) {
				if iv, ok := tryBigIntScalar(elem); ok {
					out = append(out, iv)
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		default:
			if iv, ok := tryBigIntScalar(v); ok {
				return iv
			}
			return nil
		}
	case "LARGEINT":
		return memCoerceSQLLargeInt(v)
	case "DOUBLE", "FLOAT":
		tryDoubleScalar := func(val any) (float64, bool) {
			switch tv := val.(type) {
			case string:
				trimmed := strings.TrimSpace(tv)
				if trimmed == "" {
					return 0, false
				}
				f, err := strconv.ParseFloat(trimmed, 64)
				if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
					return 0, false
				}
				return f, true
			default:
				if f, ok := toFloat(tv); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
					return f, true
				}
				return 0, false
			}
		}
		switch v.(type) {
		case []any, []string:
			var out []any
			for _, elem := range asSliceOrSingle(v) {
				if f, ok := tryDoubleScalar(elem); ok {
					out = append(out, f)
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		default:
			if f, ok := tryDoubleScalar(v); ok {
				return f
			}
			return nil
		}
	case "BOOLEAN":
		if bv, ok := coerceSQLBool(v); ok {
			return bv
		}
		return nil
	case "STRING", "VARCHAR":
		return fmt.Sprintf("%v", v)
	case "ARRAY<STRING>":
		if s, ok := v.(string); ok {
			trimmed := strings.TrimSpace(s)
			if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") || !json.Valid([]byte(trimmed)) {
				return nil
			}
			var arr []any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&arr); err != nil {
				return nil
			}
			return toStringSlice(arr)
		}
		if _, isMap := v.(map[string]any); isMap {
			return nil
		}
		return coerceCastArrayOfStringR62Mem(v)
	case "ARRAY<BIGINT>", "ARRAY<INT>", "ARRAY<INTEGER>", "ARRAY<LARGEINT>":
		parseIntElem := func(el any) (int64, bool) {
			switch ev := el.(type) {
			case int:
				return int64(ev), true
			case int64:
				return ev, true
			case uint64:
				if ev <= math.MaxInt64 {
					return int64(ev), true
				}
				return 0, false
			case float64:
				if math.IsNaN(ev) || math.IsInf(ev, 0) {
					return 0, false
				}
				return int64(ev), true
			case json.Number:
				if iv, err := ev.Int64(); err == nil {
					return iv, true
				}
				if fv, err := ev.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
					return int64(fv), true
				}
				return 0, false
			case string:
				tr := strings.TrimSpace(ev)
				if iv, err := strconv.ParseInt(tr, 10, 64); err == nil {
					return iv, true
				}
				if fv, err := strconv.ParseFloat(tr, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) {
					return int64(fv), true
				}
				return 0, false
			default:
				return 0, false
			}
		}
		switch tv := v.(type) {
		case []int64:
			if len(tv) == 0 {
				return nil
			}
			return tv
		case []string:
			out := make([]int64, 0, len(tv))
			for _, el := range tv {
				if iv, ok := parseIntElem(el); ok {
					out = append(out, iv)
				} else {
					return nil
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case []any:
			out := make([]int64, 0, len(tv))
			for _, el := range tv {
				if iv, ok := parseIntElem(el); ok {
					out = append(out, iv)
				} else {
					return nil
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case []float64:
			out := make([]int64, 0, len(tv))
			for _, el := range tv {
				if iv, ok := parseIntElem(el); ok {
					out = append(out, iv)
				} else {
					return nil
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case string:
			trimmed := strings.TrimSpace(tv)
			if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") || !json.Valid([]byte(trimmed)) {
				return nil
			}
			var arr []any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&arr); err != nil || len(arr) == 0 {
				return nil
			}
			out := make([]int64, 0, len(arr))
			for _, el := range arr {
				if iv, ok := parseIntElem(el); ok {
					out = append(out, iv)
				} else {
					return nil
				}
			}
			return out
		default:
			return nil
		}
	case "ARRAY<FLOAT>", "ARRAY<DOUBLE>":
		switch tv := v.(type) {
		case []float64:
			if len(tv) == 0 {
				return nil
			}
			return tv
		case []string:
			out := make([]float64, 0, len(tv))
			for _, el := range tv {
				fv, err := strconv.ParseFloat(strings.TrimSpace(el), 64)
				if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
					return nil
				}
				out = append(out, fv)
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case []any:
			out := make([]float64, 0, len(tv))
			for _, el := range tv {
				switch ev := el.(type) {
				case float64:
					if math.IsNaN(ev) || math.IsInf(ev, 0) {
						return nil
					}
					out = append(out, ev)
				case int:
					out = append(out, float64(ev))
				case int64:
					out = append(out, float64(ev))
				case uint64:
					out = append(out, float64(ev))
				case json.Number:
					fv, err := ev.Float64()
					if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
						return nil
					}
					out = append(out, fv)
				default:
					return nil
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		case string:
			trimmed := strings.TrimSpace(tv)
			if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") || !json.Valid([]byte(trimmed)) {
				return nil
			}
			var arr []any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&arr); err != nil || len(arr) == 0 {
				return nil
			}
			out := make([]float64, 0, len(arr))
			for _, el := range arr {
				switch ev := el.(type) {
				case float64:
					if math.IsNaN(ev) || math.IsInf(ev, 0) {
						return nil
					}
					out = append(out, ev)
				case json.Number:
					fv, err := ev.Float64()
					if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
						return nil
					}
					out = append(out, fv)
				default:
					return nil
				}
			}
			return out
		default:
			return nil
		}
	case "JSON":
		switch tv := v.(type) {
		case string:
			trimmed := strings.TrimSpace(tv)
			if trimmed == "" || !json.Valid([]byte(trimmed)) {
				return nil
			}
			var decoded any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if err := dec.Decode(&decoded); err != nil {
				return nil
			}
			return decoded
		default:
			return tv
		}
	default:
		return resolveColumnValue(row, "CAST("+innerAll+")")
	}
}

func evalCastDateTimeV2R63MemMemoR85(row map[string]any, srcExpr, targetType string, depth int, memo *memExprEvalMemoR85) any {
	if depth > maxMemExprDepthR85 {
		return nil
	}
	v := resolveColumnValueMemoR85(row, srcExpr, depth+1, memo)
	if v == nil {
		if strings.HasPrefix(srcExpr, "'") && strings.HasSuffix(srcExpr, "'") {
			v = unquoteSQLLiteral(srcExpr)
		} else {
			return nil
		}
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", v))
	if s == "" {
		return nil
	}
	// Reject pure integer strings like `"1700000000123"` when casting to `DATETIMEV2` if > 8 digits without separators
	// unless valid `YYYY-MM-DD[ HH:MM:SS[.ffffff]]`.
	var parsed time.Time
	matched := false
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			parsed = t
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	scale := 6
	if strings.Contains(targetType, "(3)") {
		scale = 3
	} else if targetType == "DATETIME" || strings.Contains(targetType, "(0)") {
		scale = 0
	}
	switch scale {
	case 0:
		return parsed.UTC().Truncate(time.Second).Format("2006-01-02 15:04:05")
	case 3:
		return parsed.UTC().Truncate(time.Millisecond).Format("2006-01-02 15:04:05.000")
	default:
		return parsed.UTC().Truncate(time.Microsecond).Format("2006-01-02 15:04:05.000000")
	}
}

func resolveDorisJSONArgValueR66Mem(row map[string]any, docArg, pathArg string) (any, bool) {
	var segs []string
	if strings.TrimSpace(pathArg) != "" {
		pathTrim := strings.TrimSpace(pathArg)
		var rawPath string
		if strings.HasPrefix(pathTrim, "'") && strings.HasSuffix(pathTrim, "'") {
			rawPath = unquoteSQLLiteral(pathTrim)
		} else if pv := resolveColumnValue(row, pathTrim); pv != nil {
			rawPath = fmt.Sprintf("%v", pv)
		}
		if rawPath == "" {
			return nil, false
		}
		segs = parseDorisJSONPathSegmentsR63Mem(rawPath)
	}
	docTrim := trimOuterParens(strings.TrimSpace(docArg))
	if docName := strings.Trim(docTrim, "`"); docName != "" {
		if rawJSON := extractRowJSONStringR62Mem(row, docName); rawJSON != "" {
			return extractJSONTypedValueFromStrR63Mem(rawJSON, segs)
		}
	}
	v := resolveColumnValue(row, docTrim)
	if v == nil {
		return nil, false
	}
	if s, ok := v.(string); ok {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			return nil, false
		}
		return extractJSONTypedValueFromStrR63Mem(trimmed, segs)
	}
	jb, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	return extractJSONTypedValueFromStrR63Mem(string(jb), segs)
}

func evalDorisJSONTypeTwoArgR63Mem(row map[string]any, docArg, pathArg string) any {
	if strings.TrimSpace(pathArg) == "" {
		return nil
	}
	val, exists := resolveDorisJSONArgValueR66Mem(row, docArg, pathArg)
	return dorisJSONTypeNameR63Mem(val, exists)
}

// evalDorisJSONLengthR66Mem evaluates Doris 4.1.3 `JSON_LENGTH(doc[, path])`, returning element/key
// counts for JSON arrays/objects, `1` for scalars/null literals, and `nil` when missing or invalid.
func evalDorisJSONLengthR66Mem(row map[string]any, docArg, pathArg string) any {
	val, exists := resolveDorisJSONArgValueR66Mem(row, docArg, pathArg)
	if !exists {
		return nil
	}
	switch tv := val.(type) {
	case []any:
		return int64(len(tv))
	case []string:
		return int64(len(tv))
	case []float64:
		return int64(len(tv))
	case map[string]any:
		return int64(len(tv))
	default:
		return int64(1)
	}
}

// hasNullArithmeticOperandR63Mem ensures SQL `NULL` propagates through arithmetic (`+`, `-`, `*`, `/`)
// when nested function calls such as `TRY_CAST(...)` or `UNIX_TIMESTAMP(DATE_TRUNC(NULL, ...))` evaluate to `nil`.
func hasNullArithmeticOperandR63Mem(row map[string]any, expr string) bool {
	return hasNullArithmeticOperandWithRowMemoR85(row, expr, 0, newMemExprEvalMemoR85())
}

func hasNullArithmeticOperandWithRowMemoR85(row map[string]any, expr string, depth int, rowMemo *memExprEvalMemoR85) bool {
	if depth > maxMemExprDepthR85 {
		return false
	}
	if rowMemo == nil {
		rowMemo = newMemExprEvalMemoR85()
	}
	return hasNullArithmeticOperandMemoR63MemRowR85(row, expr, rowMemo.nulls, depth, rowMemo)
}

func hasNullArithmeticOperandMemoR63MemRowR85(row map[string]any, expr string, memo map[string]bool, depth int, rowMemo *memExprEvalMemoR85) bool {
	if depth > maxMemExprDepthR85 {
		return false
	}
	trimmed := trimOuterParens(strings.TrimSpace(expr))
	if trimmed == "" || strings.Contains(trimmed, "CASE ") {
		return false
	}
	targetMemo := rowMemo.memoForExprR85(trimmed)
	if targetMemo != nil {
		if cached, ok := targetMemo.nulls[trimmed]; ok {
			return cached
		}
	} else if cached, ok := memo[trimmed]; ok {
		return cached
	}
	res := false
	defer func() {
		if targetMemo != nil {
			targetMemo.nulls[trimmed] = res
		} else {
			memo[trimmed] = res
		}
	}()
	for _, op := range []byte{'+', '-', '*', '/', '%', '&'} {
		if parts := splitTopLevelBinaryMath(trimmed, op); len(parts) > 1 {
			for _, p := range parts {
				pt := trimOuterParens(strings.TrimSpace(p))
				if pt == "" {
					continue
				}
				if _, err := strconv.ParseFloat(pt, 64); err == nil {
					continue
				}
				if hasUnwrappedNullColumnRefMemoR85(row, pt, depth+1, rowMemo) {
					res = true
					return true
				}
				if isArithmeticSQLExpr(pt) {
					if hasNullArithmeticOperandMemoR63MemRowR85(row, pt, memo, depth+1, rowMemo) {
						res = true
						return true
					}
					// For scalar datetime functions (`UNIX_TIMESTAMP(...)`, `MICROSECOND(...)`),
					// verify `resolveColumnValue` is non-nil without re-evaluating compound arithmetic trees.
					if !hasTopLevelBinaryOpR63Mem(pt) {
						upPT := strings.ToUpper(pt)
						if strings.HasPrefix(upPT, "UNIX_TIMESTAMP(") || strings.HasPrefix(upPT, "MICROSECOND(") {
							if resolveColumnValueMemoR85(row, pt, depth+1, rowMemo) == nil {
								res = true
								return true
							}
						}
					}
				} else if resolveColumnValueMemoR85(row, pt, depth+1, rowMemo) == nil {
					res = true
					return true
				}
			}
			return false
		}
	}
	res = hasNullScalarCallOperandMemoR64MemRowR85(row, trimmed, memo, depth+1, rowMemo)
	return res
}

func hasNullScalarCallOperandMemoR64MemRowR85(row map[string]any, trimmed string, memo map[string]bool, depth int, rowMemo *memExprEvalMemoR85) bool {
	if depth > maxMemExprDepthR85 {
		return false
	}
	targetMemo := rowMemo.memoForExprR85(trimmed)
	if targetMemo != nil {
		if cached, ok := targetMemo.nulls["sc:"+trimmed]; ok {
			return cached
		}
	} else if cached, ok := memo["sc:"+trimmed]; ok {
		return cached
	}
	res := false
	defer func() {
		if targetMemo != nil {
			targetMemo.nulls["sc:"+trimmed] = res
		} else {
			memo["sc:"+trimmed] = res
		}
	}()
	upper := asciiUpperSQLR89(trimmed)
	if strings.HasPrefix(upper, "CAST(COALESCE(") && (strings.HasSuffix(upper, ", FALSE) AS INT)") || strings.HasSuffix(upper, ", TRUE) AS INT)")) {
		return false
	}
	for _, pfx := range []string{"TRY_CAST(", "CAST("} {
		if strings.HasPrefix(upper, pfx) && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len(pfx)-1) {
			innerAll := strings.TrimSpace(trimmed[len(pfx) : len(trimmed)-1])
			if asIdx := findTopLevelLastAsR63Mem(innerAll); asIdx > 0 {
				inner := trimOuterParens(strings.TrimSpace(innerAll[:asIdx]))
				if inner == "" {
					return false
				}
				if _, err := strconv.ParseFloat(inner, 64); err == nil {
					return false
				}
				if hasUnwrappedNullColumnRefMemoR85(row, inner, depth+1, rowMemo) || hasNullArithmeticOperandMemoR63MemRowR85(row, inner, memo, depth+1, rowMemo) {
					res = true
					return true
				}
				if !strings.Contains(inner, "(") && !isArithmeticSQLExpr(inner) && resolveColumnValueMemoR85(row, inner, depth+1, rowMemo) == nil {
					res = true
					return true
				}
				return false
			}
		}
	}
	for _, fn := range []string{"UNIX_TIMESTAMP", "MICROSECOND"} {
		if strings.HasPrefix(upper, fn+"(") && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len(fn)) {
			res = resolveColumnValueMemoR85(row, trimmed, depth+1, rowMemo) == nil
			return res
		}
	}
	for _, fn := range []string{"TIMESTAMPDIFF", "DATE_TRUNC", "SECONDS_ADD", "DAYS_ADD", "CONVERT_TZ"} {
		if strings.HasPrefix(upper, fn+"(") && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len(fn)) {
			args := splitTopLevelArgs(trimmed[len(fn)+1 : len(trimmed)-1])
			for i, a := range args {
				arg := trimOuterParens(strings.TrimSpace(a))
				if arg == "" {
					continue
				}
				if strings.EqualFold(arg, "NULL") {
					res = true
					return true
				}
				if (len(arg) >= 2 && arg[0] == '\'' && arg[len(arg)-1] == '\'') ||
					strings.EqualFold(arg, "TRUE") || strings.EqualFold(arg, "FALSE") {
					continue
				}
				if fn == "TIMESTAMPDIFF" && i == 0 {
					switch strings.ToUpper(arg) {
					case "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE", "SECOND":
						continue
					}
				}
				if _, err := strconv.ParseFloat(arg, 64); err == nil {
					continue
				}
				if hasUnwrappedNullColumnRefMemoR85(row, arg, depth+1, rowMemo) || hasNullArithmeticOperandMemoR63MemRowR85(row, arg, memo, depth+1, rowMemo) {
					res = true
					return true
				}
				if !strings.Contains(arg, "(") && !isArithmeticSQLExpr(arg) && resolveColumnValueMemoR85(row, arg, depth+1, rowMemo) == nil {
					res = true
					return true
				}
			}
			return false
		}
	}
	if strings.HasPrefix(upper, "COALESCE(") && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len("COALESCE")) {
		args := splitTopLevelArgs(trimmed[len("COALESCE(") : len(trimmed)-1])
		for _, a := range args {
			arg := trimOuterParens(strings.TrimSpace(a))
			if arg == "" {
				continue
			}
			if strings.EqualFold(arg, "NULL") {
				continue
			}
			if strings.EqualFold(arg, "TRUE") || strings.EqualFold(arg, "FALSE") || (len(arg) >= 2 && arg[0] == '\'' && arg[len(arg)-1] == '\'') {
				return false
			}
			if _, err := strconv.ParseFloat(arg, 64); err == nil {
				return false
			}
			if hasUnwrappedNullColumnRefMemoR85(row, arg, depth+1, rowMemo) || hasNullArithmeticOperandMemoR63MemRowR85(row, arg, memo, depth+1, rowMemo) {
				continue
			}
			if !strings.Contains(arg, "(") && !isArithmeticSQLExpr(arg) && resolveColumnValueMemoR85(row, arg, depth+1, rowMemo) == nil {
				continue
			}
			return false
		}
		res = len(args) > 0
		return res
	}
	for _, fn := range []string{"FLOOR", "CEIL", "ROUND", "TRUNCATE", "ABS", "SQRT", "LN", "LOG10", "EXP", "SIN", "COS", "TAN", "ASIN", "ACOS", "ATAN", "ATAN2", "POW"} {
		if strings.HasPrefix(upper, fn+"(") && strings.HasSuffix(trimmed, ")") && hasMatchingOuterParens(trimmed, len(fn)) {
			args := splitTopLevelArgs(trimmed[len(fn)+1 : len(trimmed)-1])
			for _, a := range args {
				arg := trimOuterParens(strings.TrimSpace(a))
				if arg == "" {
					continue
				}
				if _, err := strconv.ParseFloat(arg, 64); err == nil {
					continue
				}
				if hasUnwrappedNullColumnRefMemoR85(row, arg, depth+1, rowMemo) || hasNullArithmeticOperandMemoR63MemRowR85(row, arg, memo, depth+1, rowMemo) {
					res = true
					return true
				}
				if !strings.Contains(arg, "(") && !isArithmeticSQLExpr(arg) && resolveColumnValueMemoR85(row, arg, depth+1, rowMemo) == nil {
					res = true
					return true
				}
			}
			return false
		}
	}
	return false
}

func hasTopLevelBinaryOpR63Mem(s string) bool {
	trimmed := trimOuterParens(strings.TrimSpace(s))
	for _, op := range []byte{'+', '-', '*', '/', '%', '&'} {
		if len(splitTopLevelBinaryMath(trimmed, op)) > 1 {
			return true
		}
	}
	return false
}

// ----------------------------------------------------------------------------
// Round 63 F12: Corpus-Wide Lucene BM25 (`k1 = 1.2`, `b = 0.75`) in MemoryBackend
// ----------------------------------------------------------------------------

type bm25ClauseSpecR63Mem struct {
	placeholder   string
	safePred      string
	colExpr       string
	terms         []string
	caseSensitive bool
	boost         float64
	k1            float64
	bParam        float64
	idf           float64
	avgdl         float64
	docCount      int
}

var reBM25TailParamsR63Mem = regexp.MustCompile(`\+\s*([0-9.]+)\s*\*\s*\(([0-9.]+)\s*\+\s*([0-9.]+)\s*\*\s*\(GREATEST\(`)

// luceneSmallFloatLengthR63Mem implements Lucene 8+ `SmallFloat.intToByte4` -> `byte4ToInt`
// document length quantization used by `BM25Similarity.LENGTH_TABLE` (`0..40` are exact!).
func luceneSmallFloatLengthR63Mem(length int) int {
	if length <= 0 {
		return 0
	}
	if length < 40 {
		return length
	}
	if length > math.MaxInt32 {
		length = math.MaxInt32
	}
	// Lucene SmallFloat.intToByte4(i): shift = i - 32; 3 mantissa bits.
	// #nosec G115 -- length is bounded in [40, MaxInt32]
	shifted := uint32(length - 32)
	bitsLen := 32
	for tmp := shifted; tmp == 0; {
		break
	}
	msb := 0
	for tmp := shifted; tmp > 0; tmp >>= 1 {
		msb++
	}
	_ = bitsLen
	if msb <= 4 {
		return length
	}
	shift := uint(msb - 4)
	mantissa := (shifted >> shift) & 0x07
	decoded := ((mantissa | 0x08) << shift) + 24
	return int(decoded)
}

func tokenizeBM25TextStringR63Mem(s string, caseSensitive bool) []string {
	if !caseSensitive {
		s = strings.ToLower(s)
	}
	var out []string
	var cur strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		isApostrophe := (r == '\'' || r == '\u2019') && cur.Len() > 0 && i+1 < len(runes) && (unicode.IsLetter(runes[i+1]) || unicode.IsNumber(runes[i+1]))
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '_' || isApostrophe {
			cur.WriteRune(r)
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

func tokenizeBM25FieldTokensR63Mem(row map[string]any, colExpr string, caseSensitive bool) []string {
	v := resolveColumnValue(row, colExpr)
	if v == nil {
		return nil
	}
	var out []string
	for _, elem := range asSliceOrSingle(v) {
		if elem == nil {
			continue
		}
		s := fmt.Sprintf("%v", elem)
		if s == "" {
			continue
		}
		out = append(out, tokenizeBM25TextStringR63Mem(s, caseSensitive)...)
	}
	return out
}

func countBM25TermOrPhraseFreqR63Mem(docTokens, queryTerms []string) float64 {
	if len(docTokens) == 0 || len(queryTerms) == 0 {
		return 0
	}
	if len(queryTerms) == 1 {
		target := queryTerms[0]
		var cnt int
		for _, dt := range docTokens {
			if dt == target {
				cnt++
			}
		}
		return float64(cnt)
	}
	m := len(queryTerms)
	if len(docTokens) < m {
		return 0
	}
	var cnt int
	for i := 0; i <= len(docTokens)-m; i++ {
		match := true
		for j := 0; j < m; j++ {
			if docTokens[i+j] != queryTerms[j] {
				match = false
				break
			}
		}
		if match {
			cnt++
		}
	}
	return float64(cnt)
}

func isBM25ScoreExprR66Mem(s string) bool {
	return strings.Contains(s, "'[^[:alnum:]_]+', '  '") || strings.Contains(s, "'[^[:alnum:]_\\']+', ' '")
}

func sumPureBM25PlaceholdersFloat32R66Mem(expr string, vals map[string]float32) (float64, bool) {
	s := trimOuterParens(strings.TrimSpace(expr))
	if s == "" {
		return 0, false
	}
	parts := splitTopLevelBinaryMath(s, '+')
	if len(parts) <= 1 {
		return 0, false
	}
	var sum32 float32
	for _, p := range parts {
		pTrim := trimOuterParens(strings.TrimSpace(p))
		if !strings.HasPrefix(pTrim, "`__bm25_") || !strings.HasSuffix(pTrim, "`") {
			return 0, false
		}
		key := strings.Trim(pTrim, "`")
		v, ok := vals[key]
		if !ok {
			return 0, false
		}
		sum32 += v
	}
	return float64(sum32), true
}

func extractBM25ClauseSpecR63Mem(clause string) (bm25ClauseSpecR63Mem, bool) {
	if !isBM25ScoreExprR66Mem(clause) {
		return bm25ClauseSpecR63Mem{}, false
	}
	trimmed := strings.TrimSpace(clause)
	if !strings.HasPrefix(trimmed, "(CASE WHEN ") || !strings.HasSuffix(trimmed, " ELSE 0.0 END)") {
		return bm25ClauseSpecR63Mem{}, false
	}
	inner := trimmed[len("(CASE WHEN ") : len(trimmed)-len(" ELSE 0.0 END)")]
	thenIdx := findTopLevelOp(inner, " THEN ")
	if thenIdx <= 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	safePred := strings.TrimSpace(inner[:thenIdx])
	thenBody := trimOuterParens(strings.TrimSpace(inner[thenIdx+len(" THEN "):]))

	// Leading `<boost> * (GREATEST(...))`
	mulIdx := strings.Index(thenBody, " * (GREATEST(CAST(CHAR_LENGTH(")
	if mulIdx <= 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	scaleFloat, errB := strconv.ParseFloat(strings.TrimSpace(thenBody[:mulIdx]), 64)
	if errB != nil {
		return bm25ClauseSpecR63Mem{}, false
	}

	rrMarker := "REGEXP_REPLACE("
	rrIdx := strings.Index(thenBody[mulIdx:], rrMarker)
	if rrIdx < 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	rrOpen := mulIdx + rrIdx + len("REGEXP_REPLACE")
	rrClose := memFindMatchingParen(thenBody, rrOpen)
	if rrClose < 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	rrArgs := splitTopLevelArgs(thenBody[rrOpen+1 : rrClose])
	if len(rrArgs) != 3 {
		return bm25ClauseSpecR63Mem{}, false
	}
	strCol := strings.TrimSpace(rrArgs[0])
	// Handle nested REGEXP_REPLACE(REGEXP_REPLACE(strCol, ...), ...)
	for strings.HasPrefix(strCol, "REGEXP_REPLACE(") && strings.HasSuffix(strCol, ")") {
		innerRRArgs := splitTopLevelArgs(strCol[len("REGEXP_REPLACE(") : len(strCol)-1])
		if len(innerRRArgs) != 3 {
			break
		}
		strCol = strings.TrimSpace(innerRRArgs[0])
	}
	caseSensitive := true
	if strings.HasPrefix(strCol, "LOWER(") && strings.HasSuffix(strCol, ")") && hasMatchingOuterParens(strCol, len("LOWER")) {
		caseSensitive = false
		strCol = strings.TrimSpace(strCol[len("LOWER(") : len(strCol)-1])
	}
	var colExpr string
	switch {
	case strings.HasPrefix(strCol, "COALESCE(CAST(") && strings.HasSuffix(strCol, " AS STRING), '')"):
		colExpr = strings.TrimSpace(strCol[len("COALESCE(CAST(") : len(strCol)-len(" AS STRING), '')")])
	case strings.HasPrefix(strCol, "COALESCE(TRY_CAST(") && strings.HasSuffix(strCol, " AS STRING), '')"):
		colExpr = strings.TrimSpace(strCol[len("COALESCE(TRY_CAST(") : len(strCol)-len(" AS STRING), '')")])
	default:
		return bm25ClauseSpecR63Mem{}, false
	}

	// Extract `<patLit>` from `REPLACE(..., <patLit>, '')`
	replMarker := "CHAR_LENGTH(REPLACE("
	replIdx := strings.Index(thenBody[rrClose:], replMarker)
	if replIdx < 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	replOpen := rrClose + replIdx + len("CHAR_LENGTH(REPLACE")
	replClose := memFindMatchingParen(thenBody, replOpen)
	if replClose < 0 {
		return bm25ClauseSpecR63Mem{}, false
	}
	replArgs := splitTopLevelArgs(thenBody[replOpen+1 : replClose])
	if len(replArgs) != 3 {
		return bm25ClauseSpecR63Mem{}, false
	}
	rawPat := unquoteSQLLiteral(strings.TrimSpace(replArgs[1]))
	var terms []string
	for _, tk := range strings.Split(strings.TrimSpace(rawPat), "  ") {
		if tk != "" {
			terms = append(terms, tk)
		}
	}
	if len(terms) == 0 {
		return bm25ClauseSpecR63Mem{}, false
	}

	k1 := 1.2
	bParam := 0.75
	if m := reBM25TailParamsR63Mem.FindStringSubmatch(thenBody[replClose:]); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			k1 = v
		}
		if v, err := strconv.ParseFloat(m[3], 64); err == nil {
			bParam = v
		}
	}
	boost := scaleFloat
	if strings.Contains(thenBody, "'[^[:alnum:]_\\']+', ' '") && k1 > -1.0 {
		boost = scaleFloat / (k1 + 1.0)
	}

	return bm25ClauseSpecR63Mem{
		safePred:      safePred,
		colExpr:       colExpr,
		terms:         terms,
		caseSensitive: caseSensitive,
		boost:         boost,
		k1:            k1,
		bParam:        bParam,
	}, true
}

type legacySimpleScoreCtxKeyR63 struct{}

// prepareScoreEvaluatorR63Mem precomputes corpus-wide `(N, df, avgdl)` over `tbl` for all
// BM25 text clauses inside `scoreExpr`, returning a fast per-row evaluator (`F12`).
func prepareScoreEvaluatorR63Mem(ctx context.Context, tbl map[string]map[string]any, scoreExpr string) func(row map[string]any) float64 {
	if (ctx != nil && ctx.Value(legacySimpleScoreCtxKeyR63{}) != nil) || !isBM25ScoreExprR66Mem(scoreExpr) || len(tbl) == 0 {
		return func(row map[string]any) float64 {
			return evalNumericExpr(row, scoreExpr)
		}
	}

	var specs []bm25ClauseSpecR63Mem
	rewritten := scoreExpr
	searchPos := 0
	for searchPos < len(rewritten) {
		relIdx := strings.Index(rewritten[searchPos:], "(CASE WHEN ")
		if relIdx < 0 {
			break
		}
		openIdx := searchPos + relIdx
		closeIdx := memFindMatchingParen(rewritten, openIdx)
		if closeIdx < 0 {
			break
		}
		cand := rewritten[openIdx : closeIdx+1]
		if spec, ok := extractBM25ClauseSpecR63Mem(cand); ok {
			ph := fmt.Sprintf("__bm25_%d", len(specs))
			spec.placeholder = ph
			specs = append(specs, spec)
			ref := "`" + ph + "`"
			rewritten = rewritten[:openIdx] + ref + rewritten[closeIdx+1:]
			searchPos = openIdx + len(ref)
			continue
		}
		searchPos = openIdx + len("(CASE WHEN ")
	}

	if len(specs) == 0 {
		return func(row map[string]any) float64 {
			return evalNumericExpr(row, scoreExpr)
		}
	}

	// Precompute corpus `(N, avgdl, idf)` per BM25 clause across all live rows in `tbl`.
	liveRows := make([]map[string]any, 0, len(tbl))
	for _, r := range tbl {
		if !isTombstoneRow(r) {
			liveRows = append(liveRows, r)
		}
	}

	for idx := range specs {
		sp := &specs[idx]
		isTrailingPrefix := strings.Contains(sp.safePred, " REGEXP ") && !strings.Contains(sp.safePred, "($|[^[:alnum:]_])")
		var docCount int
		var sumDL int
		dfs := make([]int, len(sp.terms))

		for _, r := range liveRows {
			toks := tokenizeBM25FieldTokensR63Mem(r, sp.colExpr, sp.caseSensitive)
			predMatched := len(sp.terms) == 1 && evalWhereExpr(r, sp.safePred)
			if len(toks) == 0 && !predMatched {
				continue
			}
			docCount++
			dl := len(toks)
			if dl == 0 {
				dl = 1
			}
			sumDL += luceneSmallFloatLengthR63Mem(dl)
			for ti, qTok := range sp.terms {
				found := false
				allowPfx := isTrailingPrefix && ti == len(sp.terms)-1
				for _, dt := range toks {
					if dt == qTok || (allowPfx && strings.HasPrefix(dt, qTok)) {
						found = true
						break
					}
				}
				if !found && len(sp.terms) == 1 && predMatched {
					found = true
				}
				if found {
					dfs[ti]++
				}
			}
		}

		sp.docCount = docCount
		if docCount > 0 {
			avgdl32 := float32(float64(sumDL) / float64(docCount))
			if avgdl32 <= 0 {
				avgdl32 = 1.0
			}
			sp.avgdl = float64(avgdl32)
			var idfSum32 float32
			for _, df := range dfs {
				if df <= 0 {
					df = 1
				}
				idfSum32 += float32(math.Log(1.0 + (float64(docCount)-float64(df)+0.5)/(float64(df)+0.5)))
			}
			sp.idf = float64(idfSum32)
		}
	}

	singleDirect := len(specs) == 1 && strings.TrimSpace(rewritten) == "`"+specs[0].placeholder+"`"
	evalClauseOnRow32 := func(sp *bm25ClauseSpecR63Mem, row map[string]any) float32 {
		if sp.docCount == 0 || sp.boost == 0 || !evalWhereExpr(row, sp.safePred) {
			return 0.0
		}
		docToks := tokenizeBM25FieldTokensR63Mem(row, sp.colExpr, sp.caseSensitive)
		tf := countBM25TermOrPhraseFreqR63Mem(docToks, sp.terms)
		if tf < 1.0 {
			tf = 1.0
		}
		dl := len(docToks)
		if dl < 1 {
			dl = 1
		}
		dlNormF := float32(luceneSmallFloatLengthR63Mem(dl))
		k1f := float32(sp.k1)
		bf := float32(sp.bParam)
		boostf := float32(sp.boost)
		idf32 := float32(sp.idf)
		avgdl32 := float32(sp.avgdl)
		tff := float32(tf)
		weight32 := boostf * idf32 * (k1f + float32(1.0))
		norm32 := k1f * ((float32(1.0) - bf) + bf*(dlNormF/avgdl32))
		return (weight32 * tff) / (tff + norm32)
	}

	if singleDirect {
		sp0 := specs[0]
		return func(row map[string]any) float64 {
			return float64(evalClauseOnRow32(&sp0, row))
		}
	}

	return func(row map[string]any) float64 {
		clauseVals := make(map[string]float32, len(specs))
		for i := range specs {
			clauseVals[specs[i].placeholder] = evalClauseOnRow32(&specs[i], row)
		}
		if sumVal, okSum := sumPureBM25PlaceholdersFloat32R66Mem(rewritten, clauseVals); okSum {
			return sumVal
		}
		cp := make(map[string]any, len(row)+len(specs))
		for k, v := range row {
			cp[k] = v
		}
		for k, v := range clauseVals {
			cp[k] = float64(v)
		}
		return evalNumericExpr(cp, rewritten)
	}
}

func prepareScoreEvaluatorFromRowSliceR63Mem(rows []map[string]any, scoreExpr string) func(row map[string]any) float64 {
	if !isBM25ScoreExprR66Mem(scoreExpr) || len(rows) == 0 {
		return func(row map[string]any) float64 {
			return evalNumericExpr(row, scoreExpr)
		}
	}
	syntheticTbl := make(map[string]map[string]any, len(rows))
	for i, r := range rows {
		id := fmt.Sprintf("%v", r["_id"])
		if id == "" || id == "<nil>" {
			id = strconv.Itoa(i)
		}
		syntheticTbl[id] = r
	}
	return prepareScoreEvaluatorR63Mem(context.Background(), syntheticTbl, scoreExpr)
}

// ----------------------------------------------------------------------------
// Round 63 F11: `aggregate_metric_double` & `counted_terms` Aggregation Branches
// ----------------------------------------------------------------------------

var (
	reR63AggMetricDoubleAvgTop = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, '(_metric|_stats_avg)' AS `_bucket_key`, CAST\\(COALESCE\\(SUM\\((`[^`]+`)\\) / NULLIF\\(SUM\\(CAST\\((`[^`]+`) AS DOUBLE\\)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched`(?: WHERE (.+))?$")
	reR63AggMetricDoubleAvgSub = regexp.MustCompile(`^SELECT '([^']+)' AS ` + "`_agg_name`, (.+?) AS `_bucket_key`, CAST\\(COALESCE\\(SUM\\((`[^`]+`)\\) / NULLIF\\(SUM\\(CAST\\((`[^`]+`) AS DOUBLE\\)\\), 0\\), 0\\) AS DOUBLE\\) AS `_doc_count` FROM (.+) WHERE (.+?) GROUP BY `_bucket_key`$")
	reR63CountedTermsExprTop   = regexp.MustCompile(`^SELECT ` + "`_agg_name`, `_bucket_key`, `_doc_count` FROM \\(SELECT '([^']+)' AS `_agg_name`, CAST\\((.+?) AS STRING\\) AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE\\((.+?)\\) `_t` AS `_elem` WHERE (?:\\((.+)\\) AND )?`_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT (\\d+)\\) `_agg_sub_\\d+`$")
	reR63CountedTermsExprSub   = regexp.MustCompile(`^SELECT ` + "`_agg_name`, `_bucket_key`, `_doc_count` FROM \\(SELECT '([^']+)' AS `_agg_name`, CONCAT_WS\\('\\\\x1f', CAST\\((.+?) AS STRING\\), CAST\\((.+?) AS STRING\\)\\) AS `_bucket_key`, CAST\\(COUNT\\(\\*\\) AS DOUBLE\\) AS `_doc_count` FROM (.+?) LATERAL VIEW EXPLODE\\((.+?)\\) `_sub_t[^`]*` AS (`_sub_elem[^`]*`) WHERE \\((.+)\\) AND `_sub_elem[^`]*` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT (\\d+)\\) `_agg_sub_\\d+`$")
)

func evalRound63AggBranchR63Mem(
	baseRows []map[string]any,
	branch string,
	filterHaving func([]AggRow) []AggRow,
) ([]AggRow, bool) {
	if m := reR63AggMetricDoubleAvgTop.FindStringSubmatch(branch); m != nil {
		aggName, bKey, sumCol, cntCol, extraWhere := m[1], m[2], m[3], m[4], m[5]
		var sumVal float64
		var cntVal int64
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			sv := resolveColumnValue(row, sumCol)
			cv := resolveColumnValue(row, cntCol)
			if sv == nil || cv == nil {
				continue
			}
			sf, okS := toFloat(sv)
			ci, okC := toInt64(cv)
			if okS && okC && ci > 0 {
				sumVal += sf
				cntVal += ci
			}
		}
		if cntVal <= 0 {
			if bKey == "_metric" {
				return nil, true
			}
			return []AggRow{{AggName: aggName, BucketKey: bKey, Weight: -1}}, true
		}
		avgVal := sumVal / float64(cntVal)
		return filterHaving([]AggRow{{
			AggName:   aggName,
			BucketKey: bKey,
			DocCount:  int64(avgVal),
			Value:     avgVal,
			Weight:    cntVal,
		}}), true
	}

	if m := reR63AggMetricDoubleAvgSub.FindStringSubmatch(branch); m != nil {
		aggName, parentBucketExpr, sumCol, cntCol, fromClause, whereClause := m[1], m[2], m[3], m[4], m[5], m[6]
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		type sumCnt struct {
			sum float64
			cnt int64
		}
		byBucket := make(map[string]*sumCnt)
		var keys []string
		for _, row := range expanded {
			sv := resolveColumnValue(row, sumCol)
			cv := resolveColumnValue(row, cntCol)
			if sv == nil || cv == nil {
				continue
			}
			sf, okS := toFloat(sv)
			ci, okC := toInt64(cv)
			if !okS || !okC || ci <= 0 {
				continue
			}
			for _, bk := range evalBucketKeyExprs(row, parentBucketExpr) {
				if bk == "" {
					continue
				}
				entry, exists := byBucket[bk]
				if !exists {
					entry = &sumCnt{}
					byBucket[bk] = entry
					keys = append(keys, bk)
				}
				entry.sum += sf
				entry.cnt += ci
			}
		}
		sort.Strings(keys)
		rows := make([]AggRow, 0, len(keys))
		for _, bk := range keys {
			sc := byBucket[bk]
			if sc.cnt <= 0 {
				continue
			}
			avgVal := sc.sum / float64(sc.cnt)
			rows = append(rows, AggRow{
				AggName:   aggName,
				BucketKey: bk,
				DocCount:  int64(avgVal),
				Value:     avgVal,
				Weight:    sc.cnt,
			})
		}
		return filterHaving(rows), true
	}

	if m := reR63CountedTermsExprTop.FindStringSubmatch(branch); m != nil {
		aggName, elemExpr, explodeExpr, extraWhere := m[1], m[2], m[3], m[4]
		limit, _ := strconv.Atoi(m[5])
		counts := make(map[string]int64)
		for _, row := range baseRows {
			if extraWhere != "" && !evalWhereExpr(row, extraWhere) {
				continue
			}
			var elems []string
			if strings.HasPrefix(explodeExpr, "`") && strings.HasSuffix(explodeExpr, "`") {
				elems = toStringSlice(row[strings.Trim(explodeExpr, "`")])
			} else {
				elems = toStringSlice(resolveColumnValue(row, explodeExpr))
			}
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
					counts[valStr]++
				}
			}
		}
		rows := filterHaving(topBuckets(aggName, counts, 0))
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		return rows, true
	}

	if m := reR63CountedTermsExprSub.FindStringSubmatch(branch); m != nil {
		aggName, parentExpr, elemExpr, fromClause, explodeExpr, elemAlias, whereClause := m[1], m[2], m[3], m[4], m[5], m[6], m[7]
		limit, _ := strconv.Atoi(m[8])
		elemKey := strings.Trim(elemAlias, "`")
		expanded := expandFromClauseRows(baseRows, fromClause, whereClause)
		counts := make(map[string]int64)
		for _, row := range expanded {
			var elems []string
			if strings.HasPrefix(explodeExpr, "`") && strings.HasSuffix(explodeExpr, "`") {
				elems = toStringSlice(row[strings.Trim(explodeExpr, "`")])
			} else {
				elems = toStringSlice(resolveColumnValue(row, explodeExpr))
			}
			parentKeys := evalBucketKeyExprs(row, parentExpr)
			for _, pk := range parentKeys {
				if pk == "" {
					continue
				}
				for _, elem := range elems {
					if elem == "" {
						continue
					}
					valStr := elem
					if elemExpr != elemAlias {
						cp := make(map[string]any, len(row)+1)
						for k, v := range row {
							cp[k] = v
						}
						cp[elemKey] = elem
						if v := resolveColumnValue(cp, elemExpr); v != nil {
							valStr = fmt.Sprintf("%v", v)
						} else {
							valStr = ""
						}
					}
					if valStr != "" {
						counts[pk+"\x1f"+valStr]++
					}
				}
			}
		}
		rows := filterHaving(topBuckets(aggName, counts, 0))
		if limit > 0 && len(rows) > limit {
			rows = rows[:limit]
		}
		return rows, true
	}

	return nil, false
}

var reDDLStringColumnR63Mem = regexp.MustCompile("(?i)`([a-zA-Z0-9_]+)`\\s+(?:VARCHAR\\s*\\(\\s*\\d+\\s*\\)|STRING\\b)")

// recordDDLStringColumnsR63Mem records `VARCHAR(...)` and `STRING` column definitions from
// `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN` DDL statements so `StreamLoad` coerces
// scalar `json.Number` / `bool` values into `string` matching Doris 4.1.3 `VARCHAR` storage (`30_multi_fields.yml`).
func recordDDLStringColumnsR63Mem(stringCols map[string]map[string]bool, ddl string) {
	if stringCols == nil {
		return
	}
	upper := strings.ToUpper(strings.TrimSpace(ddl))
	tbl := extractTableNameFromDDL(ddl)
	if tbl == "" {
		return
	}
	if strings.HasPrefix(upper, "DROP TABLE") {
		delete(stringCols, tbl)
		return
	}
	if !strings.HasPrefix(upper, "CREATE TABLE") && !strings.HasPrefix(upper, "ALTER TABLE") {
		return
	}
	if stringCols[tbl] == nil {
		stringCols[tbl] = make(map[string]bool)
	}
	for _, m := range reDDLStringColumnR63Mem.FindAllStringSubmatch(ddl, -1) {
		col := m[1]
		if col == "_doc" {
			continue
		}
		stringCols[tbl][col] = true
	}
}

func coerceRowStringColumnsR63Mem(row map[string]any, strCols map[string]bool) {
	if len(row) == 0 || len(strCols) == 0 {
		return
	}
	for col := range strCols {
		v, exists := row[col]
		if !exists || v == nil {
			continue
		}
		switch tv := v.(type) {
		case string, []any, []string, map[string]any:
			continue
		case json.Number:
			row[col] = tv.String()
		default:
			row[col] = fmt.Sprintf("%v", tv)
		}
	}
}

// QueryTermDocFreqs counts live rows having non-empty tokens in `colExpr` and per-term
// document frequencies across `m.tables[table]`, supporting exact `cutoff_frequency` splitting.
func (m *MemoryBackend) QueryTermDocFreqs(table, colExpr string, terms []string, caseSensitive bool) (int, map[string]int) {
	dfs := make(map[string]int, len(terms))
	if m == nil || len(terms) == 0 {
		return 0, dfs
	}
	need := make(map[string]bool, len(terms))
	for _, tk := range terms {
		k := tk
		if !caseSensitive {
			k = strings.ToLower(k)
		}
		need[k] = true
	}
	m.mu.RLock()
	tbl := m.tables[table]
	liveRows := make([]map[string]any, 0, len(tbl))
	for _, r := range tbl {
		if !isTombstoneRow(r) {
			liveRows = append(liveRows, r)
		}
	}
	m.mu.RUnlock()

	docCount := 0
	for _, r := range liveRows {
		toks := tokenizeBM25FieldTokensR63Mem(r, colExpr, caseSensitive)
		if len(toks) == 0 {
			continue
		}
		docCount++
		seen := make(map[string]bool, len(toks))
		for _, dt := range toks {
			if need[dt] && !seen[dt] {
				seen[dt] = true
				dfs[dt]++
			}
		}
	}
	return docCount, dfs
}
