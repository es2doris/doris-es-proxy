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
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

// ============================================================================
// Round 57 F2: SQL Engine Compliance (/_sql, /_sql/translate)
// ============================================================================

type sqlTokKind int

const (
	sqlTokEOF sqlTokKind = iota
	sqlTokIdent
	sqlTokQuotedIdent
	sqlTokString
	sqlTokNumber
	sqlTokOp
	sqlTokLParen
	sqlTokRParen
	sqlTokComma
	sqlTokStar
)

type sqlToken struct {
	kind sqlTokKind
	val  string
	raw  string
}

func tokenizeRound57SQL(input string) ([]sqlToken, error) {
	var toks []sqlToken
	n := len(input)
	for i := 0; i < n; {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		if ch == '-' && i+1 < n && input[i+1] == '-' {
			for i < n && input[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < n && input[i+1] == '*' {
			end := strings.Index(input[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("unclosed block comment")
			}
			i += 2 + end + 2
			continue
		}
		if ch == ';' {
			i++
			continue
		}
		if ch == '\'' {
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if input[i] == '\'' {
					if i+1 < n && input[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				if input[i] == '\\' && i+1 < n {
					i++
					sb.WriteByte(input[i])
					i++
					continue
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unclosed string literal")
			}
			toks = append(toks, sqlToken{kind: sqlTokString, val: sb.String(), raw: input[start:i]})
			continue
		}
		if ch == '"' || ch == '`' {
			quote := ch
			start := i
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				if input[i] == quote {
					if i+1 < n && input[i+1] == quote {
						sb.WriteByte(quote)
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				sb.WriteByte(input[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unclosed quoted identifier")
			}
			toks = append(toks, sqlToken{kind: sqlTokQuotedIdent, val: sb.String(), raw: input[start:i]})
			continue
		}
		if ch >= '0' && ch <= '9' || (ch == '.' && i+1 < n && input[i+1] >= '0' && input[i+1] <= '9') {
			start := i
			for i < n && input[i] >= '0' && input[i] <= '9' {
				i++
			}
			if i < n && input[i] == '.' {
				i++
				for i < n && input[i] >= '0' && input[i] <= '9' {
					i++
				}
			}
			if i < n && (input[i] == 'e' || input[i] == 'E') {
				i++
				if i < n && (input[i] == '+' || input[i] == '-') {
					i++
				}
				for i < n && input[i] >= '0' && input[i] <= '9' {
					i++
				}
			}
			lit := input[start:i]
			toks = append(toks, sqlToken{kind: sqlTokNumber, val: lit, raw: lit})
			continue
		}
		switch ch {
		case '(':
			toks = append(toks, sqlToken{kind: sqlTokLParen, val: "(", raw: "("})
			i++
			continue
		case ')':
			toks = append(toks, sqlToken{kind: sqlTokRParen, val: ")", raw: ")"})
			i++
			continue
		case ',':
			toks = append(toks, sqlToken{kind: sqlTokComma, val: ",", raw: ","})
			i++
			continue
		case '*':
			toks = append(toks, sqlToken{kind: sqlTokStar, val: "*", raw: "*"})
			i++
			continue
		case '+', '-', '/', '%':
			s := string(ch)
			toks = append(toks, sqlToken{kind: sqlTokOp, val: s, raw: s})
			i++
			continue
		case '=':
			toks = append(toks, sqlToken{kind: sqlTokOp, val: "=", raw: "="})
			i++
			continue
		case '!':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, sqlToken{kind: sqlTokOp, val: "!=", raw: "!="})
				i += 2
				continue
			}
			return nil, fmt.Errorf("unexpected character '!'")
		case '<':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, sqlToken{kind: sqlTokOp, val: "<=", raw: "<="})
				i += 2
				continue
			}
			if i+1 < n && input[i+1] == '>' {
				toks = append(toks, sqlToken{kind: sqlTokOp, val: "!=", raw: "<>"})
				i += 2
				continue
			}
			toks = append(toks, sqlToken{kind: sqlTokOp, val: "<", raw: "<"})
			i++
			continue
		case '>':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, sqlToken{kind: sqlTokOp, val: ">=", raw: ">="})
				i += 2
				continue
			}
			toks = append(toks, sqlToken{kind: sqlTokOp, val: ">", raw: ">"})
			i++
			continue
		}
		if unicode.IsLetter(rune(ch)) || ch == '_' || ch == '@' {
			start := i
			for i < n {
				r := rune(input[i])
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '@' {
					i++
				} else {
					break
				}
			}
			ident := input[start:i]
			toks = append(toks, sqlToken{kind: sqlTokIdent, val: ident, raw: ident})
			continue
		}
		return nil, fmt.Errorf("unexpected character %q", ch)
	}
	toks = append(toks, sqlToken{kind: sqlTokEOF})
	return toks, nil
}

func substituteSQLParams(query string, params []any) (string, error) {
	if !strings.Contains(query, "?") {
		return query, nil
	}
	var out strings.Builder
	paramIdx := 0
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if inSingle {
			out.WriteByte(ch)
			if ch == '\'' {
				if i+1 < len(query) && query[i+1] == '\'' {
					i++
					out.WriteByte(query[i])
				} else {
					inSingle = false
				}
			} else if ch == '\\' && i+1 < len(query) {
				i++
				out.WriteByte(query[i])
			}
			continue
		}
		if inDouble {
			out.WriteByte(ch)
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			out.WriteByte(ch)
			if ch == '`' {
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			out.WriteByte(ch)
		case '"':
			inDouble = true
			out.WriteByte(ch)
		case '`':
			inBacktick = true
			out.WriteByte(ch)
		case '?':
			if paramIdx >= len(params) {
				return "", fmt.Errorf("missing value for parameter [%d]", paramIdx+1)
			}
			pv := params[paramIdx]
			paramIdx++
			if m, ok := pv.(map[string]any); ok {
				if v, hasVal := m["value"]; hasVal {
					pv = v
				}
			}
			switch v := pv.(type) {
			case nil:
				out.WriteString("NULL")
			case bool:
				if v {
					out.WriteString("TRUE")
				} else {
					out.WriteString("FALSE")
				}
			case int, int64, int32, int16, int8, uint, uint64, uint32, uint16, uint8:
				_, _ = fmt.Fprintf(&out, "%v", v)
			case float64:
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return "", fmt.Errorf("non-finite float value in SQL parameter [%d]", paramIdx)
				}
				out.WriteString(strconv.FormatFloat(v, 'g', -1, 64))
			case float32:
				fv := float64(v)
				if math.IsNaN(fv) || math.IsInf(fv, 0) {
					return "", fmt.Errorf("non-finite float value in SQL parameter [%d]", paramIdx)
				}
				out.WriteString(strconv.FormatFloat(fv, 'g', -1, 32))
			case json.Number:
				numStr := strings.TrimSpace(v.String())
				if iv, err := v.Int64(); err == nil {
					out.WriteString(strconv.FormatInt(iv, 10))
				} else if uv, err := strconv.ParseUint(numStr, 10, 64); err == nil {
					out.WriteString(strconv.FormatUint(uv, 10))
				} else {
					fv, err := v.Float64()
					if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
						return "", fmt.Errorf("invalid numeric value [%s] in SQL parameter [%d]", numStr, paramIdx)
					}
					out.WriteString(strconv.FormatFloat(fv, 'g', -1, 64))
				}
			default:
				escaped := strings.ReplaceAll(fmt.Sprintf("%v", v), "\x00", "")
				escaped = strings.ReplaceAll(escaped, `\`, `\\`)
				escaped = strings.ReplaceAll(escaped, `'`, `''`)
				out.WriteByte('\'')
				out.WriteString(escaped)
				out.WriteByte('\'')
			}
		default:
			out.WriteByte(ch)
		}
	}
	return out.String(), nil
}

type sqlExpr interface {
	sqlExprLabel() string
}

type sqlColExpr struct {
	name string
}

func (e *sqlColExpr) sqlExprLabel() string { return e.name }

type sqlLitExpr struct {
	val any
	raw string
}

func (e *sqlLitExpr) sqlExprLabel() string { return e.raw }

type sqlStarExpr struct{}

func (e *sqlStarExpr) sqlExprLabel() string { return "*" }

type sqlUnaryExpr struct {
	op  string
	sub sqlExpr
}

func (e *sqlUnaryExpr) sqlExprLabel() string { return e.op + e.sub.sqlExprLabel() }

type sqlBinaryExpr struct {
	op    string
	left  sqlExpr
	right sqlExpr
}

func (e *sqlBinaryExpr) sqlExprLabel() string {
	return fmt.Sprintf("%s %s %s", e.left.sqlExprLabel(), e.op, e.right.sqlExprLabel())
}

type sqlIsNullExpr struct {
	sub    sqlExpr
	negate bool
}

func (e *sqlIsNullExpr) sqlExprLabel() string {
	if e.negate {
		return e.sub.sqlExprLabel() + " IS NOT NULL"
	}
	return e.sub.sqlExprLabel() + " IS NULL"
}

type sqlInExpr struct {
	left   sqlExpr
	list   []sqlExpr
	negate bool
}

func (e *sqlInExpr) sqlExprLabel() string { return e.left.sqlExprLabel() + " IN (...)" }

type sqlBetweenExpr struct {
	val    sqlExpr
	low    sqlExpr
	high   sqlExpr
	negate bool
}

func (e *sqlBetweenExpr) sqlExprLabel() string { return e.val.sqlExprLabel() + " BETWEEN ..." }

type sqlLikeExpr struct {
	left            sqlExpr
	pattern         sqlExpr
	negate          bool
	caseInsensitive bool
	isRegex         bool
}

func (e *sqlLikeExpr) sqlExprLabel() string {
	op := " LIKE ..."
	if e.isRegex {
		op = " RLIKE ..."
	} else if e.caseInsensitive {
		op = " ILIKE ..."
	}
	if e.negate {
		return e.left.sqlExprLabel() + " NOT" + op
	}
	return e.left.sqlExprLabel() + op
}

type sqlCaseWhen struct {
	cond   sqlExpr
	result sqlExpr
}

type sqlCaseExpr struct {
	subject  sqlExpr
	whens    []sqlCaseWhen
	elseExpr sqlExpr
}

func (e *sqlCaseExpr) sqlExprLabel() string {
	return "CASE"
}

type sqlCastExpr struct {
	expr       sqlExpr
	targetType string
}

func (e *sqlCastExpr) sqlExprLabel() string {
	return fmt.Sprintf("CAST(%s AS %s)", e.expr.sqlExprLabel(), strings.ToUpper(e.targetType))
}

type sqlFuncExpr struct {
	name     string
	args     []sqlExpr
	distinct bool
	starArg  bool
}

func (e *sqlFuncExpr) sqlExprLabel() string {
	if e.starArg {
		return fmt.Sprintf("%s(*)", strings.ToUpper(e.name))
	}
	parts := make([]string, len(e.args))
	for i, a := range e.args {
		parts[i] = a.sqlExprLabel()
	}
	prefix := ""
	if e.distinct {
		prefix = "DISTINCT "
	}
	return fmt.Sprintf("%s(%s%s)", strings.ToUpper(e.name), prefix, strings.Join(parts, ", "))
}

type sqlSelectItem struct {
	expr  sqlExpr
	alias string
	star  bool
}

type sqlOrderItem struct {
	expr       sqlExpr
	desc       bool
	nullsFirst *bool
}

type sqlSelectStmt struct {
	distinct bool
	top      int
	items    []sqlSelectItem
	from     string
	where    sqlExpr
	groupBy  []sqlExpr
	having   sqlExpr
	orderBy  []sqlOrderItem
	limit    int
	offset   int
}

type sqlParser struct {
	toks  []sqlToken
	pos   int
	depth int
}

func (p *sqlParser) cur() sqlToken {
	if p.pos >= len(p.toks) {
		return sqlToken{kind: sqlTokEOF}
	}
	return p.toks[p.pos]
}

func (p *sqlParser) matchKw(kw string) bool {
	t := p.cur()
	if t.kind == sqlTokIdent && strings.EqualFold(t.val, kw) {
		p.pos++
		return true
	}
	return false
}

func (p *sqlParser) peekKw(kw string) bool {
	t := p.cur()
	return t.kind == sqlTokIdent && strings.EqualFold(t.val, kw)
}

func (p *sqlParser) parseSelect() (*sqlSelectStmt, error) {
	if !p.matchKw("SELECT") {
		return nil, fmt.Errorf("expected SELECT")
	}
	stmt := &sqlSelectStmt{top: -1, limit: -1, offset: -1}
	if p.matchKw("DISTINCT") {
		stmt.distinct = true
	} else {
		p.matchKw("ALL")
	}
	if p.matchKw("TOP") {
		nt := p.cur()
		if nt.kind != sqlTokNumber {
			return nil, fmt.Errorf("expected integer after TOP")
		}
		p.pos++
		tv, err := strconv.Atoi(nt.val)
		if err != nil || tv < 0 {
			return nil, fmt.Errorf("invalid TOP value [%s]", nt.val)
		}
		stmt.top = tv
	}
	for {
		if p.cur().kind == sqlTokStar {
			p.pos++
			stmt.items = append(stmt.items, sqlSelectItem{expr: &sqlStarExpr{}, star: true})
		} else {
			ex, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			alias := ""
			if p.matchKw("AS") {
				at := p.cur()
				if at.kind != sqlTokIdent && at.kind != sqlTokQuotedIdent && at.kind != sqlTokString {
					return nil, fmt.Errorf("expected alias after AS")
				}
				p.pos++
				alias = at.val
			} else if (p.cur().kind == sqlTokIdent || p.cur().kind == sqlTokQuotedIdent) && !isSQLClauseKeyword(p.cur().val) {
				alias = p.cur().val
				p.pos++
			}
			stmt.items = append(stmt.items, sqlSelectItem{expr: ex, alias: alias})
		}
		if p.cur().kind == sqlTokComma {
			p.pos++
			continue
		}
		break
	}
	if len(stmt.items) == 0 {
		return nil, fmt.Errorf("SELECT list cannot be empty")
	}
	if p.matchKw("FROM") {
		tbl, err := p.parseTableName()
		if err != nil {
			return nil, err
		}
		stmt.from = tbl
		// Optional table alias
		if p.matchKw("AS") {
			if p.cur().kind == sqlTokIdent || p.cur().kind == sqlTokQuotedIdent {
				p.pos++
			}
		} else if (p.cur().kind == sqlTokIdent || p.cur().kind == sqlTokQuotedIdent) && !isSQLClauseKeyword(p.cur().val) {
			p.pos++
		}
	}
	if p.matchKw("WHERE") {
		we, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		stmt.where = we
	}
	if p.matchKw("GROUP") {
		if !p.matchKw("BY") {
			return nil, fmt.Errorf("expected BY after GROUP")
		}
		for {
			ge, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			stmt.groupBy = append(stmt.groupBy, ge)
			if p.cur().kind == sqlTokComma {
				p.pos++
				continue
			}
			break
		}
	}
	if p.matchKw("HAVING") {
		he, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		stmt.having = he
	}
	if p.matchKw("ORDER") {
		if !p.matchKw("BY") {
			return nil, fmt.Errorf("expected BY after ORDER")
		}
		for {
			oe, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			desc := false
			if p.matchKw("DESC") {
				desc = true
			} else {
				p.matchKw("ASC")
			}
			var nf *bool
			if p.matchKw("NULLS") {
				if p.matchKw("FIRST") {
					b := true
					nf = &b
				} else if p.matchKw("LAST") {
					b := false
					nf = &b
				} else {
					return nil, fmt.Errorf("expected FIRST or LAST after NULLS")
				}
			}
			stmt.orderBy = append(stmt.orderBy, sqlOrderItem{expr: oe, desc: desc, nullsFirst: nf})
			if p.cur().kind == sqlTokComma {
				p.pos++
				continue
			}
			break
		}
	}
	for i := 0; i < 3; i++ {
		if p.matchKw("LIMIT") {
			nt := p.cur()
			if nt.kind != sqlTokNumber {
				return nil, fmt.Errorf("expected integer after LIMIT")
			}
			p.pos++
			lv, err := strconv.Atoi(nt.val)
			if err != nil || lv < 0 {
				return nil, fmt.Errorf("invalid LIMIT value [%s]", nt.val)
			}
			stmt.limit = lv
			continue
		}
		if p.matchKw("OFFSET") {
			nt := p.cur()
			if nt.kind != sqlTokNumber {
				return nil, fmt.Errorf("expected integer after OFFSET")
			}
			p.pos++
			ov, err := strconv.Atoi(nt.val)
			if err != nil || ov < 0 {
				return nil, fmt.Errorf("invalid OFFSET value [%s]", nt.val)
			}
			if !p.matchKw("ROWS") {
				p.matchKw("ROW")
			}
			stmt.offset = ov
			continue
		}
		if p.matchKw("FETCH") {
			if !p.matchKw("FIRST") && !p.matchKw("NEXT") {
				return nil, fmt.Errorf("expected FIRST or NEXT after FETCH")
			}
			nt := p.cur()
			if nt.kind != sqlTokNumber {
				return nil, fmt.Errorf("expected integer after FETCH FIRST/NEXT")
			}
			p.pos++
			fv, err := strconv.Atoi(nt.val)
			if err != nil || fv < 0 {
				return nil, fmt.Errorf("invalid FETCH value [%s]", nt.val)
			}
			if !p.matchKw("ROWS") {
				p.matchKw("ROW")
			}
			if !p.matchKw("ONLY") {
				return nil, fmt.Errorf("expected ONLY after FETCH")
			}
			if stmt.limit < 0 || fv < stmt.limit {
				stmt.limit = fv
			}
			continue
		}
		break
	}
	if p.cur().kind != sqlTokEOF {
		return nil, fmt.Errorf("unexpected token [%s]", p.cur().raw)
	}
	return stmt, nil
}

func isSQLClauseKeyword(s string) bool {
	switch strings.ToUpper(s) {
	case "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "JOIN", "INNER", "LEFT", "RIGHT", "WHEN", "THEN", "ELSE", "END":
		return true
	}
	return false
}

func (p *sqlParser) parseTableName() (string, error) {
	t := p.cur()
	if t.kind == sqlTokQuotedIdent || t.kind == sqlTokString {
		p.pos++
		return t.val, nil
	}
	if t.kind == sqlTokIdent || t.kind == sqlTokStar {
		var sb strings.Builder
		sb.WriteString(t.val)
		p.pos++
		for p.cur().kind == sqlTokStar || (p.cur().kind == sqlTokOp && p.cur().val == "-") {
			sb.WriteString(p.cur().val)
			p.pos++
			if p.cur().kind == sqlTokIdent || p.cur().kind == sqlTokNumber || p.cur().kind == sqlTokStar {
				sb.WriteString(p.cur().val)
				p.pos++
			}
		}
		return sb.String(), nil
	}
	return "", fmt.Errorf("expected table name, got [%s]", t.raw)
}

func (p *sqlParser) enterDepth() error {
	p.depth++
	if p.depth > maxExprDepthR74 {
		return fmt.Errorf("SQL expression nesting depth exceeds maximum (%d)", maxExprDepthR74)
	}
	return nil
}

func (p *sqlParser) leaveDepth() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *sqlParser) parseExpr() (sqlExpr, error) {
	if err := p.enterDepth(); err != nil {
		return nil, err
	}
	defer p.leaveDepth()
	return p.parseOr()
}

func (p *sqlParser) parseOr() (sqlExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.matchKw("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &sqlBinaryExpr{op: "OR", left: left, right: right}
	}
	return left, nil
}

func (p *sqlParser) parseAnd() (sqlExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.matchKw("AND") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &sqlBinaryExpr{op: "AND", left: left, right: right}
	}
	return left, nil
}

func (p *sqlParser) parseNot() (sqlExpr, error) {
	if p.matchKw("NOT") {
		if err := p.enterDepth(); err != nil {
			return nil, err
		}
		defer p.leaveDepth()
		sub, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &sqlUnaryExpr{op: "NOT ", sub: sub}, nil
	}
	return p.parsePredicate()
}

func (p *sqlParser) parsePredicate() (sqlExpr, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	if p.matchKw("IS") {
		neg := p.matchKw("NOT")
		if !p.matchKw("NULL") {
			return nil, fmt.Errorf("expected NULL after IS")
		}
		return &sqlIsNullExpr{sub: left, negate: neg}, nil
	}
	negPred := false
	if p.peekKw("NOT") {
		save := p.pos
		p.pos++
		if p.peekKw("IN") || p.peekKw("BETWEEN") || p.peekKw("LIKE") || p.peekKw("ILIKE") || p.peekKw("RLIKE") {
			negPred = true
		} else {
			p.pos = save
		}
	}
	if p.matchKw("IN") {
		if p.cur().kind != sqlTokLParen {
			return nil, fmt.Errorf("expected '(' after IN")
		}
		p.pos++
		var list []sqlExpr
		for p.cur().kind != sqlTokRParen && p.cur().kind != sqlTokEOF {
			item, err := p.parseAdditive()
			if err != nil {
				return nil, err
			}
			list = append(list, item)
			if p.cur().kind == sqlTokComma {
				p.pos++
				continue
			}
			break
		}
		if p.cur().kind != sqlTokRParen {
			return nil, fmt.Errorf("expected ')' after IN list")
		}
		p.pos++
		return &sqlInExpr{left: left, list: list, negate: negPred}, nil
	}
	if p.matchKw("BETWEEN") {
		low, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		if !p.matchKw("AND") {
			return nil, fmt.Errorf("expected AND in BETWEEN predicate")
		}
		high, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return &sqlBetweenExpr{val: left, low: low, high: high, negate: negPred}, nil
	}
	isILIKE := p.matchKw("ILIKE")
	isRLIKE := !isILIKE && p.matchKw("RLIKE")
	if isILIKE || isRLIKE || p.matchKw("LIKE") {
		pat, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return &sqlLikeExpr{left: left, pattern: pat, negate: negPred, caseInsensitive: isILIKE, isRegex: isRLIKE}, nil
	}
	t := p.cur()
	if t.kind == sqlTokOp && (t.val == "=" || t.val == "!=" || t.val == "<" || t.val == "<=" || t.val == ">" || t.val == ">=") {
		p.pos++
		right, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return &sqlBinaryExpr{op: t.val, left: left, right: right}, nil
	}
	return left, nil
}

func (p *sqlParser) parseAdditive() (sqlExpr, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for p.cur().kind == sqlTokOp && (p.cur().val == "+" || p.cur().val == "-") {
		op := p.cur().val
		p.pos++
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = &sqlBinaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *sqlParser) parseMultiplicative() (sqlExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for (p.cur().kind == sqlTokOp && (p.cur().val == "/" || p.cur().val == "%")) || p.cur().kind == sqlTokStar {
		op := p.cur().val
		p.pos++
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &sqlBinaryExpr{op: op, left: left, right: right}
	}
	return left, nil
}

func (p *sqlParser) parseUnary() (sqlExpr, error) {
	if p.cur().kind == sqlTokOp && (p.cur().val == "-" || p.cur().val == "+") {
		if err := p.enterDepth(); err != nil {
			return nil, err
		}
		defer p.leaveDepth()
		op := p.cur().val
		p.pos++
		sub, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &sqlUnaryExpr{op: op, sub: sub}, nil
	}
	return p.parsePrimary()
}

func (p *sqlParser) parsePrimary() (sqlExpr, error) {
	if err := p.enterDepth(); err != nil {
		return nil, err
	}
	defer p.leaveDepth()
	t := p.cur()
	switch t.kind {
	case sqlTokLParen:
		p.pos++
		inner, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != sqlTokRParen {
			return nil, fmt.Errorf("unbalanced '('")
		}
		p.pos++
		return inner, nil
	case sqlTokString:
		p.pos++
		return &sqlLitExpr{val: t.val, raw: t.raw}, nil
	case sqlTokNumber:
		p.pos++
		if iv, err := strconv.ParseInt(t.val, 10, 64); err == nil {
			return &sqlLitExpr{val: iv, raw: t.raw}, nil
		}
		fv, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid number [%s]", t.val)
		}
		return &sqlLitExpr{val: fv, raw: t.raw}, nil
	case sqlTokQuotedIdent:
		p.pos++
		return &sqlColExpr{name: t.val}, nil
	case sqlTokIdent:
		upper := strings.ToUpper(t.val)
		if upper == "NULL" {
			p.pos++
			return &sqlLitExpr{val: nil, raw: "NULL"}, nil
		}
		if upper == "TRUE" {
			p.pos++
			return &sqlLitExpr{val: true, raw: "TRUE"}, nil
		}
		if upper == "FALSE" {
			p.pos++
			return &sqlLitExpr{val: false, raw: "FALSE"}, nil
		}
		if upper == "CASE" {
			p.pos++
			ce := &sqlCaseExpr{}
			if !p.peekKw("WHEN") {
				subj, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				ce.subject = subj
			}
			for p.matchKw("WHEN") {
				condExpr, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				if !p.matchKw("THEN") {
					return nil, fmt.Errorf("expected THEN in CASE expression")
				}
				resExpr, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				ce.whens = append(ce.whens, sqlCaseWhen{cond: condExpr, result: resExpr})
			}
			if len(ce.whens) == 0 {
				return nil, fmt.Errorf("expected WHEN in CASE expression")
			}
			if p.matchKw("ELSE") {
				elExpr, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				ce.elseExpr = elExpr
			}
			if !p.matchKw("END") {
				return nil, fmt.Errorf("expected END in CASE expression")
			}
			return ce, nil
		}
		if upper == "CAST" {
			p.pos++
			if p.cur().kind != sqlTokLParen {
				return nil, fmt.Errorf("expected '(' after CAST")
			}
			p.pos++
			inner, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if !p.matchKw("AS") {
				return nil, fmt.Errorf("expected AS in CAST")
			}
			tt := p.cur()
			if tt.kind != sqlTokIdent && tt.kind != sqlTokQuotedIdent {
				return nil, fmt.Errorf("expected target type after AS in CAST, got [%s]", tt.raw)
			}
			targetType := strings.ToUpper(strings.TrimSpace(tt.val))
			p.pos++
			// Consume optional precision/length e.g. VARCHAR(64) or DECIMAL(10, 2)
			if p.cur().kind == sqlTokLParen {
				depth := 1
				p.pos++
				for p.cur().kind != sqlTokEOF && depth > 0 {
					if p.cur().kind == sqlTokLParen {
						depth++
					} else if p.cur().kind == sqlTokRParen {
						depth--
					}
					p.pos++
				}
			}
			if p.cur().kind != sqlTokRParen {
				return nil, fmt.Errorf("expected ')' in CAST expression")
			}
			p.pos++
			return &sqlCastExpr{expr: inner, targetType: targetType}, nil
		}
		p.pos++
		if p.cur().kind == sqlTokLParen {
			p.pos++
			fn := &sqlFuncExpr{name: upper}
			if p.cur().kind == sqlTokStar {
				p.pos++
				fn.starArg = true
			} else if p.cur().kind != sqlTokRParen {
				if p.matchKw("DISTINCT") {
					fn.distinct = true
				}
				for {
					arg, err := p.parseExpr()
					if err != nil {
						return nil, err
					}
					fn.args = append(fn.args, arg)
					if p.cur().kind == sqlTokComma {
						p.pos++
						continue
					}
					break
				}
			}
			if p.cur().kind != sqlTokRParen {
				return nil, fmt.Errorf("expected ')' in call to %s", upper)
			}
			p.pos++
			return fn, nil
		}
		return &sqlColExpr{name: t.val}, nil
	default:
		return nil, fmt.Errorf("unexpected token [%s]", t.raw)
	}
}

func sqlExprHasAggregate(ex sqlExpr) bool {
	if ex == nil {
		return false
	}
	switch e := ex.(type) {
	case *sqlFuncExpr:
		switch strings.ToUpper(e.name) {
		case "COUNT", "SUM", "AVG", "MIN", "MAX", "STDDEV_POP", "VAR_POP", "PERCENTILE":
			return true
		}
		for _, a := range e.args {
			if sqlExprHasAggregate(a) {
				return true
			}
		}
	case *sqlUnaryExpr:
		return sqlExprHasAggregate(e.sub)
	case *sqlBinaryExpr:
		return sqlExprHasAggregate(e.left) || sqlExprHasAggregate(e.right)
	case *sqlIsNullExpr:
		return sqlExprHasAggregate(e.sub)
	case *sqlInExpr:
		if sqlExprHasAggregate(e.left) {
			return true
		}
		for _, it := range e.list {
			if sqlExprHasAggregate(it) {
				return true
			}
		}
	case *sqlBetweenExpr:
		return sqlExprHasAggregate(e.val) || sqlExprHasAggregate(e.low) || sqlExprHasAggregate(e.high)
	case *sqlLikeExpr:
		return sqlExprHasAggregate(e.left) || sqlExprHasAggregate(e.pattern)
	case *sqlCaseExpr:
		if sqlExprHasAggregate(e.subject) || sqlExprHasAggregate(e.elseExpr) {
			return true
		}
		for _, w := range e.whens {
			if sqlExprHasAggregate(w.cond) || sqlExprHasAggregate(w.result) {
				return true
			}
		}
	case *sqlCastExpr:
		return sqlExprHasAggregate(e.expr)
	}
	return false
}

func evalSQLExprOnRow(ex sqlExpr, row map[string]any, grpRows []map[string]any) any {
	return evalSQLExprOnRowDepthR74(ex, row, grpRows, 0)
}

func evalSQLExprOnRowDepthR74(ex sqlExpr, row map[string]any, grpRows []map[string]any, depth int) any {
	if ex == nil || depth > maxExprDepthR74 {
		return nil
	}
	switch e := ex.(type) {
	case *sqlLitExpr:
		return e.val
	case *sqlColExpr:
		if v := getNestedOrArrayDocValRound63(row, e.name); v != nil {
			return v
		}
		if strings.HasSuffix(e.name, ".keyword") {
			return getNestedOrArrayDocValRound63(row, strings.TrimSuffix(e.name, ".keyword"))
		}
		return nil
	case *sqlUnaryExpr:
		op := strings.TrimSpace(strings.ToUpper(e.op))
		v := evalSQLExprOnRowDepthR74(e.sub, row, grpRows, depth+1)
		if op == "NOT" {
			if v == nil {
				return nil
			}
			b, ok := toSQLBool(v)
			if !ok {
				return nil
			}
			return !b
		}
		if op == "-" {
			if iv, ok := esqlAsInt64Exact(v); ok {
				if iv == math.MinInt64 {
					return nil
				}
				return -iv
			}
			if fv, ok := toESQLNumber(v); ok {
				return -fv
			}
			return nil
		}
		return v
	case *sqlIsNullExpr:
		v := evalSQLExprOnRowDepthR74(e.sub, row, grpRows, depth+1)
		if e.negate {
			return v != nil
		}
		return v == nil
	case *sqlInExpr:
		lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
		if lv == nil {
			return nil
		}
		matched := false
		sawNull := false
		for _, it := range e.list {
			rv := evalSQLExprOnRowDepthR74(it, row, grpRows, depth+1)
			if rv == nil {
				sawNull = true
				continue
			}
			if sqlValuesEqual(lv, rv) {
				matched = true
				break
			}
		}
		if matched {
			return !e.negate
		}
		if sawNull {
			return nil
		}
		return e.negate
	case *sqlBetweenExpr:
		vv := evalSQLExprOnRowDepthR74(e.val, row, grpRows, depth+1)
		lo := evalSQLExprOnRowDepthR74(e.low, row, grpRows, depth+1)
		hi := evalSQLExprOnRowDepthR74(e.high, row, grpRows, depth+1)
		if vv == nil {
			return nil
		}
		if lo != nil && compareESQLValues(vv, lo) < 0 {
			return e.negate
		}
		if hi != nil && compareESQLValues(vv, hi) > 0 {
			return e.negate
		}
		if lo == nil || hi == nil {
			return nil
		}
		return !e.negate
	case *sqlLikeExpr:
		lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
		pv := evalSQLExprOnRowDepthR74(e.pattern, row, grpRows, depth+1)
		if lv == nil || pv == nil {
			return nil
		}
		var matched bool
		if e.isRegex {
			re, err := painless.CompileBoundedRawRegex(`\A(?:` + fmt.Sprintf("%v", pv) + `)\z`)
			if err != nil {
				return false
			}
			matched = re.MatchString(fmt.Sprintf("%v", lv))
		} else {
			matched = matchSQLLikeWithCaseR75(fmt.Sprintf("%v", lv), fmt.Sprintf("%v", pv), e.caseInsensitive)
		}
		if e.negate {
			return !matched
		}
		return matched
	case *sqlCaseExpr:
		if e.subject != nil {
			subj := evalSQLExprOnRowDepthR74(e.subject, row, grpRows, depth+1)
			for _, w := range e.whens {
				wv := evalSQLExprOnRowDepthR74(w.cond, row, grpRows, depth+1)
				if subj != nil && wv != nil && sqlValuesEqual(subj, wv) {
					return evalSQLExprOnRowDepthR74(w.result, row, grpRows, depth+1)
				}
			}
		} else {
			for _, w := range e.whens {
				cv := evalSQLExprOnRowDepthR74(w.cond, row, grpRows, depth+1)
				if b, ok := toSQLBool(cv); ok && b {
					return evalSQLExprOnRowDepthR74(w.result, row, grpRows, depth+1)
				}
			}
		}
		if e.elseExpr != nil {
			return evalSQLExprOnRowDepthR74(e.elseExpr, row, grpRows, depth+1)
		}
		return nil
	case *sqlCastExpr:
		v := evalSQLExprOnRowDepthR74(e.expr, row, grpRows, depth+1)
		return evalSQLCastValueR75(v, e.targetType)
	case *sqlBinaryExpr:
		switch e.op {
		case "AND":
			lb, lok := toSQLBool(evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1))
			rb, rok := toSQLBool(evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1))
			if (lok && !lb) || (rok && !rb) {
				return false
			}
			if lok && rok && lb && rb {
				return true
			}
			return nil
		case "OR":
			lb, lok := toSQLBool(evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1))
			if lok && lb {
				return true
			}
			rb, rok := toSQLBool(evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1))
			if rok && rb {
				return true
			}
			if lok && rok && !lb && !rb {
				return false
			}
			return nil
		case "=", "!=", "<", "<=", ">", ">=":
			lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
			rv := evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1)
			if lv == nil || rv == nil {
				return nil
			}
			switch e.op {
			case "=":
				return sqlValuesEqual(lv, rv)
			case "!=":
				return !sqlValuesEqual(lv, rv)
			case "<":
				return compareESQLValues(lv, rv) < 0
			case "<=":
				return compareESQLValues(lv, rv) <= 0
			case ">":
				return compareESQLValues(lv, rv) > 0
			case ">=":
				return compareESQLValues(lv, rv) >= 0
			}
		case "+", "-", "*", "/", "%":
			lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
			rv := evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1)
			if lv == nil || rv == nil {
				return nil
			}
			li, lInt := esqlAsInt64Exact(lv)
			ri, rInt := esqlAsInt64Exact(rv)
			if lInt && rInt {
				switch e.op {
				case "+":
					if res, ok := checkedAddInt64R94(li, ri); ok {
						return res
					}
					return nil
				case "-":
					if res, ok := checkedSubInt64R94(li, ri); ok {
						return res
					}
					return nil
				case "*":
					if res, ok := checkedMulInt64R94(li, ri); ok {
						return res
					}
					return nil
				case "/":
					if ri == 0 || (li == math.MinInt64 && ri == -1) {
						return nil
					}
					return li / ri
				case "%":
					if ri == 0 {
						return nil
					}
					return li % ri
				}
			}
			lf, lok := toESQLNumber(lv)
			rf, rok := toESQLNumber(rv)
			if !lok || !rok {
				return nil
			}
			var fRes float64
			switch e.op {
			case "+":
				fRes = lf + rf
			case "-":
				fRes = lf - rf
			case "*":
				fRes = lf * rf
			case "/":
				if rf == 0 {
					return nil
				}
				if lInt && rInt && li%ri == 0 {
					if li == math.MinInt64 && ri == -1 {
						return nil
					}
					return li / ri
				}
				fRes = lf / rf
			case "%":
				if rf == 0 {
					return nil
				}
				fRes = math.Mod(lf, rf)
			default:
				return nil
			}
			if math.IsNaN(fRes) || math.IsInf(fRes, 0) {
				return nil
			}
			return fRes
		}
	case *sqlFuncExpr:
		fn := strings.ToUpper(e.name)
		switch fn {
		case "COUNT":
			if e.starArg {
				return int64(len(grpRows))
			}
			if len(e.args) == 0 {
				return int64(0)
			}
			if e.distinct {
				seen := make(map[string]bool)
				for _, gr := range grpRows {
					v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
					if v != nil {
						seen[canonicalGroupKeyR84(v)] = true
					}
				}
				return int64(len(seen))
			}
			var c int64
			for _, gr := range grpRows {
				if evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1) != nil {
					c++
				}
			}
			return c
		case "SUM":
			if len(e.args) == 0 {
				return nil
			}
			hasVal := false
			allInt := true
			var sumI int64
			var sumF float64
			var seen map[string]struct{}
			if e.distinct {
				seen = make(map[string]struct{})
			}
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if v == nil {
					continue
				}
				if seen != nil {
					gk := canonicalGroupKeyR84(v)
					if _, dup := seen[gk]; dup {
						continue
					}
					seen[gk] = struct{}{}
				}
				if iv, ok := esqlAsInt64Exact(v); ok {
					hasVal = true
					if allInt {
						if next, okAdd := checkedAddInt64R94(sumI, iv); okAdd {
							sumI = next
						} else {
							allInt = false
						}
					}
					sumF += float64(iv)
				} else if fv, ok := toESQLNumber(v); ok {
					hasVal = true
					allInt = false
					sumF += fv
				}
			}
			if !hasVal {
				return nil
			}
			if allInt {
				return sumI
			}
			if math.IsNaN(sumF) || math.IsInf(sumF, 0) {
				return nil
			}
			return sumF
		case "AVG", "STDDEV_POP", "VAR_POP":
			if len(e.args) == 0 {
				return nil
			}
			var vals []float64
			var sumF float64
			var seen map[string]struct{}
			if e.distinct {
				seen = make(map[string]struct{})
			}
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if v == nil {
					continue
				}
				if seen != nil {
					gk := canonicalGroupKeyR84(v)
					if _, dup := seen[gk]; dup {
						continue
					}
					seen[gk] = struct{}{}
				}
				if fv, ok := toESQLNumber(v); ok {
					vals = append(vals, fv)
					sumF += fv
				}
			}
			cnt := len(vals)
			if cnt == 0 {
				return nil
			}
			mean := sumF / float64(cnt)
			if math.IsNaN(mean) || math.IsInf(mean, 0) {
				return nil
			}
			if fn == "AVG" {
				return mean
			}
			var sqDiff float64
			for _, v := range vals {
				d := v - mean
				sqDiff += d * d
			}
			variance := sqDiff / float64(cnt)
			if math.IsNaN(variance) || math.IsInf(variance, 0) {
				return nil
			}
			if fn == "VAR_POP" {
				return variance
			}
			std := math.Sqrt(variance)
			if math.IsNaN(std) || math.IsInf(std, 0) {
				return nil
			}
			return std
		case "PERCENTILE":
			if len(e.args) < 2 {
				return nil
			}
			pctV, okPct := toESQLNumber(evalSQLExprOnRowDepthR74(e.args[1], row, grpRows, depth+1))
			if !okPct || pctV < 0 || pctV > 100 {
				return nil
			}
			var vals []float64
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if fv, ok := toESQLNumber(v); ok {
					vals = append(vals, fv)
				}
			}
			if len(vals) == 0 {
				return nil
			}
			sort.Float64s(vals)
			return computeRuntimeInterpolatedPercentile(vals, pctV)
		case "MIN", "MAX":
			if len(e.args) == 0 {
				return nil
			}
			var best any
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if v == nil {
					continue
				}
				if best == nil {
					best = v
					continue
				}
				cmp := compareESQLValues(v, best)
				if (fn == "MIN" && cmp < 0) || (fn == "MAX" && cmp > 0) {
					best = v
				}
			}
			return best
		case "MATCH":
			if len(e.args) == 1 {
				qv := evalSQLExprOnRowDepthR74(e.args[0], row, grpRows, depth+1)
				if qv == nil {
					return false
				}
				return evalSQLQueryStringOnRowR75(fmt.Sprintf("%v", qv), row)
			}
			if len(e.args) >= 2 {
				fv := evalSQLExprOnRowDepthR74(e.args[0], row, grpRows, depth+1)
				qv := evalSQLExprOnRowDepthR74(e.args[1], row, grpRows, depth+1)
				return evalSQLMatchFieldQueryR75(fv, qv)
			}
			return false
		case "QUERY":
			if len(e.args) >= 1 {
				qv := evalSQLExprOnRowDepthR74(e.args[0], row, grpRows, depth+1)
				if qv == nil {
					return false
				}
				return evalSQLQueryStringOnRowR75(fmt.Sprintf("%v", qv), row)
			}
			return false
		default:
			evalArgs := make([]any, len(e.args))
			for i, a := range e.args {
				evalArgs[i] = evalSQLExprOnRowDepthR74(a, row, grpRows, depth+1)
			}
			return evalSQLScalarFunc(fn, evalArgs)
		}
	}
	return nil
}

func evalSQLScalarFunc(fn string, args []any) any {
	switch fn {
	case "LOWER", "LCASE":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToLower(fmt.Sprintf("%v", args[0]))
	case "UPPER", "UCASE":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.ToUpper(fmt.Sprintf("%v", args[0]))
	case "LENGTH", "CHAR_LENGTH", "CHARACTER_LENGTH":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return int64(utf8.RuneCountInString(fmt.Sprintf("%v", args[0])))
	case "CONCAT":
		var sb strings.Builder
		for _, a := range args {
			if a == nil {
				return nil
			}
			_, _ = fmt.Fprintf(&sb, "%v", a)
		}
		return sb.String()
	case "SUBSTRING", "SUBSTR":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil
		}
		if len(args) >= 3 && args[2] == nil {
			return nil
		}
		runes := []rune(fmt.Sprintf("%v", args[0]))
		start, ok := toInt64(args[1])
		if !ok {
			return nil
		}
		// SQL SUBSTRING is 1-based; negative start counts from the end (ES SQL / ES|QL).
		var idx int
		if start > 0 {
			if start-1 >= int64(len(runes)) {
				return ""
			}
			idx = int(start - 1)
		} else if start == 0 {
			idx = 0
		} else {
			if start < -int64(len(runes)) {
				return ""
			}
			if start == -int64(len(runes)) {
				idx = 0
			} else {
				idx = len(runes) + int(start)
			}
		}
		if idx >= len(runes) {
			return ""
		}
		if len(args) >= 3 {
			ln, okL := toInt64(args[2])
			if !okL || ln <= 0 {
				return ""
			}
			rem := len(runes) - idx
			if ln > int64(rem) {
				ln = int64(rem)
			}
			end := idx + int(ln)
			return string(runes[idx:end])
		}
		return string(runes[idx:])
	case "TRIM":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.TrimSpace(fmt.Sprintf("%v", args[0]))
	case "LTRIM":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.TrimLeftFunc(fmt.Sprintf("%v", args[0]), unicode.IsSpace)
	case "RTRIM":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		return strings.TrimRightFunc(fmt.Sprintf("%v", args[0]), unicode.IsSpace)
	case "COALESCE", "IFNULL":
		for _, a := range args {
			if a != nil {
				return a
			}
		}
		return nil
	case "ROUND":
		return evalESQLFunc("ROUND", args)
	case "ABS":
		return evalESQLFunc("ABS", args)
	case "LOCATE":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil
		}
		// ES SQL defines LOCATE(substring, string [, start]); ES|QL defines LOCATE(string, substring [, start]).
		swapped := make([]any, len(args))
		copy(swapped, args)
		swapped[0], swapped[1] = args[1], args[0]
		return evalESQLFunc("LOCATE", swapped)
	case "REPLACE":
		if len(args) < 3 || args[0] == nil || args[1] == nil || args[2] == nil {
			return nil
		}
		return strings.ReplaceAll(fmt.Sprint(args[0]), fmt.Sprint(args[1]), fmt.Sprint(args[2]))
	case "FLOOR":
		return evalESQLFunc("FLOOR", args)
	case "CEIL", "CEILING":
		return evalESQLFunc("CEIL", args)
	case "SQRT":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		if fv, ok := toESQLNumber(args[0]); ok && fv >= 0 {
			return math.Sqrt(fv)
		}
		return nil
	case "MOD":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil
		}
		if li, ok1 := esqlAsInt64Exact(args[0]); ok1 {
			if ri, ok2 := esqlAsInt64Exact(args[1]); ok2 && ri != 0 {
				return li % ri
			}
		}
		if lf, ok1 := toESQLNumber(args[0]); ok1 {
			if rf, ok2 := toESQLNumber(args[1]); ok2 && rf != 0 {
				res := math.Mod(lf, rf)
				if math.IsNaN(res) || math.IsInf(res, 0) {
					return nil
				}
				return res
			}
		}
		return nil
	case "HISTOGRAM", "BUCKET":
		v, _ := evalBucketOrHistogramR74(args)
		return v
	}
	return evalESQLFunc(fn, args)
}

func normalizeBucketDateUnitR74(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "1M" || trimmed == "M" {
		return "1M"
	}
	fields := strings.Fields(strings.ToLower(trimmed))
	if len(fields) == 2 {
		n := fields[0]
		u := fields[1]
		switch u {
		case "y", "yr", "yrs", "year", "years":
			return n + "y"
		case "quarter", "quarters":
			return n + "q"
		case "month", "months", "mo", "mos":
			if n == "1" {
				return "1M"
			}
			return n + "month"
		case "w", "wk", "wks", "week", "weeks":
			return n + "w"
		case "d", "day", "days":
			return n + "d"
		case "h", "hr", "hrs", "hour", "hours":
			return n + "h"
		case "m", "min", "mins", "minute", "minutes":
			return n + "m"
		case "s", "sec", "secs", "second", "seconds":
			return n + "s"
		case "ms", "millisecond", "milliseconds":
			return n + "ms"
		}
	}
	return trimmed
}

func evalBucketOrHistogramR74(args []any) (any, bool) {
	if len(args) < 2 || args[0] == nil || args[1] == nil {
		return nil, true
	}
	if ai, okA := esqlAsInt64Exact(args[0]); okA {
		if bi, okB := esqlAsInt64Exact(args[1]); okB && bi > 0 {
			q := ai / bi
			if (ai^bi) < 0 && ai%bi != 0 {
				if q == math.MinInt64 {
					return nil, true
				}
				q--
			}
			if q < math.MinInt64/bi {
				return nil, true
			}
			return q * bi, true
		}
	}
	if fv, okF := toESQLNumber(args[0]); okF {
		if iv, okI := toESQLNumber(args[1]); okI && iv > 0 && !math.IsInf(iv, 0) && !math.IsNaN(iv) && !math.IsInf(fv, 0) && !math.IsNaN(fv) {
			bucket := math.Floor(fv/iv) * iv
			return bucket, true
		}
	}
	if _, okD := parseESQLDateTime(args[0]); okD {
		unit := normalizeBucketDateUnitR74(fmt.Sprintf("%v", args[1]))
		return evalESQLFuncRound57("DATE_TRUNC", []any{unit, args[0]})
	}
	return nil, true
}

func sqlSelectAliasExprMapR74(items []sqlSelectItem) map[string]sqlExpr {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]sqlExpr, len(items))
	for _, it := range items {
		if it.alias != "" && it.expr != nil {
			out[it.alias] = it.expr
		}
	}
	return out
}

func resolveSQLAliasExprR74(e sqlExpr, aliasMap map[string]sqlExpr) sqlExpr {
	if c, ok := e.(*sqlColExpr); ok && c != nil && aliasMap != nil {
		if target := aliasMap[c.name]; target != nil {
			return target
		}
	}
	return e
}

func canonicalGroupKeyR84(v any) string {
	switch n := v.(type) {
	case int:
		return fmt.Sprintf("num_i:%d;", n)
	case int32:
		return fmt.Sprintf("num_i:%d;", n)
	case int64:
		return fmt.Sprintf("num_i:%d;", n)
	case uint64:
		if n <= math.MaxInt64 {
			return fmt.Sprintf("num_i:%d;", n)
		}
		return fmt.Sprintf("num_u:%d;", n)
	case float32:
		f := float64(n)
		if !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && f >= -9223372036854775808.0 && f < 9223372036854775808.0 {
			return fmt.Sprintf("num_i:%d;", int64(f))
		}
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) && math.Trunc(n) == n && n >= -9223372036854775808.0 && n < 9223372036854775808.0 {
			return fmt.Sprintf("num_i:%d;", int64(n))
		}
	case json.Number:
		if iv, err := n.Int64(); err == nil {
			return fmt.Sprintf("num_i:%d;", iv)
		}
		if uv, err := strconv.ParseUint(n.String(), 10, 64); err == nil {
			return fmt.Sprintf("num_u:%d;", uv)
		}
		if fv, err := n.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && math.Trunc(fv) == fv && fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
			return fmt.Sprintf("num_i:%d;", int64(fv))
		}
	}
	s := fmt.Sprintf("%v", v)
	return fmt.Sprintf("%T:%d:%s;", v, len(s), s)
}

func sqlValuesEqual(a, b any) bool {
	if as, okA := a.(string); okA {
		if bs, okB := b.(string); okB {
			return as == bs
		}
	}
	if ai, okA := esqlAsInt64Exact(a); okA {
		if bi, okB := esqlAsInt64Exact(b); okB {
			return ai == bi
		}
		if bu, okB := b.(uint64); okB {
			return ai >= 0 && uint64(ai) == bu
		}
		if bf, okB := b.(float64); okB {
			return compareInt64Float64ExactR87(ai, bf) == 0
		}
	}
	if au, okA := a.(uint64); okA {
		if bu, okB := b.(uint64); okB {
			return au == bu
		}
		if bi, okB := esqlAsInt64Exact(b); okB {
			return bi >= 0 && au == uint64(bi)
		}
		if bf, okB := b.(float64); okB {
			return compareUint64Float64ExactR87(au, bf) == 0
		}
	}
	if af, okA := a.(float64); okA {
		if bi, okB := esqlAsInt64Exact(b); okB {
			return compareInt64Float64ExactR87(bi, af) == 0
		}
		if bu, okB := b.(uint64); okB {
			return compareUint64Float64ExactR87(bu, af) == 0
		}
	}
	if af, okA := toESQLNumber(a); okA {
		if bf, okB := toESQLNumber(b); okB {
			return af == bf
		}
	}
	if ab, okA := a.(bool); okA {
		if bb, okB := b.(bool); okB {
			return ab == bb
		}
	}
	// Multi-valued doc field equality: match if any element matches (symmetrical).
	if arr, ok := a.([]any); ok {
		for _, el := range arr {
			if sqlValuesEqual(el, b) {
				return true
			}
		}
		return false
	}
	if arr, ok := b.([]any); ok {
		for _, el := range arr {
			if sqlValuesEqual(a, el) {
				return true
			}
		}
		return false
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func toSQLBool(v any) (bool, bool) {
	if v == nil {
		return false, false
	}
	if b, ok := v.(bool); ok {
		return b, true
	}
	return false, false
}

func matchSQLLikeExact(val, pattern string) bool {
	return matchSQLLikeWithCaseR75(val, pattern, false)
}

func matchSQLLikeWithCaseR75(val, pattern string, caseInsensitive bool) bool {
	var rb strings.Builder
	if caseInsensitive {
		rb.WriteString("^(?is)")
	} else {
		rb.WriteString("^(?s)")
	}
	for i := 0; i < len(pattern); {
		r, sz := utf8.DecodeRuneInString(pattern[i:])
		if r == '\\' && i+sz < len(pattern) {
			nr, nsz := utf8.DecodeRuneInString(pattern[i+sz:])
			rb.WriteString(regexp.QuoteMeta(string(nr)))
			i += sz + nsz
			continue
		}
		switch r {
		case '%':
			rb.WriteString(".*")
		case '_':
			rb.WriteString(".")
		default:
			rb.WriteString(regexp.QuoteMeta(string(r)))
		}
		i += sz
	}
	rb.WriteString("$")
	re, err := painless.CompileBoundedRawRegex(rb.String())
	return err == nil && re.MatchString(val)
}

func evalSQLCastValueR75(v any, targetType string) any {
	if v == nil {
		return nil
	}
	switch strings.ToUpper(strings.TrimSpace(targetType)) {
	case "INT", "INTEGER", "BIGINT", "LONG", "SMALLINT", "TINYINT", "SHORT", "BYTE":
		tt := strings.ToUpper(strings.TrimSpace(targetType))
		clampIntRange := func(iv int64) any {
			switch tt {
			case "INT", "INTEGER":
				if iv < math.MinInt32 || iv > math.MaxInt32 {
					return nil
				}
			case "SMALLINT", "SHORT":
				if iv < math.MinInt16 || iv > math.MaxInt16 {
					return nil
				}
			case "TINYINT", "BYTE":
				if iv < math.MinInt8 || iv > math.MaxInt8 {
					return nil
				}
			}
			return iv
		}
		if iv, ok := esqlAsInt64Exact(v); ok {
			return clampIntRange(iv)
		}
		if fv, ok := toESQLNumber(v); ok {
			if iv, okI := floatToFiniteInt64R92(fv); okI {
				return clampIntRange(iv)
			}
			return nil
		}
		if b, ok := v.(bool); ok {
			if b {
				return int64(1)
			}
			return int64(0)
		}
		if iv, err := strconv.ParseInt(strings.TrimSpace(fmt.Sprintf("%v", v)), 10, 64); err == nil {
			return clampIntRange(iv)
		}
		if fv, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprintf("%v", v)), 64); err == nil {
			if iv, okI := floatToFiniteInt64R92(fv); okI {
				return clampIntRange(iv)
			}
		}
		return nil
	case "DOUBLE", "FLOAT", "REAL", "NUMERIC", "DECIMAL":
		if fv, ok := toESQLNumber(v); ok {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil
			}
			return fv
		}
		if fv, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprintf("%v", v)), 64); err == nil {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil
			}
			return fv
		}
		return nil
	case "VARCHAR", "CHAR", "TEXT", "STRING", "KEYWORD":
		return fmt.Sprintf("%v", v)
	case "BOOLEAN", "BOOL":
		if b, ok := v.(bool); ok {
			return b
		}
		if fv, ok := toESQLNumber(v); ok {
			return fv != 0
		}
		s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
		switch s {
		case "true", "1", "t", "yes":
			return true
		case "false", "0", "f", "no":
			return false
		}
		return nil
	case "TIMESTAMP", "DATETIME", "DATE":
		if t, ok := parseESQLDateTime(v); ok {
			if strings.ToUpper(strings.TrimSpace(targetType)) == "DATE" {
				return t.UTC().Format("2006-01-02")
			}
			return t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
		return nil
	default:
		return v
	}
}

func sqlCollectRowTextValuesR75(v any) []string {
	switch tv := v.(type) {
	case nil:
		return nil
	case string:
		return []string{strings.ToLower(tv)}
	case []any:
		var out []string
		for _, el := range tv {
			out = append(out, sqlCollectRowTextValuesR75(el)...)
		}
		return out
	case []string:
		out := make([]string, 0, len(tv))
		for _, el := range tv {
			out = append(out, strings.ToLower(el))
		}
		return out
	default:
		return []string{strings.ToLower(fmt.Sprintf("%v", tv))}
	}
}

func sqlTextMatchesTokensR75(texts []string, queryLower string) bool {
	if len(texts) == 0 || queryLower == "" {
		return false
	}
	trimmed := strings.TrimSpace(queryLower)
	if len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')) {
		phrase := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		for _, txt := range texts {
			if strings.Contains(txt, phrase) {
				return true
			}
		}
		return false
	}
	tokens := strings.Fields(trimmed)
	if len(tokens) == 0 {
		return false
	}
	for _, txt := range texts {
		for _, tok := range tokens {
			tok = strings.Trim(tok, `"'+-()`)
			if tok != "" && strings.Contains(txt, tok) {
				return true
			}
		}
	}
	return false
}

func evalSQLMatchFieldQueryR75(fieldVal, queryVal any) bool {
	if fieldVal == nil || queryVal == nil {
		return false
	}
	qStr := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", queryVal)))
	return sqlTextMatchesTokensR75(sqlCollectRowTextValuesR75(fieldVal), qStr)
}

func evalSQLQueryStringOnRowR75(qStr string, row map[string]any) bool {
	if len(row) == 0 {
		return false
	}
	q := strings.TrimSpace(qStr)
	if q == "" {
		return false
	}
	if q == "*" {
		return true
	}
	// Evaluate top-level OR disjunctions; within each OR branch, split AND conjunctions.
	orParts := splitSQLKeywordTopLevelR75(q, "OR")
	for _, orPart := range orParts {
		andParts := splitSQLKeywordTopLevelR75(orPart, "AND")
		allMatch := true
		for _, term := range andParts {
			term = strings.TrimSpace(term)
			if term == "" {
				continue
			}
			neg := false
			if len(term) > 4 && strings.EqualFold(term[:4], "NOT ") {
				neg = true
				term = strings.TrimSpace(term[4:])
			}
			var hit bool
			if colon := strings.IndexByte(term, ':'); colon > 0 {
				fName := strings.TrimSpace(term[:colon])
				pat := strings.ToLower(strings.Trim(strings.TrimSpace(term[colon+1:]), `"`))
				val := getNestedOrArrayDocValRound63(row, fName)
				if strings.ContainsAny(pat, "*?") {
					for _, txt := range sqlCollectRowTextValuesR75(val) {
						if matchSQLLikeWithCaseR75(txt, strings.ReplaceAll(strings.ReplaceAll(pat, "*", "%"), "?", "_"), true) {
							hit = true
							break
						}
					}
				} else {
					hit = sqlTextMatchesTokensR75(sqlCollectRowTextValuesR75(val), pat)
				}
			} else {
				var allTexts []string
				for _, rv := range row {
					allTexts = append(allTexts, sqlCollectRowTextValuesR75(rv)...)
				}
				hit = sqlTextMatchesTokensR75(allTexts, strings.ToLower(term))
			}
			if neg {
				hit = !hit
			}
			if !hit {
				allMatch = false
				break
			}
		}
		if allMatch {
			return true
		}
	}
	return false
}

func splitSQLKeywordTopLevelR75(s, kw string) []string {
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	depth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' && depth > 0 {
			depth--
		}
		if depth == 0 && i+len(kw) <= len(s) && s[i:i+len(kw)] == kw {
			prevOK := i == 0 || unicode.IsSpace(rune(s[i-1]))
			nextOK := i+len(kw) == len(s) || unicode.IsSpace(rune(s[i+len(kw)]))
			if prevOK && nextOK {
				out = append(out, strings.TrimSpace(cur.String()))
				cur.Reset()
				i += len(kw) - 1
				continue
			}
		}
		cur.WriteByte(ch)
	}
	if strings.TrimSpace(cur.String()) != "" || len(out) > 0 {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

func mapESFieldTypeToSQLAndMapping(esType string) (string, string) {
	s := strings.ToLower(strings.TrimSpace(esType))
	switch s {
	case "keyword", "constant_keyword", "wildcard":
		return "VARCHAR", s
	case "text", "match_only_text", "search_as_you_type":
		return "VARCHAR", s
	case "long", "unsigned_long":
		return "BIGINT", s
	case "integer", "int":
		return "INTEGER", "integer"
	case "short":
		return "SMALLINT", "short"
	case "byte":
		return "TINYINT", "byte"
	case "double":
		return "DOUBLE", "double"
	case "float", "half_float", "scaled_float":
		return "REAL", s
	case "boolean", "bool":
		return "BOOLEAN", "boolean"
	case "date", "date_nanos":
		return "TIMESTAMP", s
	case "ip":
		return "VARCHAR", "ip"
	case "geo_point":
		return "GEOMETRY", "geo_point"
	case "geo_shape":
		return "GEOMETRY", "geo_shape"
	default:
		if s == "" {
			return "VARCHAR", "keyword"
		}
		return "VARCHAR", s
	}
}

var supportedSQLFunctionsCatalog = []struct {
	name string
	kind string
}{
	{"ABS", "SCALAR"},
	{"AVG", "AGGREGATE"},
	{"CEIL", "SCALAR"},
	{"CEILING", "SCALAR"},
	{"CHAR_LENGTH", "SCALAR"},
	{"COALESCE", "SCALAR"},
	{"CONCAT", "SCALAR"},
	{"COUNT", "AGGREGATE"},
	{"FLOOR", "SCALAR"},
	{"IFNULL", "SCALAR"},
	{"LCASE", "SCALAR"},
	{"LENGTH", "SCALAR"},
	{"LOWER", "SCALAR"},
	{"LTRIM", "SCALAR"},
	{"MAX", "AGGREGATE"},
	{"MIN", "AGGREGATE"},
	{"MOD", "SCALAR"},
	{"ROUND", "SCALAR"},
	{"RTRIM", "SCALAR"},
	{"SQRT", "SCALAR"},
	{"SUBSTR", "SCALAR"},
	{"SUBSTRING", "SCALAR"},
	{"SUM", "AGGREGATE"},
	{"TRIM", "SCALAR"},
	{"UCASE", "SCALAR"},
	{"UPPER", "SCALAR"},
}

func translateSQLWhereToDSL(ex sqlExpr) map[string]any {
	if ex == nil {
		return map[string]any{"match_all": map[string]any{}}
	}
	switch e := ex.(type) {
	case *sqlBinaryExpr:
		switch e.op {
		case "AND":
			return map[string]any{
				"bool": map[string]any{
					"must": []any{translateSQLWhereToDSL(e.left), translateSQLWhereToDSL(e.right)},
				},
			}
		case "OR":
			return map[string]any{
				"bool": map[string]any{
					"should":               []any{translateSQLWhereToDSL(e.left), translateSQLWhereToDSL(e.right)},
					"minimum_should_match": 1,
				},
			}
		case "=", "!=", "<", "<=", ">", ">=":
			if col, okC := e.left.(*sqlColExpr); okC {
				if lit, okL := e.right.(*sqlLitExpr); okL && lit.val != nil {
					switch e.op {
					case "=":
						return map[string]any{"term": map[string]any{col.name: map[string]any{"value": lit.val}}}
					case "!=":
						return map[string]any{"bool": map[string]any{"must_not": []any{map[string]any{"term": map[string]any{col.name: map[string]any{"value": lit.val}}}}}}
					case "<":
						return map[string]any{"range": map[string]any{col.name: map[string]any{"lt": lit.val}}}
					case "<=":
						return map[string]any{"range": map[string]any{col.name: map[string]any{"lte": lit.val}}}
					case ">":
						return map[string]any{"range": map[string]any{col.name: map[string]any{"gt": lit.val}}}
					case ">=":
						return map[string]any{"range": map[string]any{col.name: map[string]any{"gte": lit.val}}}
					}
				}
			}
		}
	case *sqlUnaryExpr:
		if strings.TrimSpace(strings.ToUpper(e.op)) == "NOT" {
			return map[string]any{
				"bool": map[string]any{
					"must_not": []any{translateSQLWhereToDSL(e.sub)},
				},
			}
		}
	case *sqlIsNullExpr:
		if col, okC := e.sub.(*sqlColExpr); okC {
			existsQ := map[string]any{"exists": map[string]any{"field": col.name}}
			if e.negate {
				return existsQ
			}
			return map[string]any{"bool": map[string]any{"must_not": []any{existsQ}}}
		}
	case *sqlInExpr:
		if col, okC := e.left.(*sqlColExpr); okC {
			var vals []any
			for _, it := range e.list {
				if lit, okL := it.(*sqlLitExpr); okL && lit.val != nil {
					vals = append(vals, lit.val)
				}
			}
			termsQ := map[string]any{"terms": map[string]any{col.name: vals}}
			if e.negate {
				return map[string]any{"bool": map[string]any{"must_not": []any{termsQ}}}
			}
			return termsQ
		}
	case *sqlBetweenExpr:
		if col, okC := e.val.(*sqlColExpr); okC {
			lo, ok1 := e.low.(*sqlLitExpr)
			hi, ok2 := e.high.(*sqlLitExpr)
			if ok1 && ok2 {
				rq := map[string]any{"range": map[string]any{col.name: map[string]any{"gte": lo.val, "lte": hi.val}}}
				if e.negate {
					return map[string]any{"bool": map[string]any{"must_not": []any{rq}}}
				}
				return rq
			}
		}
	case *sqlLikeExpr:
		if col, okC := e.left.(*sqlColExpr); okC {
			if pat, okP := e.pattern.(*sqlLitExpr); okP && pat.val != nil {
				if e.isRegex {
					rxQ := map[string]any{"regexp": map[string]any{col.name: map[string]any{"value": fmt.Sprintf("%v", pat.val)}}}
					if e.negate {
						return map[string]any{"bool": map[string]any{"must_not": []any{rxQ}}}
					}
					return rxQ
				}
				wc := strings.ReplaceAll(strings.ReplaceAll(fmt.Sprintf("%v", pat.val), "%", "*"), "_", "?")
				wcBody := map[string]any{"wildcard": wc}
				if e.caseInsensitive {
					wcBody["case_insensitive"] = true
				}
				wq := map[string]any{"wildcard": map[string]any{col.name: wcBody}}
				if e.negate {
					return map[string]any{"bool": map[string]any{"must_not": []any{wq}}}
				}
				return wq
			}
		}
	case *sqlFuncExpr:
		upFn := strings.ToUpper(strings.TrimSpace(e.name))
		switch upFn {
		case "MATCH":
			if len(e.args) == 1 {
				if qLit, okQ := e.args[0].(*sqlLitExpr); okQ && qLit.val != nil {
					return map[string]any{"query_string": map[string]any{"query": fmt.Sprintf("%v", qLit.val)}}
				}
			} else if len(e.args) >= 2 {
				var fieldName string
				switch fNode := e.args[0].(type) {
				case *sqlColExpr:
					fieldName = fNode.name
				case *sqlLitExpr:
					if fNode.val != nil {
						fieldName = fmt.Sprintf("%v", fNode.val)
					}
				}
				if qLit, okQ := e.args[1].(*sqlLitExpr); okQ && fieldName != "" && qLit.val != nil {
					return map[string]any{"match": map[string]any{fieldName: fmt.Sprintf("%v", qLit.val)}}
				}
			}
		case "QUERY":
			if len(e.args) >= 1 {
				if qLit, okQ := e.args[0].(*sqlLitExpr); okQ && qLit.val != nil {
					return map[string]any{"query_string": map[string]any{"query": fmt.Sprintf("%v", qLit.val)}}
				}
			}
		}
	}
	return map[string]any{"match_all": map[string]any{}}
}

func (s *Server) handleSQLTranslateRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	queryStr, _ := body["query"].(string)
	queryStr = strings.TrimSpace(queryStr)
	if queryStr == "" {
		writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [query] cannot be empty")
		return
	}
	params, _ := body["params"].([]any)
	boundQ, err := substituteSQLParams(queryStr, params)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "verification_exception", err.Error())
		return
	}
	toks, err := tokenizeRound57SQL(boundQ)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	p := &sqlParser{toks: toks}
	stmt, err := p.parseSelect()
	if err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	var authTargets []string
	if fromTarget := strings.TrimSpace(stmt.from); fromTarget != "" {
		targets := s.resolveTargetIndices(fromTarget)
		if len(targets) == 0 && !hasExclusionOrWildcard(fromTarget) {
			targets = []string{s.resolveIndexName(fromTarget)}
		}
		var rbacSt int
		var rbacET, rbacER string
		authTargets, rbacSt, rbacET, rbacER = s.filterAuthorizedTargetsStatusR68(r, fromTarget, targets, []string{"read", "manage", "all"})
		if rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
	}
	fetchSize := 1000
	if fs, okF := toInt64(body["fetch_size"]); okF && fs > 0 {
		fetchSize = int(fs)
	}
	sizeVal := fetchSize
	if stmt.top >= 0 && stmt.top < sizeVal {
		sizeVal = stmt.top
	}
	if stmt.limit >= 0 && stmt.limit < sizeVal {
		sizeVal = stmt.limit
	}
	hasFilter := false
	schemaTarget := ""
	if len(authTargets) > 0 {
		schemaTarget = strings.Join(authTargets, ",")
	}
	var mappedFields map[string]string
	var pushdownFieldTypes map[string]string
	if schemaTarget != "" {
		mappedFields = resolveSQLTableMappedFieldsRound63(s, r.Context(), schemaTarget)
		pushdownFieldTypes = resolveSQLPushdownFieldTypesR74(s, r.Context(), schemaTarget)
	}
	if len(authTargets) > 0 {
		if flsRules := s.effectiveFLSRulesForTargetsR73(r, authTargets, stmt.from); len(flsRules) > 0 {
			for fn := range mappedFields {
				if aggFieldDeniedByFLSRulesR69(fn, authTargets, flsRules) {
					delete(mappedFields, fn)
				}
			}
			for fn := range pushdownFieldTypes {
				if aggFieldDeniedByFLSRulesR69(fn, authTargets, flsRules) {
					delete(pushdownFieldTypes, fn)
				}
			}
		}
	}
	var whereDSL map[string]any
	if stmt.where != nil {
		if pushedClauses, fullPush := translateSQLExprToESDSLR72(stmt.where, pushdownFieldTypes); fullPush && len(pushedClauses) > 0 {
			if m, okM := combineESQueryANDR72(pushedClauses, true).(map[string]any); okM {
				whereDSL = m
			} else {
				whereDSL = translateSQLWhereToDSL(stmt.where)
			}
		} else {
			whereDSL = translateSQLWhereToDSL(stmt.where)
		}
	}
	if filterMap, okF := body["filter"].(map[string]any); okF && len(filterMap) > 0 {
		hasFilter = true
		if stmt.where == nil {
			whereDSL = filterMap
		} else {
			whereDSL = map[string]any{
				"bool": map[string]any{
					"must":   []any{whereDSL},
					"filter": []any{filterMap},
				},
			}
		}
	}
	hasAgg := len(stmt.groupBy) > 0
	var selectFields []any
	hasStar := false
	aliasMap := sqlSelectAliasExprMapR74(stmt.items)
	for _, it := range stmt.items {
		if it.star {
			hasStar = true
		} else if sqlExprHasAggregate(it.expr) {
			hasAgg = true
		} else if col, okC := it.expr.(*sqlColExpr); okC {
			selectFields = append(selectFields, map[string]any{"field": col.name})
		}
	}
	out := map[string]any{
		"size": sizeVal,
	}
	if !hasAgg && stmt.offset > 0 {
		out["from"] = stmt.offset
	}
	if stmt.where != nil || hasFilter {
		out["query"] = whereDSL
	} else {
		out["track_total_hits"] = -1
	}
	if hasAgg {
		out["size"] = 0
		subAggs := make(map[string]any)
		for idx, it := range stmt.items {
			fn, okFn := it.expr.(*sqlFuncExpr)
			if !okFn {
				continue
			}
			aggKey := it.alias
			if aggKey == "" {
				aggKey = fmt.Sprintf("agg_%d", idx+1)
			}
			colName := "_id"
			if len(fn.args) > 0 {
				if c, okC := fn.args[0].(*sqlColExpr); okC {
					colName = c.name
				}
			}
			switch strings.ToUpper(fn.name) {
			case "COUNT":
				if fn.distinct {
					if rf, _, okR := resolveAggTermOrMetricFieldR73(colName, pushdownFieldTypes, false); okR {
						colName = rf
					}
					subAggs[aggKey] = map[string]any{"cardinality": map[string]any{"field": colName}}
				} else if !fn.starArg {
					subAggs[aggKey] = map[string]any{"value_count": map[string]any{"field": colName}}
				}
			case "SUM":
				subAggs[aggKey] = map[string]any{"sum": map[string]any{"field": colName}}
			case "AVG":
				subAggs[aggKey] = map[string]any{"avg": map[string]any{"field": colName}}
			case "MIN":
				subAggs[aggKey] = map[string]any{"min": map[string]any{"field": colName}}
			case "MAX":
				subAggs[aggKey] = map[string]any{"max": map[string]any{"field": colName}}
			case "STDDEV_POP", "VAR_POP":
				subAggs[aggKey] = map[string]any{"extended_stats": map[string]any{"field": colName}}
			case "PERCENTILE":
				if len(fn.args) >= 2 {
					if pLit, okP := fn.args[1].(*sqlLitExpr); okP {
						if pVal, okN := toESQLNumber(pLit.val); okN {
							subAggs[aggKey] = map[string]any{"percentiles": map[string]any{"field": colName, "percents": []float64{pVal}}}
						}
					}
				}
			}
		}
		if len(stmt.groupBy) > 0 {
			sources := make([]any, 0, len(stmt.groupBy))
			for gi, g := range stmt.groupBy {
				resolvedG := resolveSQLAliasExprR74(g, aliasMap)
				if spec, okS := buildSQLGroupSourceEntryR74(fmt.Sprintf("groupby_%d", gi), resolvedG, pushdownFieldTypes); okS {
					sources = append(sources, spec.source)
					continue
				}
				gField := resolvedG.sqlExprLabel()
				if c, okC := resolvedG.(*sqlColExpr); okC {
					gField = c.name
					if rf, _, okR := resolveAggTermOrMetricFieldR73(gField, pushdownFieldTypes, true); okR {
						gField = rf
					}
				}
				sources = append(sources, map[string]any{
					fmt.Sprintf("groupby_%d", gi): map[string]any{
						"terms": map[string]any{"field": gField, "missing_bucket": true},
					},
				})
			}
			comp := map[string]any{
				"composite": map[string]any{
					"size":    fetchSize,
					"sources": sources,
				},
			}
			if len(subAggs) > 0 {
				comp["aggregations"] = subAggs
			}
			out["aggs"] = map[string]any{"groupby": comp}
		} else if len(subAggs) > 0 {
			out["aggs"] = subAggs
		}
	} else {
		if hasStar && len(mappedFields) > 0 {
			mNames := make([]string, 0, len(mappedFields))
			for k := range mappedFields {
				mNames = append(mNames, k)
			}
			sort.Strings(mNames)
			starFields := make([]any, 0, len(mNames)+len(selectFields))
			for _, k := range mNames {
				starFields = append(starFields, map[string]any{"field": k})
			}
			starFields = append(starFields, selectFields...)
			out["_source"] = false
			out["fields"] = starFields
		} else if !hasStar && len(selectFields) > 0 {
			out["_source"] = false
			out["fields"] = selectFields
		} else {
			out["_source"] = true
		}
		var sortList []any
		for _, ord := range stmt.orderBy {
			dir := "asc"
			missing := "_last"
			if ord.desc {
				dir = "desc"
				missing = "_first"
			}
			if ord.nullsFirst != nil {
				if *ord.nullsFirst {
					missing = "_first"
				} else {
					missing = "_last"
				}
			}
			resolvedOrd := resolveSQLAliasExprR74(ord.expr, aliasMap)
			field := resolvedOrd.sqlExprLabel()
			if c, okC := resolvedOrd.(*sqlColExpr); okC {
				field = c.name
				if sf, okF := resolvePushdownRangeFieldR72(field, nil, pushdownFieldTypes); okF {
					field = sf
				}
			}
			sortSpec := map[string]any{
				"order":   dir,
				"missing": missing,
			}
			if mt := pushdownFieldTypes[field]; mt != "" {
				sortSpec["unmapped_type"] = mt
			} else if mt := mappedFields[field]; mt != "" {
				sortSpec["unmapped_type"] = mt
			}
			sortList = append(sortList, map[string]any{
				field: sortSpec,
			})
		}
		if len(sortList) > 0 {
			out["sort"] = sortList
		}
	}
	writeJSONWithRequest(w, r, http.StatusOK, out)
}

func nextSQLAsyncSearchIDR64() string {
	return "sql_" + randomCryptoTokenB64R67(24)
}

func (s *Server) handleSQLQueryRound57(w http.ResponseWriter, r *http.Request, body map[string]any) {
	queryStr, _ := body["query"].(string)
	queryStr = strings.TrimSpace(queryStr)
	if queryStr == "" {
		writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: [query] cannot be empty")
		return
	}
	params, _ := body["params"].([]any)
	boundQ, err := substituteSQLParams(queryStr, params)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "verification_exception", err.Error())
		return
	}
	boundQ = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(boundQ), ";"))

	fetchSize := 1000
	if fs, ok := toInt64(body["fetch_size"]); ok && fs > 0 {
		fetchSize = int(fs)
	}
	columnar, _ := body["columnar"].(bool)
	if !columnar && r.URL.Query().Has("columnar") {
		columnar = isTruthyBoolQueryParam(r, "columnar")
	}

	var columns []any
	var rows []any

	toks, tokErr := tokenizeRound57SQL(boundQ)
	if tokErr != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", tokErr.Error())
		return
	}
	p0 := &sqlParser{toks: toks}
	firstKw := strings.ToUpper(p0.cur().val)
	if p0.cur().kind != sqlTokIdent {
		firstKw = ""
	}
	secondKw := ""
	if len(toks) > 1 && toks[1].kind == sqlTokIdent {
		secondKw = strings.ToUpper(toks[1].val)
	}

	switch {
	case firstKw == "DESCRIBE" || firstKw == "DESC" || (firstKw == "SHOW" && secondKw == "COLUMNS"):
		var targetTbl string
		colLikePat := ""
		hasColLike := false
		p := &sqlParser{toks: toks}
		if p.matchKw("DESCRIBE") || p.matchKw("DESC") {
			p.matchKw("TABLE")
			targetTbl, tokErr = p.parseTableName()
		} else if p.matchKw("SHOW") && p.matchKw("COLUMNS") {
			if !p.matchKw("IN") && !p.matchKw("FROM") {
				tokErr = fmt.Errorf("expected IN or FROM after SHOW COLUMNS")
			} else {
				targetTbl, tokErr = p.parseTableName()
				if tokErr == nil && p.matchKw("LIKE") {
					if p.cur().kind != sqlTokString {
						tokErr = fmt.Errorf("expected string pattern after LIKE")
					} else {
						colLikePat = p.cur().val
						hasColLike = true
						p.pos++
					}
				}
			}
		}
		if tokErr == nil && p.cur().kind != sqlTokEOF {
			tokErr = fmt.Errorf("unexpected token [%s]", p.cur().raw)
		}
		if tokErr != nil || strings.TrimSpace(targetTbl) == "" {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "invalid DESCRIBE / SHOW COLUMNS syntax")
			return
		}
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		candidateIndices := make([]string, 0)
		var deniedConcrete string
		if sch, ok := s.indices[targetTbl]; ok && sch != nil {
			candidateIndices = append(candidateIndices, targetTbl)
			deniedConcrete = targetTbl
		} else if ds, okD := s.dataStreams[targetTbl]; okD && ds != nil {
			candidateIndices = append(candidateIndices, extractDataStreamBackingIndicesR74(ds)...)
			deniedConcrete = targetTbl
		} else if aliasTargets, okA := s.aliases[targetTbl]; okA && len(aliasTargets) > 0 {
			candidateIndices = append(candidateIndices, aliasTargets...)
			deniedConcrete = targetTbl
		} else if strings.ContainsAny(targetTbl, "*?") {
			for idx, sch := range s.indices {
				if matchWildcardPattern(targetTbl, idx) && sch != nil {
					candidateIndices = append(candidateIndices, idx)
				}
			}
			for dsName, ds := range s.dataStreams {
				if matchWildcardPattern(targetTbl, dsName) && ds != nil {
					candidateIndices = append(candidateIndices, extractDataStreamBackingIndicesR74(ds)...)
				}
			}
		}
		s.mu.RUnlock()
		authorizedIndices := make([]string, 0, len(candidateIndices))
		for _, idx := range candidateIndices {
			if s.checkItemRBACR68(r, idx, []string{"read", "view_index_metadata"}) {
				authorizedIndices = append(authorizedIndices, idx)
			}
		}
		if len(candidateIndices) > 0 && len(authorizedIndices) == 0 && deniedConcrete != "" && !strings.ContainsAny(targetTbl, "*?") {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:monitor/settings/get] is unauthorized for index [%s]", deniedConcrete))
			return
		}
		if len(candidateIndices) == 0 && targetTbl != "" && !strings.ContainsAny(targetTbl, "*?") &&
			!s.checkItemRBACR68(r, targetTbl, []string{"read", "view_index_metadata"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:monitor/settings/get] is unauthorized for index [%s]", targetTbl))
			return
		}
		s.mu.RLock()
		var matchedSchemas []*schema.IndexSchema
		for _, idx := range authorizedIndices {
			if sch, ok := s.indices[idx]; ok && sch != nil {
				matchedSchemas = append(matchedSchemas, sch)
			}
		}
		fieldTypes := make(map[string]string)
		for _, sch := range matchedSchemas {
			for fname, fmeta := range sch.Fields {
				if strings.HasSuffix(fname, ".keyword") {
					continue
				}
				fieldTypes[fname] = fmeta.ESType
			}
		}
		s.mu.RUnlock()
		if len(authorizedIndices) > 0 && len(fieldTypes) > 0 {
			if flsRules := s.effectiveFLSRulesForTargetsR73(r, authorizedIndices, targetTbl); len(flsRules) > 0 {
				for fn := range fieldTypes {
					if aggFieldDeniedByFLSRulesR69(fn, authorizedIndices, flsRules) {
						delete(fieldTypes, fn)
					}
				}
			}
		}
		if len(matchedSchemas) == 0 {
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("Found 1 problem\nline 1:1: Unknown index [%s]", targetTbl))
			return
		}
		columns = []any{
			map[string]any{"name": "column", "type": "keyword"},
			map[string]any{"name": "type", "type": "keyword"},
			map[string]any{"name": "mapping", "type": "keyword"},
		}
		fnames := make([]string, 0, len(fieldTypes))
		for fn := range fieldTypes {
			if hasColLike && !matchSQLLikeExact(fn, colLikePat) {
				continue
			}
			fnames = append(fnames, fn)
		}
		sort.Strings(fnames)
		for _, fn := range fnames {
			sqlT, esT := mapESFieldTypeToSQLAndMapping(fieldTypes[fn])
			rows = append(rows, []any{fn, sqlT, esT})
		}

	case firstKw == "SHOW" && secondKw == "TABLES":
		p := &sqlParser{toks: toks}
		p.matchKw("SHOW")
		p.matchKw("TABLES")
		likePat := ""
		hasLike := false
		if p.matchKw("LIKE") {
			if p.cur().kind != sqlTokString {
				writeESError(w, http.StatusBadRequest, "parsing_exception", "expected string pattern after LIKE")
				return
			}
			likePat = p.cur().val
			hasLike = true
			p.pos++
		} else if p.cur().kind == sqlTokString {
			likePat = p.cur().val
			hasLike = true
			p.pos++
		}
		if p.cur().kind != sqlTokEOF {
			writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("unexpected token [%s] in SHOW TABLES", p.cur().raw))
			return
		}
		_ = s.syncCatalogFromBackend(r.Context())
		type tblEntry struct {
			name string
			kind string
		}
		var rawEntries []tblEntry
		s.mu.RLock()
		for idx := range s.indices {
			if hasLike && !matchSQLLikeExact(idx, likePat) {
				continue
			}
			rawEntries = append(rawEntries, tblEntry{name: idx, kind: "BASE TABLE"})
		}
		for dsName, ds := range s.dataStreams {
			if ds == nil {
				continue
			}
			if _, isIdx := s.indices[dsName]; isIdx {
				continue
			}
			if hasLike && !matchSQLLikeExact(dsName, likePat) {
				continue
			}
			rawEntries = append(rawEntries, tblEntry{name: dsName, kind: "BASE TABLE"})
		}
		for al, targets := range s.aliases {
			if len(targets) == 0 {
				continue
			}
			if _, isIdx := s.indices[al]; isIdx {
				continue
			}
			if _, isDS := s.dataStreams[al]; isDS {
				continue
			}
			if hasLike && !matchSQLLikeExact(al, likePat) {
				continue
			}
			rawEntries = append(rawEntries, tblEntry{name: al, kind: "VIEW"})
		}
		s.mu.RUnlock()
		var entries []tblEntry
		for _, e := range rawEntries {
			if s.checkItemRBACR68(r, e.name, []string{"read", "view_index_metadata"}) {
				entries = append(entries, e)
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
		columns = []any{
			map[string]any{"name": "name", "type": "keyword"},
			map[string]any{"name": "type", "type": "keyword"},
		}
		for _, e := range entries {
			rows = append(rows, []any{e.name, e.kind})
		}

	case firstKw == "SHOW" && secondKw == "FUNCTIONS":
		p := &sqlParser{toks: toks}
		p.matchKw("SHOW")
		p.matchKw("FUNCTIONS")
		likePat := ""
		hasLike := false
		if p.matchKw("LIKE") {
			if p.cur().kind != sqlTokString {
				writeESError(w, http.StatusBadRequest, "parsing_exception", "expected string pattern after LIKE")
				return
			}
			likePat = p.cur().val
			hasLike = true
			p.pos++
		}
		if p.cur().kind != sqlTokEOF {
			writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("unexpected token [%s] in SHOW FUNCTIONS", p.cur().raw))
			return
		}
		columns = []any{
			map[string]any{"name": "name", "type": "keyword"},
			map[string]any{"name": "type", "type": "keyword"},
		}
		for _, fn := range supportedSQLFunctionsCatalog {
			if hasLike && !matchSQLLikeExact(fn.name, strings.ToUpper(likePat)) && !matchSQLLikeExact(fn.name, likePat) {
				continue
			}
			rows = append(rows, []any{fn.name, fn.kind})
		}

	case firstKw == "SELECT":
		p := &sqlParser{toks: toks}
		stmt, parseErr := p.parseSelect()
		if parseErr != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", parseErr.Error())
			return
		}
		if stmt.from == "" {
			// Constant SELECT without FROM
			outRow := make([]any, 0, len(stmt.items))
			for _, it := range stmt.items {
				val := evalSQLExprOnRow(it.expr, nil, nil)
				cName := it.alias
				if cName == "" {
					cName = it.expr.sqlExprLabel()
				}
				columns = append(columns, map[string]any{"name": cName, "type": inferSQLResultType(val)})
				outRow = append(outRow, val)
			}
			rows = []any{outRow}
			break
		}

		isGrouped := len(stmt.groupBy) > 0
		if !isGrouped {
			for _, it := range stmt.items {
				if sqlExprHasAggregate(it.expr) {
					isGrouped = true
					break
				}
			}
		}
		var mappedFields map[string]string
		var pushdownFieldTypes map[string]string
		hasActiveSQLFLS := false
		if stmt.from != "" {
			sqlTargets := s.resolveTargetIndices(stmt.from)
			if len(sqlTargets) == 0 && !hasExclusionOrWildcard(stmt.from) {
				sqlTargets = []string{s.resolveIndexName(stmt.from)}
			}
			authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, stmt.from, sqlTargets, []string{"read", "manage", "all"})
			if rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return
			}
			sqlTargets = authTargets
			if len(sqlTargets) > 0 {
				authFrom := strings.Join(sqlTargets, ",")
				mappedFields = resolveSQLTableMappedFieldsRound63(s, r.Context(), authFrom)
				pushdownFieldTypes = resolveSQLPushdownFieldTypesR74(s, r.Context(), authFrom)
				if flsRules := s.effectiveFLSRulesForTargetsR73(r, sqlTargets, stmt.from); len(flsRules) > 0 {
					hasActiveSQLFLS = true
					for fn := range mappedFields {
						if aggFieldDeniedByFLSRulesR69(fn, sqlTargets, flsRules) {
							delete(mappedFields, fn)
						}
					}
					for fn := range pushdownFieldTypes {
						if aggFieldDeniedByFLSRulesR69(fn, sqlTargets, flsRules) {
							delete(pushdownFieldTypes, fn)
						}
					}
				}
			}
		}

		// Fetch candidate documents via pushed-down internal search (applying request filter if provided).
		// When FLS is active, skip pushing SQL WHERE/ORDER BY/LIMIT/filter predicates down to handleSearch so
		// FLS-denied fields cannot be queried prior to hit redaction.
		stmtForPush := stmt
		pushBody := body
		var postRedactFilterQ *esast.Query
		if hasActiveSQLFLS {
			stmtCopy := *stmt
			stmtCopy.where = nil
			stmtCopy.orderBy = nil
			stmtCopy.offset = 0
			stmtForPush = &stmtCopy
			if rawFilter, okF := body["filter"].(map[string]any); okF && len(rawFilter) > 0 {
				if fq, okQ := parseFilterMapToQueryR74(rawFilter); okQ {
					postRedactFilterQ = fq
				}
				clonedBody := make(map[string]any, len(body))
				for k, v := range body {
					if k != "filter" {
						clonedBody[k] = v
					}
				}
				pushBody = clonedBody
			}
		}
		var groupedPush *sqlGroupedPushdownPlanR73
		if !hasActiveSQLFLS && (isGrouped || (stmt.distinct && len(stmt.groupBy) == 0)) {
			groupedPush = buildSQLGroupedPushdownR73(stmtForPush, pushBody, pushdownFieldTypes, pushdownFieldTypes)
		}
		searchDSL := buildSQLSearchPushdownR72(stmtForPush, pushBody, isGrouped, pushdownFieldTypes)
		if groupedPush != nil {
			searchDSL = groupedPush.searchDSL
		}
		_, sqlOffsetPushed := searchDSL["from"]
		dslBytes, _ := json.Marshal(searchDSL)
		subReq, reqErr := http.NewRequestWithContext(r.Context(), http.MethodPost, "/"+url.PathEscape(stmt.from)+"/_search", bytes.NewReader(dslBytes))
		if reqErr != nil {
			writeESError(w, http.StatusInternalServerError, "internal_server_error", reqErr.Error())
			return
		}
		if r != nil {
			if authH := r.Header.Get("Authorization"); authH != "" {
				subReq.Header.Set("Authorization", authH)
			}
			for _, hk := range []string{"Accept", "Content-Type", "Es-Security-Runas-User"} {
				if hv := r.Header.Get(hk); hv != "" {
					subReq.Header.Set(hk, hv)
				}
			}
		}
		subReq.SetPathValue("index", stmt.from)
		if p := securityPrincipalFromRequestR67(r); p != nil {
			if !s.checkDynamicRBACR67(w, subReq, p) {
				return
			}
		} else if !s.checkItemRBACR68(r, stmt.from, []string{"read"}) {
			writeESError(w, http.StatusUnauthorized, "security_exception",
				"missing authentication credentials for REST request ["+subReq.URL.Path+"]")
			return
		}
		var searchResp map[string]any
		var pushedBuckets []sqlPushedGroupBucketR73
		if groupedPush != nil {
			sr, code, _, rawErr := executeCompositeSearchPagesR73(s, subReq, stmt.from, groupedPush.searchDSL)
			if code >= 400 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_, _ = w.Write(rawErr)
				return
			}
			searchResp = sr
			pushedBuckets = materializeSQLGroupedBucketsR73(groupedPush, searchResp)
		} else {
			capW := &asyncCaptureResponseWriter{}
			s.handleSearch(capW, subReq)
			if capW.code >= 400 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(capW.code)
				_, _ = w.Write(capW.body.Bytes())
				return
			}
			dec := json.NewDecoder(bytes.NewReader(capW.body.Bytes()))
			dec.UseNumber()
			_ = dec.Decode(&searchResp)
		}
		hitsWrapper, _ := searchResp["hits"].(map[string]any)
		rawHits, _ := hitsWrapper["hits"].([]any)
		docs := make([]map[string]any, 0, len(rawHits))
		for _, h := range rawHits {
			hm, okM := h.(map[string]any)
			if !okM {
				continue
			}
			src, okS := hm["_source"].(map[string]any)
			if !okS {
				continue
			}
			normDoc := make(map[string]any, len(src)+2)
			for k, v := range src {
				normDoc[k] = normalizeESQLNumber(v)
			}
			if _, hasID := normDoc["_id"]; !hasID {
				if idV, okID := hm["_id"]; okID && idV != nil {
					normDoc["_id"] = idV
				}
			}
			if _, hasIdx := normDoc["_index"]; !hasIdx {
				if idxV, okIdx := hm["_index"]; okIdx && idxV != nil {
					normDoc["_index"] = idxV
				}
			}
			if postRedactFilterQ != nil && !evalBranchMatchesDoc(nil, normDoc, postRedactFilterQ) {
				continue
			}
			if stmt.where != nil {
				condVal := evalSQLExprOnRow(stmt.where, normDoc, nil)
				if b, okB := toSQLBool(condVal); !okB || !b {
					continue
				}
			}
			docs = append(docs, normDoc)
		}

		// Expand SELECT * if needed
		expandedItems := stmt.items
		hasStar := false
		for _, it := range stmt.items {
			if it.star {
				hasStar = true
				break
			}
		}
		if len(mappedFields) > 0 && stmt.from != "" {
			sqlTargets := s.resolveTargetIndices(stmt.from)
			if len(sqlTargets) == 0 && !hasExclusionOrWildcard(stmt.from) {
				sqlTargets = []string{s.resolveIndexName(stmt.from)}
			}
			if flsRules := s.effectiveFLSRulesForTargetsR73(r, sqlTargets, stmt.from); len(flsRules) > 0 {
				for fn := range mappedFields {
					if aggFieldDeniedByFLSRulesR69(fn, sqlTargets, flsRules) {
						delete(mappedFields, fn)
					}
				}
			}
		}
		if hasStar {
			colSet := make(map[string]bool)
			for k := range mappedFields {
				colSet[k] = true
			}
			for _, d := range docs {
				for k := range d {
					if k == "_id" || k == "_index" {
						continue
					}
					colSet[k] = true
				}
			}
			starCols := make([]string, 0, len(colSet))
			for k := range colSet {
				starCols = append(starCols, k)
			}
			sort.Strings(starCols)
			var nextItems []sqlSelectItem
			for _, it := range stmt.items {
				if it.star {
					for _, sc := range starCols {
						nextItems = append(nextItems, sqlSelectItem{expr: &sqlColExpr{name: sc}, alias: sc})
					}
				} else {
					nextItems = append(nextItems, it)
				}
			}
			expandedItems = nextItems
		}

		type evalRecord struct {
			cells   []any
			baseRow map[string]any
			grpRows []map[string]any
		}
		var records []evalRecord

		if (isGrouped || stmt.distinct) && groupedPush != nil {
			for _, pb := range pushedBuckets {
				cells := make([]any, len(expandedItems))
				rowWithAliases := make(map[string]any, len(pb.rep)+len(pb.metricVals)+len(expandedItems))
				for k, v := range pb.rep {
					rowWithAliases[k] = v
				}
				for ci, it := range expandedItems {
					val := evalSQLPushedAggExprR73(it.expr, pb.rep, pb.metricVals)
					cells[ci] = val
					if it.alias != "" {
						rowWithAliases[it.alias] = val
					}
					rowWithAliases[it.expr.sqlExprLabel()] = val
				}
				for k, v := range pb.metricVals {
					if _, exists := rowWithAliases[k]; !exists {
						rowWithAliases[k] = v
					}
				}
				if stmt.having != nil {
					hv := evalSQLPushedAggExprR73(stmt.having, rowWithAliases, rowWithAliases)
					if hb, okB := toSQLBool(hv); !okB || !hb {
						continue
					}
				}
				records = append(records, evalRecord{cells: cells, baseRow: rowWithAliases})
			}
		} else if isGrouped {
			type grpBucket struct {
				rep  map[string]any
				rows []map[string]any
			}
			var order []string
			buckets := make(map[string]*grpBucket)
			if len(stmt.groupBy) == 0 {
				order = []string{""}
				var rep map[string]any
				if len(docs) > 0 {
					rep = docs[0]
				}
				buckets[""] = &grpBucket{rep: rep, rows: docs}
			} else {
				aliasMap := sqlSelectAliasExprMapR74(expandedItems)
				for _, d := range docs {
					var kb strings.Builder
					rep := make(map[string]any, len(d)+len(stmt.groupBy)*2)
					for k, v := range d {
						rep[k] = v
					}
					for _, ge := range stmt.groupBy {
						evalGE := resolveSQLAliasExprR74(ge, aliasMap)
						gv := evalSQLExprOnRow(evalGE, d, nil)
						kb.WriteString(canonicalGroupKeyR84(gv))
						rep[ge.sqlExprLabel()] = gv
						rep[evalGE.sqlExprLabel()] = gv
					}
					kStr := kb.String()
					b, exists := buckets[kStr]
					if !exists {
						b = &grpBucket{rep: rep}
						buckets[kStr] = b
						order = append(order, kStr)
					}
					b.rows = append(b.rows, d)
				}
			}
			for _, bk := range order {
				b := buckets[bk]
				cells := make([]any, len(expandedItems))
				rowWithAliases := make(map[string]any)
				for k, v := range b.rep {
					rowWithAliases[k] = v
				}
				for ci, it := range expandedItems {
					val := evalSQLExprOnRow(it.expr, b.rep, b.rows)
					cells[ci] = val
					if it.alias != "" {
						rowWithAliases[it.alias] = val
					}
					rowWithAliases[it.expr.sqlExprLabel()] = val
				}
				if stmt.having != nil {
					hv := evalSQLExprOnRow(stmt.having, rowWithAliases, b.rows)
					if hb, okB := toSQLBool(hv); !okB || !hb {
						continue
					}
				}
				records = append(records, evalRecord{cells: cells, baseRow: rowWithAliases, grpRows: b.rows})
			}
		} else {
			for _, d := range docs {
				cells := make([]any, len(expandedItems))
				rowWithAliases := make(map[string]any, len(d)+len(expandedItems))
				for k, v := range d {
					rowWithAliases[k] = v
				}
				for ci, it := range expandedItems {
					val := evalSQLExprOnRow(it.expr, d, nil)
					cells[ci] = val
					if it.alias != "" {
						rowWithAliases[it.alias] = val
					}
				}
				records = append(records, evalRecord{cells: cells, baseRow: rowWithAliases})
			}
		}

		if stmt.distinct {
			var deduped []evalRecord
			seen := make(map[string]bool)
			for _, rec := range records {
				var kb strings.Builder
				for _, c := range rec.cells {
					kb.WriteString(canonicalGroupKeyR84(c))
				}
				k := kb.String()
				if !seen[k] {
					seen[k] = true
					deduped = append(deduped, rec)
				}
			}
			records = deduped
		}

		if len(stmt.orderBy) > 0 {
			sort.SliceStable(records, func(i, j int) bool {
				for _, ord := range stmt.orderBy {
					evalExpr := ord.expr
					var vi, vj any
					if groupedPush != nil {
						riMap := records[i].baseRow
						rjMap := records[j].baseRow
						vi = evalSQLPushedAggExprR73(evalExpr, riMap, riMap)
						vj = evalSQLPushedAggExprR73(evalExpr, rjMap, rjMap)
					} else {
						vi = evalSQLExprOnRow(evalExpr, records[i].baseRow, records[i].grpRows)
						vj = evalSQLExprOnRow(evalExpr, records[j].baseRow, records[j].grpRows)
					}
					if vi == nil && vj == nil {
						continue
					}
					nf := ord.desc
					if ord.nullsFirst != nil {
						nf = *ord.nullsFirst
					}
					if vi == nil {
						return nf
					}
					if vj == nil {
						return !nf
					}
					cmp := compareESQLValues(vi, vj)
					if cmp == 0 {
						continue
					}
					if ord.desc {
						return cmp > 0
					}
					return cmp < 0
				}
				return false
			})
		}

		if stmt.offset > 0 && !sqlOffsetPushed {
			if stmt.offset >= len(records) {
				records = nil
			} else {
				records = records[stmt.offset:]
			}
		}

		effLimit := -1
		if stmt.top >= 0 {
			effLimit = stmt.top
		}
		if stmt.limit >= 0 && (effLimit < 0 || stmt.limit < effLimit) {
			effLimit = stmt.limit
		}
		if effLimit >= 0 && effLimit < len(records) {
			records = records[:effLimit]
		}

		for ci, it := range expandedItems {
			colName := it.alias
			if colName == "" {
				colName = it.expr.sqlExprLabel()
			}
			colType := inferSQLSelectExprTypeR75(it.expr, mappedFields)
			if colType == "" {
				colType = "keyword"
				for _, rec := range records {
					if rec.cells[ci] != nil {
						colType = inferSQLResultType(rec.cells[ci])
						break
					}
				}
			}
			columns = append(columns, map[string]any{"name": colName, "type": colType})
		}
		for _, rec := range records {
			rows = append(rows, rec.cells)
		}

	default:
		writeESError(w, http.StatusBadRequest, "parsing_exception", "line 1:1: mismatched input; expected SELECT, SHOW, or DESCRIBE")
		return
	}

	if columns == nil {
		columns = []any{}
	}
	if rows == nil {
		rows = []any{}
	}

	hasWaitTimeout := body["wait_for_completion_timeout"] != nil || (r.URL != nil && r.URL.Query().Has("wait_for_completion_timeout"))
	explicitTargetVer := s.hasExplicitTargetESVersion()
	ownerPrincipal, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	nowMS := time.Now().UTC().UnixMilli()
	const sqlAsyncTTLMillis = int64(24 * time.Hour / time.Millisecond)

	s.mu.Lock()
	if s.sqlAsyncSearches == nil {
		s.sqlAsyncSearches = make(map[string]map[string]any)
	}
	for k, v := range s.sqlAsyncSearches {
		if v == nil {
			delete(s.sqlAsyncSearches, k)
			continue
		}
		if expMS, hasExp := toInt64(v["__expiration_ms"]); hasExp && expMS > 0 && nowMS > expMS {
			delete(s.sqlAsyncSearches, k)
		}
	}
	if ownerPrincipal != "" && !callerIsAdmin {
		activeSQL := 0
		for _, v := range s.sqlAsyncSearches {
			if owner, _ := v["__owner_principal"].(string); owner == ownerPrincipal {
				activeSQL++
			}
		}
		if qSt, qET, qER := checkPrincipalSessionQuotaLockedR73(ownerPrincipal, callerIsAdmin, activeSQL, "sql_async"); qSt != 0 {
			s.mu.Unlock()
			writeESError(w, qSt, qET, qER)
			return
		}
	}
	sqlID := nextSQLAsyncSearchIDR64()
	for s.sqlAsyncSearches[sqlID] != nil {
		sqlID = nextSQLAsyncSearchIDR64()
	}
	var cursorID string
	if fetchSize > 0 && len(rows) > fetchSize {
		rem := rows[fetchSize:]
		rows = rows[:fetchSize]
		cursorID = "sqlcur_" + randomCryptoTokenB64R67(24)
		for s.sqlAsyncSearches[cursorID+"_cursor"] != nil {
			cursorID = "sqlcur_" + randomCryptoTokenB64R67(24)
		}
		curObj := map[string]any{
			"__os_columns":         columns,
			"__all_rows":           rem,
			"__offset":             0,
			"__fetch_size":         fetchSize,
			"__columnar":           columnar,
			"start_time_in_millis": nowMS,
			"__expiration_ms":      nowMS + sqlAsyncTTLMillis,
		}
		if ownerPrincipal != "" {
			curObj["__owner_principal"] = ownerPrincipal
		}
		evictBoundedAsyncRegistryLockedR62Admin(s.sqlAsyncSearches)
		s.sqlAsyncSearches[cursorID+"_cursor"] = curObj
	}
	resp := map[string]any{
		"columns": columns,
	}
	if columnar {
		resp["values"] = transposeRowsToColumnar(columns, rows)
	} else {
		resp["rows"] = rows
	}
	if cursorID != "" {
		resp["cursor"] = cursorID
	}
	asyncStored := deepCloneDocMap(resp)
	asyncStored["id"] = sqlID
	asyncStored["is_partial"] = false
	asyncStored["is_running"] = false
	asyncStored["start_time_in_millis"] = nowMS
	asyncStored["__expiration_ms"] = nowMS + sqlAsyncTTLMillis
	if ownerPrincipal != "" {
		asyncStored["__owner_principal"] = ownerPrincipal
	}
	evictBoundedAsyncRegistryLockedR62Admin(s.sqlAsyncSearches)
	s.sqlAsyncSearches[sqlID] = asyncStored
	if hasWaitTimeout || !explicitTargetVer {
		resp["id"] = sqlID
		resp["is_partial"] = false
		resp["is_running"] = false
	}
	s.mu.Unlock()

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "txt" {
		ensureESCompatHeaders(w, r)
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(formatSQLTextTableRound63(columns, rows)))
		return
	}
	if format == "csv" || format == "tsv" {
		contentType := "text/csv; charset=UTF-8"
		var sb strings.Builder
		cw := csv.NewWriter(&sb)
		if format == "tsv" {
			cw.Comma = '\t'
			contentType = "text/tab-separated-values; charset=UTF-8"
		}
		colHeaders := make([]string, len(columns))
		for i, c := range columns {
			cm, _ := c.(map[string]any)
			colHeaders[i] = fmt.Sprintf("%v", cm["name"])
		}
		_ = cw.Write(colHeaders)
		for _, rAny := range rows {
			rSlice, _ := rAny.([]any)
			cells := make([]string, len(rSlice))
			for i, v := range rSlice {
				if v == nil {
					cells[i] = ""
				} else {
					cells[i] = fmt.Sprintf("%v", v)
				}
			}
			_ = cw.Write(cells)
		}
		cw.Flush()
		ensureESCompatHeaders(w, r)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sb.String()))
		return
	}
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func inferSQLFieldSchemaTypeR75(esType string) string {
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "integer", "short", "byte":
		return strings.ToLower(strings.TrimSpace(esType))
	case "long", "unsigned_long":
		return "long"
	case "double", "float", "half_float", "scaled_float":
		return strings.ToLower(strings.TrimSpace(esType))
	case "boolean":
		return "boolean"
	case "date", "date_nanos":
		return "datetime"
	case "text":
		return "text"
	case "keyword", "constant_keyword":
		return "keyword"
	case "ip":
		return "ip"
	}
	return ""
}

func inferSQLSelectExprTypeR75(ex sqlExpr, mappedFields map[string]string) string {
	switch n := ex.(type) {
	case *sqlColExpr:
		return inferSQLFieldSchemaTypeR75(mappedFields[n.name])
	case *sqlCastExpr:
		switch strings.ToUpper(strings.TrimSpace(n.targetType)) {
		case "INT", "INTEGER":
			return "integer"
		case "BIGINT", "LONG":
			return "long"
		case "SHORT", "SMALLINT":
			return "short"
		case "BYTE", "TINYINT":
			return "byte"
		case "DOUBLE", "NUMERIC", "DECIMAL":
			return "double"
		case "FLOAT", "REAL":
			return "float"
		case "BOOLEAN", "BOOL":
			return "boolean"
		case "TIMESTAMP", "DATETIME", "DATE":
			return "datetime"
		case "VARCHAR", "CHAR", "TEXT", "STRING", "KEYWORD":
			return "keyword"
		}
	case *sqlFuncExpr:
		switch strings.ToUpper(strings.TrimSpace(n.name)) {
		case "COUNT":
			return "long"
		case "AVG", "STDDEV_POP", "VAR_POP", "PERCENTILE":
			return "double"
		case "MIN", "MAX", "SUM":
			if len(n.args) >= 1 {
				if c, okC := n.args[0].(*sqlColExpr); okC {
					return inferSQLFieldSchemaTypeR75(mappedFields[c.name])
				}
			}
		case "DATE_TRUNC":
			return "datetime"
		case "HISTOGRAM", "BUCKET":
			if len(n.args) >= 1 {
				if c, okC := n.args[0].(*sqlColExpr); okC {
					return inferSQLFieldSchemaTypeR75(mappedFields[c.name])
				}
			}
		}
	}
	return ""
}

func inferSQLResultType(v any) string {
	switch v.(type) {
	case int, int64, int32:
		return "long"
	case float64, float32:
		return "double"
	case bool:
		return "boolean"
	default:
		return "keyword"
	}
}

func transposeRowsToColumnar(columns, rows []any) []any {
	numCols := len(columns)
	cols := make([]any, numCols)
	for ci := 0; ci < numCols; ci++ {
		colVals := make([]any, len(rows))
		for ri, rAny := range rows {
			if rSlice, ok := rAny.([]any); ok && ci < len(rSlice) {
				colVals[ri] = rSlice[ci]
			}
		}
		cols[ci] = colVals
	}
	return cols
}
