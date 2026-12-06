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
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net"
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
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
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
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '@' || r == '-' {
					// Stop at '-' if followed by space or digit outside identifier context unless part of index name
					if r == '-' {
						// Allow '-' inside table/field identifiers only when immediately followed by letter/digit without spaces
						if i+1 >= n || (!unicode.IsLetter(rune(input[i+1])) && !unicode.IsDigit(rune(input[i+1]))) {
							break
						}
					}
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
	left    sqlExpr
	pattern sqlExpr
	negate  bool
}

func (e *sqlLikeExpr) sqlExprLabel() string { return e.left.sqlExprLabel() + " LIKE ..." }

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
	case "FROM", "WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "JOIN", "INNER", "LEFT", "RIGHT":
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
		if p.peekKw("IN") || p.peekKw("BETWEEN") || p.peekKw("LIKE") || p.peekKw("ILIKE") {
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
	if p.matchKw("LIKE") || p.matchKw("ILIKE") {
		pat, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return &sqlLikeExpr{left: left, pattern: pat, negate: negPred}, nil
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
		case "COUNT", "SUM", "AVG", "MIN", "MAX":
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
		return getNestedOrArrayDocValRound63(row, e.name)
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
			return false
		}
		matched := false
		for _, it := range e.list {
			rv := evalSQLExprOnRowDepthR74(it, row, grpRows, depth+1)
			if rv != nil && sqlValuesEqual(lv, rv) {
				matched = true
				break
			}
		}
		if e.negate {
			return !matched
		}
		return matched
	case *sqlBetweenExpr:
		vv := evalSQLExprOnRowDepthR74(e.val, row, grpRows, depth+1)
		lo := evalSQLExprOnRowDepthR74(e.low, row, grpRows, depth+1)
		hi := evalSQLExprOnRowDepthR74(e.high, row, grpRows, depth+1)
		if vv == nil || lo == nil || hi == nil {
			return false
		}
		inRange := compareESQLValues(vv, lo) >= 0 && compareESQLValues(vv, hi) <= 0
		if e.negate {
			return !inRange
		}
		return inRange
	case *sqlLikeExpr:
		lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
		pv := evalSQLExprOnRowDepthR74(e.pattern, row, grpRows, depth+1)
		if lv == nil || pv == nil {
			return false
		}
		matched := matchSQLLikeExact(fmt.Sprintf("%v", lv), fmt.Sprintf("%v", pv))
		if e.negate {
			return !matched
		}
		return matched
	case *sqlBinaryExpr:
		switch e.op {
		case "AND":
			lb, lok := toSQLBool(evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1))
			rb, rok := toSQLBool(evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1))
			if (!lok || !lb) && (lok && !lb) {
				return false
			}
			if rok && !rb {
				return false
			}
			return lok && rok && lb && rb
		case "OR":
			lb, lok := toSQLBool(evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1))
			if lok && lb {
				return true
			}
			rb, rok := toSQLBool(evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1))
			return rok && rb
		case "=", "!=", "<", "<=", ">", ">=":
			lv := evalSQLExprOnRowDepthR74(e.left, row, grpRows, depth+1)
			rv := evalSQLExprOnRowDepthR74(e.right, row, grpRows, depth+1)
			if lv == nil || rv == nil {
				return false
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
			if lInt && rInt && e.op != "/" {
				switch e.op {
				case "+":
					return li + ri
				case "-":
					return li - ri
				case "*":
					return li * ri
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
			switch e.op {
			case "+":
				return lf + rf
			case "-":
				return lf - rf
			case "*":
				return lf * rf
			case "/":
				if rf == 0 {
					return nil
				}
				if lInt && rInt && li%ri == 0 {
					return li / ri
				}
				return lf / rf
			case "%":
				if rf == 0 {
					return nil
				}
				return math.Mod(lf, rf)
			}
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
						seen[fmt.Sprintf("%T:%v", v, v)] = true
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
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if v == nil {
					continue
				}
				if iv, ok := esqlAsInt64Exact(v); ok {
					hasVal = true
					sumI += iv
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
			return sumF
		case "AVG":
			if len(e.args) == 0 {
				return nil
			}
			var cnt int
			var sumF float64
			for _, gr := range grpRows {
				v := evalSQLExprOnRowDepthR74(e.args[0], gr, nil, depth+1)
				if fv, ok := toESQLNumber(v); ok {
					sumF += fv
					cnt++
				}
			}
			if cnt == 0 {
				return nil
			}
			return sumF / float64(cnt)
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
		runes := []rune(fmt.Sprintf("%v", args[0]))
		start, ok := toInt64(args[1])
		if !ok {
			return nil
		}
		// SQL SUBSTRING is 1-based
		idx := int(start) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(runes) {
			return ""
		}
		if len(args) >= 3 && args[2] != nil {
			ln, okL := toInt64(args[2])
			if !okL || ln <= 0 {
				return ""
			}
			end := idx + int(ln)
			if end > len(runes) {
				end = len(runes)
			}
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
	case "FLOOR":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		if fv, ok := toESQLNumber(args[0]); ok {
			return int64(math.Floor(fv))
		}
		return nil
	case "CEIL", "CEILING":
		if len(args) == 0 || args[0] == nil {
			return nil
		}
		if fv, ok := toESQLNumber(args[0]); ok {
			return int64(math.Ceil(fv))
		}
		return nil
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
				return math.Mod(lf, rf)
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
	if fv, okF := toESQLNumber(args[0]); okF {
		if iv, okI := toESQLNumber(args[1]); okI && iv > 0 {
			bucket := math.Floor(fv/iv) * iv
			if _, okA := esqlAsInt64Exact(args[0]); okA {
				if _, okB := esqlAsInt64Exact(args[1]); okB && bucket == float64(int64(bucket)) {
					return int64(bucket), true
				}
			}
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

func sqlValuesEqual(a, b any) bool {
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
	// Multi-valued doc field equality: match if any element matches
	if arr, ok := a.([]any); ok {
		for _, el := range arr {
			if sqlValuesEqual(el, b) {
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
	var rb strings.Builder
	rb.WriteString("^(?s)")
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			i++
			rb.WriteString(regexp.QuoteMeta(string(pattern[i])))
			continue
		}
		switch ch {
		case '%':
			rb.WriteString(".*")
		case '_':
			rb.WriteString(".")
		default:
			rb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	rb.WriteString("$")
	re, err := painless.CompileBoundedRawRegex(rb.String())
	return err == nil && re.MatchString(val)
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
				wc := strings.ReplaceAll(strings.ReplaceAll(fmt.Sprintf("%v", pat.val), "%", "*"), "_", "?")
				wq := map[string]any{"wildcard": map[string]any{col.name: map[string]any{"wildcard": wc}}}
				if e.negate {
					return map[string]any{"bool": map[string]any{"must_not": []any{wq}}}
				}
				return wq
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
	mappedFields := resolveSQLTableMappedFieldsRound63(s, r.Context(), stmt.from)
	pushdownFieldTypes := resolveSQLPushdownFieldTypesR74(s, r.Context(), stmt.from)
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
		mappedFields := resolveSQLTableMappedFieldsRound63(s, r.Context(), stmt.from)
		pushdownFieldTypes := resolveSQLPushdownFieldTypesR74(s, r.Context(), stmt.from)
		hasActiveSQLFLS := false
		if stmt.from != "" {
			sqlTargets := s.resolveTargetIndices(stmt.from)
			if len(sqlTargets) == 0 && !hasExclusionOrWildcard(stmt.from) {
				sqlTargets = []string{s.resolveIndexName(stmt.from)}
			}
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
		if isGrouped && !hasActiveSQLFLS {
			groupedPush = buildSQLGroupedPushdownR73(stmtForPush, pushBody, pushdownFieldTypes, pushdownFieldTypes)
		}
		searchDSL := buildSQLSearchPushdownR72(stmtForPush, pushBody, isGrouped, pushdownFieldTypes)
		if groupedPush != nil {
			searchDSL = groupedPush.searchDSL
		}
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
			normDoc := make(map[string]any, len(src))
			for k, v := range src {
				normDoc[k] = normalizeESQLNumber(v)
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

		if isGrouped && groupedPush != nil {
			for _, pb := range pushedBuckets {
				if stmt.having != nil {
					hv := evalSQLPushedAggExprR73(stmt.having, pb.rep, pb.metricVals)
					if hb, okB := toSQLBool(hv); !okB || !hb {
						continue
					}
				}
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
						_, _ = fmt.Fprintf(&kb, "%T:%v|", gv, gv)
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
				if stmt.having != nil {
					hv := evalSQLExprOnRow(stmt.having, b.rep, b.rows)
					if hb, okB := toSQLBool(hv); !okB || !hb {
						continue
					}
				}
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
					_, _ = fmt.Fprintf(&kb, "%T:%v|", c, c)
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

		if stmt.offset > 0 {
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
			colType := ""
			if cExpr, okC := it.expr.(*sqlColExpr); okC {
				switch strings.ToLower(mappedFields[cExpr.name]) {
				case "integer", "short", "byte":
					colType = strings.ToLower(mappedFields[cExpr.name])
				case "long":
					colType = "long"
				case "double", "float", "half_float", "scaled_float":
					colType = strings.ToLower(mappedFields[cExpr.name])
				case "boolean":
					colType = "boolean"
				case "date", "date_nanos":
					colType = "datetime"
				case "text":
					colType = "text"
				case "keyword", "constant_keyword":
					colType = "keyword"
				case "ip":
					colType = "ip"
				}
			}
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
	ownerPrincipal, _ := s.requestPrincipalIdentityR67(r)

	s.mu.Lock()
	if s.sqlAsyncSearches == nil {
		s.sqlAsyncSearches = make(map[string]map[string]any)
	}
	sqlID := nextSQLAsyncSearchIDR64()
	for s.sqlAsyncSearches[sqlID] != nil {
		sqlID = nextSQLAsyncSearchIDR64()
	}
	var cursorID string
	if fetchSize > 0 && len(rows) > fetchSize {
		rem := rows[fetchSize:]
		rows = rows[:fetchSize]
		nextCurID := "sqlcur_" + randomCryptoTokenB64R67(24)
		cursorID = nextCurID
		for len(rem) > 0 {
			curID := nextCurID
			var pageRows []any
			nextCurID = ""
			if len(rem) > fetchSize {
				pageRows = rem[:fetchSize]
				rem = rem[fetchSize:]
				nextCurID = "sqlcur_" + randomCryptoTokenB64R67(24)
			} else {
				pageRows = rem
				rem = nil
			}
			curObj := map[string]any{}
			if columnar {
				curObj["values"] = transposeRowsToColumnar(columns, pageRows)
			} else {
				curObj["rows"] = pageRows
			}
			if nextCurID != "" {
				curObj["cursor"] = nextCurID
			}
			if ownerPrincipal != "" {
				curObj["__owner_principal"] = ownerPrincipal
			}
			evictBoundedAsyncRegistryLockedR62Admin(s.sqlAsyncSearches)
			s.sqlAsyncSearches[curID+"_cursor"] = curObj
		}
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

// ============================================================================
// Round 57 F3: ES|QL Engine Extensions (Stages, Functions, Aggregations, Async)
// ============================================================================

func evalESQLFuncRound57(name string, args []any) (any, bool) {
	switch strings.ToUpper(name) {
	case "BUCKET", "HISTOGRAM":
		return evalBucketOrHistogramR74(args)

	// --- String functions ---
	case "REPLACE":
		if len(args) < 3 || args[0] == nil || args[1] == nil || args[2] == nil {
			return nil, true
		}
		src := fmt.Sprintf("%v", args[0])
		pat := fmt.Sprintf("%v", args[1])
		repl := fmt.Sprintf("%v", args[2])
		if re, err := compileIngestJavaRegex(pat); err == nil {
			if out, rErr := applyIngestGsubReplacement(re, src, repl); rErr == nil {
				return out, true
			}
			return re.ReplaceAllString(src, repl), true
		}
		return strings.ReplaceAll(src, pat, repl), true

	case "SUBSTRING":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		runes := []rune(fmt.Sprintf("%v", args[0]))
		start, okS := toInt64(args[1])
		if !okS {
			return nil, true
		}
		var idx int
		if start > 0 {
			idx = int(start) - 1
		} else if start == 0 {
			idx = 0
		} else {
			idx = len(runes) + int(start)
			if idx < 0 {
				idx = 0
			}
		}
		if idx >= len(runes) {
			return "", true
		}
		if len(args) >= 3 && args[2] != nil {
			ln, okL := toInt64(args[2])
			if !okL || ln < 0 {
				return nil, true
			}
			end := idx + int(ln)
			if end > len(runes) {
				end = len(runes)
			}
			return string(runes[idx:end]), true
		}
		return string(runes[idx:]), true

	case "SPLIT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		parts := strings.Split(fmt.Sprintf("%v", args[0]), fmt.Sprintf("%v", args[1]))
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, true

	case "STARTS_WITH":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		return strings.HasPrefix(fmt.Sprintf("%v", args[0]), fmt.Sprintf("%v", args[1])), true

	case "ENDS_WITH":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		return strings.HasSuffix(fmt.Sprintf("%v", args[0]), fmt.Sprintf("%v", args[1])), true

	case "LOCATE":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		hay := []rune(fmt.Sprintf("%v", args[0]))
		needle := []rune(fmt.Sprintf("%v", args[1]))
		startPos := 1
		if len(args) >= 3 && args[2] != nil {
			if sp, okP := toInt64(args[2]); okP {
				startPos = int(sp)
			}
		}
		if startPos < 1 {
			return int64(0), true
		}
		if len(needle) == 0 {
			if startPos <= len(hay)+1 {
				return int64(startPos), true
			}
			return int64(0), true
		}
		for i := startPos - 1; i+len(needle) <= len(hay); i++ {
			match := true
			for j := range needle {
				if hay[i+j] != needle[j] {
					match = false
					break
				}
			}
			if match {
				return int64(i + 1), true
			}
		}
		return int64(0), true

	case "LTRIM":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		return strings.TrimLeftFunc(fmt.Sprintf("%v", args[0]), unicode.IsSpace), true

	case "RTRIM":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		return strings.TrimRightFunc(fmt.Sprintf("%v", args[0]), unicode.IsSpace), true

	case "LEFT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		ln, okL := toInt64(args[1])
		if !okL || ln < 0 {
			return nil, true
		}
		runes := []rune(fmt.Sprintf("%v", args[0]))
		if int(ln) >= len(runes) {
			return string(runes), true
		}
		return string(runes[:int(ln)]), true

	case "RIGHT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		ln, okL := toInt64(args[1])
		if !okL || ln < 0 {
			return nil, true
		}
		runes := []rune(fmt.Sprintf("%v", args[0]))
		if int(ln) >= len(runes) {
			return string(runes), true
		}
		return string(runes[len(runes)-int(ln):]), true

	// --- Math, Conditional & Conversion functions ---
	case "FLOOR":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if fv, ok := toESQLNumber(args[0]); ok {
			return int64(math.Floor(fv)), true
		}
		return nil, true

	case "CEIL", "CEILING":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if fv, ok := toESQLNumber(args[0]); ok {
			return int64(math.Ceil(fv)), true
		}
		return nil, true

	case "POW", "POWER":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		b, ok1 := toESQLNumber(args[0])
		e, ok2 := toESQLNumber(args[1])
		if !ok1 || !ok2 {
			return nil, true
		}
		res := math.Pow(b, e)
		if math.IsNaN(res) || math.IsInf(res, 0) {
			return nil, true
		}
		return res, true

	case "SQRT":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if fv, ok := toESQLNumber(args[0]); ok && fv >= 0 {
			return math.Sqrt(fv), true
		}
		return nil, true

	case "MOD":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		if li, ok1 := esqlAsInt64Exact(args[0]); ok1 {
			if ri, ok2 := esqlAsInt64Exact(args[1]); ok2 {
				if ri == 0 {
					return nil, true
				}
				return li % ri, true
			}
		}
		lf, ok1 := toESQLNumber(args[0])
		rf, ok2 := toESQLNumber(args[1])
		if !ok1 || !ok2 || rf == 0 {
			return nil, true
		}
		return math.Mod(lf, rf), true

	case "GREATEST":
		var best any
		for _, a := range args {
			if a == nil {
				continue
			}
			if best == nil || compareESQLValues(a, best) > 0 {
				best = a
			}
		}
		return best, true

	case "LEAST":
		var best any
		for _, a := range args {
			if a == nil {
				continue
			}
			if best == nil || compareESQLValues(a, best) < 0 {
				best = a
			}
		}
		return best, true

	case "CASE":
		for i := 0; i+1 < len(args); i += 2 {
			if b, ok := args[i].(bool); ok && b {
				return args[i+1], true
			}
		}
		if len(args)%2 == 1 {
			return args[len(args)-1], true
		}
		return nil, true

	case "TO_DATETIME":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if t, ok := parseESQLDateTime(args[0]); ok {
			return t.UTC().Format("2006-01-02T15:04:05.000Z"), true
		}
		return nil, true

	case "TO_IP":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if arr, ok := args[0].([]any); ok {
			out := make([]any, 0, len(arr))
			for _, el := range arr {
				if el == nil {
					continue
				}
				sv := strings.TrimSpace(fmt.Sprintf("%v", el))
				if ValidateESQLIPStringRound63(sv) {
					out = append(out, sv)
				}
			}
			if len(out) == 0 {
				return nil, true
			}
			if len(out) == 1 {
				return out[0], true
			}
			return out, true
		}
		sVal := strings.TrimSpace(fmt.Sprintf("%v", args[0]))
		if ValidateESQLIPStringRound63(sVal) {
			return sVal, true
		}
		return nil, true

	case "TO_VERSION":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		sVal := strings.TrimSpace(fmt.Sprintf("%v", args[0]))
		if sVal != "" {
			return sVal, true
		}
		return nil, true

	case "TO_UNSIGNED_LONG":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if iv, ok := toInt64(args[0]); ok && iv >= 0 {
			return iv, true
		}
		if uv, err := strconv.ParseUint(strings.TrimSpace(fmt.Sprintf("%v", args[0])), 10, 64); err == nil {
			if uv <= math.MaxInt64 {
				return int64(uv), true
			}
			return strconv.FormatUint(uv, 10), true
		}
		return nil, true

	case "MV_MEDIAN":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		var nums []float64
		for _, el := range toESQLMultiValueSlice(args[0]) {
			if fv, ok := toESQLNumber(el); ok {
				nums = append(nums, fv)
			}
		}
		if len(nums) == 0 {
			return nil, true
		}
		sort.Float64s(nums)
		mid := len(nums) / 2
		if len(nums)%2 == 1 {
			return nums[mid], true
		}
		return 0.5 * (nums[mid-1] + nums[mid]), true

	case "MV_MEDIAN_ABSOLUTE_DEVIATION":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		var nums []float64
		for _, el := range toESQLMultiValueSlice(args[0]) {
			if fv, ok := toESQLNumber(el); ok {
				nums = append(nums, fv)
			}
		}
		if len(nums) == 0 {
			return nil, true
		}
		sort.Float64s(nums)
		mid := len(nums) / 2
		var med float64
		if len(nums)%2 == 1 {
			med = nums[mid]
		} else {
			med = 0.5 * (nums[mid-1] + nums[mid])
		}
		devs := make([]float64, len(nums))
		for i, x := range nums {
			devs[i] = math.Abs(x - med)
		}
		sort.Float64s(devs)
		if len(devs)%2 == 1 {
			return devs[mid], true
		}
		return 0.5 * (devs[mid-1] + devs[mid]), true

	// --- Multivalue (MV_*) functions ---
	case "MV_COUNT":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		return int64(len(vals)), true

	case "MV_MIN", "MV_MAX":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		var best any
		wantMax := strings.EqualFold(name, "MV_MAX")
		for _, el := range vals {
			if el == nil {
				continue
			}
			if best == nil {
				best = el
				continue
			}
			cmp := compareESQLValues(el, best)
			if (wantMax && cmp > 0) || (!wantMax && cmp < 0) {
				best = el
			}
		}
		return best, true

	case "MV_SUM":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		hasVal := false
		allInt := true
		var sumI int64
		var sumF float64
		for _, el := range vals {
			if iv, ok := esqlAsInt64Exact(el); ok {
				hasVal = true
				sumI += iv
				sumF += float64(iv)
			} else if fv, ok := toESQLNumber(el); ok {
				hasVal = true
				allInt = false
				sumF += fv
			}
		}
		if !hasVal {
			return nil, true
		}
		if allInt {
			return sumI, true
		}
		return sumF, true

	case "MV_AVG":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		var cnt int
		var sumF float64
		for _, el := range vals {
			if fv, ok := toESQLNumber(el); ok {
				sumF += fv
				cnt++
			}
		}
		if cnt == 0 {
			return nil, true
		}
		return sumF / float64(cnt), true

	case "MV_CONCAT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		if len(vals) == 0 {
			return nil, true
		}
		sep := fmt.Sprintf("%v", args[1])
		strs := make([]string, 0, len(vals))
		for _, el := range vals {
			if el != nil {
				strs = append(strs, fmt.Sprintf("%v", el))
			}
		}
		return strings.Join(strs, sep), true

	case "MV_DEDUPE":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		seen := make(map[string]bool)
		var out []any
		for _, el := range vals {
			if el == nil {
				continue
			}
			k := fmt.Sprintf("%T:%v", el, el)
			if !seen[k] {
				seen[k] = true
				out = append(out, el)
			}
		}
		if len(out) == 1 {
			return out[0], true
		}
		return out, true

	case "MV_SORT":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		vals := append([]any(nil), toESQLMultiValueSlice(args[0])...)
		desc := false
		if len(args) >= 2 && args[1] != nil {
			desc = strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", args[1])), "DESC")
		}
		sort.SliceStable(vals, func(i, j int) bool {
			cmp := compareESQLValues(vals[i], vals[j])
			if desc {
				return cmp > 0
			}
			return cmp < 0
		})
		return vals, true

	case "MV_SLICE":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		n := len(vals)
		if n == 0 {
			return []any{}, true
		}
		sIdx, okS := toInt64(args[1])
		if !okS {
			return nil, true
		}
		start := int(sIdx)
		if start < 0 {
			start = n + start
		}
		if start < 0 {
			start = 0
		}
		end := n - 1
		if len(args) >= 3 && args[2] != nil {
			eIdx, okE := toInt64(args[2])
			if !okE {
				return nil, true
			}
			end = int(eIdx)
			if end < 0 {
				end = n + end
			}
		}
		if end >= n {
			end = n - 1
		}
		if start > end || start >= n {
			return []any{}, true
		}
		out := append([]any(nil), vals[start:end+1]...)
		if len(out) == 1 {
			return out[0], true
		}
		return out, true

	// --- Date (DATE_*) functions ---
	case "DATE_EXTRACT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		part := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", args[0])))
		t, ok := parseESQLDateTime(args[1])
		if !ok {
			return nil, true
		}
		t = t.UTC()
		switch part {
		case "year", "years":
			return int64(t.Year()), true
		case "month", "months", "month_of_year":
			return int64(t.Month()), true
		case "day", "days", "day_of_month", "date":
			return int64(t.Day()), true
		case "day_of_year":
			return int64(t.YearDay()), true
		case "day_of_week", "dow":
			dow := int64(t.Weekday())
			if dow == 0 {
				dow = 7
			}
			return dow, true
		case "hour", "hours", "hour_of_day":
			return int64(t.Hour()), true
		case "minute", "minutes", "minute_of_hour":
			return int64(t.Minute()), true
		case "second", "seconds", "second_of_minute":
			return int64(t.Second()), true
		case "milli", "millis", "millisecond", "milliseconds":
			return int64(t.Nanosecond() / 1_000_000), true
		}
		return nil, true

	case "DATE_TRUNC":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		rawUnit := normalizeBucketDateUnitR74(fmt.Sprintf("%v", args[0]))
		unitStr := strings.ToLower(rawUnit)
		t, ok := parseESQLDateTime(args[1])
		if !ok {
			return nil, true
		}
		t = t.UTC()
		var tr time.Time
		switch {
		case strings.Contains(unitStr, "year") || strings.HasSuffix(unitStr, "y"):
			tr = time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
		case strings.Contains(unitStr, "month") || rawUnit == "1M" || rawUnit == "M":
			tr = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
		case strings.Contains(unitStr, "week") || strings.HasSuffix(unitStr, "w"):
			wd := int(t.Weekday())
			if wd == 0 {
				wd = 7
			}
			monday := t.AddDate(0, 0, -(wd - 1))
			tr = time.Date(monday.Year(), monday.Month(), monday.Day(), 0, 0, 0, 0, time.UTC)
		case strings.Contains(unitStr, "day") || strings.HasSuffix(unitStr, "d"):
			tr = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
		case strings.Contains(unitStr, "hour") || strings.HasSuffix(unitStr, "h"):
			tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.UTC)
		case strings.Contains(unitStr, "minute") || strings.HasSuffix(unitStr, "m"):
			if durMS, valid := parsePositiveESDurationMillis(unitStr); valid && durMS > 0 {
				tr = time.UnixMilli((t.UnixMilli() / durMS) * durMS).UTC()
			} else {
				tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
			}
		case strings.Contains(unitStr, "second") || strings.HasSuffix(unitStr, "s"):
			tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
		default:
			if durMS, valid := parsePositiveESDurationMillis(unitStr); valid && durMS > 0 {
				tr = time.UnixMilli((t.UnixMilli() / durMS) * durMS).UTC()
			} else {
				return nil, true
			}
		}
		return tr.Format("2006-01-02T15:04:05.000Z"), true

	case "DATE_PARSE":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		fmtPattern := fmt.Sprintf("%v", args[0])
		dateStr := fmt.Sprintf("%v", args[1])
		if t, err := parseIngestDateValue(dateStr, []any{fmtPattern}, "UTC"); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05.000Z"), true
		}
		return nil, true

	case "DATE_FORMAT":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		// ES|QL DATE_FORMAT(format, date) or single-arg DATE_FORMAT(date)
		fmtPattern := fmt.Sprintf("%v", args[0])
		t, ok := parseESQLDateTime(args[1])
		if !ok {
			// Also tolerate DATE_FORMAT(date, format) if user reversed args
			if tAlt, okAlt := parseESQLDateTime(args[0]); okAlt {
				t = tAlt
				fmtPattern = fmt.Sprintf("%v", args[1])
			} else {
				return nil, true
			}
		}
		layouts := convertESDateFormatToGoLayouts(fmtPattern)
		if len(layouts) > 0 && layouts[0] != "UNIX" && layouts[0] != "UNIX_MS" && layouts[0] != "TAI64N" {
			formatted := t.UTC().Format(layouts[0])
			if len(args) >= 3 && args[2] != nil {
				if lang, lErr := validateAndExtractIngestLocaleLangRound59(fmt.Sprintf("%v", args[2])); lErr == nil {
					formatted = localizeFormattedDateOutputRound59(formatted, fmtPattern, lang, t.UTC())
				}
			}
			return formatted, true
		}
		return t.UTC().Format("2006-01-02T15:04:05.000Z"), true

	case "DATE_DIFF":
		if len(args) < 3 || args[0] == nil || args[1] == nil || args[2] == nil {
			return nil, true
		}
		rawUnit := strings.TrimSpace(fmt.Sprintf("%v", args[0]))
		unit := strings.ToLower(rawUnit)
		tStart, ok1 := parseESQLDateTime(args[1])
		tEnd, ok2 := parseESQLDateTime(args[2])
		if !ok1 || !ok2 {
			return nil, true
		}
		diff := tEnd.Sub(tStart)
		switch {
		case rawUnit == "M" || unit == "month" || unit == "months":
			return int64((tEnd.UTC().Year()-tStart.UTC().Year())*12 + int(tEnd.UTC().Month()-tStart.UTC().Month())), true
		case unit == "year" || unit == "years" || unit == "y":
			return int64(tEnd.UTC().Year() - tStart.UTC().Year()), true
		case unit == "week" || unit == "weeks" || unit == "w":
			return int64(diff / (7 * 24 * time.Hour)), true
		case unit == "day" || unit == "days" || unit == "d":
			return int64(diff / (24 * time.Hour)), true
		case unit == "hour" || unit == "hours" || unit == "h":
			return int64(diff / time.Hour), true
		case unit == "minute" || unit == "minutes" || unit == "m":
			return int64(diff / time.Minute), true
		case unit == "second" || unit == "seconds" || unit == "s":
			return int64(diff / time.Second), true
		case unit == "millisecond" || unit == "milliseconds" || unit == "ms":
			return diff.Milliseconds(), true
		}
		return nil, true

	case "CIDR_MATCH":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		var cidrs []*net.IPNet
		for _, cEl := range toESQLMultiValueSlice(args[1]) {
			if cEl == nil {
				continue
			}
			if _, ipNet, cErr := net.ParseCIDR(strings.TrimSpace(fmt.Sprintf("%v", cEl))); cErr == nil && ipNet != nil {
				cidrs = append(cidrs, ipNet)
			}
		}
		if len(cidrs) == 0 {
			return false, true
		}
		for _, ipEl := range toESQLMultiValueSlice(args[0]) {
			if ipEl == nil {
				continue
			}
			ip := net.ParseIP(strings.TrimSpace(fmt.Sprintf("%v", ipEl)))
			if ip == nil {
				continue
			}
			for _, ipNet := range cidrs {
				if ipNet.Contains(ip) {
					return true, true
				}
			}
		}
		return false, true
	}
	return nil, false
}

func toESQLMultiValueSlice(v any) []any {
	if v == nil {
		return nil
	}
	switch arr := v.(type) {
	case []any:
		out := make([]any, 0, len(arr))
		for _, el := range arr {
			if el != nil {
				out = append(out, toESQLMultiValueSlice(el)...)
			}
		}
		return out
	case []string:
		out := make([]any, 0, len(arr))
		for _, el := range arr {
			out = append(out, el)
		}
		return out
	}
	return []any{normalizeESQLNumber(v)}
}

func parseESQLDateTime(v any) (time.Time, bool) {
	switch tv := v.(type) {
	case time.Time:
		return tv, true
	case int64:
		return time.UnixMilli(tv).UTC(), true
	case int:
		return time.UnixMilli(int64(tv)).UTC(), true
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
			return time.UnixMilli(int64(tv)).UTC(), true
		}
	case string:
		s := strings.TrimSpace(tv)
		if s == "" {
			return time.Time{}, false
		}
		if t, err := parseIngestDateValue(s, []any{"ISO8601", "UNIX_MS"}, "UTC"); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func computeESQLMedianOrPercentile(fn, arg string, grpRows []map[string]any) (any, string, bool) {
	switch fn {
	case "MEDIAN":
		val := computeESQLPercentileValue(arg, 50.0, grpRows)
		return val, "double", true
	case "MEDIAN_ABSOLUTE_DEVIATION":
		parts := splitESQLTopLevel(arg, ',')
		fieldExpr := strings.TrimSpace(arg)
		if len(parts) >= 1 {
			fieldExpr = strings.TrimSpace(parts[0])
		}
		medVal := computeESQLPercentileValue(fieldExpr, 50.0, grpRows)
		medF, okM := toESQLNumber(medVal)
		if !okM {
			return nil, "double", true
		}
		var devs []float64
		for _, r := range grpRows {
			v := evalESQLExpr(fieldExpr, r)
			if fv, ok := toESQLNumber(v); ok {
				devs = append(devs, math.Abs(fv-medF))
			} else if arr, okA := v.([]any); okA {
				for _, el := range arr {
					if ef, okE := toESQLNumber(el); okE {
						devs = append(devs, math.Abs(ef-medF))
					}
				}
			}
		}
		if len(devs) == 0 {
			return nil, "double", true
		}
		sort.Float64s(devs)
		if len(devs) == 1 {
			return devs[0], "double", true
		}
		pos := 0.5 * float64(len(devs)-1)
		lo := int(math.Floor(pos))
		hi := int(math.Ceil(pos))
		if lo == hi {
			return devs[lo], "double", true
		}
		frac := pos - float64(lo)
		return devs[lo] + frac*(devs[hi]-devs[lo]), "double", true
	case "PERCENTILE":
		parts := splitESQLTopLevel(arg, ',')
		if len(parts) < 2 {
			return nil, "double", true
		}
		fieldExpr := strings.TrimSpace(parts[0])
		pctVal := evalESQLExpr(strings.TrimSpace(parts[1]), nil)
		pct, ok := toESQLNumber(pctVal)
		if !ok || pct < 0 || pct > 100 {
			return nil, "double", true
		}
		val := computeESQLPercentileValue(fieldExpr, pct, grpRows)
		return val, "double", true
	}
	return nil, "", false
}

func computeESQLPercentileValue(fieldExpr string, pct float64, grpRows []map[string]any) any {
	var nums []float64
	for _, r := range grpRows {
		v := evalESQLExpr(fieldExpr, r)
		if fv, ok := toESQLNumber(v); ok {
			nums = append(nums, fv)
		} else if arr, okA := v.([]any); okA {
			for _, el := range arr {
				if ef, okE := toESQLNumber(el); okE {
					nums = append(nums, ef)
				}
			}
		}
	}
	if len(nums) == 0 {
		return nil
	}
	sort.Float64s(nums)
	if len(nums) == 1 {
		return nums[0]
	}
	pos := (pct / 100.0) * float64(len(nums)-1)
	lo := int(math.Floor(pos))
	hi := int(math.Ceil(pos))
	if lo == hi {
		return nums[lo]
	}
	frac := pos - float64(lo)
	return nums[lo] + frac*(nums[hi]-nums[lo])
}

func executeESQLShowInfo() ([]map[string]any, []string, map[string]string) {
	colOrder := []string{"version", "build_date", "build_hash", "lucene_version"}
	colTypes := map[string]string{
		"version":        "keyword",
		"build_date":     "datetime",
		"build_hash":     "keyword",
		"lucene_version": "keyword",
	}
	row := map[string]any{
		"version":        "8.15.0",
		"build_date":     "2026-01-01T00:00:00.000Z",
		"build_hash":     "doris-es-proxy",
		"lucene_version": "9.11.1",
	}
	return []map[string]any{row}, colOrder, colTypes
}

func parseESQLStageTokens(s string) ([]string, error) {
	var out []string
	n := len(s)
	for i := 0; i < n; {
		for i < n && unicode.IsSpace(rune(s[i])) {
			i++
		}
		if i >= n {
			break
		}
		ch := s[i]
		if ch == '"' || ch == '\'' || ch == '`' {
			quote := ch
			start := i
			i++
			closed := false
			for i < n {
				if s[i] == '\\' && quote != '`' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == quote {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unclosed quote in ES|QL stage [%s]", s)
			}
			out = append(out, s[start:i])
			continue
		}
		if ch == '=' || ch == ',' {
			out = append(out, string(ch))
			i++
			continue
		}
		start := i
		for i < n && !unicode.IsSpace(rune(s[i])) && s[i] != '=' && s[i] != ',' && s[i] != '"' && s[i] != '\'' && s[i] != '`' {
			i++
		}
		out = append(out, s[start:i])
	}
	return out, nil
}

func unquoteESQLStringToken(tok string) string {
	t := strings.TrimSpace(tok)
	if len(t) >= 2 && ((t[0] == '"' && t[len(t)-1] == '"') || (t[0] == '\'' && t[len(t)-1] == '\'') || (t[0] == '`' && t[len(t)-1] == '`')) {
		quote := t[0]
		inner := t[1 : len(t)-1]
		if quote == '`' {
			return inner
		}
		var sb strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					sb.WriteByte('\n')
				case 't':
					sb.WriteByte('\t')
				case 'r':
					sb.WriteByte('\r')
				default:
					sb.WriteByte(inner[i])
				}
				continue
			}
			sb.WriteByte(inner[i])
		}
		return sb.String()
	}
	return t
}

func appendUniqueESQLCol(colOrder []string, col string) []string {
	for _, c := range colOrder {
		if c == col {
			return colOrder
		}
	}
	return append(colOrder, col)
}

func esqlStageHasKeyword(upper, kw string) bool {
	if upper == kw {
		return true
	}
	return strings.HasPrefix(upper, kw) && len(upper) > len(kw) && unicode.IsSpace(rune(upper[len(kw)]))
}

func (s *Server) executeESQLExtraStageWithBody(
	w http.ResponseWriter,
	r *http.Request,
	body map[string]any,
	st string,
	upper string,
	rows []map[string]any,
	colOrder []string,
	colTypes map[string]string,
) ([]map[string]any, []string, map[string]string, bool, bool) {
	switch {
	case esqlStageHasKeyword(upper, "LOOKUP"):
		nextRows, nextOrder, nextTypes, okL := executeESQLLookupJoinStageWithBodyRound63(s, w, r, body, st, rows, colOrder, colTypes)
		return nextRows, nextOrder, nextTypes, true, okL

	case esqlStageHasKeyword(upper, "DISSECT"):
		rest := strings.TrimSpace(st[len("DISSECT"):])
		toks, err := parseESQLStageTokens(rest)
		if err != nil || len(toks) < 2 {
			writeESError(w, http.StatusBadRequest, "verification_exception", "DISSECT requires <field> and \"<pattern>\"")
			return nil, nil, nil, true, false
		}
		field := unquoteESQLStringToken(toks[0])
		pattern := unquoteESQLStringToken(toks[1])
		appendSep := " "
		for i := 2; i < len(toks); i++ {
			if strings.EqualFold(toks[i], "APPEND_SEPARATOR") && i+2 < len(toks) && toks[i+1] == "=" {
				appendSep = unquoteESQLStringToken(toks[i+2])
				i += 2
			}
		}
		// Validate pattern syntax upfront
		if strings.Contains(pattern, "%{") && !strings.Contains(pattern, "}") {
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("invalid DISSECT pattern [%s]", pattern))
			return nil, nil, nil, true, false
		}
		var newCols []string
		seenNew := make(map[string]bool)
		for _, row := range rows {
			rawVal := getESQLFieldVal(row, field)
			if rawVal == nil {
				continue
			}
			msg := fmt.Sprintf("%v", rawVal)
			if len(msg) > maxIngestGrokDissectBytesRound63 {
				if _, chkErr := ExtractDissectCheckedRound63(pattern, msg); chkErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", chkErr.Error())
					return nil, nil, nil, true, false
				}
			}
			extracted, dErr := evalDissectPattern(pattern, msg, appendSep)
			if dErr != nil {
				continue
			}
			for k, v := range extracted {
				row[k] = v
				if !seenNew[k] {
					seenNew[k] = true
					newCols = append(newCols, k)
				}
				if colTypes[k] == "" {
					colTypes[k] = "keyword"
				}
			}
		}
		sort.Strings(newCols)
		for _, nc := range newCols {
			colOrder = appendUniqueESQLCol(colOrder, nc)
		}
		return rows, colOrder, colTypes, true, true

	case esqlStageHasKeyword(upper, "GROK"):
		rest := strings.TrimSpace(st[len("GROK"):])
		toks, err := parseESQLStageTokens(rest)
		if err != nil || len(toks) < 2 {
			writeESError(w, http.StatusBadRequest, "verification_exception", "GROK requires <field> and \"<pattern>\"")
			return nil, nil, nil, true, false
		}
		field := unquoteESQLStringToken(toks[0])
		pattern := unquoteESQLStringToken(toks[1])
		re, grpMap, grpTypes, gErr := compileGrokRegex(pattern, nil)
		if gErr != nil {
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("invalid GROK pattern [%s]: %v", pattern, gErr))
			return nil, nil, nil, true, false
		}
		var grokCols []string
		seenGrok := make(map[string]bool)
		for grpID, fn := range grpMap {
			if fn != "" && !seenGrok[fn] {
				seenGrok[fn] = true
				grokCols = append(grokCols, fn)
				switch strings.ToLower(grpTypes[grpID]) {
				case "int", "integer", "long":
					colTypes[fn] = "long"
				case "float", "double":
					colTypes[fn] = "double"
				case "boolean", "bool":
					colTypes[fn] = "boolean"
				default:
					if colTypes[fn] == "" {
						colTypes[fn] = "keyword"
					}
				}
			}
		}
		sort.Strings(grokCols)
		for _, gc := range grokCols {
			colOrder = appendUniqueESQLCol(colOrder, gc)
		}
		for _, row := range rows {
			rawVal := getESQLFieldVal(row, field)
			if rawVal == nil {
				continue
			}
			msg := fmt.Sprintf("%v", rawVal)
			if len(msg) > maxIngestGrokDissectBytesRound63 {
				if _, chkErr := ExtractGrokCheckedRound63(pattern, msg); chkErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", chkErr.Error())
					return nil, nil, nil, true, false
				}
			}
			sub := re.FindStringSubmatch(msg)
			loc := re.FindStringSubmatchIndex(msg)
			if sub == nil || loc == nil {
				continue
			}
			for i, grpID := range re.SubexpNames() {
				if i == 0 || grpID == "" || i >= len(sub) || 2*i >= len(loc) || loc[2*i] < 0 {
					continue
				}
				fn := grpMap[grpID]
				if fn == "" {
					continue
				}
				var val any = sub[i]
				if ct := grpTypes[grpID]; ct != "" {
					if cv, cErr := convertSingleIngestValue(sub[i], ct); cErr == nil {
						val = cv
					}
				}
				row[fn] = val
			}
		}
		return rows, colOrder, colTypes, true, true

	case esqlStageHasKeyword(upper, "ENRICH"):
		rest := strings.TrimSpace(st[len("ENRICH"):])
		toks, err := parseESQLStageTokens(rest)
		if err != nil || len(toks) == 0 {
			writeESError(w, http.StatusBadRequest, "verification_exception", "ENRICH requires <policy_name>")
			return nil, nil, nil, true, false
		}
		policyName := unquoteESQLStringToken(toks[0])
		s.mu.RLock()
		polEntry, polExists := s.enrichPolicies[policyName]
		var polCopy map[string]any
		if polExists && polEntry != nil {
			polCopy = deepCloneDocMap(polEntry)
		}
		s.mu.RUnlock()
		if !polExists || polCopy == nil {
			writeESError(w, http.StatusBadRequest, "verification_exception", fmt.Sprintf("enrich policy [%s] not found", policyName))
			return nil, nil, nil, true, false
		}
		var cfg map[string]any
		polKind := "match"
		for _, pt := range []string{"match", "range", "geo_match"} {
			if m, okM := polCopy[pt].(map[string]any); okM {
				cfg = m
				polKind = pt
				break
			}
		}
		if cfg == nil {
			if cSub, okC := polCopy["config"].(map[string]any); okC {
				for _, pt := range []string{"match", "range", "geo_match"} {
					if m, okM := cSub[pt].(map[string]any); okM {
						cfg = m
						polKind = pt
						break
					}
				}
			}
		}
		if cfg == nil {
			cfg = polCopy
		}
		policyMatchField, _ := cfg["match_field"].(string)
		onField := policyMatchField
		type enrichOutSpec struct {
			outCol   string
			srcField string
		}
		var withSpecs []enrichOutSpec
		i := 1
		for i < len(toks) {
			if strings.EqualFold(toks[i], "ON") && i+1 < len(toks) {
				onField = unquoteESQLStringToken(toks[i+1])
				i += 2
				continue
			}
			if strings.EqualFold(toks[i], "WITH") {
				i++
				for i < len(toks) {
					if toks[i] == "," {
						i++
						continue
					}
					col1 := unquoteESQLStringToken(toks[i])
					if i+2 < len(toks) && toks[i+1] == "=" {
						srcF := unquoteESQLStringToken(toks[i+2])
						withSpecs = append(withSpecs, enrichOutSpec{outCol: col1, srcField: srcF})
						i += 3
					} else {
						withSpecs = append(withSpecs, enrichOutSpec{outCol: col1, srcField: col1})
						i++
					}
				}
				break
			}
			i++
		}
		if len(withSpecs) == 0 {
			if efSlice, okE := cfg["enrich_fields"].([]any); okE {
				for _, ef := range efSlice {
					fStr := fmt.Sprintf("%v", ef)
					withSpecs = append(withSpecs, enrichOutSpec{outCol: fStr, srcField: fStr})
				}
			}
		}
		var srcIndices []string
		switch iv := cfg["indices"].(type) {
		case string:
			if strings.TrimSpace(iv) != "" {
				srcIndices = append(srcIndices, strings.TrimSpace(iv))
			}
		case []any:
			for _, el := range iv {
				if sIdx := strings.TrimSpace(fmt.Sprintf("%v", el)); sIdx != "" {
					srcIndices = append(srcIndices, sIdx)
				}
			}
		case []string:
			srcIndices = append(srcIndices, iv...)
		}

		if len(srcIndices) > 0 && r != nil {
			enrichJoined := strings.Join(srcIndices, ",")
			enrichTargets := s.resolveTargetIndices(enrichJoined)
			if len(enrichTargets) == 0 && !hasExclusionOrWildcard(enrichJoined) {
				for _, si := range srcIndices {
					if !hasExclusionOrWildcard(si) {
						enrichTargets = append(enrichTargets, s.resolveIndexName(si))
					}
				}
			}
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, enrichJoined, enrichTargets, []string{"read"}); rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return nil, nil, nil, true, false
			}
		}
		enrichSummary := inspectESQLFromTargetSchemasForReqR73(s, r.Context(), r, strings.Join(srcIndices, ","))
		isIPPolicyField := enrichSummary.colTypes[policyMatchField] == "ip"
		if !isIPPolicyField {
			s.mu.RLock()
			for _, sIdx := range srcIndices {
				if sch := s.indices[s.resolveIndexName(sIdx)]; sch != nil {
					if fm, okF := sch.Fields[policyMatchField]; okF {
						etLow := strings.ToLower(fm.ESType)
						if etLow == "ip" || etLow == "ip_range" {
							isIPPolicyField = true
							break
						}
					}
					if sch.RawMapping != nil {
						if fp, okP := lookupMappingFieldPropRound63(sch.RawMapping.Properties, policyMatchField); okP {
							etLow := strings.ToLower(fp.Type)
							if etLow == "ip" || etLow == "ip_range" {
								isIPPolicyField = true
								break
							}
						}
					}
				}
			}
			s.mu.RUnlock()
		}

		lookup := make(map[string]map[string]any)
		var ipNets []struct {
			net *net.IPNet
			doc map[string]any
		}
		addEnrichDoc := func(dm map[string]any) {
			mv := getNestedOrArrayDocValRound63(dm, policyMatchField)
			if mv == nil {
				return
			}
			for _, mvItem := range toESQLMultiValueSlice(mv) {
				sKey := strings.TrimSpace(fmt.Sprintf("%v", mvItem))
				if isIPPolicyField || polKind == "range" {
					if _, ipNet, cErr := net.ParseCIDR(sKey); cErr == nil && ipNet != nil {
						isIPPolicyField = true
						ipNets = append(ipNets, struct {
							net *net.IPNet
							doc map[string]any
						}{net: ipNet, doc: dm})
					} else if ip := net.ParseIP(sKey); ip != nil {
						lookup[ip.String()] = dm
					}
				}
				lookup[sKey] = dm
			}
		}
		// Also check cached _docs on policy if `_execute` captured them
		if cachedDocs, okCD := polCopy["_docs"].([]any); okCD {
			firstEnrichIdx := ""
			if len(srcIndices) > 0 {
				firstEnrichIdx = s.resolveIndexName(srcIndices[0])
			}
			for _, dAny := range cachedDocs {
				if dm, okM := dAny.(map[string]any); okM {
					redacted := dm
					if firstEnrichIdx != "" && r != nil {
						redacted = s.redactDocumentByFLSR68(r, firstEnrichIdx, deepCloneDocMap(dm))
					}
					addEnrichDoc(redacted)
				}
			}
		}
		if len(srcIndices) > 0 {
			dslBytes := []byte(`{"size":10000,"query":{"match_all":{}}}`)
			var r2 *http.Request
			if r != nil {
				r2 = r.Clone(r.Context())
				r2.Method = http.MethodPost
				r2.URL.RawQuery = ""
				r2.URL.Path = "/_search"
				r2.Body = io.NopCloser(bytes.NewReader(dslBytes))
				r2.ContentLength = int64(len(dslBytes))
			} else {
				r2, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, "/_search", bytes.NewReader(dslBytes))
			}
			if r2 != nil {
				r2.SetPathValue("index", strings.Join(srcIndices, ","))
				rec := &asyncCaptureResponseWriter{}
				s.handleSearch(rec, r2)
				if rec.code == http.StatusOK {
					var sr map[string]any
					dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
					dec.UseNumber()
					_ = dec.Decode(&sr)
					if hm, okH := sr["hits"].(map[string]any); okH {
						if hList, okL := hm["hits"].([]any); okL {
							for _, hAny := range hList {
								if hObj, okO := hAny.(map[string]any); okO {
									if srcMap, okS := hObj["_source"].(map[string]any); okS {
										addEnrichDoc(srcMap)
									}
								}
							}
						}
					}
				}
			}
		}

		for _, ws := range withSpecs {
			colOrder = appendUniqueESQLCol(colOrder, ws.outCol)
			if stT := enrichSummary.colTypes[ws.srcField]; stT != "" {
				colTypes[ws.outCol] = stT
			} else if colTypes[ws.outCol] == "" {
				colTypes[ws.outCol] = "keyword"
			}
		}
		lookupSingleEnrichKey := func(cand string) (map[string]any, bool) {
			if dm, ok := lookup[cand]; ok {
				return dm, true
			}
			if isIPPolicyField || len(ipNets) > 0 {
				if ip := net.ParseIP(cand); ip != nil {
					if dm, okIP := lookup[ip.String()]; okIP {
						return dm, true
					}
					for _, netEntry := range ipNets {
						if netEntry.net.Contains(ip) {
							return netEntry.doc, true
						}
					}
				}
			}
			return nil, false
		}
		for _, row := range rows {
			mv := getESQLFieldVal(row, onField)
			if mv == nil {
				for _, ws := range withSpecs {
					if _, exists := row[ws.outCol]; !exists {
						row[ws.outCol] = nil
					}
				}
				continue
			}
			mvItems := toESQLMultiValueSlice(mv)
			if isIPPolicyField {
				for _, mvItem := range mvItems {
					cand := strings.TrimSpace(fmt.Sprintf("%v", mvItem))
					if !ValidateESQLIPStringRound63(cand) {
						writeESError(w, http.StatusInternalServerError, "illegal_argument_exception",
							fmt.Sprintf("'%s' is not an IP string literal.", cand))
						return nil, nil, nil, true, false
					}
				}
			}
			var matchedDocs []map[string]any
			for _, mvItem := range mvItems {
				cand := strings.TrimSpace(fmt.Sprintf("%v", mvItem))
				if dm, okM := lookupSingleEnrichKey(cand); okM && dm != nil {
					matchedDocs = append(matchedDocs, dm)
				}
			}
			if len(matchedDocs) == 0 {
				for _, ws := range withSpecs {
					if _, exists := row[ws.outCol]; !exists {
						row[ws.outCol] = nil
					}
				}
				continue
			}
			for _, ws := range withSpecs {
				outT := colTypes[ws.outCol]
				if len(matchedDocs) == 1 {
					ev := getNestedOrArrayDocValRound63(matchedDocs[0], ws.srcField)
					row[ws.outCol] = coerceESQLCellForColumnTypeRound63(ev, outT)
				} else {
					var collected []any
					for _, dm := range matchedDocs {
						ev := getNestedOrArrayDocValRound63(dm, ws.srcField)
						if ev == nil {
							continue
						}
						for _, el := range toESQLMultiValueSlice(ev) {
							if c := coerceESQLSingleScalarRound63(el, outT); c != nil {
								collected = append(collected, c)
							}
						}
					}
					if len(collected) == 0 {
						row[ws.outCol] = nil
					} else if len(collected) == 1 {
						row[ws.outCol] = collected[0]
					} else {
						row[ws.outCol] = collected
					}
				}
				if row[ws.outCol] != nil && enrichSummary.colTypes[ws.srcField] == "" {
					if arr, okA := row[ws.outCol].([]any); okA && len(arr) > 0 {
						colTypes[ws.outCol] = inferESQLValueType(arr[0])
					} else {
						colTypes[ws.outCol] = inferESQLValueType(row[ws.outCol])
					}
				}
			}
		}
		return rows, colOrder, colTypes, true, true

	case esqlStageHasKeyword(upper, "MV_EXPAND"):
		field := unquoteESQLIdent(strings.TrimSpace(st[len("MV_EXPAND"):]))
		if field == "" {
			writeESError(w, http.StatusBadRequest, "verification_exception", "MV_EXPAND requires a field name")
			return nil, nil, nil, true, false
		}
		var expanded []map[string]any
		for _, row := range rows {
			val := getESQLFieldVal(row, field)
			if val == nil {
				continue
			}
			if arr, ok := val.([]any); ok {
				if len(arr) == 0 {
					continue
				}
				for _, el := range arr {
					if el == nil {
						continue
					}
					cp := make(map[string]any, len(row))
					for k, v := range row {
						cp[k] = v
					}
					normEl := normalizeESQLNumber(el)
					cp[field] = normEl
					colTypes[field] = inferESQLValueType(normEl)
					expanded = append(expanded, cp)
				}
			} else {
				cp := make(map[string]any, len(row))
				for k, v := range row {
					cp[k] = v
				}
				expanded = append(expanded, cp)
			}
		}
		return expanded, colOrder, colTypes, true, true
	}
	return rows, colOrder, colTypes, false, true
}

// ============================================================================
// Round 57 F4: EQL Event & Multi-Stage Sequence Engine
// ============================================================================

type eqlTokKind int

const (
	eqlTokEOF eqlTokKind = iota
	eqlTokIdent
	eqlTokString
	eqlTokNumber
	eqlTokLBracket
	eqlTokRBracket
	eqlTokLParen
	eqlTokRParen
	eqlTokComma
	eqlTokOp
)

type eqlToken struct {
	kind eqlTokKind
	val  string
	raw  string
}

func tokenizeEQL(input string) ([]eqlToken, error) {
	var toks []eqlToken
	n := len(input)
	bracketDepth := 0
	parenDepth := 0
	for i := 0; i < n; {
		ch := input[i]
		if unicode.IsSpace(rune(ch)) {
			i++
			continue
		}
		if ch == '/' && i+1 < n && input[i+1] == '/' {
			for i < n && input[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < n && input[i+1] == '*' {
			i += 2
			end := strings.Index(input[i:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("unclosed block comment in EQL query")
			}
			i += end + 2
			continue
		}
		if ch == '"' || ch == '\'' {
			quote := ch
			start := i
			i++
			var sb strings.Builder
			// Check raw triple quotes """..."""
			if quote == '"' && i+1 < n && input[i] == '"' && input[i+1] == '"' {
				i += 2
				end := strings.Index(input[i:], `"""`)
				if end < 0 {
					return nil, fmt.Errorf("unclosed raw string literal")
				}
				sb.WriteString(input[i : i+end])
				i += end + 3
				toks = append(toks, eqlToken{kind: eqlTokString, val: sb.String(), raw: input[start:i]})
				continue
			}
			closed := false
			for i < n {
				if input[i] == '\\' && i+1 < n {
					i++
					switch input[i] {
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					case 'r':
						sb.WriteByte('\r')
					default:
						sb.WriteByte(input[i])
					}
					i++
					continue
				}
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
				return nil, fmt.Errorf("unclosed string literal")
			}
			toks = append(toks, eqlToken{kind: eqlTokString, val: sb.String(), raw: input[start:i]})
			continue
		}
		switch ch {
		case '[':
			bracketDepth++
			toks = append(toks, eqlToken{kind: eqlTokLBracket, val: "[", raw: "["})
			i++
			continue
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return nil, fmt.Errorf("unbalanced ']'")
			}
			toks = append(toks, eqlToken{kind: eqlTokRBracket, val: "]", raw: "]"})
			i++
			continue
		case '(':
			parenDepth++
			toks = append(toks, eqlToken{kind: eqlTokLParen, val: "(", raw: "("})
			i++
			continue
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return nil, fmt.Errorf("unbalanced ')'")
			}
			toks = append(toks, eqlToken{kind: eqlTokRParen, val: ")", raw: ")"})
			i++
			continue
		case ',':
			toks = append(toks, eqlToken{kind: eqlTokComma, val: ",", raw: ","})
			i++
			continue
		case ':':
			toks = append(toks, eqlToken{kind: eqlTokOp, val: ":", raw: ":"})
			i++
			continue
		case '~':
			toks = append(toks, eqlToken{kind: eqlTokOp, val: "~", raw: "~"})
			i++
			continue
		case '=':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, eqlToken{kind: eqlTokOp, val: "==", raw: "=="})
				i += 2
				continue
			}
			toks = append(toks, eqlToken{kind: eqlTokOp, val: "=", raw: "="})
			i++
			continue
		case '!':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, eqlToken{kind: eqlTokOp, val: "!=", raw: "!="})
				i += 2
				continue
			}
			if bracketDepth == 0 {
				j := i + 1
				for j < n && unicode.IsSpace(rune(input[j])) {
					j++
				}
				if j < n && input[j] == '[' {
					toks = append(toks, eqlToken{kind: eqlTokOp, val: "!", raw: "!"})
					i++
					continue
				}
			}
			return nil, fmt.Errorf("invalid operator '!' (use 'not' or '!=')")
		case '<':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, eqlToken{kind: eqlTokOp, val: "<=", raw: "<="})
				i += 2
				continue
			}
			if i+1 < n && input[i+1] == '>' {
				toks = append(toks, eqlToken{kind: eqlTokOp, val: "!=", raw: "<>"})
				i += 2
				continue
			}
			toks = append(toks, eqlToken{kind: eqlTokOp, val: "<", raw: "<"})
			i++
			continue
		case '>':
			if i+1 < n && input[i+1] == '=' {
				toks = append(toks, eqlToken{kind: eqlTokOp, val: ">=", raw: ">="})
				i += 2
				continue
			}
			toks = append(toks, eqlToken{kind: eqlTokOp, val: ">", raw: ">"})
			i++
			continue
		}
		if (ch >= '0' && ch <= '9') || (ch == '-' && i+1 < n && input[i+1] >= '0' && input[i+1] <= '9') {
			start := i
			if ch == '-' {
				i++
			}
			for i < n && input[i] >= '0' && input[i] <= '9' {
				i++
			}
			if i < n && input[i] == '.' {
				i++
				for i < n && input[i] >= '0' && input[i] <= '9' {
					i++
				}
			}
			// Check duration suffix like 5m, 30s, 100ms
			numEnd := i
			for i < n && unicode.IsLetter(rune(input[i])) {
				i++
			}
			if i > numEnd {
				toks = append(toks, eqlToken{kind: eqlTokIdent, val: input[start:i], raw: input[start:i]})
			} else {
				toks = append(toks, eqlToken{kind: eqlTokNumber, val: input[start:i], raw: input[start:i]})
			}
			continue
		}
		if unicode.IsLetter(rune(ch)) || ch == '_' || ch == '@' {
			start := i
			for i < n {
				r := rune(input[i])
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '@' || r == '-' {
					i++
				} else {
					break
				}
			}
			toks = append(toks, eqlToken{kind: eqlTokIdent, val: input[start:i], raw: input[start:i]})
			continue
		}
		return nil, fmt.Errorf("unexpected character %q in EQL query", ch)
	}
	if bracketDepth != 0 {
		return nil, fmt.Errorf("unbalanced '[' in EQL query")
	}
	if parenDepth != 0 {
		return nil, fmt.Errorf("unbalanced '(' in EQL query")
	}
	toks = append(toks, eqlToken{kind: eqlTokEOF})
	return toks, nil
}

type eqlExpr interface {
	isEQLExpr()
}

type eqlLitExpr struct{ val any }
type eqlFieldExpr struct{ name string }
type eqlNotExpr struct{ sub eqlExpr }
type eqlBinExpr struct {
	op          string
	left, right eqlExpr
}
type eqlInExpr struct {
	left   eqlExpr
	list   []eqlExpr
	negate bool
}
type eqlFuncExpr struct {
	name string
	args []eqlExpr
}

func (*eqlLitExpr) isEQLExpr()   {}
func (*eqlFieldExpr) isEQLExpr() {}
func (*eqlNotExpr) isEQLExpr()   {}
func (*eqlBinExpr) isEQLExpr()   {}
func (*eqlInExpr) isEQLExpr()    {}
func (*eqlFuncExpr) isEQLExpr()  {}

type eqlStageSpec struct {
	category string
	where    eqlExpr
	byKeys   []eqlExpr
}

type eqlQueryAST struct {
	isSequence  bool
	isSample    bool
	single      eqlStageSpec
	byKeys      []eqlExpr
	maxspanMS   int64
	hasMaxspan  bool
	stages      []eqlStageSpec
	absentAfter map[int][]eqlStageSpec
	untilStage  *eqlStageSpec
}

type eqlParser struct {
	toks               []eqlToken
	pos                int
	allowImplicitWhere bool
}

func (p *eqlParser) cur() eqlToken {
	if p.pos >= len(p.toks) {
		return eqlToken{kind: eqlTokEOF}
	}
	return p.toks[p.pos]
}

func (p *eqlParser) matchKw(kw string) bool {
	if p.cur().kind == eqlTokIdent && strings.EqualFold(p.cur().val, kw) {
		p.pos++
		return true
	}
	return false
}

func (p *eqlParser) peekKw(kw string) bool {
	return p.cur().kind == eqlTokIdent && strings.EqualFold(p.cur().val, kw)
}

func (p *eqlParser) parseQuery() (*eqlQueryAST, error) {
	if p.matchKw("sample") {
		ast := &eqlQueryAST{isSequence: true, isSample: true}
		if p.matchKw("by") {
			keys, err := p.parseByKeyList()
			if err != nil {
				return nil, err
			}
			ast.byKeys = append(ast.byKeys, keys...)
		}
		for p.cur().kind == eqlTokLBracket {
			p.pos++
			st, err := p.parseStage(true)
			if err != nil {
				return nil, err
			}
			if p.cur().kind != eqlTokRBracket {
				return nil, fmt.Errorf("expected ']' at end of sample stage")
			}
			p.pos++
			if p.matchKw("by") {
				keys, bErr := p.parseByKeyList()
				if bErr != nil {
					return nil, bErr
				}
				st.byKeys = append(st.byKeys, keys...)
			}
			ast.stages = append(ast.stages, st)
		}
		if len(ast.stages) < 1 {
			return nil, fmt.Errorf("EQL sample requires at least 1 stage")
		}
		if p.cur().kind != eqlTokEOF {
			return nil, fmt.Errorf("unexpected token [%s] after sample", p.cur().raw)
		}
		return ast, nil
	}

	if p.matchKw("sequence") {
		ast := &eqlQueryAST{isSequence: true}
		for p.peekKw("by") || p.peekKw("with") {
			if p.matchKw("by") {
				keys, err := p.parseByKeyList()
				if err != nil {
					return nil, err
				}
				ast.byKeys = append(ast.byKeys, keys...)
			} else if p.matchKw("with") {
				for p.cur().kind == eqlTokIdent {
					opt := strings.ToLower(p.cur().val)
					p.pos++
					if opt == "maxspan" {
						if p.cur().kind != eqlTokOp || p.cur().val != "=" {
							return nil, fmt.Errorf("expected '=' after maxspan")
						}
						p.pos++
						durTok := p.cur()
						if durTok.kind != eqlTokIdent && durTok.kind != eqlTokString {
							return nil, fmt.Errorf("invalid maxspan duration [%s]", durTok.raw)
						}
						p.pos++
						ms, ok := parsePositiveESDurationMillis(durTok.val)
						if !ok {
							return nil, fmt.Errorf("invalid maxspan duration [%s]", durTok.val)
						}
						ast.maxspanMS = ms
						ast.hasMaxspan = true
					} else if p.cur().kind == eqlTokOp && p.cur().val == "=" {
						p.pos++
						p.pos++
					}
					if p.cur().kind == eqlTokComma {
						p.pos++
					}
				}
			}
		}
		for p.cur().kind == eqlTokLBracket || (p.cur().kind == eqlTokOp && p.cur().val == "!") {
			isAbsent := false
			if p.cur().kind == eqlTokOp && p.cur().val == "!" {
				isAbsent = true
				p.pos++
				if p.cur().kind != eqlTokLBracket {
					return nil, fmt.Errorf("expected '[' after '!'")
				}
			}
			p.pos++
			st, err := p.parseStage(true)
			if err != nil {
				return nil, err
			}
			if p.cur().kind != eqlTokRBracket {
				return nil, fmt.Errorf("expected ']' at end of sequence stage")
			}
			p.pos++
			if p.matchKw("by") {
				keys, bErr := p.parseByKeyList()
				if bErr != nil {
					return nil, bErr
				}
				st.byKeys = append(st.byKeys, keys...)
			}
			if isAbsent {
				if len(ast.stages) == 0 {
					return nil, fmt.Errorf("EQL missing stage '![...]' cannot be the first stage")
				}
				if ast.absentAfter == nil {
					ast.absentAfter = make(map[int][]eqlStageSpec)
				}
				ast.absentAfter[len(ast.stages)] = append(ast.absentAfter[len(ast.stages)], st)
			} else {
				ast.stages = append(ast.stages, st)
			}
		}
		if len(ast.stages) == 0 || (len(ast.stages)+len(ast.absentAfter) < 2) {
			return nil, fmt.Errorf("EQL sequence requires at least 2 stages")
		}
		if p.matchKw("until") {
			if p.cur().kind != eqlTokLBracket {
				return nil, fmt.Errorf("expected '[' after until")
			}
			p.pos++
			ust, err := p.parseStage(true)
			if err != nil {
				return nil, err
			}
			if p.cur().kind != eqlTokRBracket {
				return nil, fmt.Errorf("expected ']' after until stage")
			}
			p.pos++
			ast.untilStage = &ust
		}
		if p.cur().kind != eqlTokEOF {
			return nil, fmt.Errorf("unexpected token [%s] after sequence", p.cur().raw)
		}
		return ast, nil
	}

	st, err := p.parseStage(false)
	if err != nil {
		return nil, err
	}
	if p.cur().kind != eqlTokEOF {
		return nil, fmt.Errorf("unexpected token [%s] in EQL query", p.cur().raw)
	}
	return &eqlQueryAST{isSequence: false, single: st}, nil
}

func (p *eqlParser) parseByKeyList() ([]eqlExpr, error) {
	var keys []eqlExpr
	for {
		ex, err := p.parsePrimary()
		if err != nil {
			return nil, err
		}
		keys = append(keys, ex)
		if p.cur().kind == eqlTokComma {
			p.pos++
			continue
		}
		break
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("expected at least one join key after 'by'")
	}
	return keys, nil
}

func (p *eqlParser) parseStage(allowBy bool) (eqlStageSpec, error) {
	catTok := p.cur()
	if catTok.kind != eqlTokIdent && catTok.kind != eqlTokString {
		return eqlStageSpec{}, fmt.Errorf("expected event category in EQL query, got [%s]", catTok.raw)
	}
	p.pos++
	var expr eqlExpr = &eqlLitExpr{val: true}
	if p.matchKw("where") {
		var err error
		expr, err = p.parseOr()
		if err != nil {
			return eqlStageSpec{}, err
		}
	} else if !p.allowImplicitWhere {
		return eqlStageSpec{}, fmt.Errorf("expected 'where' after event category [%s]", catTok.val)
	}
	st := eqlStageSpec{category: catTok.val, where: expr}
	if allowBy && p.matchKw("by") {
		keys, bErr := p.parseByKeyList()
		if bErr != nil {
			return eqlStageSpec{}, bErr
		}
		st.byKeys = keys
	}
	return st, nil
}

func (p *eqlParser) parseOr() (eqlExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.matchKw("or") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &eqlBinExpr{op: "or", left: left, right: right}
	}
	return left, nil
}

func (p *eqlParser) parseAnd() (eqlExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.matchKw("and") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &eqlBinExpr{op: "and", left: left, right: right}
	}
	return left, nil
}

func (p *eqlParser) parseNot() (eqlExpr, error) {
	if p.matchKw("not") {
		sub, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &eqlNotExpr{sub: sub}, nil
	}
	return p.parseComparison()
}

func (p *eqlParser) parseComparison() (eqlExpr, error) {
	left, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	negate := false
	if p.peekKw("not") {
		save := p.pos
		p.pos++
		if p.peekKw("in") || p.peekKw("like") || p.peekKw("like~") || p.peekKw("regex") || p.peekKw("regex~") {
			negate = true
		} else {
			p.pos = save
		}
	}
	if p.matchKw("in") {
		if p.cur().kind != eqlTokLParen {
			return nil, fmt.Errorf("expected '(' after 'in'")
		}
		p.pos++
		var list []eqlExpr
		for p.cur().kind != eqlTokRParen && p.cur().kind != eqlTokEOF {
			it, lErr := p.parsePrimary()
			if lErr != nil {
				return nil, lErr
			}
			list = append(list, it)
			if p.cur().kind == eqlTokComma {
				p.pos++
				continue
			}
			break
		}
		if len(list) == 0 || p.cur().kind != eqlTokRParen {
			return nil, fmt.Errorf("invalid 'in (...)' list in EQL")
		}
		p.pos++
		return &eqlInExpr{left: left, list: list, negate: negate}, nil
	}
	if p.matchKw("like") || p.matchKw("like~") {
		pat, pErr := p.parsePrimary()
		if pErr != nil {
			return nil, pErr
		}
		var ex eqlExpr = &eqlBinExpr{op: "like", left: left, right: pat}
		if negate {
			ex = &eqlNotExpr{sub: ex}
		}
		return ex, nil
	}
	if p.matchKw("regex") || p.matchKw("regex~") {
		pat, pErr := p.parsePrimary()
		if pErr != nil {
			return nil, pErr
		}
		var ex eqlExpr = &eqlBinExpr{op: "regex", left: left, right: pat}
		if negate {
			ex = &eqlNotExpr{sub: ex}
		}
		return ex, nil
	}
	t := p.cur()
	if t.kind == eqlTokOp {
		if t.val == "=" {
			return nil, fmt.Errorf("invalid operator '=' in EQL; use '==' or ':'")
		}
		op := t.val
		p.pos++
		right, rErr := p.parsePrimary()
		if rErr != nil {
			return nil, rErr
		}
		return &eqlBinExpr{op: op, left: left, right: right}, nil
	}
	return left, nil
}

func (p *eqlParser) parsePrimary() (eqlExpr, error) {
	t := p.cur()
	switch t.kind {
	case eqlTokLParen:
		p.pos++
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.cur().kind != eqlTokRParen {
			return nil, fmt.Errorf("expected ')'")
		}
		p.pos++
		return inner, nil
	case eqlTokString:
		p.pos++
		return &eqlLitExpr{val: t.val}, nil
	case eqlTokNumber:
		p.pos++
		if iv, err := strconv.ParseInt(t.val, 10, 64); err == nil {
			return &eqlLitExpr{val: iv}, nil
		}
		fv, err := strconv.ParseFloat(t.val, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid number [%s]", t.val)
		}
		return &eqlLitExpr{val: fv}, nil
	case eqlTokIdent:
		low := strings.ToLower(t.val)
		if low == "true" {
			p.pos++
			return &eqlLitExpr{val: true}, nil
		}
		if low == "false" {
			p.pos++
			return &eqlLitExpr{val: false}, nil
		}
		if low == "null" {
			p.pos++
			return &eqlLitExpr{val: nil}, nil
		}
		p.pos++
		if p.cur().kind == eqlTokLParen {
			p.pos++
			var args []eqlExpr
			for p.cur().kind != eqlTokRParen && p.cur().kind != eqlTokEOF {
				a, aErr := p.parseOr()
				if aErr != nil {
					return nil, aErr
				}
				args = append(args, a)
				if p.cur().kind == eqlTokComma {
					p.pos++
					continue
				}
				break
			}
			if p.cur().kind != eqlTokRParen {
				return nil, fmt.Errorf("expected ')' in EQL function %s", t.val)
			}
			p.pos++
			return &eqlFuncExpr{name: t.val, args: args}, nil
		}
		return &eqlFieldExpr{name: t.val}, nil
	default:
		return nil, fmt.Errorf("unexpected token [%s] in EQL expression", t.raw)
	}
}

func evalEQLExpr(ex eqlExpr, doc map[string]any) (any, error) {
	switch e := ex.(type) {
	case *eqlLitExpr:
		return e.val, nil
	case *eqlFieldExpr:
		if v := getNestedOrArrayDocValRound63(doc, e.name); v != nil {
			return v, nil
		}
		if strings.HasSuffix(e.name, ".keyword") {
			if base := strings.TrimSuffix(e.name, ".keyword"); base != "" {
				return getNestedOrArrayDocValRound63(doc, base), nil
			}
		}
		return nil, nil
	case *eqlNotExpr:
		v, err := evalEQLExpr(e.sub, doc)
		if err != nil {
			return nil, err
		}
		b, ok := v.(bool)
		if !ok {
			return false, nil
		}
		return !b, nil
	case *eqlInExpr:
		lv, err := evalEQLExpr(e.left, doc)
		if err != nil {
			return nil, err
		}
		if lv == nil {
			return false, nil
		}
		matched := false
		for _, item := range e.list {
			rv, rErr := evalEQLExpr(item, doc)
			if rErr != nil {
				return nil, rErr
			}
			if eqlCompareAny(lv, rv, "==") {
				matched = true
				break
			}
		}
		if e.negate {
			return !matched, nil
		}
		return matched, nil
	case *eqlBinExpr:
		if e.op == "and" {
			lv, err := evalEQLExpr(e.left, doc)
			if err != nil {
				return nil, err
			}
			if b, ok := lv.(bool); !ok || !b {
				return false, nil
			}
			rv, err := evalEQLExpr(e.right, doc)
			if err != nil {
				return nil, err
			}
			b2, ok2 := rv.(bool)
			return ok2 && b2, nil
		}
		if e.op == "or" {
			lv, err := evalEQLExpr(e.left, doc)
			if err != nil {
				return nil, err
			}
			if b, ok := lv.(bool); ok && b {
				return true, nil
			}
			rv, err := evalEQLExpr(e.right, doc)
			if err != nil {
				return nil, err
			}
			b2, ok2 := rv.(bool)
			return ok2 && b2, nil
		}
		lv, err := evalEQLExpr(e.left, doc)
		if err != nil {
			return nil, err
		}
		rv, err := evalEQLExpr(e.right, doc)
		if err != nil {
			return nil, err
		}
		if e.op == "==" && rv == nil {
			return lv == nil, nil
		}
		if e.op == "!=" && rv == nil {
			return lv != nil, nil
		}
		if lv == nil || rv == nil {
			return false, nil
		}
		if e.op == "regex" || e.op == "~" {
			re, rErr := painless.CompileBoundedRawRegex(fmt.Sprintf("%v", rv))
			if rErr != nil {
				return nil, fmt.Errorf("invalid regex [%v]: %v", rv, rErr)
			}
			for _, s := range eqlCandidateStrings(lv) {
				if re.MatchString(s) {
					return true, nil
				}
			}
			return false, nil
		}
		return eqlCompareAny(lv, rv, e.op), nil

	case *eqlFuncExpr:
		fn := strings.ToLower(e.name)
		vals := make([]any, len(e.args))
		for i, a := range e.args {
			v, err := evalEQLExpr(a, doc)
			if err != nil {
				return nil, err
			}
			vals[i] = v
		}
		switch fn {
		case "length":
			if len(vals) < 1 || vals[0] == nil {
				return nil, nil
			}
			if arr, ok := vals[0].([]any); ok {
				return int64(len(arr)), nil
			}
			return int64(utf8.RuneCountInString(fmt.Sprintf("%v", vals[0]))), nil
		case "startswith":
			if len(vals) < 2 || vals[0] == nil || vals[1] == nil {
				return false, nil
			}
			pref := fmt.Sprintf("%v", vals[1])
			for _, s := range eqlCandidateStrings(vals[0]) {
				if strings.HasPrefix(s, pref) {
					return true, nil
				}
			}
			return false, nil
		case "endswith":
			if len(vals) < 2 || vals[0] == nil || vals[1] == nil {
				return false, nil
			}
			sfx := fmt.Sprintf("%v", vals[1])
			for _, s := range eqlCandidateStrings(vals[0]) {
				if strings.HasSuffix(s, sfx) {
					return true, nil
				}
			}
			return false, nil
		case "stringcontains":
			if len(vals) < 2 || vals[0] == nil || vals[1] == nil {
				return false, nil
			}
			sub := fmt.Sprintf("%v", vals[1])
			for _, s := range eqlCandidateStrings(vals[0]) {
				if strings.Contains(s, sub) {
					return true, nil
				}
			}
			return false, nil
		case "cidrmatch":
			if len(vals) < 2 || vals[0] == nil {
				return false, nil
			}
			var nets []*net.IPNet
			for _, cidrArg := range vals[1:] {
				if cidrArg == nil {
					continue
				}
				_, ipNet, cErr := net.ParseCIDR(fmt.Sprintf("%v", cidrArg))
				if cErr != nil {
					return nil, fmt.Errorf("invalid CIDR [%v]: %v", cidrArg, cErr)
				}
				nets = append(nets, ipNet)
			}
			for _, ipStr := range eqlCandidateStrings(vals[0]) {
				ip := net.ParseIP(strings.TrimSpace(ipStr))
				if ip == nil {
					continue
				}
				for _, n := range nets {
					if n.Contains(ip) {
						return true, nil
					}
				}
			}
			return false, nil
		case "regex":
			if len(vals) < 2 || vals[0] == nil || vals[1] == nil {
				return false, nil
			}
			re, rErr := painless.CompileBoundedRawRegex(fmt.Sprintf("%v", vals[1]))
			if rErr != nil {
				return nil, fmt.Errorf("invalid regex [%v]: %v", vals[1], rErr)
			}
			for _, s := range eqlCandidateStrings(vals[0]) {
				if re.MatchString(s) {
					return true, nil
				}
			}
			return false, nil
		default:
			return nil, fmt.Errorf("unknown EQL function [%s]", e.name)
		}
	}
	return false, nil
}

func eqlCandidateStrings(v any) []string {
	if arr, ok := v.([]any); ok {
		out := make([]string, 0, len(arr))
		for _, el := range arr {
			if el != nil {
				out = append(out, fmt.Sprintf("%v", el))
			}
		}
		return out
	}
	return []string{fmt.Sprintf("%v", v)}
}

func eqlCompareAny(lv, rv any, op string) bool {
	if arr, ok := lv.([]any); ok {
		if op == "!=" {
			for _, el := range arr {
				if eqlCompareAny(el, rv, "==") {
					return false
				}
			}
			return len(arr) > 0
		}
		for _, el := range arr {
			if eqlCompareAny(el, rv, op) {
				return true
			}
		}
		return false
	}
	switch op {
	case "==":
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
	case ":", "like":
		pat := fmt.Sprintf("%v", rv)
		return matchESQLLike(strings.ToLower(fmt.Sprintf("%v", lv)), strings.ToLower(pat))
	}
	return false
}

func eqlMatchesStage(st eqlStageSpec, doc map[string]any, catField string) (bool, error) {
	if !strings.EqualFold(st.category, "any") {
		catVal := getNestedOrArrayDocValRound63(doc, catField)
		if catVal == nil || !eqlCompareAny(catVal, st.category, "==") {
			return false, nil
		}
	}
	res, err := evalEQLExpr(st.where, doc)
	if err != nil {
		return false, err
	}
	b, ok := res.(bool)
	return ok && b, nil
}

func extractEQLTimestampMillis(doc map[string]any, tsField string) int64 {
	raw := getNestedOrArrayDocValRound63(doc, tsField)
	if raw == nil {
		return 0
	}
	if t, ok := parseESQLDateTime(raw); ok {
		return t.UnixMilli()
	}
	if iv, ok := toInt64(raw); ok {
		return iv
	}
	return 0
}

func (s *Server) handleEQLSearchAPIRound57(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if segs[0] == "_eql" && len(segs) >= 3 && segs[1] == "search" {
		if segs[2] == "status" && len(segs) >= 4 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			id := strings.TrimSpace(segs[3])
			s.mu.RLock()
			entry, exists := s.eqlSearches[id]
			var owner string
			expMS := time.Now().UTC().UnixMilli() + 86400000
			if exists && entry != nil {
				owner, _ = entry["__owner_username"].(string)
				if v, okE := toInt64(entry["__expiration_ms"]); okE && v > 0 {
					expMS = v
				}
			}
			s.mu.RUnlock()
			if exists && owner != "" && !callerIsAdmin && caller != owner {
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/eql/status] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"id":                        id,
				"is_running":                false,
				"is_partial":                false,
				"completion_status":         200,
				"expiration_time_in_millis": expMS,
			})
			return
		}
		id := strings.TrimSpace(segs[2])
		if len(segs) == 4 && segs[2] == "delete" {
			id = strings.TrimSpace(segs[3])
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.Lock()
			entry, exists := s.eqlSearches[id]
			var respCopy map[string]any
			var denied bool
			if exists {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					denied = true
				} else {
					respCopy = deepCloneDocMap(entry)
					if r.Method == http.MethodGet {
						if dropAfterGet, _ := entry["__delete_on_get"].(bool); dropAfterGet {
							delete(s.eqlSearches, id)
						}
					}
					delete(respCopy, "__delete_on_get")
					delete(respCopy, "__expiration_ms")
					delete(respCopy, "__owner_username")
				}
			}
			s.mu.Unlock()
			if denied {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/eql/get] is unauthorized for user [%s]", caller))
				return
			}
			if !exists {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, respCopy)
		case http.MethodDelete:
			s.mu.Lock()
			entry, exists := s.eqlSearches[id]
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/eql/delete] is unauthorized for user [%s]", caller))
					return
				}
			}
			delete(s.eqlSearches, id)
			s.mu.Unlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	targetIndex := "_all"
	if len(segs) == 3 && segs[1] == "_eql" && segs[2] == "search" {
		targetIndex = strings.TrimSpace(segs[0])
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	rmDefs, rmErr := validateEQLRuntimeMappingsRound63(body["runtime_mappings"])
	if rmErr != nil {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", rmErr.Error())
		return
	}
	queryStr, _ := body["query"].(string)
	if strings.TrimSpace(queryStr) == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [query] cannot be empty;")
		return
	}
	toks, err := tokenizeEQL(queryStr)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "verification_exception", err.Error())
		return
	}
	parser := &eqlParser{toks: toks, allowImplicitWhere: s.hasExplicitTargetESVersion()}
	ast, err := parser.parseQuery()
	if err != nil {
		writeESError(w, http.StatusBadRequest, "verification_exception", err.Error())
		return
	}
	if colErr := validateEQLQueryColumnsRound63(s, r.Context(), targetIndex, queryStr, ast, rmDefs); colErr != nil {
		writeESError(w, http.StatusBadRequest, "verification_exception", colErr.Error())
		return
	}

	sizeVal := 10
	if sz, okSz := toInt64(body["size"]); okSz && sz >= 0 {
		sizeVal = int(sz)
	}
	tsField := "@timestamp"
	if tf, okTF := body["timestamp_field"].(string); okTF && strings.TrimSpace(tf) != "" {
		tsField = strings.TrimSpace(tf)
	}
	catField := "event.category"
	if cf, okCF := body["event_category_field"].(string); okCF && strings.TrimSpace(cf) != "" {
		catField = strings.TrimSpace(cf)
	}

	searchDSL := map[string]any{"size": 10000}
	if body["runtime_mappings"] != nil {
		searchDSL["runtime_mappings"] = body["runtime_mappings"]
	}
	if body["fields"] != nil {
		searchDSL["fields"] = body["fields"]
	}
	if filterMap, okF := body["filter"].(map[string]any); okF && len(filterMap) > 0 {
		searchDSL["query"] = filterMap
	} else {
		searchDSL["query"] = map[string]any{"match_all": map[string]any{}}
	}
	dslBytes, _ := json.Marshal(searchDSL)
	subReq, reqErr := http.NewRequestWithContext(r.Context(), http.MethodPost, "/_search", bytes.NewReader(dslBytes))
	if reqErr != nil {
		writeESError(w, http.StatusInternalServerError, "internal_server_error", reqErr.Error())
		return
	}
	subReq.URL.RawQuery = "ignore_unavailable=true&allow_no_indices=true"
	if r.URL != nil {
		qIn := r.URL.Query()
		if qIn.Has("ignore_unavailable") || qIn.Has("allow_no_indices") {
			subReq.URL.RawQuery = qIn.Encode()
		}
	}
	if targetIndex != "" && targetIndex != "_all" {
		subReq.SetPathValue("index", targetIndex)
	}
	capW := &asyncCaptureResponseWriter{}
	s.handleSearch(capW, subReq)
	if capW.code >= 400 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(capW.code)
		_, _ = w.Write(capW.body.Bytes())
		return
	}
	var searchResp map[string]any
	dec := json.NewDecoder(bytes.NewReader(capW.body.Bytes()))
	dec.UseNumber()
	_ = dec.Decode(&searchResp)
	hitsWrapper, _ := searchResp["hits"].(map[string]any)
	rawHits, _ := hitsWrapper["hits"].([]any)

	type candidateEvent struct {
		hit map[string]any
		doc map[string]any
		ts  int64
	}
	candidates := make([]candidateEvent, 0, len(rawHits))
	for _, hAny := range rawHits {
		hm, okM := hAny.(map[string]any)
		if !okM {
			continue
		}
		src, _ := hm["_source"].(map[string]any)
		normDoc := make(map[string]any, len(src))
		for k, v := range src {
			normDoc[k] = normalizeESQLNumber(v)
		}
		hmFields, _ := hm["fields"].(map[string]any)
		if len(hmFields) > 0 || len(rmDefs) > 0 {
			evalEQLRuntimeFieldsOnDocRound63(normDoc, hmFields, rmDefs)
		}
		patchEQLHitFieldsRound63(hm, normDoc, body["fields"], rmDefs)
		candidates = append(candidates, candidateEvent{
			hit: hm,
			doc: normDoc,
			ts:  extractEQLTimestampMillis(normDoc, tsField),
		})
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].ts != candidates[j].ts {
			return candidates[i].ts < candidates[j].ts
		}
		idI, _ := candidates[i].hit["_id"].(string)
		idJ, _ := candidates[j].hit["_id"].(string)
		return idI < idJ
	})

	eventsOut := []any{}
	sequencesOut := []any{}
	totalMatched := 0

	if !ast.isSequence {
		for _, cand := range candidates {
			matched, evalErr := eqlMatchesStage(ast.single, cand.doc, catField)
			if evalErr != nil {
				writeESError(w, http.StatusBadRequest, "verification_exception", evalErr.Error())
				return
			}
			if matched {
				totalMatched++
				if len(eventsOut) < sizeVal {
					eventsOut = append(eventsOut, cand.hit)
				}
			}
		}
	} else if ast.isSample {
		stageKeysFor := func(stageIdx int) []eqlExpr {
			if len(ast.stages[stageIdx].byKeys) > 0 {
				return ast.stages[stageIdx].byKeys
			}
			return ast.byKeys
		}
		type sampleGroup struct {
			joinKeys   []any
			perStage   [][]int // candidate indices matching each stage
			usedEvents map[int]bool
		}
		var grpOrder []string
		groups := make(map[string]*sampleGroup)
		for ci, cand := range candidates {
			for stIdx, st := range ast.stages {
				tuples := extractEQLJoinKeyTuplesRound63(cand.doc, stageKeysFor(stIdx))
				if len(tuples) == 0 {
					continue
				}
				matched, sErr := eqlMatchesStage(st, cand.doc, catField)
				if sErr != nil {
					writeESError(w, http.StatusBadRequest, "verification_exception", sErr.Error())
					return
				}
				if !matched {
					continue
				}
				for _, tup := range tuples {
					jk := tup.key
					g := groups[jk]
					if g == nil {
						g = &sampleGroup{
							joinKeys:   tup.vals,
							perStage:   make([][]int, len(ast.stages)),
							usedEvents: make(map[int]bool),
						}
						groups[jk] = g
						grpOrder = append(grpOrder, jk)
					}
					g.perStage[stIdx] = append(g.perStage[stIdx], ci)
				}
			}
		}
		for _, jk := range grpOrder {
			g := groups[jk]
			for {
				chosen := make([]int, len(ast.stages))
				usedInSample := make(map[int]bool, len(ast.stages))
				okAll := true
				for stIdx := range ast.stages {
					foundEvt := -1
					for _, ci := range g.perStage[stIdx] {
						if !g.usedEvents[ci] && !usedInSample[ci] {
							foundEvt = ci
							break
						}
					}
					if foundEvt < 0 {
						okAll = false
						break
					}
					chosen[stIdx] = foundEvt
					usedInSample[foundEvt] = true
				}
				if !okAll {
					break
				}
				evts := make([]any, len(chosen))
				for stIdx, ci := range chosen {
					g.usedEvents[ci] = true
					evts[stIdx] = candidates[ci].hit
				}
				totalMatched++
				if len(sequencesOut) < sizeVal {
					sequencesOut = append(sequencesOut, map[string]any{
						"join_keys": g.joinKeys,
						"events":    evts,
					})
				}
			}
		}
	} else {
		type seqProgress struct {
			joinKeys []any
			events   []any
			startTS  int64
		}
		active := make(map[string][]*seqProgress)
		stageKeysFor := func(stageIdx int) []eqlExpr {
			if len(ast.stages[stageIdx].byKeys) > 0 {
				return ast.stages[stageIdx].byKeys
			}
			return ast.byKeys
		}

		for _, cand := range candidates {
			// 1. Check `until` abort stage against in-flight sequences.
			if ast.untilStage != nil {
				uMatched, uErr := eqlMatchesStage(*ast.untilStage, cand.doc, catField)
				if uErr != nil {
					writeESError(w, http.StatusBadRequest, "verification_exception", uErr.Error())
					return
				}
				if uMatched {
					uKeyExprs := ast.untilStage.byKeys
					if len(uKeyExprs) == 0 {
						uKeyExprs = stageKeysFor(0)
					}
					for _, tup := range extractEQLJoinKeyTuplesRound63(cand.doc, uKeyExprs) {
						delete(active, tup.key)
					}
				}
			}

			// 2. Advance existing partial sequences from highest stage down to stage 1 so
			// overlapping sequences share matching events without starving earlier starts.
			advancedProgs := make(map[*seqProgress]bool)
			for stIdx := len(ast.stages) - 1; stIdx >= 1; stIdx-- {
				keyExprs := stageKeysFor(stIdx)
				tuples := extractEQLJoinKeyTuplesRound63(cand.doc, keyExprs)
				if len(tuples) == 0 {
					continue
				}
				stMatchedChecked := false
				stMatched := false
				for _, tup := range tuples {
					jk := tup.key
					progs := active[jk]
					if len(progs) == 0 {
						continue
					}
					if ast.hasMaxspan {
						validProgs := progs[:0]
						for _, pr := range progs {
							if cand.ts-pr.startTS <= ast.maxspanMS {
								validProgs = append(validProgs, pr)
							}
						}
						progs = validProgs
						if len(progs) == 0 {
							delete(active, jk)
							continue
						}
						active[jk] = progs
					}
					targetIdxInQueue := -1
					for qi, pr := range progs {
						if len(pr.events) == stIdx && !advancedProgs[pr] {
							targetIdxInQueue = qi
							break
						}
					}
					if targetIdxInQueue < 0 {
						continue
					}
					if !stMatchedChecked {
						var sErr error
						stMatched, sErr = eqlMatchesStage(ast.stages[stIdx], cand.doc, catField)
						if sErr != nil {
							writeESError(w, http.StatusBadRequest, "verification_exception", sErr.Error())
							return
						}
						stMatchedChecked = true
					}
					if stMatched {
						prog := progs[targetIdxInQueue]
						prog.events = append(prog.events, cand.hit)
						advancedProgs[prog] = true
						if len(prog.events) == len(ast.stages) && len(ast.absentAfter[len(ast.stages)]) == 0 {
							totalMatched++
							if len(sequencesOut) < sizeVal {
								sequencesOut = append(sequencesOut, map[string]any{
									"join_keys": prog.joinKeys,
									"events":    interleaveEQLMissingStageEventsRound63(prog.events, ast.absentAfter),
								})
							}
							progs = append(progs[:targetIdxInQueue], progs[targetIdxInQueue+1:]...)
							if len(progs) == 0 {
								delete(active, jk)
							} else {
								active[jk] = progs
							}
						}
					}
				}
			}

			// 3. Check `![...]` absent stages only against sequences that did NOT just advance
			// on this event (e.g., an event completing stage 1 does not trigger ![...] after stage 0).
			for afterPos, absList := range ast.absentAfter {
				for _, absSt := range absList {
					aMatched, aErr := eqlMatchesStage(absSt, cand.doc, catField)
					if aErr != nil {
						writeESError(w, http.StatusBadRequest, "verification_exception", aErr.Error())
						return
					}
					if aMatched {
						aKeyExprs := absSt.byKeys
						if len(aKeyExprs) == 0 {
							aKeyExprs = stageKeysFor(0)
						}
						for _, tup := range extractEQLJoinKeyTuplesRound63(cand.doc, aKeyExprs) {
							jk := tup.key
							if progs := active[jk]; len(progs) > 0 {
								kept := progs[:0]
								for _, pr := range progs {
									withinSpan := !ast.hasMaxspan || cand.ts-pr.startTS <= ast.maxspanMS
									if advancedProgs[pr] || len(pr.events) != afterPos || !withinSpan {
										kept = append(kept, pr)
									}
								}
								if len(kept) == 0 {
									delete(active, jk)
								} else {
									active[jk] = kept
								}
							}
						}
					}
				}
			}

			// 4. Evaluate stage 0 independently so overlapping sequences start on any matching event.
			keyExprs0 := stageKeysFor(0)
			tuples0 := extractEQLJoinKeyTuplesRound63(cand.doc, keyExprs0)
			if len(tuples0) > 0 {
				st0Matched, sErr := eqlMatchesStage(ast.stages[0], cand.doc, catField)
				if sErr != nil {
					writeESError(w, http.StatusBadRequest, "verification_exception", sErr.Error())
					return
				}
				if st0Matched {
					for _, tup := range tuples0 {
						active[tup.key] = append(active[tup.key], &seqProgress{
							joinKeys: tup.vals,
							events:   []any{cand.hit},
							startTS:  cand.ts,
						})
					}
				}
			}
		}

		// Emit sequences with trailing absent stages (`[a] ![b]` or `[a] [b] ![c]`) that were not aborted!
		if len(ast.absentAfter[len(ast.stages)]) > 0 && len(active) > 0 {
			var survivors []*seqProgress
			for _, progs := range active {
				for _, prog := range progs {
					if len(prog.events) == len(ast.stages) {
						survivors = append(survivors, prog)
					}
				}
			}
			sort.SliceStable(survivors, func(i, j int) bool {
				return survivors[i].startTS < survivors[j].startTS
			})
			for _, prog := range survivors {
				totalMatched++
				if len(sequencesOut) < sizeVal {
					sequencesOut = append(sequencesOut, map[string]any{
						"join_keys": prog.joinKeys,
						"events":    interleaveEQLMissingStageEventsRound63(prog.events, ast.absentAfter),
					})
				}
			}
		}
	}

	keepOnCompletion := true
	hasExplicitKeepFalse := false
	if koc, hasK := body["keep_on_completion"].(bool); hasK {
		keepOnCompletion = koc
		hasExplicitKeepFalse = !koc
	}
	if r.URL.Query().Has("keep_on_completion") {
		keepOnCompletion = isTruthyBoolQueryParam(r, "keep_on_completion")
		hasExplicitKeepFalse = !keepOnCompletion
	}
	hasWaitTimeout := body["wait_for_completion_timeout"] != nil || r.URL.Query().Has("wait_for_completion_timeout")
	eqlKeepAliveTTL := defaultMaxSearchKeepAliveTTLR73
	eqlKeepAliveRaw := ""
	if ka, okKA := body["keep_alive"].(string); okKA && strings.TrimSpace(ka) != "" {
		eqlKeepAliveRaw = strings.TrimSpace(ka)
	}
	if r.URL != nil && r.URL.Query().Has("keep_alive") {
		eqlKeepAliveRaw = strings.TrimSpace(r.URL.Query().Get("keep_alive"))
	}
	if eqlKeepAliveRaw != "" {
		parsedKA, errKA := parseESPositiveDuration(eqlKeepAliveRaw)
		if errKA != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("failed to parse setting [keep_alive] with value [%s] as a time value: %v", eqlKeepAliveRaw, errKA))
			return
		}
		if kaErr := validateKeepAliveAgainstClusterLimitR73(s, parsedKA, eqlKeepAliveRaw, "eql"); kaErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", kaErr.Error())
			return
		}
		eqlKeepAliveTTL = parsedKA
	}

	nowMS := time.Now().UTC().UnixMilli()
	s.mu.Lock()
	if s.eqlSearches == nil {
		s.eqlSearches = make(map[string]map[string]any)
	}
	for ek, ev := range s.eqlSearches {
		if ev != nil {
			if expMs, okE := toInt64(ev["__expiration_ms"]); okE && expMs > 0 && nowMS > expMs {
				delete(s.eqlSearches, ek)
			}
		}
	}
	if (keepOnCompletion || hasWaitTimeout) && caller != "" && !callerIsAdmin {
		ownedCount := 0
		for _, ev := range s.eqlSearches {
			if ev != nil && strVal(ev["__owner_username"]) == caller {
				ownedCount++
			}
		}
		if qSt, qET, qER := checkPrincipalSessionQuotaLockedR73(caller, callerIsAdmin, ownedCount, "eql_async"); qSt != 0 {
			s.mu.Unlock()
			writeESError(w, qSt, qET, qER)
			return
		}
	}
	eqlID := nextEQLSearchIDR62Admin()
	resp := map[string]any{
		"id":         eqlID,
		"is_partial": false,
		"is_running": false,
		"took":       1,
		"timed_out":  false,
		"hits": map[string]any{
			"total": map[string]any{
				"value":    totalMatched,
				"relation": "eq",
			},
			"events":    eventsOut,
			"sequences": sequencesOut,
		},
	}
	if keepOnCompletion || hasWaitTimeout {
		evictBoundedAsyncRegistryLockedR62Admin(s.eqlSearches)
		stored := deepCloneDocMap(resp)
		stored["__expiration_ms"] = nowMS + eqlKeepAliveTTL.Milliseconds()
		if caller != "" {
			stored["__owner_username"] = caller
		}
		if hasExplicitKeepFalse {
			stored["__delete_on_get"] = true
		}
		s.eqlSearches[eqlID] = stored
	}
	s.mu.Unlock()
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

// ============================================================================
// Round 57 F5: Stateful Snapshot/Restore, _mount, Cache Clear, Repo _analyze & SLM
// ============================================================================

// applyJavaRegexSimpleReplacement applies simple Java regex replacement ($1 -> ${1}, \$ -> $$)
// used by snapshot restore rename_replacement.
func applyJavaRegexSimpleReplacement(re *regexp.Regexp, src, repl string) string {
	if re == nil {
		return src
	}
	res, err := applyIngestGsubReplacement(re, src, repl)
	if err != nil {
		return re.ReplaceAllString(src, repl)
	}
	return res
}

// exportSnapshotIndexData exports schemas, shredded documents, custom settings, and aliases
// for the given snapshot indices in a backend-agnostic manner.
// Caller MUST NOT hold s.mu while calling this helper (it flushes & queries backend).
func (s *Server) exportSnapshotIndexData(ctx context.Context, indices []string) (
	savedSchemas map[string]*schema.IndexSchema,
	savedDocs map[string]any,
	savedSettings map[string]any,
	savedAliases map[string]any,
) {
	savedSchemas = make(map[string]*schema.IndexSchema, len(indices))
	savedDocs = make(map[string]any, len(indices))
	savedSettings = make(map[string]any, len(indices))
	savedAliases = make(map[string]any, len(indices))

	s.mu.RLock()
	type idxExportMeta struct {
		name    string
		sch     *schema.IndexSchema
		routing map[string]string
	}
	metas := make([]idxExportMeta, 0, len(indices))
	for _, idxName := range indices {
		sch := s.indices[idxName]
		if sch != nil {
			savedSchemas[idxName] = sch
			var rtCopy map[string]string
			if rm := s.docRouting[idxName]; len(rm) > 0 {
				rtCopy = make(map[string]string, len(rm))
				for k, v := range rm {
					rtCopy[k] = v
				}
			}
			metas = append(metas, idxExportMeta{name: idxName, sch: sch, routing: rtCopy})
		}
		if cs := s.indexCustomSettings[idxName]; len(cs) > 0 {
			savedSettings[idxName] = deepCloneDocMap(cs)
		}
		idxAliasMap := make(map[string]any)
		for aliasName, targets := range s.aliases {
			hasIdx := false
			for _, t := range targets {
				if t == idxName {
					hasIdx = true
					break
				}
			}
			if !hasIdx {
				continue
			}
			amObj := map[string]any{}
			if byIdx, okM := s.aliasMeta[aliasName]; okM {
				if meta, okIdx := byIdx[idxName]; okIdx {
					if meta.Filter != nil {
						if fb, err := json.Marshal(meta.Filter); err == nil {
							var fm map[string]any
							if json.Unmarshal(fb, &fm) == nil && fm != nil {
								amObj["filter"] = fm
							}
						}
					}
					if meta.IndexRouting != "" {
						amObj["index_routing"] = meta.IndexRouting
					}
					if meta.SearchRouting != "" {
						amObj["search_routing"] = meta.SearchRouting
					}
					if meta.Routing != "" {
						amObj["routing"] = meta.Routing
					}
					if meta.IsWriteIndex != nil {
						amObj["is_write_index"] = *meta.IsWriteIndex
					}
				}
			}
			idxAliasMap[aliasName] = amObj
		}
		if len(idxAliasMap) > 0 {
			savedAliases[idxName] = idxAliasMap
		}
	}
	opts := s.transpileOpts
	s.mu.RUnlock()

	opts.MaxResultWindow = 1_000_000
	for _, m := range metas {
		if s.coalescer != nil {
			_ = s.coalescer.FlushTable(ctx, m.sch.DorisTable)
		}
		if s.backend == nil {
			continue
		}
		tr := transpiler.NewTranspiler(m.sch, opts)
		batchSize := 1000
		var searchAfter []any
		var docList []any
		for {
			plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
				Size:           &batchSize,
				TrackTotalHits: false,
				Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
				SearchAfter:    searchAfter,
			})
			if err != nil {
				break
			}
			hits, err := s.backend.QueryHits(ctx, plan.HitsSQL)
			if err != nil || len(hits) == 0 {
				break
			}
			for _, h := range hits {
				srcBytes := h.EffectiveSource()
				if len(srcBytes) == 0 {
					srcBytes = h.Source
				}
				rec := map[string]any{
					"id":      h.ID,
					"version": h.Version,
					"source":  string(srcBytes),
				}
				if m.routing != nil {
					if rv := m.routing[h.ID]; rv != "" {
						rec["routing"] = rv
					}
				}
				docList = append(docList, rec)
			}
			searchAfter = []any{hits[len(hits)-1].ID}
			if len(hits) < batchSize {
				break
			}
		}
		savedDocs[m.name] = docList
	}
	return savedSchemas, savedDocs, savedSettings, savedAliases
}

// restoreSnapshotIndexArtifacts restores documents, custom settings, and aliases from rawSnap
// for srcIdx into targetIdx (restoredSchema). Caller MUST NOT hold s.mu.
func (s *Server) restoreSnapshotIndexArtifacts(
	ctx context.Context,
	rawSnap map[string]any,
	srcIdx, targetIdx string,
	restoredSchema *schema.IndexSchema,
	reqMap map[string]any,
	isMount bool,
) {
	if rawSnap == nil {
		return
	}
	// 1. Restore custom settings (respecting ignore_index_settings & index_settings overrides)
	ignoredSettings := make(map[string]bool)
	if rawIgnore, hasIgn := reqMap["ignore_index_settings"]; hasIgn && rawIgnore != nil {
		switch iv := rawIgnore.(type) {
		case []any:
			for _, it := range iv {
				k := strings.TrimPrefix(strings.TrimSpace(fmt.Sprintf("%v", it)), "index.")
				if k != "" {
					ignoredSettings[k] = true
				}
			}
		case string:
			for _, p := range strings.Split(iv, ",") {
				k := strings.TrimPrefix(strings.TrimSpace(p), "index.")
				if k != "" {
					ignoredSettings[k] = true
				}
			}
		}
	}

	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	if s.indexCustomSettings[targetIdx] == nil {
		s.indexCustomSettings[targetIdx] = make(map[string]any)
	}
	if allSavedSettings, okS := rawSnap["__settings"].(map[string]any); okS {
		if idxSaved, okI := allSavedSettings[srcIdx].(map[string]any); okI {
			for k, v := range idxSaved {
				cleanK := strings.TrimPrefix(k, "index.")
				if ignoredSettings[cleanK] || ignoredSettings[k] {
					continue
				}
				// Also check prefix wildcards in ignore_index_settings
				skipWildcard := false
				for pat := range ignoredSettings {
					if strings.ContainsAny(pat, "*?") && matchWildcardPattern(pat, cleanK) {
						skipWildcard = true
						break
					}
				}
				if skipWildcard {
					continue
				}
				s.indexCustomSettings[targetIdx][cleanK] = deepCloneIngestValue(v)
			}
		}
	}
	if isMount {
		s.indexCustomSettings[targetIdx]["store.type"] = "snapshot"
	}
	if idxOverrides, okO := reqMap["index_settings"].(map[string]any); okO {
		for k, v := range idxOverrides {
			if subMap, isMap := v.(map[string]any); isMap && k == "index" {
				for sk, sv := range subMap {
					cleanSK := strings.TrimPrefix(sk, "index.")
					s.indexCustomSettings[targetIdx][cleanSK] = deepCloneIngestValue(sv)
				}
			} else {
				cleanK := strings.TrimPrefix(k, "index.")
				s.indexCustomSettings[targetIdx][cleanK] = deepCloneIngestValue(v)
			}
		}
	}
	if !ignoredSettings["default_pipeline"] && !ignoredSettings["index.default_pipeline"] {
		var savedDP string
		switch dpMap := rawSnap["__default_pipelines"].(type) {
		case map[string]string:
			savedDP = dpMap[srcIdx]
		case map[string]any:
			savedDP, _ = dpMap[srcIdx].(string)
		}
		if savedDP != "" {
			if s.indexDefaultPipelines == nil {
				s.indexDefaultPipelines = make(map[string]string)
			}
			s.indexDefaultPipelines[targetIdx] = savedDP
		}
	}
	if !ignoredSettings["final_pipeline"] && !ignoredSettings["index.final_pipeline"] {
		var savedFP string
		switch fpMap := rawSnap["__final_pipelines"].(type) {
		case map[string]string:
			savedFP = fpMap[srcIdx]
		case map[string]any:
			savedFP, _ = fpMap[srcIdx].(string)
		}
		if savedFP != "" {
			if s.indexFinalPipelines == nil {
				s.indexFinalPipelines = make(map[string]string)
			}
			s.indexFinalPipelines[targetIdx] = savedFP
		}
	}
	if dpOver, okDP := s.indexCustomSettings[targetIdx]["default_pipeline"].(string); okDP {
		if s.indexDefaultPipelines == nil {
			s.indexDefaultPipelines = make(map[string]string)
		}
		if dpOver == "" || dpOver == "_none" {
			delete(s.indexDefaultPipelines, targetIdx)
		} else {
			s.indexDefaultPipelines[targetIdx] = dpOver
		}
	}
	if fpOver, okFP := s.indexCustomSettings[targetIdx]["final_pipeline"].(string); okFP {
		if s.indexFinalPipelines == nil {
			s.indexFinalPipelines = make(map[string]string)
		}
		if fpOver == "" || fpOver == "_none" {
			delete(s.indexFinalPipelines, targetIdx)
		} else {
			s.indexFinalPipelines[targetIdx] = fpOver
		}
	}
	s.setFreshIndexCreationDateLocked(targetIdx)

	// 2. Restore aliases when include_aliases != false (default true for _restore, default false for _mount unless include_aliases: true)
	aliasesToPersist := make(map[string][]string)
	includeAliases := !isMount
	if ia, hasIA := reqMap["include_aliases"].(bool); hasIA {
		includeAliases = ia
	}
	if includeAliases {
		if allSavedAliases, okA := rawSnap["__aliases"].(map[string]any); okA {
			if idxAliases, okIA := allSavedAliases[srcIdx].(map[string]any); okIA {
				if s.aliases == nil {
					s.aliases = make(map[string][]string)
				}
				if s.aliasMeta == nil {
					s.aliasMeta = make(map[string]map[string]AliasMetadata)
				}
				for aliasName, rawMeta := range idxAliases {
					alreadyLinked := false
					for _, existingTgt := range s.aliases[aliasName] {
						if existingTgt == targetIdx {
							alreadyLinked = true
							break
						}
					}
					if !alreadyLinked {
						s.aliases[aliasName] = append(s.aliases[aliasName], targetIdx)
					}
					if metaMap, okMM := rawMeta.(map[string]any); okMM && len(metaMap) > 0 {
						var am AliasMetadata
						if fm, okF := metaMap["filter"]; okF && fm != nil {
							var q esast.Query
							if fb, err := json.Marshal(fm); err == nil && json.Unmarshal(fb, &q) == nil {
								am.Filter = &q
							}
						}
						if v, okV := metaMap["index_routing"].(string); okV {
							am.IndexRouting = v
						}
						if v, okV := metaMap["search_routing"].(string); okV {
							am.SearchRouting = v
						}
						if v, okV := metaMap["routing"].(string); okV {
							am.Routing = v
						}
						if v, okV := metaMap["is_write_index"].(bool); okV {
							vb := v
							am.IsWriteIndex = &vb
						}
						if s.aliasMeta[aliasName] == nil {
							s.aliasMeta[aliasName] = make(map[string]AliasMetadata)
						}
						s.aliasMeta[aliasName][targetIdx] = am
					}
					aliasesToPersist[aliasName] = append([]string(nil), s.aliases[aliasName]...)
				}
			}
		}
	}
	if restoredSchema == nil {
		restoredSchema = s.indices[targetIdx]
	}
	s.mu.Unlock()

	if restoredSchema != nil {
		s.persistIndex(ctx, targetIdx, restoredSchema)
	}
	for aName, aTargets := range aliasesToPersist {
		s.persistAlias(ctx, aName, aTargets)
	}

	if restoredSchema == nil {
		return
	}

	// 3. Shred and insert snapshotted documents into targetIdx
	allSavedDocs, okD := rawSnap["__docs"].(map[string]any)
	if !okD {
		return
	}
	rawDocSlice, okS := allSavedDocs[srcIdx].([]any)
	if !okS || len(rawDocSlice) == 0 {
		return
	}

	var buf bytes.Buffer
	type docMetaTrack struct {
		id      string
		ver     int64
		routing string
	}
	var tracked []docMetaTrack
	for _, item := range rawDocSlice {
		rec, okR := item.(map[string]any)
		if !okR {
			continue
		}
		docID, _ := rec["id"].(string)
		if docID == "" {
			continue
		}
		ver, okV := toInt64(rec["version"])
		if !okV || ver <= 0 {
			ver = 1
		}
		srcStr, _ := rec["source"].(string)
		routing, _ := rec["routing"].(string)
		shredded, err := schema.ShredDocument(restoredSchema, docID, ver, false, []byte(srcStr))
		if err != nil {
			continue
		}
		buf.Write(shredded)
		buf.WriteByte('\n')
		tracked = append(tracked, docMetaTrack{id: docID, ver: ver, routing: routing})
	}
	if buf.Len() > 0 {
		_ = s.streamLoad(ctx, restoredSchema.DorisTable, buf.Bytes(), true)
		if s.coalescer != nil {
			_ = s.coalescer.FlushTable(ctx, restoredSchema.DorisTable)
		}
		s.mu.Lock()
		if s.docVersions == nil {
			s.docVersions = make(map[string]map[string]int64)
		}
		if s.docVersions[targetIdx] == nil {
			s.docVersions[targetIdx] = make(map[string]int64)
		}
		if s.docRouting == nil {
			s.docRouting = make(map[string]map[string]string)
		}
		for _, tr := range tracked {
			s.docVersions[targetIdx][tr.id] = tr.ver
			if tr.routing != "" {
				if s.docRouting[targetIdx] == nil {
					s.docRouting[targetIdx] = make(map[string]string)
				}
				s.docRouting[targetIdx][tr.id] = tr.routing
			}
		}
		s.mu.Unlock()
		if s.queryCache != nil {
			s.queryCache.InvalidateAll()
		}
	}
}

// handleSnapshotRepoAnalyzeRound57 implements `POST /_snapshot/{repository}/_analyze` (F5.2).
func (s *Server) handleSnapshotRepoAnalyzeRound57(w http.ResponseWriter, r *http.Request, repo string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.ContentLength != 0 {
		if _, ok := parseJSONBody(w, r); !ok {
			return
		}
	}
	blobCount := 10
	if rawBC := strings.TrimSpace(r.URL.Query().Get("blob_count")); rawBC != "" {
		n, err := strconv.Atoi(rawBC)
		if err != nil || n < 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [blob_count] value ["+rawBC+"]")
			return
		}
		blobCount = n
	}
	// Parse optional parameters and validate readonly/timeout BEFORE returning synthetic analysis.
	concurrency := 5
	if rawC := strings.TrimSpace(r.URL.Query().Get("concurrency")); rawC != "" {
		if n, err := strconv.Atoi(rawC); err == nil && n > 0 {
			concurrency = n
		}
	}
	readNodeCount := blobCount
	if rawRNC := strings.TrimSpace(r.URL.Query().Get("read_node_count")); rawRNC != "" {
		if n, err := strconv.Atoi(rawRNC); err == nil && n >= 0 {
			readNodeCount = n
		}
	}
	earlyReadNodeCount := 1
	if rawERNC := strings.TrimSpace(r.URL.Query().Get("early_read_node_count")); rawERNC != "" {
		if n, err := strconv.Atoi(rawERNC); err == nil && n >= 0 {
			earlyReadNodeCount = n
		}
	} else if r.URL.Query().Get("read_node_count") == "" {
		earlyReadNodeCount = 2
	}
	rareProb := 0.02
	if rawRP := strings.TrimSpace(r.URL.Query().Get("rare_action_probability")); rawRP != "" {
		if f, err := strconv.ParseFloat(rawRP, 64); err == nil && f >= 0 {
			rareProb = f
		}
	}
	parseByteSize := func(raw string, def int64) (string, int64) {
		sVal := strings.TrimSpace(strings.ToLower(raw))
		if sVal == "" {
			return fmt.Sprintf("%db", def), def
		}
		mult := int64(1)
		numStr := sVal
		for _, u := range []struct {
			sfx string
			m   int64
		}{
			{"gb", 1024 * 1024 * 1024},
			{"mb", 1024 * 1024},
			{"kb", 1024},
			{"b", 1},
		} {
			if strings.HasSuffix(sVal, u.sfx) {
				numStr = strings.TrimSuffix(sVal, u.sfx)
				mult = u.m
				break
			}
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(numStr), 10, 64); err == nil && n >= 0 {
			return sVal, n * mult
		}
		return fmt.Sprintf("%db", def), def
	}
	maxBlobStr, maxBlobBytes := parseByteSize(r.URL.Query().Get("max_blob_size"), 4096)
	maxTotalStr, maxTotalBytes := parseByteSize(r.URL.Query().Get("max_total_data_size"), int64(blobCount)*maxBlobBytes)
	detailed := isTruthyBoolQueryParam(r, "detailed")
	human := true
	if r.URL.Query().Has("human") {
		human = isTruthyBoolQueryParam(r, "human")
	}
	timeoutStr := strings.TrimSpace(r.URL.Query().Get("timeout"))

	s.mu.RLock()
	repoObj, exists := s.snapshotRepos[repo]
	snapCount := 0
	if exists && s.snapshots != nil && s.snapshots[repo] != nil {
		snapCount = len(s.snapshots[repo])
	}
	isReadonly := false
	maxSnapBytesPerSec := int64(0)
	if repoObj != nil {
		if stMap, okS := repoObj["settings"].(map[string]any); okS && stMap != nil {
			switch ro := stMap["readonly"].(type) {
			case bool:
				isReadonly = ro
			case string:
				isReadonly = strings.EqualFold(strings.TrimSpace(ro), "true")
			}
			if rawBPS, okB := stMap["max_snapshot_bytes_per_sec"].(string); okB && strings.TrimSpace(rawBPS) != "" {
				_, maxSnapBytesPerSec = parseByteSize(rawBPS, 0)
			}
		}
	}
	s.mu.RUnlock()
	if !exists {
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	if isReadonly {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("repository [%s] is read-only", repo))
		return
	}
	if timeoutStr != "" && maxSnapBytesPerSec > 0 && maxBlobBytes > 0 {
		if toMS, errTO := parseESDurationMillisRound59(timeoutStr); errTO == nil && toMS > 0 {
			estMS := (maxBlobBytes * 1000) / maxSnapBytesPerSec
			if estMS > toMS {
				reason := fmt.Sprintf("[%s] analysis failed: [%s] analysis timed out after [%s]", repo, repo, timeoutStr)
				writeESError(w, http.StatusInternalServerError, "repository_verification_exception", reason)
				return
			}
		}
	}
	if snapCount > blobCount {
		blobCount = snapCount
	}
	totalBytes := int64(blobCount) * 4096
	writeSummary := map[string]any{
		"count":                 blobCount,
		"total_size_bytes":      totalBytes,
		"total_throttled_nanos": int64(0),
		"total_elapsed_nanos":   int64(100000),
	}
	readSummary := map[string]any{
		"count":                 blobCount,
		"total_size_bytes":      totalBytes,
		"total_wait_nanos":      int64(0),
		"max_wait_nanos":        int64(0),
		"total_throttled_nanos": int64(0),
		"total_elapsed_nanos":   int64(80000),
	}
	if human {
		writeSummary["total_size"] = fmt.Sprintf("%db", totalBytes)
		writeSummary["total_throttled"] = "0s"
		writeSummary["total_elapsed"] = "100micros"
		readSummary["total_size"] = fmt.Sprintf("%db", totalBytes)
		readSummary["total_wait"] = "0s"
		readSummary["max_wait"] = "0s"
		readSummary["total_throttled"] = "0s"
		readSummary["total_elapsed"] = "80micros"
	}
	resp := map[string]any{
		"coordinating_node": map[string]any{
			"id":   "doris-fe-1",
			"name": "doris-fe-1",
		},
		"repository":                repo,
		"Repository":                repo,
		"blob_count":                blobCount,
		"concurrency":               concurrency,
		"read_node_count":           readNodeCount,
		"early_read_node_count":     earlyReadNodeCount,
		"rare_action_probability":   rareProb,
		"max_blob_size":             maxBlobStr,
		"max_blob_size_bytes":       maxBlobBytes,
		"max_total_data_size":       maxTotalStr,
		"max_total_data_size_bytes": maxTotalBytes,
		"seed":                      int64(123456789),
		"blob_path":                 "analyze-repository-0",
		"total_blob_size":           fmt.Sprintf("%db", totalBytes),
		"total_blob_size_in_bytes":  totalBytes,
		"listing_elapsed_nanos":     int64(100000),
		"delete_elapsed_nanos":      int64(200000),
		"total_elapsed":             "1ms",
		"total_elapsed_nanos":       int64(1000000),
		"issues_detected":           []any{},
		"summary": map[string]any{
			"write": writeSummary,
			"read":  readSummary,
		},
	}
	if human {
		resp["listing_elapsed"] = "100micros"
		resp["delete_elapsed"] = "200micros"
	}
	if detailed {
		details := make([]any, 0, blobCount)
		for i := 0; i < blobCount; i++ {
			details = append(details, map[string]any{
				"blob": map[string]any{
					"name": fmt.Sprintf("analyze-blob-%d", i),
					"size": int64(4096),
				},
				"writer_node": map[string]any{
					"id":   "doris-fe-1",
					"name": "doris-fe-1",
				},
				"write_elapsed_nanos":           int64(100000),
				"overwrite_elapsed_nanos":       int64(50000),
				"read_elapsed_nanos":            int64(80000),
				"first_byte_time_to_read_nanos": int64(20000),
				"list_before_delete_nanos":      int64(30000),
				"delete_elapsed_nanos":          int64(40000),
			})
		}
		resp["details"] = details
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSLMExecutePolicyRound57 implements real SLM policy execution with repo check, index filtering,
// full snapshot doc/schema export, metadata stamping, and per-policy stats (F5.3).
func (s *Server) handleSLMExecutePolicyRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	policyID := strings.TrimSpace(r.PathValue("policy_id"))
	s.mu.Lock()
	entry, exists := s.slmPolicies[policyID]
	if !exists || entry == nil {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception",
			fmt.Sprintf("missing snapshot lifecycle policy [%s]", policyID))
		return
	}
	pol, _ := entry["policy"].(map[string]any)
	repo, _ := pol["repository"].(string)
	rawName, _ := pol["name"].(string)
	cleanBase := strings.ToLower(strings.NewReplacer("<", "", ">", "", "{", "", "}", "", "/", "-", ":", "-", " ", "-").Replace(rawName))
	if cleanBase == "" {
		cleanBase = strings.ToLower(policyID)
	}
	if s.slmStats == nil {
		s.slmStats = make(map[string]int64)
	}
	if s.slmPolicyStats == nil {
		s.slmPolicyStats = make(map[string]map[string]int64)
	}
	if s.slmPolicyStats[policyID] == nil {
		s.slmPolicyStats[policyID] = make(map[string]int64)
	}

	nowMs := time.Now().UTC().UnixMilli()
	nowISO := time.UnixMilli(nowMs).UTC().Format("2006-01-02T15:04:05.000Z")

	// Validate repository exists
	if _, repoExists := s.snapshotRepos[repo]; !repoExists {
		failSnapName := fmt.Sprintf("%s-failed-%d", cleanBase, nowMs)
		s.slmStats["total_snapshots_failed"]++
		s.slmPolicyStats[policyID]["snapshots_failed"]++
		entry["last_failure"] = map[string]any{
			"snapshot_name": failSnapName,
			"time":          nowMs,
			"time_string":   nowISO,
			"details":       fmt.Sprintf("repository_missing_exception: [%s] missing", repo),
		}
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}

	// Filter indices by policy.config.indices when present
	var indexPatterns []string
	includeGlobalState := true
	if cfgMap, okC := pol["config"].(map[string]any); okC && cfgMap != nil {
		if igs, okIGS := cfgMap["include_global_state"].(bool); okIGS {
			includeGlobalState = igs
		}
		switch iv := cfgMap["indices"].(type) {
		case string:
			for _, p := range strings.Split(iv, ",") {
				if p = strings.TrimSpace(p); p != "" {
					indexPatterns = append(indexPatterns, p)
				}
			}
		case []any:
			for _, item := range iv {
				if p := strings.TrimSpace(fmt.Sprintf("%v", item)); p != "" {
					indexPatterns = append(indexPatterns, p)
				}
			}
		}
	}

	var selectedIndices []string
	joinedPat := strings.Join(indexPatterns, ",")
	for idxName := range s.indices {
		if len(indexPatterns) == 0 || joinedPat == "*" || joinedPat == "_all" {
			selectedIndices = append(selectedIndices, idxName)
		} else if matchMultiWildcardWithExclusions(joinedPat, idxName) {
			selectedIndices = append(selectedIndices, idxName)
		}
	}
	sort.Strings(selectedIndices)

	s.slmStats["total_snapshots_taken"]++
	s.slmPolicyStats[policyID]["snapshots_taken"]++
	snapSeq := s.slmStats["total_snapshots_taken"]
	snapName := fmt.Sprintf("%s-%06d", cleanBase, snapSeq)
	s.mu.Unlock()

	savedSchemas, savedDocs, savedSettings, savedAliases := s.exportSnapshotIndexData(r.Context(), selectedIndices)

	s.mu.Lock()
	if s.snapshots == nil {
		s.snapshots = make(map[string]map[string]map[string]any)
	}
	if s.snapshots[repo] == nil {
		s.snapshots[repo] = make(map[string]map[string]any)
	}
	s.snapshots[repo][snapName] = map[string]any{
		"snapshot":             snapName,
		"uuid":                 snapName,
		"repository":           repo,
		"version_id":           8120099,
		"version":              "8.12.0",
		"indices":              selectedIndices,
		"data_streams":         []any{},
		"include_global_state": includeGlobalState,
		"metadata": map[string]any{
			"policy":   policyID,
			"taken_by": "slm",
		},
		"state":                "SUCCESS",
		"start_time":           nowISO,
		"start_time_in_millis": nowMs,
		"end_time":             nowISO,
		"end_time_in_millis":   nowMs,
		"duration_in_millis":   int64(1),
		"failures":             []any{},
		"shards":               map[string]any{"total": len(selectedIndices), "failed": 0, "successful": len(selectedIndices)},
		"__schemas":            savedSchemas,
		"__docs":               savedDocs,
		"__settings":           savedSettings,
		"__aliases":            savedAliases,
	}
	if curEntry := s.slmPolicies[policyID]; curEntry != nil {
		curEntry["last_success"] = map[string]any{
			"snapshot_name": snapName,
			"time":          nowMs,
			"time_string":   nowISO,
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"snapshot_name": snapName})
}

// handleSLMActionRound57 implements `_execute_retention` pruning & `stats` with `policy_stats` (F5.3).
func (s *Server) handleSLMActionRound57(w http.ResponseWriter, r *http.Request, action string) bool {
	switch action {
	case "_execute_retention":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		nowMs := time.Now().UTC().UnixMilli()
		s.mu.Lock()
		if s.slmStats == nil {
			s.slmStats = make(map[string]int64)
		}
		if s.slmPolicyStats == nil {
			s.slmPolicyStats = make(map[string]map[string]int64)
		}
		s.slmStats["retention_runs"]++

		for policyID, entry := range s.slmPolicies {
			if entry == nil {
				continue
			}
			pol, _ := entry["policy"].(map[string]any)
			if pol == nil {
				continue
			}
			retMap, _ := pol["retention"].(map[string]any)
			if len(retMap) == 0 {
				continue
			}
			repo, _ := pol["repository"].(string)
			repoSnaps := s.snapshots[repo]
			if len(repoSnaps) == 0 {
				continue
			}

			var maxCount int64 = -1
			if mc, okMC := toInt64(retMap["max_count"]); okMC && mc >= 0 {
				maxCount = mc
			}
			var minCount int64 = 0
			if mnc, okMNC := toInt64(retMap["min_count"]); okMNC && mnc >= 0 {
				minCount = mnc
			}
			var expireAfterMs int64 = -1
			if eaStr, okEA := retMap["expire_after"].(string); okEA && strings.TrimSpace(eaStr) != "" {
				if durMs, valid := parsePositiveESDurationMillis(eaStr); valid {
					expireAfterMs = durMs
				} else if strings.TrimSpace(eaStr) == "0s" || strings.TrimSpace(eaStr) == "0ms" {
					expireAfterMs = 0
				}
			}

			type polSnap struct {
				name    string
				startMs int64
			}
			var candidates []polSnap
			for snapName, snapObj := range repoSnaps {
				if snapObj == nil {
					continue
				}
				meta, _ := snapObj["metadata"].(map[string]any)
				if meta == nil || fmt.Sprintf("%v", meta["policy"]) != policyID {
					continue
				}
				stMs, _ := toInt64(snapObj["start_time_in_millis"])
				candidates = append(candidates, polSnap{name: snapName, startMs: stMs})
			}
			// Sort oldest first (by startMs, then name)
			sort.Slice(candidates, func(i, j int) bool {
				if candidates[i].startMs != candidates[j].startMs {
					return candidates[i].startMs < candidates[j].startMs
				}
				return candidates[i].name < candidates[j].name
			})

			remaining := int64(len(candidates))
			if s.slmPolicyStats[policyID] == nil {
				s.slmPolicyStats[policyID] = make(map[string]int64)
			}
			for _, cand := range candidates {
				if remaining <= minCount {
					break
				}
				shouldDelete := false
				if maxCount >= 0 && remaining > maxCount {
					shouldDelete = true
				}
				if !shouldDelete && expireAfterMs >= 0 && (nowMs-cand.startMs) >= expireAfterMs {
					shouldDelete = true
				}
				if shouldDelete {
					delete(repoSnaps, cand.name)
					remaining--
					s.slmStats["total_snapshots_deleted"]++
					s.slmPolicyStats[policyID]["snapshots_deleted"]++
				}
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return true

	case "stats":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		s.mu.RLock()
		retRuns := s.slmStats["retention_runs"]
		snapsTaken := s.slmStats["total_snapshots_taken"]
		snapsFailed := s.slmStats["total_snapshots_failed"]
		snapsDeleted := s.slmStats["total_snapshots_deleted"]
		polIDs := make([]string, 0, len(s.slmPolicies))
		seenPol := make(map[string]bool)
		for pid := range s.slmPolicies {
			polIDs = append(polIDs, pid)
			seenPol[pid] = true
		}
		for pid := range s.slmPolicyStats {
			if !seenPol[pid] {
				polIDs = append(polIDs, pid)
			}
		}
		sort.Strings(polIDs)
		policyStats := make([]any, 0, len(polIDs))
		for _, pid := range polIDs {
			ps := s.slmPolicyStats[pid]
			policyStats = append(policyStats, map[string]any{
				"policy":                     pid,
				"snapshots_taken":            ps["snapshots_taken"],
				"snapshots_failed":           ps["snapshots_failed"],
				"snapshots_deleted":          ps["snapshots_deleted"],
				"snapshot_deletion_failures": ps["snapshot_deletion_failures"],
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"retention_runs":                   retRuns,
			"retention_failed":                 int64(0),
			"retention_timed_out":              int64(0),
			"retention_deletion_time":          "0s",
			"retention_deletion_time_millis":   int64(0),
			"total_snapshots_taken":            snapsTaken,
			"total_snapshots_failed":           snapsFailed,
			"total_snapshots_deleted":          snapsDeleted,
			"total_snapshot_deletion_failures": int64(0),
			"policy_stats":                     policyStats,
		})
		return true
	}
	return false
}

// ============================================================================
// Round 57 F6: Synonyms Analyzer Integration & Inference Streaming / Tasks
// ============================================================================

// validateSynonymRuleString validates Solr/ES synonym rule syntax.
func validateSynonymRuleString(synStr string) error {
	trimmed := strings.TrimSpace(synStr)
	if trimmed == "" {
		return fmt.Errorf("[synonyms] field can't be empty")
	}
	if strings.Contains(trimmed, "=>") {
		parts := strings.Split(trimmed, "=>")
		if len(parts) != 2 {
			return fmt.Errorf("More than one explicit mapping specified in the same synonyms rule") //nolint:staticcheck // ES upstream error capitalization
		}
		lhsRaw := strings.Split(parts[0], ",")
		rhsRaw := strings.Split(parts[1], ",")
		lhsCount := 0
		for _, item := range lhsRaw {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
			}
			lhsCount++
		}
		rhsCount := 0
		for _, item := range rhsRaw {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
			}
			rhsCount++
		}
		if lhsCount == 0 || rhsCount == 0 {
			return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
		}
		return nil
	}
	terms := strings.Split(trimmed, ",")
	if len(terms) < 2 {
		return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
	}
	for _, item := range terms {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
		}
	}
	return nil
}

// extractIndexAnalysisMaps extracts normalized filter and analyzer definition maps from index custom settings.
func extractIndexAnalysisMaps(custom map[string]any) (analyzers map[string]map[string]any, filters map[string]map[string]any) {
	analyzers = make(map[string]map[string]any)
	filters = make(map[string]map[string]any)
	if len(custom) == 0 {
		return analyzers, filters
	}

	// Support both nested {"analysis": {"analyzer": ..., "filter": ...}} and flat dotted keys
	// like "analysis.filter.my_syn.synonyms_set" or "index.analysis.analyzer.my_an.filter".
	if rawAnObj, ok := custom["analysis"].(map[string]any); ok {
		if anMap, okA := rawAnObj["analyzer"].(map[string]any); okA {
			for k, v := range anMap {
				if vm, okM := v.(map[string]any); okM {
					analyzers[k] = deepCloneDocMap(vm)
				}
			}
		}
		if flMap, okF := rawAnObj["filter"].(map[string]any); okF {
			for k, v := range flMap {
				if vm, okM := v.(map[string]any); okM {
					filters[k] = deepCloneDocMap(vm)
				}
			}
		}
	}
	if rawIdxObj, ok := custom["index"].(map[string]any); ok {
		if rawAnObj, ok2 := rawIdxObj["analysis"].(map[string]any); ok2 {
			if anMap, okA := rawAnObj["analyzer"].(map[string]any); okA {
				for k, v := range anMap {
					if vm, okM := v.(map[string]any); okM {
						analyzers[k] = deepCloneDocMap(vm)
					}
				}
			}
			if flMap, okF := rawAnObj["filter"].(map[string]any); okF {
				for k, v := range flMap {
					if vm, okM := v.(map[string]any); okM {
						filters[k] = deepCloneDocMap(vm)
					}
				}
			}
		}
	}

	for rawKey, val := range custom {
		clean := strings.TrimPrefix(rawKey, "index.")
		if strings.HasPrefix(clean, "analysis.analyzer.") {
			rest := strings.TrimPrefix(clean, "analysis.analyzer.")
			dot := strings.IndexByte(rest, '.')
			if dot > 0 {
				name, prop := rest[:dot], rest[dot+1:]
				if analyzers[name] == nil {
					analyzers[name] = make(map[string]any)
				}
				analyzers[name][prop] = val
			} else if vm, okM := val.(map[string]any); okM {
				analyzers[rest] = deepCloneDocMap(vm)
			}
		} else if strings.HasPrefix(clean, "analysis.filter.") {
			rest := strings.TrimPrefix(clean, "analysis.filter.")
			dot := strings.IndexByte(rest, '.')
			if dot > 0 {
				name, prop := rest[:dot], rest[dot+1:]
				if filters[name] == nil {
					filters[name] = make(map[string]any)
				}
				filters[name][prop] = val
			} else if vm, okM := val.(map[string]any); okM {
				filters[rest] = deepCloneDocMap(vm)
			}
		}
	}
	return analyzers, filters
}

func normalizeCustomSettingValue(v any) any {
	switch tv := v.(type) {
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, elem := range tv {
			out = append(out, fmt.Sprintf("%v", elem))
		}
		return out
	default:
		return fmt.Sprintf("%v", v)
	}
}

func extractStringSliceAny(v any) []string {
	switch tv := v.(type) {
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" {
			return nil
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if inner == "" {
				return nil
			}
			if strings.Contains(inner, ",") {
				var out []string
				for _, p := range strings.Split(inner, ",") {
					if p = strings.Trim(strings.TrimSpace(p), `"'`); p != "" {
						out = append(out, p)
					}
				}
				return out
			}
			return strings.Fields(inner)
		}
		return []string{trimmed}
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, it := range tv {
			if s := strings.TrimSpace(fmt.Sprintf("%v", it)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// findIndicesUsingSynonymSetLocked finds existing indices whose custom filters/analyzers reference setID.
// Caller MUST hold s.mu.RLock() or s.mu.Lock().
func (s *Server) findIndicesUsingSynonymSetLocked(setID string) []map[string]any {
	if setID == "" {
		return nil
	}
	var idxNames []string
	for idxName := range s.indices {
		idxNames = append(idxNames, idxName)
	}
	sort.Strings(idxNames)

	var details []map[string]any
	for _, idxName := range idxNames {
		analyzers, filters := extractIndexAnalysisMaps(s.indexCustomSettings[idxName])
		matchingFilters := make(map[string]bool)
		for fName, fDef := range filters {
			if fmt.Sprintf("%v", fDef["synonyms_set"]) == setID {
				matchingFilters[fName] = true
			}
		}
		if len(matchingFilters) == 0 {
			continue
		}
		var reloadedAnalyzers []string
		for aName, aDef := range analyzers {
			for _, fRef := range extractStringSliceAny(aDef["filter"]) {
				if matchingFilters[fRef] {
					reloadedAnalyzers = append(reloadedAnalyzers, aName)
					break
				}
			}
		}
		if len(reloadedAnalyzers) == 0 {
			for fName := range matchingFilters {
				reloadedAnalyzers = append(reloadedAnalyzers, fName)
			}
		}
		sort.Strings(reloadedAnalyzers)
		details = append(details, map[string]any{
			"index":              idxName,
			"reloaded_analyzers": reloadedAnalyzers,
			"reloaded_node_ids":  []string{"doris-fe-1"},
		})
	}
	return details
}

type parsedSynonymRule struct {
	explicit bool
	lhs      []string // lowercased single/multi-word phrases
	rhs      []string // lowercased phrases
	equiv    []string // lowercased equivalent terms/phrases
}

func parseSynonymRuleStrings(ruleStrs []string) []parsedSynonymRule {
	var out []parsedSynonymRule
	for _, raw := range ruleStrs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.Contains(trimmed, "=>") {
			parts := strings.SplitN(trimmed, "=>", 2)
			var lhs, rhs []string
			for _, p := range strings.Split(parts[0], ",") {
				if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
					lhs = append(lhs, p)
				}
			}
			for _, p := range strings.Split(parts[1], ",") {
				if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
					rhs = append(rhs, p)
				}
			}
			if len(lhs) > 0 && len(rhs) > 0 {
				out = append(out, parsedSynonymRule{explicit: true, lhs: lhs, rhs: rhs})
			}
		} else {
			var eq []string
			for _, p := range strings.Split(trimmed, ",") {
				if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
					eq = append(eq, p)
				}
			}
			if len(eq) >= 2 {
				out = append(out, parsedSynonymRule{explicit: false, equiv: eq})
			}
		}
	}
	return out
}

func (s *Server) collectSynonymRulesFromFilterDefLocked(fDef map[string]any) []parsedSynonymRule {
	var rawRules []string
	if setID, okS := fDef["synonyms_set"].(string); okS && strings.TrimSpace(setID) != "" {
		for _, rm := range s.synonymSets[strings.TrimSpace(setID)] {
			if syn, ok := rm["synonyms"].(string); ok {
				rawRules = append(rawRules, syn)
			}
		}
	}
	rawRules = append(rawRules, extractStringSliceAny(fDef["synonyms"])...)
	return parseSynonymRuleStrings(rawRules)
}

func (s *Server) resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, modelText string, targetDims int) ([]float64, int, string, string) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[query_vector_builder.text_embedding.model_id] is required"
	}
	if ep, exists := s.inferenceEndpoints[modelID]; exists && ep != nil {
		epTask, _ := ep["task_type"].(string)
		if epTask != "" && epTask != "text_embedding" {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], expected [text_embedding]", modelID, epTask)
		}
		return computeEndpointTextEmbeddingR69(ep, modelText), 0, "", ""
	}
	var tm map[string]any
	if realModelID, okAlias := s.mlModelAliases[modelID]; okAlias && s.mlTrainedModels[realModelID] != nil {
		tm = s.mlTrainedModels[realModelID]
	} else if m := s.mlTrainedModels[modelID]; m != nil {
		tm = m
	}
	if tm != nil || strings.HasPrefix(modelID, ".") {
		if targetDims > 0 && targetDims != 4 {
			return computeEndpointTextEmbeddingR69(map[string]any{
				"service":       "trained_model",
				"task_settings": map[string]any{"dimensions": targetDims},
			}, modelText), 0, "", ""
		}
		return computeDeterministicEmbedding(modelText), 0, "", ""
	}
	return nil, http.StatusBadRequest, "illegal_argument_exception",
		fmt.Sprintf("Inference endpoint or trained model [%s] not found", modelID)
}

func (s *Server) resolveSparseEmbeddingFromEndpointLocked(infID, queryText string) (map[string]float64, int, string, string) {
	infID = strings.TrimSpace(infID)
	if infID == "" {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[sparse_vector.inference_id] is required"
	}
	if ep, exists := s.inferenceEndpoints[infID]; exists && ep != nil {
		epTask, _ := ep["task_type"].(string)
		if epTask != "" && epTask != "sparse_embedding" {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], expected [sparse_embedding]", infID, epTask)
		}
		return computeEndpointSparseEmbeddingR69(ep, queryText, true), 0, "", ""
	}
	var tm map[string]any
	if realModelID, okAlias := s.mlModelAliases[infID]; okAlias && s.mlTrainedModels[realModelID] != nil {
		tm = s.mlTrainedModels[realModelID]
	} else if m := s.mlTrainedModels[infID]; m != nil {
		tm = m
	}
	if tm != nil {
		if res := computeTrainedModelSparseEmbeddingR71(tm, queryText); len(res) > 0 {
			return res, 0, "", ""
		}
		return computeDeterministicSparseEmbedding(queryText), 0, "", ""
	}
	if strings.HasPrefix(infID, ".") {
		return computeDeterministicSparseEmbedding(queryText), 0, "", ""
	}
	return nil, http.StatusBadRequest, "illegal_argument_exception",
		fmt.Sprintf("Inference endpoint [%s] not found", infID)
}

// preprocessSearchBodyRound57 pre-rewrites search JSON bodies when needed for:
// 1) knn query_vector_builder.text_embedding -> query_vector via _inference
// 2) sparse_vector inference_id + query -> query_vector via _inference
// Returns (possiblyUpdatedBodyBytes, true) on success, or writes an ES error and returns (nil, false).
func recordAnalyticsAggsMapR65(s *Server, aggs map[string]any) {
	if s == nil || len(aggs) == 0 {
		return
	}
	tr := getAnalyticsUsageTrackerR65(s)
	for _, rawSpec := range aggs {
		specMap, okM := rawSpec.(map[string]any)
		if !okM || specMap == nil {
			continue
		}
		for k, v := range specMap {
			switch k {
			case "boxplot", "top_metrics", "cumulative_cardinality", "t_test", "string_stats", "moving_percentiles", "normalize", "rate", "multi_terms":
				tr.record(k)
			case "aggs", "aggregations":
				if sub, okSub := v.(map[string]any); okSub {
					recordAnalyticsAggsMapR65(s, sub)
				}
			}
		}
	}
}

func (s *Server) preprocessSearchBodyRound57(w http.ResponseWriter, rawIndex string, bodyBytes []byte) ([]byte, bool) {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return bodyBytes, true
	}
	if bytes.Contains(bodyBytes, []byte(`"aggs"`)) || bytes.Contains(bodyBytes, []byte(`"aggregations"`)) {
		var bodyMap map[string]any
		if json.Unmarshal(bodyBytes, &bodyMap) == nil && bodyMap != nil {
			if am, ok := bodyMap["aggs"].(map[string]any); ok {
				recordAnalyticsAggsMapR65(s, am)
			}
			if am, ok := bodyMap["aggregations"].(map[string]any); ok {
				recordAnalyticsAggsMapR65(s, am)
			}
		}
	}
	needsInferenceRewrite := bytes.Contains(bodyBytes, []byte("query_vector_builder")) ||
		bytes.Contains(bodyBytes, []byte(`"neural"`)) ||
		((bytes.Contains(bodyBytes, []byte("sparse_vector")) ||
			bytes.Contains(bodyBytes, []byte("text_expansion")) ||
			bytes.Contains(bodyBytes, []byte("neural_sparse"))) &&
			(bytes.Contains(bodyBytes, []byte("inference_id")) ||
				bytes.Contains(bodyBytes, []byte("model_id")) ||
				bytes.Contains(bodyBytes, []byte("query_text"))))

	if !needsInferenceRewrite {
		return bodyBytes, true
	}

	var doc map[string]any
	if err := json.Unmarshal(bodyBytes, &doc); err != nil || doc == nil {
		return bodyBytes, true // let standard parser handle syntax errors
	}

	mutated := false
	var errCode int
	var errType, errMsg string

	var dimsByField map[string]int
	if bytes.Contains(bodyBytes, []byte("query_vector_builder")) || bytes.Contains(bodyBytes, []byte(`"neural"`)) {
		dimsByField = s.collectDenseVectorDimsByFieldR71(rawIndex)
	}

	s.mu.RLock()
	var walkValue func(v any) any
	rewriteKNNMap := func(km map[string]any) {
		qvb, hasQVB := km["query_vector_builder"].(map[string]any)
		if !hasQVB || qvb == nil {
			return
		}
		te, hasTE := qvb["text_embedding"].(map[string]any)
		if !hasTE || te == nil {
			errCode = http.StatusBadRequest
			errType = "parsing_exception"
			errMsg = "[query_vector_builder] requires [text_embedding] configuration"
			return
		}
		modelID, _ := te["model_id"].(string)
		modelText, _ := te["model_text"].(string)
		fieldName, _ := km["field"].(string)
		targetDims := dimsByField[strings.TrimSpace(fieldName)]
		vec, c, t, m := s.resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, modelText, targetDims)
		if c != 0 {
			errCode, errType, errMsg = c, t, m
			return
		}
		vecAny := make([]any, len(vec))
		for i, fv := range vec {
			vecAny[i] = fv
		}
		km["query_vector"] = vecAny
		delete(km, "query_vector_builder")
		mutated = true
	}

	walkValue = func(v any) any {
		if errCode != 0 {
			return v
		}
		switch tv := v.(type) {
		case map[string]any:
			if knnRaw, hasK := tv["knn"]; hasK {
				switch kv := knnRaw.(type) {
				case map[string]any:
					if _, hasField := kv["field"]; hasField || kv["query_vector_builder"] != nil {
						rewriteKNNMap(kv)
					} else {
						for _, fieldSub := range kv {
							if fsm, okM := fieldSub.(map[string]any); okM {
								rewriteKNNMap(fsm)
							}
						}
					}
				case []any:
					for _, item := range kv {
						if km, okM := item.(map[string]any); okM {
							rewriteKNNMap(km)
						}
					}
				}
			}
			if neuRaw, hasN := tv["neural"]; hasN {
				if nm, okN := neuRaw.(map[string]any); okN && nm != nil {
					for fieldName, specRaw := range nm {
						spec, okS := specRaw.(map[string]any)
						if !okS || spec == nil {
							continue
						}
						if _, hasQV := spec["query_vector"]; hasQV {
							continue
						}
						if _, hasVec := spec["vector"]; hasVec {
							continue
						}
						modelID, _ := spec["model_id"].(string)
						qText, _ := spec["query_text"].(string)
						if modelID == "" && qText == "" {
							continue
						}
						targetDims := dimsByField[strings.TrimSpace(fieldName)]
						vec, c, t, m := s.resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, qText, targetDims)
						if c != 0 {
							errCode, errType, errMsg = c, t, m
							return tv
						}
						vecAny := make([]any, len(vec))
						for i, fv := range vec {
							vecAny[i] = fv
						}
						spec["query_vector"] = vecAny
						delete(spec, "model_id")
						delete(spec, "query_text")
						mutated = true
					}
				}
			}
			for _, svKey := range []string{"sparse_vector", "text_expansion", "neural_sparse"} {
				if svMap, hasSV := tv[svKey].(map[string]any); hasSV && svMap != nil {
					targetMap := svMap
					if svKey == "text_expansion" || svKey == "neural_sparse" {
						if _, hasInf := targetMap["inference_id"]; !hasInf {
							if _, hasMod := targetMap["model_id"]; !hasMod && len(svMap) == 1 {
								for _, innerRaw := range svMap {
									if innerMap, okInner := innerRaw.(map[string]any); okInner && innerMap != nil {
										targetMap = innerMap
									}
								}
							}
						}
					}
					infID, _ := targetMap["inference_id"].(string)
					if infID == "" {
						infID, _ = targetMap["model_id"].(string)
					}
					if infID != "" && targetMap["query_vector"] == nil {
						qText, _ := targetMap["query"].(string)
						if qText == "" {
							qText, _ = targetMap["model_text"].(string)
						}
						if qText == "" {
							qText, _ = targetMap["query_text"].(string)
						}
						sVec, c, t, m := s.resolveSparseEmbeddingFromEndpointLocked(infID, qText)
						if c != 0 {
							errCode, errType, errMsg = c, t, m
							return tv
						}
						qvMap := make(map[string]any, len(sVec))
						for k, wVal := range sVec {
							qvMap[k] = wVal
						}
						targetMap["query_vector"] = qvMap
						delete(targetMap, "inference_id")
						delete(targetMap, "model_id")
						delete(targetMap, "query")
						delete(targetMap, "model_text")
						delete(targetMap, "query_text")
						mutated = true
					}
				}
			}

			for k, sub := range tv {
				tv[k] = walkValue(sub)
				if errCode != 0 {
					return tv
				}
			}
			return tv
		case []any:
			for i, item := range tv {
				tv[i] = walkValue(item)
				if errCode != 0 {
					return tv
				}
			}
			return tv
		}
		return v
	}

	walkValue(doc)
	s.mu.RUnlock()

	if errCode != 0 {
		writeESError(w, errCode, errType, errMsg)
		return nil, false
	}
	if !mutated {
		return bodyBytes, true
	}
	reEncoded, err := json.Marshal(doc)
	if err != nil {
		return bodyBytes, true
	}
	return reEncoded, true
}

// handleInferenceStreamOrPostRound57 handles SSE `_stream` endpoints and `chat_completion` (messages),
// `classification`, and `ner` task payloads on `/_inference/*` (F6.2).
func (s *Server) handleInferenceStreamOrPostRound57(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if r.Method != http.MethodPost {
		return false
	}
	isStream := (len(segs) == 3 && segs[2] == "_stream") || (len(segs) == 4 && segs[3] == "_stream")
	if isStream {
		var taskType, inferenceID string
		if len(segs) == 3 {
			inferenceID = strings.TrimSpace(segs[1])
		} else {
			taskType = strings.TrimSpace(segs[1])
			inferenceID = strings.TrimSpace(segs[2])
		}
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return true
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return true
		}
		s.mu.RLock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		var epTaskType string
		if exists && ep != nil {
			epTaskType, _ = ep["task_type"].(string)
		}
		s.mu.RUnlock()
		if !exists || ep == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint [%s] not found", inferenceID))
			return true
		}
		if taskType != "" && taskType != epTaskType {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], not [%s]", inferenceID, epTaskType, taskType))
			return true
		}
		if epTaskType != "completion" && epTaskType != "chat_completion" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Streaming is only supported for [completion, chat_completion], got [%s]", epTaskType))
			return true
		}
		prompt := extractInferencePromptOrInput(body)
		if prompt == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input or messages is missing;")
			return true
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		tokens := strings.Fields("completed: " + prompt)
		for idx, tok := range tokens {
			delta := tok
			if idx < len(tokens)-1 {
				delta += " "
			}
			var chunk map[string]any
			if epTaskType == "chat_completion" {
				chunk = map[string]any{
					"inference_id": inferenceID,
					"task_type":    "chat_completion",
					"chat_completion": map[string]any{
						"choices": []any{
							map[string]any{
								"index": 0,
								"delta": map[string]any{
									"role":    "assistant",
									"content": delta,
								},
							},
						},
					},
				}
			} else {
				chunk = map[string]any{
					"inference_id": inferenceID,
					"task_type":    "completion",
					"completion": []any{
						map[string]any{"result": delta},
					},
				}
			}
			b, _ := json.Marshal(chunk)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", string(b))
		}
		_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
		if flusher, okF := w.(http.Flusher); okF {
			flusher.Flush()
		}
		return true
	}

	// Non-stream POST: intercept when endpoint is chat_completion (with messages), classification, or ner
	var taskType, inferenceID string
	if len(segs) == 2 {
		inferenceID = strings.TrimSpace(segs[1])
	} else if len(segs) == 3 {
		taskType = strings.TrimSpace(segs[1])
		inferenceID = strings.TrimSpace(segs[2])
	} else {
		return false
	}
	if inferenceID == "" {
		return false
	}
	s.mu.RLock()
	ep, exists := s.inferenceEndpoints[inferenceID]
	var epTaskType string
	if exists && ep != nil {
		epTaskType, _ = ep["task_type"].(string)
	}
	s.mu.RUnlock()
	if !exists || ep == nil {
		return false
	}
	if taskType != "" && taskType != "_inference" && taskType != epTaskType {
		return false // let existing handler emit task mismatch 400
	}
	if epTaskType != "chat_completion" && epTaskType != "classification" && epTaskType != "ner" {
		return false
	}

	body, ok := parseJSONBody(w, r)
	if !ok {
		return true
	}

	switch epTaskType {
	case "chat_completion":
		prompt := extractInferencePromptOrInput(body)
		if prompt == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input or messages is missing;")
			return true
		}
		reply := "completed: " + prompt
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id": inferenceID,
			"task_type":    "chat_completion",
			"completion": []any{
				map[string]any{"result": reply},
			},
			"chat_completion": map[string]any{
				"choices": []any{
					map[string]any{
						"index":         0,
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": reply,
						},
					},
				},
			},
		})
		return true

	case "classification":
		inputs, okInp := extractInferenceInputStrings(body)
		if !okInp {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return true
		}
		results := make([]any, 0, len(inputs))
		for _, inp := range inputs {
			lower := strings.ToLower(inp)
			pred := "NEUTRAL"
			prob := 0.85
			alt := "POSITIVE"
			if strings.Contains(lower, "good") || strings.Contains(lower, "great") || strings.Contains(lower, "love") || strings.Contains(lower, "excellent") {
				pred = "POSITIVE"
				prob = 0.94
				alt = "NEGATIVE"
			} else if strings.Contains(lower, "bad") || strings.Contains(lower, "fail") || strings.Contains(lower, "error") || strings.Contains(lower, "hate") {
				pred = "NEGATIVE"
				prob = 0.92
				alt = "POSITIVE"
			}
			results = append(results, map[string]any{
				"predicted_value":        pred,
				"prediction_probability": prob,
				"top_classes": []any{
					map[string]any{"class_name": pred, "score": prob},
					map[string]any{"class_name": alt, "score": math.Round((1.0-prob)*100) / 100},
				},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id":   inferenceID,
			"task_type":      "classification",
			"classification": results,
		})
		return true

	case "ner":
		inputs, okInp := extractInferenceInputStrings(body)
		if !okInp {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return true
		}
		results := make([]any, 0, len(inputs))
		for _, inp := range inputs {
			entities := extractSimpleNEREntities(inp)
			results = append(results, map[string]any{
				"entities": entities,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id": inferenceID,
			"task_type":    "ner",
			"ner":          results,
			"entities":     results,
		})
		return true
	}
	return false
}

func extractInferencePromptOrInput(body map[string]any) string {
	if body == nil {
		return ""
	}
	if rawInput, has := body["input"]; has && rawInput != nil {
		switch iv := rawInput.(type) {
		case string:
			return strings.TrimSpace(iv)
		case []any:
			var parts []string
			for _, it := range iv {
				parts = append(parts, fmt.Sprintf("%v", it))
			}
			return strings.TrimSpace(strings.Join(parts, "\n"))
		default:
			return strings.TrimSpace(fmt.Sprintf("%v", iv))
		}
	}
	if msgs, okM := body["messages"].([]any); okM && len(msgs) > 0 {
		var parts []string
		for _, m := range msgs {
			if mm, okMap := m.(map[string]any); okMap {
				if cStr, okC := mm["content"].(string); okC && strings.TrimSpace(cStr) != "" {
					parts = append(parts, strings.TrimSpace(cStr))
				}
			}
		}
		if len(parts) > 0 {
			return parts[len(parts)-1]
		}
	}
	return ""
}

func extractInferenceInputStrings(body map[string]any) ([]string, bool) {
	if body == nil {
		return nil, false
	}
	rawInput, has := body["input"]
	if !has || rawInput == nil {
		return nil, false
	}
	switch iv := rawInput.(type) {
	case string:
		return []string{iv}, true
	case []any:
		if len(iv) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(iv))
		for _, it := range iv {
			out = append(out, fmt.Sprintf("%v", it))
		}
		return out, true
	default:
		return []string{fmt.Sprintf("%v", iv)}, true
	}
}

func extractSimpleNEREntities(text string) []any {
	entities := make([]any, 0)
	idx := 0
	for idx < len(text) {
		rn, sz := utf8.DecodeRuneInString(text[idx:])
		if !unicode.IsLetter(rn) {
			idx += sz
			continue
		}
		start := idx
		for idx < len(text) {
			r2, s2 := utf8.DecodeRuneInString(text[idx:])
			if !unicode.IsLetter(r2) && r2 != '-' {
				break
			}
			idx += s2
		}
		word := text[start:idx]
		firstRune, _ := utf8.DecodeRuneInString(word)
		if unicode.IsUpper(firstRune) && len(word) > 1 {
			cls := "PER"
			switch strings.ToLower(word) {
			case "paris", "london", "tokyo", "berlin", "california", "france", "america", "seattle":
				cls = "LOC"
			case "google", "elastic", "apache", "microsoft", "openai", "inc", "corp":
				cls = "ORG"
			}
			entities = append(entities, map[string]any{
				"entity":            word,
				"class_name":        cls,
				"class_probability": 0.95,
				"start_pos":         start,
				"end_pos":           idx,
			})
		}
	}
	return entities
}

// ============================================================================
// Round 57 F7: Connectors Sync Job _claim & Search Application Dictionary
// ============================================================================

// handleConnectorSyncJobClaimRound57 implements `POST /_connector/_sync_job/_claim` (F7.1).
func (s *Server) handleConnectorSyncJobClaimRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}
	connFilter, _ := body["connector_id"].(string)
	connFilter = strings.TrimSpace(connFilter)
	workerHost, _ := body["worker_hostname"].(string)
	if strings.TrimSpace(workerHost) == "" {
		workerHost = "doris-connector-worker-1"
	}
	allowedTypes := make(map[string]bool)
	for _, jt := range extractStringSliceAny(body["job_types"]) {
		allowedTypes[jt] = true
	}

	nowISO := nextEntsearchTimestampR68()
	targetJobID := ""
	pathParts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(pathParts) == 4 && pathParts[0] == "_connector" && pathParts[1] == "_sync_job" && pathParts[3] == "_claim" && pathParts[2] != "_claim" {
		targetJobID = strings.TrimSpace(pathParts[2])
	}
	if targetJobID != "" {
		rawHost, hasHost := body["worker_hostname"]
		hostStr, okHost := rawHost.(string)
		if !hasHost || rawHost == nil || !okHost || strings.TrimSpace(hostStr) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [worker_hostname] is required;")
			return
		}
		workerHost = strings.TrimSpace(hostStr)
	}
	s.mu.Lock()
	var pendingIDs []string
	if targetJobID != "" {
		job, exists := s.connectorSyncJobs[targetJobID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", targetJobID))
			return
		}
		if job["status"] != "pending" {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Sync job [%s] cannot be claimed from status [%v]", targetJobID, job["status"]))
			return
		}
		job["status"] = "in_progress"
		job["worker_hostname"] = workerHost
		job["claimed_at"] = nowISO
		job["started_at"] = nowISO
		job["last_seen"] = nowISO
		if sc, hasSC := body["sync_cursor"]; hasSC {
			if connMap, okCM := job["connector"].(map[string]any); okCM && connMap != nil {
				connMap["sync_cursor"] = deepCloneIngestValue(sc)
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})
		return
	}
	for id, job := range s.connectorSyncJobs {
		if job == nil || job["status"] != "pending" {
			continue
		}
		if connFilter != "" && fmt.Sprintf("%v", job["connector_id"]) != connFilter {
			continue
		}
		if len(allowedTypes) > 0 && !allowedTypes[fmt.Sprintf("%v", job["job_type"])] {
			continue
		}
		pendingIDs = append(pendingIDs, id)
	}
	sort.Slice(pendingIDs, func(i, j int) bool {
		ci := fmt.Sprintf("%v", s.connectorSyncJobs[pendingIDs[i]]["created_at"])
		cj := fmt.Sprintf("%v", s.connectorSyncJobs[pendingIDs[j]]["created_at"])
		if ci != cj {
			return ci < cj
		}
		return pendingIDs[i] < pendingIDs[j]
	})
	if len(pendingIDs) == 0 {
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	chosen := s.connectorSyncJobs[pendingIDs[0]]
	chosen["status"] = "in_progress"
	chosen["worker_hostname"] = workerHost
	chosen["claimed_at"] = nowISO
	chosen["started_at"] = nowISO
	chosen["last_seen"] = nowISO
	if sc, hasSC := body["sync_cursor"]; hasSC {
		if connMap, okCM := chosen["connector"].(map[string]any); okCM && connMap != nil {
			connMap["sync_cursor"] = deepCloneIngestValue(sc)
		}
	}
	claimedCopy := deepCloneDocMap(chosen)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, claimedCopy)
}

// validateSearchApplicationParams validates merged template parameters against template.dictionary JSON Schema (F7.2).
func validateSearchApplicationParams(tmplMap map[string]any, mergedParams map[string]any) error {
	if tmplMap == nil {
		return nil
	}
	dictMap, ok := tmplMap["dictionary"].(map[string]any)
	if !ok || len(dictMap) == 0 {
		return nil
	}
	// 1. Check required properties
	for _, reqField := range extractStringSliceAny(dictMap["required"]) {
		val, exists := mergedParams[reqField]
		if !exists || val == nil {
			return fmt.Errorf("missing required parameter [%s] according to template dictionary", reqField)
		}
	}
	// 2. Check properties.<k>.type and enum
	if props, okP := dictMap["properties"].(map[string]any); okP {
		for k, rawSchema := range props {
			val, exists := mergedParams[k]
			if !exists || val == nil {
				continue
			}
			propSchema, okPS := rawSchema.(map[string]any)
			if !okPS {
				continue
			}
			if expectedType, okT := propSchema["type"].(string); okT && expectedType != "" {
				if !matchesJSONSchemaType(val, expectedType) {
					return fmt.Errorf("parameter [%s] expected type [%s], got %T", k, expectedType, val)
				}
			}
			if enumSlice, okE := propSchema["enum"].([]any); okE && len(enumSlice) > 0 {
				matchedEnum := false
				for _, ev := range enumSlice {
					if fmt.Sprintf("%v", ev) == fmt.Sprintf("%v", val) && reflectSameJSONKind(ev, val) {
						matchedEnum = true
						break
					}
				}
				if !matchedEnum {
					return fmt.Errorf("parameter [%s] value [%v] is not one of allowed enum values", k, val)
				}
			}
		}
	}
	// 3. Check additionalProperties == false
	if addProps, hasAP := dictMap["additionalProperties"].(bool); hasAP && !addProps {
		props, _ := dictMap["properties"].(map[string]any)
		for k := range mergedParams {
			if props == nil || props[k] == nil {
				return fmt.Errorf("unknown parameter [%s] is not allowed by template dictionary (additionalProperties: false)", k)
			}
		}
	}
	return nil
}

func matchesJSONSchemaType(val any, expected string) bool {
	switch strings.ToLower(expected) {
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "number":
		switch val.(type) {
		case float64, float32, int, int64, int32, uint64, json.Number:
			return true
		}
		return false
	case "integer":
		switch tv := val.(type) {
		case int, int64, int32, uint64:
			return true
		case float64:
			return !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv == math.Trunc(tv)
		case json.Number:
			_, err := tv.Int64()
			return err == nil
		}
		return false
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	}
	return true
}

func reflectSameJSONKind(a, b any) bool {
	_, aStr := a.(string)
	_, bStr := b.(string)
	if aStr != bStr {
		return false
	}
	_, aBool := a.(bool)
	_, bBool := b.(bool)
	return aBool == bBool
}

// ============================================================================
// Round 57 F8: Security API Key Update/Bulk-Update, _query DSL, _privileges,
// Cache-Clear Fixes, and OIDC / SAML / Delegate-PKI / SSL
// ============================================================================

func securityNodesCacheClearResponse() map[string]any {
	return map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
	}
}

// handleSecurityRound57 intercepts Round 57 `/_security/*` endpoints before Round 56 / Round 49 handlers.
func (s *Server) handleSecurityRound57(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) < 2 {
		return false
	}

	switch segs[1] {
	case "user":
		// GET /_security/user/_privileges (must run before target username lookup!)
		if len(segs) == 3 && segs[2] == "_privileges" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return true
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return true
			}
			s.mu.RLock()
			if callerP == nil || s.principalIsSuperuserLockedR67(callerP) {
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"cluster": []string{"all"},
					"global":  []any{},
					"indices": []any{
						map[string]any{
							"names":                    []string{"*"},
							"privileges":               []string{"all"},
							"allow_restricted_indices": false,
						},
					},
					"applications":   []any{},
					"run_as":         []string{"*"},
					"remote_indices": []any{},
					"remote_cluster": []any{},
				})
				return true
			}
			roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
			if isSuper {
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"cluster": []string{"all"},
					"global":  []any{},
					"indices": []any{
						map[string]any{
							"names":                    []string{"*"},
							"privileges":               []string{"all"},
							"allow_restricted_indices": false,
						},
					},
					"applications":   []any{},
					"run_as":         []string{"*"},
					"remote_indices": []any{},
					"remote_cluster": []any{},
				})
				return true
			}
			clusterPrivs := []string{}
			clusterSeen := make(map[string]bool)
			globalPrivs := []any{}
			runAsList := []string{}
			runAsSeen := make(map[string]bool)
			indicesPrivs := []any{}
			idxByKey := make(map[string]int)
			appPrivs := []any{}
			remoteIndices := []any{}
			remoteCluster := []any{}
			for _, rm := range roleMaps {
				for _, cp := range extractRolesListFromAnyR67(rm["cluster"]) {
					if !clusterSeen[cp] {
						clusterSeen[cp] = true
						clusterPrivs = append(clusterPrivs, cp)
					}
				}
				if gm, okG := rm["global"].(map[string]any); okG && len(gm) > 0 {
					globalPrivs = append(globalPrivs, deepCloneDocMap(gm))
				} else if gArr, okGA := rm["global"].([]any); okGA {
					for _, gItem := range gArr {
						globalPrivs = append(globalPrivs, deepCloneIngestValue(gItem))
					}
				}
				for _, ra := range extractRolesListFromAnyR67(rm["run_as"]) {
					if !runAsSeen[ra] {
						runAsSeen[ra] = true
						runAsList = append(runAsList, ra)
					}
				}
				for _, em := range extractIndexEntriesSliceR68(rm) {
					names := extractRolesListFromAnyR67(em["names"])
					privs := extractRolesListFromAnyR67(em["privileges"])
					keyNames := append([]string(nil), names...)
					keyPrivs := append([]string(nil), privs...)
					sort.Strings(keyNames)
					sort.Strings(keyPrivs)
					mergeKey := strings.Join(keyNames, ",") + "|" + strings.Join(keyPrivs, ",")

					var fsSlice []any
					if fs, hasFS := em["field_security"]; hasFS && fs != nil {
						switch fv := fs.(type) {
						case []any:
							for _, it := range fv {
								fsSlice = append(fsSlice, deepCloneIngestValue(it))
							}
						default:
							fsSlice = append(fsSlice, deepCloneIngestValue(fv))
						}
					}
					var qSlice []any
					if qv, hasQ := em["query"]; hasQ && qv != nil {
						switch qt := qv.(type) {
						case []any:
							qSlice = append(qSlice, qt...)
						case []string:
							for _, it := range qt {
								qSlice = append(qSlice, it)
							}
						case string:
							qSlice = append(qSlice, qt)
						default:
							if qb, err := json.Marshal(qt); err == nil {
								qSlice = append(qSlice, string(qb))
							}
						}
					}

					if existingIdx, found := idxByKey[mergeKey]; found {
						prev := indicesPrivs[existingIdx].(map[string]any)
						if len(fsSlice) > 0 {
							prevFS, _ := prev["field_security"].([]any)
							prev["field_security"] = append(prevFS, fsSlice...)
						}
						if len(qSlice) > 0 {
							prevQ, _ := prev["query"].([]any)
							prev["query"] = append(prevQ, qSlice...)
						}
					} else {
						ne := map[string]any{
							"names":      names,
							"privileges": privs,
						}
						if len(fsSlice) > 0 {
							ne["field_security"] = fsSlice
						}
						if len(qSlice) > 0 {
							ne["query"] = qSlice
						}
						idxByKey[mergeKey] = len(indicesPrivs)
						indicesPrivs = append(indicesPrivs, ne)
					}
				}
				if appArr, okA := rm["applications"].([]any); okA {
					for _, ent := range appArr {
						em, okM := ent.(map[string]any)
						if !okM || em == nil {
							continue
						}
						appName, _ := em["application"].(string)
						privs := extractRolesListFromAnyR67(em["privileges"])
						res := extractRolesListFromAnyR67(em["resources"])
						sort.Strings(privs)
						sort.Strings(res)
						mergedApp := false
						for _, existingAny := range appPrivs {
							ex := existingAny.(map[string]any)
							if ex["application"] != appName {
								continue
							}
							exPrivs := extractRolesListFromAnyR67(ex["privileges"])
							exRes := extractRolesListFromAnyR67(ex["resources"])
							if strings.Join(exRes, ",") == strings.Join(res, ",") {
								seenP := make(map[string]bool)
								var unionP []string
								for _, p := range append(append([]string(nil), exPrivs...), privs...) {
									if !seenP[p] {
										seenP[p] = true
										unionP = append(unionP, p)
									}
								}
								sort.Strings(unionP)
								ex["privileges"] = unionP
								mergedApp = true
								break
							}
							if strings.Join(exPrivs, ",") == strings.Join(privs, ",") {
								seenR := make(map[string]bool)
								var unionR []string
								for _, rName := range append(append([]string(nil), exRes...), res...) {
									if !seenR[rName] {
										seenR[rName] = true
										unionR = append(unionR, rName)
									}
								}
								sort.Strings(unionR)
								ex["resources"] = unionR
								mergedApp = true
								break
							}
						}
						if !mergedApp {
							appPrivs = append(appPrivs, map[string]any{
								"application": appName,
								"privileges":  privs,
								"resources":   res,
							})
						}
					}
				}
				if rIdxArr, okRI := rm["remote_indices"].([]any); okRI {
					for _, ent := range rIdxArr {
						remoteIndices = append(remoteIndices, deepCloneIngestValue(ent))
					}
				}
				if rClArr, okRC := rm["remote_cluster"].([]any); okRC {
					for _, ent := range rClArr {
						remoteCluster = append(remoteCluster, deepCloneIngestValue(ent))
					}
				}
			}
			sort.Strings(clusterPrivs)
			sort.Strings(runAsList)
			s.mu.RUnlock()
			resp := map[string]any{
				"cluster":      clusterPrivs,
				"global":       globalPrivs,
				"indices":      indicesPrivs,
				"applications": appPrivs,
				"run_as":       runAsList,
			}
			if len(remoteIndices) > 0 {
				resp["remote_indices"] = remoteIndices
			}
			if len(remoteCluster) > 0 {
				resp["remote_cluster"] = remoteCluster
			}
			writeJSON(w, http.StatusOK, resp)
			return true
		}

	case "privilege":
		// POST /_security/privilege/{app}/_clear_cache (must run BEFORE privilege creation!)
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return true
		}

	case "service":
		// POST /_security/service/{ns}/{svc}/credential/token/{name}/_clear_cache
		// or POST /_security/service/{ns}/{svc}/_clear_cache
		if (len(segs) == 8 && segs[4] == "credential" && segs[5] == "token" && segs[7] == "_clear_cache") ||
			(len(segs) == 5 && segs[4] == "_clear_cache") {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return true
		}

	case "api_key":
		// POST /_security/api_key/_bulk_update
		if len(segs) == 3 && segs[2] == "_bulk_update" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return true
			}
			rawIDs, hasIDs := body["ids"].([]any)
			if !hasIDs || len(rawIDs) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [ids] must not be empty;")
				return true
			}
			hasRD := false
			var newRD any
			if rd, exists := body["role_descriptors"]; exists {
				hasRD = true
				newRD = rd
			}
			hasMeta := false
			var newMeta any
			if md, exists := body["metadata"]; exists {
				hasMeta = true
				newMeta = md
			}

			updatedIDs := make([]string, 0)
			noopIDs := make([]string, 0)
			errDetails := make([]any, 0)

			s.mu.Lock()
			for _, rawID := range rawIDs {
				idStr := strings.TrimSpace(fmt.Sprintf("%v", rawID))
				if idStr == "" {
					continue
				}
				kObj, exists := s.securityAPIKeys[idStr]
				if !exists || kObj == nil {
					errDetails = append(errDetails, map[string]any{
						"type":   "resource_not_found_exception",
						"reason": fmt.Sprintf("api_key [%s] not found", idStr),
					})
					continue
				}
				if inv, _ := kObj["invalidated"].(bool); inv {
					errDetails = append(errDetails, map[string]any{
						"type":   "illegal_argument_exception",
						"reason": fmt.Sprintf("Cannot update invalidated API key [%s]", idStr),
					})
					continue
				}
				kOwner, _ := kObj["username"].(string)
				_, nextSnap := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner)
				prevSnap, _ := kObj["__owner_roles_snapshot"].(string)
				rolesChanged := prevSnap != "" && nextSnap != prevSnap
				if !hasRD && !hasMeta && !rolesChanged {
					noopIDs = append(noopIDs, idStr)
					continue
				}
				if hasRD {
					kObj["role_descriptors"] = normalizeAPIKeyRoleDescriptorsR68(newRD)
				}
				if hasMeta {
					kObj["metadata"] = deepCloneIngestValue(newMeta)
				}
				kObj["__owner_roles_snapshot"] = nextSnap
				updatedIDs = append(updatedIDs, idStr)
			}
			persistedKeys := make(map[string]map[string]any, len(updatedIDs))
			for _, idStr := range updatedIDs {
				if kObj := s.securityAPIKeys[idStr]; kObj != nil {
					persistedKeys[idStr] = deepCloneDocMap(kObj)
				}
			}
			s.mu.Unlock()
			for idStr, kObj := range persistedKeys {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), idStr, kObj)
			}
			if len(updatedIDs) > 0 {
				s.bumpSecurityEpoch()
			}

			writeJSON(w, http.StatusOK, map[string]any{
				"updated":       updatedIDs,
				"noops":         noopIDs,
				"error_count":   len(errDetails),
				"error_details": errDetails,
				"errors":        len(errDetails) > 0,
			})
			return true
		}

		if len(segs) == 3 && segs[2] == "_query" {
			s.handleSecurityQueryDSL(w, r, "api_key")
			return true
		}

		// PUT/POST /_security/api_key/{id}
		if len(segs) == 3 && segs[2] != "_grant" && segs[2] != "grant" {
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			keyID := strings.TrimSpace(segs[2])
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return true
				}
			}
			if body == nil {
				body = map[string]any{}
			}
			s.mu.Lock()
			kObj, exists := s.securityAPIKeys[keyID]
			if !exists || kObj == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("api_key [%s] not found", keyID))
				return true
			}
			if inv, _ := kObj["invalidated"].(bool); inv {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot update invalidated API key [%s]", keyID))
				return true
			}
			changed := false
			if rd, hasRD := body["role_descriptors"]; hasRD {
				kObj["role_descriptors"] = normalizeAPIKeyRoleDescriptorsR68(rd)
				changed = true
			}
			if md, hasMeta := body["metadata"]; hasMeta {
				kObj["metadata"] = deepCloneIngestValue(md)
				changed = true
			}
			kOwner, _ := kObj["username"].(string)
			_, nextSnap := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner)
			prevSnap, _ := kObj["__owner_roles_snapshot"].(string)
			if prevSnap != "" && nextSnap != prevSnap {
				changed = true
			}
			kObj["__owner_roles_snapshot"] = nextSnap
			var persistedKey map[string]any
			if changed {
				persistedKey = deepCloneDocMap(kObj)
			}
			s.mu.Unlock()
			if persistedKey != nil {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), keyID, persistedKey)
			}
			if changed {
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"updated": changed})
			return true
		}

	case "_query":
		if len(segs) == 3 && (segs[2] == "api_key" || segs[2] == "user" || segs[2] == "role") {
			s.handleSecurityQueryDSL(w, r, segs[2])
			return true
		}

	case "oidc":
		s.handleSecurityOIDC(w, r, segs)
		return true

	case "saml":
		s.handleSecuritySAML(w, r, segs)
		return true

	case "delegate_pki":
		s.handleSecurityDelegatePKI(w, r, segs)
		return true

	case "ssl":
		if len(segs) == 3 && segs[2] == "certificates" {
			s.handleSSLCertificates(w, r)
			return true
		}
	}

	return false
}

// handleSecurityQueryDSL implements `POST/GET /_security/_query/{api_key,user,role}` with Query DSL, sort, from, size (F8.2).
func (s *Server) handleSecurityQueryDSL(w http.ResponseWriter, r *http.Request, entity string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}

	var callerP *securityPrincipalR67
	if entity == "api_key" {
		var configured bool
		var authSt int
		var authReason string
		callerP, configured, authSt, authReason = s.requestPrincipalAndConfiguredR67(r)
		if configured && callerP == nil {
			writeESError(w, authSt, "security_exception", authReason)
			return
		}
	}

	from, size := parseFromSizePagination(r, 100)
	if body != nil {
		if fv, okF := toInt64(body["from"]); okF && fv >= 0 {
			from = int(fv)
		}
		if sv, okS := toInt64(body["size"]); okS && sv >= 0 {
			size = int(sv)
		}
	}
	withProfileUID := isTruthyBoolQueryParam(r, "with_profile_uid")
	if bwp, okB := body["with_profile_uid"].(bool); okB {
		withProfileUID = bwp
	}
	withLimitedBy := isTruthyBoolQueryParam(r, "with_limited_by")
	if blb, okLB := body["with_limited_by"].(bool); okLB {
		withLimitedBy = blb
	}

	var candidates []map[string]any
	var defaultSortKey, outKey string

	s.mu.RLock()
	switch entity {
	case "api_key":
		canManageAll := s.callerCanManageAllAPIKeysLockedR68(callerP)
		if withLimitedBy && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && !canManageAll {
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [cluster:admin/xpack/security/api_key/query] is unauthorized for api key [%s]", callerP.apiKeyID))
			return
		}
		defaultSortKey = "id"
		outKey = "api_keys"
		for _, kObj := range s.securityAPIKeys {
			if kObj == nil {
				continue
			}
			if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
				continue
			}
			san := cloneSanitizedSecurityAPIKeyR66(kObj)
			if _, hasRD := san["role_descriptors"]; !hasRD || san["role_descriptors"] == nil {
				san["role_descriptors"] = map[string]any{}
			}
			delete(san, "__owner_roles_snapshot")
			if withLimitedBy && kObj["type"] != "cross_cluster" {
				kOwner, _ := kObj["username"].(string)
				limBy, _ := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner)
				san["limited_by"] = limBy
			}
			candidates = append(candidates, san)
		}
	case "user":
		defaultSortKey = "username"
		outKey = "users"
		userMap := make(map[string]map[string]any, len(s.securityUsers))
		for uName, uObj := range s.securityUsers {
			if uObj != nil {
				cp := cloneSanitizedSecurityUserR66(uObj)
				cp["username"] = uName
				userMap[uName] = cp
			}
		}
		for uName, cp := range userMap {
			if withProfileUID {
				cp["profile_uid"] = securityProfileUIDForUsernameR68(uName)
			}
			candidates = append(candidates, cp)
		}
	case "role":
		defaultSortKey = "name"
		outKey = "roles"
		roleMap := make(map[string]map[string]any, len(s.securityRoles))
		for rName, rObj := range s.securityRoles {
			if rObj != nil {
				cp := deepCloneDocMap(rObj)
				cp["name"] = rName
				roleMap[rName] = cp
			}
		}
		for _, cp := range roleMap {
			candidates = append(candidates, cp)
		}
	}
	s.mu.RUnlock()

	var queryDSL map[string]any
	if body != nil {
		if qm, okQ := body["query"].(map[string]any); okQ {
			queryDSL = qm
		} else if body["query"] != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "[query] must be an object")
			return
		}
	}

	matched := make([]map[string]any, 0, len(candidates))
	for _, item := range candidates {
		okMatch, qErr := evalSecurityDocQueryDSL(item, queryDSL)
		if qErr != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", qErr.Error())
			return
		}
		if okMatch {
			matched = append(matched, item)
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		return fmt.Sprintf("%v", matched[i][defaultSortKey]) < fmt.Sprintf("%v", matched[j][defaultSortKey])
	})
	sortSpecs := parseSecuritySortSpecs(body["sort"], defaultSortKey)
	compareSecuritySortVal := func(a, b any) int {
		if fA, errA := strconv.ParseFloat(fmt.Sprintf("%v", a), 64); errA == nil {
			if fB, errB := strconv.ParseFloat(fmt.Sprintf("%v", b), 64); errB == nil {
				if fA < fB {
					return -1
				}
				if fA > fB {
					return 1
				}
				return 0
			}
		}
		return compareESQLValues(a, b)
	}
	sort.SliceStable(matched, func(i, j int) bool {
		for _, sp := range sortSpecs {
			vi := lookupSecurityDocField(matched[i], sp.field)
			vj := lookupSecurityDocField(matched[j], sp.field)
			cmp := compareSecuritySortVal(vi, vj)
			if cmp == 0 {
				continue
			}
			if sp.desc {
				return cmp > 0
			}
			return cmp < 0
		}
		return false
	})

	startIdx := from
	if sa, okSA := body["search_after"].([]any); okSA && len(sa) > 0 {
		startIdx = len(matched)
		for idx, doc := range matched {
			after := false
			for si, sp := range sortSpecs {
				if si >= len(sa) {
					break
				}
				vi := lookupSecurityDocField(doc, sp.field)
				cmp := compareSecuritySortVal(vi, sa[si])
				if cmp == 0 {
					continue
				}
				if (!sp.desc && cmp > 0) || (sp.desc && cmp < 0) {
					after = true
				}
				break
			}
			if after {
				startIdx = idx
				break
			}
		}
	}

	total := len(matched)
	page := make([]any, 0)
	for i := startIdx; i < total && len(page) < size; i++ {
		page = append(page, matched[i])
	}

	respObj := map[string]any{
		"total": total,
		"count": len(page),
		outKey:  page,
	}
	var rawAggs map[string]any
	if body != nil {
		if am, ok := body["aggs"].(map[string]any); ok {
			rawAggs = am
		} else if am, ok := body["aggregations"].(map[string]any); ok {
			rawAggs = am
		}
	}
	if len(rawAggs) > 0 {
		aggsOut := evalSecurityQueryAggsR68(matched, rawAggs)
		if len(aggsOut) > 0 {
			respObj["aggregations"] = aggsOut
		}
	}
	writeJSON(w, http.StatusOK, respObj)
}

func evalSecurityQueryAggsR68(docs []map[string]any, rawAggs map[string]any) map[string]any {
	out := make(map[string]any)
	for aggName, specAny := range rawAggs {
		specMap, ok := specAny.(map[string]any)
		if !ok || specMap == nil {
			continue
		}
		if comp, okC := specMap["composite"].(map[string]any); okC {
			sources, _ := comp["sources"].([]any)
			type srcDef struct {
				keyName string
				field   string
			}
			var defs []srcDef
			for _, sItem := range sources {
				sm, okSM := sItem.(map[string]any)
				if !okSM {
					continue
				}
				for kn, kv := range sm {
					km, _ := kv.(map[string]any)
					if tm, okT := km["terms"].(map[string]any); okT {
						f, _ := tm["field"].(string)
						defs = append(defs, srcDef{keyName: kn, field: f})
					}
				}
			}
			type bucketRec struct {
				tupleKey string
				keyObj   map[string]any
				count    int
			}
			bMap := make(map[string]*bucketRec)
			for _, doc := range docs {
				keyObj := make(map[string]any, len(defs))
				keyParts := make([]string, len(defs))
				allPresent := true
				for i, d := range defs {
					v := lookupSecurityDocField(doc, d.field)
					if v == nil {
						allPresent = false
						break
					}
					keyObj[d.keyName] = v
					keyParts[i] = fmt.Sprintf("%v", v)
				}
				if !allPresent {
					continue
				}
				tk := strings.Join(keyParts, "\x00")
				if bMap[tk] == nil {
					bMap[tk] = &bucketRec{tupleKey: tk, keyObj: keyObj}
				}
				bMap[tk].count++
			}
			recs := make([]*bucketRec, 0, len(bMap))
			for _, br := range bMap {
				recs = append(recs, br)
			}
			sort.Slice(recs, func(i, j int) bool {
				return recs[i].tupleKey < recs[j].tupleKey
			})
			compSize := 10
			if sv, okS := toInt64(comp["size"]); okS && sv > 0 {
				compSize = int(sv)
			}
			if len(recs) > compSize {
				recs = recs[:compSize]
			}
			buckets := make([]any, 0, len(recs))
			for _, br := range recs {
				buckets = append(buckets, map[string]any{
					"key":       br.keyObj,
					"doc_count": br.count,
				})
			}
			compOut := map[string]any{"buckets": buckets}
			if len(recs) > 0 {
				compOut["after_key"] = recs[len(recs)-1].keyObj
			}
			out[aggName] = compOut
		}
	}
	return out
}

type securitySortSpec struct {
	field string
	desc  bool
}

func parseSecuritySortSpecs(raw any, defaultField string) []securitySortSpec {
	var specs []securitySortSpec
	parseOne := func(item any) {
		switch tv := item.(type) {
		case string:
			if strings.TrimSpace(tv) != "" {
				specs = append(specs, securitySortSpec{field: strings.TrimSpace(tv), desc: false})
			}
		case map[string]any:
			for k, v := range tv {
				desc := false
				switch ov := v.(type) {
				case string:
					desc = strings.EqualFold(strings.TrimSpace(ov), "desc")
				case map[string]any:
					if ord, ok := ov["order"].(string); ok {
						desc = strings.EqualFold(strings.TrimSpace(ord), "desc")
					}
				}
				specs = append(specs, securitySortSpec{field: k, desc: desc})
			}
		}
	}
	switch rv := raw.(type) {
	case []any:
		for _, it := range rv {
			parseOne(it)
		}
	case string, map[string]any:
		parseOne(rv)
	}
	if len(specs) == 0 && defaultField != "" {
		specs = append(specs, securitySortSpec{field: defaultField, desc: false})
	}
	return specs
}

func lookupSecurityDocField(doc map[string]any, field string) any {
	clean := strings.TrimSuffix(field, ".keyword")
	if v, ok := doc[clean]; ok {
		return v
	}
	parts := strings.Split(clean, ".")
	var cur any = doc
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func extractSecurityFieldValues(doc map[string]any, field string) []any {
	val := lookupSecurityDocField(doc, field)
	if val == nil {
		return nil
	}
	switch tv := val.(type) {
	case []any:
		return tv
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out
	default:
		return []any{val}
	}
}

func evalSecurityDocQueryDSL(doc map[string]any, q map[string]any) (bool, error) {
	if len(q) == 0 {
		return true, nil
	}
	for clause, rawSpec := range q {
		switch clause {
		case "match_all":
			continue
		case "match_none":
			return false, nil
		case "exists":
			em, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[exists] query malformed")
			}
			f, _ := em["field"].(string)
			vals := extractSecurityFieldValues(doc, f)
			if len(vals) == 0 {
				return false, nil
			}
		case "term":
			tm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[term] query malformed")
			}
			for field, target := range tm {
				expected := target
				caseInsensitive := false
				if sub, okM := target.(map[string]any); okM {
					expected = sub["value"]
					caseInsensitive, _ = sub["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					if caseInsensitive {
						if strings.EqualFold(fmt.Sprintf("%v", dv), fmt.Sprintf("%v", expected)) {
							matched = true
							break
						}
					} else if fmt.Sprintf("%v", dv) == fmt.Sprintf("%v", expected) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "terms":
			tm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[terms] query malformed")
			}
			for field, rawList := range tm {
				if field == "boost" {
					continue
				}
				list, okL := rawList.([]any)
				if !okL {
					return false, fmt.Errorf("[terms] field [%s] requires an array", field)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					for _, tv := range list {
						if fmt.Sprintf("%v", dv) == fmt.Sprintf("%v", tv) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "prefix":
			pm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[prefix] query malformed")
			}
			for field, target := range pm {
				pfx := ""
				ci := false
				switch tv := target.(type) {
				case string:
					pfx = tv
				case map[string]any:
					pfx, _ = tv["value"].(string)
					ci, _ = tv["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					ds := fmt.Sprintf("%v", dv)
					if ci {
						if strings.HasPrefix(strings.ToLower(ds), strings.ToLower(pfx)) {
							matched = true
							break
						}
					} else if strings.HasPrefix(ds, pfx) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "wildcard":
			wm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[wildcard] query malformed")
			}
			for field, target := range wm {
				pat := ""
				ci := false
				switch tv := target.(type) {
				case string:
					pat = tv
				case map[string]any:
					pat, _ = tv["value"].(string)
					if pat == "" {
						pat, _ = tv["wildcard"].(string)
					}
					ci, _ = tv["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					ds := fmt.Sprintf("%v", dv)
					if ci {
						if matchWildcardPattern(strings.ToLower(pat), strings.ToLower(ds)) {
							matched = true
							break
						}
					} else if matchWildcardPattern(pat, ds) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "match":
			mm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[match] query malformed")
			}
			for field, target := range mm {
				qStr := ""
				switch tv := target.(type) {
				case string:
					qStr = tv
				case map[string]any:
					qStr = fmt.Sprintf("%v", tv["query"])
				default:
					qStr = fmt.Sprintf("%v", tv)
				}
				tokens := strings.Fields(strings.ToLower(qStr))
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					dl := strings.ToLower(fmt.Sprintf("%v", dv))
					for _, tk := range tokens {
						if strings.Contains(dl, tk) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "range":
			rm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[range] query malformed")
			}
			for field, rawBounds := range rm {
				bm, okB := rawBounds.(map[string]any)
				if !okB {
					return false, fmt.Errorf("[range] bounds must be an object")
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					okVal := true
					if b, has := bm["gt"]; has && compareESQLValues(dv, b) <= 0 {
						okVal = false
					}
					if b, has := bm["gte"]; has && compareESQLValues(dv, b) < 0 {
						okVal = false
					}
					if b, has := bm["lt"]; has && compareESQLValues(dv, b) >= 0 {
						okVal = false
					}
					if b, has := bm["lte"]; has && compareESQLValues(dv, b) > 0 {
						okVal = false
					}
					if okVal {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "bool":
			bm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[bool] query malformed")
			}
			extractClauseList := func(v any) ([]map[string]any, error) {
				if v == nil {
					return nil, nil
				}
				switch tv := v.(type) {
				case map[string]any:
					return []map[string]any{tv}, nil
				case []any:
					out := make([]map[string]any, 0, len(tv))
					for _, it := range tv {
						m, okM := it.(map[string]any)
						if !okM {
							return nil, fmt.Errorf("bool sub-clause must be an object")
						}
						out = append(out, m)
					}
					return out, nil
				default:
					return nil, fmt.Errorf("bool clause must be an object or array")
				}
			}
			for _, reqKey := range []string{"must", "filter"} {
				list, err := extractClauseList(bm[reqKey])
				if err != nil {
					return false, err
				}
				for _, subQ := range list {
					okSub, err := evalSecurityDocQueryDSL(doc, subQ)
					if err != nil || !okSub {
						return false, err
					}
				}
			}
			mustNotList, err := extractClauseList(bm["must_not"])
			if err != nil {
				return false, err
			}
			for _, subQ := range mustNotList {
				okSub, err := evalSecurityDocQueryDSL(doc, subQ)
				if err != nil {
					return false, err
				}
				if okSub {
					return false, nil
				}
			}
			shouldList, err := extractClauseList(bm["should"])
			if err != nil {
				return false, err
			}
			if len(shouldList) > 0 {
				minShould := 1
				if bm["must"] != nil || bm["filter"] != nil {
					minShould = 0
				}
				if msm, okMSM := toInt64(bm["minimum_should_match"]); okMSM {
					minShould = int(msm)
				}
				matchedShould := 0
				for _, subQ := range shouldList {
					okSub, err := evalSecurityDocQueryDSL(doc, subQ)
					if err != nil {
						return false, err
					}
					if okSub {
						matchedShould++
					}
				}
				if matchedShould < minShould {
					return false, nil
				}
			}
		default:
			return false, fmt.Errorf("unknown query [%s]", clause)
		}
	}
	return true, nil
}

func (s *Server) handleSecurityOIDC(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 3 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}
	realm, _ := body["realm"].(string)
	if strings.TrimSpace(realm) == "" {
		realm = "oidc1"
	}

	switch segs[2] {
	case "prepare":
		state := "oidc_state_" + randomCryptoTokenB64R67(24)
		nonce := "oidc_nonce_" + randomCryptoTokenB64R67(24)
		if st, okS := body["state"].(string); okS && strings.TrimSpace(st) != "" {
			state = strings.TrimSpace(st)
		}
		if nc, okN := body["nonce"].(string); okN && strings.TrimSpace(nc) != "" {
			nonce = strings.TrimSpace(nc)
		}
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		if _, existed := s.securitySessions[state]; !existed {
			evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		}
		s.securitySessions[state] = map[string]any{
			"type":       "oidc",
			"state":      state,
			"nonce":      nonce,
			"realm":      realm,
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": fmt.Sprintf("https://oidc.example.com/authorize?response_type=code&state=%s&nonce=%s", state, nonce),
			"state":    state,
			"nonce":    nonce,
			"realm":    realm,
		})

	case "authenticate":
		redirectURI, _ := body["redirect_uri"].(string)
		code, _ := body["code"].(string)
		if strings.TrimSpace(redirectURI) == "" && strings.TrimSpace(code) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [redirect_uri] is required;")
			return
		}
		state, _ := body["state"].(string)
		tok := "oidc_" + randomCryptoTokenB64R67(32)
		ref := "oidcref_" + randomCryptoTokenB64R67(32)
		tokHash := sha256HexStrR67(tok)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions["oidc:"+tokHash] = map[string]any{
			"type":       "oidc_token",
			"token_hash": tokHash,
			"state":      state,
			"realm":      realm,
			"username":   "elastic",
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  tok,
			"type":          "Bearer",
			"expires_in":    1200,
			"refresh_token": ref,
			"username":      "elastic",
		})

	case "logout":
		tok, _ := body["token"].(string)
		if strings.TrimSpace(tok) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [token] is required;")
			return
		}
		trimmedTok := strings.TrimSpace(tok)
		tokHash := sha256HexStrR67(trimmedTok)
		s.mu.Lock()
		delete(s.securitySessions, "oidc:"+tokHash)
		delete(s.securitySessions, trimmedTok)
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": "https://oidc.example.com/end_session",
		})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleSecuritySAML(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 3 || len(segs) > 4 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	action := segs[2]
	if action == "metadata" {
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		realmName := ""
		if len(segs) == 4 {
			realmName = strings.TrimSpace(segs[3])
		}
		if realmName == "" {
			realmName, _ = body["realm_name"].(string)
		}
		if realmName == "" {
			realmName = strings.TrimSpace(r.URL.Query().Get("realm_name"))
		}
		if strings.TrimSpace(realmName) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [realm_name] is required;")
			return
		}
		xmlStr := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://doris-es-proxy/%s"/>`, html.EscapeString(realmName))
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"metadata": xmlStr})
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		// #nosec G705 -- SAML EntityDescriptor XML response with html.EscapeString-escaped entityID and application/xml Content-Type
		_, _ = w.Write([]byte(xmlStr))
		return
	}

	if len(segs) != 3 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBody(w, r)
		if !ok {
			return
		}
	}
	realm, _ := body["realm"].(string)
	if strings.TrimSpace(realm) == "" {
		realm = "saml1"
	}

	switch action {
	case "prepare":
		reqID := "saml_req_" + randomCryptoTokenB64R67(24)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions[reqID] = map[string]any{
			"type":       "saml",
			"id":         reqID,
			"realm":      realm,
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": fmt.Sprintf("https://idp.example.com/sso/saml?SAMLRequest=%s", reqID),
			"id":       reqID,
			"realm":    realm,
		})

	case "authenticate":
		content, _ := body["content"].(string)
		if strings.TrimSpace(content) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [content] is required;")
			return
		}
		tok := "saml_" + randomCryptoTokenB64R67(32)
		ref := "samlref_" + randomCryptoTokenB64R67(32)
		tokHash := sha256HexStrR67(tok)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions["saml:"+tokHash] = map[string]any{
			"type":       "saml_token",
			"token_hash": tokHash,
			"realm":      realm,
			"username":   "elastic",
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  tok,
			"type":          "Bearer",
			"expires_in":    1200,
			"refresh_token": ref,
			"username":      "elastic",
			"roles":         []string{"superuser"},
			"realm":         realm,
		})

	case "logout":
		tok, _ := body["token"].(string)
		if strings.TrimSpace(tok) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [token] is required;")
			return
		}
		trimmedTok := strings.TrimSpace(tok)
		tokHash := sha256HexStrR67(trimmedTok)
		s.mu.Lock()
		delete(s.securitySessions, "saml:"+tokHash)
		delete(s.securitySessions, trimmedTok)
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": "https://idp.example.com/sso/slo",
		})

	case "invalidate":
		content, _ := body["content"].(string)
		qs, _ := body["query_string"].(string)
		if strings.TrimSpace(content) == "" && strings.TrimSpace(qs) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: either [content] or [query_string] must be specified;")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect":    "https://idp.example.com/sso/slo_response",
			"invalidated": 1,
			"realm":       realm,
		})

	case "complete_logout":
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleSecurityDelegatePKI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	subjectDN, _ := body["subject_dn"].(string)
	hasChain := body["x509_certificate_chain"] != nil
	if strings.TrimSpace(subjectDN) == "" && !hasChain {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [subject_dn] or [x509_certificate_chain] is required;")
		return
	}
	username := "pki-user"
	for _, part := range strings.Split(subjectDN, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToUpper(part), "CN=") {
			if cn := strings.TrimSpace(part[3:]); cn != "" {
				username = cn
			}
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": fmt.Sprintf("doris-pki-token-%d", time.Now().UTC().UnixNano()),
		"type":         "Bearer",
		"expires_in":   1200,
		"username":     username,
	})
}

// ============================================================================
// Round 57 F9: Fleet Secrets, /_capabilities, /_ingest/_simulate,
// /_scripts/{_context,_languages}, Rethrottle, Freeze/Unfreeze, Synced Flush & Migration
// ============================================================================

// handleFleetSecretsRound57 implements `POST /_fleet/secret[s]`, `GET /_fleet/secret[s]/{id}`, `DELETE /_fleet/secret[s]/{id}` (F9.1).
func (s *Server) handleFleetSecretsRound57(w http.ResponseWriter, r *http.Request, segs []string) {
	// segs: ["_fleet", "secret"|"secrets"] or ["_fleet", "secret"|"secrets", "{id}"]
	if len(segs) == 2 {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		valStr, hasVal := body["value"].(string)
		if !hasVal || valStr == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
			return
		}
		nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
		s.mu.Lock()
		if s.fleetSecrets == nil {
			s.fleetSecrets = make(map[string]map[string]any)
		}
		secID := ""
		if reqID, okID := body["id"].(string); okID && strings.TrimSpace(reqID) != "" {
			secID = strings.TrimSpace(reqID)
		} else {
			secID = "fleet-secret-" + randomCryptoTokenB64R67(12)
		}
		for s.fleetSecrets[secID] != nil {
			secID = "fleet-secret-" + randomCryptoTokenB64R67(12)
		}
		if len(s.fleetSecrets) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "fleet secret store limit reached")
			return
		}
		entry := map[string]any{
			"id":         secID,
			"created_at": nowISO,
			"__value":    valStr,
		}
		if ns, okNS := body["namespace"].(string); okNS && ns != "" {
			entry["namespace"] = ns
		}
		s.fleetSecrets[secID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"id":         secID,
			"created_at": nowISO,
		})
		return
	}

	if len(segs) == 3 {
		secID := strings.TrimSpace(segs[2])
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			entry, exists := s.fleetSecrets[secID]
			var cp map[string]any
			if exists && entry != nil {
				cp = deepCloneDocMap(entry)
				if valStr, okV := cp["__value"].(string); okV {
					cp["value"] = valStr
				}
				delete(cp, "__value")
			}
			s.mu.RUnlock()
			if cp == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("fleet secret [%s] not found", secID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, cp)

		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.fleetSecrets[secID]
			delete(s.fleetSecrets, secID)
			s.mu.Unlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("fleet secret [%s] not found", secID))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

// handleSimulateIndexIngestRound57 implements `POST /_ingest/_simulate` and `POST /{index}/_ingest/_simulate` (`simulate.ingest`) (F9.3).
func (s *Server) handleSimulateIndexIngestRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	topIndexName := strings.TrimSpace(r.PathValue("index"))
	if topIndexName == "" {
		if bIdx, okIdx := body["index"].(string); okIdx {
			topIndexName = strings.TrimSpace(bIdx)
		}
	}
	rawDocs, okDocs := body["docs"].([]any)
	if !okDocs || len(rawDocs) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: docs is missing;")
		return
	}
	if topIndexName == "" {
		for _, rawDocItem := range rawDocs {
			dm, okM := rawDocItem.(map[string]any)
			if !okM || dm == nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", "each entry in [docs] must be an object")
				return
			}
			dIdx, _ := dm["_index"].(string)
			if strings.TrimSpace(dIdx) == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
				return
			}
		}
	}

	verbose := isTruthyBoolQueryParam(r, "verbose")
	reqPipeline := strings.TrimSpace(r.URL.Query().Get("pipeline"))
	if reqPipeline == "" {
		if bp, okBP := body["pipeline"].(string); okBP {
			reqPipeline = strings.TrimSpace(bp)
		}
	}

	// Validate optional pipeline_substitutions upfront
	substPipes := make(map[string]map[string]any)
	if rawSubs, okSub := body["pipeline_substitutions"].(map[string]any); okSub {
		for pName, pRaw := range rawSubs {
			pm, okM := pRaw.(map[string]any)
			if !okM || pm == nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("pipeline_substitution [%s] must be an object", pName))
				return
			}
			if vErr := validateIngestPipelineSpecWithIDRound60(pName, pm); vErr != nil {
				writeESError(w, http.StatusInternalServerError, ingestSpecValidationErrorType(vErr), vErr.Error())
				return
			}
			substPipes[pName] = pm
		}
	}

	_ = s.syncCatalogFromBackend(r.Context())

	resolveIndexIngestConfig := func(targetIdx string) (*esast.MappingSpec, string, string) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var bm *esast.MappingSpec
		var defPipe, finPipe string
		if idxSchema := s.indices[targetIdx]; idxSchema != nil {
			bm = idxSchema.RawMapping
			defPipe = s.indexDefaultPipelines[targetIdx]
			finPipe = s.indexFinalPipelines[targetIdx]
		} else {
			tplMap, tplDef, hasDef, tplFin, hasFin, _ := s.matchingTemplateConfigLocked(targetIdx)
			bm = tplMap
			if hasDef {
				defPipe = tplDef
			}
			if hasFin {
				finPipe = tplFin
			}
		}
		return bm, defPipe, finPipe
	}

	lookupPipe := func(pipeID string) (map[string]any, bool) {
		if sub, ok := substPipes[pipeID]; ok {
			return sub, true
		}
		s.mu.RLock()
		p, ok := s.pipelines[pipeID]
		s.mu.RUnlock()
		return p, ok
	}

	mappingAdditions := make(map[string]any)
	simResults := make([]any, 0, len(rawDocs))

	for idx, rawDocItem := range rawDocs {
		docMap, okM := rawDocItem.(map[string]any)
		if !okM || docMap == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "each entry in [docs] must be an object")
			return
		}
		docID := fmt.Sprintf("auto-sim-%d", idx+1)
		docIndex := topIndexName
		docRouting := ""
		docPipeOverride := reqPipeline
		var sourceMap map[string]any

		if srcSub, hasSrc := docMap["_source"].(map[string]any); hasSrc {
			sourceMap = deepCloneDocMap(srcSub)
			if idStr, okI := docMap["_id"].(string); okI && idStr != "" {
				docID = idStr
			}
			if idxStr, okIx := docMap["_index"].(string); okIx && idxStr != "" {
				docIndex = idxStr
			}
			if rtStr, okRt := docMap["_routing"].(string); okRt {
				docRouting = rtStr
			}
			if dpStr, okDP := docMap["_pipeline"].(string); okDP && dpStr != "" {
				docPipeOverride = dpStr
			}
		} else {
			if idStr, okI := docMap["_id"].(string); okI && idStr != "" {
				docID = idStr
			}
			if idxStr, okIx := docMap["_index"].(string); okIx && idxStr != "" {
				docIndex = idxStr
			}
			sourceMap = deepCloneDocMap(docMap)
			delete(sourceMap, "_index")
			delete(sourceMap, "_id")
		}

		baseMapping, defaultPipe, finalPipe := resolveIndexIngestConfig(docIndex)
		compiledSchema := schema.CompileIndexSchema(s.dorisDB, docIndex, baseMapping)
		existingDeclaredProps := make(map[string]esast.FieldProperty)
		if baseMapping != nil && baseMapping.Properties != nil {
			for k, v := range baseMapping.Properties {
				existingDeclaredProps[k] = v
			}
		}

		curBytes, _ := json.Marshal(sourceMap)
		executedPipelines := make([]string, 0)
		var allProcResults []map[string]any
		var ingestMeta map[string]any
		var docErr error
		dropped := false

		effPipe := defaultPipe
		if docPipeOverride == "_none" {
			effPipe = ""
		} else if docPipeOverride != "" {
			effPipe = docPipeOverride
		}

		savedAtt, savedUA, hookErr := s.collectPipelineHooksForWriteRound63(docIndex, effPipe, defaultPipe, curBytes)
		if hookErr != nil {
			docErr = hookErr
		}

		if docErr == nil && effPipe != "" && effPipe != "_none" {
			curPipe := effPipe
			seenReroutes := map[string]bool{curPipe: true}
			for curPipe != "" && curPipe != "_none" && docErr == nil && !dropped {
				pipeSpec, exists := lookupPipe(curPipe)
				if !exists {
					docErr = fmt.Errorf("pipeline with id [%s] does not exist", curPipe)
					break
				}
				prevDocIdx := docIndex
				executedPipelines = append(executedPipelines, curPipe)
				out, outIdx, outID, _, outRt, isDrop, trace, nextMeta, pErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
					s, pipeSpec, curPipe, docIndex, docID, docRouting, curBytes, verbose, ingestMeta,
				)
				if pErr != nil {
					docErr = pErr
					break
				}
				curBytes = out
				if outID != "" {
					docID = outID
				}
				docRouting = outRt
				dropped = isDrop
				ingestMeta = nextMeta
				allProcResults = append(allProcResults, trace...)
				curPipe = ""
				if outIdx != "" && outIdx != prevDocIdx {
					docIndex = outIdx
					var nextDefPipe string
					baseMapping, nextDefPipe, finalPipe = resolveIndexIngestConfig(docIndex)
					compiledSchema = schema.CompileIndexSchema(s.dorisDB, docIndex, baseMapping)
					if nextDefPipe != "" && nextDefPipe != "_none" && !seenReroutes[nextDefPipe] {
						seenReroutes[nextDefPipe] = true
						curPipe = nextDefPipe
					}
				}
			}
		}

		if docErr == nil && !dropped && finalPipe != "" && finalPipe != "_none" {
			pipeSpec, exists := lookupPipe(finalPipe)
			if !exists {
				docErr = fmt.Errorf("pipeline with id [%s] does not exist", finalPipe)
			} else {
				executedPipelines = append(executedPipelines, finalPipe)
				out, outIdx, outID, _, outRt, isDrop, trace, _, pErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
					s, pipeSpec, finalPipe, docIndex, docID, docRouting, curBytes, verbose, ingestMeta,
				)
				if pErr != nil {
					docErr = pErr
				} else {
					curBytes = out
					if outIdx != "" {
						docIndex = outIdx
					}
					if outID != "" {
						docID = outID
					}
					docRouting = outRt
					dropped = isDrop
					allProcResults = append(allProcResults, trace...)
				}
			}
		}

		if docErr == nil && !dropped && (len(savedAtt) > 0 || len(savedUA) > 0) {
			curBytes = s.applyPostIngestEnrichmentsRound63(curBytes, savedAtt, savedUA)
		}

		if docErr == nil && !dropped && compiledSchema != nil {
			if _, sErr := schema.ShredDocument(compiledSchema, docID, 1, false, curBytes); sErr != nil {
				docErr = sErr
			}
		}

		if docErr != nil {
			errType := ingestSpecValidationErrorType(docErr)
			errObj := map[string]any{
				"root_cause": []map[string]any{{"type": errType, "reason": docErr.Error()}},
				"type":       errType,
				"reason":     docErr.Error(),
			}
			simResults = append(simResults, map[string]any{
				"pipelines": executedPipelines,
				"doc": map[string]any{
					"_index": docIndex,
					"_id":    docID,
					"error":  errObj,
				},
				"error": errObj,
			})
			continue
		}
		if dropped {
			simResults = append(simResults, map[string]any{
				"pipelines": executedPipelines,
				"doc":       nil,
			})
			continue
		}

		var finalSource map[string]any
		dec := json.NewDecoder(bytes.NewReader(curBytes))
		dec.UseNumber()
		_ = dec.Decode(&finalSource)
		if finalSource == nil {
			finalSource = map[string]any{}
		}

		// Accumulate dynamic mapping additions for fields not in existingDeclaredProps
		inferSimulateMappingAdditions(finalSource, existingDeclaredProps, mappingAdditions)

		docOut := map[string]any{
			"_index":             docIndex,
			"_id":                docID,
			"_version":           "-3",
			"_source":            finalSource,
			"executed_pipelines": executedPipelines,
		}
		if docRouting != "" {
			docOut["_routing"] = docRouting
		}
		entry := map[string]any{
			"pipelines": executedPipelines,
			"doc":       docOut,
		}
		if verbose {
			entry["processor_results"] = allProcResults
		}
		simResults = append(simResults, entry)
	}

	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"docs":                simResults,
		"pipeline_simulation": simResults,
		"mapping_addition": map[string]any{
			"properties": mappingAdditions,
		},
	})
}

func inferSimulateMappingAdditions(doc map[string]any, declared map[string]esast.FieldProperty, additions map[string]any) {
	for k, v := range doc {
		if v == nil {
			continue
		}
		if existingFP, isDeclared := declared[k]; isDeclared {
			if subMap, okM := v.(map[string]any); okM && (existingFP.Type == "" || existingFP.Type == "object" || existingFP.Type == "nested") {
				subAdd, _ := additions[k].(map[string]any)
				var subProps map[string]any
				if subAdd != nil {
					subProps, _ = subAdd["properties"].(map[string]any)
				}
				if subProps == nil {
					subProps = make(map[string]any)
				}
				inferSimulateMappingAdditions(subMap, existingFP.Properties, subProps)
				if len(subProps) > 0 {
					additions[k] = map[string]any{"properties": subProps}
				}
			}
			continue
		}
		if additions[k] != nil {
			continue
		}
		additions[k] = inferDynamicESFieldMapping(v)
	}
}

func inferDynamicESFieldMapping(v any) map[string]any {
	switch tv := v.(type) {
	case bool:
		return map[string]any{"type": "boolean"}
	case int, int64, int32, uint64:
		return map[string]any{"type": "long"}
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv == math.Trunc(tv) {
			return map[string]any{"type": "long"}
		}
		return map[string]any{"type": "float"}
	case string:
		if _, err := time.Parse(time.RFC3339, tv); err == nil {
			return map[string]any{"type": "date"}
		}
		return map[string]any{
			"type": "text",
			"fields": map[string]any{
				"keyword": map[string]any{
					"type":         "keyword",
					"ignore_above": 256,
				},
			},
		}
	case []any:
		for _, elem := range tv {
			if elem != nil {
				return inferDynamicESFieldMapping(elem)
			}
		}
		return map[string]any{"type": "keyword"}
	case map[string]any:
		subProps := make(map[string]any)
		inferSimulateMappingAdditions(tv, nil, subProps)
		return map[string]any{"properties": subProps}
	default:
		return map[string]any{"type": "keyword"}
	}
}

// handleScriptsContextRound57 implements `GET /_scripts/_context` (F9.4).
func (s *Server) handleScriptsContextRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	makeCtx := func(name, retType string) map[string]any {
		return map[string]any{
			"name": name,
			"methods": []any{
				map[string]any{
					"name":        "execute",
					"return_type": retType,
					"params":      []any{},
				},
			},
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"contexts": []any{
			makeCtx("score", "double"),
			makeCtx("filter", "boolean"),
			makeCtx("update", "void"),
			makeCtx("ingest", "void"),
			makeCtx("field", "void"),
			makeCtx("boolean_field", "void"),
			makeCtx("double_field", "void"),
			makeCtx("long_field", "void"),
			makeCtx("keyword_field", "void"),
			makeCtx("date_field", "void"),
			makeCtx("ip_field", "void"),
			makeCtx("geo_point_field", "void"),
			makeCtx("string_field", "String"),
			makeCtx("number_sort", "double"),
			makeCtx("string_sort", "String"),
			makeCtx("bucket_aggregation", "Object"),
			makeCtx("aggs_combine", "Object"),
			makeCtx("painless_test", "String"),
			makeCtx("template", "BytesReference"),
		},
	})
}

// handleScriptsLanguagesRound57 implements `GET /_scripts/_languages` (F9.4).
func (s *Server) handleScriptsLanguagesRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"types_allowed": []string{"inline", "stored"},
		"language_contexts": []any{
			map[string]any{
				"language": "painless",
				"contexts": []string{"score", "filter", "update", "ingest", "field", "boolean_field", "double_field", "long_field", "string_field", "number_sort", "string_sort", "bucket_aggregation", "aggs_combine"},
			},
			map[string]any{
				"language": "expression",
				"contexts": []string{"score", "filter", "number_sort", "bucket_aggregation"},
			},
			map[string]any{
				"language": "mustache",
				"contexts": []string{"template"},
			},
		},
	})
}

// handleFlushSyncedRound57 implements `POST/GET /_flush/synced` and `/{index}/_flush/synced` (F9.5).
func (s *Server) handleFlushSyncedRound57(w http.ResponseWriter, r *http.Request, rawIndex string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if !s.ensureNoExplicitClosedTargetRound59(w, r, rawIndex) {
		return
	}
	if !s.isES8Mode(r) {
		if existing := w.Header()["Warning"]; len(existing) > 0 {
			filtered := existing[:0]
			for _, ew := range existing {
				if !strings.Contains(ew, "Synced flush is deprecated") {
					filtered = append(filtered, ew)
				}
			}
			if len(filtered) == 0 {
				w.Header().Del("Warning")
			} else {
				w.Header()["Warning"] = filtered
			}
		}
		if s.hasExplicitTargetESVersion() {
			emitESDeprecationWarningRound61(w, s, r,
				"Synced flush is deprecated and will be removed in 8.0. Use flush at _/flush or /{index}/_flush instead.")
		}
	}
	var targets []string
	if rawIndex != "" && rawIndex != "*" && rawIndex != "_all" {
		var ok bool
		targets, ok = s.resolveMaintenanceTargetIndices(w, rawIndex)
		if !ok {
			return
		}
	} else {
		s.mu.RLock()
		for idx := range s.indices {
			targets = append(targets, idx)
		}
		s.mu.RUnlock()
		sort.Strings(targets)
	}
	if s.coalescer != nil {
		s.mu.RLock()
		tables := make([]string, 0, len(targets))
		for _, idx := range targets {
			if sch := s.indices[idx]; sch != nil {
				tables = append(tables, sch.DorisTable)
			}
		}
		s.mu.RUnlock()
		for _, tbl := range tables {
			_ = s.coalescer.FlushTable(r.Context(), tbl)
		}
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      len(targets),
			"successful": len(targets),
			"failed":     0,
		},
	}
	for _, idx := range targets {
		resp[idx] = map[string]any{
			"total":      1,
			"successful": 1,
			"failed":     0,
			"failures":   []any{},
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleFreezeIndexRound57 implements `POST /{index}/_freeze` and `POST /{index}/_unfreeze` (F9.5).
func (s *Server) handleFreezeIndexRound57(w http.ResponseWriter, r *http.Request, rawIndex string, freeze bool) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	targets, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return
	}
	if freeze {
		hasCompat7 := false
		for _, hdrName := range []string{"Accept", "Content-Type"} {
			if strings.Contains(strings.ToLower(r.Header.Get(hdrName)), "compatible-with=7") {
				hasCompat7 = true
				break
			}
		}
		if hasCompat7 {
			writeESError(w, http.StatusGone, "gone_exception",
				"It is no longer possible to freeze indices, but existing frozen indices can still be unfrozen")
			return
		}
		if s.hasExplicitTargetESVersion() && !strings.HasPrefix(strings.TrimSpace(s.targetESVersion), "7.") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("no handler found for uri [%s] and method [POST]", r.URL.Path))
			return
		}
	}
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	for _, idx := range targets {
		if s.indexCustomSettings[idx] == nil {
			s.indexCustomSettings[idx] = make(map[string]any)
		}
		if freeze {
			s.indexCustomSettings[idx]["frozen"] = "true"
		} else {
			delete(s.indexCustomSettings[idx], "frozen")
		}
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), targets)
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
	})
}

// handleTaskRethrottleRound57 delegates to handleTaskRethrottleRound60.
func (s *Server) handleTaskRethrottleRound57(w http.ResponseWriter, r *http.Request, rawIndex, taskID string) {
	s.handleTaskRethrottleRound60(w, r, rawIndex, taskID)
}

// handleMigrationSystemFeaturesRound57 implements `GET/POST /_migration/system_features` (F9.5).
func (s *Server) handleMigrationSystemFeaturesRound57(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		kibanaState := "NO_MIGRATION_NEEDED"
		securityState := "NO_MIGRATION_NEEDED"
		if len(s.migrationSystemFeatures) > 0 {
			if migrated, hasKib := s.migrationSystemFeatures["kibana"]; hasKib && !migrated {
				kibanaState = "MIGRATION_NEEDED"
			}
			if migrated, hasSec := s.migrationSystemFeatures["security"]; hasSec && !migrated {
				securityState = "MIGRATION_NEEDED"
			}
		}
		s.mu.RUnlock()
		overallMigrationStatus := "NO_MIGRATION_NEEDED"
		if kibanaState == "MIGRATION_NEEDED" || securityState == "MIGRATION_NEEDED" {
			overallMigrationStatus = "MIGRATION_NEEDED"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"migration_status": overallMigrationStatus,
			"features": []any{
				map[string]any{
					"feature_name":          "kibana",
					"minimum_index_version": "8.0.0",
					"migration_status":      kibanaState,
					"indices":               []any{},
				},
				map[string]any{
					"feature_name":          "security",
					"minimum_index_version": "8.0.0",
					"migration_status":      securityState,
					"indices":               []any{},
				},
			},
		})
	case http.MethodPost:
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		s.mu.Lock()
		if s.migrationSystemFeatures == nil {
			s.migrationSystemFeatures = make(map[string]bool)
		}
		s.migrationSystemFeatures["kibana"] = true
		s.migrationSystemFeatures["security"] = true
		if fn, okF := body["feature_name"].(string); okF && fn != "" {
			s.migrationSystemFeatures[fn] = true
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged": true,
			"accepted":     true,
			"features": []any{
				map[string]any{"feature_name": "kibana"},
				map[string]any{"feature_name": "security"},
			},
		})
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}
