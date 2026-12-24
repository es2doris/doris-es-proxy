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
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// esqlPushdownPlanR72 captures the ES Search DSL derived from leading ES|QL stages
// plus the exact indices of WHERE stages completely pushed into that DSL.
type esqlPushdownPlanR72 struct {
	query             any
	sort              []any
	size              int
	hasSize           bool
	pushedWhereStages map[int]bool
}

func combineESQueryANDR72(clauses []any, matchAllFallback bool) any {
	var valid []any
	for _, c := range clauses {
		if c != nil {
			valid = append(valid, c)
		}
	}
	if len(valid) == 0 {
		if matchAllFallback {
			return map[string]any{"match_all": map[string]any{}}
		}
		return nil
	}
	if len(valid) == 1 {
		return valid[0]
	}
	return map[string]any{"bool": map[string]any{"must": valid}}
}

func isPushableExactStringTypeR72(fieldType string) bool {
	switch strings.ToLower(strings.TrimSpace(fieldType)) {
	case "keyword", "constant_keyword", "wildcard", "version", "ip", "date", "date_nanos", "boolean":
		return true
	default:
		return false
	}
}

func resolvePushdownStringFieldR72(col string, colTypes map[string]string) (string, bool) {
	if col == "_id" || col == "_index" {
		return col, true
	}
	ft := strings.ToLower(strings.TrimSpace(colTypes[col]))
	if isPushableExactStringTypeR72(ft) {
		return col, true
	}
	if ft == "text" {
		subFt := strings.ToLower(strings.TrimSpace(colTypes[col+".keyword"]))
		if isPushableExactStringTypeR72(subFt) {
			return col + ".keyword", true
		}
		// Never convert bare analyzed text equality/LIKE/IN into term/wildcard pushdown.
		return "", false
	}
	// If column is unmapped/unknown and already has explicit .keyword suffix, allow it;
	// otherwise stay conservative when mapping info exists or field type is unknown.
	if strings.HasSuffix(col, ".keyword") && len(colTypes) > 0 {
		return col, true
	}
	return "", false
}

func resolvePushdownRangeFieldR72(col string, lit any, colTypes map[string]string) (string, bool) {
	if col == "" {
		return "", false
	}
	ft := strings.ToLower(strings.TrimSpace(colTypes[col]))
	if ft == "text" {
		subFt := strings.ToLower(strings.TrimSpace(colTypes[col+".keyword"]))
		if isPushableExactStringTypeR72(subFt) {
			return col + ".keyword", true
		}
		return "", false
	}
	switch ft {
	case "byte", "short", "integer", "long", "unsigned_long", "float", "half_float", "scaled_float", "double",
		"date", "date_nanos", "ip", "keyword", "constant_keyword", "version", "boolean":
		return col, true
	}
	// Dynamic / unmapped numeric/boolean literals can be range/term queried safely only if schema is absent.
	if len(colTypes) == 0 {
		switch lit.(type) {
		case int, int64, float64, bool:
			return col, true
		}
	}
	return "", false
}

func convertEQLWildcardToLuceneR88(pat string) string {
	var b strings.Builder
	b.Grow(len(pat) + 4)
	escaped := false
	for i := 0; i < len(pat); i++ {
		ch := pat[i]
		if escaped {
			if ch == '*' || ch == '?' || ch == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(ch)
			escaped = false
			continue
		}
		switch ch {
		case '\\':
			escaped = true
		default:
			b.WriteByte(ch)
		}
	}
	if escaped {
		b.WriteString(`\\`)
	}
	return b.String()
}

func convertLikeToLuceneWildcardR72(pat string, treatGlobWildcards bool) string {
	var b strings.Builder
	b.Grow(len(pat) + 4)
	escaped := false
	for i := 0; i < len(pat); i++ {
		ch := pat[i]
		if escaped {
			if ch == '*' || ch == '?' || ch == '\\' {
				b.WriteByte('\\')
			}
			b.WriteByte(ch)
			escaped = false
			continue
		}
		switch ch {
		case '\\':
			escaped = true
		case '%':
			b.WriteByte('*')
		case '_':
			b.WriteByte('?')
		case '*':
			if treatGlobWildcards {
				b.WriteByte('*')
			} else {
				b.WriteString(`\*`)
			}
		case '?':
			if treatGlobWildcards {
				b.WriteByte('?')
			} else {
				b.WriteString(`\?`)
			}
		default:
			b.WriteByte(ch)
		}
	}
	if escaped {
		b.WriteString(`\\`)
	}
	return b.String()
}

var (
	reKQLCmpR72  = regexp.MustCompile(`(^|[^A-Za-z0-9_.@])(@?[A-Za-z_][A-Za-z0-9_.]*)\s*(>=|<=|>|<)\s*("[^"]*"|'[^']*'|[A-Za-z0-9_.:\-]+)`)
	reKQLBoolR72 = regexp.MustCompile(`(?i)\b(and|or|not)\b`)
)

func convertKQLToLuceneQueryR72(kql string) string {
	var out strings.Builder
	inQuote := byte(0)
	var seg strings.Builder
	flushSeg := func() {
		if seg.Len() == 0 {
			return
		}
		s := reKQLCmpR72.ReplaceAllStringFunc(seg.String(), func(m string) string {
			sub := reKQLCmpR72.FindStringSubmatch(m)
			if len(sub) != 5 {
				return m
			}
			pfx, f, op, v := sub[1], sub[2], sub[3], sub[4]
			switch op {
			case ">=":
				return fmt.Sprintf("%s%s:[%s TO *]", pfx, f, v)
			case ">":
				return fmt.Sprintf("%s%s:{%s TO *}", pfx, f, v)
			case "<=":
				return fmt.Sprintf("%s%s:[* TO %s]", pfx, f, v)
			case "<":
				return fmt.Sprintf("%s%s:{* TO %s}", pfx, f, v)
			default:
				return m
			}
		})
		s = reKQLBoolR72.ReplaceAllStringFunc(s, func(w string) string {
			return strings.ToUpper(w)
		})
		out.WriteString(s)
		seg.Reset()
	}
	for i := 0; i < len(kql); i++ {
		ch := kql[i]
		if inQuote != 0 {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(kql) {
				i++
				out.WriteByte(kql[i])
			} else if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			flushSeg()
			inQuote = ch
			out.WriteByte(ch)
			continue
		}
		seg.WriteByte(ch)
	}
	flushSeg()
	return out.String()
}

type esqlPushdownParserR72 struct {
	toks      []esqlTok
	pos       int
	depth     int
	summary   esqlIndexFieldSummaryRound63
	metaScore bool
}

func (p *esqlPushdownParserR72) enterDepthR73() bool {
	p.depth++
	return p.depth <= maxESQLWhereParserDepthR73
}

func (p *esqlPushdownParserR72) leaveDepthR73() {
	if p.depth > 0 {
		p.depth--
	}
}

func (p *esqlPushdownParserR72) peek() esqlTok {
	if p.pos >= len(p.toks) {
		return esqlTok{kind: esqlTokEOF}
	}
	return p.toks[p.pos]
}

func (p *esqlPushdownParserR72) next() esqlTok {
	t := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return t
}

func (p *esqlPushdownParserR72) matchIdentCI(word string) bool {
	return esqlMatchIdentCI(p.toks, &p.pos, word)
}

func (p *esqlPushdownParserR72) columnPushable(col string) bool {
	if col == "" || (strings.HasPrefix(col, "@") && col != "@timestamp") || col == "_score" || col == "_ignored" || col == "_source" {
		return false
	}
	if !p.summary.allowsFieldR73(col) {
		return false
	}
	if p.summary.ambiguousError[col] != "" {
		return false
	}
	if _, isConst := p.summary.constVals[col]; isConst {
		return false
	}
	if ft := p.summary.colTypes[col]; esqlIsCounterTypeR64(ft) {
		return false
	}
	return true
}

func (p *esqlPushdownParserR72) parseScalarLiteral() (any, bool) {
	if !p.enterDepthR73() {
		p.leaveDepthR73()
		return nil, false
	}
	defer p.leaveDepthR73()
	if p.peek().kind == esqlTokOp && p.peek().str == "-" {
		p.next()
		lit, ok := p.parseScalarLiteral()
		if !ok {
			return nil, false
		}
		switch v := lit.(type) {
		case int64:
			return -v, true
		case float64:
			return -v, true
		default:
			return nil, false
		}
	}
	if p.peek().kind == esqlTokOp && p.peek().str == "+" {
		p.next()
		lit, ok := p.parseScalarLiteral()
		if !ok {
			return nil, false
		}
		switch lit.(type) {
		case int64, float64:
			return lit, true
		default:
			return nil, false
		}
	}
	t := p.peek()
	if t.kind != esqlTokLit || t.val == nil {
		return nil, false
	}
	p.next()
	return t.val, true
}

func (p *esqlPushdownParserR72) parseSimpleIdentOrLit() (col string, lit any, isCol bool, isLit bool) {
	if p.peek().kind == esqlTokIdent {
		tok := p.peek()
		// Peek next: function call or arithmetic cannot be a plain column operand.
		if p.pos+1 < len(p.toks) {
			nx := p.toks[p.pos+1]
			if nx.kind == esqlTokLParen || (nx.kind == esqlTokOp && (nx.str == "+" || nx.str == "-" || nx.str == "*" || nx.str == "/" || nx.str == "%")) {
				return "", nil, false, false
			}
		}
		p.next()
		return tok.str, nil, true, false
	}
	if lv, ok := p.parseScalarLiteral(); ok {
		return "", lv, false, true
	}
	return "", nil, false, false
}

func (p *esqlPushdownParserR72) parseWhereExpr() (any, bool) {
	left, ok := p.parseOr()
	if !ok || p.peek().kind != esqlTokEOF {
		return nil, false
	}
	return left, true
}

func (p *esqlPushdownParserR72) parseOr() (any, bool) {
	if !p.enterDepthR73() {
		p.leaveDepthR73()
		return nil, false
	}
	defer p.leaveDepthR73()
	left, ok := p.parseAnd()
	if !ok {
		return nil, false
	}
	branches := []any{left}
	for p.matchIdentCI("OR") || (p.peek().kind == esqlTokOp && p.peek().str == "||") {
		if p.peek().kind == esqlTokOp && p.peek().str == "||" {
			p.next()
		}
		right, okR := p.parseAnd()
		if !okR {
			return nil, false
		}
		branches = append(branches, right)
	}
	if len(branches) == 1 {
		return branches[0], true
	}
	return map[string]any{
		"bool": map[string]any{
			"should":               branches,
			"minimum_should_match": 1,
		},
	}, true
}

func (p *esqlPushdownParserR72) parseAnd() (any, bool) {
	if !p.enterDepthR73() {
		p.leaveDepthR73()
		return nil, false
	}
	defer p.leaveDepthR73()
	left, ok := p.parseNot()
	if !ok {
		return nil, false
	}
	clauses := []any{left}
	for p.matchIdentCI("AND") || (p.peek().kind == esqlTokOp && p.peek().str == "&&") {
		if p.peek().kind == esqlTokOp && p.peek().str == "&&" {
			p.next()
		}
		right, okR := p.parseNot()
		if !okR {
			return nil, false
		}
		clauses = append(clauses, right)
	}
	if len(clauses) == 1 {
		return clauses[0], true
	}
	return map[string]any{
		"bool": map[string]any{
			"must": clauses,
		},
	}, true
}

func (p *esqlPushdownParserR72) parseNot() (any, bool) {
	if !p.enterDepthR73() {
		p.leaveDepthR73()
		return nil, false
	}
	defer p.leaveDepthR73()
	if p.matchIdentCI("NOT") {
		sub, ok := p.parseNot()
		if !ok {
			return nil, false
		}
		return negateESQLDSLNode3VLR79(sub, 0)
	}
	return p.parsePredicate()
}

func (p *esqlPushdownParserR72) parsePredicate() (any, bool) {
	if !p.enterDepthR73() {
		p.leaveDepthR73()
		return nil, false
	}
	defer p.leaveDepthR73()
	if p.peek().kind == esqlTokLParen {
		saved := p.pos
		p.next()
		inner, ok := p.parseOr()
		if ok && p.peek().kind == esqlTokRParen {
			p.next()
			return inner, true
		}
		p.pos = saved
		return nil, false
	}

	// Full-text predicates: MATCH(field, "query"), KQL("..."), QSTR("...")
	if p.peek().kind == esqlTokIdent && p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == esqlTokLParen {
		fnName := strings.ToUpper(p.peek().str)
		if fnName == "MATCH" || fnName == "KQL" || fnName == "QSTR" {
			return p.parseFullTextCall(fnName)
		}
		return nil, false
	}

	// Column vs Literal predicates
	col, litL, isCol, isLit := p.parseSimpleIdentOrLit()
	if isCol {
		if !p.columnPushable(col) {
			return nil, false
		}
		if p.matchIdentCI("IS") {
			isNot := p.matchIdentCI("NOT")
			if p.peek().kind == esqlTokLit && p.peek().val == nil {
				p.next()
			} else if !p.matchIdentCI("NULL") {
				return nil, false
			}
			existsQ := map[string]any{"exists": map[string]any{"field": col}}
			if isNot {
				return existsQ, true
			}
			return map[string]any{"bool": map[string]any{"must_not": []any{existsQ}}}, true
		}
		neg := false
		if p.matchIdentCI("NOT") {
			if p.matchIdentCI("IN") {
				neg = true
				return p.parseInList(col, neg)
			}
			if p.matchIdentCI("LIKE") {
				patVal, okPat := p.parseScalarLiteral()
				if !okPat {
					return nil, false
				}
				patStr, okS := patVal.(string)
				if !okS {
					return nil, false
				}
				return buildLikeDSLPredicateWithConverterR72(col, patStr, true, p.summary.colTypes, func(pat string) string { return convertLikeToLuceneWildcardR72(pat, true) })
			}
			if p.matchIdentCI("RLIKE") {
				patVal, okPat := p.parseScalarLiteral()
				if !okPat {
					return nil, false
				}
				patStr, okS := patVal.(string)
				if !okS {
					return nil, false
				}
				return buildRegexDSLPredicateR77(col, patStr, true, p.summary.colTypes)
			}
			return nil, false
		}
		if p.matchIdentCI("IN") {
			return p.parseInList(col, false)
		}
		if p.matchIdentCI("LIKE") {
			patVal, okPat := p.parseScalarLiteral()
			if !okPat {
				return nil, false
			}
			patStr, okS := patVal.(string)
			if !okS {
				return nil, false
			}
			return buildLikeDSLPredicateWithConverterR72(col, patStr, false, p.summary.colTypes, func(pat string) string { return convertLikeToLuceneWildcardR72(pat, true) })
		}
		if p.matchIdentCI("RLIKE") {
			patVal, okPat := p.parseScalarLiteral()
			if !okPat {
				return nil, false
			}
			patStr, okS := patVal.(string)
			if !okS {
				return nil, false
			}
			return buildRegexDSLPredicateR77(col, patStr, false, p.summary.colTypes)
		}
		t := p.peek()
		if t.kind == esqlTokOp && (t.str == "==" || t.str == "=" || t.str == "!=" || t.str == "<" || t.str == "<=" || t.str == ">" || t.str == ">=") {
			p.next()
			rv, okR := p.parseScalarLiteral()
			if !okR || t.str == "!=" {
				return nil, false
			}
			return buildComparisonDSLPredicateR72(col, t.str, rv, p.summary.colTypes)
		}
		// Bare boolean field in WHERE (e.g. WHERE active)
		if strings.EqualFold(p.summary.colTypes[col], "boolean") {
			return map[string]any{"term": map[string]any{col: true}}, true
		}
		return nil, false
	}

	if isLit {
		t := p.peek()
		if t.kind == esqlTokOp && (t.str == "==" || t.str == "=" || t.str == "!=" || t.str == "<" || t.str == "<=" || t.str == ">" || t.str == ">=") {
			p.next()
			if p.peek().kind != esqlTokIdent {
				return nil, false
			}
			colR := p.next().str
			if !p.columnPushable(colR) {
				return nil, false
			}
			revOp := reverseComparisonOpR72(t.str)
			if revOp == "!=" {
				return nil, false
			}
			return buildComparisonDSLPredicateR72(colR, revOp, litL, p.summary.colTypes)
		}
	}
	return nil, false
}

func (p *esqlPushdownParserR72) parseFullTextCall(fnName string) (any, bool) {
	p.next() // fnName
	p.next() // '('
	var args []any
	for p.peek().kind != esqlTokEOF && p.peek().kind != esqlTokRParen {
		if len(args) > 0 {
			if p.peek().kind != esqlTokComma {
				return nil, false
			}
			p.next()
		}
		if p.peek().kind == esqlTokIdent {
			args = append(args, p.next().str)
		} else if lv, ok := p.parseScalarLiteral(); ok {
			args = append(args, lv)
		} else {
			return nil, false
		}
	}
	if p.peek().kind != esqlTokRParen {
		return nil, false
	}
	p.next()

	switch fnName {
	case "KQL":
		if p.summary.hasFLS || len(args) != 1 {
			return nil, false
		}
		qStr, ok := args[0].(string)
		if !ok {
			return nil, false
		}
		return map[string]any{"query_string": map[string]any{"query": convertKQLToLuceneQueryR72(qStr)}}, true
	case "QSTR":
		if p.summary.hasFLS || len(args) != 1 {
			return nil, false
		}
		qStr, ok := args[0].(string)
		if !ok {
			return nil, false
		}
		return map[string]any{"query_string": map[string]any{"query": qStr}}, true
	case "MATCH":
		if len(args) == 1 {
			if p.summary.hasFLS {
				return nil, false
			}
			qStr, ok := args[0].(string)
			if !ok {
				return nil, false
			}
			return map[string]any{"query_string": map[string]any{"query": qStr}}, true
		}
		if len(args) == 2 {
			field, okF := args[0].(string)
			if !okF || !p.columnPushable(field) {
				return nil, false
			}
			return map[string]any{"match": map[string]any{field: args[1]}}, true
		}
	}
	return nil, false
}

func (p *esqlPushdownParserR72) parseInList(col string, negate bool) (any, bool) {
	if p.peek().kind != esqlTokLParen {
		return nil, false
	}
	p.next()
	var vals []any
	for p.peek().kind != esqlTokEOF && p.peek().kind != esqlTokRParen {
		if len(vals) > 0 {
			if p.peek().kind != esqlTokComma {
				return nil, false
			}
			p.next()
		}
		lv, ok := p.parseScalarLiteral()
		if !ok {
			return nil, false
		}
		vals = append(vals, lv)
	}
	if p.peek().kind != esqlTokRParen || len(vals) == 0 {
		return nil, false
	}
	p.next()
	return buildInDSLPredicateR72(col, vals, negate, p.summary.colTypes)
}

func reverseComparisonOpR72(op string) string {
	switch op {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return op
	}
}

func buildInDSLPredicateR72(col string, vals []any, negate bool, colTypes map[string]string) (any, bool) {
	hasString := false
	for _, v := range vals {
		if _, okS := v.(string); okS {
			hasString = true
			break
		}
	}
	var targetCol string
	if hasString {
		rc, ok := resolvePushdownStringFieldR72(col, colTypes)
		if !ok {
			return nil, false
		}
		targetCol = rc
	} else {
		rc, ok := resolvePushdownRangeFieldR72(col, vals[0], colTypes)
		if !ok {
			return nil, false
		}
		targetCol = rc
	}
	termsQ := map[string]any{"terms": map[string]any{targetCol: vals}}
	if !negate {
		return termsQ, true
	}
	return map[string]any{
		"bool": map[string]any{
			"filter":   []any{map[string]any{"exists": map[string]any{"field": col}}},
			"must_not": []any{termsQ},
		},
	}, true
}

func buildLikeDSLPredicateWithConverterR72(col, pat string, negate bool, colTypes map[string]string, conv func(string) string) (any, bool) {
	return buildLikeDSLPredicateWithConverterCaseR75(col, pat, negate, false, colTypes, conv)
}

func buildLikeDSLPredicateWithConverterCaseR75(col, pat string, negate, caseInsensitive bool, colTypes map[string]string, conv func(string) string) (any, bool) {
	targetCol, ok := resolvePushdownStringFieldR72(col, colTypes)
	if !ok {
		return nil, false
	}
	wc := conv(pat)
	wcBody := map[string]any{"value": wc}
	if caseInsensitive {
		wcBody["case_insensitive"] = true
	}
	wcQ := map[string]any{"wildcard": map[string]any{targetCol: wcBody}}
	if !negate {
		return wcQ, true
	}
	return map[string]any{
		"bool": map[string]any{
			"filter":   []any{map[string]any{"exists": map[string]any{"field": col}}},
			"must_not": []any{wcQ},
		},
	}, true
}

func buildRegexDSLPredicateR77(col, pat string, negate bool, colTypes map[string]string) (any, bool) {
	targetCol, ok := resolvePushdownStringFieldR72(col, colTypes)
	if !ok || pat == "" {
		return nil, false
	}
	if strings.Contains(pat, `(?`) || strings.Contains(pat, `\d`) || strings.Contains(pat, `\D`) ||
		strings.Contains(pat, `\w`) || strings.Contains(pat, `\W`) || strings.Contains(pat, `\s`) ||
		strings.Contains(pat, `\S`) || strings.Contains(pat, `\b`) || strings.Contains(pat, `\B`) {
		return nil, false
	}
	lucenePat := pat
	hasTopAlt := strings.Contains(pat, "|")
	if !hasTopAlt {
		anchoredStart := strings.HasPrefix(lucenePat, "^")
		anchoredEnd := strings.HasSuffix(lucenePat, "$") && (len(lucenePat) < 2 || lucenePat[len(lucenePat)-2] != '\\')
		if anchoredStart {
			lucenePat = lucenePat[1:]
		}
		if anchoredEnd && len(lucenePat) > 0 {
			lucenePat = lucenePat[:len(lucenePat)-1]
		}
		// Reject internal unescaped ^ or $ anchors that would become literals inside Lucene regex.
		for i := 0; i < len(lucenePat); i++ {
			if lucenePat[i] == '\\' {
				i++
				continue
			}
			if lucenePat[i] == '^' || lucenePat[i] == '$' {
				return nil, false
			}
		}
		if !anchoredStart && !strings.HasPrefix(lucenePat, ".*") {
			lucenePat = ".*" + lucenePat
		}
		if !anchoredEnd && !strings.HasSuffix(lucenePat, ".*") {
			lucenePat = lucenePat + ".*"
		}
	} else if strings.ContainsAny(pat, "^$") {
		return nil, false
	} else {
		lucenePat = ".*(" + pat + ").*"
	}
	rxQ := map[string]any{"regexp": map[string]any{targetCol: map[string]any{"value": lucenePat}}}
	if !negate {
		return rxQ, true
	}
	return map[string]any{
		"bool": map[string]any{
			"filter":   []any{map[string]any{"exists": map[string]any{"field": col}}},
			"must_not": []any{rxQ},
		},
	}, true
}

func buildComparisonDSLPredicateR72(col, op string, lit any, colTypes map[string]string) (any, bool) {
	switch op {
	case "=", "==", "!=", "<>":
		var targetCol string
		var ok bool
		if _, isStr := lit.(string); isStr {
			targetCol, ok = resolvePushdownStringFieldR72(col, colTypes)
		} else {
			targetCol, ok = resolvePushdownRangeFieldR72(col, lit, colTypes)
		}
		if !ok {
			return nil, false
		}
		termQ := map[string]any{"term": map[string]any{targetCol: lit}}
		if op == "!=" || op == "<>" {
			return map[string]any{
				"bool": map[string]any{
					"filter":   []any{map[string]any{"exists": map[string]any{"field": col}}},
					"must_not": []any{termQ},
				},
			}, true
		}
		return termQ, true
	case "<", "<=", ">", ">=":
		targetCol, ok := resolvePushdownRangeFieldR72(col, lit, colTypes)
		if !ok {
			return nil, false
		}
		rangeKey := map[string]string{
			"<":  "lt",
			"<=": "lte",
			">":  "gt",
			">=": "gte",
		}[op]
		return map[string]any{
			"range": map[string]any{
				targetCol: map[string]any{rangeKey: lit},
			},
		}, true
	}
	return nil, false
}

func buildESQLSearchPushdownR72(stages []string, body map[string]any, paramCursor int, summary esqlIndexFieldSummaryRound63, metaCols []string) esqlPushdownPlanR72 {
	plan := esqlPushdownPlanR72{
		size:              1000,
		pushedWhereStages: make(map[int]bool),
	}
	params, _ := body["params"].([]any)
	localCursor := paramCursor
	hasMetaScore := false
	for _, mc := range metaCols {
		if mc == "_score" {
			hasMetaScore = true
			break
		}
	}

	var andClauses []any
	if body["filter"] != nil {
		andClauses = append(andClauses, body["filter"])
	}

	allPriorPushed := true
	seenLimit := false
	var keepStages [][]string
	var droppedPatterns []string
	sortColsAllowedAfterKeepDrop := func(clauseStr string) bool {
		if len(keepStages) == 0 && len(droppedPatterns) == 0 {
			return true
		}
		for _, rawItem := range splitESQLTopLevel(clauseStr, ',') {
			toks := strings.Fields(strings.TrimSpace(rawItem))
			if len(toks) == 0 {
				return false
			}
			col := unquoteESQLIdent(toks[0])
			if col == "_score" {
				continue
			}
			for _, pat := range droppedPatterns {
				if matchWildcardPattern(pat, col) {
					return false
				}
			}
			for _, stPats := range keepStages {
				kept := false
				for _, pat := range stPats {
					if matchWildcardPattern(pat, col) {
						kept = true
						break
					}
				}
				if !kept {
					return false
				}
			}
		}
		return true
	}
	for i := 1; i < len(stages); i++ {
		st := strings.TrimSpace(stages[i])
		if st == "" {
			continue
		}
		st = bindESQLParamsInStage(st, params, &localCursor)
		if !allPriorPushed {
			break
		}
		upper := strings.ToUpper(st)
		switch {
		case esqlStageHasKeyword(upper, "WHERE") && len(st) > 5:
			if seenLimit || len(keepStages) > 0 || len(droppedPatterns) > 0 {
				allPriorPushed = false
				break
			}
			cond := rewriteESQLDoubleColonCastsRound63(strings.TrimSpace(st[5:]))
			if esqlCheckAmbiguousExprR64(cond, summary) != "" || esqlFindBareCounterColumnR64(cond, summary.colTypes) != "" {
				allPriorPushed = false
				break
			}
			p := &esqlPushdownParserR72{
				toks:      tokenizeESQLExpr(cond),
				summary:   summary,
				metaScore: hasMetaScore,
			}
			dsl, ok := p.parseWhereExpr()
			if !ok {
				if partialClauses := extractPartialAndESQLClausesR80(cond, summary, hasMetaScore); len(partialClauses) > 0 {
					andClauses = append(andClauses, partialClauses...)
				}
				allPriorPushed = false
				break
			}
			andClauses = append(andClauses, dsl)
			plan.pushedWhereStages[i] = true

		case esqlStageHasKeyword(upper, "KEEP") && len(st) > 4:
			if seenLimit {
				allPriorPushed = false
				break
			}
			var nextKeep []string
			for _, kc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				if pat := unquoteESQLIdent(kc); pat != "" {
					nextKeep = append(nextKeep, pat)
				}
			}
			if len(nextKeep) > 0 {
				keepStages = append(keepStages, nextKeep)
			}

		case esqlStageHasKeyword(upper, "DROP") && len(st) > 4:
			if seenLimit {
				allPriorPushed = false
				break
			}
			for _, dc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				if pat := unquoteESQLIdent(dc); pat != "" {
					droppedPatterns = append(droppedPatterns, pat)
				}
			}

		case esqlStageHasKeyword(upper, "SORT") && len(st) > 4:
			if seenLimit || !sortColsAllowedAfterKeepDrop(strings.TrimSpace(st[4:])) {
				allPriorPushed = false
				break
			}
			sortSpec, okS := buildESQLSortPushdownR72(strings.TrimSpace(st[4:]), summary)
			if !okS {
				allPriorPushed = false
				break
			}
			plan.sort = sortSpec

		case esqlStageHasKeyword(upper, "LIMIT") && len(st) > 5:
			n, err := strconv.Atoi(strings.TrimSpace(st[5:]))
			if err != nil || n < 0 {
				allPriorPushed = false
				break
			}
			if !plan.hasSize || n < plan.size {
				plan.size = n
			}
			plan.hasSize = true
			seenLimit = true

		default:
			allPriorPushed = false
		}
	}

	if !allPriorPushed && !plan.hasSize {
		plan.size = 10000
	}
	if plan.size > 10000 {
		plan.size = 10000
	}
	plan.query = combineESQueryANDR72(andClauses, true)
	return plan
}

func buildESQLSortPushdownR72(clauseStr string, summary esqlIndexFieldSummaryRound63) ([]any, bool) {
	rawItems := splitESQLTopLevel(clauseStr, ',')
	if len(rawItems) == 0 {
		return nil, false
	}
	var sortSpec []any
	for _, rawS := range rawItems {
		toks := strings.Fields(strings.TrimSpace(rawS))
		if len(toks) == 0 {
			continue
		}
		col := unquoteESQLIdent(toks[0])
		if (strings.HasPrefix(col, "@") && col != "@timestamp") || summary.ambiguousError[col] != "" {
			return nil, false
		}
		if col != "_score" && !summary.allowsFieldR73(col) {
			return nil, false
		}
		if _, isConst := summary.constVals[col]; isConst {
			return nil, false
		}
		ft := summary.colTypes[col]
		if esqlIsCounterTypeR64(ft) {
			return nil, false
		}
		switch ft {
		case "geo_point", "cartesian_point", "geo_shape", "cartesian_shape":
			return nil, false
		}
		targetField := col
		if col != "_score" {
			rc, ok := resolvePushdownRangeFieldR72(col, nil, summary.colTypes)
			if !ok {
				return nil, false
			}
			targetField = rc
		}
		desc := false
		hasNulls := false
		nullsFirst := false
		for i := 1; i < len(toks); i++ {
			switch strings.ToUpper(toks[i]) {
			case "DESC":
				desc = true
			case "ASC":
				desc = false
			case "NULLS":
				if i+1 >= len(toks) {
					return nil, false
				}
				i++
				if strings.EqualFold(toks[i], "FIRST") {
					nullsFirst = true
				} else if strings.EqualFold(toks[i], "LAST") {
					nullsFirst = false
				} else {
					return nil, false
				}
				hasNulls = true
			default:
				return nil, false
			}
		}
		if !hasNulls {
			nullsFirst = desc
		}
		order := "asc"
		if desc {
			order = "desc"
		}
		missing := "_last"
		if nullsFirst {
			missing = "_first"
		}
		if targetField == "_score" {
			sortSpec = append(sortSpec, map[string]any{"_score": map[string]any{"order": order}})
		} else {
			sortOpts := map[string]any{"order": order, "missing": missing}
			if umType := strings.TrimSpace(summary.colTypes[targetField]); umType != "" {
				if strings.EqualFold(umType, "datetime") {
					umType = "date"
				}
				sortOpts["unmapped_type"] = umType
			}
			sortSpec = append(sortSpec, map[string]any{targetField: sortOpts})
		}
	}
	if len(sortSpec) == 0 {
		return nil, false
	}
	return sortSpec, true
}

func translateSQLExprToESDSLR72(expr sqlExpr, mappedFields map[string]string) (clauses []any, fullPush bool) {
	return translateSQLExprToESDSLDepthR74(expr, mappedFields, 0)
}

func extractSingleFieldLeafForNot3VLR79(m map[string]any) (string, bool) {
	for _, key := range []string{
		"term", "terms", "range", "prefix", "wildcard", "regexp",
	} {
		if inner, ok := m[key].(map[string]any); ok && len(inner) == 1 && len(m) == 1 {
			for field := range inner {
				return field, field != ""
			}
		}
	}
	return "", false
}

func negateESQLDSLNode3VLR79(sub any, depth int) (any, bool) {
	if depth > maxExprDepthR74 {
		return nil, false
	}
	m, ok := sub.(map[string]any)
	if !ok || len(m) == 0 {
		return nil, false
	}
	if _, hasEx := m["exists"].(map[string]any); hasEx && len(m) == 1 {
		return map[string]any{"bool": map[string]any{"must_not": []any{m}}}, true
	}
	if b, hasB := m["bool"].(map[string]any); hasB && len(m) == 1 {
		if mn, okMN := b["must_not"].([]any); okMN && len(b) == 1 && len(mn) == 1 {
			if im, okIM := mn[0].(map[string]any); okIM {
				if _, isEx := im["exists"].(map[string]any); isEx && len(im) == 1 {
					return im, true
				}
			}
			return nil, false
		}
		if must, okM := b["must"].([]any); okM && len(b) == 1 && len(must) > 0 {
			should := make([]any, 0, len(must))
			for _, item := range must {
				neg, okN := negateESQLDSLNode3VLR79(item, depth+1)
				if !okN {
					return nil, false
				}
				should = append(should, neg)
			}
			if len(should) == 1 {
				return should[0], true
			}
			return map[string]any{
				"bool": map[string]any{
					"should":               should,
					"minimum_should_match": 1,
				},
			}, true
		}
		if should, okS := b["should"].([]any); okS && len(should) > 0 && len(b) <= 2 {
			validShouldOnly := true
			for k := range b {
				if k != "should" && k != "minimum_should_match" {
					validShouldOnly = false
					break
				}
			}
			if !validShouldOnly {
				return nil, false
			}
			must := make([]any, 0, len(should))
			for _, item := range should {
				neg, okN := negateESQLDSLNode3VLR79(item, depth+1)
				if !okN {
					return nil, false
				}
				must = append(must, neg)
			}
			if len(must) == 1 {
				return must[0], true
			}
			return map[string]any{"bool": map[string]any{"must": must}}, true
		}
		return nil, false
	}
	if field, okF := extractSingleFieldLeafForNot3VLR79(m); okF {
		return map[string]any{
			"bool": map[string]any{
				"filter":   []any{map[string]any{"exists": map[string]any{"field": field}}},
				"must_not": []any{m},
			},
		}, true
	}
	return nil, false
}

func negateSQLExpr3VLR79(expr sqlExpr, mappedFields map[string]string, depth int) (clauses []any, fullPush bool) {
	if expr == nil || depth > maxExprDepthR74 {
		return nil, false
	}
	switch e := expr.(type) {
	case *sqlUnaryExpr:
		if strings.EqualFold(strings.TrimSpace(e.op), "NOT") {
			return translateSQLExprToESDSLDepthR74(e.sub, mappedFields, depth+1)
		}
		return nil, false
	case *sqlIsNullExpr:
		flipped := *e
		flipped.negate = !flipped.negate
		return translateSQLExprToESDSLDepthR74(&flipped, mappedFields, depth+1)
	case *sqlInExpr:
		flipped := *e
		flipped.negate = !flipped.negate
		return translateSQLExprToESDSLDepthR74(&flipped, mappedFields, depth+1)
	case *sqlBetweenExpr:
		flipped := *e
		flipped.negate = !flipped.negate
		return translateSQLExprToESDSLDepthR74(&flipped, mappedFields, depth+1)
	case *sqlLikeExpr:
		flipped := *e
		flipped.negate = !flipped.negate
		return translateSQLExprToESDSLDepthR74(&flipped, mappedFields, depth+1)
	case *sqlBinaryExpr:
		opUpper := strings.ToUpper(strings.TrimSpace(e.op))
		switch opUpper {
		case "AND":
			lClauses, lFull := negateSQLExpr3VLR79(e.left, mappedFields, depth+1)
			rClauses, rFull := negateSQLExpr3VLR79(e.right, mappedFields, depth+1)
			if !lFull || !rFull || len(lClauses) == 0 || len(rClauses) == 0 {
				return nil, false
			}
			return []any{map[string]any{
				"bool": map[string]any{
					"should": []any{
						combineESQueryANDR72(lClauses, false),
						combineESQueryANDR72(rClauses, false),
					},
					"minimum_should_match": 1,
				},
			}}, true
		case "OR":
			lClauses, lFull := negateSQLExpr3VLR79(e.left, mappedFields, depth+1)
			rClauses, rFull := negateSQLExpr3VLR79(e.right, mappedFields, depth+1)
			if !lFull || !rFull {
				return nil, false
			}
			combined := make([]any, 0, len(lClauses)+len(rClauses))
			combined = append(combined, lClauses...)
			combined = append(combined, rClauses...)
			return combined, true
		case "!=", "<>":
			flipped := *e
			flipped.op = "="
			return translateSQLExprToESDSLDepthR74(&flipped, mappedFields, depth+1)
		default:
			posClauses, posFull := translateSQLExprToESDSLDepthR74(e, mappedFields, depth+1)
			if !posFull || len(posClauses) != 1 {
				return nil, false
			}
			neg, okN := negateESQLDSLNode3VLR79(posClauses[0], depth+1)
			if !okN {
				return nil, false
			}
			return []any{neg}, true
		}
	default:
		posClauses, posFull := translateSQLExprToESDSLDepthR74(expr, mappedFields, depth+1)
		if !posFull || len(posClauses) != 1 {
			return nil, false
		}
		neg, okN := negateESQLDSLNode3VLR79(posClauses[0], depth+1)
		if !okN {
			return nil, false
		}
		return []any{neg}, true
	}
}

func translateSQLExprToESDSLDepthR74(expr sqlExpr, mappedFields map[string]string, depth int) (clauses []any, fullPush bool) {
	if expr == nil {
		return nil, true
	}
	if depth > maxExprDepthR74 {
		return nil, false
	}
	switch e := expr.(type) {
	case *sqlBinaryExpr:
		opUpper := strings.ToUpper(strings.TrimSpace(e.op))
		switch opUpper {
		case "AND":
			lClauses, lFull := translateSQLExprToESDSLDepthR74(e.left, mappedFields, depth+1)
			rClauses, rFull := translateSQLExprToESDSLDepthR74(e.right, mappedFields, depth+1)
			combined := make([]any, 0, len(lClauses)+len(rClauses))
			combined = append(combined, lClauses...)
			combined = append(combined, rClauses...)
			return combined, lFull && rFull
		case "OR":
			lClauses, lFull := translateSQLExprToESDSLDepthR74(e.left, mappedFields, depth+1)
			rClauses, rFull := translateSQLExprToESDSLDepthR74(e.right, mappedFields, depth+1)
			if !lFull || !rFull || len(lClauses) == 0 || len(rClauses) == 0 {
				return nil, false
			}
			return []any{map[string]any{
				"bool": map[string]any{
					"should": []any{
						combineESQueryANDR72(lClauses, false),
						combineESQueryANDR72(rClauses, false),
					},
					"minimum_should_match": 1,
				},
			}}, true
		case "=", "==", "!=", "<>", "<", "<=", ">", ">=":
			if c, okC := e.left.(*sqlColExpr); okC {
				if l, okL := e.right.(*sqlLitExpr); okL && l.val != nil {
					if q, ok := buildComparisonDSLPredicateR72(c.name, opUpper, l.val, mappedFields); ok {
						return []any{q}, true
					}
				}
			}
			if c, okC := e.right.(*sqlColExpr); okC {
				if l, okL := e.left.(*sqlLitExpr); okL && l.val != nil {
					if q, ok := buildComparisonDSLPredicateR72(c.name, reverseComparisonOpR72(opUpper), l.val, mappedFields); ok {
						return []any{q}, true
					}
				}
			}
			return nil, false
		}
	case *sqlUnaryExpr:
		if strings.EqualFold(strings.TrimSpace(e.op), "NOT") {
			return negateSQLExpr3VLR79(e.sub, mappedFields, depth+1)
		}
	case *sqlIsNullExpr:
		if c, okC := e.sub.(*sqlColExpr); okC {
			existsQ := map[string]any{"exists": map[string]any{"field": c.name}}
			if e.negate {
				return []any{existsQ}, true
			}
			return []any{map[string]any{"bool": map[string]any{"must_not": []any{existsQ}}}}, true
		}
	case *sqlInExpr:
		if c, okC := e.left.(*sqlColExpr); okC && len(e.list) > 0 {
			vals := make([]any, 0, len(e.list))
			for _, item := range e.list {
				lit, okL := item.(*sqlLitExpr)
				if !okL || lit.val == nil {
					return nil, false
				}
				vals = append(vals, lit.val)
			}
			if q, ok := buildInDSLPredicateR72(c.name, vals, e.negate, mappedFields); ok {
				return []any{q}, true
			}
		}
	case *sqlBetweenExpr:
		if c, okC := e.val.(*sqlColExpr); okC {
			lo, okLo := e.low.(*sqlLitExpr)
			hi, okHi := e.high.(*sqlLitExpr)
			if okLo && okHi && lo.val != nil && hi.val != nil {
				targetCol, ok := resolvePushdownRangeFieldR72(c.name, lo.val, mappedFields)
				targetHi, okHiCol := resolvePushdownRangeFieldR72(c.name, hi.val, mappedFields)
				if ok && okHiCol && targetHi == targetCol {
					rng := map[string]any{"range": map[string]any{targetCol: map[string]any{"gte": lo.val, "lte": hi.val}}}
					if !e.negate {
						return []any{rng}, true
					}
					return []any{map[string]any{
						"bool": map[string]any{
							"filter":   []any{map[string]any{"exists": map[string]any{"field": targetCol}}},
							"must_not": []any{rng},
						},
					}}, true
				}
			}
		}
	case *sqlLikeExpr:
		if c, okC := e.left.(*sqlColExpr); okC {
			if pat, okP := e.pattern.(*sqlLitExpr); okP {
				if patStr, okS := pat.val.(string); okS {
					if e.isRegex {
						if q, ok := buildRegexDSLPredicateR77(c.name, patStr, e.negate, mappedFields); ok {
							return []any{q}, true
						}
					} else if q, ok := buildLikeDSLPredicateWithConverterCaseR75(c.name, patStr, e.negate, e.caseInsensitive, mappedFields, func(pat string) string { return convertLikeToLuceneWildcardR72(pat, false) }); ok {
						return []any{q}, true
					}
				}
			}
		}
	case *sqlFuncExpr:
		upFn := strings.ToUpper(strings.TrimSpace(e.name))
		switch upFn {
		case "MATCH":
			if len(e.args) == 1 {
				if qLit, okQ := e.args[0].(*sqlLitExpr); okQ && qLit.val != nil {
					return []any{map[string]any{"query_string": map[string]any{"query": fmt.Sprintf("%v", qLit.val)}}}, true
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
					if len(mappedFields) == 0 || mappedFields[fieldName] != "" {
						return []any{map[string]any{"match": map[string]any{fieldName: fmt.Sprintf("%v", qLit.val)}}}, true
					}
				}
			}
		case "QUERY":
			if len(e.args) >= 1 {
				if qLit, okQ := e.args[0].(*sqlLitExpr); okQ && qLit.val != nil {
					return []any{map[string]any{"query_string": map[string]any{"query": fmt.Sprintf("%v", qLit.val)}}}, true
				}
			}
		}
	}
	return nil, false
}

func buildSQLSearchPushdownR72(stmt *sqlSelectStmt, body map[string]any, isGrouped bool, mappedFields map[string]string) map[string]any {
	searchDSL := map[string]any{"size": 10000}
	var andClauses []any
	if filterMap, okF := body["filter"].(map[string]any); okF && len(filterMap) > 0 {
		andClauses = append(andClauses, filterMap)
	}
	whereClauses, fullWherePushed := translateSQLExprToESDSLR72(stmt.where, mappedFields)
	andClauses = append(andClauses, whereClauses...)
	searchDSL["query"] = combineESQueryANDR72(andClauses, true)

	if !isGrouped && !stmt.distinct && stmt.having == nil && fullWherePushed {
		aliasMap := sqlSelectAliasExprMapR74(stmt.items)
		canPushLimit := len(stmt.orderBy) == 0
		if len(stmt.orderBy) > 0 {
			var sortSpec []any
			allSortOK := true
			for _, ord := range stmt.orderBy {
				resolvedOrd := resolveSQLAliasExprR74(ord.expr, aliasMap)
				c, okC := resolvedOrd.(*sqlColExpr)
				if !okC {
					allSortOK = false
					break
				}
				targetField, okF := resolvePushdownRangeFieldR72(c.name, nil, mappedFields)
				if !okF {
					allSortOK = false
					break
				}
				order := "asc"
				if ord.desc {
					order = "desc"
				}
				nf := ord.desc
				if ord.nullsFirst != nil {
					nf = *ord.nullsFirst
				}
				missing := "_last"
				if nf {
					missing = "_first"
				}
				sortSpec = append(sortSpec, map[string]any{targetField: map[string]any{"order": order, "missing": missing}})
			}
			if allSortOK && len(sortSpec) > 0 {
				searchDSL["sort"] = sortSpec
				canPushLimit = true
			}
		}
		if canPushLimit {
			effLimit := -1
			if stmt.top >= 0 {
				effLimit = stmt.top
			}
			if stmt.limit >= 0 && (effLimit < 0 || stmt.limit < effLimit) {
				effLimit = stmt.limit
			}
			if effLimit >= 0 && stmt.offset > 0 && effLimit+stmt.offset <= 10000 {
				searchDSL["from"] = stmt.offset
				searchDSL["size"] = effLimit
			} else if effLimit >= 0 && stmt.offset == 0 && effLimit < 10000 {
				searchDSL["size"] = effLimit
			} else if effLimit >= 0 && stmt.offset > 0 && effLimit+stmt.offset < 10000 {
				searchDSL["size"] = effLimit + stmt.offset
			}
		}
	}
	return searchDSL
}

type pushdownAggMetricSpecR73 struct {
	fn            string // COUNT_STAR, COUNT, SUM, AVG, MIN, MAX, COUNT_DISTINCT, STD_DEV, VARIANCE, MEDIAN, PERCENTILE
	field         string
	outCol        string
	esqlArg       string
	wantType      string
	percentilePct float64
	filterDSL     any
}

type esqlStatsPushdownPlanR73 struct {
	ok                bool
	usesTopNTerms     bool
	statsStageIdx     int
	pushedWhereStages map[int]bool
	searchDSL         map[string]any
	aggMetrics        []pushdownAggMetricSpecR73
	groupCols         []string
	groupTypes        map[string]string
	groupIsDate       []bool
}

func resolveAggTermOrMetricFieldR73(col string, colTypes map[string]string, forGroup bool) (string, string, bool) {
	if col == "" {
		return "", "", false
	}
	if col == "_id" {
		return "_id", "keyword", true
	}
	ft, ok := colTypes[col]
	if !ok || ft == "" || ft == "unsupported" || ft == "_source" || ft == "geo_point" || ft == "cartesian_point" || ft == "geo_shape" || ft == "cartesian_shape" {
		return "", "", false
	}
	if esqlIsCounterTypeR64(ft) {
		return "", "", false
	}
	if ft == "text" {
		if kwT, hasKW := colTypes[col+".keyword"]; hasKW && kwT == "keyword" {
			return col + ".keyword", "keyword", true
		}
		return "", "", false
	}
	if forGroup {
		switch ft {
		case "keyword", "boolean", "byte", "short", "integer", "long", "unsigned_long", "date", "date_nanos", "ip":
			return col, ft, true
		default:
			return "", "", false
		}
	}
	return col, ft, true
}

func isNumericOrDateAggTypeR73(ft string, allowDate bool) bool {
	switch ft {
	case "byte", "short", "integer", "long", "unsigned_long", "float", "double", "half_float", "scaled_float":
		return true
	case "date", "date_nanos":
		return allowDate
	}
	return false
}

func buildAggMetricDSLMapR73(metrics []pushdownAggMetricSpecR73) map[string]any {
	aggs := make(map[string]any, len(metrics)*2)
	for i, m := range metrics {
		key := fmt.Sprintf("a%d", i)
		subAggs := make(map[string]any, 2)
		switch m.fn {
		case "COUNT_STAR":
			// Top-level hits.total.value or bucket doc_count serves COUNT(*) unless filtered.
		case "COUNT":
			subAggs[key] = map[string]any{"value_count": map[string]any{"field": m.field}}
		case "COUNT_DISTINCT":
			subAggs[key] = map[string]any{"cardinality": map[string]any{"field": m.field}}
		case "SUM":
			subAggs[key] = map[string]any{"sum": map[string]any{"field": m.field}}
			subAggs[key+"_vc"] = map[string]any{"value_count": map[string]any{"field": m.field}}
		case "AVG":
			subAggs[key] = map[string]any{"avg": map[string]any{"field": m.field}}
		case "MIN":
			subAggs[key] = map[string]any{"min": map[string]any{"field": m.field}}
		case "MAX":
			subAggs[key] = map[string]any{"max": map[string]any{"field": m.field}}
		case "STD_DEV", "VARIANCE":
			subAggs[key] = map[string]any{"extended_stats": map[string]any{"field": m.field}}
		case "MEDIAN", "PERCENTILE":
			pct := m.percentilePct
			if m.fn == "MEDIAN" {
				pct = 50
			}
			subAggs[key] = map[string]any{"percentiles": map[string]any{"field": m.field, "percents": []float64{pct}}}
		}
		if m.filterDSL != nil {
			filtBody := map[string]any{"filter": m.filterDSL}
			if len(subAggs) > 0 {
				filtBody["aggs"] = subAggs
			}
			aggs[key+"_filt"] = filtBody
		} else {
			for k, v := range subAggs {
				aggs[k] = v
			}
		}
	}
	return aggs
}

type groupedSourceSpecR74 struct {
	source map[string]any
	isDate bool
}

func parseBucketDateIntervalR74(raw string) (string, any, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "1M" || trimmed == "M" {
		return "calendar_interval", "month", true
	}
	norm := normalizeBucketDateUnitR74(trimmed)
	if norm == "1M" {
		return "calendar_interval", "month", true
	}
	lower := strings.ToLower(norm)
	switch lower {
	case "y", "1y", "year", "1year", "years":
		return "calendar_interval", "year", true
	case "q", "1q", "quarter", "1quarter", "quarters":
		return "calendar_interval", "quarter", true
	case "month", "months", "1month", "mo", "1mo":
		return "calendar_interval", "month", true
	case "w", "1w", "week", "1week", "weeks":
		return "calendar_interval", "week", true
	case "d", "1d", "day", "1day", "days":
		return "calendar_interval", "day", true
	case "h", "1h", "hour", "1hour", "hours":
		return "calendar_interval", "hour", true
	case "1m", "minute", "1minute", "minutes", "1min", "min":
		return "calendar_interval", "minute", true
	case "s", "1s", "second", "1second", "seconds", "1sec", "sec":
		return "calendar_interval", "second", true
	}
	if durMS, ok := parsePositiveESDurationMillis(lower); ok && durMS > 0 {
		// Multi-week intervals (e.g. 2w, 2 weeks) anchor on Monday in ES vs Thursday in Doris fixed epoch math.
		if strings.HasSuffix(lower, "w") || strings.Contains(lower, "week") {
			return "", nil, false
		}
		return "fixed_interval", lower, true
	}
	return "", nil, false
}

func buildCompositeGroupSourceFromSpecR74(sourceKey, fnName, fieldName, intervalRaw string, colTypes map[string]string) (groupedSourceSpecR74, string, bool) {
	esField, ft, okF := resolveAggTermOrMetricFieldR73(fieldName, colTypes, false)
	if !okF {
		return groupedSourceSpecR74{}, "", false
	}
	upFn := strings.ToUpper(strings.TrimSpace(fnName))
	if upFn == "DATE_TRUNC" || ft == "date" || ft == "date_nanos" {
		if ft != "date" && ft != "date_nanos" {
			return groupedSourceSpecR74{}, "", false
		}
		intervalKey, intervalVal, okI := parseBucketDateIntervalR74(intervalRaw)
		if !okI {
			return groupedSourceSpecR74{}, "", false
		}
		return groupedSourceSpecR74{
			source: map[string]any{
				sourceKey: map[string]any{
					"date_histogram": map[string]any{
						"field":          esField,
						intervalKey:      intervalVal,
						"missing_bucket": true,
					},
				},
			},
			isDate: true,
		}, "date", true
	}
	if !isNumericOrDateAggTypeR73(ft, false) {
		return groupedSourceSpecR74{}, "", false
	}
	iv, err := strconv.ParseFloat(strings.TrimSpace(intervalRaw), 64)
	if err != nil || iv <= 0 {
		return groupedSourceSpecR74{}, "", false
	}
	return groupedSourceSpecR74{
		source: map[string]any{
			sourceKey: map[string]any{
				"histogram": map[string]any{
					"field":          esField,
					"interval":       iv,
					"missing_bucket": true,
				},
			},
		},
	}, ft, true
}

func buildSQLGroupSourceEntryR74(sourceKey string, expr sqlExpr, colTypes map[string]string) (groupedSourceSpecR74, bool) {
	fe, ok := expr.(*sqlFuncExpr)
	if !ok || fe == nil || len(fe.args) != 2 {
		return groupedSourceSpecR74{}, false
	}
	upFn := strings.ToUpper(strings.TrimSpace(fe.name))
	var col *sqlColExpr
	var lit *sqlLitExpr
	switch upFn {
	case "DATE_TRUNC":
		lit, _ = fe.args[0].(*sqlLitExpr)
		col, _ = fe.args[1].(*sqlColExpr)
	case "HISTOGRAM", "BUCKET":
		col, _ = fe.args[0].(*sqlColExpr)
		lit, _ = fe.args[1].(*sqlLitExpr)
	default:
		return groupedSourceSpecR74{}, false
	}
	if col == nil || lit == nil || lit.val == nil {
		return groupedSourceSpecR74{}, false
	}
	spec, _, okB := buildCompositeGroupSourceFromSpecR74(sourceKey, upFn, col.name, fmt.Sprintf("%v", lit.val), colTypes)
	return spec, okB
}

func formatPushedDateBucketKeyR74(raw any) any {
	if raw == nil {
		return nil
	}
	if s, ok := raw.(string); ok {
		if t, okT := parseESQLDateTime(s); okT {
			return t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
		return s
	}
	if ms, okMs := esqlAsInt64Exact(raw); okMs {
		return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	if f, okF := toESQLNumber(raw); okF {
		return time.UnixMilli(int64(f)).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return raw
}

func parseBucketOrDateTruncCallStrR74(exprStr string) (fnName, fieldName, intervalRaw string, ok bool) {
	s := strings.TrimSpace(exprStr)
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || !strings.HasSuffix(s, ")") {
		return "", "", "", false
	}
	fnName = strings.TrimSpace(s[:openIdx])
	upFn := strings.ToUpper(fnName)
	if upFn != "BUCKET" && upFn != "HISTOGRAM" && upFn != "DATE_TRUNC" {
		return "", "", "", false
	}
	args := splitESQLTopLevel(s[openIdx+1:len(s)-1], ',')
	if len(args) != 2 {
		return "", "", "", false
	}
	unquoteLit := func(raw string) string {
		t := strings.TrimSpace(raw)
		if len(t) >= 2 && ((t[0] == '\'' && t[len(t)-1] == '\'') || (t[0] == '"' && t[len(t)-1] == '"')) {
			return t[1 : len(t)-1]
		}
		return t
	}
	if upFn == "DATE_TRUNC" {
		intervalRaw = unquoteLit(args[0])
		fieldName = unquoteESQLIdent(rewriteESQLDoubleColonCastsRound63(args[1]))
	} else {
		fieldName = unquoteESQLIdent(rewriteESQLDoubleColonCastsRound63(args[0]))
		intervalRaw = unquoteLit(args[1])
	}
	if fieldName == "" || intervalRaw == "" || strings.ContainsAny(fieldName, "()+-*/'\"") {
		return "", "", "", false
	}
	return upFn, fieldName, intervalRaw, true
}

func buildGroupedCompositeOrMetricDSLR74(baseQuery any, groupSpecs []groupedSourceSpecR74, metrics []pushdownAggMetricSpecR73) map[string]any {
	metricAggs := buildAggMetricDSLMapR73(metrics)
	var topAggs map[string]any
	if len(groupSpecs) == 0 {
		topAggs = metricAggs
	} else {
		sources := make([]map[string]any, 0, len(groupSpecs))
		for _, gs := range groupSpecs {
			sources = append(sources, gs.source)
		}
		comp := map[string]any{
			"composite": map[string]any{
				"size":    10000,
				"sources": sources,
			},
		}
		if len(metricAggs) > 0 {
			comp["aggs"] = metricAggs
		}
		topAggs = map[string]any{"_grp": comp}
	}
	dsl := map[string]any{
		"size":             0,
		"track_total_hits": true,
		"query":            baseQuery,
	}
	if len(topAggs) > 0 {
		dsl["aggs"] = topAggs
	}
	return dsl
}

func extractPartialAndESQLClausesR80(cond string, summary esqlIndexFieldSummaryRound63, hasMetaScore bool) []any {
	parts := splitESQLTopLevelAndR80(cond)
	if len(parts) <= 1 {
		return nil
	}
	var out []any
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || esqlCheckAmbiguousExprR64(trimmed, summary) != "" || esqlFindBareCounterColumnR64(trimmed, summary.colTypes) != "" {
			continue
		}
		p := &esqlPushdownParserR72{
			toks:      tokenizeESQLExpr(trimmed),
			summary:   summary,
			metaScore: hasMetaScore,
		}
		if dsl, ok := p.parseWhereExpr(); ok && dsl != nil {
			out = append(out, dsl)
		}
	}
	return out
}

func hasESQLBoolKeywordAtR81(cond string, idx int, kw string) bool {
	if idx < 0 || idx+len(kw) > len(cond) || !strings.EqualFold(cond[idx:idx+len(kw)], kw) {
		return false
	}
	isIdentOrDot := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '@'
	}
	if idx > 0 && isIdentOrDot(cond[idx-1]) {
		return false
	}
	if idx+len(kw) < len(cond) && isIdentOrDot(cond[idx+len(kw)]) {
		return false
	}
	return true
}

func splitESQLTopLevelAndR80(cond string) []string {
	var out []string
	depth := 0
	inSingle := false
	inDouble := false
	inBacktick := false
	start := 0
	n := len(cond)
	for i := 0; i < n; i++ {
		ch := cond[i]
		if ch == '\\' && (inSingle || inDouble) && i+1 < n {
			i++
			continue
		}
		if ch == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if ch == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inDouble || inBacktick {
			continue
		}
		if ch == '(' {
			depth++
			continue
		}
		if ch == ')' && depth > 0 {
			depth--
			continue
		}
		if depth == 0 {
			if (i+1 < n && cond[i:i+2] == "||") || hasESQLBoolKeywordAtR81(cond, i, "OR") {
				return nil
			}
			sepLen := 0
			if i+1 < n && cond[i:i+2] == "&&" {
				sepLen = 2
			} else if hasESQLBoolKeywordAtR81(cond, i, "AND") {
				sepLen = 3
			}
			if sepLen > 0 {
				part := strings.TrimSpace(cond[start:i])
				if part != "" {
					out = append(out, part)
				}
				start = i + sepLen
				i += sepLen - 1
			}
		}
	}
	if tail := strings.TrimSpace(cond[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func resolveSQLTopNGroupOrderR80(ord sqlOrderItem, groupCol, groupKey string, items []sqlSelectItem, metrics []pushdownAggMetricSpecR73) (string, string, bool) {
	if ord.expr == nil || ord.nullsFirst != nil {
		return "", "", false
	}
	dir := "asc"
	if ord.desc {
		dir = "desc"
	}
	target := ord.expr
	if colE, ok := target.(*sqlColExpr); ok && colE != nil {
		if colE.name == groupCol || colE.name == groupKey {
			return "_key", dir, true
		}
		for _, item := range items {
			if item.alias == colE.name && item.expr != nil {
				target = item.expr
				break
			}
		}
	}
	lbl := target.sqlExprLabel()
	if lbl == groupCol || lbl == groupKey {
		return "_key", dir, true
	}
	if fn, okF := target.(*sqlFuncExpr); okF && fn != nil && strings.EqualFold(fn.name, "COUNT") {
		if len(fn.args) == 0 {
			return "_count", dir, true
		}
		if _, isStar := fn.args[0].(*sqlStarExpr); isStar {
			return "_count", dir, true
		}
	}
	for i, m := range metrics {
		if m.outCol == lbl {
			switch strings.ToUpper(strings.TrimSpace(m.fn)) {
			case "COUNT_STAR":
				return "_count", dir, true
			case "SUM", "AVG", "MIN", "MAX":
				return fmt.Sprintf("a%d", i), dir, true
			}
		}
	}
	return "", "", false
}

func sqlExprGuaranteesNonNullOnFieldR80(e sqlExpr, fieldName string) bool {
	if e == nil || fieldName == "" {
		return false
	}
	switch n := e.(type) {
	case *sqlIsNullExpr:
		if col, ok := n.sub.(*sqlColExpr); ok && col != nil && n.negate {
			return col.name == fieldName
		}
	case *sqlBinaryExpr:
		op := strings.ToUpper(strings.TrimSpace(n.op))
		if op == "AND" {
			return sqlExprGuaranteesNonNullOnFieldR80(n.left, fieldName) || sqlExprGuaranteesNonNullOnFieldR80(n.right, fieldName)
		}
		if op == "=" || op == "==" || op == "<" || op == "<=" || op == ">" || op == ">=" {
			if col, ok := n.left.(*sqlColExpr); ok && col != nil && col.name == fieldName {
				_, isLit := n.right.(*sqlLitExpr)
				return isLit
			}
			if col, ok := n.right.(*sqlColExpr); ok && col != nil && col.name == fieldName {
				_, isLit := n.left.(*sqlLitExpr)
				return isLit
			}
		}
	case *sqlInExpr:
		if !n.negate {
			if col, ok := n.left.(*sqlColExpr); ok && col != nil {
				return col.name == fieldName && len(n.list) > 0
			}
		}
	}
	return false
}

func buildESQLStatsPushdownR73(stages []string, body map[string]any, paramCursor int, summary esqlIndexFieldSummaryRound63, metaCols []string) esqlStatsPushdownPlanR73 {
	out := esqlStatsPushdownPlanR73{
		statsStageIdx:     -1,
		pushedWhereStages: make(map[int]bool),
		groupTypes:        make(map[string]string),
	}
	if !summary.hasMappings || summary.dynamicFalse && len(summary.colTypes) == 0 {
		return out
	}
	for _, mc := range metaCols {
		if mc == "_score" {
			return out
		}
	}

	params, _ := body["params"].([]any)
	localCursor := paramCursor
	var andClauses []any
	if body["filter"] != nil {
		andClauses = append(andClauses, body["filter"])
	}

	statsIdx := -1
	var statsClause string
	var keepStages [][]string
	var droppedPatterns []string
	var keepDropIdxs []int
	colSurvivesKeepDropR77 := func(colName string) bool {
		if colName == "" || colName == "*" {
			return true
		}
		for _, ks := range keepStages {
			matched := false
			for _, pat := range ks {
				if pat == colName || matchWildcardPattern(pat, colName) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		for _, pat := range droppedPatterns {
			if pat == colName || matchWildcardPattern(pat, colName) {
				return false
			}
		}
		return true
	}
	exprColsSurviveKeepDropR78 := func(exprStr string) bool {
		if len(keepStages) == 0 && len(droppedPatterns) == 0 {
			return true
		}
		for _, tok := range tokenizeESQLExpr(exprStr) {
			if tok.kind == esqlTokIdent {
				ident := unquoteESQLIdent(tok.str)
				if _, isKnown := summary.colTypes[ident]; isKnown && !colSurvivesKeepDropR77(ident) {
					return false
				}
			}
		}
		return true
	}
	for i := 1; i < len(stages); i++ {
		st := strings.TrimSpace(stages[i])
		if st == "" {
			continue
		}
		st = bindESQLParamsInStage(st, params, &localCursor)
		upper := strings.ToUpper(st)
		switch {
		case esqlStageHasKeyword(upper, "WHERE") && len(st) > 5:
			cond := rewriteESQLDoubleColonCastsRound63(strings.TrimSpace(st[5:]))
			if esqlCheckAmbiguousExprR64(cond, summary) != "" || esqlFindBareCounterColumnR64(cond, summary.colTypes) != "" {
				return out
			}
			if !exprColsSurviveKeepDropR78(cond) {
				return out
			}
			p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(cond), summary: summary}
			dsl, ok := p.parseWhereExpr()
			if !ok {
				return out
			}
			andClauses = append(andClauses, dsl)
			out.pushedWhereStages[i] = true
		case esqlStageHasKeyword(upper, "KEEP") && len(st) > 4:
			var nextKeep []string
			for _, kc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				if pat := unquoteESQLIdent(kc); pat != "" {
					nextKeep = append(nextKeep, pat)
				}
			}
			if len(nextKeep) > 0 {
				keepStages = append(keepStages, nextKeep)
			}
			keepDropIdxs = append(keepDropIdxs, i)
		case esqlStageHasKeyword(upper, "DROP") && len(st) > 4:
			for _, dc := range splitESQLTopLevel(strings.TrimSpace(st[4:]), ',') {
				if pat := unquoteESQLIdent(dc); pat != "" {
					droppedPatterns = append(droppedPatterns, pat)
				}
			}
			keepDropIdxs = append(keepDropIdxs, i)
		case esqlStageHasKeyword(upper, "STATS"):
			if len(st) <= 5 {
				return out
			}
			statsIdx = i
			statsClause = strings.TrimSpace(st[5:])
		default:
			return out
		}
		if statsIdx >= 0 {
			break
		}
	}
	if statsIdx < 0 {
		return out
	}

	aggPart, byPart := splitESQLStatsByClause(statsClause)
	var metrics []pushdownAggMetricSpecR73
	if aggPart != "" {
		for _, rawA := range splitESQLTopLevel(aggPart, ',') {
			rawA = strings.TrimSpace(rawA)
			if rawA == "" {
				continue
			}
			outCol, callStr, hasEq := splitESQLStatsItemAssignmentR75(rawA)
			if !hasEq || outCol == "" {
				outCol = rawA
				callStr = rawA
			}
			aggExprStr, whereCond := splitESQLStatsAggWhereR75(callStr)
			var filterDSL any
			if whereCond != "" {
				if summary.hasFLS {
					return out
				}
				whereCond = rewriteESQLDoubleColonCastsRound63(whereCond)
				if esqlCheckAmbiguousExprR64(whereCond, summary) != "" || esqlFindBareCounterColumnR64(whereCond, summary.colTypes) != "" {
					return out
				}
				if !exprColsSurviveKeepDropR78(whereCond) {
					return out
				}
				wp := &esqlPushdownParserR72{toks: tokenizeESQLExpr(whereCond), summary: summary}
				dsl, okW := wp.parseWhereExpr()
				if !okW {
					return out
				}
				filterDSL = dsl
			}
			fn, arg := parseESQLAggCall(aggExprStr)
			arg = rewriteESQLDoubleColonCastsRound63(arg)
			upFn := strings.ToUpper(strings.TrimSpace(fn))
			if upFn == "PERCENTILE" {
				pctParts := splitESQLTopLevel(arg, ',')
				if len(pctParts) != 2 {
					return out
				}
				fClean := unquoteESQLIdent(strings.TrimSpace(pctParts[0]))
				if !summary.allowsFieldR73(fClean) || summary.ambiguousError[fClean] != "" || (strings.HasPrefix(fClean, "@") && fClean != "@timestamp") {
					return out
				}
				if _, isConst := summary.constVals[fClean]; isConst {
					return out
				}
				if strings.ContainsAny(strings.TrimSpace(pctParts[0]), "()+-*/'\"") {
					return out
				}
				pctVal, pctErr := strconv.ParseFloat(strings.TrimSpace(pctParts[1]), 64)
				if pctErr != nil || math.IsNaN(pctVal) || math.IsInf(pctVal, 0) || pctVal < 0 || pctVal > 100 {
					return out
				}
				esField, ft, okF := resolveAggTermOrMetricFieldR73(fClean, summary.colTypes, false)
				if !okF || !isNumericOrDateAggTypeR73(ft, false) {
					return out
				}
				metrics = append(metrics, pushdownAggMetricSpecR73{fn: "PERCENTILE", field: esField, outCol: outCol, esqlArg: fClean, wantType: "double", percentilePct: pctVal, filterDSL: filterDSL})
				continue
			}
			argClean := unquoteESQLIdent(arg)
			if (upFn != "COUNT" || (arg != "" && arg != "*")) && strings.ContainsAny(arg, "()+-*/'\"") {
				return out
			}
			switch upFn {
			case "COUNT":
				if arg == "" || arg == "*" {
					metrics = append(metrics, pushdownAggMetricSpecR73{fn: "COUNT_STAR", outCol: outCol, esqlArg: "*", wantType: "long", filterDSL: filterDSL})
					continue
				}
				if !summary.allowsFieldR73(argClean) || summary.ambiguousError[argClean] != "" || (strings.HasPrefix(argClean, "@") && argClean != "@timestamp") {
					return out
				}
				if _, isConst := summary.constVals[argClean]; isConst {
					return out
				}
				esField, _, okF := resolveAggTermOrMetricFieldR73(argClean, summary.colTypes, false)
				if !okF {
					return out
				}
				metrics = append(metrics, pushdownAggMetricSpecR73{fn: "COUNT", field: esField, outCol: outCol, esqlArg: argClean, wantType: "long", filterDSL: filterDSL})
			case "COUNT_DISTINCT":
				if !summary.allowsFieldR73(argClean) || summary.ambiguousError[argClean] != "" || (strings.HasPrefix(argClean, "@") && argClean != "@timestamp") {
					return out
				}
				if _, isConst := summary.constVals[argClean]; isConst {
					return out
				}
				esField, _, okF := resolveAggTermOrMetricFieldR73(argClean, summary.colTypes, false)
				if !okF {
					return out
				}
				metrics = append(metrics, pushdownAggMetricSpecR73{fn: "COUNT_DISTINCT", field: esField, outCol: outCol, esqlArg: argClean, wantType: "long", filterDSL: filterDSL})
			case "SUM", "AVG", "MIN", "MAX", "STD_DEV", "VARIANCE", "MEDIAN":
				if !summary.allowsFieldR73(argClean) || summary.ambiguousError[argClean] != "" || (strings.HasPrefix(argClean, "@") && argClean != "@timestamp") {
					return out
				}
				if _, isConst := summary.constVals[argClean]; isConst {
					return out
				}
				esField, ft, okF := resolveAggTermOrMetricFieldR73(argClean, summary.colTypes, false)
				allowDate := upFn == "MIN" || upFn == "MAX"
				if !okF || !isNumericOrDateAggTypeR73(ft, allowDate) {
					return out
				}
				wantT := ft
				switch upFn {
				case "AVG", "STD_DEV", "VARIANCE", "MEDIAN":
					wantT = "double"
				case "SUM":
					wantT = esqlStaticSumTypeR64(argClean, summary.colTypes)
				}
				pct := 0.0
				if upFn == "MEDIAN" {
					pct = 50.0
				}
				metrics = append(metrics, pushdownAggMetricSpecR73{fn: upFn, field: esField, outCol: outCol, esqlArg: argClean, wantType: wantT, percentilePct: pct, filterDSL: filterDSL})
			default:
				return out
			}
		}
	}

	var groupSpecs []groupedSourceSpecR74
	var groupCols []string
	var groupIsDate []bool
	if byPart != "" {
		for gi, rawG := range splitESQLTopLevel(byPart, ',') {
			rawG = strings.TrimSpace(rawG)
			if rawG == "" {
				continue
			}
			outCol, exprStr, hasEq := splitESQLAssignment(rawG)
			if !hasEq || outCol == "" {
				outCol = unquoteESQLIdent(rawG)
				exprStr = rawG
			}
			srcKey := fmt.Sprintf("g%d", gi)
			if fnName, fieldName, intervalRaw, okFn := parseBucketOrDateTruncCallStrR74(exprStr); okFn {
				if !summary.allowsFieldR73(fieldName) || summary.ambiguousError[fieldName] != "" || (strings.HasPrefix(fieldName, "@") && fieldName != "@timestamp") {
					return out
				}
				if _, isConst := summary.constVals[fieldName]; isConst {
					return out
				}
				if !colSurvivesKeepDropR77(fieldName) {
					return out
				}
				spec, ft, okSrc := buildCompositeGroupSourceFromSpecR74(srcKey, fnName, fieldName, intervalRaw, summary.colTypes)
				if !okSrc {
					return out
				}
				groupSpecs = append(groupSpecs, spec)
				groupCols = append(groupCols, outCol)
				groupIsDate = append(groupIsDate, spec.isDate)
				out.groupTypes[outCol] = ft
				continue
			}
			if strings.ContainsAny(exprStr, "()+-*/'\"") {
				return out
			}
			exprClean := unquoteESQLIdent(exprStr)
			if !summary.allowsFieldR73(exprClean) || summary.ambiguousError[exprClean] != "" || (strings.HasPrefix(exprClean, "@") && exprClean != "@timestamp") {
				return out
			}
			if _, isConst := summary.constVals[exprClean]; isConst {
				return out
			}
			if !colSurvivesKeepDropR77(exprClean) {
				return out
			}
			esField, ft, okG := resolveAggTermOrMetricFieldR73(exprClean, summary.colTypes, true)
			if !okG {
				return out
			}
			groupSpecs = append(groupSpecs, groupedSourceSpecR74{
				source: map[string]any{
					srcKey: map[string]any{
						"terms": map[string]any{
							"field":          esField,
							"missing_bucket": true,
						},
					},
				},
			})
			groupCols = append(groupCols, outCol)
			groupIsDate = append(groupIsDate, ft == "date" || ft == "date_nanos")
			out.groupTypes[outCol] = ft
		}
	}

	for _, m := range metrics {
		if !colSurvivesKeepDropR77(m.esqlArg) {
			return out
		}
	}
	for _, kdi := range keepDropIdxs {
		out.pushedWhereStages[kdi] = true
	}

	baseQ := combineESQueryANDR72(andClauses, true)
	out.ok = true
	out.statsStageIdx = statsIdx
	out.aggMetrics = metrics
	out.groupCols = groupCols
	out.groupIsDate = groupIsDate
	if topNDSL, okTopN := tryBuildESQLTopNTermsDSLR78(stages[statsIdx+1:], params, &localCursor, baseQ, groupSpecs, groupCols, out.groupTypes, metrics); okTopN {
		out.usesTopNTerms = true
		out.searchDSL = topNDSL
	} else {
		out.searchDSL = buildGroupedCompositeOrMetricDSLR74(baseQ, groupSpecs, metrics)
	}
	return out
}

const esqlTopNNullSentinelR78 = "\U0010FFFF__r78_esql_missing__"

func tryBuildESQLTopNTermsDSLR78(
	tailStages []string,
	params []any,
	cursor *int,
	baseQuery any,
	groupSpecs []groupedSourceSpecR74,
	groupCols []string,
	groupTypes map[string]string,
	metrics []pushdownAggMetricSpecR73,
) (map[string]any, bool) {
	if len(groupSpecs) != 1 || len(groupCols) != 1 || len(tailStages) < 2 {
		return nil, false
	}
	g0Map, _ := groupSpecs[0].source["g0"].(map[string]any)
	termsObj, okT := g0Map["terms"].(map[string]any)
	if !okT || termsObj == nil {
		return nil, false
	}
	esField, _ := termsObj["field"].(string)
	gCol := groupCols[0]
	gt := groupTypes[gCol]
	if esField == "" || (gt != "keyword" && gt != "text") {
		return nil, false
	}
	var nextNonEmpty []string
	cur := *cursor
	for _, rawSt := range tailStages {
		st := strings.TrimSpace(rawSt)
		if st == "" {
			continue
		}
		st = bindESQLParamsInStage(st, params, &cur)
		nextNonEmpty = append(nextNonEmpty, st)
		if len(nextNonEmpty) == 2 {
			break
		}
	}
	if len(nextNonEmpty) < 2 {
		return nil, false
	}
	u0 := strings.ToUpper(nextNonEmpty[0])
	u1 := strings.ToUpper(nextNonEmpty[1])
	if !esqlStageHasKeyword(u0, "SORT") || len(nextNonEmpty[0]) <= 4 || !esqlStageHasKeyword(u1, "LIMIT") || len(nextNonEmpty[1]) <= 5 || strings.Contains(u1, "OFFSET") {
		return nil, false
	}
	sortItems := splitESQLTopLevel(strings.TrimSpace(nextNonEmpty[0][4:]), ',')
	if len(sortItems) != 1 {
		return nil, false
	}
	sortToks := strings.Fields(strings.TrimSpace(sortItems[0]))
	if len(sortToks) == 0 || len(sortToks) > 2 {
		return nil, false
	}
	sortCol := unquoteESQLIdent(sortToks[0])
	dir := "asc"
	if len(sortToks) == 2 {
		switch strings.ToUpper(sortToks[1]) {
		case "DESC":
			dir = "desc"
		case "ASC":
			dir = "asc"
		default:
			return nil, false
		}
	}
	limitN, errL := strconv.Atoi(strings.TrimSpace(nextNonEmpty[1][5:]))
	if errL != nil || limitN < 1 || limitN > 1000 {
		return nil, false
	}

	var orderKey string
	if sortCol == gCol {
		orderKey = "_key"
	} else {
		for i, m := range metrics {
			if m.outCol != sortCol || m.filterDSL != nil {
				continue
			}
			switch m.fn {
			case "COUNT_STAR":
				orderKey = "_count"
			case "COUNT", "COUNT_DISTINCT":
				orderKey = fmt.Sprintf("a%d", i)
			}
			if orderKey != "" {
				break
			}
		}
	}
	if orderKey == "" {
		return nil, false
	}

	metricAggs := buildAggMetricDSLMapR73(metrics)
	termsBody := map[string]any{
		"field":   esField,
		"size":    limitN,
		"missing": esqlTopNNullSentinelR78,
		"order":   []map[string]any{{orderKey: dir}},
	}
	grpAgg := map[string]any{"terms": termsBody}
	if len(metricAggs) > 0 {
		grpAgg["aggs"] = metricAggs
	}
	*cursor = cur
	return map[string]any{
		"size":             0,
		"track_total_hits": true,
		"query":            baseQuery,
		"aggs":             map[string]any{"_grp": grpAgg},
	}, true
}

func extractMetricValueFromESAggsR73(aggs map[string]any, docCount int64, idx int, spec pushdownAggMetricSpecR73) any {
	key := fmt.Sprintf("a%d", idx)
	srcAggs := aggs
	effectiveDocCount := docCount
	if spec.filterDSL != nil {
		filtObj, _ := aggs[key+"_filt"].(map[string]any)
		if filtObj == nil {
			if spec.fn == "COUNT_STAR" || spec.fn == "COUNT" || spec.fn == "COUNT_DISTINCT" {
				return int64(0)
			}
			return nil
		}
		effectiveDocCount, _ = normalizeESQLNumber(filtObj["doc_count"]).(int64)
		srcAggs = filtObj
	}
	if spec.fn == "COUNT_STAR" {
		return effectiveDocCount
	}
	aggObj, _ := srcAggs[key].(map[string]any)
	if aggObj == nil {
		if spec.fn == "COUNT" || spec.fn == "COUNT_DISTINCT" {
			return int64(0)
		}
		return nil
	}
	switch spec.fn {
	case "STD_DEV", "VARIANCE":
		if cnt, okC := normalizeESQLNumber(aggObj["count"]).(int64); okC && cnt == 0 {
			return nil
		}
		fieldKey := "std_deviation"
		if spec.fn == "VARIANCE" {
			fieldKey = "variance"
		}
		if aggObj[fieldKey] == nil {
			return nil
		}
		return normalizeESQLNumber(aggObj[fieldKey])
	case "MEDIAN", "PERCENTILE":
		pct := spec.percentilePct
		if spec.fn == "MEDIAN" {
			pct = 50.0
		}
		valsMap, _ := aggObj["values"].(map[string]any)
		if len(valsMap) == 0 {
			return nil
		}
		pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
		if !strings.Contains(pctKey, ".") {
			pctKey += ".0"
		}
		if rawV, ok := valsMap[pctKey]; ok {
			if rawV == nil {
				return nil
			}
			return normalizeESQLNumber(rawV)
		}
		for _, rawV := range valsMap {
			if rawV != nil {
				return normalizeESQLNumber(rawV)
			}
		}
		return nil
	}
	rawVal, hasVal := aggObj["value"]
	if !hasVal || rawVal == nil {
		if spec.fn == "COUNT" || spec.fn == "COUNT_DISTINCT" {
			return int64(0)
		}
		return nil
	}
	if spec.fn == "SUM" {
		if vcObj, _ := srcAggs[key+"_vc"].(map[string]any); vcObj != nil {
			if vc, ok := normalizeESQLNumber(vcObj["value"]).(int64); ok && vc == 0 {
				return nil
			}
		}
	}
	nv := normalizeESQLNumber(rawVal)
	if (spec.fn == "MIN" || spec.fn == "MAX") && (spec.wantType == "date" || spec.wantType == "date_nanos") {
		if vas, okS := aggObj["value_as_string"].(string); okS && vas != "" {
			return formatPushedDateBucketKeyR74(vas)
		}
		return formatPushedDateBucketKeyR74(nv)
	}
	switch spec.wantType {
	case "integer", "long":
		switch tv := nv.(type) {
		case int64:
			return tv
		case float64:
			return int64(tv)
		}
	case "double":
		switch tv := nv.(type) {
		case int64:
			return float64(tv)
		case float64:
			return tv
		}
	}
	return nv
}

func materializeESQLStatsPushdownRowsR73(plan esqlStatsPushdownPlanR73, searchResp map[string]any, summary esqlIndexFieldSummaryRound63) ([]map[string]any, []string, map[string]string) {
	colOrder := make([]string, 0, len(plan.aggMetrics)+len(plan.groupCols))
	colTypes := make(map[string]string, len(plan.aggMetrics)+len(plan.groupCols))
	for _, m := range plan.aggMetrics {
		colOrder = append(colOrder, m.outCol)
		colTypes[m.outCol] = m.wantType
	}
	for _, gc := range plan.groupCols {
		colOrder = append(colOrder, gc)
		colTypes[gc] = plan.groupTypes[gc]
	}

	aggsMap, _ := searchResp["aggregations"].(map[string]any)
	var rows []map[string]any
	if len(plan.groupCols) == 0 {
		var total int64
		if hitsWrap, _ := searchResp["hits"].(map[string]any); hitsWrap != nil {
			if totMap, _ := hitsWrap["total"].(map[string]any); totMap != nil {
				if tv, ok := normalizeESQLNumber(totMap["value"]).(int64); ok {
					total = tv
				}
			}
		}
		row := make(map[string]any, len(plan.aggMetrics))
		for i, m := range plan.aggMetrics {
			val := extractMetricValueFromESAggsR73(aggsMap, total, i, m)
			row[m.outCol] = formatESQLCellWithSchemaRound63(val, m.outCol, esqlIndexFieldSummaryRound63{colTypes: map[string]string{m.outCol: m.wantType}})
		}
		rows = append(rows, row)
		return rows, colOrder, colTypes
	}

	grpObj, _ := aggsMap["_grp"].(map[string]any)
	rawBuckets, _ := grpObj["buckets"].([]any)
	rows = make([]map[string]any, 0, len(rawBuckets))
	for _, rb := range rawBuckets {
		bm, _ := rb.(map[string]any)
		if bm == nil {
			continue
		}
		docCount, _ := normalizeESQLNumber(bm["doc_count"]).(int64)
		row := make(map[string]any, len(colOrder))
		for i, m := range plan.aggMetrics {
			val := extractMetricValueFromESAggsR73(bm, docCount, i, m)
			row[m.outCol] = formatESQLCellWithSchemaRound63(val, m.outCol, esqlIndexFieldSummaryRound63{colTypes: map[string]string{m.outCol: m.wantType}})
		}
		keyMap, _ := bm["key"].(map[string]any)
		for gi, gc := range plan.groupCols {
			var rawKey any
			if plan.usesTopNTerms {
				rawKey = bm["key"]
				if rs, okS := rawKey.(string); okS && rs == esqlTopNNullSentinelR78 {
					rawKey = nil
				}
			} else {
				rawKey = keyMap[fmt.Sprintf("g%d", gi)]
			}
			if gi < len(plan.groupIsDate) && plan.groupIsDate[gi] {
				row[gc] = formatPushedDateBucketKeyR74(rawKey)
			} else if _, hasKnown := summary.colTypes[gc]; hasKnown {
				row[gc] = formatESQLCellWithSchemaRound63(normalizeESQLNumber(rawKey), gc, summary)
			} else {
				row[gc] = formatESQLCellWithSchemaRound63(normalizeESQLNumber(rawKey), gc, esqlIndexFieldSummaryRound63{colTypes: map[string]string{gc: plan.groupTypes[gc]}})
			}
		}
		rows = append(rows, row)
	}
	return rows, colOrder, colTypes
}

type sqlGroupedPushdownPlanR73 struct {
	searchDSL         map[string]any
	aggMetrics        []pushdownAggMetricSpecR73
	groupCols         []string
	groupKeys         []string
	groupResolvedKeys []string
	groupIsDate       []bool
}

func extractSQLAggFuncCallR73(e sqlExpr, mappedFields map[string]string, colTypes map[string]string) (pushdownAggMetricSpecR73, bool) {
	fe, ok := e.(*sqlFuncExpr)
	if !ok || fe == nil {
		return pushdownAggMetricSpecR73{}, false
	}
	upFn := strings.ToUpper(strings.TrimSpace(fe.name))
	if fe.starArg {
		if upFn == "COUNT" {
			return pushdownAggMetricSpecR73{fn: "COUNT_STAR", outCol: fe.sqlExprLabel(), wantType: "long"}, true
		}
		return pushdownAggMetricSpecR73{}, false
	}
	if upFn == "PERCENTILE" {
		if len(fe.args) != 2 {
			return pushdownAggMetricSpecR73{}, false
		}
		colArg, okCol := fe.args[0].(*sqlColExpr)
		pctLit, okPct := fe.args[1].(*sqlLitExpr)
		if !okCol || colArg == nil || !okPct || pctLit == nil {
			return pushdownAggMetricSpecR73{}, false
		}
		pctVal, okFNum := toESQLNumber(pctLit.val)
		if !okFNum || math.IsNaN(pctVal) || math.IsInf(pctVal, 0) || pctVal < 0 || pctVal > 100 {
			return pushdownAggMetricSpecR73{}, false
		}
		esField, ft, okF := resolveAggTermOrMetricFieldR73(colArg.name, colTypes, false)
		if !okF || !isNumericOrDateAggTypeR73(ft, false) {
			return pushdownAggMetricSpecR73{}, false
		}
		return pushdownAggMetricSpecR73{fn: "PERCENTILE", field: esField, outCol: fe.sqlExprLabel(), wantType: "double", percentilePct: pctVal}, true
	}
	if len(fe.args) != 1 {
		return pushdownAggMetricSpecR73{}, false
	}
	colArg, okCol := fe.args[0].(*sqlColExpr)
	if !okCol || colArg == nil {
		return pushdownAggMetricSpecR73{}, false
	}
	colName := colArg.name
	esField, ft, okF := resolveAggTermOrMetricFieldR73(colName, colTypes, false)
	if !okF {
		if mf := mappedFields[colName]; mf == "" {
			return pushdownAggMetricSpecR73{}, false
		}
	}
	switch upFn {
	case "COUNT":
		if !okF {
			return pushdownAggMetricSpecR73{}, false
		}
		fnKind := "COUNT"
		if fe.distinct {
			fnKind = "COUNT_DISTINCT"
		}
		return pushdownAggMetricSpecR73{fn: fnKind, field: esField, outCol: fe.sqlExprLabel(), wantType: "long"}, true
	case "SUM", "AVG", "MIN", "MAX", "STDDEV_POP", "VAR_POP":
		if fe.distinct || !okF {
			return pushdownAggMetricSpecR73{}, false
		}
		allowDate := upFn == "MIN" || upFn == "MAX"
		if !isNumericOrDateAggTypeR73(ft, allowDate) {
			return pushdownAggMetricSpecR73{}, false
		}
		fnKind := upFn
		wantT := ft
		switch upFn {
		case "AVG":
			wantT = "double"
		case "STDDEV_POP":
			fnKind = "STD_DEV"
			wantT = "double"
		case "VAR_POP":
			fnKind = "VARIANCE"
			wantT = "double"
		}
		return pushdownAggMetricSpecR73{fn: fnKind, field: esField, outCol: fe.sqlExprLabel(), wantType: wantT}, true
	default:
		return pushdownAggMetricSpecR73{}, false
	}
}

func sqlExprReferencesOnlyPushedR73(e sqlExpr, groupSet map[string]bool, mappedFields map[string]string, colTypes map[string]string, metrics *[]pushdownAggMetricSpecR73, seenMetric map[string]bool) bool {
	if e == nil {
		return true
	}
	switch n := e.(type) {
	case *sqlLitExpr:
		return true
	case *sqlStarExpr:
		return false
	case *sqlColExpr:
		return groupSet[n.name]
	case *sqlUnaryExpr:
		return sqlExprReferencesOnlyPushedR73(n.sub, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlBinaryExpr:
		return sqlExprReferencesOnlyPushedR73(n.left, groupSet, mappedFields, colTypes, metrics, seenMetric) &&
			sqlExprReferencesOnlyPushedR73(n.right, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlIsNullExpr:
		return sqlExprReferencesOnlyPushedR73(n.sub, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlInExpr:
		if !sqlExprReferencesOnlyPushedR73(n.left, groupSet, mappedFields, colTypes, metrics, seenMetric) {
			return false
		}
		for _, v := range n.list {
			if !sqlExprReferencesOnlyPushedR73(v, groupSet, mappedFields, colTypes, metrics, seenMetric) {
				return false
			}
		}
		return true
	case *sqlBetweenExpr:
		return sqlExprReferencesOnlyPushedR73(n.val, groupSet, mappedFields, colTypes, metrics, seenMetric) &&
			sqlExprReferencesOnlyPushedR73(n.low, groupSet, mappedFields, colTypes, metrics, seenMetric) &&
			sqlExprReferencesOnlyPushedR73(n.high, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlLikeExpr:
		return sqlExprReferencesOnlyPushedR73(n.left, groupSet, mappedFields, colTypes, metrics, seenMetric) &&
			sqlExprReferencesOnlyPushedR73(n.pattern, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlCaseExpr:
		if !sqlExprReferencesOnlyPushedR73(n.subject, groupSet, mappedFields, colTypes, metrics, seenMetric) ||
			!sqlExprReferencesOnlyPushedR73(n.elseExpr, groupSet, mappedFields, colTypes, metrics, seenMetric) {
			return false
		}
		for _, w := range n.whens {
			if !sqlExprReferencesOnlyPushedR73(w.cond, groupSet, mappedFields, colTypes, metrics, seenMetric) ||
				!sqlExprReferencesOnlyPushedR73(w.result, groupSet, mappedFields, colTypes, metrics, seenMetric) {
				return false
			}
		}
		return true
	case *sqlCastExpr:
		return sqlExprReferencesOnlyPushedR73(n.expr, groupSet, mappedFields, colTypes, metrics, seenMetric)
	case *sqlFuncExpr:
		if groupSet[n.sqlExprLabel()] {
			return true
		}
		if spec, ok := extractSQLAggFuncCallR73(n, mappedFields, colTypes); ok {
			if !seenMetric[spec.outCol] {
				seenMetric[spec.outCol] = true
				*metrics = append(*metrics, spec)
			}
			return true
		}
		return false
	default:
		return false
	}
}

func buildSQLGroupedPushdownR73(stmt *sqlSelectStmt, body map[string]any, mappedFields map[string]string, colTypes map[string]string) *sqlGroupedPushdownPlanR73 {
	if stmt == nil {
		return nil
	}
	isDistinctSelect := stmt.distinct && len(stmt.groupBy) == 0
	if isDistinctSelect && stmt.having != nil {
		return nil
	}
	var andClauses []any
	if filterMap, ok := body["filter"].(map[string]any); ok && len(filterMap) > 0 {
		andClauses = append(andClauses, filterMap)
	}
	whereClauses, fullWherePushed := translateSQLExprToESDSLR72(stmt.where, colTypes)
	if !fullWherePushed {
		return nil
	}
	andClauses = append(andClauses, whereClauses...)

	aliasMap := sqlSelectAliasExprMapR74(stmt.items)
	groupSet := make(map[string]bool, len(stmt.groupBy)*2+len(stmt.items))
	groupSpecs := make([]groupedSourceSpecR74, 0, len(stmt.groupBy)+len(stmt.items))
	groupCols := make([]string, 0, len(stmt.groupBy)+len(stmt.items))
	groupKeys := make([]string, 0, len(stmt.groupBy)+len(stmt.items))
	groupResolvedKeys := make([]string, 0, len(stmt.groupBy)+len(stmt.items))
	groupIsDate := make([]bool, 0, len(stmt.groupBy)+len(stmt.items))
	if isDistinctSelect {
		if len(stmt.items) == 0 {
			return nil
		}
		seenDistinct := make(map[string]bool, len(stmt.items))
		for _, item := range stmt.items {
			if item.star {
				return nil
			}
			colE, ok := item.expr.(*sqlColExpr)
			if !ok || colE == nil {
				return nil
			}
			if seenDistinct[colE.name] {
				groupSet[colE.name] = true
				if item.alias != "" {
					groupSet[item.alias] = true
				}
				continue
			}
			esField, ft, okG := resolveAggTermOrMetricFieldR73(colE.name, colTypes, true)
			if !okG {
				return nil
			}
			seenDistinct[colE.name] = true
			srcKey := fmt.Sprintf("g%d", len(groupSpecs))
			groupSet[colE.name] = true
			if item.alias != "" {
				groupSet[item.alias] = true
			}
			groupSpecs = append(groupSpecs, groupedSourceSpecR74{
				source: map[string]any{
					srcKey: map[string]any{
						"terms": map[string]any{
							"field":          esField,
							"missing_bucket": true,
						},
					},
				},
			})
			groupCols = append(groupCols, colE.name)
			groupKeys = append(groupKeys, colE.name)
			groupResolvedKeys = append(groupResolvedKeys, colE.name)
			groupIsDate = append(groupIsDate, ft == "date" || ft == "date_nanos")
		}
		aliasToExpr := make(map[string]bool, len(stmt.items))
		for _, item := range stmt.items {
			if item.alias != "" {
				aliasToExpr[item.alias] = true
			}
		}
		var distinctMetrics []pushdownAggMetricSpecR73
		seenDistinctMetric := make(map[string]bool)
		for _, ord := range stmt.orderBy {
			if c, okC := ord.expr.(*sqlColExpr); okC && aliasToExpr[c.name] {
				continue
			}
			if !sqlExprReferencesOnlyPushedR73(ord.expr, groupSet, mappedFields, colTypes, &distinctMetrics, seenDistinctMetric) {
				return nil
			}
		}
		if len(distinctMetrics) > 0 {
			return nil
		}
		baseQ := combineESQueryANDR72(andClauses, true)
		return &sqlGroupedPushdownPlanR73{
			searchDSL:         buildGroupedCompositeOrMetricDSLR74(baseQ, groupSpecs, nil),
			groupCols:         groupCols,
			groupKeys:         groupKeys,
			groupResolvedKeys: groupResolvedKeys,
			groupIsDate:       groupIsDate,
		}
	}
	for gi, ge := range stmt.groupBy {
		resolvedGE := resolveSQLAliasExprR74(ge, aliasMap)
		srcKey := fmt.Sprintf("g%d", gi)
		if spec, okS := buildSQLGroupSourceEntryR74(srcKey, resolvedGE, colTypes); okS {
			groupSet[ge.sqlExprLabel()] = true
			groupSet[resolvedGE.sqlExprLabel()] = true
			groupSpecs = append(groupSpecs, spec)
			groupCols = append(groupCols, ge.sqlExprLabel())
			groupKeys = append(groupKeys, ge.sqlExprLabel())
			groupResolvedKeys = append(groupResolvedKeys, resolvedGE.sqlExprLabel())
			groupIsDate = append(groupIsDate, spec.isDate)
			continue
		}
		colE, ok := resolvedGE.(*sqlColExpr)
		if !ok || colE == nil {
			return nil
		}
		esField, ft, okG := resolveAggTermOrMetricFieldR73(colE.name, colTypes, true)
		if !okG {
			return nil
		}
		groupSet[ge.sqlExprLabel()] = true
		groupSet[colE.name] = true
		groupSpecs = append(groupSpecs, groupedSourceSpecR74{
			source: map[string]any{
				srcKey: map[string]any{
					"terms": map[string]any{
						"field":          esField,
						"missing_bucket": true,
					},
				},
			},
		})
		groupCols = append(groupCols, colE.name)
		groupKeys = append(groupKeys, ge.sqlExprLabel())
		groupResolvedKeys = append(groupResolvedKeys, resolvedGE.sqlExprLabel())
		groupIsDate = append(groupIsDate, ft == "date" || ft == "date_nanos")
	}

	var metrics []pushdownAggMetricSpecR73
	seenMetric := make(map[string]bool)
	for _, item := range stmt.items {
		if item.star {
			return nil
		}
		if !sqlExprReferencesOnlyPushedR73(item.expr, groupSet, mappedFields, colTypes, &metrics, seenMetric) {
			return nil
		}
	}
	if !sqlExprReferencesOnlyPushedR73(stmt.having, groupSet, mappedFields, colTypes, &metrics, seenMetric) {
		return nil
	}
	aliasToExpr := make(map[string]bool, len(stmt.items))
	for _, item := range stmt.items {
		if item.alias != "" {
			aliasToExpr[item.alias] = true
		}
	}
	for _, ord := range stmt.orderBy {
		if c, okC := ord.expr.(*sqlColExpr); okC && aliasToExpr[c.name] {
			continue
		}
		if !sqlExprReferencesOnlyPushedR73(ord.expr, groupSet, mappedFields, colTypes, &metrics, seenMetric) {
			return nil
		}
	}

	baseQ := combineESQueryANDR72(andClauses, true)
	effLimit := stmt.limit
	if stmt.top > 0 && (effLimit <= 0 || stmt.top < effLimit) {
		effLimit = stmt.top
	}
	if len(stmt.groupBy) == 1 && len(groupSpecs) == 1 && stmt.having == nil && !stmt.distinct &&
		effLimit > 0 && effLimit <= 10000 && stmt.offset == 0 && len(stmt.orderBy) == 1 {
		if g0, okG0 := groupSpecs[0].source["g0"].(map[string]any); okG0 {
			if tSpec, okT := g0["terms"].(map[string]any); okT {
				if ordKey, ordDir, okOrd := resolveSQLTopNGroupOrderR80(stmt.orderBy[0], groupCols[0], groupKeys[0], stmt.items, metrics); okOrd {
					fieldName, _ := tSpec["field"].(string)
					metricSafe := ordKey == "_key" || ordKey == "_count"
					if !metricSafe && strings.HasPrefix(ordKey, "a") {
						if mIdx, errIdx := strconv.Atoi(ordKey[1:]); errIdx == nil && mIdx >= 0 && mIdx < len(metrics) {
							metricSafe = metrics[mIdx].field != "" && sqlExprGuaranteesNonNullOnFieldR80(stmt.where, metrics[mIdx].field)
						}
					}
					if fieldName != "" && metricSafe && sqlExprGuaranteesNonNullOnFieldR80(stmt.where, groupCols[0]) {
						topTermsAgg := map[string]any{
							"terms": map[string]any{
								"field": fieldName,
								"size":  effLimit,
								"order": map[string]any{ordKey: ordDir},
							},
						}
						if metricAggs := buildAggMetricDSLMapR73(metrics); len(metricAggs) > 0 {
							topTermsAgg["aggs"] = metricAggs
						}
						return &sqlGroupedPushdownPlanR73{
							searchDSL: map[string]any{
								"size":             0,
								"track_total_hits": true,
								"query":            baseQ,
								"aggs":             map[string]any{"_grp": topTermsAgg},
							},
							aggMetrics:        metrics,
							groupCols:         groupCols,
							groupKeys:         groupKeys,
							groupResolvedKeys: groupResolvedKeys,
							groupIsDate:       groupIsDate,
						}
					}
				}
			}
		}
	}
	return &sqlGroupedPushdownPlanR73{
		searchDSL:         buildGroupedCompositeOrMetricDSLR74(baseQ, groupSpecs, metrics),
		aggMetrics:        metrics,
		groupCols:         groupCols,
		groupKeys:         groupKeys,
		groupResolvedKeys: groupResolvedKeys,
		groupIsDate:       groupIsDate,
	}
}

type sqlPushedGroupBucketR73 struct {
	rep        map[string]any
	metricVals map[string]any
}

func bindSQLPushedMetricsWithRepR74(e sqlExpr, rep map[string]any, metrics map[string]any) sqlExpr {
	if e == nil {
		return nil
	}
	switch n := e.(type) {
	case *sqlFuncExpr:
		if n != nil {
			lbl := n.sqlExprLabel()
			if val, found := metrics[lbl]; found {
				return &sqlLitExpr{val: val}
			}
			if val, found := rep[lbl]; found {
				return &sqlLitExpr{val: val}
			}
		}
		return n
	case *sqlUnaryExpr:
		return &sqlUnaryExpr{op: n.op, sub: bindSQLPushedMetricsWithRepR74(n.sub, rep, metrics)}
	case *sqlBinaryExpr:
		return &sqlBinaryExpr{op: n.op, left: bindSQLPushedMetricsWithRepR74(n.left, rep, metrics), right: bindSQLPushedMetricsWithRepR74(n.right, rep, metrics)}
	case *sqlIsNullExpr:
		return &sqlIsNullExpr{sub: bindSQLPushedMetricsWithRepR74(n.sub, rep, metrics), negate: n.negate}
	case *sqlInExpr:
		listCopy := make([]sqlExpr, len(n.list))
		for i, item := range n.list {
			listCopy[i] = bindSQLPushedMetricsWithRepR74(item, rep, metrics)
		}
		return &sqlInExpr{left: bindSQLPushedMetricsWithRepR74(n.left, rep, metrics), list: listCopy, negate: n.negate}
	case *sqlBetweenExpr:
		return &sqlBetweenExpr{
			val:    bindSQLPushedMetricsWithRepR74(n.val, rep, metrics),
			low:    bindSQLPushedMetricsWithRepR74(n.low, rep, metrics),
			high:   bindSQLPushedMetricsWithRepR74(n.high, rep, metrics),
			negate: n.negate,
		}
	case *sqlLikeExpr:
		return &sqlLikeExpr{left: bindSQLPushedMetricsWithRepR74(n.left, rep, metrics), pattern: bindSQLPushedMetricsWithRepR74(n.pattern, rep, metrics), negate: n.negate, isRegex: n.isRegex, caseInsensitive: n.caseInsensitive}
	case *sqlCaseExpr:
		whens := make([]sqlCaseWhen, len(n.whens))
		for i, w := range n.whens {
			whens[i] = sqlCaseWhen{
				cond:   bindSQLPushedMetricsWithRepR74(w.cond, rep, metrics),
				result: bindSQLPushedMetricsWithRepR74(w.result, rep, metrics),
			}
		}
		return &sqlCaseExpr{
			subject:  bindSQLPushedMetricsWithRepR74(n.subject, rep, metrics),
			whens:    whens,
			elseExpr: bindSQLPushedMetricsWithRepR74(n.elseExpr, rep, metrics),
		}
	case *sqlCastExpr:
		return &sqlCastExpr{
			expr:       bindSQLPushedMetricsWithRepR74(n.expr, rep, metrics),
			targetType: n.targetType,
		}
	default:
		return e
	}
}

func evalSQLPushedAggExprR73(e sqlExpr, rep map[string]any, metrics map[string]any) any {
	return evalSQLExprOnRow(bindSQLPushedMetricsWithRepR74(e, rep, metrics), rep, nil)
}

func materializeSQLGroupedBucketsR73(plan *sqlGroupedPushdownPlanR73, searchResp map[string]any) []sqlPushedGroupBucketR73 {
	if plan == nil || searchResp == nil {
		return nil
	}
	aggsMap, _ := searchResp["aggregations"].(map[string]any)
	if len(plan.groupCols) == 0 {
		var total int64
		if hitsWrap, _ := searchResp["hits"].(map[string]any); hitsWrap != nil {
			if totMap, _ := hitsWrap["total"].(map[string]any); totMap != nil {
				if tv, ok := normalizeESQLNumber(totMap["value"]).(int64); ok {
					total = tv
				}
			}
		}
		mv := make(map[string]any, len(plan.aggMetrics))
		for i, m := range plan.aggMetrics {
			mv[m.outCol] = extractMetricValueFromESAggsR73(aggsMap, total, i, m)
		}
		return []sqlPushedGroupBucketR73{{rep: map[string]any{}, metricVals: mv}}
	}
	grpObj, _ := aggsMap["_grp"].(map[string]any)
	rawBuckets, _ := grpObj["buckets"].([]any)
	out := make([]sqlPushedGroupBucketR73, 0, len(rawBuckets))
	for _, rb := range rawBuckets {
		bm, _ := rb.(map[string]any)
		if bm == nil {
			continue
		}
		docCount, _ := normalizeESQLNumber(bm["doc_count"]).(int64)
		rep := make(map[string]any, len(plan.groupCols)*2)
		keyMap, _ := bm["key"].(map[string]any)
		if keyMap == nil && len(plan.groupCols) == 1 {
			if rawScalarKey, hasScalar := bm["key"]; hasScalar {
				keyMap = map[string]any{"g0": rawScalarKey}
			}
		}
		for gi, gc := range plan.groupCols {
			rawVal := keyMap[fmt.Sprintf("g%d", gi)]
			var val any
			if gi < len(plan.groupIsDate) && plan.groupIsDate[gi] {
				val = formatPushedDateBucketKeyR74(rawVal)
			} else {
				val = normalizeESQLNumber(rawVal)
			}
			rep[gc] = val
			rep[plan.groupKeys[gi]] = val
			if gi < len(plan.groupResolvedKeys) && plan.groupResolvedKeys[gi] != "" {
				rep[plan.groupResolvedKeys[gi]] = val
			}
		}
		mv := make(map[string]any, len(plan.aggMetrics))
		for i, m := range plan.aggMetrics {
			mv[m.outCol] = extractMetricValueFromESAggsR73(bm, docCount, i, m)
		}
		out = append(out, sqlPushedGroupBucketR73{rep: rep, metricVals: mv})
	}
	return out
}

func splitESQLFromMetadataClauseR73(rest string) (string, []string) {
	upper := strings.ToUpper(rest)
	var metaIdx = -1
	var metaEnd = -1
	for i := 0; i+8 <= len(upper); i++ {
		if upper[i:i+8] != "METADATA" {
			continue
		}
		if i == 0 || !isSQLWhitespaceR67(rest[i-1]) {
			continue
		}
		if i+8 < len(rest) && !isSQLWhitespaceR67(rest[i+8]) {
			continue
		}
		metaIdx = i
		metaEnd = i + 8
		break
	}
	if metaIdx < 0 {
		if sp := strings.Fields(rest); len(sp) > 0 {
			return sp[0], nil
		}
		return strings.TrimSpace(rest), nil
	}
	idxTarget := strings.TrimSpace(rest[:metaIdx])
	if sp := strings.Fields(idxTarget); len(sp) > 0 {
		idxTarget = sp[0]
	}
	var metaCols []string
	for _, mc := range strings.Split(rest[metaEnd:], ",") {
		mc = strings.TrimSpace(mc)
		if mc != "" {
			metaCols = append(metaCols, mc)
		}
	}
	return idxTarget, metaCols
}

func executeESQLShowFunctionsR73() ([]map[string]any, []string, map[string]string) {
	colOrder := []string{"name", "synopsis"}
	colTypes := map[string]string{"name": "keyword", "synopsis": "keyword"}
	fnList := [][2]string{
		{"AVG", "AVG(field)"},
		{"COUNT", "COUNT(field)"},
		{"COUNT_DISTINCT", "COUNT_DISTINCT(field)"},
		{"DATE_FORMAT", "DATE_FORMAT(format, date)"},
		{"DATE_PARSE", "DATE_PARSE(format, str)"},
		{"DATE_TRUNC", "DATE_TRUNC(interval, date)"},
		{"KQL", "KQL(query)"},
		{"LENGTH", "LENGTH(str)"},
		{"LOWER", "LOWER(str)"},
		{"MATCH", "MATCH(field, query)"},
		{"MAX", "MAX(field)"},
		{"MEDIAN", "MEDIAN(field)"},
		{"MIN", "MIN(field)"},
		{"NOW", "NOW()"},
		{"PERCENTILE", "PERCENTILE(field, percentile)"},
		{"QSTR", "QSTR(query)"},
		{"ROUND", "ROUND(num, decimals)"},
		{"STD_DEV", "STD_DEV(field)"},
		{"SUBSTRING", "SUBSTRING(str, start, len)"},
		{"SUM", "SUM(field)"},
		{"TO_DOUBLE", "TO_DOUBLE(val)"},
		{"TO_INTEGER", "TO_INTEGER(val)"},
		{"TO_LONG", "TO_LONG(val)"},
		{"TO_STRING", "TO_STRING(val)"},
		{"TRIM", "TRIM(str)"},
		{"UPPER", "UPPER(str)"},
		{"VARIANCE", "VARIANCE(field)"},
	}
	rows := make([]map[string]any, 0, len(fnList))
	for _, fn := range fnList {
		rows = append(rows, map[string]any{"name": fn[0], "synopsis": fn[1]})
	}
	return rows, colOrder, colTypes
}

func executeESQLDescribeR73(s *Server, r *http.Request, idxTarget string) ([]map[string]any, []string, map[string]string) {
	summary := inspectESQLFromTargetSchemasForReqR73(s, r.Context(), r, unquoteESQLIdent(idxTarget))
	colOrder := []string{"column", "type", "mapping"}
	colTypes := map[string]string{
		"column":  "keyword",
		"type":    "keyword",
		"mapping": "keyword",
	}
	seen := make(map[string]bool)
	var cols []string
	for _, c := range summary.cols {
		if !seen[c] && summary.allowsFieldR73(c) {
			seen[c] = true
			cols = append(cols, c)
		}
	}
	for c := range summary.colTypes {
		if !seen[c] && summary.allowsFieldR73(c) {
			seen[c] = true
			cols = append(cols, c)
		}
	}
	sort.Strings(cols)
	rows := make([]map[string]any, 0, len(cols))
	for _, c := range cols {
		esqlT := summary.colTypes[c]
		if esqlT == "" {
			esqlT = "keyword"
		}
		rows = append(rows, map[string]any{
			"column":  c,
			"type":    esqlT,
			"mapping": esqlT,
		})
	}
	return rows, colOrder, colTypes
}

// executeCompositeSearchPagesR73 executes a size:0 aggregation search via handleSearch,
// automatically paginating _grp composite buckets via after_key when present.
func executeCompositeSearchPagesR73(s *Server, baseReq *http.Request, indexName string, baseDSL map[string]any) (map[string]any, int, http.Header, []byte) {
	runOnce := func(dsl map[string]any) (map[string]any, int, http.Header, []byte) {
		bodyBytes, _ := json.Marshal(dsl)
		subReq := baseReq.Clone(baseReq.Context())
		subReq.Method = http.MethodPost
		subReq.URL.RawQuery = "search_pipeline=_none"
		subReq.SetPathValue("index", indexName)
		subReq.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		subReq.ContentLength = int64(len(bodyBytes))
		rec := &asyncCaptureResponseWriter{}
		s.handleSearch(rec, subReq)
		if rec.code >= 400 {
			return nil, rec.code, rec.Header(), rec.body.Bytes()
		}
		var resp map[string]any
		dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
		dec.UseNumber()
		_ = dec.Decode(&resp)
		return resp, rec.code, rec.Header(), rec.body.Bytes()
	}

	firstResp, code, hdr, raw := runOnce(baseDSL)
	if code >= 400 || firstResp == nil {
		return firstResp, code, hdr, raw
	}
	aggsMap, _ := firstResp["aggregations"].(map[string]any)
	grpMap, _ := aggsMap["_grp"].(map[string]any)
	afterKey, _ := grpMap["after_key"].(map[string]any)
	if len(afterKey) == 0 {
		return firstResp, code, hdr, raw
	}
	allBuckets, _ := grpMap["buckets"].([]any)
	if len(allBuckets) > maxCompositeBucketsR74 {
		allBuckets = allBuckets[:maxCompositeBucketsR74]
		grpMap["buckets"] = allBuckets
		delete(grpMap, "after_key")
		return firstResp, code, hdr, raw
	}
	seenAfterKeys := make(map[string]bool)
	if akBytes, err := json.Marshal(afterKey); err == nil {
		seenAfterKeys[string(akBytes)] = true
	}
	curDSL := deepCloneDocMap(baseDSL)
	for page := 0; page < 100 && len(afterKey) > 0 && len(allBuckets) < maxCompositeBucketsR74; page++ {
		if baseReq != nil && baseReq.Context().Err() != nil {
			break
		}
		if aMap, okA := curDSL["aggs"].(map[string]any); okA {
			if gMap, okG := aMap["_grp"].(map[string]any); okG {
				if cMap, okC := gMap["composite"].(map[string]any); okC {
					cMap["after"] = afterKey
				}
			}
		}
		nextResp, nextCode, nextHdr, nextRaw := runOnce(curDSL)
		if nextCode >= 400 || nextResp == nil {
			return nextResp, nextCode, nextHdr, nextRaw
		}
		nAggs, _ := nextResp["aggregations"].(map[string]any)
		nGrp, _ := nAggs["_grp"].(map[string]any)
		nBuckets, _ := nGrp["buckets"].([]any)
		if len(nBuckets) == 0 {
			break
		}
		remaining := maxCompositeBucketsR74 - len(allBuckets)
		if len(nBuckets) > remaining {
			nBuckets = nBuckets[:remaining]
		}
		allBuckets = append(allBuckets, nBuckets...)
		if len(allBuckets) >= maxCompositeBucketsR74 {
			break
		}
		nextAfter, _ := nGrp["after_key"].(map[string]any)
		if len(nextAfter) == 0 {
			break
		}
		if akBytes, err := json.Marshal(nextAfter); err == nil {
			akStr := string(akBytes)
			if seenAfterKeys[akStr] {
				break
			}
			seenAfterKeys[akStr] = true
		}
		afterKey = nextAfter
	}
	grpMap["buckets"] = allBuckets
	delete(grpMap, "after_key")
	return firstResp, code, hdr, raw
}
