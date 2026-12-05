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
	"fmt"
	"regexp"
	"strconv"
	"strings"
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

func convertESQLLikeToLuceneWildcardR72(pat string) string {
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
		case '*', '%':
			b.WriteByte('*')
		case '?', '_':
			b.WriteByte('?')
		default:
			b.WriteByte(ch)
		}
	}
	if escaped {
		b.WriteString(`\\`)
	}
	return b.String()
}

func convertSQLLikeToLuceneWildcardR72(pat string) string {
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
		case '*', '?':
			b.WriteByte('\\')
			b.WriteByte(ch)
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
	reKQLCmpR72  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_.]*)\s*(>=|<=|>|<)\s*("[^"]*"|'[^']*'|[0-9]+(?:\.[0-9]+)?|[A-Za-z0-9_.:\-]+)`)
	reKQLBoolR72 = regexp.MustCompile(`\b(and|or|not)\b`)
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
			if len(sub) != 4 {
				return m
			}
			f, op, v := sub[1], sub[2], sub[3]
			switch op {
			case ">=":
				return fmt.Sprintf("%s:[%s TO *]", f, v)
			case ">":
				return fmt.Sprintf("%s:{%s TO *}", f, v)
			case "<=":
				return fmt.Sprintf("%s:[* TO %s]", f, v)
			case "<":
				return fmt.Sprintf("%s:{* TO %s}", f, v)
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
	t := p.peek()
	if t.kind == esqlTokIdent && strings.EqualFold(t.str, word) {
		p.pos++
		return true
	}
	return false
}

func (p *esqlPushdownParserR72) columnPushable(col string) bool {
	if col == "" || strings.HasPrefix(col, "@") || col == "_score" || col == "_ignored" || col == "_source" {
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
		return map[string]any{
			"bool": map[string]any{
				"must_not": []any{sub},
			},
		}, true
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
				return buildLikeDSLPredicateWithConverterR72(col, patStr, true, p.summary.colTypes, convertESQLLikeToLuceneWildcardR72)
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
			return buildLikeDSLPredicateWithConverterR72(col, patStr, false, p.summary.colTypes, convertESQLLikeToLuceneWildcardR72)
		}
		t := p.peek()
		if t.kind == esqlTokOp && (t.str == "==" || t.str == "=" || t.str == "!=" || t.str == "<" || t.str == "<=" || t.str == ">" || t.str == ">=") {
			p.next()
			rv, okR := p.parseScalarLiteral()
			if !okR {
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

func buildLikeDSLPredicateR72(col, pat string, negate bool, colTypes map[string]string) (any, bool) {
	return buildLikeDSLPredicateWithConverterR72(col, pat, negate, colTypes, convertSQLLikeToLuceneWildcardR72)
}

func buildLikeDSLPredicateWithConverterR72(col, pat string, negate bool, colTypes map[string]string, conv func(string) string) (any, bool) {
	targetCol, ok := resolvePushdownStringFieldR72(col, colTypes)
	if !ok {
		return nil, false
	}
	wc := conv(pat)
	wcQ := map[string]any{"wildcard": map[string]any{targetCol: map[string]any{"value": wc}}}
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
			if seenLimit {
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
				allPriorPushed = false
				break
			}
			andClauses = append(andClauses, dsl)
			plan.pushedWhereStages[i] = true

		case esqlStageHasKeyword(upper, "SORT") && len(st) > 4:
			if seenLimit {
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
		if strings.HasPrefix(col, "@") || summary.ambiguousError[col] != "" {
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
				if i+1 < len(toks) {
					i++
					hasNulls = true
					nullsFirst = strings.EqualFold(toks[i], "FIRST")
				}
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
	if expr == nil {
		return nil, true
	}
	switch e := expr.(type) {
	case *sqlBinaryExpr:
		opUpper := strings.ToUpper(strings.TrimSpace(e.op))
		switch opUpper {
		case "AND":
			lClauses, lFull := translateSQLExprToESDSLR72(e.left, mappedFields)
			rClauses, rFull := translateSQLExprToESDSLR72(e.right, mappedFields)
			combined := make([]any, 0, len(lClauses)+len(rClauses))
			combined = append(combined, lClauses...)
			combined = append(combined, rClauses...)
			return combined, lFull && rFull
		case "OR":
			lClauses, lFull := translateSQLExprToESDSLR72(e.left, mappedFields)
			rClauses, rFull := translateSQLExprToESDSLR72(e.right, mappedFields)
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
			subClauses, subFull := translateSQLExprToESDSLR72(e.sub, mappedFields)
			if !subFull || len(subClauses) == 0 {
				return nil, false
			}
			return []any{map[string]any{
				"bool": map[string]any{
					"must_not": []any{combineESQueryANDR72(subClauses, false)},
				},
			}}, true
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
				if ok {
					rng := map[string]any{"range": map[string]any{targetCol: map[string]any{"gte": lo.val, "lte": hi.val}}}
					if !e.negate {
						return []any{rng}, true
					}
					return []any{map[string]any{
						"bool": map[string]any{
							"filter":   []any{map[string]any{"exists": map[string]any{"field": c.name}}},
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
					if q, ok := buildLikeDSLPredicateR72(c.name, patStr, e.negate, mappedFields); ok {
						return []any{q}, true
					}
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
		canPushLimit := len(stmt.orderBy) == 0
		if len(stmt.orderBy) > 0 {
			var sortSpec []any
			allSortOK := true
			for _, ord := range stmt.orderBy {
				c, okC := ord.expr.(*sqlColExpr)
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
			if effLimit >= 0 && effLimit < 10000 {
				searchDSL["size"] = effLimit
			}
		}
	}
	return searchDSL
}
