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

package analysis

import (
	"fmt"
	"strings"
	"unicode"
)

// applyFirstLineWithLettersCharFilter implements Elasticsearch's `first_line_with_letters`
// char_filter: it retains only the first line containing at least one Unicode letter,
// adjusting end-of-stream offsets when trailing lines are discarded.
func applyFirstLineWithLettersCharFilter(in charStream) (charStream, error) {
	if len(in.runes) > MaxCharFilterOutputRunes {
		return charStream{}, newIllegalArgError(fmt.Sprintf("char_filter output exceeds maximum allowed length [%d]", MaxCharFilterOutputRunes))
	}
	b := newCharStreamBuilder(in)
	n := len(in.runes)
	for i := 0; i < n; {
		lineStart := i
		hasLetter := false
		for i < n && in.runes[i] != '\n' && in.runes[i] != '\r' {
			if unicode.IsLetter(in.runes[i]) {
				hasLetter = true
			}
			i++
		}
		lineEnd := i
		if hasLetter {
			b.appendRangeUnchanged(in, lineStart, lineEnd)
			if lineEnd < n && len(b.ends) > 0 {
				b.ends[len(b.ends)-1] = in.origEnd
			}
			return b.build()
		}
		// Advance past line terminator (\r\n, \r, or \n).
		if i < n && in.runes[i] == '\r' {
			i++
			if i < n && in.runes[i] == '\n' {
				i++
			}
		} else if i < n && in.runes[i] == '\n' {
			i++
		}
	}
	return b.build()
}

// tokenizeML implements Elasticsearch's `ml_classic` (standard=false) and `ml_standard` (standard=true)
// categorization tokenizers. Non-emitted numeric/timestamp/hex/path-separator tokens still advance
// token positions, matching Lucene/Elasticsearch TokenFilter position increments.
func tokenizeML(cs charStream, startPos int, standard bool, budget *tokenStreamBudget) ([]Token, error) {
	var out []Token
	pos := startPos
	runes := cs.runes
	n := len(runes)

	emit := func(fromIdx, toIdx int, tokType string) error {
		if toIdx <= fromIdx {
			return nil
		}
		term := string(runes[fromIdx:toIdx])
		if shouldSkipMLToken(runes[fromIdx:toIdx]) {
			pos++
			return nil
		}
		if len(term) > MaxTokenTermBytes {
			return newIllegalArgError(fmt.Sprintf("token term length exceeds maximum allowed [%d] bytes", MaxTokenTermBytes))
		}
		if err := budget.canAddOne(); err != nil {
			return err
		}
		if err := budget.add(len(term)); err != nil {
			return err
		}
		sOff, eOff := cs.sliceOffsets(fromIdx, toIdx)
		out = append(out, Token{
			Term:           term,
			StartOffset:    sOff,
			EndOffset:      eOff,
			Type:           tokType,
			Position:       pos,
			PositionLength: 1,
			TermFrequency:  1,
		})
		pos++
		return nil
	}

	for i := 0; i < n; {
		r := runes[i]
		if standard {
			// URL: scheme://...
			if isASCIILetter(r) {
				if urlEnd, ok := matchMLURL(runes, i); ok {
					if err := emit(i, urlEnd, "<URL>"); err != nil {
						return nil, err
					}
					i = urlEnd
					continue
				}
			}
			// Windows path: C:\foo\bar
			if isASCIILetter(r) && i+2 < n && runes[i+1] == ':' && runes[i+2] == '\\' {
				pEnd := scanMLPathEnd(runes, i+3)
				if err := emit(i, pEnd, "<PATH>"); err != nil {
					return nil, err
				}
				i = pEnd
				continue
			}
			// Unix path or standalone '/': /var/log or /
			if r == '/' {
				pEnd := scanMLPathEnd(runes, i+1)
				if err := emit(i, pEnd, "<PATH>"); err != nil {
					return nil, err
				}
				i = pEnd
				continue
			}
		}

		if !isMLWordChar(r) {
			i++
			continue
		}

		start := i
		i++
		for i < n {
			cr := runes[i]
			if isMLWordChar(cr) || isCombiningMark(cr) {
				i++
				continue
			}
			if (cr == '.' || cr == '-' || cr == '_') && i+1 < n && isMLWordChar(runes[i+1]) {
				i++
				continue
			}
			if standard && cr == '@' && i+1 < n && isMLWordChar(runes[i+1]) {
				i++
				continue
			}
			break
		}
		if err := emit(start, i, "<ALPHANUM>"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func isMLWordChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func matchMLURL(runes []rune, start int) (int, bool) {
	rest := string(runes[start:min(len(runes), start+12)])
	lower := strings.ToLower(rest)
	var schemeLen int
	switch {
	case strings.HasPrefix(lower, "http://"):
		schemeLen = 7
	case strings.HasPrefix(lower, "https://"):
		schemeLen = 8
	case strings.HasPrefix(lower, "ftp://"):
		schemeLen = 6
	case strings.HasPrefix(lower, "file://"):
		schemeLen = 7
	default:
		return start, false
	}
	end := start + schemeLen
	for end < len(runes) && isMLURLChar(runes[end]) {
		end++
	}
	if end == start+schemeLen {
		return start, false
	}
	return end, true
}

func isMLURLChar(r rune) bool {
	if unicode.IsSpace(r) {
		return false
	}
	switch r {
	case '[', ']', '(', ')', '<', '>', '"', '\'', ',', ';':
		return false
	default:
		return true
	}
}

func scanMLPathEnd(runes []rune, start int) int {
	i := start
	for i < len(runes) {
		r := runes[i]
		if isMLWordChar(r) || r == '/' || r == '\\' || r == '.' || r == '-' || r == '_' {
			i++
			continue
		}
		break
	}
	return i
}

func shouldSkipMLToken(tok []rune) bool {
	hasLetter := false
	hasDigit := false
	maxConsecLetters := 0
	curConsecLetters := 0
	isHex := true
	for i, r := range tok {
		if unicode.IsLetter(r) {
			hasLetter = true
			curConsecLetters++
			if curConsecLetters > maxConsecLetters {
				maxConsecLetters = curConsecLetters
			}
			if (r < 'a' || r > 'f') && (r < 'A' || r > 'F') && (i != 1 || (r != 'x' && r != 'X') || tok[0] != '0') {
				isHex = false
			}
		} else {
			curConsecLetters = 0
			if unicode.IsDigit(r) {
				hasDigit = true
			} else if r != '-' && r != '_' && r != '.' {
				isHex = false
			}
		}
	}
	if !hasLetter {
		return true
	}
	// Hex literals (e.g. 0xdeadbeef or 8+ hex chars with digits)
	if len(tok) >= 3 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X') && isHex {
		return true
	}
	if isHex && hasDigit && len(tok) >= 4 {
		return true
	}
	// Timestamp / numeric-prefixed token with isolated single letter (e.g. 2017-12-13T10)
	if unicode.IsDigit(tok[0]) && hasDigit && maxConsecLetters < 2 {
		return true
	}
	return false
}
