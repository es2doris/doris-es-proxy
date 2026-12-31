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
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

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
			return nil, true
		}
		return strings.ReplaceAll(src, pat, repl), true

	case "SUBSTRING":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		if len(args) >= 3 && args[2] == nil {
			return nil, true
		}
		runes := []rune(fmt.Sprintf("%v", args[0]))
		start, okS := toInt64(args[1])
		if !okS {
			return nil, true
		}
		var idx int
		if start > 0 {
			if start-1 >= int64(len(runes)) {
				return "", true
			}
			idx = int(start - 1)
		} else if start == 0 {
			idx = 0
		} else {
			if start < -int64(len(runes)) {
				return "", true
			}
			if start == -int64(len(runes)) {
				idx = 0
			} else {
				idx = len(runes) + int(start)
			}
		}
		if idx >= len(runes) {
			return "", true
		}
		if len(args) >= 3 {
			ln, okL := toInt64(args[2])
			if !okL || ln < 0 {
				return nil, true
			}
			rem := len(runes) - idx
			if ln > int64(rem) {
				ln = int64(rem)
			}
			end := idx + int(ln)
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
		if len(args) >= 3 && args[2] == nil {
			return nil, true
		}
		hay := []rune(fmt.Sprintf("%v", args[0]))
		needle := []rune(fmt.Sprintf("%v", args[1]))
		startPos := 1
		if len(args) >= 3 {
			sp, okP := toInt64(args[2])
			if !okP {
				return nil, true
			}
			if sp > int64(len(hay)+1) {
				return int64(0), true
			}
			startPos = int(sp)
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
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, true
			}
			fl := math.Floor(fv)
			if fl < float64(math.MinInt64) || fl >= float64(math.MaxInt64) {
				return fl, true
			}
			return int64(fl), true
		}
		return nil, true

	case "CEIL", "CEILING":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		if fv, ok := toESQLNumber(args[0]); ok {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, true
			}
			cl := math.Ceil(fv)
			if cl < float64(math.MinInt64) || cl >= float64(math.MaxInt64) {
				return cl, true
			}
			return int64(cl), true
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
			res := math.Sqrt(fv)
			if math.IsNaN(res) || math.IsInf(res, 0) {
				return nil, true
			}
			return res, true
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
		res := math.Mod(lf, rf)
		if math.IsNaN(res) || math.IsInf(res, 0) {
			return nil, true
		}
		return res, true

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
		switch nv := args[0].(type) {
		case uint64:
			if nv <= math.MaxInt64 {
				return int64(nv), true
			}
			return nv, true
		case json.Number:
			s := strings.TrimSpace(nv.String())
			if strings.HasPrefix(s, "-") {
				return nil, true
			}
			if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
				if uv <= math.MaxInt64 {
					return int64(uv), true
				}
				return uv, true
			}
			return nil, true
		}
		if iv, ok := toInt64(args[0]); ok {
			if iv < 0 {
				return nil, true
			}
			return iv, true
		}
		if uv, err := strconv.ParseUint(strings.TrimSpace(fmt.Sprintf("%v", args[0])), 10, 64); err == nil {
			if uv <= math.MaxInt64 {
				return int64(uv), true
			}
			return uv, true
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
		lo, hi := nums[mid-1], nums[mid]
		return lo + (hi-lo)/2.0, true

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
			lo, hi := nums[mid-1], nums[mid]
			med = lo + (hi-lo)/2.0
		}
		devs := make([]float64, len(nums))
		for i, x := range nums {
			devs[i] = math.Abs(x - med)
		}
		sort.Float64s(devs)
		if len(devs)%2 == 1 {
			return devs[mid], true
		}
		lo, hi := devs[mid-1], devs[mid]
		return lo + (hi-lo)/2.0, true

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
				if allInt {
					if next, okAdd := checkedAddInt64R94(sumI, iv); okAdd {
						sumI = next
					} else {
						allInt = false
					}
				}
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
		if math.IsNaN(sumF) || math.IsInf(sumF, 0) {
			return nil, true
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
		avg := sumF / float64(cnt)
		if math.IsNaN(avg) || math.IsInf(avg, 0) {
			return nil, true
		}
		return avg, true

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
			k := canonicalGroupKeyR84(el)
			if !seen[k] {
				seen[k] = true
				out = append(out, el)
			}
		}
		if len(out) == 0 {
			return nil, true
		}
		if len(out) == 1 {
			return out[0], true
		}
		return out, true

	case "MV_SORT":
		if len(args) == 0 || args[0] == nil {
			return nil, true
		}
		desc := false
		if len(args) >= 2 {
			if args[1] == nil {
				return nil, true
			}
			desc = strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", args[1])), "DESC")
		}
		rawVals := toESQLMultiValueSlice(args[0])
		vals := make([]any, 0, len(rawVals))
		for _, el := range rawVals {
			if el != nil {
				vals = append(vals, el)
			}
		}
		if len(vals) == 0 {
			return nil, true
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
		if len(args) >= 3 && args[2] == nil {
			return nil, true
		}
		vals := toESQLMultiValueSlice(args[0])
		n := len(vals)
		if n == 0 {
			return nil, true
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
		if start > n {
			start = n
		}
		end := n
		if len(args) >= 3 {
			eIdx, okE := toInt64(args[2])
			if !okE {
				return nil, true
			}
			end = int(eIdx)
			if end < 0 {
				end = n + end
			}
		}
		if end > n {
			end = n
		}
		if start >= end || start >= n {
			return nil, true
		}
		out := append([]any(nil), vals[start:end]...)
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
		case "quarter", "quarters", "quarter_of_year":
			return int64((int(t.Month())-1)/3 + 1), true
		case "month", "months", "month_of_year":
			return int64(t.Month()), true
		case "week", "weeks", "week_of_weekyear":
			_, wk := t.ISOWeek()
			return int64(wk), true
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
		case "micro", "micros", "microsecond", "microseconds":
			return int64(t.Nanosecond() / 1_000), true
		case "nano", "nanos", "nanosecond", "nanoseconds":
			return int64(t.Nanosecond()), true
		}
		return nil, true

	case "DATE_TRUNC":
		if len(args) < 2 || args[0] == nil || args[1] == nil {
			return nil, true
		}
		rawUnit := normalizeBucketDateUnitR74(fmt.Sprintf("%v", args[0]))
		unitStr := strings.ToLower(strings.TrimSpace(rawUnit))
		t, ok := parseESQLDateTime(args[1])
		if !ok {
			return nil, true
		}
		t = t.UTC()
		floorDivInt64 := func(a, b int64) int64 {
			q := a / b
			if (a^b) < 0 && a%b != 0 {
				q--
			}
			return q
		}
		parseLeadingPosInt := func(s string) (int, string) {
			i := 0
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
			if i == 0 {
				return 1, strings.TrimSpace(s)
			}
			n, err := strconv.Atoi(s[:i])
			if err != nil || n <= 0 {
				return 0, strings.TrimSpace(s[i:])
			}
			return n, strings.TrimSpace(s[i:])
		}
		nMult, baseUnit := parseLeadingPosInt(unitStr)
		if nMult <= 0 {
			return nil, true
		}
		if baseUnit == "" {
			baseUnit = unitStr
		}
		var tr time.Time
		switch {
		case baseUnit == "quarter" || baseUnit == "quarters" || baseUnit == "q":
			totalQ := int64(t.Year()-1970)*4 + int64((int(t.Month())-1)/3)
			if nMult > 1 {
				totalQ = floorDivInt64(totalQ, int64(nMult)) * int64(nMult)
			}
			y := int(floorDivInt64(totalQ, 4)) + 1970
			qInYear := int(totalQ - int64(y-1970)*4)
			tr = time.Date(y, time.Month(qInYear*3+1), 1, 0, 0, 0, 0, time.UTC)
		case strings.Contains(baseUnit, "year") || baseUnit == "y":
			y := t.Year()
			if nMult > 1 {
				y = int(floorDivInt64(int64(y-1970), int64(nMult))*int64(nMult)) + 1970
			}
			tr = time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
		case strings.Contains(baseUnit, "month") || rawUnit == "1M" || rawUnit == "M" || (strings.HasSuffix(rawUnit, "M") && !strings.Contains(unitStr, "ms")):
			if nMult > 1 {
				totalM := int64(t.Year()-1970)*12 + int64(t.Month()-1)
				tm := floorDivInt64(totalM, int64(nMult)) * int64(nMult)
				y := int(floorDivInt64(tm, 12)) + 1970
				mo := int(tm - int64(y-1970)*12 + 1)
				tr = time.Date(y, time.Month(mo), 1, 0, 0, 0, 0, time.UTC)
			} else {
				tr = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
			}
		case strings.Contains(baseUnit, "week") || baseUnit == "w":
			wd := int(t.Weekday())
			if wd == 0 {
				wd = 7
			}
			monday := t.AddDate(0, 0, -(wd - 1))
			if nMult > 1 {
				if int64(nMult) > 1_000_000_000 {
					return nil, true
				}
				epochMon := time.Date(1969, 12, 29, 0, 0, 0, 0, time.UTC)
				mondayUTC := time.Date(monday.Year(), monday.Month(), monday.Day(), 0, 0, 0, 0, time.UTC)
				days := floorDivInt64(mondayUTC.Unix()-epochMon.Unix(), 86400)
				wks := floorDivInt64(days, 7)
				tr = epochMon.AddDate(0, 0, int(floorDivInt64(wks, int64(nMult))*int64(nMult)*7))
			} else {
				tr = time.Date(monday.Year(), monday.Month(), monday.Day(), 0, 0, 0, 0, time.UTC)
			}
		case strings.Contains(baseUnit, "day") || baseUnit == "d":
			if nMult > 1 {
				if int64(nMult) > math.MaxInt64/86_400_000 {
					return nil, true
				}
				durMS := int64(nMult) * 86_400_000
				tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
			} else {
				tr = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
			}
		case strings.Contains(baseUnit, "hour") || baseUnit == "h":
			if nMult > 1 {
				if int64(nMult) > math.MaxInt64/3_600_000 {
					return nil, true
				}
				durMS := int64(nMult) * 3_600_000
				tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
			} else {
				tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, time.UTC)
			}
		case strings.Contains(baseUnit, "minute") || baseUnit == "m":
			if nMult > 1 {
				if int64(nMult) > math.MaxInt64/60_000 {
					return nil, true
				}
				durMS := int64(nMult) * 60_000
				tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
			} else {
				tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
			}
		case baseUnit == "millisecond" || baseUnit == "milliseconds" || baseUnit == "ms":
			durMS := int64(nMult)
			if durMS <= 0 {
				durMS = 1
			}
			tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
		case baseUnit == "second" || baseUnit == "seconds" || baseUnit == "sec" || baseUnit == "secs" || baseUnit == "s":
			if nMult > 1 {
				if int64(nMult) > math.MaxInt64/1_000 {
					return nil, true
				}
				durMS := int64(nMult) * 1_000
				tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
			} else {
				tr = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC)
			}
		default:
			if durMS, valid := parsePositiveESDurationMillis(unitStr); valid && durMS > 0 {
				tr = time.UnixMilli(floorDivInt64(t.UnixMilli(), durMS) * durMS).UTC()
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
		if len(args) == 1 {
			if args[0] == nil {
				return nil, true
			}
			if t, ok := parseESQLDateTime(args[0]); ok {
				return t.UTC().Format("2006-01-02T15:04:05.000Z"), true
			}
			return nil, true
		}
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
		sUTC := tStart.UTC()
		eUTC := tEnd.UTC()
		ds := eUTC.Unix() - sUTC.Unix()
		dn := int64(eUTC.Nanosecond()) - int64(sUTC.Nanosecond())
		if ds > 0 && dn < 0 {
			ds--
			dn += 1_000_000_000
		} else if ds < 0 && dn > 0 {
			ds++
			dn -= 1_000_000_000
		}
		elapsedMonths := func() int64 {
			m := int64((eUTC.Year()-sUTC.Year())*12 + int(eUTC.Month()-sUTC.Month()))
			sTOD := int64(sUTC.Hour())*3600e9 + int64(sUTC.Minute())*60e9 + int64(sUTC.Second())*1e9 + int64(sUTC.Nanosecond())
			eTOD := int64(eUTC.Hour())*3600e9 + int64(eUTC.Minute())*60e9 + int64(eUTC.Second())*1e9 + int64(eUTC.Nanosecond())
			if m > 0 && (eUTC.Day() < sUTC.Day() || (eUTC.Day() == sUTC.Day() && eTOD < sTOD)) {
				m--
			} else if m < 0 && (eUTC.Day() > sUTC.Day() || (eUTC.Day() == sUTC.Day() && eTOD > sTOD)) {
				m++
			}
			return m
		}
		switch {
		case rawUnit == "M" || unit == "month" || unit == "months" || unit == "mm":
			return elapsedMonths(), true
		case unit == "quarter" || unit == "quarters" || unit == "q" || unit == "qq":
			return elapsedMonths() / 3, true
		case unit == "year" || unit == "years" || unit == "y" || unit == "yy" || unit == "yyyy":
			return elapsedMonths() / 12, true
		case unit == "week" || unit == "weeks" || unit == "w":
			return ds / (7 * 86400), true
		case unit == "day" || unit == "days" || unit == "d" || unit == "dd":
			return ds / 86400, true
		case unit == "hour" || unit == "hours" || unit == "h" || unit == "hh":
			return ds / 3600, true
		case unit == "minute" || unit == "minutes" || unit == "mi" || rawUnit == "m":
			return ds / 60, true
		case unit == "second" || unit == "seconds" || unit == "s" || unit == "ss":
			return ds, true
		case unit == "millisecond" || unit == "milliseconds" || unit == "ms":
			b := new(big.Int).Mul(big.NewInt(ds), big.NewInt(1000))
			b.Add(b, big.NewInt(dn/1_000_000))
			if !b.IsInt64() {
				return nil, true
			}
			return b.Int64(), true
		case unit == "microsecond" || unit == "microseconds" || unit == "mcs":
			b := new(big.Int).Mul(big.NewInt(ds), big.NewInt(1_000_000))
			b.Add(b, big.NewInt(dn/1_000))
			if !b.IsInt64() {
				return nil, true
			}
			return b.Int64(), true
		case unit == "nanosecond" || unit == "nanoseconds" || unit == "ns":
			b := new(big.Int).Mul(big.NewInt(ds), big.NewInt(1_000_000_000))
			b.Add(b, big.NewInt(dn))
			if !b.IsInt64() {
				return nil, true
			}
			return b.Int64(), true
		}
		return nil, true

	case "ISNULL":
		if len(args) == 0 || args[0] == nil {
			return true, true
		}
		if mv, okMV := esqlToSliceAnyR85(args[0]); okMV && len(mv) == 0 {
			return true, true
		}
		return false, true

	case "ISNOTNULL":
		if len(args) == 0 || args[0] == nil {
			return false, true
		}
		if mv, okMV := esqlToSliceAnyR85(args[0]); okMV && len(mv) == 0 {
			return false, true
		}
		return true, true

	case "CIDR_MATCH":
		if len(args) < 2 || args[0] == nil {
			return nil, true
		}
		ipVals := toESQLMultiValueSlice(args[0])
		if len(ipVals) == 0 {
			return nil, true
		}
		var cidrs []*net.IPNet
		hasNonNilCIDRArg := false
		for _, cidrArg := range args[1:] {
			if cidrArg == nil {
				continue
			}
			hasNonNilCIDRArg = true
			for _, cEl := range toESQLMultiValueSlice(cidrArg) {
				if cEl == nil {
					continue
				}
				if _, ipNet, cErr := net.ParseCIDR(strings.TrimSpace(fmt.Sprintf("%v", cEl))); cErr == nil && ipNet != nil {
					cidrs = append(cidrs, ipNet)
				}
			}
		}
		if !hasNonNilCIDRArg {
			return nil, true
		}
		if len(cidrs) == 0 {
			return false, true
		}
		for _, ipEl := range ipVals {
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
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return time.UnixMilli(iv).UTC(), true
		}
		if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return time.UnixMilli(int64(fv)).UTC(), true
		}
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
		// Extract static pattern output column names upfront so 0-match rows still expose expected columns.
		patternKeys := extractDissectOutputKeysR75(pattern)
		var newCols []string
		seenNew := make(map[string]bool)
		for _, k := range patternKeys {
			if !seenNew[k] {
				seenNew[k] = true
				newCols = append(newCols, k)
			}
			if colTypes[k] == "" {
				colTypes[k] = "keyword"
			}
		}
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

		var enrichAuthTargets []string
		var enrichAllTargets []string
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
			enrichAllTargets = enrichTargets
			var rbacSt int
			var rbacET, rbacER string
			enrichAuthTargets, rbacSt, rbacET, rbacER = s.filterAuthorizedTargetsStatusR68(r, enrichJoined, enrichTargets, []string{"read"})
			if rbacSt != 0 {
				writeESError(w, rbacSt, rbacET, rbacER)
				return nil, nil, nil, true, false
			}
		}
		enrichSummary := inspectESQLFromTargetSchemasForReqR73(s, r.Context(), r, strings.Join(srcIndices, ","))
		isIPPolicyField := enrichSummary.colTypes[policyMatchField] == "ip"
		if !isIPPolicyField {
			s.mu.RLock()
			for _, sIdx := range srcIndices {
				resolvedName := sIdx
				if _, okIdx := s.indices[resolvedName]; !okIdx {
					if targets, okA := s.aliases[sIdx]; okA && len(targets) > 0 {
						resolvedName = targets[0]
					}
				}
				if sch := s.indices[resolvedName]; sch != nil {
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
		// Also check cached _docs on policy if `_execute` captured them (skip cache when caller has active DLS)
		resolvedEnrichSrcs := make([]string, 0, len(srcIndices))
		for _, si := range srcIndices {
			if strings.ContainsAny(si, "*?") || si == "_all" {
				resolvedEnrichSrcs = append(resolvedEnrichSrcs, s.resolveTargetIndices(si)...)
			} else {
				resolvedEnrichSrcs = append(resolvedEnrichSrcs, s.resolveIndexName(si))
			}
		}
		authTargetSet := make(map[string]struct{}, len(enrichAuthTargets))
		for _, at := range enrichAuthTargets {
			authTargetSet[at] = struct{}{}
		}
		authorizedAllEnrich := r == nil || len(enrichAllTargets) == 0 || len(enrichAuthTargets) == len(enrichAllTargets)
		hasEnrichFilteredAlias := s.hasFilteredAliasInTargetsR98(srcIndices)
		hasEnrichDLS := r != nil && len(resolvedEnrichSrcs) > 0 && len(s.applyDynamicDLSFiltersR67(r.WithContext(withRequestedTargetCtxR71(r.Context(), strings.Join(srcIndices, ","))), resolvedEnrichSrcs, nil)) > 0
		if cachedDocs, okCD := polCopy["_docs"].([]any); okCD && !hasEnrichDLS && !hasEnrichFilteredAlias {
			for _, dAny := range cachedDocs {
				if dm, okM := dAny.(map[string]any); okM {
					if r != nil {
						if docIdx, okIdx := dm["_index"].(string); okIdx && docIdx != "" {
							if _, okAuth := authTargetSet[docIdx]; !okAuth {
								continue
							}
							redacted := s.redactDocumentByFLSR68(r, docIdx, deepCloneDocMap(dm))
							addEnrichDoc(redacted)
							continue
						}
						if !authorizedAllEnrich {
							continue
						}
					}
					redacted := dm
					if r != nil && len(resolvedEnrichSrcs) > 0 {
						redacted = deepCloneDocMap(dm)
						for _, eIdx := range resolvedEnrichSrcs {
							redacted = s.redactDocumentByFLSR68(r, eIdx, redacted)
						}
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
				r2 = r2.WithContext(withRequestedTargetCtxR71(r2.Context(), strings.Join(srcIndices, ",")))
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
										if docIdx, okI := hObj["_index"].(string); okI && docIdx != "" {
											srcClone := deepCloneDocMap(srcMap)
											srcClone["_index"] = docIdx
											addEnrichDoc(srcClone)
										} else {
											addEnrichDoc(srcMap)
										}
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
			if arr, ok := esqlToSliceAnyR85(val); ok {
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
					if colTypes[field] == "" || colTypes[field] == "keyword" {
						colTypes[field] = inferESQLValueType(normEl)
					}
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

func extractDissectOutputKeysR75(pattern string) []string {
	var keys []string
	seen := make(map[string]bool)
	rem := pattern
	for {
		idx := strings.Index(rem, "%{")
		if idx < 0 {
			break
		}
		rem = rem[idx+2:]
		end := strings.IndexByte(rem, '}')
		if end < 0 {
			break
		}
		inner := rem[:end]
		rem = rem[end+1:]
		if strings.HasSuffix(inner, "->") {
			inner = strings.TrimRight(strings.TrimSuffix(inner, "->"), "-")
		}
		inner = strings.TrimSpace(inner)
		if inner == "" || strings.HasPrefix(inner, "?") || strings.HasPrefix(inner, "*") {
			continue
		}
		if strings.HasPrefix(inner, "&") || strings.Contains(inner, "&") {
			continue
		}
		if strings.HasPrefix(inner, "+") {
			inner = strings.TrimPrefix(inner, "+")
			if slash := strings.IndexByte(inner, '/'); slash > 0 {
				inner = inner[:slash]
			}
		}
		inner = strings.TrimSpace(inner)
		if inner != "" && !seen[inner] {
			seen[inner] = true
			keys = append(keys, inner)
		}
	}
	return keys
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
			ident := input[start:i]
			if (strings.EqualFold(ident, "like") || strings.EqualFold(ident, "regex")) && i < n && input[i] == '~' {
				i++
				ident = input[start:i]
			}
			toks = append(toks, eqlToken{kind: eqlTokIdent, val: ident, raw: ident})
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
					} else {
						return nil, fmt.Errorf("unknown sequence option [%s]", opt)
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
			runsCount := 1
			if p.matchKw("with") {
				if p.cur().kind != eqlTokIdent || !strings.EqualFold(p.cur().val, "runs") {
					return nil, fmt.Errorf("unknown sequence stage option [%s]", p.cur().val)
				}
				p.pos++
				if p.cur().kind != eqlTokOp || p.cur().val != "=" {
					return nil, fmt.Errorf("expected '=' after runs")
				}
				p.pos++
				numTok := p.cur()
				if numTok.kind != eqlTokNumber {
					return nil, fmt.Errorf("invalid runs value [%s]", numTok.raw)
				}
				p.pos++
				n, nErr := strconv.Atoi(numTok.val)
				if nErr != nil || n < 1 || n > 100 {
					return nil, fmt.Errorf("runs value [%s] must be between 1 and 100", numTok.val)
				}
				if isAbsent {
					return nil, fmt.Errorf("EQL missing stage '![...]' does not support [with runs=%d]", n)
				}
				runsCount = n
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
				for ri := 0; ri < runsCount; ri++ {
					ast.stages = append(ast.stages, st)
				}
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
			if p.matchKw("by") {
				keys, bErr := p.parseByKeyList()
				if bErr != nil {
					return nil, bErr
				}
				ust.byKeys = append(ust.byKeys, keys...)
			}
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
	if p.matchKw("like~") {
		pat, pErr := p.parsePrimary()
		if pErr != nil {
			return nil, pErr
		}
		var ex eqlExpr = &eqlBinExpr{op: "like~", left: left, right: pat}
		if negate {
			ex = &eqlNotExpr{sub: ex}
		}
		return ex, nil
	}
	if p.matchKw("like") {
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
	if p.matchKw("regex~") {
		pat, pErr := p.parsePrimary()
		if pErr != nil {
			return nil, pErr
		}
		var ex eqlExpr = &eqlBinExpr{op: "regex~", left: left, right: pat}
		if negate {
			ex = &eqlNotExpr{sub: ex}
		}
		return ex, nil
	}
	if p.matchKw("regex") {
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
		if e.op == "==" && (lv == nil || rv == nil) {
			return lv == nil && rv == nil, nil
		}
		if e.op == "!=" && (lv == nil || rv == nil) {
			return lv != nil || rv != nil, nil
		}
		if lv == nil || rv == nil {
			return false, nil
		}
		if e.op == "regex" || e.op == "regex~" || e.op == "~" {
			patStr := `\A(?:` + fmt.Sprintf("%v", rv) + `)\z`
			if e.op == "regex~" {
				patStr = `(?i)\A(?:` + fmt.Sprintf("%v", rv) + `)\z`
			}
			re, rErr := painless.CompileBoundedRawRegex(patStr)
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
			re, rErr := painless.CompileBoundedRawRegex(`\A(?:` + fmt.Sprintf("%v", vals[1]) + `)\z`)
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
	case "like":
		pat := fmt.Sprintf("%v", rv)
		return matchEQLWildcard(fmt.Sprintf("%v", lv), pat, false)
	case ":", "like~":
		pat := fmt.Sprintf("%v", rv)
		return matchEQLWildcard(fmt.Sprintf("%v", lv), pat, true)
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

func eqlTargetColTypesR79(s *Server, ctx context.Context, targetIndex string) map[string]string {
	if s == nil {
		return nil
	}
	sum := inspectESQLFromTargetSchemasForReqR73(s, ctx, nil, targetIndex)
	if len(sum.colTypes) == 0 {
		return nil
	}
	out := make(map[string]string, len(sum.colTypes))
	for col, ct := range sum.colTypes {
		if ct == "" || ct == "unsupported" || sum.ambiguousError[col] != "" {
			continue
		}
		out[col] = ct
	}
	return out
}

func translateEQLExprToESDSLWithExactR81(expr eqlExpr, colTypes map[string]string, depth int) (any, bool, bool) {
	if expr == nil || depth > maxExprDepthR74 {
		return nil, false, false
	}
	switch e := expr.(type) {
	case *eqlNotExpr:
		sub, ok, exact := translateEQLExprToESDSLWithExactR81(e.sub, colTypes, depth+1)
		if !ok || !exact {
			return nil, false, false
		}
		return map[string]any{"bool": map[string]any{"must_not": []any{sub}}}, true, true
	case *eqlInExpr:
		fe, okF := e.left.(*eqlFieldExpr)
		if !okF || fe == nil || len(e.list) == 0 {
			return nil, false, false
		}
		vals := make([]any, 0, len(e.list))
		for _, item := range e.list {
			lit, okL := item.(*eqlLitExpr)
			if !okL || lit == nil || lit.val == nil {
				return nil, false, false
			}
			vals = append(vals, lit.val)
		}
		dsl, ok := buildInDSLPredicateR72(fe.name, vals, e.negate, colTypes)
		return dsl, ok, ok
	case *eqlBinExpr:
		opUpper := strings.ToUpper(strings.TrimSpace(e.op))
		switch opUpper {
		case "AND":
			var must []any
			lQ, lOK, lExact := translateEQLExprToESDSLWithExactR81(e.left, colTypes, depth+1)
			rQ, rOK, rExact := translateEQLExprToESDSLWithExactR81(e.right, colTypes, depth+1)
			if lOK && lQ != nil {
				must = append(must, lQ)
			}
			if rOK && rQ != nil {
				must = append(must, rQ)
			}
			if len(must) == 0 {
				return nil, false, false
			}
			exact := lOK && rOK && lExact && rExact
			if len(must) == 1 {
				return must[0], true, exact
			}
			return map[string]any{"bool": map[string]any{"must": must}}, true, exact
		case "OR":
			lQ, lOK, lExact := translateEQLExprToESDSLWithExactR81(e.left, colTypes, depth+1)
			rQ, rOK, rExact := translateEQLExprToESDSLWithExactR81(e.right, colTypes, depth+1)
			if !lOK || !rOK || lQ == nil || rQ == nil {
				return nil, false, false
			}
			return map[string]any{
				"bool": map[string]any{
					"should":               []any{lQ, rQ},
					"minimum_should_match": 1,
				},
			}, true, lExact && rExact
		case "LIKE", "LIKE~", "RLIKE", "REGEX", "REGEX~", ":":
			if f, okF := e.left.(*eqlFieldExpr); okF && f != nil {
				if l, okL := e.right.(*eqlLitExpr); okL && l != nil {
					if pat, okS := l.val.(string); okS && pat != "" {
						ft := strings.ToLower(strings.TrimSpace(colTypes[f.name]))
						if ft == "keyword" || ft == "text" || ft == "wildcard" || ft == "constant_keyword" {
							targetField := f.name
							if ft == "text" {
								if _, hasKW := colTypes[f.name+".keyword"]; hasKW {
									targetField = f.name + ".keyword"
								} else {
									targetField = ""
								}
							}
							if targetField != "" {
								if opUpper == "LIKE" || opUpper == "LIKE~" || opUpper == ":" {
									wc := convertEQLWildcardToLuceneR88(pat)
									return map[string]any{"wildcard": map[string]any{targetField: map[string]any{"value": wc, "case_insensitive": opUpper == "LIKE~" || opUpper == ":"}}}, true, true
								}
								// ES regexp is always full-string anchored and lacks PCRE anchors/lookaround/backrefs.
								if strings.ContainsAny(pat, "^$") || strings.Contains(pat, `(?`) || strings.Contains(pat, `\1`) {
									return nil, false, false
								}
								return nil, false, false
							}
						}
					}
				}
			}
		case "==", "=", "!=", "<", "<=", ">", ">=":
			if f, okF := e.left.(*eqlFieldExpr); okF && f != nil {
				if l, okL := e.right.(*eqlLitExpr); okL && l != nil && l.val != nil {
					if opUpper == "!=" {
						eqDSL, ok := buildComparisonDSLPredicateR72(f.name, "==", l.val, colTypes)
						if ok {
							return map[string]any{"bool": map[string]any{"must_not": []any{eqDSL}}}, true, true
						}
						return nil, false, false
					}
					dsl, ok := buildComparisonDSLPredicateR72(f.name, opUpper, l.val, colTypes)
					return dsl, ok, ok
				}
			}
			if f, okF := e.right.(*eqlFieldExpr); okF && f != nil {
				if l, okL := e.left.(*eqlLitExpr); okL && l != nil && l.val != nil {
					revOp := reverseComparisonOpR72(opUpper)
					if revOp == "!=" {
						eqDSL, ok := buildComparisonDSLPredicateR72(f.name, "==", l.val, colTypes)
						if ok {
							return map[string]any{"bool": map[string]any{"must_not": []any{eqDSL}}}, true, true
						}
						return nil, false, false
					}
					dsl, ok := buildComparisonDSLPredicateR72(f.name, revOp, l.val, colTypes)
					return dsl, ok, ok
				}
			}
		}
	case *eqlFuncExpr:
		fnLower := strings.ToLower(strings.TrimSpace(e.name))
		if len(e.args) == 2 {
			f, okF := e.args[0].(*eqlFieldExpr)
			l, okL := e.args[1].(*eqlLitExpr)
			if okF && f != nil && okL && l != nil {
				if needle, okS := l.val.(string); okS && needle != "" {
					ft := strings.ToLower(strings.TrimSpace(colTypes[f.name]))
					if ft == "keyword" || ft == "text" {
						targetField := f.name
						if ft == "text" {
							if _, hasKW := colTypes[f.name+".keyword"]; hasKW {
								targetField = f.name + ".keyword"
							} else {
								targetField = ""
							}
						}
						if targetField != "" {
							esc := escapeLuceneWildcardLiteralR80(needle)
							switch fnLower {
							case "startswith":
								return map[string]any{"prefix": map[string]any{targetField: map[string]any{"value": needle}}}, true, true
							case "endswith":
								return map[string]any{"wildcard": map[string]any{targetField: map[string]any{"value": "*" + esc}}}, true, true
							case "stringcontains":
								return map[string]any{"wildcard": map[string]any{targetField: map[string]any{"value": "*" + esc + "*"}}}, true, true
							}
						}
					}
				}
			}
		}
	}
	return nil, false, false
}

func escapeLuceneWildcardLiteralR80(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*', '?', '\\':
			sb.WriteByte('\\')
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func buildEQLStagePushdownR81(st eqlStageSpec, colTypes map[string]string, catField string) (any, bool) {
	if catField == "" {
		catField = "event.category"
	}
	var parts []any
	if st.category != "" && !strings.EqualFold(st.category, "any") {
		if catQ, okC := buildComparisonDSLPredicateR72(catField, "==", st.category, colTypes); okC && catQ != nil {
			parts = append(parts, catQ)
		}
	}
	if st.where != nil {
		if q, ok, _ := translateEQLExprToESDSLWithExactR81(st.where, colTypes, 0); ok && q != nil {
			parts = append(parts, q)
		}
	}
	if len(parts) == 0 {
		return nil, false
	}
	if len(parts) == 1 {
		return parts[0], true
	}
	return map[string]any{"bool": map[string]any{"must": parts}}, true
}

func buildEQLPushdownQueryWithCatFieldR82(s *Server, ctx context.Context, targetIndex string, ast *eqlQueryAST, catField string, rmDefs map[string]map[string]any) any {
	if s == nil || ast == nil || ast.untilStage != nil || len(ast.absentAfter) > 0 {
		return nil
	}
	colTypes := eqlTargetColTypesR79(s, ctx, targetIndex)
	if len(colTypes) == 0 {
		return nil
	}
	if len(rmDefs) > 0 {
		cloned := make(map[string]string, len(colTypes))
		for k, v := range colTypes {
			if _, shadowed := rmDefs[k]; shadowed {
				continue
			}
			cloned[k] = v
		}
		colTypes = cloned
	}
	if !ast.isSequence {
		q, ok := buildEQLStagePushdownR81(ast.single, colTypes, catField)
		if !ok {
			return nil
		}
		return q
	}
	if len(ast.stages) == 0 {
		return nil
	}
	var branches []any
	for _, st := range ast.stages {
		q, ok := buildEQLStagePushdownR81(st, colTypes, catField)
		if !ok || q == nil {
			return nil
		}
		branches = append(branches, q)
	}
	if len(branches) == 1 {
		return branches[0]
	}
	return map[string]any{
		"bool": map[string]any{
			"should":               branches,
			"minimum_should_match": 1,
		},
	}
}

func (s *Server) handleEQLSearchAPIRound57(w http.ResponseWriter, r *http.Request, segs []string) {
	caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
	if segs[0] == "_eql" && len(segs) >= 3 && segs[1] == "search" {
		nowMS := time.Now().UTC().UnixMilli()
		isExpiredEQL := func(entry map[string]any) bool {
			if entry == nil {
				return true
			}
			if v, okE := toInt64(entry["__expiration_ms"]); okE && v > 0 && nowMS >= v {
				return true
			}
			return false
		}
		if segs[2] == "status" && len(segs) >= 4 {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return
			}
			id := strings.TrimSpace(segs[3])
			s.mu.Lock()
			entry, exists := s.eqlSearches[id]
			var owner string
			expMS := nowMS + 86400000
			if exists && isExpiredEQL(entry) {
				delete(s.eqlSearches, id)
				exists = false
				entry = nil
			}
			if exists && entry != nil {
				owner, _ = entry["__owner_username"].(string)
				if v, okE := toInt64(entry["__expiration_ms"]); okE && v > 0 {
					expMS = v
				}
			}
			s.mu.Unlock()
			if exists && owner != "" && !callerIsAdmin && caller != owner {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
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
			if exists && isExpiredEQL(entry) {
				delete(s.eqlSearches, id)
				exists = false
				entry = nil
			}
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
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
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
			if exists && isExpiredEQL(entry) {
				delete(s.eqlSearches, id)
				exists = false
				entry = nil
			}
			if exists && entry != nil {
				if owner, _ := entry["__owner_username"].(string); owner != "" && !callerIsAdmin && caller != owner {
					s.mu.Unlock()
					writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("eql search [%s] not found", id))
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
	if colErr := validateEQLQueryColumnsRound63(s, r.Context(), r, targetIndex, queryStr, ast, rmDefs); colErr != nil {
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
	pushedEQLQ := buildEQLPushdownQueryWithCatFieldR82(s, r.Context(), targetIndex, ast, catField, rmDefs)
	filterMap, hasExtFilter := body["filter"].(map[string]any)
	switch {
	case hasExtFilter && len(filterMap) > 0 && pushedEQLQ != nil:
		searchDSL["query"] = map[string]any{"bool": map[string]any{"must": []any{filterMap, pushedEQLQ}}}
	case hasExtFilter && len(filterMap) > 0:
		searchDSL["query"] = filterMap
	case pushedEQLQ != nil:
		searchDSL["query"] = pushedEQLQ
	default:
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
	if r != nil {
		if authH := r.Header.Get("Authorization"); authH != "" {
			subReq.Header.Set("Authorization", authH)
		}
		if runAs := r.Header.Get("Es-Security-Runas-User"); runAs != "" {
			subReq.Header.Set("Es-Security-Runas-User", runAs)
		}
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
						if !ast.hasMaxspan || len(ast.absentAfter[len(ast.stages)]) == 0 {
							delete(active, tup.key)
							continue
						}
						if progs := active[tup.key]; len(progs) > 0 {
							kept := progs[:0]
							for _, pr := range progs {
								if len(pr.events) == len(ast.stages) && cand.ts-pr.startTS > ast.maxspanMS {
									kept = append(kept, pr)
								}
							}
							if len(kept) == 0 {
								delete(active, tup.key)
							} else {
								active[tup.key] = kept
							}
						}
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
						hasTrailingAbsent := len(ast.absentAfter[len(ast.stages)]) > 0
						for _, pr := range progs {
							if cand.ts-pr.startTS <= ast.maxspanMS || (len(pr.events) == len(ast.stages) && hasTrailingAbsent) {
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
