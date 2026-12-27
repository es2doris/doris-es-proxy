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
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/saferegex"
)

// painlessDateTimeFormatter holds an already-translated Go time layout and
// optional time zone so subsequent format/parse calls never re-translate it.
type painlessDateTimeFormatter struct {
	layout string
	zone   *time.Location
}

func (f painlessDateTimeFormatter) String() string {
	return f.layout
}

func isGoDateTimeLayoutPainless(v any, expr string) bool {
	if _, ok := v.(painlessDateTimeFormatter); ok {
		return true
	}
	if f, ok := v.(*painlessDateTimeFormatter); ok && f != nil {
		return true
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	cleanExpr := strings.TrimSpace(expr)
	if strings.HasPrefix(cleanExpr, "DateTimeFormatter.") || strings.Contains(cleanExpr, ".ofPattern(") || strings.Contains(cleanExpr, ".withZone(") || strings.Contains(cleanExpr, ".withLocale(") {
		return true
	}
	if strings.Contains(s, "@@") || strings.Contains(s, "Z07") || strings.Contains(s, "-07") {
		return true
	}
	if strings.Contains(s, "2006") || strings.Contains(s, "15:04") || strings.Contains(s, "Jan") || strings.Contains(s, "Mon") {
		return true
	}
	return false
}

func parseDayOfWeekIndexPainless(v any) int {
	if v == nil {
		return 0
	}
	switch tv := v.(type) {
	case DayOfWeekEnum:
		if tv.Value >= 1 && tv.Value <= 7 {
			return int(tv.Value)
		}
		return 0
	case *DayOfWeekEnum:
		if tv != nil && tv.Value >= 1 && tv.Value <= 7 {
			return int(tv.Value)
		}
		return 0
	}
	if s, ok := v.(string); ok {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "MONDAY":
			return 1
		case "TUESDAY":
			return 2
		case "WEDNESDAY":
			return 3
		case "THURSDAY":
			return 4
		case "FRIDAY":
			return 5
		case "SATURDAY":
			return 6
		case "SUNDAY":
			return 7
		}
	}
	if f, ok := toFloat64(v); ok {
		iv := int(f)
		if iv >= 1 && iv <= 7 {
			return iv
		}
	}
	return 0
}

func dayOfWeekNamePainless(idx int) string {
	switch idx {
	case 1:
		return "MONDAY"
	case 2:
		return "TUESDAY"
	case 3:
		return "WEDNESDAY"
	case 4:
		return "THURSDAY"
	case 5:
		return "FRIDAY"
	case 6:
		return "SATURDAY"
	case 7:
		return "SUNDAY"
	}
	return ""
}

func parseMonthIndexPainless(v any) int {
	if v == nil {
		return 0
	}
	switch tv := v.(type) {
	case MonthEnum:
		if tv.Value >= 1 && tv.Value <= 12 {
			return int(tv.Value)
		}
		return 0
	case *MonthEnum:
		if tv != nil && tv.Value >= 1 && tv.Value <= 12 {
			return int(tv.Value)
		}
		return 0
	}
	if s, ok := v.(string); ok {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "JANUARY":
			return 1
		case "FEBRUARY":
			return 2
		case "MARCH":
			return 3
		case "APRIL":
			return 4
		case "MAY":
			return 5
		case "JUNE":
			return 6
		case "JULY":
			return 7
		case "AUGUST":
			return 8
		case "SEPTEMBER":
			return 9
		case "OCTOBER":
			return 10
		case "NOVEMBER":
			return 11
		case "DECEMBER":
			return 12
		}
	}
	if f, ok := toFloat64(v); ok {
		iv := int(f)
		if iv >= 1 && iv <= 12 {
			return iv
		}
	}
	return 0
}

func monthNamePainless(idx int) string {
	if idx >= 1 && idx <= 12 {
		return strings.ToUpper(time.Month(idx).String())
	}
	return ""
}

func parsePainlessDateTime(v any) (time.Time, bool) {
	switch tv := v.(type) {
	case time.Time:
		return tv, true
	case *ZonedDateTimeVal:
		if tv != nil {
			return tv.Time, true
		}
	case ZonedDateTimeVal:
		return tv.Time, true
	case *InstantVal:
		if tv != nil {
			return tv.Time, true
		}
	case string:
		s := strings.TrimSpace(tv)
		body, zid, hasZone := extractBracketedZoneIDPainless(s)
		var zLoc *time.Location
		var okZ bool
		if hasZone {
			s = body
			zLoc, okZ = loadStrictZoneLocationPainless(zid)
			if !okZ {
				return time.Time{}, false
			}
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02 15:04:05.999999999Z07:00",
			"2006-01-02 15:04:05Z07:00",
			"2006-01-02 15:04:05.999999999Z0700",
			"2006-01-02 15:04:05Z0700",
			"2006-01-02T15:04:05.999999999",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
			"2006-01-02T15:04",
			"2006-01-02",
			"2006/01/02 15:04:05.999999999Z07:00",
			"2006/01/02T15:04:05.999999999Z07:00",
			"2006/01/02 15:04:05.999999999Z0700",
			"2006/01/02T15:04:05.999999999Z0700",
			"2006/01/02T15:04:05Z07:00",
			"2006/01/02T15:04:05Z0700",
			"2006/01/02 15:04:05Z07:00",
			"2006/01/02 15:04:05Z0700",
			"2006/01/02T15:04:05.999999999",
			"2006/01/02 15:04:05.999999999",
			"2006/01/02T15:04:05",
			"2006/01/02 15:04:05",
			"2006/01/02",
			"20060102",
			"2006-01",
			"15:04:05.999999999",
			"15:04:05",
			"15:04",
		} {
			layoutHasOffset := layout == time.RFC3339Nano || layout == time.RFC3339 || strings.Contains(layout, "Z07")
			if hasZone && okZ && !layoutHasOffset {
				if tm, err := time.ParseInLocation(layout, s, zLoc); err == nil {
					return tm, true
				}
				continue
			}
			if tm, err := time.Parse(layout, s); err == nil {
				if hasZone && okZ {
					tm = tm.In(zLoc)
				}
				return tm, true
			}
		}
	case int, int64, float64, json.Number:
		if f, ok := toFloat64(tv); ok {
			return time.UnixMilli(int64(f)).UTC(), true
		}
	}
	return time.Time{}, false
}

func formatLocalTimePainless(hour, minute, second, nano int) string {
	hour = ((hour % 24) + 24) % 24
	minute = ((minute % 60) + 60) % 60
	second = ((second % 60) + 60) % 60
	nano = ((nano % 1_000_000_000) + 1_000_000_000) % 1_000_000_000
	if nano > 0 {
		frac := fmt.Sprintf("%09d", nano)
		frac = strings.TrimRight(frac, "0")
		return fmt.Sprintf("%02d:%02d:%02d.%s", hour, minute, second, frac)
	}
	if second > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", hour, minute, second)
	}
	return fmt.Sprintf("%02d:%02d", hour, minute)
}

func isLocalTimeOnlyStringPainless(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	s = strings.TrimSpace(s)
	if len(s) < 5 || len(s) > 18 || s[2] != ':' {
		return false
	}
	for _, layout := range []string{"15:04:05.999999999", "15:04:05", "15:04"} {
		if _, err := time.Parse(layout, s); err == nil {
			return true
		}
	}
	return false
}

func translateJavaDateTimePatternToGo(pattern string) string {
	var sb strings.Builder
	n := len(pattern)
	for i := 0; i < n; {
		c := pattern[i]
		if c == '\'' {
			if i+1 < n && pattern[i+1] == '\'' {
				sb.WriteByte('\'')
				i += 2
				continue
			}
			j := i + 1
			for j < n {
				if pattern[j] == '\'' {
					if j+1 < n && pattern[j+1] == '\'' {
						sb.WriteByte('\'')
						j += 2
						continue
					}
					break
				}
				sb.WriteByte(pattern[j])
				j++
			}
			if j < n && pattern[j] == '\'' {
				j++
			}
			i = j
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			j := i + 1
			for j < n && pattern[j] == c {
				j++
			}
			tok := pattern[i:j]
			switch c {
			case 'y', 'u':
				if len(tok) == 2 {
					sb.WriteString("06")
				} else {
					sb.WriteString("2006")
				}
			case 'M', 'L':
				switch len(tok) {
				case 1:
					sb.WriteString("1")
				case 2:
					sb.WriteString("01")
				case 3:
					sb.WriteString("Jan")
				default:
					sb.WriteString("January")
				}
			case 'D':
				switch len(tok) {
				case 1:
					sb.WriteString(painlessDayOfYear1TokenR89)
				case 2:
					sb.WriteString(painlessDayOfYear2TokenR89)
				default:
					sb.WriteString("002")
				}
			case 'd':
				if len(tok) == 1 {
					sb.WriteString("2")
				} else {
					sb.WriteString("02")
				}
			case 'H':
				if len(tok) == 1 {
					sb.WriteString(painlessHour24TokenR94)
				} else {
					sb.WriteString("15")
				}
			case 'h':
				if len(tok) == 1 {
					sb.WriteString("3")
				} else {
					sb.WriteString("03")
				}
			case 'm':
				if len(tok) == 1 {
					sb.WriteString("4")
				} else {
					sb.WriteString("04")
				}
			case 's':
				if len(tok) == 1 {
					sb.WriteString("5")
				} else {
					sb.WriteString("05")
				}
			case 'S':
				if sb.Len() > 0 && sb.String()[sb.Len()-1] == '.' {
					sb.WriteString(strings.Repeat("0", len(tok)))
				} else {
					nFrac := len(tok)
					if nFrac > 9 {
						nFrac = 9
					}
					sb.WriteString(painlessFracSecTokenR94(nFrac))
				}
			case 'n', 'N':
				if sb.Len() > 0 && sb.String()[sb.Len()-1] == '.' {
					sb.WriteString("999999999")
				} else {
					sb.WriteString(".999999999")
				}
			case 'a':
				sb.WriteString("PM")
			case 'E':
				if len(tok) <= 3 {
					sb.WriteString("Mon")
				} else {
					sb.WriteString("Monday")
				}
			case 'X':
				switch len(tok) {
				case 1:
					sb.WriteString("Z07")
				case 2, 4:
					sb.WriteString("Z0700")
				case 3:
					sb.WriteString("Z07:00")
				default:
					sb.WriteString("Z07:00:00")
				}
			case 'x':
				switch len(tok) {
				case 1:
					sb.WriteString("-07")
				case 2, 4:
					sb.WriteString("-0700")
				case 3:
					sb.WriteString("-07:00")
				default:
					sb.WriteString("-07:00:00")
				}
			case 'Z':
				if len(tok) >= 5 {
					sb.WriteString("Z07:00:00")
				} else if len(tok) == 4 {
					sb.WriteString("GMT-07:00")
				} else {
					sb.WriteString("-0700")
				}
			case 'z', 'V':
				sb.WriteString("MST")
			default:
				sb.WriteString(tok)
			}
			i = j
			continue
		}
		sb.WriteByte(c)
		i++
	}
	return sb.String()
}

func stripSingleQuotedLiteralsPainless(pattern string) string {
	var sb strings.Builder
	sb.Grow(len(pattern))
	n := len(pattern)
	inQuote := false
	for i := 0; i < n; i++ {
		if pattern[i] == '\'' {
			if i+1 < n && pattern[i+1] == '\'' {
				if !inQuote {
					sb.WriteByte(' ')
				}
				i++
				continue
			}
			inQuote = !inQuote
			if !inQuote {
				sb.WriteByte(' ')
			}
			continue
		}
		if !inQuote {
			sb.WriteByte(pattern[i])
		}
	}
	return sb.String()
}

func resolveDateTimeFormatterLayoutPainless(fmtVal any) string {
	if fmtVal == nil {
		return time.RFC3339Nano
	}
	if f, ok := fmtVal.(painlessDateTimeFormatter); ok {
		return f.layout
	}
	if f, ok := fmtVal.(*painlessDateTimeFormatter); ok && f != nil {
		return f.layout
	}
	s := strings.TrimSpace(FormatValueSafe(fmtVal))
	if idx := strings.Index(s, "@@"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	switch s {
	case "ISO_LOCAL_DATE", "ISO_DATE", "DateTimeFormatter.ISO_LOCAL_DATE", "DateTimeFormatter.ISO_DATE":
		return "2006-01-02"
	case "ISO_LOCAL_TIME", "ISO_TIME", "DateTimeFormatter.ISO_LOCAL_TIME", "DateTimeFormatter.ISO_TIME":
		return "15:04:05.999999999"
	case "ISO_OFFSET_TIME", "DateTimeFormatter.ISO_OFFSET_TIME":
		return "15:04:05.999999999Z07:00"
	case "BASIC_ISO_DATE", "DateTimeFormatter.BASIC_ISO_DATE":
		return "20060102"
	case "ISO_LOCAL_DATE_TIME", "DateTimeFormatter.ISO_LOCAL_DATE_TIME":
		return "2006-01-02T15:04:05.999999999"
	case "ISO_OFFSET_DATE_TIME", "ISO_ZONED_DATE_TIME", "ISO_INSTANT", "ISO_DATE_TIME",
		"DateTimeFormatter.ISO_OFFSET_DATE_TIME", "DateTimeFormatter.ISO_ZONED_DATE_TIME",
		"DateTimeFormatter.ISO_INSTANT", "DateTimeFormatter.ISO_DATE_TIME":
		return time.RFC3339Nano
	}
	unquoted := stripSingleQuotedLiteralsPainless(s)
	if !strings.Contains(unquoted, "2006") && !strings.Contains(unquoted, "Mon") && !strings.Contains(unquoted, "Jan") &&
		!strings.Contains(unquoted, "MST") && !strings.Contains(unquoted, "Z07") && !strings.Contains(unquoted, "-0700") && !strings.Contains(unquoted, "-07:00") {
		return translateJavaDateTimePatternToGo(s)
	}
	return s
}

func parseZoneLocationPainless(zVal any) *time.Location {
	if zVal == nil {
		return time.UTC
	}
	s := strings.TrimSpace(FormatValueSafe(zVal))
	if s == "" || strings.EqualFold(s, "Z") || strings.EqualFold(s, "UTC") || strings.EqualFold(s, "GMT") || s == "ZoneOffset.UTC" {
		return time.UTC
	}
	if strings.HasPrefix(s, "UTC+") || strings.HasPrefix(s, "UTC-") || strings.HasPrefix(s, "GMT+") || strings.HasPrefix(s, "GMT-") {
		s = s[3:]
	} else if strings.HasPrefix(s, "UT+") || strings.HasPrefix(s, "UT-") {
		s = s[2:]
	}
	if len(s) >= 2 && (s[0] == '+' || s[0] == '-') {
		sign := 1
		if s[0] == '-' {
			sign = -1
		}
		rest := s[1:]
		var hrs, mins, secs int
		if strings.Contains(rest, ":") {
			parts := strings.Split(rest, ":")
			hrs, _ = strconv.Atoi(parts[0])
			if len(parts) >= 2 {
				mins, _ = strconv.Atoi(parts[1])
			}
			if len(parts) >= 3 {
				secs, _ = strconv.Atoi(parts[2])
			}
		} else if len(rest) == 6 {
			hrs, _ = strconv.Atoi(rest[:2])
			mins, _ = strconv.Atoi(rest[2:4])
			secs, _ = strconv.Atoi(rest[4:6])
		} else if len(rest) == 4 {
			hrs, _ = strconv.Atoi(rest[:2])
			mins, _ = strconv.Atoi(rest[2:])
		} else {
			hrs, _ = strconv.Atoi(rest)
		}
		offsetSec := sign * (hrs*3600 + mins*60 + secs)
		return time.FixedZone(s, offsetSec)
	}
	if loc, err := time.LoadLocation(s); err == nil {
		return loc
	}
	return time.UTC
}

func parsePainlessDuration(v any) (time.Duration, bool) {
	switch tv := v.(type) {
	case time.Duration:
		return tv, true
	case string:
		return parseISO8601DurationPainless(tv)
	}
	return 0, false
}

func parseISO8601DurationPainless(s string) (time.Duration, bool) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0, false
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if !strings.HasPrefix(s, "P") || len(s) < 2 {
		return 0, false
	}
	s = s[1:]
	inTime := false
	parsedAfterT := false
	total := new(big.Int)
	parsedAny := false
	lastOrder := 0
	for i := 0; i < len(s); {
		if s[i] == 'T' {
			if inTime {
				return 0, false
			}
			inTime = true
			i++
			continue
		}
		partNeg := false
		switch s[i] {
		case '-':
			partNeg = true
			i++
		case '+':
			i++
		}
		start := i
		for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.' || s[i] == ',') {
			i++
		}
		if i == start || i >= len(s) {
			return 0, false
		}
		numStr := strings.ReplaceAll(s[start:i], ",", ".")
		unit := s[i]
		i++
		dBig := new(big.Int)
		var unitOrder int
		if !inTime && unit == 'D' {
			unitOrder = 1
			if unitOrder <= lastOrder {
				return 0, false
			}
			lastOrder = unitOrder
			iv, err := strconv.ParseInt(numStr, 10, 64)
			if err != nil {
				return 0, false
			}
			dBig.Mul(big.NewInt(iv), big.NewInt(int64(24*time.Hour)))
		} else if inTime {
			switch unit {
			case 'H':
				unitOrder = 2
				if unitOrder <= lastOrder {
					return 0, false
				}
				lastOrder = unitOrder
				iv, err := strconv.ParseInt(numStr, 10, 64)
				if err != nil {
					return 0, false
				}
				dBig.Mul(big.NewInt(iv), big.NewInt(int64(time.Hour)))
			case 'M':
				unitOrder = 3
				if unitOrder <= lastOrder {
					return 0, false
				}
				lastOrder = unitOrder
				iv, err := strconv.ParseInt(numStr, 10, 64)
				if err != nil {
					return 0, false
				}
				dBig.Mul(big.NewInt(iv), big.NewInt(int64(time.Minute)))
			case 'S':
				unitOrder = 4
				if unitOrder <= lastOrder {
					return 0, false
				}
				lastOrder = unitOrder
				secPart := numStr
				var fracNanos int64
				if dotIdx := strings.IndexByte(numStr, '.'); dotIdx >= 0 {
					secPart = numStr[:dotIdx]
					fracStr := numStr[dotIdx+1:]
					if len(secPart) == 0 || len(fracStr) == 0 || len(fracStr) > 9 || strings.ContainsRune(fracStr, '.') {
						return 0, false
					}
					for len(fracStr) < 9 {
						fracStr += "0"
					}
					fn, errF := strconv.ParseInt(fracStr, 10, 64)
					if errF != nil {
						return 0, false
					}
					fracNanos = fn
				}
				sv, errS := strconv.ParseInt(secPart, 10, 64)
				if errS != nil {
					return 0, false
				}
				dBig.Mul(big.NewInt(sv), big.NewInt(int64(time.Second)))
				dBig.Add(dBig, big.NewInt(fracNanos))
			default:
				return 0, false
			}
			parsedAfterT = true
		} else {
			return 0, false
		}
		if partNeg {
			dBig.Neg(dBig)
		}
		total.Add(total, dBig)
		parsedAny = true
	}
	if !parsedAny || (inTime && !parsedAfterT) {
		return 0, false
	}
	if neg {
		total.Neg(total)
	}
	if !total.IsInt64() {
		return 0, false
	}
	return time.Duration(total.Int64()), true
}

func parsePainlessPeriod(v any) (painlessPeriod, bool) {
	switch tv := v.(type) {
	case painlessPeriod:
		return tv, true
	case string:
		return parseISO8601PeriodPainless(tv)
	}
	return painlessPeriod{}, false
}

func parseISO8601PeriodPainless(s string) (painlessPeriod, bool) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || strings.Contains(s, "T") {
		return painlessPeriod{}, false
	}
	neg := 1
	switch s[0] {
	case '-':
		neg = -1
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if !strings.HasPrefix(s, "P") || len(s) < 2 {
		return painlessPeriod{}, false
	}
	s = s[1:]
	var years, months, days int64
	lastOrder := 0
	parsedAny := false
	for i := 0; i < len(s); {
		partSign := int64(1)
		switch s[i] {
		case '-':
			partSign = -1
			i++
		case '+':
			i++
		}
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == start || i >= len(s) {
			return painlessPeriod{}, false
		}
		val, err := strconv.ParseInt(s[start:i], 10, 64)
		if err != nil {
			return painlessPeriod{}, false
		}
		sign := int64(neg) * partSign
		if sign < 0 {
			if val > int64(math.MaxInt32)+1 {
				return painlessPeriod{}, false
			}
			val = -val
		} else if val > math.MaxInt32 {
			return painlessPeriod{}, false
		}
		unit := s[i]
		i++
		var unitOrder int
		switch unit {
		case 'Y':
			unitOrder = 1
			if unitOrder <= lastOrder {
				return painlessPeriod{}, false
			}
			lastOrder = unitOrder
			years += val
			if years < math.MinInt32 || years > math.MaxInt32 {
				return painlessPeriod{}, false
			}
		case 'M':
			unitOrder = 2
			if unitOrder <= lastOrder {
				return painlessPeriod{}, false
			}
			lastOrder = unitOrder
			months += val
			if months < math.MinInt32 || months > math.MaxInt32 {
				return painlessPeriod{}, false
			}
		case 'W':
			unitOrder = 3
			if unitOrder <= lastOrder {
				return painlessPeriod{}, false
			}
			lastOrder = unitOrder
			days += val * 7
			if days < math.MinInt32 || days > math.MaxInt32 {
				return painlessPeriod{}, false
			}
		case 'D':
			unitOrder = 4
			if unitOrder <= lastOrder {
				return painlessPeriod{}, false
			}
			lastOrder = unitOrder
			days += val
			if days < math.MinInt32 || days > math.MaxInt32 {
				return painlessPeriod{}, false
			}
		default:
			return painlessPeriod{}, false
		}
		parsedAny = true
	}
	if !parsedAny {
		return painlessPeriod{}, false
	}
	return painlessPeriod{years: int(years), months: int(months), days: int(days)}, true
}

func daysInMonthPainless(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func addMonthsClampedPainless(tm time.Time, months int) time.Time {
	year, month, day := tm.Date()
	totalMonths := int(month) - 1 + months
	targetYear := year + totalMonths/12
	targetMonth := totalMonths % 12
	if targetMonth < 0 {
		targetYear--
		targetMonth += 12
	}
	m := time.Month(targetMonth + 1)
	maxDay := daysInMonthPainless(targetYear, m)
	if day > maxDay {
		day = maxDay
	}
	return time.Date(targetYear, m, day, tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond(), tm.Location())
}

func attachZoneToFormatterPainless(fmtVal, zVal any) painlessDateTimeFormatter {
	var layout string
	switch fv := fmtVal.(type) {
	case painlessDateTimeFormatter:
		layout = fv.layout
	case *painlessDateTimeFormatter:
		if fv != nil {
			layout = fv.layout
		} else {
			layout = time.RFC3339Nano
		}
	default:
		if fmtVal == nil {
			layout = time.RFC3339Nano
		} else {
			layout = resolveDateTimeFormatterLayoutPainless(fmtVal)
		}
	}
	return painlessDateTimeFormatter{
		layout: layout,
		zone:   parseZoneLocationPainless(zVal),
	}
}

func splitFormatterAndZonePainless(fmtVal any) (string, *time.Location) {
	if f, ok := fmtVal.(painlessDateTimeFormatter); ok {
		return f.layout, f.zone
	}
	if f, ok := fmtVal.(*painlessDateTimeFormatter); ok && f != nil {
		return f.layout, f.zone
	}
	layout := resolveDateTimeFormatterLayoutPainless(fmtVal)
	if fmtVal == nil {
		return layout, nil
	}
	s := strings.TrimSpace(FormatValueSafe(fmtVal))
	if idx := strings.Index(s, "@@"); idx >= 0 {
		zPart := strings.TrimSpace(s[idx+2:])
		if zPart != "" {
			return layout, parseZoneLocationPainless(zPart)
		}
	}
	return layout, nil
}

func formatDateLikeReceiverPainless(recVal any, nt time.Time) any {
	if s, ok := recVal.(string); ok {
		switch classifyTemporalStringKindPainless(s) {
		case "YearMonth":
			return fmt.Sprintf("%04d-%02d", nt.Year(), int(nt.Month()))
		case "LocalDate":
			return nt.Format("2006-01-02")
		case "LocalTime":
			return formatLocalTimePainless(nt.Hour(), nt.Minute(), nt.Second(), nt.Nanosecond())
		case "LocalDateTime":
			return formatLocalDateTimeZoneLessPainless(nt)
		}
		if _, zid, hasZ := extractBracketedZoneIDPainless(s); hasZ {
			return nt.Format(time.RFC3339Nano) + "[" + zid + "]"
		}
	}
	return nt.Format(time.RFC3339Nano)
}

func setDateComponentClampedPainless(t time.Time, year, month, day int) time.Time {
	maxD := daysInMonthPainless(year, time.Month(month))
	if day > maxD {
		day = maxD
	}
	if day < 1 {
		day = 1
	}
	return time.Date(year, time.Month(month), day, t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())
}

func evalWithTemporalAdjusterPainless(recVal, adjVal any) (any, error) {
	if ot, isOT := recVal.(*painlessOffsetTime); isOT && ot != nil {
		if adjOT, isAdjOT := adjVal.(*painlessOffsetTime); isAdjOT && adjOT != nil {
			return &painlessOffsetTime{
				hour:          adjOT.hour,
				minute:        adjOT.minute,
				second:        adjOT.second,
				nano:          adjOT.nano,
				offsetSeconds: adjOT.offsetSeconds,
			}, nil
		}
		if sAdj, isStr := adjVal.(string); isStr {
			st := strings.TrimSpace(sAdj)
			if !strings.Contains(st, "-") && strings.Contains(st, ":") && !strings.HasPrefix(st, "+") {
				if h, m, sec, n, okT := parseLocalTimeComponentsPainless(st); okT {
					return newPainlessOffsetTime(h, m, sec, n, ot.offsetSeconds)
				}
			}
			if offSec, okO := parseZoneOffsetSecondsPainless(st); okO {
				return newPainlessOffsetTime(ot.hour, ot.minute, ot.second, ot.nano, offSec)
			}
		}
		return nil, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported adjuster for OffsetTime"}
	}
	isDateOnly := false
	isTimeOnly := false
	if s, ok := recVal.(string); ok {
		st := strings.TrimSpace(s)
		if len(st) == 10 && st[4] == '-' && st[7] == '-' {
			isDateOnly = true
		} else if !strings.Contains(st, "-") && strings.Contains(st, ":") {
			isTimeOnly = true
		}
	}
	t, ok := parsePainlessDateTime(recVal)
	if !ok {
		return recVal, nil
	}
	formatResult := func(nt time.Time) any {
		if isDateOnly {
			return nt.Format("2006-01-02")
		}
		if isTimeOnly {
			if nt.Nanosecond() == 0 {
				return nt.Format("15:04:05")
			}
			return nt.Format("15:04:05.999999999")
		}
		return formatDateLikeReceiverPainless(recVal, nt)
	}
	isoDow := func(tm time.Time) int {
		w := int(tm.Weekday())
		if w == 0 {
			return 7
		}
		return w
	}
	daysInMonth := func(year int, month time.Month) int {
		return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	}

	if ta, okTA := adjVal.(*painlessTemporalAdjuster); okTA && ta != nil {
		y, m, d := t.Date()
		hr, min, sec, nsec, loc := t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location()
		switch ta.kind {
		case "firstDayOfMonth":
			return formatResult(time.Date(y, m, 1, hr, min, sec, nsec, loc)), nil
		case "lastDayOfMonth":
			return formatResult(time.Date(y, m, daysInMonth(y, m), hr, min, sec, nsec, loc)), nil
		case "firstDayOfNextMonth":
			return formatResult(time.Date(y, m+1, 1, hr, min, sec, nsec, loc)), nil
		case "firstDayOfYear":
			return formatResult(time.Date(y, time.January, 1, hr, min, sec, nsec, loc)), nil
		case "lastDayOfYear":
			return formatResult(time.Date(y, time.December, 31, hr, min, sec, nsec, loc)), nil
		case "firstDayOfNextYear":
			return formatResult(time.Date(y+1, time.January, 1, hr, min, sec, nsec, loc)), nil
		case "next":
			cur := isoDow(t)
			diff := (ta.dow - cur + 7) % 7
			if diff == 0 {
				diff = 7
			}
			return formatResult(time.Date(y, m, d+diff, hr, min, sec, nsec, loc)), nil
		case "nextOrSame":
			cur := isoDow(t)
			diff := (ta.dow - cur + 7) % 7
			return formatResult(time.Date(y, m, d+diff, hr, min, sec, nsec, loc)), nil
		case "previous":
			cur := isoDow(t)
			diff := (cur - ta.dow + 7) % 7
			if diff == 0 {
				diff = 7
			}
			return formatResult(time.Date(y, m, d-diff, hr, min, sec, nsec, loc)), nil
		case "previousOrSame":
			cur := isoDow(t)
			diff := (cur - ta.dow + 7) % 7
			return formatResult(time.Date(y, m, d-diff, hr, min, sec, nsec, loc)), nil
		case "firstInMonth":
			first := time.Date(y, m, 1, hr, min, sec, nsec, loc)
			diff := (ta.dow - isoDow(first) + 7) % 7
			return formatResult(time.Date(y, m, 1+diff, hr, min, sec, nsec, loc)), nil
		case "lastInMonth":
			lastDay := daysInMonth(y, m)
			last := time.Date(y, m, lastDay, hr, min, sec, nsec, loc)
			diff := (isoDow(last) - ta.dow + 7) % 7
			return formatResult(time.Date(y, m, lastDay-diff, hr, min, sec, nsec, loc)), nil
		case "dayOfWeekInMonth":
			if ta.ordinal > 0 {
				first := time.Date(y, m, 1, hr, min, sec, nsec, loc)
				diff := (ta.dow - isoDow(first) + 7) % 7
				targetDay := 1 + diff + (ta.ordinal-1)*7
				return formatResult(time.Date(y, m, targetDay, hr, min, sec, nsec, loc)), nil
			} else if ta.ordinal == 0 {
				first := time.Date(y, m, 1, hr, min, sec, nsec, loc)
				diff := (ta.dow - isoDow(first) + 7) % 7
				targetDay := 1 + diff - 7
				return formatResult(time.Date(y, m, targetDay, hr, min, sec, nsec, loc)), nil
			} else {
				lastDay := daysInMonth(y, m)
				last := time.Date(y, m, lastDay, hr, min, sec, nsec, loc)
				diff := (isoDow(last) - ta.dow + 7) % 7
				targetDay := lastDay - diff + (ta.ordinal+1)*7
				return formatResult(time.Date(y, m, targetDay, hr, min, sec, nsec, loc)), nil
			}
		}
	}

	if yr, okY := adjVal.(painlessYear); okY {
		return formatResult(setDateComponentClampedPainless(t, int(yr.year), int(t.Month()), t.Day())), nil
	}
	if md, okMD := adjVal.(painlessMonthDay); okMD {
		return formatResult(setDateComponentClampedPainless(t, t.Year(), md.month, md.day)), nil
	}
	if dow, okD := parseDayOfWeekNumberPainless(adjVal); okD {
		cur := isoDow(t)
		return formatResult(time.Date(t.Year(), t.Month(), t.Day()+(dow-cur), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())), nil
	}
	switch adjVal.(type) {
	case MonthEnum, *MonthEnum:
		if mIdx := parseMonthIndexPainless(adjVal); mIdx >= 1 && mIdx <= 12 {
			return formatResult(setDateComponentClampedPainless(t, t.Year(), mIdx, t.Day())), nil
		}
	}
	if sAdj, okS := adjVal.(string); okS {
		st := strings.TrimSpace(sAdj)
		switch strings.ToUpper(st) {
		case "JANUARY":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 1, t.Day())), nil
		case "FEBRUARY":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 2, t.Day())), nil
		case "MARCH":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 3, t.Day())), nil
		case "APRIL":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 4, t.Day())), nil
		case "MAY":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 5, t.Day())), nil
		case "JUNE":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 6, t.Day())), nil
		case "JULY":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 7, t.Day())), nil
		case "AUGUST":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 8, t.Day())), nil
		case "SEPTEMBER":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 9, t.Day())), nil
		case "OCTOBER":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 10, t.Day())), nil
		case "NOVEMBER":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 11, t.Day())), nil
		case "DECEMBER":
			return formatResult(setDateComponentClampedPainless(t, t.Year(), 12, t.Day())), nil
		}
		// Check YearMonth "YYYY-MM"
		if len(st) == 7 && st[4] == '-' {
			if ymT, errYM := time.Parse("2006-01", st); errYM == nil {
				return formatResult(setDateComponentClampedPainless(t, ymT.Year(), int(ymT.Month()), t.Day())), nil
			}
		}
		// Check LocalDate "YYYY-MM-DD"
		if len(st) == 10 && st[4] == '-' && st[7] == '-' {
			if ldT, errLD := time.Parse("2006-01-02", st); errLD == nil {
				return formatResult(time.Date(ldT.Year(), ldT.Month(), ldT.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond(), t.Location())), nil
			}
		}
		// Check LocalTime "HH:mm..."
		if !strings.Contains(st, "-") && strings.Contains(st, ":") {
			if ltT, okLT := parsePainlessDateTime(st); okLT {
				return formatResult(time.Date(t.Year(), t.Month(), t.Day(), ltT.Hour(), ltT.Minute(), ltT.Second(), ltT.Nanosecond(), t.Location())), nil
			}
		}
	}
	return recVal, nil
}

func parseDayOfWeekNumberPainless(v any) (int, bool) {
	switch v.(type) {
	case DayOfWeekEnum, *DayOfWeekEnum:
		if idx := parseDayOfWeekIndexPainless(v); idx >= 1 && idx <= 7 {
			return idx, true
		}
		return 0, false
	}
	if s, ok := v.(string); ok {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "MONDAY":
			return 1, true
		case "TUESDAY":
			return 2, true
		case "WEDNESDAY":
			return 3, true
		case "THURSDAY":
			return 4, true
		case "FRIDAY":
			return 5, true
		case "SATURDAY":
			return 6, true
		case "SUNDAY":
			return 7, true
		}
	}
	if f, ok := toFloat64(v); ok {
		n := int(f)
		if n >= 1 && n <= 7 {
			return n, true
		}
	}
	return 0, false
}

func epochDayPainless(t time.Time) int64 {
	y := int64(t.Year())
	m := int64(t.Month())
	d := int64(t.Day())
	if m <= 2 {
		y--
	}
	era := y / 400
	if y < 0 && y%400 != 0 {
		era--
	}
	yoe := y - era*400
	mp := m - 3
	if m <= 2 {
		mp = m + 9
	}
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return era*146097 + doe - 719468
}

func todNanosPainless(t time.Time) int64 {
	return int64(t.Hour())*3600_000_000_000 +
		int64(t.Minute())*60_000_000_000 +
		int64(t.Second())*1_000_000_000 +
		int64(t.Nanosecond())
}

func evalLocalDateUntilPeriodPainless(recVal, endVal any) painlessPeriod {
	t1, ok1 := parsePainlessDateTime(recVal)
	t2, ok2 := parsePainlessDateTime(endVal)
	if !ok1 || !ok2 {
		return painlessPeriod{}
	}
	if t1.Location() != nil {
		t2 = t2.In(t1.Location())
	}
	d1 := time.Date(t1.Year(), t1.Month(), t1.Day(), 0, 0, 0, 0, time.UTC)
	d2 := time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
	totalMonths := (d2.Year()-d1.Year())*12 + int(d2.Month()-d1.Month())
	days := d2.Day() - d1.Day()
	if totalMonths > 0 && days < 0 {
		totalMonths--
		shifted := addMonthsClampedPainless(d1, totalMonths)
		days = int(epochDayPainless(d2) - epochDayPainless(shifted))
	} else if totalMonths < 0 && days > 0 {
		totalMonths++
		shifted := addMonthsClampedPainless(d1, totalMonths)
		days = int(epochDayPainless(d2) - epochDayPainless(shifted))
	}
	return painlessPeriod{
		years:  totalMonths / 12,
		months: totalMonths % 12,
		days:   days,
	}
}

func evalTemporalBetweenUnitPainless(unitVal, v1, v2 any) (int64, error) {
	unit := strings.ToUpper(strings.TrimSpace(FormatValueSafe(unitVal)))
	unit = strings.TrimPrefix(unit, "CHRONOUNIT.")
	_, isOT1 := v1.(*painlessOffsetTime)
	_, isOT2 := v2.(*painlessOffsetTime)
	if isOT1 || isOT2 {
		ot1, ok1 := parsePainlessOffsetTime(v1)
		ot2, ok2 := parsePainlessOffsetTime(v2)
		if !ok1 || !ok2 {
			return 0, &painlessExceptionError{exType: "DateTimeException", message: "Unable to obtain OffsetTime from TemporalAccessor"}
		}
		diffNanos := ot2.toEpochNanoOnZeroDay() - ot1.toEpochNanoOnZeroDay()
		switch unit {
		case "NANOS":
			return diffNanos, nil
		case "MICROS":
			return diffNanos / 1_000, nil
		case "MILLIS":
			return diffNanos / 1_000_000, nil
		case "SECONDS":
			return diffNanos / 1_000_000_000, nil
		case "MINUTES":
			return diffNanos / (60 * 1_000_000_000), nil
		case "HOURS":
			return diffNanos / (3600 * 1_000_000_000), nil
		case "HALF_DAYS":
			return diffNanos / (12 * 3600 * 1_000_000_000), nil
		default:
			return 0, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported unit: " + unit}
		}
	}
	if yr1, okY1 := v1.(painlessYear); okY1 {
		if yr2, okY2 := v2.(painlessYear); okY2 {
			diffY := yr2.year - yr1.year
			switch unit {
			case "YEARS":
				return diffY, nil
			case "DECADES":
				return diffY / 10, nil
			case "CENTURIES":
				return diffY / 100, nil
			case "MILLENNIA":
				return diffY / 1000, nil
			}
		}
	}
	t1, ok1 := parsePainlessDateTime(v1)
	t2, ok2 := parsePainlessDateTime(v2)
	if !ok1 || !ok2 {
		return 0, nil
	}
	exactSecDiff := func() (int64, int64) {
		ds := t2.Unix() - t1.Unix()
		dn := int64(t2.Nanosecond() - t1.Nanosecond())
		if ds > 0 && dn < 0 {
			ds--
			dn += 1_000_000_000
		} else if ds < 0 && dn > 0 {
			ds++
			dn -= 1_000_000_000
		}
		return ds, dn
	}
	exactBigUnitDiff := func(mult, div int64) (int64, error) {
		ds := new(big.Int).Sub(big.NewInt(t2.Unix()), big.NewInt(t1.Unix()))
		dn := big.NewInt(int64(t2.Nanosecond() - t1.Nanosecond()))
		if ds.Sign() > 0 && dn.Sign() < 0 {
			ds.Sub(ds, big.NewInt(1))
			dn.Add(dn, big.NewInt(1_000_000_000))
		} else if ds.Sign() < 0 && dn.Sign() > 0 {
			ds.Add(ds, big.NewInt(1))
			dn.Sub(dn, big.NewInt(1_000_000_000))
		}
		total := new(big.Int).Mul(ds, big.NewInt(mult))
		if div > 1 {
			total.Add(total, new(big.Int).Quo(dn, big.NewInt(div)))
		} else {
			total.Add(total, dn)
		}
		if !total.IsInt64() {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "long overflow"}
		}
		return total.Int64(), nil
	}
	switch unit {
	case "NANOS":
		return exactBigUnitDiff(1_000_000_000, 1)
	case "MICROS":
		return exactBigUnitDiff(1_000_000, 1_000)
	case "MILLIS":
		return exactBigUnitDiff(1_000, 1_000_000)
	case "SECONDS":
		ds, _ := exactSecDiff()
		return ds, nil
	case "MINUTES":
		ds, _ := exactSecDiff()
		return ds / 60, nil
	case "HOURS":
		ds, _ := exactSecDiff()
		return ds / 3600, nil
	case "HALF_DAYS":
		ds, _ := exactSecDiff()
		return ds / (12 * 3600), nil
	case "DAYS", "WEEKS":
		if t1.Location() != nil {
			t2 = t2.In(t1.Location())
		}
		// Exact calendar day difference via epoch-day formula (no 292-year time.Duration overflow),
		// with truncation toward zero based on time-of-day matching java.time.ChronoUnit.DAYS.between.
		days := epochDayPainless(t2) - epochDayPainless(t1)
		n1, n2 := todNanosPainless(t1), todNanosPainless(t2)
		if days > 0 && n2 < n1 {
			days--
		} else if days < 0 && n2 > n1 {
			days++
		}
		if unit == "WEEKS" {
			return days / 7, nil
		}
		return days, nil
	case "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA":
		if t1.Location() != nil {
			t2 = t2.In(t1.Location())
		}
		d1 := time.Date(t1.Year(), t1.Month(), t1.Day(), 0, 0, 0, 0, time.UTC)
		d2 := time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
		n1, n2 := todNanosPainless(t1), todNanosPainless(t2)
		if d2.After(d1) && n2 < n1 {
			d2 = d2.AddDate(0, 0, -1)
		} else if d2.Before(d1) && n2 > n1 {
			d2 = d2.AddDate(0, 0, 1)
		}
		p := evalLocalDateUntilPeriodPainless(d1, d2)
		totalM := int64(p.years)*12 + int64(p.months)
		switch unit {
		case "MONTHS":
			return totalM, nil
		case "YEARS":
			return totalM / 12, nil
		case "DECADES":
			return totalM / 120, nil
		case "CENTURIES":
			return totalM / 1200, nil
		case "MILLENNIA":
			return totalM / 12000, nil
		}
	}
	return 0, nil
}

func evalLocalDateDatesUntilPainless(recVal, endVal, stepVal any, budget *evalBudget) ([]any, error) {
	t1, ok1 := parsePainlessDateTime(recVal)
	t2, ok2 := parsePainlessDateTime(endVal)
	if !ok1 || !ok2 {
		return []any{}, nil
	}
	d1 := time.Date(t1.Year(), t1.Month(), t1.Day(), 0, 0, 0, 0, time.UTC)
	d2 := time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
	if d2.Before(d1) {
		return nil, fmt.Errorf("IllegalArgumentException: %s < %s", d2.Format("2006-01-02"), d1.Format("2006-01-02"))
	}
	const maxDates = 10000
	if budget != nil {
		if err := budget.step(); err != nil {
			return nil, err
		}
	}
	if stepVal == nil {
		out := []any{}
		for cur := d1; cur.Before(d2) && len(out) < maxDates; cur = cur.AddDate(0, 0, 1) {
			if budget != nil {
				if err := budget.step(); err != nil {
					return nil, err
				}
			}
			ds := cur.Format("2006-01-02")
			if err := recordAllocatedElementsRound61(budget, 1); err != nil {
				return nil, err
			}
			if err := chargeBoundedStringAllocationR84(budget, len(ds), "LocalDate.datesUntil"); err != nil {
				return nil, err
			}
			out = append(out, ds)
		}
		return out, nil
	}
	var per painlessPeriod
	switch p := stepVal.(type) {
	case painlessPeriod:
		per = p
	case string:
		if parsed, okP := parseISO8601PeriodPainless(p); okP {
			per = parsed
		}
	}
	totalMonths := per.years*12 + per.months
	if (totalMonths == 0 && per.days == 0) || totalMonths < 0 || per.days < 0 {
		return nil, fmt.Errorf("IllegalArgumentException: step is zero or negative")
	}
	out := []any{}
	for stepIdx := 0; len(out) < maxDates; stepIdx++ {
		cur := addMonthsClampedPainless(d1, totalMonths*stepIdx).AddDate(0, 0, per.days*stepIdx)
		if !cur.Before(d2) {
			break
		}
		if budget != nil {
			if err := budget.step(); err != nil {
				return nil, err
			}
		}
		ds := cur.Format("2006-01-02")
		if err := recordAllocatedElementsRound61(budget, 1); err != nil {
			return nil, err
		}
		if err := chargeBoundedStringAllocationR84(budget, len(ds), "LocalDate.datesUntil"); err != nil {
			return nil, err
		}
		out = append(out, ds)
	}
	return out, nil
}

// Non-digit sentinels for Java day-of-year D (1..366 unpadded), DD (2+ digit zero-padded),
// single H (0..23 unpadded), and un-dotted fractional S+ (1..9 digits),
// which Go's time package lacks natively.
const (
	painlessDayOfYear1TokenR89 = "\x01DOYA\x01"
	painlessDayOfYear2TokenR89 = "\x01DOYB\x01"
	painlessHour24TokenR94     = "\x01HRA\x01"
	painlessFracSecPrefixR94   = "\x01FRAC"
)

func painlessFracSecTokenR94(n int) string {
	const digitLetters = "ABCDEFGHI"
	if n < 1 {
		n = 1
	} else if n > len(digitLetters) {
		n = len(digitLetters)
	}
	return painlessFracSecPrefixR94 + digitLetters[n-1:n] + "\x01"
}

func matchFracSecTokenR94(s string) (digits int, tokenLen int, ok bool) {
	if len(s) >= len(painlessFracSecPrefixR94)+2 &&
		strings.HasPrefix(s, painlessFracSecPrefixR94) &&
		s[len(painlessFracSecPrefixR94)] >= 'A' &&
		s[len(painlessFracSecPrefixR94)] <= 'I' &&
		s[len(painlessFracSecPrefixR94)+1] == '\x01' {
		return int(s[len(painlessFracSecPrefixR94)]-'A') + 1, len(painlessFracSecPrefixR94) + 2, true
	}
	return 0, 0, false
}

func hasPainlessSentinelTokenR94(s string) bool {
	return strings.Contains(s, "\x01DOY") || strings.Contains(s, painlessHour24TokenR94) || strings.Contains(s, painlessFracSecPrefixR94)
}

func formatTimeWithPainlessLayoutR89(tm time.Time, layout string) string {
	out := tm.Format(layout)
	if !hasPainlessSentinelTokenR94(out) {
		return out
	}
	if strings.Contains(out, "\x01DOY") {
		yd := tm.YearDay()
		out = strings.ReplaceAll(out, painlessDayOfYear1TokenR89, strconv.Itoa(yd))
		out = strings.ReplaceAll(out, painlessDayOfYear2TokenR89, fmt.Sprintf("%02d", yd))
	}
	if strings.Contains(out, painlessHour24TokenR94) {
		out = strings.ReplaceAll(out, painlessHour24TokenR94, strconv.Itoa(tm.Hour()))
	}
	if strings.Contains(out, painlessFracSecPrefixR94) {
		ns := fmt.Sprintf("%09d", tm.Nanosecond())
		for n := 1; n <= 9; n++ {
			tok := painlessFracSecTokenR94(n)
			if strings.Contains(out, tok) {
				out = strings.ReplaceAll(out, tok, ns[:n])
			}
		}
	}
	return out
}

func buildPainlessSentinelRegexR94(layout string) (pat string, groupIdx int, kind string, fracDigits int, ok bool) {
	var rb strings.Builder
	rb.WriteByte('^')
	curGroupIdx := 0
	found := false
	curGroup := 0
	for i := 0; i < len(layout); {
		if nFrac, tokLen, isFrac := matchFracSecTokenR94(layout[i:]); isFrac {
			curGroupIdx++
			if !found {
				curGroup = curGroupIdx
				kind = "frac"
				fracDigits = nFrac
				found = true
				fmt.Fprintf(&rb, `(\d{%d})`, nFrac)
			} else {
				fmt.Fprintf(&rb, `\d{%d}`, nFrac)
			}
			i += tokLen
			continue
		}
		switch {
		case strings.HasPrefix(layout[i:], painlessDayOfYear1TokenR89):
			curGroupIdx++
			if !found {
				curGroup = curGroupIdx
				kind = "doy1"
				found = true
				rb.WriteString(`(\d{1,3})`)
			} else {
				rb.WriteString(`\d{1,3}`)
			}
			i += len(painlessDayOfYear1TokenR89)
		case strings.HasPrefix(layout[i:], painlessDayOfYear2TokenR89):
			curGroupIdx++
			if !found {
				curGroup = curGroupIdx
				kind = "doy2"
				found = true
				rb.WriteString(`(\d{2,3})`)
			} else {
				rb.WriteString(`\d{2,3}`)
			}
			i += len(painlessDayOfYear2TokenR89)
		case strings.HasPrefix(layout[i:], painlessHour24TokenR94):
			curGroupIdx++
			if !found {
				curGroup = curGroupIdx
				kind = "hr1"
				found = true
				rb.WriteString(`(\d{1,2})`)
			} else {
				rb.WriteString(`\d{1,2}`)
			}
			i += len(painlessHour24TokenR94)
		case strings.HasPrefix(layout[i:], "Z07:00:00"):
			rb.WriteString(`(?:Z|[+-]\d{2}:\d{2}(?::\d{2})?)`)
			i += len("Z07:00:00")
		case strings.HasPrefix(layout[i:], "-07:00:00"):
			rb.WriteString(`[+-]\d{2}:\d{2}(?::\d{2})?`)
			i += len("-07:00:00")
		case strings.HasPrefix(layout[i:], "Z07:00"):
			rb.WriteString(`(?:Z|[+-]\d{2}:\d{2})`)
			i += len("Z07:00")
		case strings.HasPrefix(layout[i:], "-07:00"):
			rb.WriteString(`[+-]\d{2}:\d{2}`)
			i += len("-07:00")
		case strings.HasPrefix(layout[i:], "Z0700"):
			rb.WriteString(`(?:Z|[+-]\d{4})`)
			i += len("Z0700")
		case strings.HasPrefix(layout[i:], "-0700"):
			rb.WriteString(`[+-]\d{4}`)
			i += len("-0700")
		case strings.HasPrefix(layout[i:], "Z07"):
			rb.WriteString(`(?:Z|[+-]\d{2})`)
			i += len("Z07")
		case strings.HasPrefix(layout[i:], "-07"):
			rb.WriteString(`[+-]\d{2}`)
			i += len("-07")
		case strings.HasPrefix(layout[i:], "2006"):
			rb.WriteString(`\d{4}`)
			i += 4
		case strings.HasPrefix(layout[i:], "002"):
			rb.WriteString(`\d{3}`)
			i += 3
		case strings.HasPrefix(layout[i:], "15"), strings.HasPrefix(layout[i:], "01"),
			strings.HasPrefix(layout[i:], "02"), strings.HasPrefix(layout[i:], "03"),
			strings.HasPrefix(layout[i:], "04"), strings.HasPrefix(layout[i:], "05"),
			strings.HasPrefix(layout[i:], "06"):
			rb.WriteString(`\d{2}`)
			i += 2
		case strings.HasPrefix(layout[i:], "January"):
			rb.WriteString(`[A-Za-z]+`)
			i += len("January")
		case strings.HasPrefix(layout[i:], "Monday"):
			rb.WriteString(`[A-Za-z]+`)
			i += len("Monday")
		case strings.HasPrefix(layout[i:], "Jan"), strings.HasPrefix(layout[i:], "Mon"):
			rb.WriteString(`[A-Za-z]{3}`)
			i += 3
		case strings.HasPrefix(layout[i:], "PM"):
			rb.WriteString(`[AP]M`)
			i += 2
		case strings.HasPrefix(layout[i:], "MST"):
			rb.WriteString(`[A-Za-z0-9_+\-/]+`)
			i += 3
		case layout[i] == '1' || layout[i] == '2' || layout[i] == '3' || layout[i] == '4' || layout[i] == '5':
			rb.WriteString(`\d{1,2}`)
			i++
		case layout[i] == '0':
			rb.WriteString(`\d`)
			i++
		default:
			rb.WriteString(regexp.QuoteMeta(layout[i : i+1]))
			i++
		}
	}
	rb.WriteByte('$')
	return rb.String(), curGroup, kind, fracDigits, found
}

func buildPainlessDOYRegexR89(layout string) (string, int, bool) {
	pat, groupIdx, kind, _, ok := buildPainlessSentinelRegexR94(layout)
	if !ok || (kind != "doy1" && kind != "doy2") {
		return pat, 0, false
	}
	return pat, groupIdx, true
}

const maxDOYTokensPerLayoutR90 = 4

func parseTimeWithPainlessLayoutBudgetedR90(layout, value string, loc *time.Location, budget *evalBudget) (time.Time, error) {
	if budget != nil {
		if err := budget.step(); err != nil {
			return time.Time{}, err
		}
	}
	if !hasPainlessSentinelTokenR94(layout) {
		if loc != nil {
			return time.ParseInLocation(layout, value, loc)
		}
		return time.Parse(layout, value)
	}
	normLayout := layout
	normVal := value
	doyCount := 0
	for iter := 0; hasPainlessSentinelTokenR94(normLayout); iter++ {
		if iter >= maxDOYTokensPerLayoutR90*2 {
			return time.Time{}, fmt.Errorf("layout contains too many sentinel tokens (max %d)", maxDOYTokensPerLayoutR90*2)
		}
		if budget != nil && iter > 0 {
			if err := budget.step(); err != nil {
				return time.Time{}, err
			}
		}
		pat, groupIdx, kind, fracDigits, ok := buildPainlessSentinelRegexR94(normLayout)
		if !ok {
			break
		}
		re, err := saferegex.Compile(pat)
		if err != nil {
			return time.Time{}, err
		}
		locs := re.FindStringSubmatchIndex(normVal)
		if locs == nil || len(locs) < (groupIdx+1)*2 {
			return time.Time{}, fmt.Errorf("cannot parse %q with sentinel layout", value)
		}
		sStart, sEnd := locs[groupIdx*2], locs[groupIdx*2+1]
		switch kind {
		case "doy1", "doy2":
			doyCount++
			if doyCount > maxDOYTokensPerLayoutR90 {
				return time.Time{}, fmt.Errorf("layout contains too many day-of-year tokens (max %d)", maxDOYTokensPerLayoutR90)
			}
			yd, err := strconv.Atoi(normVal[sStart:sEnd])
			if err != nil || yd < 1 || yd > 366 {
				return time.Time{}, fmt.Errorf("day-of-year %q out of range", normVal[sStart:sEnd])
			}
			normVal = normVal[:sStart] + fmt.Sprintf("%03d", yd) + normVal[sEnd:]
			if kind == "doy1" {
				normLayout = strings.Replace(normLayout, painlessDayOfYear1TokenR89, "002", 1)
			} else {
				normLayout = strings.Replace(normLayout, painlessDayOfYear2TokenR89, "002", 1)
			}
		case "hr1":
			hr, err := strconv.Atoi(normVal[sStart:sEnd])
			if err != nil || hr < 0 || hr > 23 {
				return time.Time{}, fmt.Errorf("hour-of-day %q out of range", normVal[sStart:sEnd])
			}
			normVal = normVal[:sStart] + fmt.Sprintf("%02d", hr) + normVal[sEnd:]
			normLayout = strings.Replace(normLayout, painlessHour24TokenR94, "15", 1)
		case "frac":
			normVal = normVal[:sStart] + "." + normVal[sStart:sEnd] + normVal[sEnd:]
			normLayout = strings.Replace(normLayout, painlessFracSecTokenR94(fracDigits), "."+strings.Repeat("0", fracDigits), 1)
		}
	}
	if loc != nil {
		return time.ParseInLocation(normLayout, normVal, loc)
	}
	return time.Parse(normLayout, normVal)
}
