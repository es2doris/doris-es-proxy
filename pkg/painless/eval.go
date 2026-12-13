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
	"bytes"
	"crypto/md5"  // #nosec G501 -- Painless Digest.md5 compatibility
	"crypto/sha1" // #nosec G505 -- Painless Digest.sha1 compatibility
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

var (
	errPainlessReturn   = errors.New("painless_return")
	errPainlessBreak    = errors.New("painless_break")
	errPainlessContinue = errors.New("painless_continue")
	errPainlessYield    = errors.New("painless_yield")
)

type painlessLabeledJumpError struct {
	label   string
	isBreak bool
}

func (e *painlessLabeledJumpError) Error() string {
	if e.isBreak {
		return "painless_labeled_break:" + e.label
	}
	return "painless_labeled_continue:" + e.label
}

type painlessEmptyOptionalType struct{}

func (painlessEmptyOptionalType) String() string {
	return "Optional.empty"
}

var painlessEmptyOptional = painlessEmptyOptionalType{}

func isEmptyOptionalOrNilPainless(v any) bool {
	if v == nil || v == painlessEmptyOptional {
		return true
	}
	if opt, ok := v.(*painlessOptional); ok {
		return opt == nil || !opt.present
	}
	return false
}

func unwrapPainlessInternalValue(v any) any {
	if v == painlessEmptyOptional {
		return nil
	}
	switch tv := v.(type) {
	case *painlessOptional:
		if tv == nil || !tv.present {
			return nil
		}
		return unwrapPainlessInternalValue(tv.val)
	case *painlessOffsetTime:
		if tv == nil {
			return nil
		}
		return tv.String()
	case *painlessURI:
		if tv == nil {
			return nil
		}
		return tv.String()
	case *painlessURL:
		if tv == nil {
			return nil
		}
		return tv.String()
	case *painlessBigInteger:
		if tv == nil || tv.val == nil {
			return int64(0)
		}
		if tv.val.IsInt64() {
			return tv.val.Int64()
		}
		return tv.val.String()
	case []any:
		changed := false
		for _, elem := range tv {
			if elem == painlessEmptyOptional {
				changed = true
				break
			}
			switch elem.(type) {
			case *painlessBigInteger, *painlessOptional, *painlessOffsetTime, *painlessURI, *painlessURL:
				changed = true
			}
			if changed {
				break
			}
		}
		if !changed {
			return tv
		}
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = unwrapPainlessInternalValue(elem)
		}
		return out
	}
	return v
}

func unwrapEmptyOptionalPainless(v any) any {
	return unwrapPainlessInternalValue(v)
}

// painlessHexFormat represents a java.util.HexFormat instance in Painless.
type painlessHexFormat struct {
	delimiter string
	prefix    string
	suffix    string
	upperCase bool
}

func (hf painlessHexFormat) String() string {
	uc := "false"
	if hf.upperCase {
		uc = "true"
	}
	return fmt.Sprintf("uppercase: %s, delimiter: %q, prefix: %q, suffix: %q", uc, hf.delimiter, hf.prefix, hf.suffix)
}

// painlessYear represents a java.time.Year value in Painless.
type painlessYear struct {
	year int64
}

func (y painlessYear) String() string {
	return strconv.FormatInt(y.year, 10)
}

func (y painlessYear) getValue() int64 {
	return y.year
}

func (y painlessYear) isLeap() bool {
	return isLeapYearPainless(int(y.year))
}

func (y painlessYear) length() int64 {
	if y.isLeap() {
		return 366
	}
	return 365
}

func (y painlessYear) atDay(day int) string {
	maxDay := int(y.length())
	if day < 1 {
		day = 1
	} else if day > maxDay {
		day = maxDay
	}
	tm := time.Date(int(y.year), 1, day, 0, 0, 0, 0, time.UTC)
	return tm.Format("2006-01-02")
}

func (y painlessYear) atMonth(month int) string {
	if month < 1 {
		month = 1
	} else if month > 12 {
		month = 12
	}
	return fmt.Sprintf("%04d-%02d", y.year, month)
}

func (y painlessYear) atMonthDay(md painlessMonthDay) string {
	maxDay := maxDaysInMonthPainless(md.month, y.isLeap())
	d := md.day
	if d > maxDay {
		d = maxDay
	}
	if d < 1 {
		d = 1
	}
	return fmt.Sprintf("%04d-%02d-%02d", y.year, md.month, d)
}

func isLeapYearPainless(year int) bool {
	return (year%4 == 0 && year%100 != 0) || (year%400 == 0)
}

// painlessMonthDay represents a java.time.MonthDay value in Painless.
type painlessMonthDay struct {
	month int
	day   int
}

func (md painlessMonthDay) String() string {
	return fmt.Sprintf("--%02d-%02d", md.month, md.day)
}

func (md painlessMonthDay) getMonth() string {
	if md.month >= 1 && md.month <= 12 {
		return strings.ToUpper(time.Month(md.month).String())
	}
	return "JANUARY"
}

func (md painlessMonthDay) getMonthValue() int64 {
	return int64(md.month)
}

func (md painlessMonthDay) getDayOfMonth() int64 {
	return int64(md.day)
}

func (md painlessMonthDay) atYear(year int) string {
	maxDay := maxDaysInMonthPainless(md.month, isLeapYearPainless(year))
	d := md.day
	if d > maxDay {
		d = maxDay
	}
	if d < 1 {
		d = 1
	}
	return fmt.Sprintf("%04d-%02d-%02d", year, md.month, d)
}

func (md painlessMonthDay) isValidYear(year int) bool {
	if md.month == 2 && md.day == 29 {
		return isLeapYearPainless(year)
	}
	return md.month >= 1 && md.month <= 12 && md.day >= 1 && md.day <= maxDaysInMonthPainless(md.month, true)
}

func (md painlessMonthDay) withMonth(month int) painlessMonthDay {
	if month < 1 {
		month = 1
	} else if month > 12 {
		month = 12
	}
	maxD := maxDaysInMonthPainless(month, true)
	d := md.day
	if d > maxD {
		d = maxD
	}
	return painlessMonthDay{month: month, day: d}
}

func (md painlessMonthDay) withDayOfMonth(day int) painlessMonthDay {
	maxD := maxDaysInMonthPainless(md.month, true)
	if day < 1 {
		day = 1
	} else if day > maxD {
		day = maxD
	}
	return painlessMonthDay{month: md.month, day: day}
}

func maxDaysInMonthPainless(month int, leapYear bool) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if leapYear {
			return 29
		}
		return 28
	default:
		return 31
	}
}

func parseMonthNumberPainless(v any) (int, bool) {
	if iv, ok := toInt64Painless(v); ok && iv >= 1 && iv <= 12 {
		return int(iv), true
	}
	if s, ok := v.(string); ok {
		s = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(s, "Month.")))
		switch s {
		case "JANUARY":
			return 1, true
		case "FEBRUARY":
			return 2, true
		case "MARCH":
			return 3, true
		case "APRIL":
			return 4, true
		case "MAY":
			return 5, true
		case "JUNE":
			return 6, true
		case "JULY":
			return 7, true
		case "AUGUST":
			return 8, true
		case "SEPTEMBER":
			return 9, true
		case "OCTOBER":
			return 10, true
		case "NOVEMBER":
			return 11, true
		case "DECEMBER":
			return 12, true
		}
	}
	return 0, false
}

// painlessChronoField represents a java.time.temporal.ChronoField constant in Painless.
type painlessChronoField string

func (cf painlessChronoField) String() string {
	return string(cf)
}

func parseChronoFieldArgPainless(argVal any) (painlessChronoField, bool) {
	if cf, ok := argVal.(painlessChronoField); ok {
		return cf, true
	}
	if s, ok := argVal.(string); ok && strings.HasPrefix(s, "ChronoField.") {
		return painlessChronoField(strings.TrimPrefix(s, "ChronoField.")), true
	}
	return "", false
}

func classifyTemporalStringKindPainless(s string) string {
	s = strings.TrimSpace(s)
	if len(s) == 7 && s[4] == '-' {
		return "YearMonth"
	}
	if len(s) == 10 && s[4] == '-' && s[7] == '-' {
		return "LocalDate"
	}
	if !strings.Contains(s, "-") && strings.Contains(s, ":") {
		return "LocalTime"
	}
	if strings.Contains(s, "[") && strings.HasSuffix(s, "]") {
		return "ZonedDateTime"
	}
	if strings.HasSuffix(s, "Z") || strings.Contains(s, "+") || (strings.Contains(s, "T") && strings.LastIndexByte(s, '-') > 10) {
		return "ZonedDateTime"
	}
	return "LocalDateTime"
}

func parseChronoUnitArgPainless(argVal any, argExpr string) (string, bool) {
	if s, ok := argVal.(string); ok {
		u := strings.ToUpper(strings.TrimSpace(s))
		u = strings.TrimPrefix(u, "CHRONOUNIT.")
		switch u {
		case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS",
			"DAYS", "WEEKS", "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS", "FOREVER":
			return u, true
		}
	}
	ae := strings.TrimSpace(argExpr)
	if idx := strings.LastIndex(ae, "ChronoUnit."); idx >= 0 {
		u := strings.ToUpper(strings.TrimSpace(ae[idx+len("ChronoUnit."):]))
		switch u {
		case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS",
			"DAYS", "WEEKS", "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS", "FOREVER":
			return u, true
		}
	}
	return "", false
}

func evalIsSupportedChronoUnitPainless(recVal any, recExpr, unit string) bool {
	unit = strings.ToUpper(strings.TrimSpace(unit))
	if unit == "FOREVER" {
		return false
	}
	switch tv := recVal.(type) {
	case painlessYear:
		switch unit {
		case "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS":
			return true
		}
		return false
	case painlessMonthDay:
		return false
	case *painlessOffsetTime:
		switch unit {
		case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS":
			return true
		}
		return false
	case string:
		if _, ok := parsePainlessDateTime(tv); !ok {
			return false
		}
		reTrim := strings.TrimSpace(recExpr)
		if strings.HasPrefix(reTrim, "Instant.") || strings.Contains(reTrim, ".toInstant(") {
			switch unit {
			case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS", "DAYS":
				return true
			}
			return false
		}
		kind := classifyTemporalStringKindPainless(tv)
		switch kind {
		case "YearMonth":
			switch unit {
			case "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS":
				return true
			}
			return false
		case "LocalDate":
			switch unit {
			case "DAYS", "WEEKS", "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS":
				return true
			}
			return false
		case "LocalTime":
			switch unit {
			case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS":
				return true
			}
			return false
		default:
			switch unit {
			case "NANOS", "MICROS", "MILLIS", "SECONDS", "MINUTES", "HOURS", "HALF_DAYS",
				"DAYS", "WEEKS", "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA", "ERAS":
				return true
			}
			return false
		}
	}
	return false
}

func evalIsSupportedChronoFieldPainless(recVal any, cf painlessChronoField) bool {
	field := strings.ToUpper(string(cf))
	switch tv := recVal.(type) {
	case painlessYear:
		switch field {
		case "YEAR", "YEAR_OF_ERA", "ERA":
			return true
		}
		return false
	case painlessMonthDay:
		switch field {
		case "MONTH_OF_YEAR", "DAY_OF_MONTH":
			return true
		}
		return false
	case *painlessOffsetTime:
		if tv == nil {
			return false
		}
		switch field {
		case "HOUR_OF_DAY", "CLOCK_HOUR_OF_DAY", "HOUR_OF_AMPM", "CLOCK_HOUR_OF_AMPM", "AMPM_OF_DAY",
			"MINUTE_OF_HOUR", "MINUTE_OF_DAY", "SECOND_OF_MINUTE", "SECOND_OF_DAY",
			"MILLI_OF_SECOND", "MILLI_OF_DAY", "MICRO_OF_SECOND", "MICRO_OF_DAY",
			"NANO_OF_SECOND", "NANO_OF_DAY", "OFFSET_SECONDS":
			return true
		}
		return false
	case string:
		if _, ok := parsePainlessDateTime(tv); !ok {
			return false
		}
		kind := classifyTemporalStringKindPainless(tv)
		switch kind {
		case "YearMonth":
			switch field {
			case "YEAR", "YEAR_OF_ERA", "ERA", "MONTH_OF_YEAR", "PROLEPTIC_MONTH":
				return true
			}
			return false
		case "LocalDate":
			switch field {
			case "YEAR", "YEAR_OF_ERA", "ERA", "MONTH_OF_YEAR", "PROLEPTIC_MONTH",
				"DAY_OF_MONTH", "DAY_OF_YEAR", "DAY_OF_WEEK", "EPOCH_DAY",
				"ALIGNED_DAY_OF_WEEK_IN_MONTH", "ALIGNED_DAY_OF_WEEK_IN_YEAR",
				"ALIGNED_WEEK_OF_MONTH", "ALIGNED_WEEK_OF_YEAR":
				return true
			}
			return false
		case "LocalTime":
			switch field {
			case "HOUR_OF_DAY", "CLOCK_HOUR_OF_DAY", "HOUR_OF_AMPM", "CLOCK_HOUR_OF_AMPM", "AMPM_OF_DAY",
				"MINUTE_OF_HOUR", "MINUTE_OF_DAY", "SECOND_OF_MINUTE", "SECOND_OF_DAY",
				"MILLI_OF_SECOND", "MILLI_OF_DAY", "MICRO_OF_SECOND", "MICRO_OF_DAY",
				"NANO_OF_SECOND", "NANO_OF_DAY":
				return true
			}
			return false
		case "LocalDateTime":
			return field != "INSTANT_SECONDS" && field != "OFFSET_SECONDS"
		default:
			return true
		}
	case time.Time:
		return true
	}
	return false
}

func evalGetChronoFieldPainless(recVal any, cf painlessChronoField) (int64, error) {
	field := strings.ToUpper(string(cf))
	if ot, ok := recVal.(*painlessOffsetTime); ok && ot != nil {
		switch field {
		case "HOUR_OF_DAY":
			return int64(ot.hour), nil
		case "CLOCK_HOUR_OF_DAY":
			if ot.hour == 0 {
				return 24, nil
			}
			return int64(ot.hour), nil
		case "HOUR_OF_AMPM":
			return int64(ot.hour % 12), nil
		case "CLOCK_HOUR_OF_AMPM":
			h := ot.hour % 12
			if h == 0 {
				return 12, nil
			}
			return int64(h), nil
		case "AMPM_OF_DAY":
			if ot.hour >= 12 {
				return 1, nil
			}
			return 0, nil
		case "MINUTE_OF_HOUR":
			return int64(ot.minute), nil
		case "MINUTE_OF_DAY":
			return int64(ot.hour*60 + ot.minute), nil
		case "SECOND_OF_MINUTE":
			return int64(ot.second), nil
		case "SECOND_OF_DAY":
			return int64(ot.hour*3600 + ot.minute*60 + ot.second), nil
		case "MILLI_OF_SECOND":
			return int64(ot.nano / 1_000_000), nil
		case "MILLI_OF_DAY":
			return int64(ot.hour*3600+ot.minute*60+ot.second)*1_000 + int64(ot.nano/1_000_000), nil
		case "MICRO_OF_SECOND":
			return int64(ot.nano / 1_000), nil
		case "MICRO_OF_DAY":
			return int64(ot.hour*3600+ot.minute*60+ot.second)*1_000_000 + int64(ot.nano/1_000), nil
		case "NANO_OF_SECOND":
			return int64(ot.nano), nil
		case "NANO_OF_DAY":
			return int64(ot.hour*3600+ot.minute*60+ot.second)*1_000_000_000 + int64(ot.nano), nil
		case "OFFSET_SECONDS":
			return int64(ot.offsetSeconds), nil
		default:
			return 0, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
	}
	if yr, ok := recVal.(painlessYear); ok {
		switch field {
		case "YEAR":
			return yr.year, nil
		case "YEAR_OF_ERA":
			if yr.year >= 1 {
				return yr.year, nil
			}
			return 1 - yr.year, nil
		case "ERA":
			if yr.year >= 1 {
				return 1, nil
			}
			return 0, nil
		default:
			return 0, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
	}
	if md, ok := recVal.(painlessMonthDay); ok {
		switch field {
		case "MONTH_OF_YEAR":
			return int64(md.month), nil
		case "DAY_OF_MONTH":
			return int64(md.day), nil
		default:
			return 0, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
	}
	tm, ok := parsePainlessDateTime(recVal)
	if !ok {
		return 0, nil
	}
	if s, isStr := recVal.(string); isStr && !evalIsSupportedChronoFieldPainless(s, cf) {
		return 0, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
	}
	switch field {
	case "YEAR":
		return int64(tm.Year()), nil
	case "YEAR_OF_ERA":
		if tm.Year() >= 1 {
			return int64(tm.Year()), nil
		}
		return int64(1 - tm.Year()), nil
	case "ERA":
		if tm.Year() >= 1 {
			return 1, nil
		}
		return 0, nil
	case "MONTH_OF_YEAR":
		return int64(tm.Month()), nil
	case "PROLEPTIC_MONTH":
		return int64(tm.Year())*12 + int64(tm.Month()) - 1, nil
	case "DAY_OF_MONTH":
		return int64(tm.Day()), nil
	case "DAY_OF_YEAR":
		return int64(tm.YearDay()), nil
	case "DAY_OF_WEEK":
		dow := int64(tm.Weekday())
		if dow == 0 {
			dow = 7
		}
		return dow, nil
	case "ALIGNED_DAY_OF_WEEK_IN_MONTH":
		return int64((tm.Day()-1)%7 + 1), nil
	case "ALIGNED_DAY_OF_WEEK_IN_YEAR":
		return int64((tm.YearDay()-1)%7 + 1), nil
	case "ALIGNED_WEEK_OF_MONTH":
		return int64((tm.Day()-1)/7 + 1), nil
	case "ALIGNED_WEEK_OF_YEAR":
		return int64((tm.YearDay()-1)/7 + 1), nil
	case "EPOCH_DAY":
		return time.Date(tm.Year(), tm.Month(), tm.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400, nil
	case "HOUR_OF_DAY":
		return int64(tm.Hour()), nil
	case "CLOCK_HOUR_OF_DAY":
		if tm.Hour() == 0 {
			return 24, nil
		}
		return int64(tm.Hour()), nil
	case "HOUR_OF_AMPM":
		return int64(tm.Hour() % 12), nil
	case "CLOCK_HOUR_OF_AMPM":
		h := tm.Hour() % 12
		if h == 0 {
			return 12, nil
		}
		return int64(h), nil
	case "AMPM_OF_DAY":
		if tm.Hour() >= 12 {
			return 1, nil
		}
		return 0, nil
	case "MINUTE_OF_HOUR":
		return int64(tm.Minute()), nil
	case "MINUTE_OF_DAY":
		return int64(tm.Hour()*60 + tm.Minute()), nil
	case "SECOND_OF_MINUTE":
		return int64(tm.Second()), nil
	case "SECOND_OF_DAY":
		return int64(tm.Hour()*3600 + tm.Minute()*60 + tm.Second()), nil
	case "MILLI_OF_SECOND":
		return int64(tm.Nanosecond() / 1_000_000), nil
	case "MILLI_OF_DAY":
		return int64(tm.Hour()*3600+tm.Minute()*60+tm.Second())*1_000 + int64(tm.Nanosecond()/1_000_000), nil
	case "MICRO_OF_SECOND":
		return int64(tm.Nanosecond() / 1_000), nil
	case "MICRO_OF_DAY":
		return int64(tm.Hour()*3600+tm.Minute()*60+tm.Second())*1_000_000 + int64(tm.Nanosecond()/1_000), nil
	case "NANO_OF_SECOND":
		return int64(tm.Nanosecond()), nil
	case "NANO_OF_DAY":
		return int64(tm.Hour()*3600+tm.Minute()*60+tm.Second())*1_000_000_000 + int64(tm.Nanosecond()), nil
	case "INSTANT_SECONDS":
		return tm.Unix(), nil
	case "OFFSET_SECONDS":
		_, off := tm.Zone()
		return int64(off), nil
	}
	return 0, nil
}

func evalWithChronoFieldPainless(recVal any, cf painlessChronoField, newVal int64) (any, error) {
	field := strings.ToUpper(string(cf))
	if !evalIsSupportedChronoFieldPainless(recVal, cf) {
		return recVal, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
	}
	if err := validateChronoFieldValuePainless(cf, newVal); err != nil {
		return recVal, err
	}
	if ot, ok := recVal.(*painlessOffsetTime); ok && ot != nil {
		h, m, s, n, off := ot.hour, ot.minute, ot.second, ot.nano, ot.offsetSeconds
		switch field {
		case "HOUR_OF_DAY":
			h = int(newVal)
		case "CLOCK_HOUR_OF_DAY":
			if newVal == 24 {
				h = 0
			} else {
				h = int(newVal)
			}
		case "HOUR_OF_AMPM":
			h = (h/12)*12 + int(newVal)
		case "CLOCK_HOUR_OF_AMPM":
			v := int(newVal)
			if v == 12 {
				v = 0
			}
			h = (h/12)*12 + v
		case "AMPM_OF_DAY":
			h = (h % 12) + int(newVal)*12
		case "MINUTE_OF_HOUR":
			m = int(newVal)
		case "MINUTE_OF_DAY":
			h = int(newVal / 60)
			m = int(newVal % 60)
		case "SECOND_OF_MINUTE":
			s = int(newVal)
		case "SECOND_OF_DAY":
			h = int(newVal / 3600)
			m = int((newVal % 3600) / 60)
			s = int(newVal % 60)
		case "MILLI_OF_SECOND":
			n = int(newVal) * 1_000_000
		case "MILLI_OF_DAY":
			return newPainlessOffsetTime(int(newVal/3_600_000), int((newVal%3_600_000)/60_000), int((newVal%60_000)/1_000), int((newVal%1_000)*1_000_000), off)
		case "MICRO_OF_SECOND":
			n = int(newVal) * 1_000
		case "MICRO_OF_DAY":
			return newPainlessOffsetTime(int(newVal/3_600_000_000), int((newVal%3_600_000_000)/60_000_000), int((newVal%60_000_000)/1_000_000), int((newVal%1_000_000)*1_000), off)
		case "NANO_OF_SECOND":
			n = int(newVal)
		case "NANO_OF_DAY":
			secOfDay := int(newVal / 1_000_000_000)
			return newPainlessOffsetTime(secOfDay/3600, (secOfDay%3600)/60, secOfDay%60, int(newVal%1_000_000_000), off)
		case "OFFSET_SECONDS":
			off = int(newVal)
		default:
			return nil, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
		return newPainlessOffsetTime(h, m, s, n, off)
	}
	if yr, ok := recVal.(painlessYear); ok {
		switch field {
		case "YEAR":
			return painlessYear{year: newVal}, nil
		case "YEAR_OF_ERA":
			if yr.year >= 1 {
				if newVal > 999_999_999 {
					return yr, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for YearOfEra: %d", newVal)}
				}
				return painlessYear{year: newVal}, nil
			}
			return painlessYear{year: 1 - newVal}, nil
		case "ERA":
			curEra := int64(0)
			if yr.year >= 1 {
				curEra = 1
			}
			if newVal == curEra {
				return yr, nil
			}
			newY := 1 - yr.year
			if newY < -999_999_999 || newY > 999_999_999 {
				return yr, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for Era: %d", newVal)}
			}
			return painlessYear{year: newY}, nil
		default:
			return yr, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
	}
	if md, ok := recVal.(painlessMonthDay); ok {
		switch field {
		case "MONTH_OF_YEAR":
			return md.withMonth(int(newVal)), nil
		case "DAY_OF_MONTH":
			maxD := daysInMonthPainless(2004, time.Month(md.month))
			if int(newVal) > maxD {
				return md, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for DayOfMonth: %d", newVal)}
			}
			return md.withDayOfMonth(int(newVal)), nil
		default:
			return md, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + field}
		}
	}
	tm, ok := parsePainlessDateTime(recVal)
	if !ok {
		return recVal, nil
	}
	y, m, d := tm.Year(), int(tm.Month()), tm.Day()
	hr, min, sec, nano := tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond()
	loc := tm.Location()
	clampMonthDay := false
	switch field {
	case "INSTANT_SECONDS":
		if s, isStr := recVal.(string); isStr {
			if _, zid, hasZ := extractBracketedZoneIDPainless(s); hasZ {
				if zLoc, okZ := loadStrictZoneLocationPainless(zid); okZ {
					loc = zLoc
				}
			}
		}
		nt := time.Unix(newVal, int64(nano)).In(loc)
		return formatDateLikeReceiverPainless(recVal, nt), nil
	case "OFFSET_SECONDS":
		hasNamedRegion := false
		if s, isStr := recVal.(string); isStr {
			if _, zid, hasZ := extractBracketedZoneIDPainless(s); hasZ {
				if _, okOff := parseZoneOffsetSecondsPainless(zid); !okOff {
					hasNamedRegion = true
				}
			}
		}
		if !hasNamedRegion {
			if newVal == 0 {
				loc = time.UTC
			} else {
				loc = time.FixedZone("", int(newVal))
			}
		}
	case "YEAR":
		y = int(newVal)
		clampMonthDay = true
	case "YEAR_OF_ERA":
		if tm.Year() >= 1 {
			if newVal > 999_999_999 {
				return recVal, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for YearOfEra: %d", newVal)}
			}
			y = int(newVal)
		} else {
			y = int(1 - newVal)
		}
		clampMonthDay = true
	case "ERA":
		curEra := int64(0)
		if tm.Year() >= 1 {
			curEra = 1
		}
		if newVal != curEra {
			newY := 1 - tm.Year()
			if newY < -999_999_999 || newY > 999_999_999 {
				return recVal, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for Era: %d", newVal)}
			}
			y = newY
			clampMonthDay = true
		}
	case "PROLEPTIC_MONTH":
		pmYear := newVal / 12
		pmRem := newVal % 12
		if pmRem < 0 {
			pmYear--
			pmRem += 12
		}
		y = int(pmYear)
		m = int(pmRem) + 1
		clampMonthDay = true
	case "MONTH_OF_YEAR":
		m = int(newVal)
		clampMonthDay = true
	case "EPOCH_DAY":
		edBase := time.Unix(newVal*86400, 0).UTC()
		y, m, d = edBase.Year(), int(edBase.Month()), edBase.Day()
	case "DAY_OF_YEAR":
		isLeap := (y%4 == 0 && y%100 != 0) || (y%400 == 0)
		if newVal == 366 && !isLeap {
			return recVal, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid date 'DayOfYear 366' as '%d' is not a leap year", y)}
		}
		base := time.Date(y, 1, int(newVal), 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "DAY_OF_MONTH":
		maxForMonth := daysInMonthPainless(y, time.Month(m))
		if int(newVal) > maxForMonth {
			return recVal, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid date for month %d day %d", m, newVal)}
		}
		d = int(newVal)
	case "DAY_OF_WEEK":
		curDow := int(tm.Weekday())
		if curDow == 0 {
			curDow = 7
		}
		base := time.Date(y, time.Month(m), d+(int(newVal)-curDow), 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "ALIGNED_DAY_OF_WEEK_IN_MONTH":
		cur := (d-1)%7 + 1
		base := time.Date(y, time.Month(m), d+(int(newVal)-cur), 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "ALIGNED_DAY_OF_WEEK_IN_YEAR":
		cur := (tm.YearDay()-1)%7 + 1
		base := time.Date(y, time.Month(m), d+(int(newVal)-cur), 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "ALIGNED_WEEK_OF_MONTH":
		cur := (d-1)/7 + 1
		base := time.Date(y, time.Month(m), d+(int(newVal)-cur)*7, 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "ALIGNED_WEEK_OF_YEAR":
		cur := (tm.YearDay()-1)/7 + 1
		base := time.Date(y, time.Month(m), d+(int(newVal)-cur)*7, 0, 0, 0, 0, time.UTC)
		y, m, d = base.Year(), int(base.Month()), base.Day()
	case "HOUR_OF_DAY":
		hr = int(newVal)
	case "CLOCK_HOUR_OF_DAY":
		if newVal == 24 {
			hr = 0
		} else {
			hr = int(newVal)
		}
	case "HOUR_OF_AMPM":
		hr = (hr/12)*12 + int(newVal)
	case "CLOCK_HOUR_OF_AMPM":
		v := int(newVal)
		if v == 12 {
			v = 0
		}
		hr = (hr/12)*12 + v
	case "AMPM_OF_DAY":
		hr = (hr % 12) + int(newVal)*12
	case "MINUTE_OF_HOUR":
		min = int(newVal)
	case "MINUTE_OF_DAY":
		hr = int(newVal / 60)
		min = int(newVal % 60)
	case "SECOND_OF_MINUTE":
		sec = int(newVal)
	case "SECOND_OF_DAY":
		hr = int(newVal / 3600)
		min = int((newVal % 3600) / 60)
		sec = int(newVal % 60)
	case "MILLI_OF_SECOND":
		nano = int(newVal) * 1_000_000
	case "MILLI_OF_DAY":
		secOfDay := int(newVal / 1_000)
		hr = secOfDay / 3600
		min = (secOfDay % 3600) / 60
		sec = secOfDay % 60
		nano = int(newVal%1_000) * 1_000_000
	case "MICRO_OF_SECOND":
		nano = int(newVal) * 1_000
	case "MICRO_OF_DAY":
		secOfDay := int(newVal / 1_000_000)
		hr = secOfDay / 3600
		min = (secOfDay % 3600) / 60
		sec = secOfDay % 60
		nano = int(newVal%1_000_000) * 1_000
	case "NANO_OF_SECOND":
		nano = int(newVal)
	case "NANO_OF_DAY":
		secOfDay := int(newVal / 1_000_000_000)
		hr = secOfDay / 3600
		min = (secOfDay % 3600) / 60
		sec = secOfDay % 60
		nano = int(newVal % 1_000_000_000)
	}
	if clampMonthDay {
		maxD := daysInMonthPainless(y, time.Month(m))
		if d > maxD {
			d = maxD
		}
	}
	updated := time.Date(y, time.Month(m), d, hr, min, sec, nano, loc)
	return formatDateLikeReceiverPainless(recVal, updated), nil
}

// painlessClassObject represents a java.lang.Class descriptor in Painless.
type painlessClassObject struct {
	fullName   string
	simpleName string
}

func (c painlessClassObject) String() string {
	return "class " + c.fullName
}

func painlessClassForValuePainless(val any) painlessClassObject {
	if val == nil {
		return painlessClassObject{fullName: "java.lang.Object", simpleName: "Object"}
	}
	switch tv := val.(type) {
	case painlessClassObject:
		return painlessClassObject{fullName: "java.lang.Class", simpleName: "Class"}
	case map[string]any:
		if excType, hasExc := tv["__exc_type"].(string); hasExc && excType != "" {
			if idx := strings.LastIndexByte(excType, '.'); idx >= 0 {
				return painlessClassObject{fullName: excType, simpleName: excType[idx+1:]}
			}
			switch excType {
			case "DateTimeParseException":
				return painlessClassObject{fullName: "java.time.format.DateTimeParseException", simpleName: excType}
			case "DateTimeException", "UnsupportedTemporalTypeException":
				return painlessClassObject{fullName: "java.time." + excType, simpleName: excType}
			case "NoSuchElementException":
				return painlessClassObject{fullName: "java.util.NoSuchElementException", simpleName: excType}
			case "PatternSyntaxException":
				return painlessClassObject{fullName: "java.util.regex.PatternSyntaxException", simpleName: excType}
			case "URISyntaxException", "MalformedURLException":
				return painlessClassObject{fullName: "java.net." + excType, simpleName: excType}
			default:
				return painlessClassObject{fullName: "java.lang." + excType, simpleName: excType}
			}
		}
		if statType, isStats := isSummaryStatisticsMapPainless(tv); isStats {
			return painlessClassObject{fullName: "java.util." + statType, simpleName: statType}
		}
		return painlessClassObject{fullName: "java.util.HashMap", simpleName: "HashMap"}
	case *painlessOptional:
		if tv != nil && tv.kind != "" {
			return painlessClassObject{fullName: "java.util." + tv.kind, simpleName: tv.kind}
		}
		return painlessClassObject{fullName: "java.util.Optional", simpleName: "Optional"}
	case *painlessClock:
		return painlessClassObject{fullName: "java.time.Clock", simpleName: "Clock"}
	case *painlessOffsetTime:
		return painlessClassObject{fullName: "java.time.OffsetTime", simpleName: "OffsetTime"}
	case *painlessURI:
		return painlessClassObject{fullName: "java.net.URI", simpleName: "URI"}
	case *painlessURL:
		return painlessClassObject{fullName: "java.net.URL", simpleName: "URL"}
	case *painlessPredicate:
		return painlessClassObject{fullName: "java.util.function.Predicate", simpleName: "Predicate"}
	case []any:
		return painlessClassObject{fullName: "java.util.ArrayList", simpleName: "ArrayList"}
	case string:
		return painlessClassObject{fullName: "java.lang.String", simpleName: "String"}
	case bool:
		return painlessClassObject{fullName: "java.lang.Boolean", simpleName: "Boolean"}
	case int, int32:
		return painlessClassObject{fullName: "java.lang.Integer", simpleName: "Integer"}
	case int64:
		return painlessClassObject{fullName: "java.lang.Long", simpleName: "Long"}
	case int16:
		return painlessClassObject{fullName: "java.lang.Short", simpleName: "Short"}
	case int8, uint8:
		return painlessClassObject{fullName: "java.lang.Byte", simpleName: "Byte"}
	case float32:
		return painlessClassObject{fullName: "java.lang.Float", simpleName: "Float"}
	case float64:
		return painlessClassObject{fullName: "java.lang.Double", simpleName: "Double"}
	case json.Number:
		if !strings.ContainsAny(string(tv), ".eE") {
			return painlessClassObject{fullName: "java.lang.Long", simpleName: "Long"}
		}
		return painlessClassObject{fullName: "java.lang.Double", simpleName: "Double"}
	case *painlessStringBuilder:
		return painlessClassObject{fullName: "java.lang.StringBuilder", simpleName: "StringBuilder"}
	case *painlessBigDecimal:
		return painlessClassObject{fullName: "java.math.BigDecimal", simpleName: "BigDecimal"}
	case *painlessBigInteger:
		return painlessClassObject{fullName: "java.math.BigInteger", simpleName: "BigInteger"}
	case painlessMathContext:
		return painlessClassObject{fullName: "java.math.MathContext", simpleName: "MathContext"}
	case *painlessTemporalAdjuster:
		return painlessClassObject{fullName: "java.time.temporal.TemporalAdjuster", simpleName: "TemporalAdjuster"}
	case *painlessComparator:
		return painlessClassObject{fullName: "java.util.Comparator", simpleName: "Comparator"}
	case *painlessBitSet:
		return painlessClassObject{fullName: "java.util.BitSet", simpleName: "BitSet"}
	case *painlessStringJoiner:
		return painlessClassObject{fullName: "java.util.StringJoiner", simpleName: "StringJoiner"}
	case *painlessUserObject:
		if tv != nil && tv.class != nil {
			return painlessClassObject{fullName: tv.class.name, simpleName: tv.class.name}
		}
		return painlessClassObject{fullName: "java.lang.Object", simpleName: "Object"}
	case painlessYear:
		return painlessClassObject{fullName: "java.time.Year", simpleName: "Year"}
	case painlessMonthDay:
		return painlessClassObject{fullName: "java.time.MonthDay", simpleName: "MonthDay"}
	case painlessChronoField:
		return painlessClassObject{fullName: "java.time.temporal.ChronoField", simpleName: "ChronoField"}
	case painlessPeriod:
		return painlessClassObject{fullName: "java.time.Period", simpleName: "Period"}
	case time.Duration:
		return painlessClassObject{fullName: "java.time.Duration", simpleName: "Duration"}
	case *painlessMatcher:
		return painlessClassObject{fullName: "java.util.regex.Matcher", simpleName: "Matcher"}
	case *painlessPattern:
		return painlessClassObject{fullName: "java.util.regex.Pattern", simpleName: "Pattern"}
	case painlessHexFormat:
		return painlessClassObject{fullName: "java.util.HexFormat", simpleName: "HexFormat"}
	case painlessEmptyOptionalType:
		return painlessClassObject{fullName: "java.util.Optional", simpleName: "Optional"}
	default:
		return painlessClassObject{fullName: "java.lang.Object", simpleName: "Object"}
	}
}

// painlessPattern represents a compiled java.util.regex.Pattern in Painless.
type painlessPattern struct {
	raw     string
	re      *regexp.Regexp
	flags   int
	literal string
}

func (p *painlessPattern) String() string {
	if p == nil {
		return "null"
	}
	return p.raw
}

type painlessExceptionError struct {
	exType  string
	message string
}

func (e *painlessExceptionError) Error() string {
	switch e.exType {
	case "NoSuchElementException":
		if e.message != "" {
			return "java.util.NoSuchElementException: " + e.message
		}
		return "java.util.NoSuchElementException"
	case "IllegalArgumentException":
		if e.message != "" {
			if strings.HasPrefix(e.message, "illegal_argument_exception:") {
				return e.message + " (java.lang.IllegalArgumentException)"
			}
			return "illegal_argument_exception: " + e.message + " (java.lang.IllegalArgumentException)"
		}
		return "illegal_argument_exception (java.lang.IllegalArgumentException)"
	case "IllegalStateException":
		if e.message != "" {
			return "java.lang.IllegalStateException: " + e.message
		}
		return "java.lang.IllegalStateException"
	}
	if e.exType != "" && e.message != "" {
		return e.exType + ": " + e.message
	}
	if e.exType != "" {
		return e.exType
	}
	return e.message
}

type painlessPeriod struct {
	years  int
	months int
	days   int
}

func (p painlessPeriod) String() string {
	if p.years == 0 && p.months == 0 && p.days == 0 {
		return "P0D"
	}
	var sb strings.Builder
	sb.WriteByte('P')
	if p.years != 0 {
		sb.WriteString(strconv.Itoa(p.years))
		sb.WriteByte('Y')
	}
	if p.months != 0 {
		sb.WriteString(strconv.Itoa(p.months))
		sb.WriteByte('M')
	}
	if p.days != 0 {
		sb.WriteString(strconv.Itoa(p.days))
		sb.WriteByte('D')
	}
	return sb.String()
}

func (p painlessPeriod) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.String())
}

type painlessStringBuilder struct {
	buf string
}

func (sb *painlessStringBuilder) String() string {
	if sb == nil {
		return ""
	}
	return sb.buf
}

func (sb *painlessStringBuilder) MarshalJSON() ([]byte, error) {
	return json.Marshal(sb.String())
}

type painlessBigDecimal struct {
	unscaled *big.Int
	scale    int
}

const (
	maxBigIntBits      = 65536
	maxBigDecimalScale = 10000
	maxBigDecimalPow   = 10000
	maxBitSetBits      = 1 << 20
)

func checkBigIntBitsPainless(bi *big.Int) error {
	if bi != nil && bi.BitLen() > maxBigIntBits {
		return &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigInteger bit length %d exceeds maximum (%d)", bi.BitLen(), maxBigIntBits),
		}
	}
	return nil
}

func checkBigDecimalScalePainless(scale int) error {
	if scale < -maxBigDecimalScale || scale > maxBigDecimalScale {
		return &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", scale, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	return nil
}

func checkBigDecimalBoundsPainless(bd *painlessBigDecimal) error {
	if bd == nil {
		return nil
	}
	if err := checkBigDecimalScalePainless(bd.scale); err != nil {
		return err
	}
	return checkBigIntBitsPainless(bd.unscaled)
}

func extractInt64BoundArgPainless(v any) (int64, error) {
	switch tv := v.(type) {
	case int:
		return int64(tv), nil
	case int64:
		return tv, nil
	case int32:
		return int64(tv), nil
	case int16:
		return int64(tv), nil
	case int8:
		return int64(tv), nil
	case uint:
		if uint64(tv) > math.MaxInt64 {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "integer argument overflow"}
		}
		return int64(tv), nil // #nosec G115 -- checked <= math.MaxInt64
	case uint64:
		if tv > math.MaxInt64 {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "integer argument overflow"}
		}
		return int64(tv), nil // #nosec G115 -- checked <= math.MaxInt64
	case uint32:
		return int64(tv), nil
	case *painlessBigInteger:
		if tv == nil || tv.val == nil {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "invalid BigInteger argument"}
		}
		if !tv.val.IsInt64() {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger argument out of int64 bounds"}
		}
		return tv.val.Int64(), nil
	case json.Number:
		s := strings.TrimSpace(tv.String())
		iv, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: fmt.Sprintf("integer argument out of range: %s", s)}
		}
		return iv, nil
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv >= float64(math.MaxInt64) || tv < float64(math.MinInt64) {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "integer argument out of int64 bounds"}
		}
		return int64(tv), nil
	case float32:
		f64 := float64(tv)
		if math.IsNaN(f64) || math.IsInf(f64, 0) || f64 >= float64(math.MaxInt64) || f64 < float64(math.MinInt64) {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "integer argument out of int64 bounds"}
		}
		return int64(f64), nil
	}
	if iv, ok := toInt64Painless(v); ok {
		return iv, nil
	}
	if fv, ok := toFloat64(v); ok {
		if math.IsNaN(fv) || math.IsInf(fv, 0) || fv >= float64(math.MaxInt64) || fv < float64(math.MinInt64) {
			return 0, &painlessExceptionError{exType: "ArithmeticException", message: "integer argument out of int64 bounds"}
		}
		return int64(fv), nil
	}
	return 0, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("expected integer argument, got %T", v)}
}

func newPainlessBigDecimal(unscaled *big.Int, scale int) *painlessBigDecimal {
	if unscaled == nil {
		unscaled = big.NewInt(0)
	} else {
		unscaled = new(big.Int).Set(unscaled)
	}
	return &painlessBigDecimal{unscaled: unscaled, scale: scale}
}

func parsePainlessBigDecimal(v any) (*painlessBigDecimal, bool) {
	bd, err := parsePainlessBigDecimalChecked(v)
	if err != nil || bd == nil {
		return nil, false
	}
	return bd, true
}

func parsePainlessBigDecimalChecked(v any) (*painlessBigDecimal, error) {
	switch tv := v.(type) {
	case *painlessBigDecimal:
		if tv == nil {
			return nil, nil
		}
		if err := checkBigDecimalBoundsPainless(tv); err != nil {
			return nil, err
		}
		return newPainlessBigDecimal(tv.unscaled, tv.scale), nil
	case *painlessBigInteger:
		if tv == nil || tv.val == nil {
			return nil, nil
		}
		if err := checkBigIntBitsPainless(tv.val); err != nil {
			return nil, err
		}
		return newPainlessBigDecimal(tv.val, 0), nil
	case int:
		return newPainlessBigDecimal(big.NewInt(int64(tv)), 0), nil
	case int64:
		return newPainlessBigDecimal(big.NewInt(tv), 0), nil
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, nil
		}
		return parsePainlessBigDecimalStringChecked(strconv.FormatFloat(tv, 'f', -1, 64))
	case json.Number:
		return parsePainlessBigDecimalStringChecked(tv.String())
	case string:
		return parsePainlessBigDecimalStringChecked(tv)
	}
	return nil, nil
}

func parsePainlessBigDecimalStringChecked(s string) (*painlessBigDecimal, error) {
	orig := s
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return nil, nil
	}
	var exp int64
	if eIdx := strings.IndexAny(s, "eE"); eIdx >= 0 {
		expStr := s[eIdx+1:]
		ev, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal exponent out of bounds: %q", expStr),
				}
			}
			return nil, nil
		}
		exp = ev
		s = s[:eIdx]
	}
	fracLen := int64(0)
	if dotIdx := strings.IndexByte(s, '.'); dotIdx >= 0 {
		fracLen = int64(len(s) - dotIdx - 1)
		s = s[:dotIdx] + s[dotIdx+1:]
	}
	if s == "" {
		return nil, nil
	}
	if fracLen > int64(maxBigDecimalScale)*2 && exp < fracLen-int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", fracLen-exp, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	// Guard scale overflow before SetString on huge inputs.
	var scale64 int64
	if exp > 0 && fracLen < math.MinInt64+exp {
		return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal scale overflow"}
	}
	if exp < 0 && fracLen > math.MaxInt64+exp {
		return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal scale overflow"}
	}
	scale64 = fracLen - exp
	if scale64 < -int64(maxBigDecimalScale) || scale64 > int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", scale64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	// Reject oversized digit strings before big.Int.SetString (2^65536 has 19729 decimal digits).
	trimmedDigits := strings.TrimLeft(s, "0")
	if len(trimmedDigits) > 20000 {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal precision exceeds maximum bit length (%d bits) in %q", maxBigIntBits, orig[:min(len(orig), 64)]),
		}
	}
	bi, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, nil
	}
	if err := checkBigIntBitsPainless(bi); err != nil {
		return nil, err
	}
	if neg && bi.Sign() != 0 {
		bi.Neg(bi)
	}
	return &painlessBigDecimal{unscaled: bi, scale: int(scale64)}, nil
}

func bigTenPowPainlessChecked(n int) (*big.Int, error) {
	if n <= 0 {
		return big.NewInt(1), nil
	}
	if n > maxBigDecimalScale {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal power-of-ten scale %d exceeds maximum (%d)", n, maxBigDecimalScale),
		}
	}
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil), nil
}

func bigTenPowPainless(n int) *big.Int {
	if n <= 0 {
		return big.NewInt(1)
	}
	if n > maxBigDecimalScale {
		n = maxBigDecimalScale
	}
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
}

func (bd *painlessBigDecimal) toPlainStringChecked() (string, error) {
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return "", err
	}
	return bd.toPlainString(), nil
}

func (bd *painlessBigDecimal) toPlainString() string {
	if bd == nil || bd.unscaled == nil {
		return "0"
	}
	neg := bd.unscaled.Sign() < 0
	absVal := new(big.Int).Abs(bd.unscaled)
	digits := absVal.String()
	if bd.scale == 0 {
		if neg {
			return "-" + digits
		}
		return digits
	}
	if bd.scale < -maxBigDecimalScale || bd.scale > maxBigDecimalScale {
		if absVal.Sign() == 0 {
			return "0"
		}
		mant := digits
		if len(digits) > 1 {
			mant = digits[:1] + "." + digits[1:]
		}
		adj := -int64(bd.scale) + int64(len(digits)-1)
		out := fmt.Sprintf("%sE%+d", mant, adj)
		if neg {
			return "-" + out
		}
		return out
	}
	if bd.scale < 0 {
		if absVal.Sign() == 0 {
			return "0"
		}
		out := digits + strings.Repeat("0", -bd.scale)
		if neg {
			return "-" + out
		}
		return out
	}
	var out string
	if len(digits) <= bd.scale {
		out = "0." + strings.Repeat("0", bd.scale-len(digits)) + digits
	} else {
		splitIdx := len(digits) - bd.scale
		out = digits[:splitIdx] + "." + digits[splitIdx:]
	}
	if neg {
		return "-" + out
	}
	return out
}

func (bd *painlessBigDecimal) String() string {
	return formatBigDecimalJSR13Painless(bd)
}

func (bd *painlessBigDecimal) MarshalJSON() ([]byte, error) {
	if bd == nil {
		return []byte("null"), nil
	}
	s, err := bd.toPlainStringChecked()
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func (bd *painlessBigDecimal) float64Value() float64 {
	if bd == nil || bd.unscaled == nil {
		return 0
	}
	f, err := strconv.ParseFloat(bd.toPlainString(), 64)
	if err != nil {
		return 0
	}
	return f
}

func bigIntToLongValuePainless(val *big.Int) int64 {
	if val == nil {
		return 0
	}
	if val.IsInt64() {
		return val.Int64()
	}
	mod64 := new(big.Int).Lsh(big.NewInt(1), 64)
	rem := new(big.Int).Mod(val, mod64)
	half64 := new(big.Int).Lsh(big.NewInt(1), 63)
	if rem.Cmp(half64) >= 0 {
		rem.Sub(rem, mod64)
	}
	return rem.Int64()
}

func int64ToInt32Painless(v int64) int64 {
	return int64(int32(v)) // #nosec G115 -- Intentional Java 32-bit int narrowing semantics
}

func int64ToInt16Painless(v int64) int64 {
	return int64(int16(v)) // #nosec G115 -- Intentional Java 16-bit short narrowing semantics
}

func int64ToInt8Painless(v int64) int64 {
	return int64(int8(v)) // #nosec G115 -- Intentional Java 8-bit byte narrowing semantics
}

func (bd *painlessBigDecimal) toBigIntChecked() (*big.Int, error) {
	if bd == nil || bd.unscaled == nil {
		return big.NewInt(0), nil
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	val := new(big.Int).Set(bd.unscaled)
	if bd.scale > 0 {
		tenPow, err := bigTenPowPainlessChecked(bd.scale)
		if err != nil {
			return nil, err
		}
		val.Quo(val, tenPow)
	} else if bd.scale < 0 {
		if val.Sign() != 0 {
			if int64(val.BitLen()-1)+int64(float64(-bd.scale)*3.3219) > int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal toBigInteger exceeds maximum bit length (%d)", maxBigIntBits),
				}
			}
			tenPow, err := bigTenPowPainlessChecked(-bd.scale)
			if err != nil {
				return nil, err
			}
			val.Mul(val, tenPow)
		}
	}
	if err := checkBigIntBitsPainless(val); err != nil {
		return nil, err
	}
	return val, nil
}

func (bd *painlessBigDecimal) toBigInt() *big.Int {
	bi, err := bd.toBigIntChecked()
	if err != nil {
		return big.NewInt(0)
	}
	return bi
}

func (bd *painlessBigDecimal) bigIntExact() (*big.Int, error) {
	if bd == nil || bd.unscaled == nil {
		return big.NewInt(0), nil
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	val := new(big.Int).Set(bd.unscaled)
	if bd.scale > 0 {
		tenPow, err := bigTenPowPainlessChecked(bd.scale)
		if err != nil {
			return nil, err
		}
		q, r := new(big.Int).QuoRem(val, tenPow, new(big.Int))
		if r.Sign() != 0 {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Rounding necessary"}
		}
		return q, nil
	}
	if bd.scale < 0 && val.Sign() != 0 {
		if int64(val.BitLen()-1)+int64(float64(-bd.scale)*3.3219) > int64(maxBigIntBits) {
			return nil, &painlessExceptionError{
				exType:  "ArithmeticException",
				message: fmt.Sprintf("BigDecimal toBigIntegerExact exceeds maximum bit length (%d)", maxBigIntBits),
			}
		}
		tenPow, err := bigTenPowPainlessChecked(-bd.scale)
		if err != nil {
			return nil, err
		}
		val.Mul(val, tenPow)
	}
	if err := checkBigIntBitsPainless(val); err != nil {
		return nil, err
	}
	return val, nil
}

func (bd *painlessBigDecimal) longValue() int64 {
	return bigIntToLongValuePainless(bd.toBigInt())
}

func (bd *painlessBigDecimal) intValue() int64 {
	return int64ToInt32Painless(bd.longValue())
}

func (bd *painlessBigDecimal) shortValue() int64 {
	return int64ToInt16Painless(bd.longValue())
}

func (bd *painlessBigDecimal) byteValue() int64 {
	return int64ToInt8Painless(bd.longValue())
}

func (bd *painlessBigDecimal) longValueExact() (int64, error) {
	bi, err := bd.bigIntExact()
	if err != nil {
		return 0, err
	}
	if !bi.IsInt64() {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "Overflow"}
	}
	return bi.Int64(), nil
}

func (bd *painlessBigDecimal) intValueExact() (int64, error) {
	lv, err := bd.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt32 || lv > math.MaxInt32 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "Overflow"}
	}
	return lv, nil
}

func (bd *painlessBigDecimal) shortValueExact() (int64, error) {
	lv, err := bd.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt16 || lv > math.MaxInt16 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "Overflow"}
	}
	return lv, nil
}

func (bd *painlessBigDecimal) byteValueExact() (int64, error) {
	lv, err := bd.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt8 || lv > math.MaxInt8 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "Overflow"}
	}
	return lv, nil
}

func (bd *painlessBigDecimal) toEngineeringString() string {
	if bd == nil || bd.unscaled == nil {
		return "0"
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return bd.String()
	}
	neg := bd.unscaled.Sign() < 0
	absVal := new(big.Int).Abs(bd.unscaled)
	digits := absVal.String()
	prec := len(digits)
	adjusted := -bd.scale + (prec - 1)
	if bd.scale >= 0 && adjusted >= -6 {
		return bd.toPlainString()
	}
	if absVal.Sign() == 0 {
		switch {
		case bd.scale == 0:
			return "0"
		case bd.scale > 0 && bd.scale <= 6:
			return "0." + strings.Repeat("0", bd.scale)
		default:
			rem := adjusted % 3
			if rem < 0 {
				rem += 3
			}
			exp := adjusted - rem
			switch rem {
			case 0:
				return fmt.Sprintf("0.00E%+d", exp)
			case 1:
				return fmt.Sprintf("0.0E%+d", exp)
			default:
				return fmt.Sprintf("0E%+d", exp)
			}
		}
	}
	rem := adjusted % 3
	if rem < 0 {
		rem += 3
	}
	intDigits := rem + 1
	exp := adjusted - rem
	var mantissa string
	if intDigits >= len(digits) {
		mantissa = digits + strings.Repeat("0", intDigits-len(digits))
	} else {
		mantissa = digits[:intDigits] + "." + digits[intDigits:]
	}
	out := fmt.Sprintf("%sE%+d", mantissa, exp)
	if neg {
		return "-" + out
	}
	return out
}

func (bd *painlessBigDecimal) precision() int64 {
	if bd == nil || bd.unscaled == nil {
		return 1
	}
	absStr := new(big.Int).Abs(bd.unscaled).String()
	return int64(len(absStr))
}

func (bd *painlessBigDecimal) stripTrailingZeros() *painlessBigDecimal {
	if bd == nil || bd.unscaled == nil {
		return newPainlessBigDecimal(big.NewInt(0), 0)
	}
	if bd.unscaled.Sign() == 0 {
		return newPainlessBigDecimal(big.NewInt(0), 0)
	}
	u := new(big.Int).Set(bd.unscaled)
	sc := bd.scale
	ten := big.NewInt(10)
	rem := new(big.Int)
	for {
		q, r := new(big.Int).QuoRem(u, ten, rem)
		if r.Sign() != 0 {
			break
		}
		u = q
		sc--
	}
	return &painlessBigDecimal{unscaled: u, scale: sc}
}

func roundBigIntQuotientPainless(num, den *big.Int, mode string) (*big.Int, error) {
	q, r := new(big.Int).QuoRem(num, den, new(big.Int))
	if r.Sign() == 0 {
		return q, nil
	}
	neg := (num.Sign() < 0) != (den.Sign() < 0)
	absR := new(big.Int).Abs(r)
	absDen := new(big.Int).Abs(den)
	twiceR := new(big.Int).Lsh(absR, 1)
	cmpHalf := twiceR.Cmp(absDen)

	incMag := false
	normMode := strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(mode)), "ROUNDINGMODE."), "ROUND_")
	switch normMode {
	case "UP", "0":
		incMag = true
	case "DOWN", "1":
		incMag = false
	case "CEILING", "2":
		incMag = !neg
	case "FLOOR", "3":
		incMag = neg
	case "HALF_UP", "4", "":
		incMag = cmpHalf >= 0
	case "HALF_DOWN", "5":
		incMag = cmpHalf > 0
	case "HALF_EVEN", "6":
		if cmpHalf > 0 {
			incMag = true
		} else if cmpHalf == 0 {
			incMag = q.Bit(0) == 1
		}
	case "UNNECESSARY", "7":
		return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Rounding necessary"}
	default:
		incMag = cmpHalf >= 0
	}
	if incMag {
		if neg {
			q.Sub(q, big.NewInt(1))
		} else {
			q.Add(q, big.NewInt(1))
		}
	}
	return q, nil
}

func (bd *painlessBigDecimal) setScale(targetScale int, mode string) (*painlessBigDecimal, error) {
	if err := checkBigDecimalScalePainless(targetScale); err != nil {
		return nil, err
	}
	if bd == nil || bd.unscaled == nil {
		return newPainlessBigDecimal(big.NewInt(0), targetScale), nil
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	if targetScale == bd.scale {
		return newPainlessBigDecimal(bd.unscaled, bd.scale), nil
	}
	if targetScale > bd.scale {
		diff := targetScale - bd.scale
		if bd.unscaled.Sign() != 0 && int64(bd.unscaled.BitLen()-1)+int64(float64(diff)*3.3219) > int64(maxBigIntBits) {
			return nil, &painlessExceptionError{
				exType:  "ArithmeticException",
				message: fmt.Sprintf("BigDecimal setScale(%d) exceeds maximum bit length (%d)", targetScale, maxBigIntBits),
			}
		}
		mul, err := bigTenPowPainlessChecked(diff)
		if err != nil {
			return nil, err
		}
		resUnscaled := new(big.Int).Mul(bd.unscaled, mul)
		if err := checkBigIntBitsPainless(resUnscaled); err != nil {
			return nil, err
		}
		return &painlessBigDecimal{unscaled: resUnscaled, scale: targetScale}, nil
	}
	div, err := bigTenPowPainlessChecked(bd.scale - targetScale)
	if err != nil {
		return nil, err
	}
	q, err := roundBigIntQuotientPainless(bd.unscaled, div, mode)
	if err != nil {
		return nil, err
	}
	if err := checkBigIntBitsPainless(q); err != nil {
		return nil, err
	}
	return &painlessBigDecimal{unscaled: q, scale: targetScale}, nil
}

func alignBigDecimalsPainlessChecked(a, b *painlessBigDecimal) (*big.Int, *big.Int, int, error) {
	if err := checkBigDecimalBoundsPainless(a); err != nil {
		return nil, nil, 0, err
	}
	if err := checkBigDecimalBoundsPainless(b); err != nil {
		return nil, nil, 0, err
	}
	if a.scale == b.scale {
		return new(big.Int).Set(a.unscaled), new(big.Int).Set(b.unscaled), a.scale, nil
	}
	if a.scale > b.scale {
		diff := a.scale - b.scale
		if b.unscaled.Sign() != 0 && int64(b.unscaled.BitLen()-1)+int64(float64(diff)*3.3219) > int64(maxBigIntBits) {
			return nil, nil, 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal aligned precision exceeds maximum bit length"}
		}
		mul, err := bigTenPowPainlessChecked(diff)
		if err != nil {
			return nil, nil, 0, err
		}
		ub := new(big.Int).Mul(b.unscaled, mul)
		if err := checkBigIntBitsPainless(ub); err != nil {
			return nil, nil, 0, err
		}
		return new(big.Int).Set(a.unscaled), ub, a.scale, nil
	}
	diff := b.scale - a.scale
	if a.unscaled.Sign() != 0 && int64(a.unscaled.BitLen()-1)+int64(float64(diff)*3.3219) > int64(maxBigIntBits) {
		return nil, nil, 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal aligned precision exceeds maximum bit length"}
	}
	mul, err := bigTenPowPainlessChecked(diff)
	if err != nil {
		return nil, nil, 0, err
	}
	ua := new(big.Int).Mul(a.unscaled, mul)
	if err := checkBigIntBitsPainless(ua); err != nil {
		return nil, nil, 0, err
	}
	return ua, new(big.Int).Set(b.unscaled), b.scale, nil
}

func compareBigDecimalPainless(a, b *painlessBigDecimal) int {
	ua, ub, _, err := alignBigDecimalsPainlessChecked(a, b)
	if err != nil {
		// Compare sign and approximate magnitude without huge power-of-10 allocation if misaligned beyond bounds
		fa := a.float64Value()
		fb := b.float64Value()
		if fa < fb {
			return -1
		}
		if fa > fb {
			return 1
		}
		return 0
	}
	return ua.Cmp(ub)
}

func (bd *painlessBigDecimal) cmp(other *painlessBigDecimal) int {
	return compareBigDecimalPainless(bd, other)
}

func (bd *painlessBigDecimal) addChecked(other *painlessBigDecimal) (*painlessBigDecimal, error) {
	ua, ub, sc, err := alignBigDecimalsPainlessChecked(bd, other)
	if err != nil {
		return nil, err
	}
	sum := new(big.Int).Add(ua, ub)
	if err := checkBigIntBitsPainless(sum); err != nil {
		return nil, err
	}
	return &painlessBigDecimal{unscaled: sum, scale: sc}, nil
}

func (bd *painlessBigDecimal) subChecked(other *painlessBigDecimal) (*painlessBigDecimal, error) {
	ua, ub, sc, err := alignBigDecimalsPainlessChecked(bd, other)
	if err != nil {
		return nil, err
	}
	diff := new(big.Int).Sub(ua, ub)
	if err := checkBigIntBitsPainless(diff); err != nil {
		return nil, err
	}
	return &painlessBigDecimal{unscaled: diff, scale: sc}, nil
}

func (bd *painlessBigDecimal) mulChecked(other *painlessBigDecimal) (*painlessBigDecimal, error) {
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	if err := checkBigDecimalBoundsPainless(other); err != nil {
		return nil, err
	}
	scale64 := int64(bd.scale) + int64(other.scale)
	if scale64 < -int64(maxBigDecimalScale) || scale64 > int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", scale64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	if bd.unscaled.Sign() != 0 && other.unscaled.Sign() != 0 {
		if int64(bd.unscaled.BitLen()-1)+int64(other.unscaled.BitLen()-1) >= int64(maxBigIntBits) {
			return nil, &painlessExceptionError{
				exType:  "ArithmeticException",
				message: fmt.Sprintf("BigDecimal product exceeds maximum bit length (%d)", maxBigIntBits),
			}
		}
	}
	prod := new(big.Int).Mul(bd.unscaled, other.unscaled)
	if err := checkBigIntBitsPainless(prod); err != nil {
		return nil, err
	}
	return &painlessBigDecimal{unscaled: prod, scale: int(scale64)}, nil
}

func (bd *painlessBigDecimal) div(other *painlessBigDecimal, targetScale int, mode string) (*painlessBigDecimal, error) {
	if other == nil || other.unscaled == nil || other.unscaled.Sign() == 0 {
		return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Division by zero"}
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	if err := checkBigDecimalBoundsPainless(other); err != nil {
		return nil, err
	}
	if err := checkBigDecimalScalePainless(targetScale); err != nil {
		return nil, err
	}
	num := new(big.Int).Set(bd.unscaled)
	den := new(big.Int).Set(other.unscaled)
	shift64 := int64(targetScale) - int64(bd.scale) + int64(other.scale)
	if shift64 > int64(maxBigDecimalScale) || shift64 < -int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal divide scale shift %d exceeds bounds [-%d, %d]", shift64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	shift := int(shift64)
	if shift > 0 {
		if num.Sign() != 0 && int64(num.BitLen()-1)+int64(float64(shift)*3.3219) > int64(maxBigIntBits) {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal divide numerator exceeds maximum bit length"}
		}
		tenPow, err := bigTenPowPainlessChecked(shift)
		if err != nil {
			return nil, err
		}
		num.Mul(num, tenPow)
		if err := checkBigIntBitsPainless(num); err != nil {
			return nil, err
		}
	} else if shift < 0 {
		if den.Sign() != 0 && int64(den.BitLen()-1)+int64(float64(-shift)*3.3219) > int64(maxBigIntBits) {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal divide denominator exceeds maximum bit length"}
		}
		tenPow, err := bigTenPowPainlessChecked(-shift)
		if err != nil {
			return nil, err
		}
		den.Mul(den, tenPow)
		if err := checkBigIntBitsPainless(den); err != nil {
			return nil, err
		}
	}
	q, err := roundBigIntQuotientPainless(num, den, mode)
	if err != nil {
		return nil, err
	}
	if err := checkBigIntBitsPainless(q); err != nil {
		return nil, err
	}
	return &painlessBigDecimal{unscaled: q, scale: targetScale}, nil
}

func (bd *painlessBigDecimal) divideAndRemainder(other *painlessBigDecimal) (*painlessBigDecimal, *painlessBigDecimal, error) {
	if other == nil || other.unscaled == nil || other.unscaled.Sign() == 0 {
		return nil, nil, &painlessExceptionError{exType: "ArithmeticException", message: "Division by zero"}
	}
	ua, ub, maxSc, err := alignBigDecimalsPainlessChecked(bd, other)
	if err != nil {
		return nil, nil, err
	}
	qInt, rInt := new(big.Int).QuoRem(ua, ub, new(big.Int))
	prefScale64 := int64(bd.scale) - int64(other.scale)
	if prefScale64 > int64(maxBigDecimalScale) || prefScale64 < -int64(maxBigDecimalScale) {
		return nil, nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal divideAndRemainder scale %d exceeds bounds [-%d, %d]", prefScale64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	prefScale := int(prefScale64)
	qBD := &painlessBigDecimal{unscaled: qInt, scale: 0}
	if prefScale > 0 {
		if qInt.Sign() != 0 && int64(qInt.BitLen()-1)+int64(float64(prefScale)*3.3219) > int64(maxBigIntBits) {
			return nil, nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal divideAndRemainder quotient exceeds maximum bit length"}
		}
		tenPow, err := bigTenPowPainlessChecked(prefScale)
		if err != nil {
			return nil, nil, err
		}
		qScaled := new(big.Int).Mul(qInt, tenPow)
		if err := checkBigIntBitsPainless(qScaled); err != nil {
			return nil, nil, err
		}
		qBD = &painlessBigDecimal{
			unscaled: qScaled,
			scale:    prefScale,
		}
	}
	rBD := &painlessBigDecimal{unscaled: rInt, scale: maxSc}
	return qBD, rBD, nil
}

// painlessMathContext represents a java.math.MathContext instance in Painless.
type painlessMathContext struct {
	precision    int
	roundingMode string
}

func (mc painlessMathContext) String() string {
	mode := mc.roundingMode
	if mode == "" {
		mode = "HALF_UP"
	}
	return fmt.Sprintf("precision=%d roundingMode=%s", mc.precision, mode)
}

func normalizeRoundingModePainless(v any) string {
	if v == nil {
		return "HALF_UP"
	}
	mode := fmt.Sprintf("%v", v)
	norm := strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(mode)), "ROUNDINGMODE."), "ROUND_")
	switch norm {
	case "UP", "0":
		return "UP"
	case "DOWN", "1":
		return "DOWN"
	case "CEILING", "2":
		return "CEILING"
	case "FLOOR", "3":
		return "FLOOR"
	case "HALF_UP", "4", "":
		return "HALF_UP"
	case "HALF_DOWN", "5":
		return "HALF_DOWN"
	case "HALF_EVEN", "6":
		return "HALF_EVEN"
	case "UNNECESSARY", "7":
		return "UNNECESSARY"
	default:
		return "HALF_UP"
	}
}

func applyMathContextPainless(bd *painlessBigDecimal, mc painlessMathContext) (*painlessBigDecimal, error) {
	if mc.precision > maxBigDecimalScale {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("MathContext precision %d exceeds maximum (%d)", mc.precision, maxBigDecimalScale),
		}
	}
	if bd == nil || bd.unscaled == nil {
		return newPainlessBigDecimal(big.NewInt(0), 0), nil
	}
	if err := checkBigDecimalBoundsPainless(bd); err != nil {
		return nil, err
	}
	if mc.precision <= 0 || bd.unscaled.Sign() == 0 {
		return newPainlessBigDecimal(bd.unscaled, bd.scale), nil
	}
	absStr := new(big.Int).Abs(bd.unscaled).String()
	curPrec := len(absStr)
	if curPrec <= mc.precision {
		return newPainlessBigDecimal(bd.unscaled, bd.scale), nil
	}
	drop := curPrec - mc.precision
	targetScale64 := int64(bd.scale) - int64(drop)
	if targetScale64 < -int64(maxBigDecimalScale) || targetScale64 > int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", targetScale64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	return bd.setScale(int(targetScale64), mc.roundingMode)
}

func divideBigDecimalWithMathContextPainless(a, b *painlessBigDecimal, mc painlessMathContext) (*painlessBigDecimal, error) {
	if b == nil || b.unscaled == nil || b.unscaled.Sign() == 0 {
		return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Division by zero"}
	}
	if err := checkBigDecimalBoundsPainless(b); err != nil {
		return nil, err
	}
	if a != nil {
		if err := checkBigDecimalBoundsPainless(a); err != nil {
			return nil, err
		}
	}
	if mc.precision > maxBigDecimalScale {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("MathContext precision %d exceeds maximum (%d)", mc.precision, maxBigDecimalScale),
		}
	}
	if mc.precision <= 0 {
		if a != nil {
			prefScale64 := int64(a.scale) - int64(b.scale)
			if prefScale64 > int64(maxBigDecimalScale) || prefScale64 < -int64(maxBigDecimalScale) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", prefScale64, maxBigDecimalScale, maxBigDecimalScale),
				}
			}
		}
		res, err := divideExactBigDecimalPainless(a, b)
		if err != nil {
			return nil, err
		}
		if err := checkBigDecimalBoundsPainless(res); err != nil {
			return nil, err
		}
		return res, nil
	}
	if a == nil || a.unscaled == nil || a.unscaled.Sign() == 0 {
		preferredScale64 := -int64(b.scale)
		if a != nil {
			preferredScale64 = int64(a.scale) - int64(b.scale)
		}
		if preferredScale64 > int64(maxBigDecimalScale) || preferredScale64 < -int64(maxBigDecimalScale) {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal divide scale exceeds bounds"}
		}
		return newPainlessBigDecimal(big.NewInt(0), int(preferredScale64)), nil
	}
	precA := len(new(big.Int).Abs(a.unscaled).String())
	precB := len(new(big.Int).Abs(b.unscaled).String())
	extraScale := mc.precision + precB - precA + 2
	if extraScale < 0 {
		extraScale = 0
	}
	targetScale64 := (int64(a.scale) - int64(b.scale)) + int64(extraScale)
	if extraScale > maxBigDecimalScale || targetScale64 < -int64(maxBigDecimalScale) || targetScale64 > int64(maxBigDecimalScale) {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigDecimal divide target scale %d exceeds bounds [-%d, %d]", targetScale64, maxBigDecimalScale, maxBigDecimalScale),
		}
	}
	targetScale := int(targetScale64)
	num := new(big.Int).Set(a.unscaled)
	den := new(big.Int).Set(b.unscaled)
	if extraScale > 0 {
		if num.Sign() != 0 && int64(num.BitLen()-1)+int64(float64(extraScale)*3.3219) > int64(maxBigIntBits) {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigDecimal divide precision exceeds maximum bit length"}
		}
		tenPow, err := bigTenPowPainlessChecked(extraScale)
		if err != nil {
			return nil, err
		}
		num.Mul(num, tenPow)
		if err := checkBigIntBitsPainless(num); err != nil {
			return nil, err
		}
	}
	q, err := roundBigIntQuotientPainless(num, den, mc.roundingMode)
	if err != nil {
		return nil, err
	}
	res := &painlessBigDecimal{unscaled: q, scale: targetScale}
	rounded, err := applyMathContextPainless(res, mc)
	if err != nil {
		return nil, err
	}
	// Strip unnecessary trailing zeros down to preferred scale (a.scale - b.scale) per Java BigDecimal.divide(divisor, mc)
	prefScale := a.scale - b.scale
	u := new(big.Int).Set(rounded.unscaled)
	sc := rounded.scale
	ten := big.NewInt(10)
	rem := new(big.Int)
	for sc > prefScale && u.Sign() != 0 {
		qTen, rTen := new(big.Int).QuoRem(u, ten, rem)
		if rTen.Sign() != 0 {
			break
		}
		u = qTen
		sc--
	}
	out := &painlessBigDecimal{unscaled: u, scale: sc}
	if err := checkBigDecimalBoundsPainless(out); err != nil {
		return nil, err
	}
	return out, nil
}

// painlessBigInteger represents an arbitrary-precision java.math.BigInteger in Painless.
type painlessBigInteger struct {
	val *big.Int
}

func newPainlessBigInteger(v *big.Int) *painlessBigInteger {
	if v == nil {
		return &painlessBigInteger{val: big.NewInt(0)}
	}
	return &painlessBigInteger{val: new(big.Int).Set(v)}
}

func parsePainlessBigIntegerChecked(v any) (*painlessBigInteger, error) {
	switch tv := v.(type) {
	case *painlessBigInteger:
		if tv == nil || tv.val == nil {
			return nil, nil
		}
		if err := checkBigIntBitsPainless(tv.val); err != nil {
			return nil, err
		}
		return newPainlessBigInteger(tv.val), nil
	case *painlessBigDecimal:
		if tv == nil || tv.unscaled == nil {
			return nil, nil
		}
		bi, err := tv.toBigIntChecked()
		if err != nil {
			return nil, err
		}
		return newPainlessBigInteger(bi), nil
	case int:
		return newPainlessBigInteger(big.NewInt(int64(tv))), nil
	case int64:
		return newPainlessBigInteger(big.NewInt(tv)), nil
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, nil
		}
		return newPainlessBigInteger(big.NewInt(int64(tv))), nil
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if len(strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+"), "0")) > 20000 {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: fmt.Sprintf("BigInteger exceeds maximum bit length (%d)", maxBigIntBits)}
		}
		if bi, ok := new(big.Int).SetString(s, 10); ok {
			if err := checkBigIntBitsPainless(bi); err != nil {
				return nil, err
			}
			return newPainlessBigInteger(bi), nil
		}
		return nil, nil
	case string:
		s := strings.TrimSpace(tv)
		if len(strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+"), "0")) > 20000 {
			return nil, &painlessExceptionError{exType: "ArithmeticException", message: fmt.Sprintf("BigInteger exceeds maximum bit length (%d)", maxBigIntBits)}
		}
		if bi, ok := new(big.Int).SetString(s, 10); ok {
			if err := checkBigIntBitsPainless(bi); err != nil {
				return nil, err
			}
			return newPainlessBigInteger(bi), nil
		}
		return nil, nil
	}
	return nil, nil
}

func parsePainlessBigInteger(v any) (*painlessBigInteger, bool) {
	bi, err := parsePainlessBigIntegerChecked(v)
	if err != nil || bi == nil {
		return nil, false
	}
	return bi, true
}

func newPainlessBigIntegerFromBytesChecked(raw []byte) (*painlessBigInteger, error) {
	if len(raw)*8 > maxBigIntBits {
		return nil, &painlessExceptionError{
			exType:  "ArithmeticException",
			message: fmt.Sprintf("BigInteger byte array (%d bits) exceeds maximum (%d bits)", len(raw)*8, maxBigIntBits),
		}
	}
	if len(raw) == 0 {
		return newPainlessBigInteger(big.NewInt(0)), nil
	}
	mag := new(big.Int).SetBytes(raw)
	if raw[0]&0x80 != 0 {
		twoPow := new(big.Int).Lsh(big.NewInt(1), uint(len(raw)*8)) // #nosec G115 -- len(raw) is non-negative
		mag.Sub(mag, twoPow)
	}
	if err := checkBigIntBitsPainless(mag); err != nil {
		return nil, err
	}
	return newPainlessBigInteger(mag), nil
}

func (bi *painlessBigInteger) String() string {
	if bi == nil || bi.val == nil {
		return "0"
	}
	return bi.val.String()
}

func (bi *painlessBigInteger) MarshalJSON() ([]byte, error) {
	if bi == nil || bi.val == nil {
		return []byte("null"), nil
	}
	return []byte(bi.val.String()), nil
}

func (bi *painlessBigInteger) longValue() int64 {
	if bi == nil || bi.val == nil {
		return 0
	}
	return bigIntToLongValuePainless(bi.val)
}

func (bi *painlessBigInteger) intValue() int64 {
	return int64ToInt32Painless(bi.longValue())
}

func (bi *painlessBigInteger) shortValue() int64 {
	return int64ToInt16Painless(bi.longValue())
}

func (bi *painlessBigInteger) byteValue() int64 {
	return int64ToInt8Painless(bi.longValue())
}

func (bi *painlessBigInteger) float64Value() float64 {
	if bi == nil || bi.val == nil {
		return 0
	}
	f, _ := new(big.Float).SetInt(bi.val).Float64()
	return f
}

func (bi *painlessBigInteger) longValueExact() (int64, error) {
	if bi == nil || bi.val == nil {
		return 0, nil
	}
	if !bi.val.IsInt64() {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger out of long range"}
	}
	return bi.val.Int64(), nil
}

func (bi *painlessBigInteger) intValueExact() (int64, error) {
	lv, err := bi.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt32 || lv > math.MaxInt32 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger out of int range"}
	}
	return lv, nil
}

func (bi *painlessBigInteger) shortValueExact() (int64, error) {
	lv, err := bi.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt16 || lv > math.MaxInt16 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger out of short range"}
	}
	return lv, nil
}

func (bi *painlessBigInteger) byteValueExact() (int64, error) {
	lv, err := bi.longValueExact()
	if err != nil {
		return 0, err
	}
	if lv < math.MinInt8 || lv > math.MaxInt8 {
		return 0, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger out of byte range"}
	}
	return lv, nil
}

func (bi *painlessBigInteger) bitLength() int64 {
	if bi == nil || bi.val == nil || bi.val.Sign() == 0 {
		return 0
	}
	if bi.val.Sign() > 0 {
		return int64(bi.val.BitLen())
	}
	// Java BigInteger.bitLength() for negative v is bitLength of (~v) = (-v - 1)
	negMinus1 := new(big.Int).Add(bi.val, big.NewInt(1))
	negMinus1.Abs(negMinus1)
	return int64(negMinus1.BitLen())
}

func (bi *painlessBigInteger) bitCount() int64 {
	if bi == nil || bi.val == nil || bi.val.Sign() == 0 {
		return 0
	}
	target := bi.val
	if target.Sign() < 0 {
		// Java BigInteger.bitCount() counts bits that differ from the sign bit, i.e., popcount(~v) = popcount(-v - 1)
		target = new(big.Int).Add(target, big.NewInt(1))
		target.Abs(target)
	}
	var count int64
	for _, b := range target.Bytes() {
		for x := b; x != 0; x &= x - 1 {
			count++
		}
	}
	return count
}

func (bi *painlessBigInteger) getLowestSetBit() int64 {
	if bi == nil || bi.val == nil || bi.val.Sign() == 0 {
		return -1
	}
	return int64(bi.val.TrailingZeroBits()) // #nosec G115 -- bit index fits in int64
}

func (bi *painlessBigInteger) toByteArray() []any {
	if bi == nil || bi.val == nil || bi.val.Sign() == 0 {
		return []any{int64(0)}
	}
	var raw []byte
	if bi.val.Sign() > 0 {
		raw = bi.val.Bytes()
		if len(raw) == 0 || (raw[0]&0x80) != 0 {
			raw = append([]byte{0}, raw...)
		}
	} else {
		bitLen := int(bi.bitLength())
		numBytes := (bitLen / 8) + 1
		twoPow := new(big.Int).Lsh(big.NewInt(1), uint(numBytes*8)) // #nosec G115 -- numBytes > 0
		tc := new(big.Int).Add(twoPow, bi.val)
		raw = tc.Bytes()
		for len(raw) < numBytes {
			raw = append([]byte{0}, raw...)
		}
	}
	out := make([]any, len(raw))
	for i, b := range raw {
		sb := int64(b)
		if sb >= 128 {
			sb -= 256
		}
		out[i] = sb
	}
	return out
}

// painlessTemporalAdjuster represents a java.time.temporal.TemporalAdjuster instance in Painless.
type painlessTemporalAdjuster struct {
	kind    string
	dow     int // 1 (MONDAY) .. 7 (SUNDAY)
	ordinal int
}

func (ta *painlessTemporalAdjuster) String() string {
	if ta == nil {
		return "TemporalAdjuster"
	}
	return fmt.Sprintf("TemporalAdjuster[%s]", ta.kind)
}

// painlessComparator represents a first-class java.util.Comparator in Painless.
type painlessComparator struct {
	kind       string // "natural", "reverse", "caseInsensitive", "comparing", "nullsFirst", "nullsLast", "lambda"
	keyExpr    string
	lambdaExpr string
	keyCmp     *painlessComparator
	inner      *painlessComparator
	reversed   bool
	thenList   []*painlessComparator
}

func (c *painlessComparator) clone() *painlessComparator {
	if c == nil {
		return nil
	}
	cp := *c
	if len(c.thenList) > 0 {
		cp.thenList = make([]*painlessComparator, len(c.thenList))
		copy(cp.thenList, c.thenList)
	}
	return &cp
}

func (c *painlessComparator) cloneReversed() *painlessComparator {
	if c == nil {
		return &painlessComparator{kind: "reverse"}
	}
	if len(c.thenList) > 0 {
		return &painlessComparator{
			kind:     "nullsFirst",
			inner:    c.clone(),
			reversed: true,
		}
	}
	cp := c.clone()
	cp.reversed = !cp.reversed
	return cp
}

func (c *painlessComparator) String() string {
	if c == nil {
		return "Comparator"
	}
	return fmt.Sprintf("Comparator[%s]", c.kind)
}

// painlessBitSet represents a java.util.BitSet in Painless.
type painlessBitSet struct {
	words []uint64
}

func newPainlessBitSet() *painlessBitSet {
	return &painlessBitSet{}
}

func newPainlessBitSetFromValueOfChecked(v any) (*painlessBitSet, error) {
	bs := newPainlessBitSet()
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return bs, nil
	}
	if len(arr)*64 > maxBitSetBits {
		return nil, &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet word count %d exceeds maximum (%d bits)", len(arr), maxBitSetBits),
		}
	}
	// Heuristic: if any element exceeds byte bounds [-128, 255] or fits 64-bit words,
	// determine whether caller passed a byte[] or long[]. In BitSet.valueOf(long[]) vs BitSet.valueOf(byte[]),
	// check if all elements are within signed byte range [-128, 127] and len > 1 with small values, or treat as long[] if any element > 127 or < -128.
	// Wait: in Java, byte[] has elements in [-128, 127], whereas long[] can also have small values like `new long[] { 5L, 10L }`.
	// How can we distinguish `new byte[] { ... }` vs `new long[] { ... }`?
	// Let's check: if `len(arr)` > 0, in `BitSet.valueOf`, we can check the argument expression in `evalStaticCallPainless` or if `v` was a byte array vs long array!
	// By default here, treat `arr` as `long[]` words, and we can also have `newPainlessBitSetFromBytes(raw []byte)`!
	words := make([]uint64, len(arr))
	for i, elem := range arr {
		iv, _ := toInt64Painless(elem)
		words[i] = uint64(iv) // #nosec G115 -- Intentional Java 64-bit word bit pattern
	}
	bs.words = words
	bs.trimWords()
	return bs, nil
}

func (bs *painlessBitSet) clone() *painlessBitSet {
	if bs == nil {
		return newPainlessBitSet()
	}
	words := make([]uint64, len(bs.words))
	copy(words, bs.words)
	return &painlessBitSet{words: words}
}

func (bs *painlessBitSet) trimWords() {
	if bs == nil {
		return
	}
	for len(bs.words) > 0 && bs.words[len(bs.words)-1] == 0 {
		bs.words = bs.words[:len(bs.words)-1]
	}
}

func (bs *painlessBitSet) ensureWord(wordIdx int) error {
	maxWords := maxBitSetBits / 64
	if wordIdx < 0 || wordIdx >= maxWords {
		return &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet bit index exceeds maximum (%d bits)", maxBitSetBits),
		}
	}
	if wordIdx >= len(bs.words) {
		newWords := make([]uint64, wordIdx+1)
		copy(newWords, bs.words)
		bs.words = newWords
	}
	return nil
}

func (bs *painlessBitSet) set(bitIdx int) error {
	return bs.setBit(bitIdx, true)
}

func (bs *painlessBitSet) clearBit(bitIdx int) error {
	return bs.setBit(bitIdx, false)
}

func (bs *painlessBitSet) setBit(bitIdx int, val bool) error {
	if bitIdx < 0 {
		return &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("bitIndex < 0: %d", bitIdx)}
	}
	if bitIdx >= maxBitSetBits {
		return &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", bitIdx, maxBitSetBits),
		}
	}
	wordIdx := bitIdx / 64
	mask := uint64(1) << uint(bitIdx%64) // #nosec G115 -- bitIdx >= 0
	if val {
		if err := bs.ensureWord(wordIdx); err != nil {
			return err
		}
		bs.words[wordIdx] |= mask
	} else if wordIdx < len(bs.words) {
		bs.words[wordIdx] &^= mask
		bs.trimWords()
	}
	return nil
}

func (bs *painlessBitSet) setRange(fromIdx, toIdx int, val bool, budget *evalBudget) error {
	if fromIdx < 0 || toIdx < 0 || fromIdx > toIdx {
		return &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex: %d, toIndex: %d", fromIdx, toIdx)}
	}
	if toIdx > maxBitSetBits {
		return &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", toIdx, maxBitSetBits),
		}
	}
	if fromIdx == toIdx {
		return nil
	}
	for i := fromIdx; i < toIdx; i++ {
		if budget != nil {
			if err := budget.step(); err != nil {
				return err
			}
		}
		if err := bs.setBit(i, val); err != nil {
			return err
		}
	}
	return nil
}

func (bs *painlessBitSet) flip(bitIdx int) error {
	return bs.flipBit(bitIdx)
}

func (bs *painlessBitSet) flipBit(bitIdx int) error {
	if bitIdx < 0 {
		return &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("bitIndex < 0: %d", bitIdx)}
	}
	if bitIdx >= maxBitSetBits {
		return &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", bitIdx, maxBitSetBits),
		}
	}
	wordIdx := bitIdx / 64
	if err := bs.ensureWord(wordIdx); err != nil {
		return err
	}
	bs.words[wordIdx] ^= uint64(1) << uint(bitIdx%64) // #nosec G115 -- bitIdx >= 0
	bs.trimWords()
	return nil
}

func (bs *painlessBitSet) flipRange(fromIdx, toIdx int, budget *evalBudget) error {
	if fromIdx < 0 || toIdx < 0 || fromIdx > toIdx {
		return &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex: %d, toIndex: %d", fromIdx, toIdx)}
	}
	if toIdx > maxBitSetBits {
		return &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", toIdx, maxBitSetBits),
		}
	}
	for i := fromIdx; i < toIdx; i++ {
		if budget != nil {
			if err := budget.step(); err != nil {
				return err
			}
		}
		if err := bs.flipBit(i); err != nil {
			return err
		}
	}
	return nil
}

func (bs *painlessBitSet) get(bitIdx int) (bool, error) {
	return bs.getBit(bitIdx)
}

func (bs *painlessBitSet) getBit(bitIdx int) (bool, error) {
	if bitIdx < 0 {
		return false, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("bitIndex < 0: %d", bitIdx)}
	}
	wordIdx := bitIdx / 64
	if wordIdx >= len(bs.words) {
		return false, nil
	}
	return (bs.words[wordIdx] & (uint64(1) << uint(bitIdx%64))) != 0, nil // #nosec G115 -- bitIdx >= 0
}

func (bs *painlessBitSet) getRange(fromIdx, toIdx int) (*painlessBitSet, error) {
	if fromIdx < 0 || toIdx < 0 || fromIdx > toIdx {
		return nil, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex: %d, toIndex: %d", fromIdx, toIdx)}
	}
	if toIdx > maxBitSetBits {
		return nil, &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", toIdx, maxBitSetBits),
		}
	}
	res := newPainlessBitSet()
	limit := len(bs.words) * 64
	if toIdx < limit {
		limit = toIdx
	}
	for i := fromIdx; i < limit; i++ {
		if b, _ := bs.getBit(i); b {
			_ = res.setBit(i-fromIdx, true)
		}
	}
	return res, nil
}

func (bs *painlessBitSet) nextSetBit(fromIdx int) (int64, error) {
	if fromIdx < 0 {
		return -1, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex < 0: %d", fromIdx)}
	}
	maxBit := len(bs.words) * 64
	for i := fromIdx; i < maxBit; i++ {
		if b, _ := bs.getBit(i); b {
			return int64(i), nil
		}
	}
	return -1, nil
}

func (bs *painlessBitSet) nextClearBit(fromIdx int) (int64, error) {
	if fromIdx < 0 {
		return -1, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex < 0: %d", fromIdx)}
	}
	maxBit := len(bs.words) * 64
	for i := fromIdx; i < maxBit; i++ {
		if b, _ := bs.getBit(i); !b {
			return int64(i), nil
		}
	}
	if fromIdx > maxBit {
		return int64(fromIdx), nil
	}
	return int64(maxBit), nil
}

func (bs *painlessBitSet) previousSetBit(fromIdx int) (int64, error) {
	if fromIdx < 0 {
		if fromIdx == -1 {
			return -1, nil
		}
		return -1, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex < -1: %d", fromIdx)}
	}
	start := fromIdx
	maxBit := len(bs.words)*64 - 1
	if start > maxBit {
		start = maxBit
	}
	for i := start; i >= 0; i-- {
		if b, _ := bs.getBit(i); b {
			return int64(i), nil
		}
	}
	return -1, nil
}

func (bs *painlessBitSet) previousClearBit(fromIdx int) (int64, error) {
	if fromIdx < 0 {
		if fromIdx == -1 {
			return -1, nil
		}
		return -1, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("fromIndex < -1: %d", fromIdx)}
	}
	maxBit := len(bs.words) * 64
	if fromIdx >= maxBit {
		return int64(fromIdx), nil
	}
	for i := fromIdx; i >= 0; i-- {
		if b, _ := bs.getBit(i); !b {
			return int64(i), nil
		}
	}
	return -1, nil
}

func (bs *painlessBitSet) cardinality() int64 {
	if bs == nil {
		return 0
	}
	var count int64
	for _, w := range bs.words {
		for x := w; x != 0; x &= x - 1 {
			count++
		}
	}
	return count
}

func (bs *painlessBitSet) length() int64 {
	if bs == nil {
		return 0
	}
	bs.trimWords()
	if len(bs.words) == 0 {
		return 0
	}
	lastIdx := len(bs.words) - 1
	w := bs.words[lastIdx]
	bitPos := 0
	for w > 0 {
		bitPos++
		w >>= 1
	}
	return int64(lastIdx*64 + bitPos)
}

func (bs *painlessBitSet) size() int64 {
	if bs == nil {
		return 0
	}
	return int64(len(bs.words) * 64)
}

func (bs *painlessBitSet) intersects(other *painlessBitSet) bool {
	if bs == nil || other == nil {
		return false
	}
	minW := len(bs.words)
	if len(other.words) < minW {
		minW = len(other.words)
	}
	for i := 0; i < minW; i++ {
		if (bs.words[i] & other.words[i]) != 0 {
			return true
		}
	}
	return false
}

func (bs *painlessBitSet) and(other *painlessBitSet) {
	if bs == nil || other == nil {
		return
	}
	if bs == other {
		return
	}
	for i := range bs.words {
		if i < len(other.words) {
			bs.words[i] &= other.words[i]
		} else {
			bs.words[i] = 0
		}
	}
	bs.trimWords()
}

func (bs *painlessBitSet) or(other *painlessBitSet) error {
	if bs == nil || other == nil || bs == other {
		return nil
	}
	if len(other.words) > len(bs.words) {
		if err := bs.ensureWord(len(other.words) - 1); err != nil {
			return err
		}
	}
	for i := range other.words {
		bs.words[i] |= other.words[i]
	}
	bs.trimWords()
	return nil
}

func (bs *painlessBitSet) xor(other *painlessBitSet) error {
	if bs == nil || other == nil {
		return nil
	}
	if bs == other {
		bs.words = nil
		return nil
	}
	if len(other.words) > len(bs.words) {
		if err := bs.ensureWord(len(other.words) - 1); err != nil {
			return err
		}
	}
	for i := range other.words {
		bs.words[i] ^= other.words[i]
	}
	bs.trimWords()
	return nil
}

func (bs *painlessBitSet) andNot(other *painlessBitSet) {
	if bs == nil || other == nil {
		return
	}
	minW := len(bs.words)
	if len(other.words) < minW {
		minW = len(other.words)
	}
	for i := 0; i < minW; i++ {
		bs.words[i] &^= other.words[i]
	}
	bs.trimWords()
}

func (bs *painlessBitSet) toByteArray() []any {
	if bs == nil {
		return []any{}
	}
	bs.trimWords()
	if len(bs.words) == 0 {
		return []any{}
	}
	var raw []byte
	for _, w := range bs.words {
		for b := 0; b < 8; b++ {
			raw = append(raw, byte((w>>uint(b*8))&0xFF)) // #nosec G115 -- masked to 8 bits
		}
	}
	for len(raw) > 0 && raw[len(raw)-1] == 0 {
		raw = raw[:len(raw)-1]
	}
	out := make([]any, len(raw))
	for i, b := range raw {
		sb := int64(b)
		if sb >= 128 {
			sb -= 256
		}
		out[i] = sb
	}
	return out
}

func (bs *painlessBitSet) toLongArray() []any {
	if bs == nil {
		return []any{}
	}
	bs.trimWords()
	out := make([]any, len(bs.words))
	for i, w := range bs.words {
		out[i] = int64(w) // #nosec G115 -- Intentional Java 64-bit signed long bit pattern
	}
	return out
}

func (bs *painlessBitSet) streamSlice() []any {
	if bs == nil {
		return []any{}
	}
	var out []any
	maxBit := len(bs.words) * 64
	for i := 0; i < maxBit; i++ {
		if b, _ := bs.getBit(i); b {
			out = append(out, int64(i))
		}
	}
	if out == nil {
		return []any{}
	}
	return out
}

func (bs *painlessBitSet) equals(other any) bool {
	o, ok := other.(*painlessBitSet)
	if !ok || bs == nil || o == nil {
		return false
	}
	bs.trimWords()
	o.trimWords()
	if len(bs.words) != len(o.words) {
		return false
	}
	for i := range bs.words {
		if bs.words[i] != o.words[i] {
			return false
		}
	}
	return true
}

func (bs *painlessBitSet) String() string {
	if bs == nil {
		return "{}"
	}
	var parts []string
	maxBit := len(bs.words) * 64
	for i := 0; i < maxBit; i++ {
		if b, _ := bs.getBit(i); b {
			parts = append(parts, strconv.Itoa(i))
		}
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// painlessStringJoiner represents a java.util.StringJoiner in Painless.
type painlessStringJoiner struct {
	delim    string
	prefix   string
	suffix   string
	parts    []string
	emptyVal *string
	hasValue bool
}

func (sj *painlessStringJoiner) length() int64 {
	if sj == nil {
		return 0
	}
	return int64(utf8.RuneCountInString(sj.String()))
}

func (sj *painlessStringJoiner) String() string {
	if sj == nil {
		return ""
	}
	if !sj.hasValue && len(sj.parts) == 0 {
		if sj.emptyVal != nil {
			return *sj.emptyVal
		}
		return sj.prefix + sj.suffix
	}
	return sj.prefix + strings.Join(sj.parts, sj.delim) + sj.suffix
}

// painlessUserField represents a field declaration in a user-defined Painless class.
type painlessUserField struct {
	name     string
	typeName string
	initExpr string
}

// painlessUserClass represents a user-defined class (`class Foo { ... }`) in Painless.
type painlessUserClass struct {
	name          string
	parentName    string
	parent        *painlessUserClass
	fields        []painlessUserField
	staticFields  []painlessUserField
	staticValues  map[string]any
	constructors  []*painlessUserFunc
	methods       map[string][]*painlessUserFunc
	staticMethods map[string][]*painlessUserFunc
}

// painlessUserObject represents an instantiated user-defined class object in Painless.
type painlessUserObject struct {
	class  *painlessUserClass
	fields map[string]any
}

func (uo *painlessUserObject) String() string {
	if uo == nil || uo.class == nil {
		return "Object"
	}
	if uo.class.findMethod("toString") != nil {
		if res, err := evalUserClassMethodWithArgsPainless(uo, uo.class, "toString", nil, false, nil, nil, 0); err == nil && res != nil {
			return fmt.Sprintf("%v", res)
		}
	}
	return fmt.Sprintf("%s@%p", uo.class.name, uo)
}

// UpdateRequest models an Elasticsearch `/_update/<id>` or `/_update_by_query` mutation spec.
type UpdateRequest struct {
	Doc                map[string]any `json:"doc,omitempty"`
	DocAsUpsert        bool           `json:"doc_as_upsert,omitempty"`
	DetectNoop         *bool          `json:"detect_noop,omitempty"`
	Upsert             map[string]any `json:"upsert,omitempty"`
	ScriptedUpsert     bool           `json:"scripted_upsert,omitempty"`
	Script             *ScriptSpec    `json:"script,omitempty"`
	MetaID             string         `json:"-"`
	MetaIndex          string         `json:"-"`
	MetaRouting        string         `json:"-"`
	MetaVersion        int64          `json:"-"`
	MetaVersionNil     bool           `json:"-"`
	MetaVersionMutated bool           `json:"-"`
	MetaOp             string         `json:"-"`
	AllowMetaMutation  bool           `json:"-"`
	IsUBQ              bool           `json:"-"`
	IsES8              bool           `json:"-"`
	UpsertInsertMode   bool           `json:"-"`
}

type ScriptSpec struct {
	Source string         `json:"source,omitempty"`
	ID     string         `json:"id,omitempty"`
	Lang   string         `json:"lang,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

var (
	reCtxOp                = regexp.MustCompile(`(?s)^ctx\??\.op\s*=\s*(.+)$`)
	reCtxIncDec            = regexp.MustCompile(`^(?:(\+\+|--)\s*ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)|ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\s*(\+\+|--))$`)
	reCompoundAssign       = regexp.MustCompile(`(?s)^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\s*(\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>>=|>>=)\s*(.+)$`)
	reAssignParam          = regexp.MustCompile(`(?s)^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\s*=\s*(.+)$`)
	reRemoveField          = regexp.MustCompile(`^ctx\??\._source\??(?:\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+))?\.remove\(\s*(.+?)\s*\)$`)
	reClearField           = regexp.MustCompile(`^ctx\??(?:\._source\??)?(?:\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+))?\.clear\(\s*\)$`)
	reArrayAdd             = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.add\(\s*(.+?)\s*\)$`)
	reArraySet             = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.set\(\s*(.+)\s*\)$`)
	reArrayAddAll          = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.addAll\(\s*(.+?)\s*\)$`)
	reArrayRemoveAll       = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.removeAll\(\s*(.+?)\s*\)$`)
	reArrayRetainAll       = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.retainAll\(\s*(.+?)\s*\)$`)
	reMapPut               = regexp.MustCompile(`^ctx\??\._source\??(?:\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+))?\.put\(\s*(.+)\s*\)$`)
	reMapPutAll            = regexp.MustCompile(`^ctx\??\._source\??(?:\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+))?\.putAll\(\s*(.+?)\s*\)$`)
	reArrayRemoveIf        = regexp.MustCompile(`^ctx\??\._source\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\.removeIf\(\s*\(?\s*(?:[a-zA-Z_$][a-zA-Z0-9_$<>[\]]*\s+)?([a-zA-Z0-9_$]+)\s*\)?\s*->\s*(.+)\s*\)$`)
	reLocalIncDec          = regexp.MustCompile(`^(?:(\+\+|--)\s*([a-zA-Z_$][a-zA-Z0-9_$]*\??(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)|([a-zA-Z_$][a-zA-Z0-9_$]*\??(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\s*(\+\+|--))$`)
	reLocalRemoveField     = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.remove\(\s*(.+?)\s*\)$`)
	reLocalClearField      = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.clear\(\s*\)$`)
	reLocalArrayAdd        = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.add\(\s*(.+?)\s*\)$`)
	reLocalArraySet        = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.set\(\s*(.+)\s*\)$`)
	reLocalArrayAddAll     = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.addAll\(\s*(.+?)\s*\)$`)
	reLocalArrayRemoveAll  = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.removeAll\(\s*(.+?)\s*\)$`)
	reLocalArrayRetainAll  = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.retainAll\(\s*(.+?)\s*\)$`)
	reLocalMapPut          = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.put\(\s*(.+)\s*\)$`)
	reLocalMapPutAll       = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.putAll\(\s*(.+?)\s*\)$`)
	reLocalArrayRemoveIf   = regexp.MustCompile(`^([a-zA-Z_$][a-zA-Z0-9_$]*(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\.removeIf\(\s*\(?\s*(?:[a-zA-Z_$][a-zA-Z0-9_$<>[\]]*\s+)?([a-zA-Z0-9_$]+)\s*\)?\s*->\s*(.+)\s*\)$`)
	reLocalCompoundAssign  = regexp.MustCompile(`(?s)^([a-zA-Z_$][a-zA-Z0-9_$]*\??(?:\.[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)*)\s*(\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>>=|>>=)\s*(.+)$`)
	reLocalPropAssign      = regexp.MustCompile(`(?s)^([a-zA-Z_$][a-zA-Z0-9_$]*)\??\.([a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+)\s*=\s*(.+)$`)
	reLocalVarAssign       = regexp.MustCompile(`(?s)^(?:(?:def|boolean|Boolean|int|Integer|long|Long|double|Double|float|Float|Number|Short|short|Byte|byte|Character|char|String|CharSequence|Object|Map\.Entry|Map|HashMap|LinkedHashMap|TreeMap|NavigableMap|SortedMap|List|ArrayList|LinkedList|Set|HashSet|LinkedHashSet|TreeSet|NavigableSet|SortedSet|Deque|ArrayDeque|Queue|PriorityQueue|Collection|ZonedDateTime|OffsetDateTime|Instant|LocalDateTime|LocalDate|(?:java\.time\.)?LocalTime|(?:java\.time\.)?OffsetTime|(?:java\.time\.)?Clock|(?:java\.math\.)?BigDecimal|(?:java\.math\.)?BigInteger|(?:java\.math\.)?MathContext|(?:java\.math\.)?RoundingMode|YearMonth|(?:java\.time\.)?Year|(?:java\.time\.)?MonthDay|(?:java\.time\.temporal\.)?ChronoField|(?:java\.time\.temporal\.)?IsoFields|(?:java\.time\.temporal\.)?ValueRange|(?:java\.time\.temporal\.)?TemporalAdjuster|(?:java\.time\.temporal\.)?TemporalAdjusters|DayOfWeek|DayOfWeekEnum|Month|MonthEnum|DateTimeFormatter|TextStyle|Locale|Duration|Period|ChronoUnit|ZoneId|ZoneOffset|Pattern|Matcher|(?:java\.util\.regex\.)?MatchResult|(?:java\.util\.function\.)?(?:Predicate|BiPredicate|Supplier|IntSupplier|LongSupplier|DoubleSupplier|BooleanSupplier|Function|BiFunction|IntFunction|LongFunction|DoubleFunction|UnaryOperator|BinaryOperator|Consumer|BiConsumer)|Runnable|Metadata|UpdateMetadata|Version|GeoPoint|GeoBoundingBox|GeoShapeDocValues|Geometry|GeoShape|IPAddress|DenseVector|DenseVectorField|DenseVectorDocValue|Grok|Dissect|BytesRef|ByteBuffer|(?:java\.net\.)?URI|(?:java\.net\.)?URL|StringBuilder|StringBuffer|(?:java\.lang\.)?Class|(?:java\.util\.)?UUID|(?:java\.util\.)?HexFormat|(?:java\.util\.)?Comparator|(?:java\.util\.)?BitSet|(?:java\.util\.)?StringJoiner|Optional|OptionalInt|OptionalLong|OptionalDouble|Stream|IntStream|LongStream|DoubleStream|Charset|IntSummaryStatistics|LongSummaryStatistics|DoubleSummaryStatistics)(?:\s*<[^=;]*>)?(?:\s*\[\s*\])*\s+)?([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+)$`)
	reNullVarDecl          = regexp.MustCompile(`^(?:def|boolean|Boolean|int|Integer|long|Long|double|Double|float|Float|Number|Short|short|Byte|byte|Character|char|String|CharSequence|Object|Map\.Entry|Map|HashMap|LinkedHashMap|TreeMap|NavigableMap|SortedMap|List|ArrayList|LinkedList|Set|HashSet|LinkedHashSet|TreeSet|NavigableSet|SortedSet|Deque|ArrayDeque|Queue|PriorityQueue|Collection|ZonedDateTime|OffsetDateTime|Instant|LocalDateTime|LocalDate|(?:java\.time\.)?LocalTime|(?:java\.time\.)?OffsetTime|(?:java\.time\.)?Clock|(?:java\.math\.)?BigDecimal|(?:java\.math\.)?BigInteger|(?:java\.math\.)?MathContext|(?:java\.math\.)?RoundingMode|YearMonth|(?:java\.time\.)?Year|(?:java\.time\.)?MonthDay|(?:java\.time\.temporal\.)?ChronoField|(?:java\.time\.temporal\.)?IsoFields|(?:java\.time\.temporal\.)?ValueRange|(?:java\.time\.temporal\.)?TemporalAdjuster|(?:java\.time\.temporal\.)?TemporalAdjusters|DayOfWeek|DayOfWeekEnum|Month|MonthEnum|DateTimeFormatter|TextStyle|Locale|Duration|Period|ChronoUnit|ZoneId|ZoneOffset|Pattern|Matcher|(?:java\.util\.regex\.)?MatchResult|(?:java\.util\.function\.)?(?:Predicate|BiPredicate|Supplier|IntSupplier|LongSupplier|DoubleSupplier|BooleanSupplier|Function|BiFunction|IntFunction|LongFunction|DoubleFunction|UnaryOperator|BinaryOperator|Consumer|BiConsumer)|Runnable|Metadata|UpdateMetadata|Version|GeoPoint|GeoBoundingBox|GeoShapeDocValues|Geometry|GeoShape|IPAddress|DenseVector|DenseVectorField|DenseVectorDocValue|Grok|Dissect|BytesRef|ByteBuffer|(?:java\.net\.)?URI|(?:java\.net\.)?URL|StringBuilder|StringBuffer|(?:java\.lang\.)?Class|(?:java\.util\.)?UUID|(?:java\.util\.)?HexFormat|(?:java\.util\.)?Comparator|(?:java\.util\.)?BitSet|(?:java\.util\.)?StringJoiner|Optional|OptionalInt|OptionalLong|OptionalDouble|Stream|IntStream|LongStream|DoubleStream|Charset|IntSummaryStatistics|LongSummaryStatistics|DoubleSummaryStatistics)(?:\s*<[^=;]*>)?(?:\s*\[\s*\])*\s+([a-zA-Z_$][a-zA-Z0-9_$]*)$`)
	reVarTypeDeclPrefix    = regexp.MustCompile(`(?s)^((?:def|boolean|Boolean|int|Integer|long|Long|double|Double|float|Float|Number|Short|short|Byte|byte|Character|char|String|CharSequence|Object|Map\.Entry|Map|HashMap|LinkedHashMap|TreeMap|NavigableMap|SortedMap|List|ArrayList|LinkedList|Set|HashSet|LinkedHashSet|TreeSet|NavigableSet|SortedSet|Deque|ArrayDeque|Queue|PriorityQueue|Collection|ZonedDateTime|OffsetDateTime|Instant|LocalDateTime|LocalDate|(?:java\.time\.)?LocalTime|(?:java\.time\.)?OffsetTime|(?:java\.time\.)?Clock|(?:java\.math\.)?BigDecimal|(?:java\.math\.)?BigInteger|(?:java\.math\.)?MathContext|(?:java\.math\.)?RoundingMode|YearMonth|(?:java\.time\.)?Year|(?:java\.time\.)?MonthDay|(?:java\.time\.temporal\.)?ChronoField|(?:java\.time\.temporal\.)?IsoFields|(?:java\.time\.temporal\.)?ValueRange|(?:java\.time\.temporal\.)?TemporalAdjuster|(?:java\.time\.temporal\.)?TemporalAdjusters|DayOfWeek|DayOfWeekEnum|Month|MonthEnum|DateTimeFormatter|TextStyle|Locale|Duration|Period|ChronoUnit|ZoneId|ZoneOffset|Pattern|Matcher|(?:java\.util\.regex\.)?MatchResult|(?:java\.util\.function\.)?(?:Predicate|BiPredicate|Supplier|IntSupplier|LongSupplier|DoubleSupplier|BooleanSupplier|Function|BiFunction|IntFunction|LongFunction|DoubleFunction|UnaryOperator|BinaryOperator|Consumer|BiConsumer)|Runnable|Metadata|UpdateMetadata|Version|GeoPoint|GeoBoundingBox|GeoShapeDocValues|Geometry|GeoShape|IPAddress|DenseVector|DenseVectorField|DenseVectorDocValue|Grok|Dissect|BytesRef|ByteBuffer|(?:java\.net\.)?URI|(?:java\.net\.)?URL|StringBuilder|StringBuffer|(?:java\.lang\.)?Class|(?:java\.util\.)?UUID|(?:java\.util\.)?HexFormat|(?:java\.util\.)?Comparator|(?:java\.util\.)?BitSet|(?:java\.util\.)?StringJoiner|Optional|OptionalInt|OptionalLong|OptionalDouble|Stream|IntStream|LongStream|DoubleStream|Charset|IntSummaryStatistics|LongSummaryStatistics|DoubleSummaryStatistics)(?:\s*<[^=;]*>)?(?:\s*\[\s*\])*)\s+(.+)$`)
	reUserFuncHeaderPrefix = regexp.MustCompile(`^(void|def|boolean|Boolean|int|Integer|long|Long|double|Double|float|Float|Number|Short|short|Byte|byte|Character|char|String|CharSequence|Object|Map\.Entry|Map|HashMap|LinkedHashMap|TreeMap|NavigableMap|SortedMap|List|ArrayList|LinkedList|Set|HashSet|LinkedHashSet|TreeSet|NavigableSet|SortedSet|Deque|ArrayDeque|Queue|PriorityQueue|Collection|ZonedDateTime|OffsetDateTime|Instant|LocalDateTime|LocalDate|(?:java\.time\.)?LocalTime|(?:java\.time\.)?OffsetTime|(?:java\.time\.)?Clock|(?:java\.math\.)?BigDecimal|(?:java\.math\.)?BigInteger|(?:java\.math\.)?MathContext|(?:java\.math\.)?RoundingMode|YearMonth|(?:java\.time\.)?Year|(?:java\.time\.)?MonthDay|(?:java\.time\.temporal\.)?ChronoField|(?:java\.time\.temporal\.)?IsoFields|(?:java\.time\.temporal\.)?ValueRange|(?:java\.time\.temporal\.)?TemporalAdjuster|(?:java\.time\.temporal\.)?TemporalAdjusters|DayOfWeek|DayOfWeekEnum|Month|MonthEnum|DateTimeFormatter|TextStyle|Locale|Duration|Period|ChronoUnit|ZoneId|ZoneOffset|Pattern|Matcher|(?:java\.util\.regex\.)?MatchResult|(?:java\.util\.function\.)?(?:Predicate|BiPredicate|Supplier|IntSupplier|LongSupplier|DoubleSupplier|BooleanSupplier|Function|BiFunction|IntFunction|LongFunction|DoubleFunction|UnaryOperator|BinaryOperator|Consumer|BiConsumer)|Runnable|Metadata|UpdateMetadata|Version|GeoPoint|GeoBoundingBox|GeoShapeDocValues|Geometry|GeoShape|IPAddress|DenseVector|DenseVectorField|DenseVectorDocValue|Grok|Dissect|BytesRef|ByteBuffer|(?:java\.net\.)?URI|(?:java\.net\.)?URL|StringBuilder|StringBuffer|(?:java\.lang\.)?Class|(?:java\.util\.)?UUID|(?:java\.util\.)?HexFormat|(?:java\.util\.)?Comparator|(?:java\.util\.)?BitSet|(?:java\.util\.)?StringJoiner|Optional|OptionalInt|OptionalLong|OptionalDouble|Stream|IntStream|LongStream|DoubleStream|Charset|IntSummaryStatistics|LongSummaryStatistics|DoubleSummaryStatistics|[a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*<[^>]*>)?(?:\s*\[\s*\])*\s+([a-zA-Z_$][a-zA-Z0-9_$]*)$`)
	reIdentAssign          = regexp.MustCompile(`(?s)^([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(.+)$`)
	reIdentOnly            = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$]*$`)
	reSimpleFieldPath      = regexp.MustCompile(`^[a-zA-Z0-9_$_.@/:?\x00-\x08\x10-\x1f\x7f-]+$`)
	reNumericLiteralSuffix = regexp.MustCompile(`^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?[lLdDfF]$`)
)

// ApplyUpdate applies either a partial `doc` deep merge or an embedded Painless `script`
// against a raw `_source` JSON payload and returns the mutated `_source` JSON bytes.
func ApplyUpdate(rawSource json.RawMessage, req *UpdateRequest) (json.RawMessage, error) {
	updated, _, err := ApplyUpdateWithResult(rawSource, req, len(bytes.TrimSpace(rawSource)) > 0)
	return updated, err
}

// ApplyUpdateWithResult applies an `UpdateRequest` and returns `(updatedSource, opResult, error)`
// where `opResult` is `"updated"`, `"created"`, `"noop"`, or `"deleted"`.
func ApplyUpdateWithResult(rawSource json.RawMessage, req *UpdateRequest, docExisted bool) (json.RawMessage, string, error) {
	var doc map[string]any
	trimmed := bytes.TrimSpace(rawSource)
	if len(trimmed) > 0 {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&doc); err != nil {
			return nil, "", fmt.Errorf("failed to unmarshal _source for update: %w", err)
		}
	}
	if doc == nil {
		doc = make(map[string]any)
	}

	if !docExisted {
		if req.Upsert != nil {
			deepMergeMap(doc, req.Upsert)
			if !req.ScriptedUpsert {
				out, err := json.Marshal(doc)
				return json.RawMessage(out), "created", err
			}
		} else if req.DocAsUpsert && req.Doc != nil {
			deepMergeMap(doc, req.Doc)
			if !req.ScriptedUpsert {
				out, err := json.Marshal(doc)
				return json.RawMessage(out), "created", err
			}
		}
	}

	detectNoop := req.DetectNoop == nil || *req.DetectNoop
	var preMergeSnapshot []byte
	if docExisted && detectNoop && req.Doc != nil && (req.Script == nil || strings.TrimSpace(req.Script.Source) == "") {
		preMergeSnapshot, _ = json.Marshal(doc)
	}

	if len(req.Doc) > 0 && (docExisted || (!req.ScriptedUpsert && !req.DocAsUpsert)) {
		deepMergeMap(doc, req.Doc)
	}

	opResult := "updated"
	if !docExisted {
		opResult = "created"
	}

	if req.Script != nil && strings.TrimSpace(req.Script.Source) != "" {
		scriptParams := make(map[string]any, len(req.Script.Params)+5)
		for k, v := range req.Script.Params {
			scriptParams[k] = v
		}
		if req.MetaID != "" {
			scriptParams["_ctx_id"] = req.MetaID
		}
		if req.MetaIndex != "" {
			scriptParams["_ctx_index"] = req.MetaIndex
		}
		if req.MetaRouting != "" {
			scriptParams["_ctx_routing"] = req.MetaRouting
		}
		if req.MetaVersion != 0 {
			scriptParams["_ctx_version"] = req.MetaVersion
		} else if req.IsUBQ && req.IsES8 && !req.MetaVersionMutated {
			scriptParams["_ctx_version"] = int64(-1)
		}
		if req.MetaOp != "" {
			scriptParams["_ctx_op"] = req.MetaOp
		} else if !docExisted {
			scriptParams["_ctx_op"] = "create"
		} else {
			scriptParams["_ctx_op"] = "index"
		}
		if req.IsUBQ {
			scriptParams["__is_ubq"] = true
		}
		if req.IsES8 {
			scriptParams["__is_es8"] = true
		}
		if req.UpsertInsertMode || (!docExisted && !req.AllowMetaMutation && (req.Upsert != nil || req.DocAsUpsert || req.ScriptedUpsert)) {
			scriptParams["__upsert_insert_mode"] = true
			if req.MetaRouting == "" {
				scriptParams["__upsert_forbid_routing"] = true
			}
		}
		if !req.AllowMetaMutation {
			scriptParams["__readonly_ctx_meta"] = true
			scriptParams["__is_update_doc"] = true
		}
		ctxOp, err := EvalPainlessWithOp(doc, req.Script.Source, scriptParams)
		if err != nil {
			return nil, "", err
		}
		if ctxOp != "" {
			req.MetaOp = ctxOp
		}
		if v, exists := scriptParams["_ctx_routing"]; exists {
			if v == nil {
				req.MetaRouting = ""
			} else {
				req.MetaRouting = strings.TrimSpace(fmt.Sprintf("%v", v))
			}
		}
		if req.AllowMetaMutation {
			if v, exists := scriptParams["_ctx_id"]; exists {
				if v == nil {
					req.MetaID = ""
				} else {
					req.MetaID = strings.TrimSpace(fmt.Sprintf("%v", v))
				}
			}
			if v, exists := scriptParams["_ctx_index"]; exists {
				if v == nil {
					req.MetaIndex = ""
				} else if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
					req.MetaIndex = s
				}
			}
			if mut, ok := scriptParams["_ctx_version_mutated"].(bool); ok && mut {
				req.MetaVersionMutated = true
				if v, exists := scriptParams["_ctx_version"]; exists {
					if v == nil {
						req.MetaVersion = 0
						req.MetaVersionNil = true
					} else if vf, ok := toFloat64(v); ok {
						verInt := int64(vf)
						if err := ValidateCtxVersion(verInt, true, req.IsUBQ, req.IsES8); err != nil {
							return nil, "", err
						}
						req.MetaVersion = verInt
						req.MetaVersionNil = false
					}
				}
			} else if v, exists := scriptParams["_ctx_version"]; exists && (!req.IsUBQ || !req.IsES8) {
				if v == nil {
					req.MetaVersion = 0
					req.MetaVersionNil = true
				} else if vf, ok := toFloat64(v); ok {
					req.MetaVersion = int64(vf)
					req.MetaVersionNil = false
				}
			}
		} else if mut, ok := scriptParams["_ctx_version_mutated"].(bool); ok && mut {
			if v, exists := scriptParams["_ctx_version"]; exists && v != nil {
				if vf, ok := toFloat64(v); ok {
					if err := ValidateCtxVersion(int64(vf), true, req.IsUBQ, req.IsES8); err != nil {
						return nil, "", err
					}
				}
			}
		}
		if req.IsUBQ {
			normOp := strings.ToLower(strings.TrimSpace(ctxOp))
			if err := ValidateUBQCtxOp(normOp, req.IsES8); err != nil {
				return nil, "", err
			}
			switch normOp {
			case "", "index":
			case "noop":
				return rawSource, "noop", nil
			case "delete":
				opResult = "deleted"
			}
		} else {
			switch strings.ToLower(ctxOp) {
			case "", "index", "update":
			case "noop", "none":
				return rawSource, "noop", nil
			case "delete", "drop":
				opResult = "deleted"
			case "create":
				if disallowCreate, _ := scriptParams["__disallow_update_create_op"].(bool); disallowCreate && docExisted && !req.AllowMetaMutation {
					return nil, "", fmt.Errorf("illegal_argument_exception: Operation [create] is not supported, only [index, delete, noop, none] are allowed")
				}
				opResult = "created"
			default:
				return nil, "", fmt.Errorf("illegal_argument_exception: Operation [%s] is not supported, only [index, create, update, delete, noop, none] are allowed", ctxOp)
			}
		}
	}

	if err := ValidateAcyclicValue(doc); err != nil {
		return nil, "", err
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	if len(preMergeSnapshot) > 0 && jsonBytesSemanticallyEqual(preMergeSnapshot, out) {
		return rawSource, "noop", nil
	}
	return json.RawMessage(out), opResult, nil
}

func jsonBytesSemanticallyEqual(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	var va, vb any
	if err := json.Unmarshal(a, &va); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &vb); err != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

const (
	MaxPainlessSteps       = 10_000
	MaxPainlessDepth       = 32
	MaxPainlessSliceItems  = 10_000
	MaxPainlessStringBytes = MaxPainlessSliceItems * 100
)

func safePainlessSprintfR77(fmtStr string, args []any) (string, error) {
	const maxFmtWidth = 65536
	for i := 0; i < len(fmtStr); i++ {
		if fmtStr[i] != '%' {
			continue
		}
		i++
		if i >= len(fmtStr) {
			break
		}
		if fmtStr[i] == '%' {
			continue
		}
		hasHash := false
		for i < len(fmtStr) {
			c := fmtStr[i]
			if c == '+' || c == '-' || c == '#' || c == '0' || c == ' ' {
				if c == '#' {
					hasHash = true
				}
				i++
				continue
			}
			break
		}
		if i < len(fmtStr) && fmtStr[i] == '[' {
			for i < len(fmtStr) && fmtStr[i] != ']' {
				i++
			}
			if i < len(fmtStr) {
				i++
			}
		}
		width := 0
		for i < len(fmtStr) && fmtStr[i] >= '0' && fmtStr[i] <= '9' {
			width = width*10 + int(fmtStr[i]-'0')
			if width > maxFmtWidth {
				return "", fmt.Errorf("painless string format width exceeds maximum allowed (%d)", maxFmtWidth)
			}
			i++
		}
		if i < len(fmtStr) && fmtStr[i] == '*' {
			return "", fmt.Errorf("painless dynamic format width '*' is not allowed")
		}
		if i < len(fmtStr) && fmtStr[i] == '.' {
			i++
			if i < len(fmtStr) && fmtStr[i] == '[' {
				for i < len(fmtStr) && fmtStr[i] != ']' {
					i++
				}
				if i < len(fmtStr) {
					i++
				}
			}
			prec := 0
			for i < len(fmtStr) && fmtStr[i] >= '0' && fmtStr[i] <= '9' {
				prec = prec*10 + int(fmtStr[i]-'0')
				if prec > maxFmtWidth {
					return "", fmt.Errorf("painless string format precision exceeds maximum allowed (%d)", maxFmtWidth)
				}
				i++
			}
			if i < len(fmtStr) && fmtStr[i] == '*' {
				return "", fmt.Errorf("painless dynamic format precision '*' is not allowed")
			}
		}
		if i < len(fmtStr) && fmtStr[i] == '[' {
			for i < len(fmtStr) && fmtStr[i] != ']' {
				i++
			}
			if i < len(fmtStr) {
				i++
			}
		}
		if i < len(fmtStr) {
			verb := fmtStr[i]
			if verb == 'p' || (verb == 'v' && hasHash) {
				return "", fmt.Errorf("painless format verb %%%c is not allowed", verb)
			}
		}
	}
	out := fmt.Sprintf(fmtStr, args...)
	if len(out) > MaxPainlessStringBytes {
		return "", fmt.Errorf("formatted string exceeds max length (%d bytes)", MaxPainlessStringBytes)
	}
	return out, nil
}

type painlessUserFunc struct {
	name       string
	returnType string
	paramTypes []string
	paramNames []string
	body       string
}

type painlessMatcher struct {
	re                      *regexp.Regexp
	pat                     *painlessPattern
	input                   string
	curPos                  int
	lastMatch               []int
	appendPos               int
	regionStart             int
	regionEnd               int
	hasRegion               bool
	transparentBounds       bool
	anchoringBoundsDisabled bool
	lastSearchHitEnd        bool
	lastSearchRequireEnd    bool
}

type evalBudget struct {
	steps             int
	depth             int
	nowMillis         int64
	ctxOp             string
	hasCtxOp          bool
	ctxID             any
	hasCtxID          bool
	ctxIndex          any
	hasCtxIndex       bool
	ctxRouting        any
	hasCtxRouting     bool
	ctxVersion        any
	hasCtxVersion     bool
	emittedVals       []any
	userFuncs         map[string]*painlessUserFunc
	userFuncOverloads map[string]map[int]*painlessUserFunc
	userClasses       map[string]*painlessUserClass
	unmodSlices       map[uintptr]bool
	unmodMaps         map[uintptr]bool
	setSlices         map[uintptr]bool
	arrayTypes        map[uintptr]string
	pinnedRefs        []any
	pinnedElements    int
	stickyErr         error
	metadataMap       map[string]any
	emitContext       string
}

func latchCtxMetaOnBudget(budget *evalBudget, path []string, val any) {
	if budget == nil || len(path) != 1 {
		return
	}
	switch path[0] {
	case "_ctx_id":
		budget.ctxID = val
		budget.hasCtxID = true
	case "_ctx_index":
		budget.ctxIndex = val
		budget.hasCtxIndex = true
	case "_ctx_routing":
		budget.ctxRouting = val
		budget.hasCtxRouting = true
	case "_ctx_version":
		budget.ctxVersion = val
		budget.hasCtxVersion = true
	case "_ctx_op":
		if val == nil {
			budget.ctxOp = ""
		} else {
			budget.ctxOp = fmt.Sprintf("%v", val)
		}
		budget.hasCtxOp = true
	}
}

func isInternalPainlessMapKey(m map[string]any, k string) bool {
	if strings.HasPrefix(k, "__") {
		return true
	}
	switch k {
	case "_source", "_ingest", "_ctx_id", "_ctx_index", "_ctx_routing", "_ctx_version", "_ctx_version_mutated", "_ctx_op", "_ctx_now", "_now", "_return_val", "_last_expr_val", "__raw_source":
		return true
	}
	if m != nil {
		if ep, ok := m["__explicit_params_keys"].(map[string]bool); ok {
			return !ep[k]
		}
		if sl, ok := m["__script_locals"].(map[string]bool); ok && sl[k] {
			return true
		}
		if ld, ok := m["__loop_declared"].(map[string]bool); ok && ld[k] {
			return true
		}
	}
	return false
}

func rawSourceFromSourceMapPainless(sourceMap map[string]any) (map[string]any, bool) {
	if sourceMap == nil {
		return nil, false
	}
	if rawSrc, ok := sourceMap["__raw_source"].(map[string]any); ok && rawSrc != nil {
		return rawSrc, true
	}
	return nil, false
}

func visiblePainlessMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if isInternalPainlessMapKey(m, k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m != nil && (m["__descending"] != nil || m["__backing_map"] != nil) {
			return comparePainlessValues(keys[i], keys[j]) < 0
		}
		return keys[i] < keys[j]
	})
	if m != nil && m["__descending"] == true {
		for i, j := 0, len(keys)-1; i < j; i, j = i+1, j-1 {
			keys[i], keys[j] = keys[j], keys[i]
		}
	}
	return keys
}

func visiblePainlessMapLen(m map[string]any) int {
	n := 0
	for k := range m {
		if !isInternalPainlessMapKey(m, k) {
			n++
		}
	}
	return n
}

func markExplicitParamsKey(params map[string]any, key string) {
	if params == nil || key == "" {
		return
	}
	if sl, ok := params["__script_locals"].(map[string]bool); ok {
		delete(sl, key)
	}
	if ld, ok := params["__loop_declared"].(map[string]bool); ok {
		delete(ld, key)
	}
	if ep, ok := params["__explicit_params_keys"].(map[string]bool); ok {
		ep[key] = true
	} else {
		params["__explicit_params_keys"] = map[string]bool{key: true}
	}
}

func unmarkExplicitParamsKey(params map[string]any, key string) {
	if params == nil || key == "" {
		return
	}
	if ep, ok := params["__explicit_params_keys"].(map[string]bool); ok {
		delete(ep, key)
	}
}

func isPainlessReservedKeyword(w string) bool {
	switch w {
	case "if", "else", "for", "while", "do", "switch", "case", "default", "try", "catch", "finally", "return", "break", "continue", "throw", "new", "class", "instanceof":
		return true
	}
	return false
}

func parseParamListNamesPainless(paramStr string) []string {
	paramStr = strings.TrimSpace(paramStr)
	if paramStr == "" {
		return nil
	}
	var paramNames []string
	for _, p := range splitTopLevelCommaPainless(paramStr) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if closeIdx := strings.LastIndexAny(p, ">]"); closeIdx >= 0 && closeIdx+1 < len(p) {
			p = strings.TrimSpace(p[closeIdx+1:])
		}
		fields := strings.Fields(p)
		if len(fields) > 0 {
			paramNames = append(paramNames, fields[len(fields)-1])
		}
	}
	return paramNames
}

func parseUserClassDecl(stmt string) (*painlessUserClass, bool) {
	return parseUserClassDeclRound54(stmt)
}

func parseUserFuncDecl(stmt string) (*painlessUserFunc, bool) {
	t := strings.TrimSpace(stmt)
	openP := strings.IndexByte(t, '(')
	if openP <= 0 {
		return nil, false
	}
	headerPrefix := strings.TrimSpace(t[:openP])
	m := reUserFuncHeaderPrefix.FindStringSubmatch(headerPrefix)
	if m == nil {
		return nil, false
	}
	if isPainlessReservedKeyword(m[1]) || isPainlessReservedKeyword(m[2]) {
		return nil, false
	}
	closeP := findMatchingDelimiter(t, openP, '(', ')')
	if closeP < 0 {
		return nil, false
	}
	rest := strings.TrimSpace(t[closeP+1:])
	if !strings.HasPrefix(rest, "{") || findMatchingDelimiter(rest, 0, '{', '}') != len(rest)-1 {
		return nil, false
	}
	paramTypes, paramNames := parseParamListTypesAndNamesRound59(t[openP+1 : closeP])
	return &painlessUserFunc{
		name:       m[2],
		returnType: m[1],
		paramTypes: paramTypes,
		paramNames: paramNames,
		body:       strings.TrimSpace(rest[1 : len(rest)-1]),
	}, true
}

func (b *evalBudget) step() error {
	if b.stickyErr != nil {
		return b.stickyErr
	}
	b.steps++
	if b.steps > MaxPainlessSteps {
		return fmt.Errorf("painless script exceeded maximum step budget (%d)", MaxPainlessSteps)
	}
	return nil
}

func newEvalBudget(params map[string]any) *evalBudget {
	nowMillis := time.Now().UTC().UnixMilli()
	if params != nil {
		if v, ok := params["_ctx_now"]; ok && v != nil {
			if f, fOk := toFloat64(v); fOk && f > 0 {
				nowMillis = int64(f)
			}
		} else if v, ok := params["_now"]; ok && v != nil {
			if f, fOk := toFloat64(v); fOk && f > 0 {
				nowMillis = int64(f)
			}
		}
	}
	return &evalBudget{nowMillis: nowMillis}
}

func getOrInitEvalBudget(params map[string]any) *evalBudget {
	if params != nil {
		if b, ok := params["__eval_budget"].(*evalBudget); ok && b != nil {
			if b.nowMillis == 0 {
				b.nowMillis = newEvalBudget(params).nowMillis
			}
			return b
		}
		b := newEvalBudget(params)
		params["__eval_budget"] = b
		return b
	}
	return newEvalBudget(nil)
}

// Eval evaluates a Painless script expression or multi-statement block and returns its result value.
func Eval(sourceMap map[string]any, scriptSource string, params map[string]any) (any, error) {
	evalParams := make(map[string]any, len(params)+4)
	explicitParams := make(map[string]bool, len(params))
	for k, v := range params {
		evalParams[k] = v
		if !isInternalPainlessMapKey(nil, k) {
			explicitParams[k] = true
		}
	}
	evalParams["__script_locals"] = make(map[string]bool)
	evalParams["__explicit_params_keys"] = explicitParams
	if sourceMap != nil && evalParams["_source"] == nil {
		if rawSrc, ok := rawSourceFromSourceMapPainless(sourceMap); ok {
			evalParams["_source"] = rawSrc
		} else {
			evalParams["_source"] = sourceMap
		}
	}
	cleaned := strings.TrimSpace(stripPainlessComments(scriptSource))
	if cleaned == "" {
		return nil, nil
	}
	ctxOp := ""
	budget := newEvalBudget(evalParams)
	evalParams["__eval_budget"] = budget
	stmts := splitTopLevelStatements(cleaned)
	err := execBlock(sourceMap, cleaned, evalParams, &ctxOp, budget)
	if budget.hasCtxOp {
		evalParams["_ctx_op"] = budget.ctxOp
	} else if ctxOp != "" {
		evalParams["_ctx_op"] = ctxOp
	}
	if budget.hasCtxID {
		evalParams["_ctx_id"] = budget.ctxID
	}
	if budget.hasCtxIndex {
		evalParams["_ctx_index"] = budget.ctxIndex
	}
	if budget.hasCtxRouting {
		evalParams["_ctx_routing"] = budget.ctxRouting
	}
	if budget.hasCtxVersion {
		evalParams["_ctx_version"] = budget.ctxVersion
	}
	if metaErr := syncMetadataMapToParamsRound60(budget, evalParams, params); metaErr != nil && err == nil {
		err = metaErr
	}
	if err == nil && budget.stickyErr != nil {
		err = budget.stickyErr
	}
	if params != nil {
		for _, metaKey := range []string{"_ctx_id", "_ctx_index", "_ctx_routing", "_ctx_version", "_ctx_version_type", "_ctx_op"} {
			if v, exists := evalParams[metaKey]; exists {
				params[metaKey] = v
			}
		}
	}
	if (err == nil || errors.Is(err, errPainlessReturn)) && budget.stickyErr != nil {
		err = budget.stickyErr
	}
	if err != nil && !errors.Is(err, errPainlessReturn) {
		return nil, err
	}
	if sourceMap != nil && isUpdateOrUBQCtxGuardActiveRound61(evalParams) {
		if acErr := ValidateAcyclicValue(sourceMap); acErr != nil {
			return nil, acErr
		}
	}
	if len(budget.emittedVals) > 0 {
		if params != nil {
			params["__emitted_vals"] = budget.emittedVals
		}
		if _, hasRet := evalParams["_return_val"]; !hasRet {
			if len(budget.emittedVals) == 1 {
				return unwrapEmptyOptionalPainless(budget.emittedVals[0]), nil
			}
			return unwrapEmptyOptionalPainless(budget.emittedVals), nil
		}
	}
	if retVal, hasRet := evalParams["_return_val"]; hasRet {
		if params != nil {
			params["__had_explicit_return"] = true
		}
		return unwrapEmptyOptionalPainless(retVal), nil
	}
	if len(stmts) > 0 {
		lastStmt := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmts[len(stmts)-1]), ";"))
		hasExplicitReturn := false
		if strings.HasPrefix(lastStmt, "return ") || strings.HasPrefix(lastStmt, "return(") {
			lastStmt = strings.TrimSpace(strings.TrimPrefix(lastStmt, "return"))
			hasExplicitReturn = true
			if params != nil {
				params["__had_explicit_return"] = true
			}
		}
		if lastStmt != "" && lastStmt != "return" && !strings.HasPrefix(lastStmt, "{") && !strings.HasPrefix(lastStmt, "if ") && !strings.HasPrefix(lastStmt, "if(") && !strings.HasPrefix(lastStmt, "for ") && !strings.HasPrefix(lastStmt, "for(") && !strings.HasPrefix(lastStmt, "while ") && !strings.HasPrefix(lastStmt, "while(") && !strings.HasPrefix(lastStmt, "switch ") && !strings.HasPrefix(lastStmt, "switch(") && !strings.HasPrefix(lastStmt, "try ") && !strings.HasPrefix(lastStmt, "try{") && !strings.HasPrefix(lastStmt, "do ") && !strings.HasPrefix(lastStmt, "do{") && !strings.HasPrefix(lastStmt, "throw ") {
			isAggStateMutation := !hasExplicitReturn && isTopLevelAssignmentStmt(lastStmt) &&
				(strings.HasPrefix(lastStmt, "_agg.") || strings.HasPrefix(lastStmt, "_agg[") ||
					strings.HasPrefix(lastStmt, "state.") || strings.HasPrefix(lastStmt, "state[") ||
					strings.HasPrefix(lastStmt, "params._agg.") || strings.HasPrefix(lastStmt, "params._agg[") ||
					strings.HasPrefix(lastStmt, "params.state.") || strings.HasPrefix(lastStmt, "params.state[") ||
					strings.HasPrefix(lastStmt, "params?._agg.") || strings.HasPrefix(lastStmt, "params?._agg[") ||
					strings.HasPrefix(lastStmt, "params?.state.") || strings.HasPrefix(lastStmt, "params?.state["))
			if !isAggStateMutation {
				if lastVal, hasLast := evalParams["_last_expr_val"]; hasLast {
					return unwrapEmptyOptionalPainless(lastVal), nil
				}
			}
			if !isTopLevelAssignmentStmt(lastStmt) {
				var val any
				var evalErr error
				func() {
					defer func() {
						if r := recover(); r != nil {
							if pEx, ok := r.(*painlessExceptionError); ok {
								evalErr = pEx
								return
							}
							panic(r)
						}
					}()
					val, evalErr = evalRHSExpr(sourceMap, lastStmt, evalParams)
				}()
				if evalErr != nil {
					var pEx *painlessExceptionError
					if errors.As(evalErr, &pEx) {
						return nil, evalErr
					}
				}
				if evalErr == nil && (val != nil || findTopLevelOpPainless(lastStmt, "?") > 0 || findTopLevelOpPainless(lastStmt, "?:") > 0) {
					return unwrapEmptyOptionalPainless(val), nil
				}
				if strings.ContainsAny(lastStmt, "><=!&|") || strings.Contains(lastStmt, ".empty") || strings.Contains(lastStmt, ".contains(") || strings.Contains(lastStmt, ".startsWith(") || strings.Contains(lastStmt, ".endsWith(") || strings.Contains(lastStmt, ".isEmpty()") || strings.Contains(lastStmt, ".matches(") || strings.Contains(lastStmt, ".containsKey(") || strings.Contains(lastStmt, ".equals(") || strings.Contains(lastStmt, ".equalsIgnoreCase(") {
					condRes, condErr := evalConditionErr(sourceMap, lastStmt, evalParams)
					if condErr != nil {
						return nil, condErr
					}
					return condRes, nil
				}
			}
		}
	}
	return nil, nil
}

func isTopLevelAssignmentStmt(s string) bool {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				if i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '~') {
					i++
					continue
				}
				if i > 0 && (s[i-1] == '=' || s[i-1] == '!') {
					continue
				}
				if i > 0 && s[i-1] == '<' && (i < 2 || s[i-2] != '<') {
					continue
				}
				if i > 0 && s[i-1] == '>' && (i < 2 || s[i-2] != '>') {
					continue
				}
				return true
			}
		}
	}
	return false
}

// EvalNumber evaluates a Painless script and coerces the result to float64.
func EvalNumber(sourceMap map[string]any, scriptSource string, params map[string]any) (float64, bool, error) {
	numParams := make(map[string]any, len(params)+1)
	for k, v := range params {
		numParams[k] = v
	}
	numParams["__eval_number_double_target"] = true
	val, err := Eval(sourceMap, scriptSource, numParams)
	if params != nil {
		for _, k := range []string{"__emitted_vals", "__had_explicit_return"} {
			if v, ok := numParams[k]; ok {
				params[k] = v
			}
		}
	}
	if err != nil || val == nil {
		return 0, false, err
	}
	f, ok := toFloat64(val)
	return f, ok, nil
}

// EvalFilter evaluates a boolean Painless filter script (`script` query or `bucket_selector`).
func EvalFilter(sourceMap map[string]any, scriptSource string, params map[string]any) (bool, error) {
	val, err := Eval(sourceMap, scriptSource, params)
	if err != nil {
		return false, err
	}
	switch v := val.(type) {
	case bool:
		return v, nil
	case nil:
		return false, nil
	default:
		if f, ok := toFloat64(v); ok {
			return f != 0, nil
		}
		return fmt.Sprintf("%v", v) == "true", nil
	}
}

// EvalPainless evaluates common Painless script statements used by OpenMetadata and DataHub
// against `sourceMap` (`ctx._source`) with `params`.
func EvalPainless(sourceMap map[string]any, scriptSource string, params map[string]any) error {
	_, err := EvalPainlessWithOp(sourceMap, scriptSource, params)
	return err
}

// EvalPainlessWithOp evaluates a Painless script and returns any `ctx.op` set by the script.
func EvalPainlessWithOp(sourceMap map[string]any, scriptSource string, params map[string]any) (string, error) {
	origVer, hadOrigVer := params["_ctx_version"]
	evalParams := make(map[string]any, len(params)+6)
	explicitParams := make(map[string]bool, len(params))
	for k, v := range params {
		evalParams[k] = v
		if !isInternalPainlessMapKey(nil, k) {
			explicitParams[k] = true
		}
	}
	evalParams["__script_locals"] = make(map[string]bool)
	evalParams["__explicit_params_keys"] = explicitParams
	if sourceMap != nil {
		if _, exists := evalParams["_source"]; !exists {
			if rawSrc, ok := rawSourceFromSourceMapPainless(sourceMap); ok {
				evalParams["_source"] = rawSrc
			} else {
				evalParams["_source"] = sourceMap
			}
		}
	}
	ctxOp := ""
	budget := newEvalBudget(evalParams)
	evalParams["__eval_budget"] = budget
	cleaned := stripPainlessComments(scriptSource)
	err := execBlock(sourceMap, cleaned, evalParams, &ctxOp, budget)
	if errors.Is(err, errPainlessReturn) {
		err = nil
	}
	if budget.hasCtxOp {
		ctxOp = budget.ctxOp
		evalParams["_ctx_op"] = budget.ctxOp
	} else if ctxOp == "" {
		if opStr, ok := evalParams["_ctx_op"].(string); ok && opStr != "" {
			ctxOp = opStr
		}
	} else {
		evalParams["_ctx_op"] = ctxOp
	}
	if budget.hasCtxID {
		evalParams["_ctx_id"] = budget.ctxID
	}
	if budget.hasCtxIndex {
		evalParams["_ctx_index"] = budget.ctxIndex
	}
	if budget.hasCtxRouting {
		evalParams["_ctx_routing"] = budget.ctxRouting
	}
	if budget.hasCtxVersion {
		evalParams["_ctx_version"] = budget.ctxVersion
	}
	if metaErr := syncMetadataMapToParamsRound60(budget, evalParams, params); metaErr != nil && err == nil {
		err = metaErr
	}
	if err == nil && budget.stickyErr != nil {
		err = budget.stickyErr
	}
	if budget.hasCtxOp {
		ctxOp = budget.ctxOp
	}
	if params != nil {
		for _, metaKey := range []string{"_ctx_id", "_ctx_index", "_ctx_routing", "_ctx_version", "_ctx_version_type", "_ctx_op"} {
			if v, exists := evalParams[metaKey]; exists {
				params[metaKey] = v
			}
		}
		if budget.hasCtxVersion {
			params["_ctx_version_mutated"] = true
		} else if curV, hasCur := evalParams["_ctx_version"]; hasCur && (!hadOrigVer || !reflect.DeepEqual(curV, origVer)) {
			params["_ctx_version_mutated"] = true
		}
	}
	if err == nil && sourceMap != nil {
		err = ValidateAcyclicValue(sourceMap)
	}
	return ctxOp, err
}

func stripPainlessComments(s string) string {
	if !strings.Contains(s, "//") && !strings.Contains(s, "/*") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if inQuotes == 0 && s[i] == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				i += 2
				for i < len(s) && s[i] != '\n' {
					i++
				}
				if i < len(s) {
					out.WriteByte('\n')
				}
				continue
			}
			if s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && (s[i] != '*' || s[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		_ = stepQuoteState(s, i, &inQuotes, &inRegexClass)
		out.WriteByte(s[i])
	}
	return out.String()
}

func findTopLevelForInOrColon(header string) (int, int) {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	colonIdx := -1
	for i := 0; i < len(header); i++ {
		if stepQuoteState(header, i, &inQuotes, &inRegexClass) {
			continue
		}
		switch header[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 {
				if strings.HasPrefix(header[i:], " in ") {
					return i, 4
				}
				if header[i] == ':' && colonIdx < 0 {
					colonIdx = i
				}
			}
		}
	}
	if colonIdx >= 0 {
		return colonIdx, 1
	}
	return -1, 0
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func isBracketReceiverByte(c byte) bool {
	return isIdentByte(c) || c == ']' || c == ')' || c == '?' || (c >= '\x00' && c <= '\x08') || (c >= '\x10' && c <= '\x1f') || c == '\x7f'
}

func encodeBracketKey(key string) string {
	var out strings.Builder
	out.Grow(len(key))
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '.':
			out.WriteByte('\x00')
		case ' ':
			out.WriteByte('\x01')
		case '/':
			out.WriteByte('\x02')
		case ':':
			out.WriteByte('\x03')
		case '-':
			out.WriteByte('\x04')
		case '+':
			out.WriteByte('\x05')
		case '*':
			out.WriteByte('\x06')
		case '%':
			out.WriteByte('\x07')
		case '?':
			out.WriteByte('\x08')
		case '!':
			out.WriteByte('\x10')
		case '=':
			out.WriteByte('\x11')
		case '<':
			out.WriteByte('\x12')
		case '>':
			out.WriteByte('\x13')
		case '&':
			out.WriteByte('\x14')
		case '|':
			out.WriteByte('\x15')
		case '(':
			out.WriteByte('\x16')
		case ')':
			out.WriteByte('\x17')
		case '[':
			out.WriteByte('\x18')
		case ']':
			out.WriteByte('\x19')
		case '{':
			out.WriteByte('\x1a')
		case '}':
			out.WriteByte('\x1b')
		case ',':
			out.WriteByte('\x1c')
		case ';':
			out.WriteByte('\x1d')
		case '^':
			out.WriteByte('\x1e')
		case '~':
			out.WriteByte('\x1f')
		case '#':
			out.WriteByte('\x7f')
		default:
			out.WriteByte(key[i])
		}
	}
	return out.String()
}

func isIntegerLiteral(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func decodeBracketSeg(seg string) string {
	seg = strings.TrimSuffix(seg, "?")
	seg = strings.ReplaceAll(seg, "\x00", ".")
	seg = strings.ReplaceAll(seg, "\x01", " ")
	seg = strings.ReplaceAll(seg, "\x02", "/")
	seg = strings.ReplaceAll(seg, "\x03", ":")
	seg = strings.ReplaceAll(seg, "\x04", "-")
	seg = strings.ReplaceAll(seg, "\x05", "+")
	seg = strings.ReplaceAll(seg, "\x06", "*")
	seg = strings.ReplaceAll(seg, "\x07", "%")
	seg = strings.ReplaceAll(seg, "\x08", "?")
	seg = strings.ReplaceAll(seg, "\x10", "!")
	seg = strings.ReplaceAll(seg, "\x11", "=")
	seg = strings.ReplaceAll(seg, "\x12", "<")
	seg = strings.ReplaceAll(seg, "\x13", ">")
	seg = strings.ReplaceAll(seg, "\x14", "&")
	seg = strings.ReplaceAll(seg, "\x15", "|")
	seg = strings.ReplaceAll(seg, "\x16", "(")
	seg = strings.ReplaceAll(seg, "\x17", ")")
	seg = strings.ReplaceAll(seg, "\x18", "[")
	seg = strings.ReplaceAll(seg, "\x19", "]")
	seg = strings.ReplaceAll(seg, "\x1a", "{")
	seg = strings.ReplaceAll(seg, "\x1b", "}")
	seg = strings.ReplaceAll(seg, "\x1c", ",")
	seg = strings.ReplaceAll(seg, "\x1d", ";")
	seg = strings.ReplaceAll(seg, "\x1e", "^")
	seg = strings.ReplaceAll(seg, "\x1f", "~")
	seg = strings.ReplaceAll(seg, "\x7f", "#")
	return seg
}

func findNextUnquotedSubstr(s, sub string, from int) int {
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		if i >= from && strings.HasPrefix(s[i:], sub) {
			return i
		}
	}
	return -1
}

func isNewArrayDimensionBracketPainless(s string, openBrackIdx int) bool {
	if openBrackIdx <= 0 || openBrackIdx >= len(s) || s[openBrackIdx] != '[' {
		return false
	}
	// Map each closing ']' to its matching opening '[' using quote-aware scanning
	closeToOpen := make(map[int]int)
	var stack []int
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i <= openBrackIdx && i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		if s[i] == '[' {
			stack = append(stack, i)
		} else if s[i] == ']' && len(stack) > 0 {
			openIdx := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			closeToOpen[i] = openIdx
		}
	}
	pos := openBrackIdx
	for {
		for pos > 0 && (s[pos-1] == ' ' || s[pos-1] == '\t' || s[pos-1] == '\n' || s[pos-1] == '\r') {
			pos--
		}
		if pos > 0 && s[pos-1] == ']' {
			if prevOpen, ok := closeToOpen[pos-1]; ok {
				pos = prevOpen
				continue
			}
		}
		break
	}
	typeEnd := pos
	typeStart := typeEnd
	for typeStart > 0 && (isIdentByte(s[typeStart-1]) || s[typeStart-1] == '.') {
		typeStart--
	}
	if typeStart == typeEnd {
		return false
	}
	wsEnd := typeStart
	for wsEnd > 0 && (s[wsEnd-1] == ' ' || s[wsEnd-1] == '\t' || s[wsEnd-1] == '\n' || s[wsEnd-1] == '\r') {
		wsEnd--
	}
	if wsEnd == typeStart || wsEnd < 3 || s[wsEnd-3:wsEnd] != "new" {
		return false
	}
	newStart := wsEnd - 3
	if newStart > 0 && (isIdentByte(s[newStart-1]) || s[newStart-1] == '.') {
		return false
	}
	return true
}

func isBracketReceiverAt(s string, openBrackIdx int, closeBrackIdx int) (isReceiver bool, hasSafeDot bool) {
	if openBrackIdx <= 0 {
		return false, false
	}
	if isNewArrayDimensionBracketPainless(s, openBrackIdx) {
		return false, false
	}
	prev := s[openBrackIdx-1]
	if prev == '.' && openBrackIdx >= 2 && s[openBrackIdx-2] == '?' {
		return true, true
	}
	if prev == '?' {
		if openBrackIdx < 2 || (!isIdentByte(s[openBrackIdx-2]) && s[openBrackIdx-2] != ']' && s[openBrackIdx-2] != ')') {
			return false, false
		}
		if closeBrackIdx > openBrackIdx && findMatchingTernaryColonPainless(s[closeBrackIdx+1:]) >= 0 {
			return false, false
		}
		return true, false
	}
	if isIdentByte(prev) {
		j := openBrackIdx - 1
		for j > 0 && isIdentByte(s[j-1]) {
			j--
		}
		word := s[j:openBrackIdx]
		switch word {
		case "return", "case", "throw", "new", "in", "instanceof", "else", "yield":
			return false, false
		}
		return true, false
	}
	return prev == ']' || prev == ')' || (prev >= '\x00' && prev <= '\x08') || (prev >= '\x10' && prev <= '\x1f') || prev == '\x7f', false
}

func isUnboundIdentIndex(inner string, params map[string]any) bool {
	if !reSimpleFieldPath.MatchString(inner) || strings.Contains(inner, ".") {
		return false
	}
	if inner == "true" || inner == "false" || inner == "null" {
		return false
	}
	if params == nil {
		return true
	}
	_, exists := params[inner]
	return !exists
}

func findLambdaBodyEndPainless(s string, bodyStart int) int {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for j := bodyStart; j < len(s); j++ {
		if stepQuoteState(s, j, &inQuotes, &inRegexClass) {
			continue
		}
		switch s[j] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return j
			}
			depth--
		case ',', ';':
			if depth == 0 {
				return j
			}
		}
	}
	return len(s)
}

func isInsideCallArgsOrBrackets(s string, targetIdx int) bool {
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < targetIdx && i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		if s[i] == '(' && i > 0 && isIdentByte(s[i-1]) {
			closeP := findMatchingDelimiter(s, i, '(', ')')
			if closeP > targetIdx {
				return true
			}
			if closeP > i {
				i = closeP
				continue
			}
		}
		if s[i] == '[' {
			closeB := findMatchingDelimiter(s, i, '[', ']')
			if closeB > targetIdx {
				return true
			}
			if closeB > i {
				i = closeB
				continue
			}
		}
	}
	return false
}

func expandDynamicBrackets(s string, sourceMap map[string]any, params map[string]any, depth int) string {
	if (strings.IndexByte(s, '[') < 0 && !strings.Contains(s, ".get(")) || depth > 64 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			out.WriteByte(c)
			continue
		}
		if c == '-' && i+1 < len(s) && s[i+1] == '>' {
			endIdx := findLambdaBodyEndPainless(s, i+2)
			out.WriteString(s[i:endIdx])
			i = endIdx - 1
			continue
		}
		if c == '(' && i > 0 && isIdentByte(s[i-1]) {
			closeParen := findMatchingDelimiter(s, i, '(', ')')
			if closeParen > i {
				out.WriteString(s[i : closeParen+1])
				i = closeParen
				continue
			}
		}
		if c == '[' {
			closeIdx := findMatchingDelimiter(s, i, '[', ']')
			if closeIdx > i+1 && i > 0 {
				if isRecv, hasSafeDot := isBracketReceiverAt(s, i, closeIdx); isRecv {
					inner := strings.TrimSpace(s[i+1 : closeIdx])
					if len(inner) >= 2 && (inner[0] == '\'' || inner[0] == '"') && inner[len(inner)-1] == inner[0] {
						q := inner[0]
						rawKey := inner[1 : len(inner)-1]
						validLiteral := true
						for k := 0; k < len(rawKey); k++ {
							if rawKey[k] == '\\' {
								k++
								continue
							}
							if rawKey[k] == q {
								validLiteral = false
								break
							}
						}
						if validLiteral {
							unescKey := unescapePainlessString(rawKey)
							if !hasSafeDot {
								out.WriteByte('.')
							}
							if unescKey == "_source" {
								out.WriteString("_source")
							} else {
								out.WriteString(encodeBracketKey(unescKey))
							}
							i = closeIdx
							continue
						}
					}
					if isIntegerLiteral(inner) {
						if !hasSafeDot {
							out.WriteByte('.')
						}
						out.WriteString(encodeBracketKey(inner))
						i = closeIdx
						continue
					}
					if (sourceMap != nil || params != nil) && !isUnboundIdentIndex(inner, params) {
						if idxVal, err := evalRHSExprDepth(sourceMap, inner, params, depth+1); err == nil && idxVal != nil {
							var keyStr string
							switch tvIdx := idxVal.(type) {
							case *painlessBigDecimal, *painlessBigInteger:
								keyStr = encodePainlessMapKeyRound57(tvIdx)
							case string:
								keyStr = tvIdx
							default:
								if f, ok := toFloat64(idxVal); ok && f == float64(int64(f)) {
									keyStr = strconv.FormatInt(int64(f), 10)
								} else {
									keyStr = fmt.Sprintf("%v", idxVal)
								}
							}
							if keyStr != "" {
								if !hasSafeDot {
									out.WriteByte('.')
								}
								if keyStr == "_source" {
									out.WriteString("_source")
								} else {
									out.WriteString(encodeBracketKey(keyStr))
								}
								i = closeIdx
								continue
							}
						}
					}
				}
			}
			if closeIdx > i && (i == 0 || func() bool { r, _ := isBracketReceiverAt(s, i, closeIdx); return !r }()) {
				out.WriteString(s[i : closeIdx+1])
				i = closeIdx
				continue
			}
		}
		out.WriteByte(c)
	}
	res := out.String()
	searchFrom := 0
	for {
		getIdx := findNextUnquotedSubstr(res, ".get(", searchFrom)
		if getIdx < 0 {
			break
		}
		arrowIdx := findNextUnquotedSubstr(res, "->", searchFrom)
		if arrowIdx >= 0 && arrowIdx < getIdx {
			lambdaEnd := findLambdaBodyEndPainless(res, arrowIdx+2)
			if getIdx < lambdaEnd {
				searchFrom = lambdaEnd
				continue
			}
		}
		openParen := getIdx + 4
		closeParen := findMatchingDelimiter(res, openParen, '(', ')')
		if closeParen <= openParen {
			break
		}
		if isInsideCallArgsOrBrackets(res, getIdx) {
			searchFrom = closeParen + 1
			continue
		}
		after := strings.TrimSpace(res[closeParen+1:])
		isChainedOrAssign := false
		if after != "" {
			if after[0] == '.' || strings.HasPrefix(after, "?.") || after[0] == '[' ||
				strings.HasPrefix(after, "+=") || strings.HasPrefix(after, "-=") ||
				strings.HasPrefix(after, "*=") || strings.HasPrefix(after, "/=") || strings.HasPrefix(after, "%=") ||
				strings.HasPrefix(after, "&=") || strings.HasPrefix(after, "|=") || strings.HasPrefix(after, "^=") ||
				strings.HasPrefix(after, "<<=") || strings.HasPrefix(after, ">>>=") || strings.HasPrefix(after, ">>=") ||
				strings.HasPrefix(after, "++") || strings.HasPrefix(after, "--") ||
				(after[0] == '=' && !strings.HasPrefix(after, "==") && !strings.HasPrefix(after, "=~")) {
				isChainedOrAssign = true
			}
		}
		recvEnd := getIdx
		if recvEnd > 0 && res[recvEnd-1] == '?' {
			recvEnd--
		}
		recvStart := recvEnd
		for recvStart > 0 && (isBracketReceiverByte(res[recvStart-1]) || res[recvStart-1] == '.') {
			recvStart--
		}
		if !isChainedOrAssign {
			before := strings.TrimSpace(res[:recvStart])
			if strings.HasSuffix(before, "++") || strings.HasSuffix(before, "--") {
				isChainedOrAssign = true
			}
		}
		if !isChainedOrAssign {
			searchFrom = closeParen + 1
			continue
		}
		inner := strings.TrimSpace(res[openParen+1 : closeParen])
		idxVal, err := evalRHSExprDepth(sourceMap, inner, params, depth+1)
		if err != nil || idxVal == nil {
			searchFrom = closeParen + 1
			continue
		}
		var keyStr string
		switch tvIdx := idxVal.(type) {
		case *painlessBigDecimal, *painlessBigInteger:
			keyStr = encodePainlessMapKeyRound57(tvIdx)
		case string:
			keyStr = tvIdx
		default:
			if f, ok := toFloat64(idxVal); ok && f == float64(int64(f)) {
				keyStr = strconv.FormatInt(int64(f), 10)
			} else {
				keyStr = fmt.Sprintf("%v", idxVal)
			}
		}
		if keyStr == "" {
			searchFrom = closeParen + 1
			continue
		}
		recvToken := res[recvStart:recvEnd]
		if shouldSkipDynamicGetRewriteRound60(res, recvStart, getIdx, recvToken, params) {
			searchFrom = closeParen + 1
			continue
		}
		if recvToken == "ctx" && (params == nil || params["ctx"] == nil) {
			switch keyStr {
			case "_index", "_id", "_routing", "_version", "op", "_now", "_ingest":
				repl := "." + encodeBracketKey(keyStr)
				res = res[:getIdx] + repl + res[closeParen+1:]
				searchFrom = getIdx
				continue
			case "_source":
				res = res[:recvStart] + "ctx._source" + res[closeParen+1:]
				searchFrom = recvStart + len("ctx._source")
				continue
			default:
				repl := "ctx._source." + encodeBracketKey(keyStr)
				res = res[:recvStart] + repl + res[closeParen+1:]
				searchFrom = recvStart + len("ctx._source")
				continue
			}
		}
		repl := "." + encodeBracketKey(keyStr)
		if keyStr == "_source" {
			repl = "._source"
		}
		res = res[:getIdx] + repl + res[closeParen+1:]
		searchFrom = getIdx
	}
	return res
}

func isUpdateOrUBQCtxGuardActiveRound61(params map[string]any) bool {
	if params == nil {
		return false
	}
	if b, _ := params["__is_update_doc"].(bool); b {
		return true
	}
	if b, _ := params["__is_ubq"].(bool); b {
		return true
	}
	return false
}

func mutateCtxDirectMapKey(keyStr string, val any, isRemove, ifAbsentOnly bool, sourceMap, params map[string]any) (any, error) {
	budget := getOrInitEvalBudget(params)
	if isUpdateOrUBQCtxGuardActiveRound61(params) {
		isUBQ, _ := params["__is_ubq"].(bool)
		isES8, _ := params["__is_es8"].(bool)
		if !AllowedUpdateCtxKeys(keyStr) {
			return nil, FormatUnknownCtxKeyError(keyStr, val, isUBQ, isES8)
		}
		if keyStr == "_id" {
			return nil, FormatModifyCtxIDError(isUBQ, isES8)
		}
	}
	switch keyStr {
	case "_id", "_index", "_routing", "_version":
		metaKey, err := checkCtxMetaLHS([]string{"ctx", keyStr}, sourceMap, params)
		if err != nil {
			return nil, err
		}
		prev := params[metaKey]
		if isRemove {
			params[metaKey] = nil
			if keyStr == "_version" && params != nil {
				params["_ctx_version_mutated"] = true
			}
			latchCtxMetaOnBudget(budget, []string{metaKey}, nil)
			return prev, nil
		}
		if ifAbsentOnly && prev != nil {
			return prev, nil
		}
		params[metaKey] = val
		if keyStr == "_version" && params != nil {
			params["_ctx_version_mutated"] = true
		}
		latchCtxMetaOnBudget(budget, []string{metaKey}, val)
		return prev, nil
	case "op":
		prev := params["_ctx_op"]
		if prev == nil {
			prev = "index"
		}
		if isRemove {
			params["_ctx_op"] = ""
			latchCtxMetaOnBudget(budget, []string{"_ctx_op"}, "")
			return prev, nil
		}
		if ifAbsentOnly && params["_ctx_op"] != nil {
			return prev, nil
		}
		opStr := ""
		if val != nil {
			opStr = fmt.Sprintf("%v", val)
		}
		params["_ctx_op"] = opStr
		latchCtxMetaOnBudget(budget, []string{"_ctx_op"}, opStr)
		return prev, nil
	case "_source":
		if isRemove {
			for k := range sourceMap {
				if !isInternalPainlessMapKey(sourceMap, k) {
					delete(sourceMap, k)
				}
			}
			return sourceMap, nil
		}
		if subMap, ok := val.(map[string]any); ok {
			for k := range sourceMap {
				if !isInternalPainlessMapKey(sourceMap, k) {
					delete(sourceMap, k)
				}
			}
			for k, v := range subMap {
				if !isInternalPainlessMapKey(subMap, k) {
					sourceMap[k] = v
				}
			}
		}
		return sourceMap, nil
	default:
		if isRemove {
			old := sourceMap[keyStr]
			delete(sourceMap, keyStr)
			return old, nil
		}
		prev, exists := sourceMap[keyStr]
		if ifAbsentOnly && exists && prev != nil {
			return prev, nil
		}
		sourceMap[keyStr] = val
		syncSourceAliasToLocalVars(sourceMap, params, keyStr)
		return prev, nil
	}
}

func checkCtxMetaLHS(rawPath []string, sourceMap, params map[string]any) (string, error) {
	if len(rawPath) == 2 && decodeBracketSeg(rawPath[0]) == "ctx" {
		metaField := decodeBracketSeg(rawPath[1])
		if metaField == "_id" || metaField == "_index" || metaField == "_routing" || metaField == "_version" {
			isUBQ, _ := params["__is_ubq"].(bool)
			isES8, _ := params["__is_es8"].(bool)
			if metaField == "_id" && isUpdateOrUBQCtxGuardActiveRound61(params) {
				return "", FormatModifyCtxIDError(isUBQ, isES8)
			}
			if metaField == "_routing" {
				if upsertMode, _ := params["__upsert_insert_mode"].(bool); upsertMode {
					return "", &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: "Cannot modify _routing in update script when inserting upsert document",
					}
				}
			}
			if readonly, ok := params["__readonly_ctx_meta"].(bool); ok && readonly && metaField != "_routing" {
				if metaField == "_id" {
					return "", FormatModifyCtxIDError(isUBQ, isES8)
				}
				return "", fmt.Errorf("illegal_argument_exception: cannot modify read-only metadata field [ctx.%s]", metaField)
			}
			metaKey := "_ctx" + metaField
			if params != nil {
				if metaField == "_version" {
					params["_ctx_version_mutated"] = true
				}
				if _, exists := params[metaKey]; !exists && sourceMap != nil {
					if v, ok := sourceMap[metaField]; ok {
						params[metaKey] = v
					}
				}
			}
			return metaKey, nil
		}
	}
	return "", nil
}

func normalizeLocalLHSPath(path []string, params map[string]any) []string {
	if len(path) == 2 && decodeBracketSeg(path[0]) == "ctx" {
		metaField := decodeBracketSeg(path[1])
		if metaField == "_id" || metaField == "_index" || metaField == "_routing" || metaField == "_version" {
			return []string{"_ctx" + metaField}
		}
		if metaField == "op" {
			return []string{"_ctx_op"}
		}
	}
	if len(path) >= 1 && decodeBracketSeg(path[0]) == "params" {
		if _, hasExplicit := params["params"]; !hasExplicit {
			return path[1:]
		}
	}
	return path
}

func normalizeIncDecPrevVal(v any) any {
	if jn, ok := v.(json.Number); ok {
		if iv, err := jn.Int64(); err == nil {
			return iv
		}
		if fv, err := jn.Float64(); err == nil {
			return fv
		}
	}
	if f, ok := toFloat64(v); ok {
		if f >= float64(math.MinInt64) && f < float64(math.MaxInt64) && f == float64(int64(f)) {
			return int64(f)
		}
		return f
	}
	return int64(0)
}

func syncLocalVarAlias(sourceMap map[string]any, params map[string]any, varName string) {
	if sourceMap == nil || params == nil || varName == "" {
		return
	}
	if wb, ok := params["__wb_"+varName].(func(any)); ok && wb != nil {
		wb(params[varName])
	}
	if aliasPath, ok := params["__alias_"+varName].(string); ok && aliasPath != "" {
		if aliasPath == "@root" {
			for k := range sourceMap {
				syncSourceAliasToLocalVars(sourceMap, params, k)
			}
			return
		}
		val := params[varName]
		switch val.(type) {
		case []any, map[string]any:
			setValueAtPath(sourceMap, strings.Split(aliasPath, "."), val)
		}
		syncSourceAliasToLocalVars(sourceMap, params, aliasPath)
	}
}

func syncSourceAliasToLocalVars(sourceMap map[string]any, params map[string]any, targetPath string) {
	if sourceMap == nil || params == nil || targetPath == "" {
		return
	}
	for k, v := range params {
		if strings.HasPrefix(k, "__alias_") {
			if aliasPath, ok := v.(string); ok && aliasPath != "@root" && (aliasPath == targetPath || strings.HasPrefix(aliasPath, targetPath+".") || strings.HasPrefix(targetPath, aliasPath+".")) {
				varName := strings.TrimPrefix(k, "__alias_")
				params[varName] = resolveParamPath(sourceMap, strings.Split(aliasPath, "."))
			}
		}
	}
}

func findTopLevelAssignOpStartPainless(s string) int {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '=':
			if depth == 0 {
				if i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '~') {
					i++
					continue
				}
				if i > 0 && (s[i-1] == '=' || s[i-1] == '!' || s[i-1] == '~') {
					continue
				}
				if i > 0 && s[i-1] == '<' && (i < 2 || s[i-2] != '<') {
					continue
				}
				if i > 0 && s[i-1] == '>' && (i < 2 || s[i-2] != '>') {
					continue
				}
				if i >= 3 && s[i-3:i] == ">>>" {
					return i - 3
				}
				if i >= 2 && (s[i-2:i] == "<<" || s[i-2:i] == ">>") {
					return i - 2
				}
				if i >= 1 && strings.IndexByte("+-*/%&|^", s[i-1]) >= 0 {
					return i - 1
				}
				return i
			}
		}
	}
	return -1
}

func trimBalancedParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		if findMatchingDelimiter(s, 0, '(', ')') == len(s)-1 {
			s = strings.TrimSpace(s[1 : len(s)-1])
		} else {
			break
		}
	}
	return s
}

func splitTopLevelCondOp(s, op string) []string {
	var parts []string
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	lastStart := 0
	for i := 0; i <= len(s)-len(op); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && s[i:i+len(op)] == op {
				parts = append(parts, s[lastStart:i])
				lastStart = i + len(op)
				i += len(op) - 1
			}
		}
	}
	if len(parts) > 0 {
		parts = append(parts, s[lastStart:])
	}
	return parts
}

func isEscapedAt(s string, idx int) bool {
	bs := 0
	for j := idx - 1; j >= 0 && s[j] == '\\'; j-- {
		bs++
	}
	return bs%2 == 1
}

func findMatchingRegexSlash(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s)-1 || s[openIdx] != '/' || s[openIdx+1] == '/' || s[openIdx+1] == '*' {
		return -1
	}
	inClass := false
	for k := openIdx + 1; k < len(s); k++ {
		if s[k] == '\n' || s[k] == '\r' {
			return -1
		}
		if isEscapedAt(s, k) {
			continue
		}
		if s[k] == '[' && !inClass {
			inClass = true
			continue
		}
		if s[k] == ']' && inClass {
			inClass = false
			continue
		}
		if s[k] == '/' && !inClass {
			if k > openIdx+1 {
				return k
			}
			return -1
		}
	}
	return -1
}

func isRegexSlashAt(s string, idx int) bool {
	if findMatchingRegexSlash(s, idx) <= idx+1 {
		return false
	}
	for j := idx - 1; j >= 0; j-- {
		if s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r' {
			continue
		}
		if s[j] == '>' && j > 0 && s[j-1] == '-' {
			return true
		}
		if j >= 5 && s[j-5:j+1] == "return" && (j == 5 || !isIdentByte(s[j-6])) {
			return true
		}
		switch s[j] {
		case '~', '(', ',', '=', ':', '?', '!', '&', '|', '[', '{', ';':
			return true
		default:
			return false
		}
	}
	return true
}

func stepQuoteState(s string, i int, inQuotes *byte, inRegexClass *bool) bool {
	c := s[i]
	if *inQuotes != 0 {
		if *inQuotes == '/' && !isEscapedAt(s, i) {
			if c == '[' && !*inRegexClass {
				*inRegexClass = true
				return true
			}
			if c == ']' && *inRegexClass {
				*inRegexClass = false
				return true
			}
			if *inRegexClass {
				return true
			}
		}
		if c == *inQuotes && !isEscapedAt(s, i) {
			*inQuotes = 0
			*inRegexClass = false
		}
		return true
	}
	if c == '/' && isRegexSlashAt(s, i) {
		*inQuotes = '/'
		*inRegexClass = false
		return true
	}
	if c == '\'' || c == '"' {
		*inQuotes = c
		return true
	}
	return false
}

func findTopLevelOpPainless(s, op string) int {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i <= len(s)-len(op); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && s[i:i+len(op)] == op {
				if op == "==" && ((i+2 < len(s) && (s[i+2] == '~' || s[i+2] == '=')) || (i > 0 && (s[i-1] == '=' || s[i-1] == '!'))) {
					continue
				}
				if op == ">=" && i > 0 && s[i-1] == '>' {
					continue
				}
				if op == "<=" && i > 0 && s[i-1] == '<' {
					continue
				}
				if op == "=~" && i > 0 && s[i-1] == '=' {
					continue
				}
				if op == "!=" && i+2 < len(s) && s[i+2] == '=' {
					continue
				}
				if op == ">" && ((i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '>')) || (i > 0 && (s[i-1] == '>' || s[i-1] == '-'))) {
					continue
				}
				if op == "<" && ((i+1 < len(s) && (s[i+1] == '=' || s[i+1] == '<')) || (i > 0 && s[i-1] == '<')) {
					continue
				}
				if op == "|" && ((i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '=')) || (i > 0 && s[i-1] == '|')) {
					continue
				}
				if op == "&" && ((i+1 < len(s) && (s[i+1] == '&' || s[i+1] == '=')) || (i > 0 && s[i-1] == '&')) {
					continue
				}
				if op == "^" && i+1 < len(s) && s[i+1] == '=' {
					continue
				}
				if op == ">>" && ((i+2 < len(s) && (s[i+2] == '>' || s[i+2] == '=')) || (i > 0 && s[i-1] == '>')) {
					continue
				}
				if (op == "<<" || op == ">>>") && i+len(op) < len(s) && s[i+len(op)] == '=' {
					continue
				}
				if op == "?" && i+1 < len(s) && (s[i+1] == '.' || s[i+1] == ':') {
					continue
				}
				if op == ":" && i > 0 && s[i-1] == '?' {
					continue
				}
				return i
			}
		}
	}
	return -1
}

func findLastTopLevelOpPainless(s string, ops ...string) (int, string) {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	lastIdx := -1
	lastOp := ""
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		default:
			if depth != 0 {
				continue
			}
			for _, op := range ops {
				if i+len(op) > len(s) || s[i:i+len(op)] != op {
					continue
				}
				if op == "|" && ((i+1 < len(s) && (s[i+1] == '|' || s[i+1] == '=')) || (i > 0 && s[i-1] == '|')) {
					continue
				}
				if op == "&" && ((i+1 < len(s) && (s[i+1] == '&' || s[i+1] == '=')) || (i > 0 && s[i-1] == '&')) {
					continue
				}
				if op == "^" && i+1 < len(s) && s[i+1] == '=' {
					continue
				}
				if op == ">>" && ((i+2 < len(s) && (s[i+2] == '>' || s[i+2] == '=')) || (i > 0 && s[i-1] == '>')) {
					continue
				}
				if op == "<<" && ((i+2 < len(s) && s[i+2] == '=') || (i > 0 && s[i-1] == '<')) {
					continue
				}
				if op == ">>>" && ((i+3 < len(s) && s[i+3] == '=') || (i > 0 && s[i-1] == '>')) {
					continue
				}
				lastIdx = i
				lastOp = op
				if len(op) > 1 {
					i += len(op) - 1
				}
				break
			}
		}
	}
	return lastIdx, lastOp
}

func findMatchingTernaryColonPainless(s string) int {
	depth := 0
	ternaryDepth := 0
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := s[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 && (i+1 >= len(s) || (s[i+1] != '.' && s[i+1] != ':')) {
				ternaryDepth++
			}
		case ':':
			if depth == 0 && (i == 0 || s[i-1] != '?') {
				if ternaryDepth == 0 {
					return i
				}
				ternaryDepth--
			}
		}
	}
	return -1
}

func isRawRegexLiteralPainless(expr string) bool {
	s := trimBalancedParens(strings.TrimSpace(expr))
	if len(s) < 3 || s[0] != '/' {
		return false
	}
	closeSlash := findMatchingRegexSlash(s, 0)
	if closeSlash <= 1 {
		return false
	}
	tail := s[closeSlash+1:]
	return tail == "" || isIdentFlagTailRound58(tail)
}

func isQuotedStringExprPainless(expr string) bool {
	s := trimBalancedParens(strings.TrimSpace(expr))
	return len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"'))
}

func compareOrderedValues(a, b any, op string) bool {
	if a == nil || b == nil {
		return false
	}
	if ipa, ok := a.(*IPAddressVal); ok && ipa != nil {
		var ipb *IPAddressVal
		switch tb := b.(type) {
		case *IPAddressVal:
			ipb = tb
		case string:
			ipb, _ = ParseIPAddressVal(tb)
		}
		if ipb != nil {
			cmp := ipa.CompareTo(ipb)
			switch op {
			case ">=":
				return cmp >= 0
			case "<=":
				return cmp <= 0
			case ">":
				return cmp > 0
			case "<":
				return cmp < 0
			}
		}
	}
	fa, oka := toFloat64WithRawPainless(a)
	fb, okb := toFloat64WithRawPainless(b)
	if oka && okb {
		switch op {
		case ">=":
			return fa >= fb
		case "<=":
			return fa <= fb
		case ">":
			return fa > fb
		case "<":
			return fa < fb
		}
	}
	sa, soka := a.(string)
	sb, sokb := b.(string)
	if soka && sokb {
		switch op {
		case ">=":
			return sa >= sb
		case "<=":
			return sa <= sb
		case ">":
			return sa > sb
		case "<":
			return sa < sb
		}
	}
	return false
}

func isIntegerValuePainless(v any) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int8:
		return int64(tv), true
	case int16:
		return int64(tv), true
	case int32:
		return int64(tv), true
	case int64:
		return tv, true
	case uint:
		if uint64(tv) <= math.MaxInt64 {
			return int64(tv), true // #nosec G115 -- bounded by math.MaxInt64
		}
		return math.MaxInt64, true
	case uint8:
		return int64(tv), true
	case uint16:
		return int64(tv), true
	case uint32:
		return int64(tv), true
	case uint64:
		if tv <= math.MaxInt64 {
			return int64(tv), true // #nosec G115 -- bounded by math.MaxInt64
		}
		return math.MaxInt64, true
	case json.Number:
		s := string(tv)
		if !strings.ContainsAny(s, ".eE") {
			if iv, err := tv.Int64(); err == nil {
				return iv, true
			}
		}
		return 0, false
	case *painlessBigInteger:
		if tv != nil && tv.val != nil && tv.val.IsInt64() {
			return tv.val.Int64(), true
		}
		return 0, false
	case *big.Int:
		if tv != nil && tv.IsInt64() {
			return tv.Int64(), true
		}
		return 0, false
	default:
		return 0, false
	}
}

// painlessValuesEqual performs type-safe Java/Painless Object.equals semantics:
// numbers compare equal across numeric types if numerically equal, strings only equal strings, etc.
func painlessValuesEqual(a, b any) bool {
	return painlessValuesEqualDepthR78(a, b, 0)
}

func painlessValuesEqualDepthR78(a, b any, depth int) bool {
	if optA, okA := a.(*painlessOptional); okA {
		return optA.equals(b)
	}
	if optB, okB := b.(*painlessOptional); okB {
		return optB.equals(a)
	}
	if otA, okA := a.(*painlessOffsetTime); okA {
		return otA.equals(b)
	}
	if clkA, okA := a.(*painlessClock); okA {
		return clkA.equals(b)
	}
	if uriA, okA := a.(*painlessURI); okA {
		return uriA.equals(b)
	}
	if urlA, okA := a.(*painlessURL); okA {
		return urlA.equals(b)
	}
	if uoA, okA := a.(*painlessUserObject); okA && uoA != nil && uoA.class != nil && uoA.class.findMethod("equals") != nil {
		if depth > 64 {
			return painlessRefEqual(a, b)
		}
		res, err := evalUserClassMethodWithArgsPainless(uoA, uoA.class, "equals", []any{b}, false, nil, nil, depth+1)
		if err == nil {
			if bv, isB := res.(bool); isB {
				return bv
			}
		}
	}
	a = unwrapEmptyOptionalPainless(a)
	b = unwrapEmptyOptionalPainless(b)
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if bsa, okA := a.(*painlessBitSet); okA {
		bsb, okB := b.(*painlessBitSet)
		return okB && bsa.equals(bsb)
	}
	if eq, handled := round60WrapperEquals(a, b); handled {
		return eq
	}
	if sa, okA := a.([]any); okA {
		sb, okB := b.([]any)
		if !okB {
			return false
		}
		var walk func(x, y any, seen map[cyclePairKeyRound60]bool, d int) bool
		walk = func(x, y any, seen map[cyclePairKeyRound60]bool, d int) bool {
			if sx, ox := x.([]any); ox {
				sy, oy := y.([]any)
				return oy && slicesEqualCycleSafeRound60(sx, sy, walk, seen, d)
			}
			if mx, ox := x.(map[string]any); ox {
				my, oy := y.(map[string]any)
				return oy && mapsEqualCycleSafeRound60(mx, my, walk, seen, d)
			}
			return painlessValuesEqualDepthR78(x, y, depth+d+1)
		}
		return slicesEqualCycleSafeRound60(sa, sb, walk, nil, 0)
	}
	if ma, okA := a.(map[string]any); okA {
		mb, okB := b.(map[string]any)
		if !okB {
			return false
		}
		var walk func(x, y any, seen map[cyclePairKeyRound60]bool, d int) bool
		walk = func(x, y any, seen map[cyclePairKeyRound60]bool, d int) bool {
			if sx, ox := x.([]any); ox {
				sy, oy := y.([]any)
				return oy && slicesEqualCycleSafeRound60(sx, sy, walk, seen, d)
			}
			if mx, ox := x.(map[string]any); ox {
				my, oy := y.(map[string]any)
				return oy && mapsEqualCycleSafeRound60(mx, my, walk, seen, d)
			}
			return painlessValuesEqualDepthR78(x, y, depth+d+1)
		}
		return mapsEqualCycleSafeRound60(ma, mb, walk, nil, 0)
	}
	if isNumericValuePainless(a) || isNumericValuePainless(b) {
		if !isNumericValuePainless(a) || !isNumericValuePainless(b) {
			return false
		}
		if isFloatingNaNPainless(a) && isFloatingNaNPainless(b) {
			return true
		}
		if isFloatingNaNPainless(a) || isFloatingNaNPainless(b) {
			return false
		}
		if bia, okA := a.(*painlessBigInteger); okA && bia != nil && bia.val != nil {
			if bib, okB := parsePainlessBigInteger(b); okB && bib != nil && bib.val != nil {
				return bia.val.Cmp(bib.val) == 0
			}
		}
		if bib, okB := b.(*painlessBigInteger); okB && bib != nil && bib.val != nil {
			if bia, okA := parsePainlessBigInteger(a); okA && bia != nil && bia.val != nil {
				return bia.val.Cmp(bib.val) == 0
			}
		}
		if bda, okA := a.(*painlessBigDecimal); okA && bda != nil {
			if bdb, okB := parsePainlessBigDecimal(b); okB && bdb != nil {
				return compareBigDecimalPainless(bda, bdb) == 0
			}
		}
		if bdb, okB := b.(*painlessBigDecimal); okB && bdb != nil {
			if bda, okA := parsePainlessBigDecimal(a); okA && bda != nil {
				return compareBigDecimalPainless(bda, bdb) == 0
			}
		}
		if ai, aOk := isIntegerValuePainless(a); aOk {
			if bi, bOk := isIntegerValuePainless(b); bOk {
				return ai == bi
			}
		}
		af, aOk := toFloat64WithRawPainless(a)
		bf, bOk := toFloat64WithRawPainless(b)
		return aOk && bOk && af == bf
	}
	if sa, ok := a.(string); ok {
		sb, okB := b.(string)
		return okB && sa == sb
	}
	if ba, ok := a.(bool); ok {
		bb, okB := b.(bool)
		return okB && ba == bb
	}
	if reflect.DeepEqual(a, b) {
		return true
	}
	return false
}

func painlessDeepEquals(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if sa, okA := a.([]any); okA {
		sb, okB := b.([]any)
		if !okB {
			return false
		}
		var walk func(x, y any, seen map[cyclePairKeyRound60]bool, depth int) bool
		walk = func(x, y any, seen map[cyclePairKeyRound60]bool, depth int) bool {
			if sx, ox := x.([]any); ox {
				sy, oy := y.([]any)
				return oy && slicesEqualCycleSafeRound60(sx, sy, walk, seen, depth)
			}
			return painlessJavaObjectEquals(x, y)
		}
		return slicesEqualCycleSafeRound60(sa, sb, walk, nil, 0)
	}
	return painlessJavaObjectEquals(a, b)
}

func valuesEqual(a, b any) bool {
	return valuesEqualRound58(a, b)
}

func evalRHSExpr(sourceMap map[string]any, rhs string, params map[string]any) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			if pEx, ok := r.(*painlessExceptionError); ok {
				res = nil
				err = pEx
			} else {
				panic(r)
			}
		}
	}()
	return evalRHSExprDepth(sourceMap, rhs, params, 0)
}

func evalRHSExprDepth(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, error) {
	if depth > 64 {
		return nil, fmt.Errorf("painless expression exceeded maximum recursion depth (64)")
	}
	rhs = trimBalancedParens(rhs)
	if pp, isRegLit, regErr := parseRegexLiteralWithFlagsRound58(rhs); isRegLit {
		if regErr != nil {
			return nil, regErr
		}
		return pp, nil
	}

	if swVal, swOk, swErr := evalSwitchExprPainless(sourceMap, rhs, params, depth+1); swOk || swErr != nil {
		return swVal, swErr
	}
	if r60Val, r60Ok, r60Err := evalRound60PreOpExpr(sourceMap, rhs, params, depth+1); r60Ok || r60Err != nil {
		return r60Val, r60Err
	}

	// Lowest-precedence tier (JLS §15.26): right-associative `=` and compound assignments (`+=`, `-=`, `*=`, etc.)
	if aLHS, aOp, aRHS, aOk := findFirstTopLevelAssignOpRound59(rhs); aOk {
		return evalAssignExprRound59Painless(sourceMap, aLHS, aOp, aRHS, params, depth+1)
	}

	// Check Elvis operator `?:` and ternary `cond ? trueExpr : falseExpr` in left-to-right order
	elvisIdx := findTopLevelOpPainless(rhs, "?:")
	qIdx := findTopLevelOpPainless(rhs, "?")
	if qIdx > 0 && (elvisIdx < 0 || qIdx < elvisIdx) {
		rest := rhs[qIdx+1:]
		if cIdx := findMatchingTernaryColonPainless(rest); cIdx >= 0 {
			condStr := strings.TrimSpace(rhs[:qIdx])
			condRes, condErr := evalConditionDepthErr(sourceMap, condStr, params, depth+1)
			if condErr != nil {
				return nil, condErr
			}
			if condRes {
				return evalRHSExprDepth(sourceMap, strings.TrimSpace(rest[:cIdx]), params, depth+1)
			}
			return evalRHSExprDepth(sourceMap, strings.TrimSpace(rest[cIdx+1:]), params, depth+1)
		}
	}
	if elvisIdx > 0 {
		leftVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(rhs[:elvisIdx]), params, depth+1)
		if err != nil {
			return nil, err
		}
		if leftVal != nil {
			return leftVal, nil
		}
		return evalRHSExprDepth(sourceMap, strings.TrimSpace(rhs[elvisIdx+2:]), params, depth+1)
	}

	if cVal, cOk, cErr := evalCollectionConstructorPainless(sourceMap, rhs, params, depth+1); cOk || cErr != nil {
		return cVal, cErr
	}

	// Check boolean logical, relational, or regex operators on RHS (`||`, `&&`, `=~`, `==~`, `==`, `!=`, `>=`, `<=`, `>`, `<`, `!`)
	if hasTopLevelBooleanOrRegexOp(rhs) {
		return evalConditionDepthErr(sourceMap, rhs, params, depth+1)
	}

	// Check bitwise and shift operators (`|`, `^`, `&`, `<<`, `>>>`, `>>`)
	if bwVal, bwOk, bwErr := evalBitwiseOrShiftPainless(sourceMap, rhs, params, depth+1); bwOk || bwErr != nil {
		return bwVal, bwErr
	}

	// Check binary `+` or `-` outside quotes
	if opIdx, isAdd := findTopLevelAddSub(rhs); opIdx > 0 {
		leftVal, err := evalRHSExprDepth(sourceMap, rhs[:opIdx], params, depth+1)
		if err != nil {
			return nil, err
		}
		rightVal, err := evalRHSExprDepth(sourceMap, rhs[opIdx+1:], params, depth+1)
		if err != nil {
			return nil, err
		}
		return applyArithmetic(leftVal, rightVal, isAdd), nil
	}
	if opIdx, opCh := findTopLevelMulDiv(rhs); opIdx > 0 {
		leftVal, err := evalRHSExprDepth(sourceMap, rhs[:opIdx], params, depth+1)
		if err != nil {
			return nil, err
		}
		rightVal, err := evalRHSExprDepth(sourceMap, rhs[opIdx+1:], params, depth+1)
		if err != nil {
			return nil, err
		}
		return applyMulDiv(leftVal, rightVal, opCh), nil
	}
	if castType, castRest, ok := splitLeadingTypeCastRound59(rhs, params); ok {
		innerVal, err := evalRHSExprDepth(sourceMap, castRest, params, depth+1)
		if err != nil {
			return nil, err
		}
		return evalExplicitCastRound59Painless(castType, castRest, innerVal, params)
	}
	rhs = trimBalancedParens(expandDynamicBrackets(rhs, sourceMap, params, depth+1))
	if m := reCtxIncDec.FindStringSubmatch(rhs); m != nil {
		isPrefix := m[1] != ""
		op := m[1]
		pathStr := m[2]
		if op == "" {
			pathStr = m[3]
			op = m[4]
		}
		lhsPath := strings.Split(pathStr, ".")
		if len(lhsPath) > 1 {
			if err := checkMutableParentAtPathPainless(getOrInitEvalBudget(params), sourceMap, lhsPath); err != nil {
				return nil, err
			}
		}
		curVal := resolveParamPath(sourceMap, lhsPath)
		nextVal, prevVal := applyIncDecRound57Painless(curVal, op == "++", "")
		setValueAtPath(sourceMap, lhsPath, nextVal)
		syncSourceAliasToLocalVars(sourceMap, params, pathStr)
		if isPrefix {
			return nextVal, nil
		}
		return prevVal, nil
	}
	if m := reLocalIncDec.FindStringSubmatch(rhs); m != nil {
		isPrefix := m[1] != ""
		op := m[1]
		lhs := m[2]
		if op == "" {
			lhs = m[3]
			op = m[4]
		}
		rawPath := strings.Split(lhs, ".")
		if _, err := checkCtxMetaLHS(rawPath, sourceMap, params); err != nil {
			return nil, err
		}
		path := normalizeLocalLHSPath(rawPath, params)
		if len(path) > 0 {
			if len(path) > 1 {
				if err := checkMutableParentAtPathPainless(getOrInitEvalBudget(params), params, path); err != nil {
					return nil, err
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
			curVal := resolveParamPath(params, path)
			nextVal, prevVal := applyIncDecRound57Painless(curVal, op == "++", declType)
			setValueAtPath(params, path, nextVal)
			if fieldOwner != nil {
				fieldOwner.fields[decodeBracketSeg(path[0])] = nextVal
			}
			if len(rawPath) > 0 && decodeBracketSeg(rawPath[0]) == "params" && len(path) == 1 {
				markExplicitParamsKey(params, decodeBracketSeg(path[0]))
			}
			latchCtxMetaOnBudget(getOrInitEvalBudget(params), path, nextVal)
			if len(path) > 1 {
				syncLocalVarAlias(sourceMap, params, decodeBracketSeg(path[0]))
			}
			if isPrefix {
				return nextVal, nil
			}
			return prevVal, nil
		}
	}
	if strings.HasPrefix(rhs, "+") && len(rhs) > 1 && rhs[1] != '+' {
		innerVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(rhs[1:]), params, depth+1)
		if err != nil {
			return nil, err
		}
		if f32, isF32 := innerVal.(float32); isF32 {
			return f32, nil
		}
		if rf, ok := isRawFloatingValPainless(innerVal); ok {
			return rf, nil
		}
		return applyArithmetic(int64(0), innerVal, true), nil
	}
	if strings.HasPrefix(rhs, "-") && len(rhs) > 1 && (rhs[1] < '0' || rhs[1] > '9') {
		innerVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(rhs[1:]), params, depth+1)
		if err != nil {
			return nil, err
		}
		if f32, isF32 := innerVal.(float32); isF32 {
			return -f32, nil
		}
		if rf, ok := isRawFloatingValPainless(innerVal); ok {
			return -rf, nil
		}
		return applyArithmetic(int64(0), innerVal, false), nil
	}
	if strings.HasPrefix(rhs, "~") && len(rhs) > 1 {
		operandExpr := strings.TrimSpace(rhs[1:])
		innerVal, err := evalRHSExprDepth(sourceMap, operandExpr, params, depth+1)
		if err != nil {
			return nil, err
		}
		return evalBitwiseNotRound57(operandExpr, innerVal, params), nil
	}

	if streamVal, handled, err := evalStreamPipelinePainless(sourceMap, rhs, params, depth+1); handled {
		return streamVal, err
	}

	// Check trailing zero-arg methods `.toLowerCase()`, `.toUpperCase()`, `.trim()`, `.strip()`, `.stripLeading()`, `.stripTrailing()`, `.isBlank()`, `.length()`, `.size()`, `.keySet()`, `.values()`, `.entrySet()`, `.getKey()`, `.getValue()`, `.getMessage()`, `.toString()`, and ZonedDateTime/Duration/Period/Matcher/StringBuilder getters
	for _, mSuffix := range []string{
		".toLowerCase()", ".toUpperCase()", ".trim()", ".strip()", ".stripLeading()", ".stripTrailing()", ".isBlank()", ".toCharArray()",
		".lines()", ".chars()", ".codePoints()", ".getBytes()", ".withoutPadding()", ".reverse()", ".capacity()", ".trimToSize()", ".clear()",
		".intValue()", ".longValue()", ".doubleValue()", ".floatValue()", ".shortValue()", ".byteValue()",
		".intValueExact()", ".longValueExact()", ".shortValueExact()", ".byteValueExact()",
		".length()", ".size()", ".keySet()", ".values()", ".entrySet()", ".getKey()", ".getValue()", ".getMessage()", ".toString()",
		".getYear()", ".getMonthValue()", ".getMonthOfYear()", ".getMonth()", ".getDayOfMonth()", ".getDayOfYear()", ".getDate()", ".getHour()", ".getHourOfDay()", ".getMinute()", ".getMinuteOfHour()", ".getSecond()", ".getSecondOfMinute()", ".getNano()",
		".getDayOfWeek()", ".getDayOfWeekEnum()", ".getMillis()", ".toEpochMilli()", ".getEpochSecond()", ".toInstant()",
		".toEpochDay()", ".toLocalDate()", ".toLocalDateTime()", ".toLocalTime()", ".toSecondOfDay()", ".toNanoOfDay()", ".atStartOfDay()", ".lengthOfMonth()", ".lengthOfYear()", ".isLeapYear()", ".isLeap()", ".atEndOfMonth()",
		".getYears()", ".getMonths()", ".getDays()", ".toTotalMonths()", ".normalized()",
		".toDays()", ".toHours()", ".toMinutes()", ".toSeconds()", ".toMillis()", ".toNanos()", ".getSeconds()", ".isZero()", ".isNegative()", ".abs()", ".negated()",
		".stripTrailingZeros()", ".scale()", ".precision()", ".signum()", ".negate()", ".plus()", ".toPlainString()",
		".ulp()", ".toEngineeringString()", ".toBigInteger()", ".toBigIntegerExact()", ".unscaledValue()",
		".not()", ".bitLength()", ".bitCount()", ".getLowestSetBit()", ".toByteArray()", ".toLongArray()", ".cardinality()",
		".getPrecision()", ".getRoundingMode()", ".reversed()",
		".find()", ".matches()", ".lookingAt()", ".group()", ".groupCount()", ".start()", ".end()", ".reset()", ".pattern()", ".flags()", ".regionStart()", ".regionEnd()",
		".asPredicate()", ".asMatchPredicate()", ".results()", ".toMatchResult()", ".namedGroups()", ".hasTransparentBounds()", ".hasAnchoringBounds()", ".hitEnd()", ".requireEnd()", ".negate()",
		".getCount()", ".getSum()", ".getMin()", ".getMax()", ".getAverage()",
		".getMinimum()", ".getLargestMinimum()", ".getSmallestMaximum()", ".getMaximum()", ".isFixed()", ".isIntValue()", ".range()",
		".isPresent()", ".get()", ".getAsInt()", ".getAsLong()", ".getAsDouble()", ".orElseThrow()", ".stream()",
		".clone()", ".getClass()", ".getName()", ".getSimpleName()", ".getCanonicalName()", ".getTypeName()", ".name()", ".hashCode()",
		".getMostSignificantBits()", ".getLeastSignificantBits()", ".version()", ".variant()", ".timestamp()", ".clockSequence()", ".node()",
		".getId()", ".getTotalSeconds()", ".getRules()", ".instant()", ".millis()", ".getZone()", ".getOffset()",
		".getScheme()", ".getProtocol()", ".getHost()", ".getPort()", ".getDefaultPort()", ".getPath()", ".getRawPath()", ".getQuery()", ".getRawQuery()", ".getFragment()", ".getRawFragment()", ".getRef()", ".getAuthority()", ".getRawAuthority()", ".getUserInfo()", ".getRawUserInfo()", ".getSchemeSpecificPart()", ".getRawSchemeSpecificPart()", ".getFile()", ".isAbsolute()", ".isOpaque()", ".normalize()", ".parseServerAuthority()", ".toASCIIString()", ".toExternalForm()", ".toURI()", ".toURL()",
		".withUpperCase()", ".withLowerCase()", ".translateEscapes()",
		".firstKey()", ".lastKey()", ".firstEntry()", ".lastEntry()", ".pollFirstEntry()", ".pollLastEntry()", ".descendingKeySet()", ".navigableKeySet()", ".descendingMap()",
		".first()", ".last()", ".getFirst()", ".getLast()", ".peekFirst()", ".peekLast()", ".peek()", ".element()", ".pollFirst()", ".pollLast()", ".poll()", ".removeFirst()", ".removeLast()", ".pop()", ".descendingSet()",
		".utf8ToString()", ".limit()", ".position()", ".remaining()", ".hasRemaining()",
		".getLat()", ".getLon()", ".getCentroid()", ".getBoundingBox()", ".getLabelPosition()", ".getDimensionalType()", ".getShapeType()", ".getMercatorWidth()", ".getMercatorHeight()", ".topLeft()", ".bottomRight()", ".getMinLat()", ".getMaxLat()", ".getMinLon()", ".getMaxLon()",
		".getCenturyOfEra()", ".getEra()", ".getMillisOfDay()", ".getMillisOfSecond()", ".getMinuteOfDay()", ".getSecondOfDay()", ".getWeekOfWeekyear()", ".getWeekyear()", ".getYearOfCentury()", ".getYearOfEra()",
		".l1Norm()", ".l2Norm()", ".l1norm()", ".l2norm()", ".getDims()", ".dims()", ".getVector()", ".vector()", ".vectorValue()", ".getMagnitude()", ".magnitude()",
		".isIPv4()", ".isIPv6()", ".getHostAddress()", ".toCanonicalString()", ".getAddress()", ".isLoopbackAddress()", ".isMulticastAddress()", ".isSiteLocalAddress()", ".isLinkLocalAddress()",
		".exists()", ".remove()", ".deduplicate()", ".asBigInteger()", ".asLong()", ".asDate()", ".asGeoPoint()", ".asDouble()", ".asString()", ".asStrings()", ".doc()", ".docs()", ".iterator()",
		".getAsBoolean()", ".run()", ".getMonthEnum()", ".toOffsetDateTime()", ".getChronology()", ".minLength()", ".maxLength()", ".firstMonthOfQuarter()",
		".sha1()", ".sha256()", ".md5()", ".sha384()", ".sha512()", ".encodeBase64()", ".decodeBase64()", ".sum()",
		".hasNext()", ".next()",
	} {
		if strings.HasSuffix(rhs, mSuffix) {
			rawRecBeforeSuffix := strings.TrimSpace(rhs[:len(rhs)-len(mSuffix)])
			isSafeNav := strings.HasSuffix(rawRecBeforeSuffix, "?")
			recExpr := strings.TrimSpace(strings.TrimSuffix(rawRecBeforeSuffix, "?"))
			if (mSuffix == ".length()" || mSuffix == ".size()") && (strings.HasPrefix(recExpr, "doc.") || strings.HasPrefix(recExpr, "doc?.")) &&
				!strings.HasSuffix(recExpr, ".value") && !strings.Contains(recExpr, ".values.") &&
				!strings.Contains(recExpr, ".value.") && !strings.Contains(recExpr, "(") {
				docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(recExpr, "doc?."), "doc."), ".values")
				dv, dvErr := resolveDocValuesSliceWithParamsRound60(sourceMap, params, docPath)
				if dvErr != nil {
					return nil, dvErr
				}
				return int64(len(dv)), nil
			}
			if (mSuffix == ".getCentroid()" || mSuffix == ".getBoundingBox()" || mSuffix == ".getLabelPosition()" ||
				mSuffix == ".getDimensionalType()" || mSuffix == ".getShapeType()" || mSuffix == ".getMercatorWidth()" || mSuffix == ".getMercatorHeight()" ||
				mSuffix == ".topLeft()" || mSuffix == ".bottomRight()") &&
				(strings.HasPrefix(recExpr, "doc.") || strings.HasPrefix(recExpr, "doc?.")) &&
				!strings.HasSuffix(recExpr, ".value") && !strings.Contains(recExpr, ".values.") &&
				!strings.Contains(recExpr, ".value.") && !strings.Contains(recExpr, "(") {
				docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(recExpr, "doc?."), "doc."), ".values")
				dv, dvErr := resolveDocValuesSliceWithParamsRound60(sourceMap, params, docPath)
				if dvErr != nil {
					return nil, dvErr
				}
				mBareGeo := strings.TrimSuffix(strings.TrimPrefix(mSuffix, "."), "()")
				if res, handled, gErr := evalDocFieldSliceGeoMethodRound61(dv, mBareGeo); handled {
					return res, gErr
				}
			}
			if isKnownStaticClassIdentifierRound58(recExpr, params) {
				continue
			}
			mBare := strings.TrimSuffix(strings.TrimPrefix(mSuffix, "."), "()")
			var preEvalZeroRec any
			var preEvalZeroWB func(any)
			hasPreEvalZeroRec := false
			if b := getOrInitEvalBudget(params); b != nil && len(b.userClasses) > 0 {
				if recExpr == "super" {
					if uo, isUO := params["this"].(*painlessUserObject); isUO && uo != nil && uo.class != nil {
						curCls := uo.class
						if cc, ok := params["__current_class"].(*painlessUserClass); ok && cc != nil {
							curCls = cc
						}
						if curCls.parent != nil && curCls.parent.findMethod(mBare) != nil {
							return evalUserClassMethodOnClassPainless(uo, curCls.parent, mBare, "", false, sourceMap, params, depth+1)
						}
					}
				}
				if uCls := b.userClasses[recExpr]; uCls != nil {
					if ov, _ := uCls.findStaticMethodWithOwner(mBare); len(ov) > 0 {
						return evalUserClassMethodOnClassPainless(nil, uCls, mBare, "", true, sourceMap, params, depth+1)
					}
				}
				var uVal any
				var uWB func(any)
				var uErr error
				if mSuffix == ".clear()" && strings.Contains(recExpr, "(") {
					uVal, uWB, uErr = resolveMutableReceiverPainless(sourceMap, recExpr, params, depth+1)
				} else if (recExpr == "ctx" || recExpr == "ctx?" || recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?") && params["ctx"] == nil {
					uVal = sourceMap
				} else {
					uVal, uErr = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
				}
				if uErr != nil {
					return nil, uErr
				}
				if uo, isUO := uVal.(*painlessUserObject); isUO && uo != nil && uo.class != nil && uo.class.findMethod(mBare) != nil {
					return evalUserObjectMethodPainless(uo, mBare, "", sourceMap, params, depth+1)
				}
				if uVal == nil {
					if isSafeNav {
						return nil, nil
					}
					return nil, &painlessExceptionError{
						exType:  "NullPointerException",
						message: "Cannot invoke method " + mBare + "() on null object",
					}
				}
				preEvalZeroRec = uVal
				preEvalZeroWB = uWB
				hasPreEvalZeroRec = true
			}
			if mSuffix == ".clear()" {
				budget := getOrInitEvalBudget(params)
				if (recExpr == "ctx" || recExpr == "ctx?" || recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?") && params["ctx"] == nil {
					clearAtPath(sourceMap, nil)
					return nil, nil
				}
				if !strings.Contains(recExpr, "(") {
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							relSegs := strings.Split(relPath, ".")
							curTarget := resolveParamPath(sourceMap, relSegs)
							if curTarget == nil {
								if isSafeNav {
									return nil, nil
								}
								return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method clear() on null object"}
							}
							if err := checkMutableAtPathPainless(budget, sourceMap, relSegs); err != nil {
								return nil, err
							}
							clearAtPath(sourceMap, relSegs)
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							return nil, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					targetPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
					if len(targetPath) > 0 {
						rootVar := decodeBracketSeg(targetPath[0])
						if _, exists := params[rootVar]; exists {
							curTarget := resolveParamPath(params, targetPath)
							if curTarget == nil {
								if isSafeNav {
									return nil, nil
								}
								return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method clear() on null object"}
							}
							if err := checkMutableAtPathPainless(budget, params, targetPath); err != nil {
								return nil, err
							}
							clearAtPath(params, targetPath)
							syncLocalVarAlias(sourceMap, params, rootVar)
							return nil, nil
						}
					}
				}
				var recVal any
				var writeBack func(any)
				var err error
				if hasPreEvalZeroRec {
					recVal, writeBack = preEvalZeroRec, preEvalZeroWB
				} else {
					recVal, writeBack, err = resolveMutableReceiverPainless(sourceMap, recExpr, params, depth+1)
				}
				if err != nil {
					return nil, err
				}
				if recVal == nil {
					if isSafeNav {
						return nil, nil
					}
					return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke method clear() on null object"}
				}
				if err := checkMutableContainerPainless(budget, recVal); err != nil {
					return nil, err
				}
				switch tv := recVal.(type) {
				case *painlessBitSet:
					if tv != nil {
						tv.words = nil
					}
				case map[string]any:
					for k := range tv {
						if !isInternalPainlessMapKey(tv, k) {
							delete(tv, k)
						}
					}
				case []any:
					if writeBack != nil {
						writeBack(newEmptyPainlessSlice())
					}
				}
				return nil, nil
			}
			var recVal any
			var err error
			if (mSuffix == ".keySet()" || mSuffix == ".values()" || mSuffix == ".entrySet()" || mSuffix == ".length()" || mSuffix == ".size()") &&
				(recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
				recVal = sourceMap
			} else if hasPreEvalZeroRec {
				recVal = preEvalZeroRec
			} else {
				recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
			}
			if err != nil {
				return nil, err
			}
			if recVal == nil {
				if isSafeNav {
					return nil, nil
				}
				return nil, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Cannot invoke method " + mBare + "() on null object",
				}
			}
			if res, handled, errR := evalRound54ZeroArgMethodPainless(mSuffix, recExpr, recVal, sourceMap, params, depth+1); handled {
				if mSuffix == ".toArray()" && errR == nil {
					if s, ok := res.([]any); ok {
						res = markTypedArraySliceRound59(getOrInitEvalBudget(params), s, "Object[]")
					}
				}
				return res, errR
			}
			if mSuffix == ".isPresent()" {
				return !isEmptyOptionalOrNilPainless(recVal), nil
			}
			if mSuffix == ".stream()" {
				if isEmptyOptionalOrNilPainless(recVal) {
					return newEmptyPainlessSlice(), nil
				}
				if opt, isOpt := recVal.(*painlessOptional); isOpt {
					if opt != nil && opt.present {
						return []any{opt.val}, nil
					}
					return newEmptyPainlessSlice(), nil
				}
				if bs, isBS := recVal.(*painlessBitSet); isBS {
					return bs.streamSlice(), nil
				}
				if s, ok := recVal.([]any); ok {
					return s, nil
				}
				return []any{recVal}, nil
			}
			if mSuffix == ".orElseThrow()" {
				if isEmptyOptionalOrNilPainless(recVal) {
					return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
				}
				return recVal, nil
			}
			if isEmptyOptionalOrNilPainless(recVal) {
				if mSuffix == ".getAsInt()" || mSuffix == ".getAsLong()" || mSuffix == ".getAsDouble()" {
					return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
				}
				if mSuffix == ".getClass()" && recVal != nil {
					return painlessClassForValuePainless(recVal), nil
				}
				return nil, nil
			}
			switch mSuffix {
			case ".withUpperCase()", ".withLowerCase()":
				if hf, ok := recVal.(painlessHexFormat); ok {
					hf.upperCase = mSuffix == ".withUpperCase()"
					return hf, nil
				}
				return recVal, nil
			case ".translateEscapes()":
				return translateEscapesPainless(fmt.Sprintf("%v", recVal)), nil
			case ".getMostSignificantBits()", ".getLeastSignificantBits()", ".version()", ".variant()":
				return evalUUIDZeroArgMethodPainless(mSuffix, recVal)
			case ".firstKey()", ".lastKey()", ".firstEntry()", ".lastEntry()", ".pollFirstEntry()", ".pollLastEntry()", ".descendingKeySet()", ".navigableKeySet()", ".descendingMap()",
				".first()", ".last()", ".getFirst()", ".getLast()", ".peekFirst()", ".peekLast()", ".peek()", ".element()", ".pollFirst()", ".pollLast()", ".poll()", ".removeFirst()", ".removeLast()", ".pop()", ".descendingSet()":
				return evalCollectionZeroArgMethodPainless(mSuffix, recExpr, recVal, sourceMap, params)
			case ".stripTrailingZeros()", ".scale()", ".precision()", ".signum()", ".negate()", ".plus()", ".toPlainString()",
				".ulp()", ".toEngineeringString()", ".toBigInteger()", ".toBigIntegerExact()", ".unscaledValue()",
				".not()", ".bitLength()", ".bitCount()", ".getLowestSetBit()", ".toByteArray()", ".toLongArray()", ".cardinality()",
				".getPrecision()", ".getRoundingMode()", ".reversed()":
				if cmp, isCmp := recVal.(*painlessComparator); isCmp && cmp != nil && mSuffix == ".reversed()" {
					return cmp.cloneReversed(), nil
				}
				if mc, isMC := recVal.(painlessMathContext); isMC {
					switch mSuffix {
					case ".getPrecision()":
						return int64(mc.precision), nil
					case ".getRoundingMode()":
						return mc.roundingMode, nil
					}
				}
				if bs, isBS := recVal.(*painlessBitSet); isBS && bs != nil {
					switch mSuffix {
					case ".cardinality()":
						return bs.cardinality(), nil
					case ".toByteArray()":
						return bs.toByteArray(), nil
					case ".toLongArray()":
						return bs.toLongArray(), nil
					}
				}
				if bi, isBI := recVal.(*painlessBigInteger); isBI && bi != nil {
					switch mSuffix {
					case ".signum()":
						return int64(bi.val.Sign()), nil
					case ".negate()":
						return newPainlessBigInteger(new(big.Int).Neg(bi.val)), nil
					case ".not()":
						return newPainlessBigInteger(new(big.Int).Not(bi.val)), nil
					case ".bitLength()":
						return bi.bitLength(), nil
					case ".bitCount()":
						return bi.bitCount(), nil
					case ".getLowestSetBit()":
						return bi.getLowestSetBit(), nil
					case ".toByteArray()":
						return bi.toByteArray(), nil
					case ".toBigInteger()", ".toBigIntegerExact()", ".unscaledValue()":
						return newPainlessBigInteger(bi.val), nil
					}
				}
				if bd, ok := parsePainlessBigDecimal(recVal); ok {
					switch mSuffix {
					case ".stripTrailingZeros()":
						return bd.stripTrailingZeros(), nil
					case ".scale()":
						return int64(bd.scale), nil
					case ".precision()":
						return bd.precision(), nil
					case ".signum()":
						return int64(bd.unscaled.Sign()), nil
					case ".negate()":
						return newPainlessBigDecimal(new(big.Int).Neg(bd.unscaled), bd.scale), nil
					case ".plus()":
						return newPainlessBigDecimal(bd.unscaled, bd.scale), nil
					case ".toPlainString()":
						return bd.toPlainStringChecked()
					case ".ulp()":
						return newPainlessBigDecimal(big.NewInt(1), bd.scale), nil
					case ".toEngineeringString()":
						if err := checkBigDecimalBoundsPainless(bd); err != nil {
							return nil, err
						}
						return bd.toEngineeringString(), nil
					case ".toBigInteger()":
						bi, err := bd.toBigIntChecked()
						if err != nil {
							return nil, err
						}
						return newPainlessBigInteger(bi), nil
					case ".toBigIntegerExact()":
						bi, err := bd.bigIntExact()
						if err != nil {
							return nil, err
						}
						return newPainlessBigInteger(bi), nil
					case ".unscaledValue()":
						return newPainlessBigInteger(bd.unscaled), nil
					}
				}
				return recVal, nil
			case ".getAsInt()", ".getAsLong()":
				if f, ok := toFloat64(recVal); ok {
					return int64(f), nil
				}
				return recVal, nil
			case ".getAsDouble()":
				if f, ok := toFloat64WithRawPainless(recVal); ok {
					return f, nil
				}
				return recVal, nil
			case ".getCount()", ".getSum()", ".getMin()", ".getMax()", ".getAverage()":
				if m, ok := recVal.(map[string]any); ok {
					switch mSuffix {
					case ".getCount()":
						return m["count"], nil
					case ".getSum()":
						return m["sum"], nil
					case ".getMin()":
						return m["min"], nil
					case ".getMax()":
						return m["max"], nil
					case ".getAverage()":
						return m["average"], nil
					}
				}
				return nil, nil
			case ".capacity()":
				if sb, ok := recVal.(*painlessStringBuilder); ok && sb != nil {
					return int64(len(sb.buf) + 16), nil
				}
				return int64(16), nil
			case ".trimToSize()":
				if sb, ok := recVal.(*painlessStringBuilder); ok && sb != nil {
					return sb, nil
				}
				return recVal, nil
			case ".reverse()":
				if sb, ok := recVal.(*painlessStringBuilder); ok && sb != nil {
					runes := []rune(sb.buf)
					for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
						runes[i], runes[j] = runes[j], runes[i]
					}
					sb.buf = string(runes)
					return sb, nil
				}
				return recVal, nil
			case ".toLowerCase()":
				return strings.ToLower(fmt.Sprintf("%v", recVal)), nil
			case ".toUpperCase()":
				return strings.ToUpper(fmt.Sprintf("%v", recVal)), nil
			case ".trim()", ".strip()":
				return strings.TrimSpace(fmt.Sprintf("%v", recVal)), nil
			case ".stripLeading()":
				return strings.TrimLeftFunc(fmt.Sprintf("%v", recVal), unicode.IsSpace), nil
			case ".stripTrailing()":
				return strings.TrimRightFunc(fmt.Sprintf("%v", recVal), unicode.IsSpace), nil
			case ".isBlank()":
				return strings.TrimSpace(fmt.Sprintf("%v", recVal)) == "", nil
			case ".toCharArray()":
				return stringToCharArrayBoundedR78(fmt.Sprintf("%v", recVal), params)
			case ".lines()":
				return splitLinesBoundedPainlessR78(fmt.Sprintf("%v", recVal), params)
			case ".chars()", ".codePoints()":
				return stringRunesToInt64SliceBoundedR78(fmt.Sprintf("%v", recVal), params)
			case ".getBytes()":
				return encodeStringBytesToPainlessByteSliceR77(fmt.Sprintf("%v", recVal), "", params)
			case ".withoutPadding()":
				if s, ok := recVal.(string); ok && strings.HasPrefix(s, "__base64_encoder:") {
					if !strings.HasSuffix(s, ":nopad") {
						return s + ":nopad", nil
					}
					return s, nil
				}
				return recVal, nil
			case ".intValue()", ".longValue()", ".shortValue()", ".byteValue()":
				return evalNumberNarrowMethodRound57Painless(mSuffix, recVal), nil
			case ".intValueExact()", ".longValueExact()", ".shortValueExact()", ".byteValueExact()":
				if bd, isBD := recVal.(*painlessBigDecimal); isBD && bd != nil {
					switch mSuffix {
					case ".intValueExact()":
						return bd.intValueExact()
					case ".shortValueExact()":
						return bd.shortValueExact()
					case ".byteValueExact()":
						return bd.byteValueExact()
					default:
						return bd.longValueExact()
					}
				}
				if bi, isBI := recVal.(*painlessBigInteger); isBI && bi != nil {
					switch mSuffix {
					case ".intValueExact()":
						return bi.intValueExact()
					case ".shortValueExact()":
						return bi.shortValueExact()
					case ".byteValueExact()":
						return bi.byteValueExact()
					default:
						return bi.longValueExact()
					}
				}
				if bd, ok := parsePainlessBigDecimal(recVal); ok {
					switch mSuffix {
					case ".intValueExact()":
						return bd.intValueExact()
					case ".shortValueExact()":
						return bd.shortValueExact()
					case ".byteValueExact()":
						return bd.byteValueExact()
					default:
						return bd.longValueExact()
					}
				}
				return int64(0), nil
			case ".doubleValue()", ".floatValue()":
				if fv, fOk := toFloat64WithRawPainless(recVal); fOk {
					return fv, nil
				}
				return float64(0), nil
			case ".getMessage()":
				if m, ok := recVal.(map[string]any); ok {
					if msg, hasMsg := m["message"]; hasMsg {
						return fmt.Sprintf("%v", msg), nil
					}
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".toString()":
				if m, ok := recVal.(map[string]any); ok {
					if _, isStats := isSummaryStatisticsMapPainless(m); isStats {
						return formatSummaryStatisticsToStringPainless(m), nil
					}
					if excType, hasExc := m["__exc_type"].(string); hasExc && excType != "" {
						msg, _ := m["message"].(string)
						if msg != "" {
							return excType + ": " + msg, nil
						}
						return excType, nil
					}
				}
				return formatValueForStringPainless(recVal), nil
			case ".toInstant()":
				return recVal, nil
			case ".getYears()", ".getMonths()", ".getDays()", ".toTotalMonths()", ".normalized()":
				if per, ok := parsePainlessPeriod(recVal); ok {
					switch mSuffix {
					case ".getYears()":
						return int64(per.years), nil
					case ".getMonths()":
						return int64(per.months), nil
					case ".getDays()":
						return int64(per.days), nil
					case ".toTotalMonths()":
						return int64(per.years)*12 + int64(per.months), nil
					case ".normalized()":
						tm := per.years*12 + per.months
						return painlessPeriod{years: tm / 12, months: tm % 12, days: per.days}, nil
					}
				}
				return int64(0), nil
			case ".toDays()", ".toHours()", ".toMinutes()", ".toSeconds()", ".toMillis()", ".toNanos()", ".getSeconds()", ".isZero()", ".isNegative()", ".abs()", ".negated()":
				if mSuffix == ".abs()" {
					if bd, isBD := recVal.(*painlessBigDecimal); isBD && bd != nil {
						return newPainlessBigDecimal(new(big.Int).Abs(bd.unscaled), bd.scale), nil
					}
					if bi, isBI := recVal.(*painlessBigInteger); isBI && bi != nil {
						return newPainlessBigInteger(new(big.Int).Abs(bi.val)), nil
					}
				}
				if per, ok := recVal.(painlessPeriod); ok {
					switch mSuffix {
					case ".isZero()":
						return per.years == 0 && per.months == 0 && per.days == 0, nil
					case ".isNegative()":
						return per.years < 0 || per.months < 0 || per.days < 0, nil
					case ".negated()":
						return painlessPeriod{years: -per.years, months: -per.months, days: -per.days}, nil
					}
				}
				if dur, ok := parsePainlessDuration(recVal); ok {
					switch mSuffix {
					case ".toDays()":
						return int64(dur / (24 * time.Hour)), nil
					case ".toHours()":
						return int64(dur / time.Hour), nil
					case ".toMinutes()":
						return int64(dur / time.Minute), nil
					case ".toSeconds()":
						return int64(dur / time.Second), nil
					case ".getSeconds()":
						sec := int64(dur / time.Second)
						if dur%time.Second < 0 {
							sec--
						}
						return sec, nil
					case ".toMillis()":
						return dur.Milliseconds(), nil
					case ".toNanos()":
						return dur.Nanoseconds(), nil
					case ".isZero()":
						return dur == 0, nil
					case ".isNegative()":
						return dur < 0, nil
					case ".abs()":
						if dur < 0 {
							return -dur, nil
						}
						return dur, nil
					case ".negated()":
						return -dur, nil
					}
				}
				return nil, nil
			case ".getYear()", ".getMonthValue()", ".getMonthOfYear()", ".getMonth()", ".getMonthEnum()", ".getDayOfMonth()", ".getDayOfYear()", ".getDate()", ".getHour()", ".getHourOfDay()", ".getMinute()", ".getMinuteOfHour()", ".getSecond()", ".getSecondOfMinute()", ".getNano()", ".getDayOfWeek()", ".getDayOfWeekEnum()", ".getMillis()", ".toEpochMilli()", ".getEpochSecond()", ".toEpochDay()", ".toLocalDate()", ".toLocalDateTime()", ".toLocalTime()", ".toSecondOfDay()", ".toNanoOfDay()", ".atStartOfDay()", ".lengthOfMonth()", ".lengthOfYear()", ".isLeapYear()", ".isLeap()", ".atEndOfMonth()":
				if mSuffix == ".getNano()" {
					if dur, ok := parsePainlessDuration(recVal); ok {
						rem := int64(dur % time.Second)
						if rem < 0 {
							rem += 1e9
						}
						return rem, nil
					}
				}
				if yr, ok := recVal.(painlessYear); ok {
					switch mSuffix {
					case ".getYear()":
						return yr.year, nil
					case ".isLeap()", ".isLeapYear()":
						return yr.isLeap(), nil
					case ".lengthOfYear()":
						return yr.length(), nil
					}
				}
				if md, ok := recVal.(painlessMonthDay); ok {
					switch mSuffix {
					case ".getMonth()":
						return md.getMonth(), nil
					case ".getMonthValue()", ".getMonthOfYear()":
						return md.getMonthValue(), nil
					case ".getDayOfMonth()":
						return md.getDayOfMonth(), nil
					}
				}
				if tm, ok := parsePainlessDateTime(recVal); ok {
					switch mSuffix {
					case ".getYear()":
						return int64(tm.Year()), nil
					case ".getMonthValue()", ".getMonthOfYear()":
						return int64(tm.Month()), nil
					case ".getMonth()":
						return strings.ToUpper(tm.Month().String()), nil
					case ".getMonthEnum()":
						return newMonthEnumRound62(tm.Month()), nil
					case ".getDayOfMonth()", ".getDate()":
						return int64(tm.Day()), nil
					case ".getDayOfYear()":
						return int64(tm.YearDay()), nil
					case ".getHour()", ".getHourOfDay()":
						return int64(tm.Hour()), nil
					case ".getMinute()", ".getMinuteOfHour()":
						return int64(tm.Minute()), nil
					case ".getSecond()", ".getSecondOfMinute()":
						return int64(tm.Second()), nil
					case ".getNano()":
						return int64(tm.Nanosecond()), nil
					case ".getDayOfWeek()":
						dow := int64(tm.Weekday())
						if dow == 0 {
							dow = 7
						}
						return dow, nil
					case ".getDayOfWeekEnum()":
						return newDayOfWeekEnumFromWeekdayRound60(tm.Weekday()), nil
					case ".getMillis()", ".toEpochMilli()":
						return tm.UnixMilli(), nil
					case ".getEpochSecond()":
						return tm.Unix(), nil
					case ".toEpochDay()":
						return time.Date(tm.Year(), tm.Month(), tm.Day(), 0, 0, 0, 0, time.UTC).Unix() / 86400, nil
					case ".toLocalDate()":
						return tm.Format("2006-01-02"), nil
					case ".toLocalDateTime()":
						if tm.Nanosecond() > 0 {
							return tm.Format("2006-01-02T15:04:05.999999999"), nil
						}
						return tm.Format("2006-01-02T15:04:05"), nil
					case ".toLocalTime()":
						return formatLocalTimePainless(tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond()), nil
					case ".toSecondOfDay()":
						return int64(tm.Hour()*3600 + tm.Minute()*60 + tm.Second()), nil
					case ".toNanoOfDay()":
						return int64(tm.Hour()*3600+tm.Minute()*60+tm.Second())*1_000_000_000 + int64(tm.Nanosecond()), nil
					case ".atStartOfDay()":
						return fmt.Sprintf("%04d-%02d-%02dT00:00", tm.Year(), int(tm.Month()), tm.Day()), nil
					case ".isLeapYear()", ".isLeap()":
						y := tm.Year()
						return y%4 == 0 && (y%100 != 0 || y%400 == 0), nil
					case ".lengthOfYear()":
						y := tm.Year()
						if y%4 == 0 && (y%100 != 0 || y%400 == 0) {
							return int64(366), nil
						}
						return int64(365), nil
					case ".lengthOfMonth()":
						return int64(time.Date(tm.Year(), tm.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()), nil
					case ".atEndOfMonth()":
						lastDay := time.Date(tm.Year(), tm.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day()
						return fmt.Sprintf("%04d-%02d-%02d", tm.Year(), int(tm.Month()), lastDay), nil
					}
				}
				return nil, nil
			case ".keySet()":
				if tv, ok := recVal.(map[string]any); ok {
					keys := visiblePainlessMapKeys(tv)
					out := make([]any, len(keys))
					for i, k := range keys {
						out[i] = decodePainlessMapKeyRound57(k)
					}
					return markSetSliceRound59(getOrInitEvalBudget(params), out), nil
				}
				return markSetSliceRound59(getOrInitEvalBudget(params), []any{}), nil
			case ".values()":
				if tv, ok := recVal.(map[string]any); ok {
					keys := visiblePainlessMapKeys(tv)
					out := make([]any, len(keys))
					for i, k := range keys {
						out[i] = tv[k]
					}
					return out, nil
				}
				if tv, ok := recVal.([]any); ok {
					return tv, nil
				}
				return []any{}, nil
			case ".entrySet()":
				if tv, ok := recVal.(map[string]any); ok {
					keys := visiblePainlessMapKeys(tv)
					out := make([]any, len(keys))
					for i, k := range keys {
						out[i] = map[string]any{"key": decodePainlessMapKeyRound57(k), "value": tv[k], "__parent_map": tv}
					}
					return markSetSliceRound59(getOrInitEvalBudget(params), out), nil
				}
				return markSetSliceRound59(getOrInitEvalBudget(params), []any{}), nil
			case ".getKey()":
				if tv, ok := recVal.(map[string]any); ok {
					return tv["key"], nil
				}
				return nil, nil
			case ".getValue()":
				if yr, ok := recVal.(painlessYear); ok {
					return yr.getValue(), nil
				}
				if tv, ok := recVal.(map[string]any); ok {
					return tv["value"], nil
				}
				if f, ok := toFloat64(recVal); ok {
					return int64(f), nil
				}
				if s, ok := recVal.(string); ok {
					switch strings.ToUpper(strings.TrimSpace(s)) {
					case "MONDAY", "JANUARY":
						return int64(1), nil
					case "TUESDAY", "FEBRUARY":
						return int64(2), nil
					case "WEDNESDAY", "MARCH":
						return int64(3), nil
					case "THURSDAY", "APRIL":
						return int64(4), nil
					case "FRIDAY", "MAY":
						return int64(5), nil
					case "SATURDAY", "JUNE":
						return int64(6), nil
					case "SUNDAY", "JULY":
						return int64(7), nil
					case "AUGUST":
						return int64(8), nil
					case "SEPTEMBER":
						return int64(9), nil
					case "OCTOBER":
						return int64(10), nil
					case "NOVEMBER":
						return int64(11), nil
					case "DECEMBER":
						return int64(12), nil
					}
				}
				return nil, nil
			case ".sha1()", ".sha256()", ".md5()", ".sha384()", ".sha512()":
				raw := toBytesPainless(recVal)
				switch mSuffix {
				case ".sha1()":
					sum := sha1.Sum(raw) // #nosec G401 -- intentional Painless String.sha1() support
					return hex.EncodeToString(sum[:]), nil
				case ".sha256()":
					sum := sha256.Sum256(raw)
					return hex.EncodeToString(sum[:]), nil
				case ".md5()":
					sum := md5.Sum(raw) // #nosec G401 -- intentional Painless String.md5() support
					return hex.EncodeToString(sum[:]), nil
				case ".sha384()":
					sum := sha512.Sum384(raw)
					return hex.EncodeToString(sum[:]), nil
				case ".sha512()":
					sum := sha512.Sum512(raw)
					return hex.EncodeToString(sum[:]), nil
				}
			case ".encodeBase64()":
				raw := fmt.Sprintf("%v", recVal)
				if (len(raw)+2)/3*4 > MaxPainlessStringBytes {
					return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes)}
				}
				return base64.StdEncoding.EncodeToString([]byte(raw)), nil
			case ".decodeBase64()":
				s := strings.TrimSpace(fmt.Sprintf("%v", recVal))
				if len(s) > MaxPainlessStringBytes*2 {
					return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes)}
				}
				for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
					if dec, dErr := enc.DecodeString(s); dErr == nil {
						if len(dec) > MaxPainlessStringBytes {
							return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes)}
						}
						return string(dec), nil
					}
				}
				return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "illegal base64 character"}
			case ".sum()":
				return sumPainlessSliceR78(recVal, "", nil, nil, 0)
			case ".iterator()":
				switch tv := recVal.(type) {
				case *painlessIterator:
					return tv, nil
				case []any:
					return &painlessIterator{items: tv, pos: 0}, nil
				case []string:
					items := make([]any, len(tv))
					for i, s := range tv {
						items[i] = s
					}
					return &painlessIterator{items: items, pos: 0}, nil
				}
				return &painlessIterator{}, nil
			case ".hasNext()":
				if it, ok := recVal.(*painlessIterator); ok && it != nil {
					return it.pos < len(it.items), nil
				}
				return false, nil
			case ".next()":
				if it, ok := recVal.(*painlessIterator); ok && it != nil {
					if it.pos >= len(it.items) {
						return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No more elements"}
					}
					v := it.items[it.pos]
					it.pos++
					return v, nil
				}
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No more elements"}
			case ".length()", ".size()":
				switch tv := recVal.(type) {
				case *painlessBitSet:
					if mSuffix == ".size()" {
						return tv.size(), nil
					}
					return tv.length(), nil
				case *painlessStringJoiner:
					return tv.length(), nil
				case painlessYear:
					return tv.length(), nil
				case *painlessStringBuilder:
					if tv == nil {
						return int64(0), nil
					}
					return int64(utf8.RuneCountInString(tv.buf)), nil
				case string:
					return int64(utf8.RuneCountInString(tv)), nil
				case []any:
					return int64(len(tv)), nil
				case map[string]any:
					return int64(visiblePainlessMapLen(tv)), nil
				}
			case ".pattern()":
				if pp, ok := recVal.(*painlessPattern); ok && pp != nil {
					return pp.raw, nil
				}
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if pm.pat != nil {
						return pm.pat, nil
					}
					if pm.re != nil {
						return &painlessPattern{re: pm.re, raw: pm.re.String()}, nil
					}
				}
				pat := fmt.Sprintf("%v", recVal)
				if isRawRegexLiteralPainless(pat) && len(pat) >= 2 && pat[0] == '/' && pat[len(pat)-1] == '/' {
					pat = strings.ReplaceAll(pat[1:len(pat)-1], `\/`, `/`)
				}
				return pat, nil
			case ".flags()":
				if pp, ok := recVal.(*painlessPattern); ok && pp != nil {
					return int64(pp.flags), nil
				}
				return int64(0), nil
			case ".clone()":
				switch tv := recVal.(type) {
				case *painlessBitSet:
					return tv.clone(), nil
				case []any:
					out := make([]any, len(tv))
					copy(out, tv)
					return out, nil
				case map[string]any:
					out := make(map[string]any, len(tv))
					for k, v := range tv {
						if !isInternalPainlessMapKey(tv, k) {
							out[k] = v
						}
					}
					return out, nil
				default:
					return recVal, nil
				}
			case ".getClass()":
				return painlessClassForValuePainless(recVal), nil
			case ".getName()", ".getCanonicalName()", ".getTypeName()":
				if cls, ok := recVal.(painlessClassObject); ok {
					return cls.fullName, nil
				}
				if m, ok := recVal.(map[string]any); ok {
					if v, exists := m["name"]; exists {
						return v, nil
					}
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".getSimpleName()":
				if cls, ok := recVal.(painlessClassObject); ok {
					return cls.simpleName, nil
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".name()":
				if cf, ok := recVal.(painlessChronoField); ok {
					return string(cf), nil
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".find()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					regStart := 0
					regEnd := len(pm.input)
					if pm.hasRegion {
						regStart = pm.regionStart
						regEnd = pm.regionEnd
					}
					if pm.curPos < regStart {
						pm.curPos = regStart
					}
					if pm.re == nil || pm.curPos > regEnd {
						pm.lastMatch = nil
						return false, nil
					}
					var shifted []int
					if pm.hasRegion && !pm.anchoringBoundsDisabled {
						rel := findSubmatchIndexFromPosPainless(pm.re, pm.input[regStart:regEnd], pm.curPos-regStart)
						if rel != nil {
							shifted = make([]int, len(rel))
							for i, v := range rel {
								if v >= 0 {
									shifted[i] = v + regStart
								} else {
									shifted[i] = -1
								}
							}
						}
					} else {
						shifted = findSubmatchIndexFromPosPainless(pm.re, pm.input[:regEnd], pm.curPos)
						if shifted != nil && pm.hasRegion && pm.anchoringBoundsDisabled && regEnd < len(pm.input) && shifted[1] == regEnd {
							endAnchor, endMultiline := inspectEndAnchorPainless(pm.re.String())
							if endAnchor == 'z' || (endAnchor == '$' && (!endMultiline || pm.input[regEnd] != '\n')) {
								shifted = nil
							}
						}
					}
					if shifted == nil {
						pm.lastMatch = nil
						pm.curPos = regEnd + 1
						pm.lastSearchHitEnd = true
						pm.lastSearchRequireEnd = false
						return false, nil
					}
					pm.lastMatch = shifted
					pm.lastSearchHitEnd = shifted[1] == regEnd
					pm.lastSearchRequireEnd = false
					if shifted[0] == shifted[1] {
						pm.curPos = shifted[1]
						if pm.curPos < regEnd {
							_, w := utf8.DecodeRuneInString(pm.input[pm.curPos:regEnd])
							if w <= 0 {
								w = 1
							}
							pm.curPos += w
						} else {
							pm.curPos++
						}
					} else {
						pm.curPos = shifted[1]
					}
					return true, nil
				}
				return false, nil
			case ".matches()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if pm.re == nil {
						return false, nil
					}
					regStart := 0
					regEnd := len(pm.input)
					if pm.hasRegion {
						regStart = pm.regionStart
						regEnd = pm.regionEnd
					}
					if pm.hasRegion && pm.anchoringBoundsDisabled {
						if regStart > 0 {
							anchor, multiline := inspectStartAnchorPainless(pm.re.String())
							if anchor == 'A' || (anchor == '^' && (!multiline || pm.input[regStart-1] != '\n')) {
								pm.lastMatch = nil
								pm.lastSearchHitEnd = false
								pm.lastSearchRequireEnd = false
								return false, nil
							}
						}
						if regEnd < len(pm.input) {
							endAnchor, endMultiline := inspectEndAnchorPainless(pm.re.String())
							if endAnchor == 'z' || (endAnchor == '$' && (!endMultiline || pm.input[regEnd] != '\n')) {
								pm.lastMatch = nil
								pm.lastSearchHitEnd = true
								pm.lastSearchRequireEnd = false
								return false, nil
							}
						}
					}
					fullRe, err := compileBoundedWrappedRegexRound61("^(?:", pm.re.String(), ")$")
					if err != nil {
						return false, nil
					}
					loc := fullRe.FindStringSubmatchIndex(pm.input[regStart:regEnd])
					if loc == nil {
						pm.lastMatch = nil
						pm.lastSearchHitEnd = true
						pm.lastSearchRequireEnd = false
						return false, nil
					}
					if regStart > 0 {
						for i := range loc {
							if loc[i] >= 0 {
								loc[i] += regStart
							}
						}
					}
					pm.lastMatch = loc
					pm.curPos = regEnd
					pm.lastSearchHitEnd = true
					pm.lastSearchRequireEnd = false
					return true, nil
				}
				return false, nil
			case ".lookingAt()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if pm.re == nil {
						return false, nil
					}
					regStart := 0
					regEnd := len(pm.input)
					if pm.hasRegion {
						regStart = pm.regionStart
						regEnd = pm.regionEnd
					}
					if pm.hasRegion && pm.anchoringBoundsDisabled && regStart > 0 {
						anchor, multiline := inspectStartAnchorPainless(pm.re.String())
						if anchor == 'A' || (anchor == '^' && (!multiline || pm.input[regStart-1] != '\n')) {
							pm.lastMatch = nil
							pm.lastSearchHitEnd = false
							pm.lastSearchRequireEnd = false
							return false, nil
						}
					}
					prefixRe, err := compileBoundedWrappedRegexRound61("^(?:", pm.re.String(), ")")
					if err != nil {
						return false, nil
					}
					loc := prefixRe.FindStringSubmatchIndex(pm.input[regStart:regEnd])
					if loc == nil {
						pm.lastMatch = nil
						pm.lastSearchHitEnd = true
						pm.lastSearchRequireEnd = false
						return false, nil
					}
					if regStart > 0 {
						for i := range loc {
							if loc[i] >= 0 {
								loc[i] += regStart
							}
						}
					}
					if pm.hasRegion && pm.anchoringBoundsDisabled && regEnd < len(pm.input) && loc[1] == regEnd {
						endAnchor, endMultiline := inspectEndAnchorPainless(pm.re.String())
						if endAnchor == 'z' || (endAnchor == '$' && (!endMultiline || pm.input[regEnd] != '\n')) {
							pm.lastMatch = nil
							pm.lastSearchHitEnd = true
							pm.lastSearchRequireEnd = false
							return false, nil
						}
					}
					pm.lastMatch = loc
					pm.curPos = loc[1]
					pm.lastSearchHitEnd = loc[1] == regEnd
					pm.lastSearchRequireEnd = false
					return true, nil
				}
				return false, nil
			case ".group()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					if pm.lastMatch[1] >= 0 {
						return pm.input[pm.lastMatch[0]:pm.lastMatch[1]], nil
					}
				}
				return nil, nil
			case ".groupCount()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil && pm.re != nil {
					return int64(pm.re.NumSubexp()), nil
				}
				return int64(0), nil
			case ".start()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					return int64(utf8.RuneCountInString(pm.input[:pm.lastMatch[0]])), nil
				}
				return int64(-1), nil
			case ".end()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 || pm.lastMatch[1] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					return int64(utf8.RuneCountInString(pm.input[:pm.lastMatch[1]])), nil
				}
				return int64(-1), nil
			case ".regionStart()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if !pm.hasRegion {
						return int64(0), nil
					}
					return int64(utf8.RuneCountInString(pm.input[:pm.regionStart])), nil
				}
				return int64(0), nil
			case ".regionEnd()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if !pm.hasRegion {
						return int64(utf8.RuneCountInString(pm.input)), nil
					}
					return int64(utf8.RuneCountInString(pm.input[:pm.regionEnd])), nil
				}
				return int64(0), nil
			case ".reset()":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					pm.curPos = 0
					pm.lastMatch = nil
					pm.appendPos = 0
					pm.hasRegion = false
					pm.regionStart = 0
					pm.regionEnd = len(pm.input)
					return pm, nil
				}
				return recVal, nil
			}
		}
	}

	if strings.HasSuffix(rhs, ".isEmpty()") {
		rawRec := strings.TrimSpace(rhs[:len(rhs)-len(".isEmpty()")])
		isSafeNav := strings.HasSuffix(rawRec, "?")
		recExpr := strings.TrimSpace(strings.TrimSuffix(rawRec, "?"))
		if (strings.HasPrefix(recExpr, "doc.") || strings.HasPrefix(recExpr, "doc?.")) &&
			!strings.HasSuffix(recExpr, ".value") && !strings.Contains(recExpr, ".values.") &&
			!strings.Contains(recExpr, ".value.") && !strings.Contains(recExpr, "(") {
			docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(recExpr, "doc?."), "doc."), ".values")
			vals, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, docPath)
			if err != nil {
				return nil, err
			}
			return len(vals) == 0, nil
		}
		var recVal any
		var err error
		if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
			recVal = sourceMap
		} else {
			recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
		}
		if err != nil {
			return nil, err
		}
		if recVal == painlessEmptyOptional {
			return true, nil
		}
		if recVal == nil {
			if isSafeNav {
				return nil, nil
			}
			return nil, &painlessExceptionError{
				exType:  "NullPointerException",
				message: "Cannot invoke method isEmpty() on null object",
			}
		}
		switch tv := recVal.(type) {
		case *painlessOptional:
			return tv == nil || !tv.present, nil
		case *painlessUserObject:
			if tv != nil && tv.class != nil && tv.class.findMethod("isEmpty") != nil {
				return evalUserObjectMethodPainless(tv, "isEmpty", "", sourceMap, params, depth+1)
			}
		case *painlessBitSet:
			return tv == nil || tv.length() == 0, nil
		case *painlessStringBuilder:
			return tv == nil || len(tv.buf) == 0, nil
		case string:
			return len(tv) == 0, nil
		case []any:
			return len(tv) == 0, nil
		case []float64:
			return len(tv) == 0, nil
		case *FieldVal:
			return tv == nil || tv.IsEmpty(), nil
		case *DenseVectorFieldVal:
			return tv.IsEmpty(), nil
		case *DenseVectorVal:
			return tv == nil || tv.isMissingVectorRound62(), nil
		case *BytesRefVal:
			return tv == nil || tv.Length == 0, nil
		case *ByteBufferVal:
			return tv == nil || tv.Remaining() == 0, nil
		case map[string]any:
			return visiblePainlessMapLen(tv) == 0, nil
		}
		return false, nil
	}

	for _, mName := range []string{
		".startsWith(", ".endsWith(", ".regionMatches(", ".containsAll(", ".removeAll(", ".retainAll(", ".removeIf(", ".forEach(", ".each(", ".findAll(", ".collect(", ".any(", ".every(", ".sum(", ".groupBy(", ".compute(", ".computeIfAbsent(", ".computeIfPresent(", ".merge(", ".contains(", ".containsKey(", ".containsValue(", ".getOrDefault(", ".getLong(", ".get(",
		".indexOf(", ".lastIndexOf(", ".charAt(", ".codePointAt(", ".getBytes(", ".repeat(", ".matches(", ".matcher(", ".find(", ".reset(", ".group(", ".start(", ".end(", ".replaceAll(", ".replaceFirst(",
		".appendReplacement(", ".appendTail(", ".region(",
		".append(", ".insert(", ".deleteCharAt(", ".delete(", ".setLength(", ".setCharAt(", ".subSequence(", ".ensureCapacity(",
		".encodeToString(", ".encode(", ".decode(",
		".splitOnToken(", ".split(", ".replace(", ".substring(", ".subList(", ".join(", ".format(",
		".equals(", ".equalsIgnoreCase(", ".compareTo(", ".compareToIgnoreCase(", ".concat(", ".remove(", ".setValue(", ".set(", ".addAll(", ".add(", ".putAll(", ".putIfAbsent(", ".put(", ".sort(",
		".plusYears(", ".minusYears(", ".plusMonths(", ".minusMonths(", ".plusWeeks(", ".minusWeeks(", ".plusDays(", ".minusDays(",
		".plusHours(", ".minusHours(", ".plusMinutes(", ".minusMinutes(", ".plusSeconds(", ".minusSeconds(", ".plusMillis(", ".minusMillis(", ".plusNanos(", ".minusNanos(",
		".plus(", ".minus(", ".multipliedBy(", ".atDay(", ".atMonthDay(", ".atMonth(", ".atYear(", ".atDate(", ".atTime(", ".atOffset(", ".atStartOfDay(", ".isValidYear(", ".isSupported(", ".range(", ".isValidValue(", ".isValidIntValue(",
		".subtract(", ".multiply(", ".divide(", ".remainder(", ".pow(", ".setScale(", ".min(", ".max(",
		".withYear(", ".withMonth(", ".withDayOfMonth(", ".withDayOfYear(", ".withHour(", ".withMinute(", ".withSecond(", ".withNano(", ".truncatedTo(",
		".withZoneSameInstant(", ".withZoneSameLocal(", ".withZone(", ".withLocale(", ".with(",
		".isAfter(", ".isBefore(", ".isEqual(",
		".orElse(", ".orElseGet(", ".orElseThrow(", ".ifPresent(", ".ifPresentOrElse(", ".or(", ".filter(", ".map(", ".flatMap(",
		".withPrefix(", ".withSuffix(", ".withDelimiter(", ".formatHex(", ".parseHex(", ".toHexDigits(", ".fromHexDigits(", ".fromHexDigitsToLong(", ".isHexDigit(", ".fromHexDigit(",
		".contentEquals(", ".formatted(",
		".floorKey(", ".ceilingKey(", ".lowerKey(", ".higherKey(", ".floorEntry(", ".ceilingEntry(", ".lowerEntry(", ".higherEntry(", ".headMap(", ".tailMap(", ".subMap(",
		".floor(", ".ceiling(", ".lower(", ".higher(", ".headSet(", ".tailSet(", ".subSet(",
		".offerFirst(", ".offerLast(", ".offer(", ".addFirst(", ".addLast(", ".push(", ".removeFirstOccurrence(", ".removeLastOccurrence(",
		".movePointLeft(", ".movePointRight(", ".scaleByPowerOfTen(", ".divideToIntegralValue(", ".divideAndRemainder(", ".round(", ".abs(", ".negate(",
		".mod(", ".modPow(", ".modInverse(", ".gcd(", ".and(", ".xor(", ".andNot(", ".shiftLeft(", ".shiftRight(",
		".testBit(", ".setBit(", ".clearBit(", ".flipBit(", ".isProbablePrime(", ".toString(",
		".clear(", ".flip(", ".nextSetBit(", ".nextClearBit(", ".previousSetBit(", ".previousClearBit(", ".intersects(",
		".setEmptyValue(",
		".until(", ".datesUntil(", ".between(",
		".thenComparing(", ".thenComparingInt(", ".thenComparingLong(", ".thenComparingDouble(", ".compare(",
		".accept(", ".combine(", ".withOffsetSameLocal(", ".withOffsetSameInstant(", ".toEpochSecond(",
		".splitAsStream(", ".usePattern(", ".useTransparentBounds(", ".useAnchoringBounds(", ".test(",
		".resolve(", ".relativize(", ".sameFile(",
		".getDisplayName(", ".extract(", ".dotProduct(", ".cosineSimilarity(", ".hamming(", ".l1Norm(", ".l2Norm(", ".l1norm(", ".l2norm(",
	} {
		if recExpr, argExpr, isNullSafe, ok := matchTrailingMethodCallWithNullSafePainless(rhs, mName); ok {
			if isKnownStaticClassIdentifierRound58(recExpr, params) ||
				(mName == ".between(" && (strings.HasPrefix(recExpr, "ChronoUnit.") || strings.HasPrefix(recExpr, "java.time.temporal.ChronoUnit."))) {
				continue
			}
			mBare := strings.TrimSuffix(strings.TrimPrefix(mName, "."), "(")
			if b := getOrInitEvalBudget(params); b != nil && len(b.userClasses) > 0 {
				cleanRecExpr := strings.TrimSpace(strings.TrimSuffix(recExpr, "?"))
				if cleanRecExpr == "super" {
					if uo, isUO := params["this"].(*painlessUserObject); isUO && uo != nil && uo.class != nil {
						curCls := uo.class
						if cc, ok := params["__current_class"].(*painlessUserClass); ok && cc != nil {
							curCls = cc
						}
						if curCls.parent != nil && curCls.parent.findMethod(mBare) != nil {
							return evalUserClassMethodOnClassPainless(uo, curCls.parent, mBare, argExpr, false, sourceMap, params, depth+1)
						}
					}
				}
				if uCls := b.userClasses[cleanRecExpr]; uCls != nil {
					if ov, _ := uCls.findStaticMethodWithOwner(mBare); len(ov) > 0 {
						return evalUserClassMethodOnClassPainless(nil, uCls, mBare, argExpr, true, sourceMap, params, depth+1)
					}
				}
			}
			_, hasRawSrcRec := rawSourceFromSourceMapPainless(sourceMap)
			if !hasRawSrcRec {
				if recExpr == "params._source" || recExpr == "params?._source" || recExpr == "params._source?" || recExpr == "params?._source?" {
					recExpr = "ctx._source"
				} else {
					for _, pfx := range []string{"params?._source?.", "params?._source.", "params._source?.", "params._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							recExpr = "ctx._source." + strings.TrimPrefix(recExpr, pfx)
							break
						}
					}
				}
			}
			if mName == ".containsKey(" && (recExpr == "doc" || recExpr == "doc?") {
				argVal, argErr := evalRHSExprDepth(sourceMap, argExpr, params, depth+1)
				if argErr != nil {
					return false, argErr
				}
				if argVal == nil {
					return false, nil
				}
				fieldPath := fmt.Sprintf("%v", argVal)
				if isFieldMappedInContextRound62(sourceMap, params, fieldPath) {
					return true, nil
				}
				if len(resolveDocValuesSlice(sourceMap, fieldPath)) > 0 {
					return true, nil
				}
				cleanPath := strings.TrimSuffix(fieldPath, ".keyword")
				return resolveParamPath(sourceMap, strings.Split(cleanPath, ".")) != nil, nil
			}
			preRecVal, preWriteBack, shortCircuit, preErr := evalInstanceReceiverOnceRound58(recExpr, mName, mBare, argExpr, isNullSafe, sourceMap, params, depth)
			if shortCircuit || preErr != nil {
				return preRecVal, preErr
			}
			if mName == ".forEach(" || mName == ".each(" {
				if err := execPainlessForEachWithRec(recExpr, argExpr, preRecVal, true, sourceMap, params, depth+1); err != nil {
					return nil, err
				}
				return preRecVal, nil
			}
			if mName == ".find(" || mName == ".findAll(" || mName == ".collect(" || mName == ".any(" || mName == ".every(" || mName == ".sum(" || mName == ".groupBy(" {
				if _, isMatcher := preRecVal.(*painlessMatcher); !isMatcher {
					return evalPainlessGroovyCollectionMethodR78(mName, preRecVal, argExpr, sourceMap, params, depth+1)
				}
			}
			if mName == ".replaceAll(" && (findNextUnquotedSubstr(argExpr, "->", 0) > 0 || findTopLevelSubstrPainless(argExpr, "::") > 0) && len(splitTopLevelCommaPainless(argExpr)) == 1 {
				if handled, err := execPainlessListReplaceAllWithRec(recExpr, argExpr, preRecVal, true, sourceMap, params, depth+1); err != nil {
					return nil, err
				} else if handled {
					return nil, nil
				}
			}
			if mName == ".compute(" || mName == ".computeIfAbsent(" || mName == ".computeIfPresent(" || mName == ".merge(" {
				if mName == ".merge(" && len(splitTopLevelCommaPainless(argExpr)) == 1 {
					if sj, isSJ := preRecVal.(*painlessStringJoiner); isSJ && sj != nil {
						otherVal, oErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
						if oErr != nil {
							return nil, oErr
						}
						if otherSJ, isOSJ := otherVal.(*painlessStringJoiner); isOSJ && otherSJ != nil {
							if len(otherSJ.parts) > 0 {
								sj.parts = append(sj.parts, strings.Join(otherSJ.parts, otherSJ.delim))
								sj.hasValue = true
							}
						}
						return sj, nil
					}
				}
				return evalPainlessMapComputeWithRec(mName, recExpr, argExpr, preRecVal, true, sourceMap, params, depth+1)
			}
			if mName == ".removeIf(" {
				budget := getOrInitEvalBudget(params)
				argExpr = normalizeMethodReferenceToLambdaPainless(argExpr, 1)
				arrowIdx := strings.Index(argExpr, "->")
				if arrowIdx > 0 {
					pNames := parsePainlessLambdaHeader(argExpr[:arrowIdx])
					if len(pNames) == 0 {
						return false, nil
					}
					paramName := pNames[0]
					condExpr := strings.TrimSpace(argExpr[arrowIdx+2:])
					if !strings.Contains(recExpr, "(") {
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								arrPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
									return nil, err
								}
								changed, err := removeIfCondFromSlice(sourceMap, sourceMap, arrPath, paramName, condExpr, params)
								if err != nil {
									return nil, err
								}
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								return changed, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
						if len(arrPath) > 0 {
							rootVar := decodeBracketSeg(arrPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
									return nil, err
								}
								changed, err := removeIfCondFromSlice(sourceMap, params, arrPath, paramName, condExpr, params)
								if err != nil {
									return nil, err
								}
								syncLocalVarAlias(sourceMap, params, rootVar)
								return changed, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if arr, ok := preRecVal.([]any); ok {
						tmpMap := map[string]any{"_arr": arr}
						changed, err := removeIfCondFromSlice(sourceMap, tmpMap, []string{"_arr"}, paramName, condExpr, params)
						if err != nil {
							return nil, err
						}
						if changed && preWriteBack != nil {
							if updated, okUp := tmpMap["_arr"].([]any); okUp {
								preWriteBack(updated)
							}
						}
						return changed, nil
					}
				}
				return false, nil
			}
			if mName == ".removeAll(" || mName == ".retainAll(" {
				budget := getOrInitEvalBudget(params)
				isRetain := mName == ".retainAll("
				argVal, argErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if argErr != nil {
					return nil, argErr
				}
				if !strings.Contains(recExpr, "(") {
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							arrPath := strings.Split(relPath, ".")
							if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
								return nil, err
							}
							changed, err := mutateSliceRemoveOrRetainAtPathRound59(sourceMap, arrPath, argVal, isRetain, budget)
							if err != nil {
								return nil, err
							}
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							return changed, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
					if len(arrPath) > 0 {
						rootVar := decodeBracketSeg(arrPath[0])
						if _, exists := params[rootVar]; exists {
							if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
								return nil, err
							}
							changed, err := mutateSliceRemoveOrRetainAtPathRound59(params, arrPath, argVal, isRetain, budget)
							if err != nil {
								return nil, err
							}
							syncLocalVarAlias(sourceMap, params, rootVar)
							return changed, nil
						}
					}
				}
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				if arr, ok := preRecVal.([]any); ok {
					tmpMap := map[string]any{"_arr": arr}
					changed, err := mutateSliceRemoveOrRetainAtPathRound59(tmpMap, []string{"_arr"}, argVal, isRetain, budget)
					if err != nil {
						return nil, err
					}
					if changed && preWriteBack != nil {
						if updated, okUp := tmpMap["_arr"].([]any); okUp {
							preWriteBack(updated)
						}
					}
					return changed, nil
				}
			}
			if mName == ".remove(" {
				budget := getOrInitEvalBudget(params)
				if remArgs := splitTopLevelCommaPainless(argExpr); len(remArgs) == 2 {
					kVal, kErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(remArgs[0]), params, depth+1)
					if kErr != nil {
						return nil, kErr
					}
					vVal, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(remArgs[1]), params, depth+1)
					if vErr != nil {
						return nil, vErr
					}
					if !strings.Contains(recExpr, "(") {
						if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil && kVal != nil {
							keyStr := fmt.Sprintf("%v", kVal)
							switch keyStr {
							case "_id", "_index", "_routing", "_version":
								metaKey, err := checkCtxMetaLHS([]string{"ctx", keyStr}, sourceMap, params)
								if err != nil {
									return nil, err
								}
								if valuesEqual(params[metaKey], vVal) {
									_, err := mutateCtxDirectMapKey(keyStr, nil, true, false, sourceMap, params)
									return err == nil, err
								}
								return false, nil
							case "op":
								cur := params["_ctx_op"]
								if cur == nil {
									cur = "index"
								}
								if valuesEqual(cur, vVal) {
									_, err := mutateCtxDirectMapKey("op", nil, true, false, sourceMap, params)
									return err == nil, err
								}
								return false, nil
							default:
								return removeKeyValueAtPath(sourceMap, nil, kVal, vVal), nil
							}
						}
						if recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
							return removeKeyValueAtPath(sourceMap, nil, kVal, vVal), nil
						}
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								parentPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, parentPath); err != nil {
									return nil, err
								}
								removed := removeKeyValueAtPath(sourceMap, parentPath, kVal, vVal)
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								return removed, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						rawPath := strings.Split(cleanRec, ".")
						parentPath := normalizeLocalLHSPath(rawPath, params)
						if len(parentPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params" {
							removed := removeKeyValueAtPath(params, nil, kVal, vVal)
							if removed && kVal != nil {
								unmarkExplicitParamsKey(params, fmt.Sprintf("%v", kVal))
							}
							return removed, nil
						}
						if len(parentPath) > 0 {
							rootVar := decodeBracketSeg(parentPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, parentPath); err != nil {
									return nil, err
								}
								removed := removeKeyValueAtPath(params, parentPath, kVal, vVal)
								syncLocalVarAlias(sourceMap, params, rootVar)
								return removed, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if m, ok := preRecVal.(map[string]any); ok && m != nil {
						return removeKeyValueAtPath(m, nil, kVal, vVal), nil
					}
					return false, nil
				}
				argVal, argErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if argErr != nil {
					return nil, argErr
				}
				if !strings.Contains(recExpr, "(") {
					if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil && argVal != nil {
						return mutateCtxDirectMapKey(fmt.Sprintf("%v", argVal), nil, true, false, sourceMap, params)
					}
					if recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
						return removeKeyOrIndexAtPath(sourceMap, nil, argVal), nil
					}
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							parentPath := strings.Split(relPath, ".")
							if err := checkMutableAtPathPainless(budget, sourceMap, parentPath); err != nil {
								return nil, err
							}
							removed, err := removeKeyOrIndexAtPathRound59(sourceMap, parentPath, argVal, argExpr, params, budget)
							if err != nil {
								return nil, err
							}
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							return removed, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					rawPath := strings.Split(cleanRec, ".")
					parentPath := normalizeLocalLHSPath(rawPath, params)
					if len(parentPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params" {
						removed := removeKeyOrIndexAtPath(params, nil, argVal)
						if argVal != nil {
							unmarkExplicitParamsKey(params, fmt.Sprintf("%v", argVal))
						}
						return removed, nil
					}
					if len(parentPath) > 0 {
						rootVar := decodeBracketSeg(parentPath[0])
						if _, exists := params[rootVar]; exists {
							if err := checkMutableAtPathPainless(budget, params, parentPath); err != nil {
								return nil, err
							}
							removed, err := removeKeyOrIndexAtPathRound59(params, parentPath, argVal, argExpr, params, budget)
							if err != nil {
								return nil, err
							}
							syncLocalVarAlias(sourceMap, params, rootVar)
							return removed, nil
						}
					}
				}
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				switch tv := preRecVal.(type) {
				case map[string]any:
					return removeKeyOrIndexAtPath(tv, nil, argVal), nil
				case []any:
					tmpMap := map[string]any{"_arr": tv}
					removed, err := removeKeyOrIndexAtPathRound59(tmpMap, []string{"_arr"}, argVal, argExpr, params, budget)
					if err != nil {
						return nil, err
					}
					if preWriteBack != nil {
						if updated, okUp := tmpMap["_arr"].([]any); okUp {
							preWriteBack(updated)
						}
					}
					return removed, nil
				}
				return nil, nil
			}
			if mName == ".set(" {
				budget := getOrInitEvalBudget(params)
				setArgs := splitTopLevelCommaPainless(argExpr)
				if bs, isBS := preRecVal.(*painlessBitSet); isBS && bs != nil {
					if len(setArgs) == 1 {
						v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[0]), params, depth+1)
						if err0 != nil {
							return nil, err0
						}
						idx, errI := extractInt64BoundArgPainless(v0)
						if errI != nil {
							return nil, errI
						}
						if idx >= int64(maxBitSetBits) {
							return nil, &painlessExceptionError{
								exType:  "IllegalArgumentException",
								message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", idx, maxBitSetBits),
							}
						}
						return nil, bs.set(int(idx))
					} else if len(setArgs) == 2 {
						v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[0]), params, depth+1)
						if err0 != nil {
							return nil, err0
						}
						v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[1]), params, depth+1)
						if err1 != nil {
							return nil, err1
						}
						idx0, errI0 := extractInt64BoundArgPainless(v0)
						if errI0 != nil {
							return nil, errI0
						}
						if bVal, isBool := v1.(bool); isBool {
							if idx0 >= int64(maxBitSetBits) {
								return nil, &painlessExceptionError{
									exType:  "IllegalArgumentException",
									message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", idx0, maxBitSetBits),
								}
							}
							if bVal {
								return nil, bs.set(int(idx0))
							}
							return nil, bs.clearBit(int(idx0))
						}
						idx1, errI1 := extractInt64BoundArgPainless(v1)
						if errI1 != nil {
							return nil, errI1
						}
						if idx1 > int64(maxBitSetBits) {
							return nil, &painlessExceptionError{
								exType:  "IllegalArgumentException",
								message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", idx1, maxBitSetBits),
							}
						}
						return nil, bs.setRange(int(idx0), int(idx1), true, budget)
					} else if len(setArgs) >= 3 {
						v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[0]), params, depth+1)
						if err0 != nil {
							return nil, err0
						}
						v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[1]), params, depth+1)
						if err1 != nil {
							return nil, err1
						}
						v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[2]), params, depth+1)
						if err2 != nil {
							return nil, err2
						}
						idx0, errI0 := extractInt64BoundArgPainless(v0)
						if errI0 != nil {
							return nil, errI0
						}
						idx1, errI1 := extractInt64BoundArgPainless(v1)
						if errI1 != nil {
							return nil, errI1
						}
						if idx1 > int64(maxBitSetBits) {
							return nil, &painlessExceptionError{
								exType:  "IllegalArgumentException",
								message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", idx1, maxBitSetBits),
							}
						}
						bVal, _ := v2.(bool)
						return nil, bs.setRange(int(idx0), int(idx1), bVal, budget)
					}
					return nil, nil
				}
				if len(setArgs) == 2 {
					idxVal, iErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[0]), params, depth+1)
					if iErr != nil {
						return nil, iErr
					}
					newVal, nErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(setArgs[1]), params, depth+1)
					if nErr != nil {
						return nil, nErr
					}
					if !strings.Contains(recExpr, "(") {
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								arrPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
									return nil, err
								}
								prev, err := setSliceElementAtPathRound59(sourceMap, arrPath, idxVal, newVal, budget)
								if err != nil {
									return nil, err
								}
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								return prev, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
						if len(arrPath) > 0 {
							rootVar := decodeBracketSeg(arrPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
									return nil, err
								}
								prev, err := setSliceElementAtPathRound59(params, arrPath, idxVal, newVal, budget)
								if err != nil {
									return nil, err
								}
								syncLocalVarAlias(sourceMap, params, rootVar)
								return prev, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if arr, ok := preRecVal.([]any); ok {
						tmpMap := map[string]any{"_arr": arr}
						prev, err := setSliceElementAtPathRound59(tmpMap, []string{"_arr"}, idxVal, newVal, budget)
						if err != nil {
							return nil, err
						}
						if preWriteBack != nil {
							if updated, okUp := tmpMap["_arr"].([]any); okUp {
								preWriteBack(updated)
							}
						}
						return prev, nil
					}
				}
			}
			if mName == ".addAll(" {
				budget := getOrInitEvalBudget(params)
				if addAllArgs := splitTopLevelCommaPainless(argExpr); len(addAllArgs) == 2 {
					idxVal, iErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addAllArgs[0]), params, depth+1)
					if iErr != nil {
						return nil, iErr
					}
					argVal, aErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addAllArgs[1]), params, depth+1)
					if aErr != nil {
						return nil, aErr
					}
					if !strings.Contains(recExpr, "(") {
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								arrPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
									return nil, err
								}
								changed, err := insertAllIntoSliceAtPathRound59(sourceMap, arrPath, idxVal, argVal, budget)
								if err != nil {
									return nil, err
								}
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								return changed, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
						if len(arrPath) > 0 {
							rootVar := decodeBracketSeg(arrPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
									return nil, err
								}
								changed, err := insertAllIntoSliceAtPathRound59(params, arrPath, idxVal, argVal, budget)
								if err != nil {
									return nil, err
								}
								syncLocalVarAlias(sourceMap, params, rootVar)
								return changed, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if arr, ok := preRecVal.([]any); ok {
						tmpMap := map[string]any{"_arr": arr}
						changed, err := insertAllIntoSliceAtPathRound59(tmpMap, []string{"_arr"}, idxVal, argVal, budget)
						if err != nil {
							return nil, err
						}
						if changed && preWriteBack != nil {
							if updated, okUp := tmpMap["_arr"].([]any); okUp {
								preWriteBack(updated)
							}
						}
						return changed, nil
					}
					return false, nil
				}
				argVal, aErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if aErr != nil {
					return nil, aErr
				}
				items, cErr := requireNonNullCollectionArgRound59(argVal, "addAll")
				if cErr != nil {
					return nil, cErr
				}
				if !strings.Contains(recExpr, "(") {
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							arrPath := strings.Split(relPath, ".")
							if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
								return nil, err
							}
							changed := false
							for _, item := range append([]any(nil), items...) {
								if err := appendToSlice(sourceMap, arrPath, item); err != nil {
									return nil, err
								}
								changed = true
							}
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							return changed, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
					if len(arrPath) > 0 {
						rootVar := decodeBracketSeg(arrPath[0])
						if _, exists := params[rootVar]; exists {
							if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
								return nil, err
							}
							changed := false
							for _, item := range append([]any(nil), items...) {
								if err := appendToSlice(params, arrPath, item); err != nil {
									return nil, err
								}
								changed = true
							}
							syncLocalVarAlias(sourceMap, params, rootVar)
							return changed, nil
						}
					}
				}
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				if arr, ok := preRecVal.([]any); ok {
					tmpMap := map[string]any{"_arr": arr}
					changed := false
					for _, item := range append([]any(nil), items...) {
						if err := appendToSlice(tmpMap, []string{"_arr"}, item); err != nil {
							return nil, err
						}
						changed = true
					}
					if changed && preWriteBack != nil {
						if updated, okUp := tmpMap["_arr"].([]any); okUp {
							preWriteBack(updated)
						}
					}
					return changed, nil
				}
				return false, nil
			}
			if mName == ".add(" {
				budget := getOrInitEvalBudget(params)
				addArgs := splitTopLevelCommaPainless(argExpr)
				if bd, isBD := preRecVal.(*painlessBigDecimal); isBD && bd != nil {
					if len(addArgs) == 0 {
						return bd, nil
					}
					augVal, aErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[0]), params, depth+1)
					if aErr != nil {
						return nil, aErr
					}
					bd2, bdErr := parsePainlessBigDecimalChecked(augVal)
					if bdErr != nil {
						return nil, bdErr
					}
					if bd2 != nil {
						resBD, addErr := bd.addChecked(bd2)
						if addErr != nil {
							return nil, addErr
						}
						if len(addArgs) >= 2 {
							mcVal, mcErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[1]), params, depth+1)
							if mcErr != nil {
								return nil, mcErr
							}
							if mc, isMC := mcVal.(painlessMathContext); isMC {
								return applyMathContextPainless(resBD, mc)
							}
						}
						return resBD, nil
					}
					return bd, nil
				}
				if bi, isBI := preRecVal.(*painlessBigInteger); isBI && bi != nil {
					augVal, aErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if aErr != nil {
						return nil, aErr
					}
					bi2, biErr := parsePainlessBigIntegerChecked(augVal)
					if biErr != nil {
						return nil, biErr
					}
					if bi2 != nil {
						sum := new(big.Int).Add(bi.val, bi2.val)
						if err := checkBigIntBitsPainless(sum); err != nil {
							return nil, err
						}
						return newPainlessBigInteger(sum), nil
					}
					return bi, nil
				}
				if sj, isSJ := preRecVal.(*painlessStringJoiner); isSJ && sj != nil {
					elVal, eErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if eErr != nil {
						return nil, eErr
					}
					if elVal == nil {
						sj.parts = append(sj.parts, "null")
					} else {
						sj.parts = append(sj.parts, fmt.Sprintf("%v", elVal))
					}
					sj.hasValue = true
					return sj, nil
				}
				if !strings.Contains(recExpr, "(") {
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							arrPath := strings.Split(relPath, ".")
							if err := checkMutableAtPathPainless(budget, sourceMap, arrPath); err != nil {
								return nil, err
							}
							if len(addArgs) == 2 {
								idxVal, iErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[0]), params, depth+1)
								if iErr != nil {
									return nil, iErr
								}
								valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[1]), params, depth+1)
								if vErr != nil {
									return nil, vErr
								}
								if err := insertIntoSliceAtPathRound59(sourceMap, arrPath, idxVal, valToAdd, budget); err != nil {
									return nil, err
								}
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								return true, nil
							}
							valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
							if vErr != nil {
								return nil, vErr
							}
							if err := appendToSlice(sourceMap, arrPath, valToAdd); err != nil {
								return nil, err
							}
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							return true, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
					if len(arrPath) > 0 {
						rootVar := decodeBracketSeg(arrPath[0])
						if _, exists := params[rootVar]; exists {
							if err := checkMutableAtPathPainless(budget, params, arrPath); err != nil {
								return nil, err
							}
							if len(addArgs) == 2 {
								idxVal, iErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[0]), params, depth+1)
								if iErr != nil {
									return nil, iErr
								}
								valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[1]), params, depth+1)
								if vErr != nil {
									return nil, vErr
								}
								if err := insertIntoSliceAtPathRound59(params, arrPath, idxVal, valToAdd, budget); err != nil {
									return nil, err
								}
								syncLocalVarAlias(sourceMap, params, rootVar)
								return true, nil
							}
							valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
							if vErr != nil {
								return nil, vErr
							}
							if err := appendToSlice(params, arrPath, valToAdd); err != nil {
								return nil, err
							}
							syncLocalVarAlias(sourceMap, params, rootVar)
							return true, nil
						}
					}
				}
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				if arr, ok := preRecVal.([]any); ok {
					tmpMap := map[string]any{"_arr": arr}
					if len(addArgs) == 2 {
						idxVal, iErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[0]), params, depth+1)
						if iErr != nil {
							return nil, iErr
						}
						valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(addArgs[1]), params, depth+1)
						if vErr != nil {
							return nil, vErr
						}
						if err := insertIntoSliceAtPathRound59(tmpMap, []string{"_arr"}, idxVal, valToAdd, budget); err != nil {
							return nil, err
						}
					} else {
						valToAdd, vErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
						if vErr != nil {
							return nil, vErr
						}
						if err := appendToSlice(tmpMap, []string{"_arr"}, valToAdd); err != nil {
							return nil, err
						}
					}
					if preWriteBack != nil {
						if updated, okUp := tmpMap["_arr"].([]any); okUp {
							preWriteBack(updated)
						}
					}
					return true, nil
				}
				return true, nil
			}
			if mName == ".putAll(" {
				budget := getOrInitEvalBudget(params)
				argVal, aErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if aErr != nil {
					return nil, aErr
				}
				subMap, mErr := requireNonNullMapArgRound59(argVal, "putAll")
				if mErr != nil {
					return nil, mErr
				}
				isSubMap := true
				if !strings.Contains(recExpr, "(") {
					if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
						if isSubMap {
							for k, v := range subMap {
								if _, err := mutateCtxDirectMapKey(k, v, false, false, sourceMap, params); err != nil {
									return nil, err
								}
							}
						}
						return nil, nil
					}
					if recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
						if isSubMap {
							putAllAtPath(sourceMap, nil, subMap)
							for k := range subMap {
								syncSourceAliasToLocalVars(sourceMap, params, k)
							}
						}
						return nil, nil
					}
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							targetPath := strings.Split(relPath, ".")
							if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
								return nil, err
							}
							if isSubMap {
								putAllAtPath(sourceMap, targetPath, subMap)
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								for k := range subMap {
									syncSourceAliasToLocalVars(sourceMap, params, relPath+"."+k)
								}
							}
							return nil, nil
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					rawPath := strings.Split(cleanRec, ".")
					targetPath := normalizeLocalLHSPath(rawPath, params)
					if len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params" {
						if isSubMap {
							putAllAtPath(params, nil, subMap)
							for k := range subMap {
								markExplicitParamsKey(params, k)
							}
						}
						return nil, nil
					}
					if len(targetPath) > 0 {
						rootVar := decodeBracketSeg(targetPath[0])
						if _, exists := params[rootVar]; exists {
							if err := checkMutableAtPathPainless(budget, params, targetPath); err != nil {
								return nil, err
							}
							if isSubMap {
								putAllAtPath(params, targetPath, subMap)
								syncLocalVarAlias(sourceMap, params, rootVar)
							}
							return nil, nil
						}
					}
				}
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				if isSubMap {
					if m, ok := preRecVal.(map[string]any); ok && m != nil {
						putAllAtPath(m, nil, subMap)
					}
				}
				return nil, nil
			}
			if mName == ".put(" {
				budget := getOrInitEvalBudget(params)
				putArgs := splitTopLevelCommaPainless(argExpr)
				if len(putArgs) == 2 {
					kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(putArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					vVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(putArgs[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					rawKeyStr := fmt.Sprintf("%v", kVal)
					rawEncKey := encodeBracketKey(rawKeyStr)
					keyStr := encodePainlessMapKeyRound57(kVal)
					encKey := encodeBracketKey(keyStr)
					if !strings.Contains(recExpr, "(") {
						if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
							return mutateCtxDirectMapKey(rawKeyStr, vVal, false, false, sourceMap, params)
						}
						if recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
							prev := resolveParamPath(sourceMap, []string{rawEncKey})
							setValueAtPath(sourceMap, []string{rawEncKey}, vVal)
							syncSourceAliasToLocalVars(sourceMap, params, rawKeyStr)
							return prev, nil
						}
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								targetPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
									return nil, err
								}
								fullKeyPath := append(targetPath, encKey)
								var prev any
								if tm, ok := resolveParamPath(sourceMap, targetPath).(map[string]any); ok && tm != nil {
									prev = tm[keyStr]
									tm[keyStr] = vVal
								} else {
									prev = resolveParamPath(sourceMap, fullKeyPath)
									setValueAtPath(sourceMap, fullKeyPath, vVal)
								}
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								syncSourceAliasToLocalVars(sourceMap, params, strings.Join(fullKeyPath, "."))
								return prev, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						rawPath := strings.Split(cleanRec, ".")
						targetPath := normalizeLocalLHSPath(rawPath, params)
						if len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params" {
							prev := params[rawKeyStr]
							params[rawKeyStr] = vVal
							markExplicitParamsKey(params, rawKeyStr)
							return prev, nil
						}
						if len(targetPath) > 0 {
							rootVar := decodeBracketSeg(targetPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, targetPath); err != nil {
									return nil, err
								}
								fullKeyPath := append(targetPath, encKey)
								var prev any
								if tm, ok := resolveParamPath(params, targetPath).(map[string]any); ok && tm != nil {
									prev = tm[keyStr]
									tm[keyStr] = vVal
								} else {
									prev = resolveParamPath(params, fullKeyPath)
									setValueAtPath(params, fullKeyPath, vVal)
								}
								syncLocalVarAlias(sourceMap, params, rootVar)
								return prev, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if m, ok := preRecVal.(map[string]any); ok && m != nil {
						prev := m[keyStr]
						m[keyStr] = vVal
						return prev, nil
					}
				}
				return nil, nil
			}
			if mName == ".putIfAbsent(" {
				budget := getOrInitEvalBudget(params)
				putArgs := splitTopLevelCommaPainless(argExpr)
				if len(putArgs) == 2 {
					kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(putArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					vVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(putArgs[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					rawKeyStr := fmt.Sprintf("%v", kVal)
					rawEncKey := encodeBracketKey(rawKeyStr)
					keyStr := encodePainlessMapKeyRound57(kVal)
					encKey := encodeBracketKey(keyStr)
					if !strings.Contains(recExpr, "(") {
						if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
							return mutateCtxDirectMapKey(rawKeyStr, vVal, false, true, sourceMap, params)
						}
						if recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
							prev := resolveParamPath(sourceMap, []string{rawEncKey})
							if prev == nil {
								setValueAtPath(sourceMap, []string{rawEncKey}, vVal)
								syncSourceAliasToLocalVars(sourceMap, params, rawKeyStr)
							}
							return prev, nil
						}
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								targetPath := strings.Split(relPath, ".")
								if err := checkMutableAtPathPainless(budget, sourceMap, targetPath); err != nil {
									return nil, err
								}
								fullKeyPath := append(targetPath, encKey)
								var prev any
								if tm, ok := resolveParamPath(sourceMap, targetPath).(map[string]any); ok && tm != nil {
									var hasPrev bool
									prev, hasPrev = tm[keyStr]
									if !hasPrev || prev == nil {
										tm[keyStr] = vVal
										syncSourceAliasToLocalVars(sourceMap, params, relPath)
										syncSourceAliasToLocalVars(sourceMap, params, strings.Join(fullKeyPath, "."))
									}
								} else {
									prev = resolveParamPath(sourceMap, fullKeyPath)
									if prev == nil {
										setValueAtPath(sourceMap, fullKeyPath, vVal)
										syncSourceAliasToLocalVars(sourceMap, params, relPath)
										syncSourceAliasToLocalVars(sourceMap, params, strings.Join(fullKeyPath, "."))
									}
								}
								return prev, nil
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						rawPath := strings.Split(cleanRec, ".")
						targetPath := normalizeLocalLHSPath(rawPath, params)
						if len(targetPath) == 0 && len(rawPath) == 1 && decodeBracketSeg(rawPath[0]) == "params" {
							prev := params[rawKeyStr]
							if prev == nil {
								params[rawKeyStr] = vVal
								markExplicitParamsKey(params, rawKeyStr)
							}
							return prev, nil
						}
						if len(targetPath) > 0 {
							rootVar := decodeBracketSeg(targetPath[0])
							if _, exists := params[rootVar]; exists {
								if err := checkMutableAtPathPainless(budget, params, targetPath); err != nil {
									return nil, err
								}
								fullKeyPath := append(targetPath, encKey)
								var prev any
								if tm, ok := resolveParamPath(params, targetPath).(map[string]any); ok && tm != nil {
									var hasPrev bool
									prev, hasPrev = tm[keyStr]
									if !hasPrev || prev == nil {
										tm[keyStr] = vVal
										syncLocalVarAlias(sourceMap, params, rootVar)
									}
								} else {
									prev = resolveParamPath(params, fullKeyPath)
									if prev == nil {
										setValueAtPath(params, fullKeyPath, vVal)
										syncLocalVarAlias(sourceMap, params, rootVar)
									}
								}
								return prev, nil
							}
						}
					}
					if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
						return nil, err
					}
					if m, ok := preRecVal.(map[string]any); ok {
						prev, hasPrev := m[keyStr]
						if !hasPrev || prev == nil {
							m[keyStr] = vVal
						}
						return prev, nil
					}
				}
				return nil, nil
			}
			if mName == ".sort(" {
				if recExpr == "Collections" || recExpr == "Arrays" {
					continue
				}
				budget := getOrInitEvalBudget(params)
				if err := checkMutableContainerPainless(budget, preRecVal); err != nil {
					return nil, err
				}
				if arr, ok := preRecVal.([]any); ok {
					if err := sortPainlessSliceInPlace(arr, argExpr, sourceMap, params, depth+1); err != nil {
						return nil, err
					}
					for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
						if strings.HasPrefix(recExpr, pfx) {
							relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
							syncSourceAliasToLocalVars(sourceMap, params, relPath)
							break
						}
					}
					cleanRec := strings.TrimSuffix(recExpr, "?")
					arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
					if len(arrPath) > 0 {
						rootVar := decodeBracketSeg(arrPath[0])
						if _, exists := params[rootVar]; exists {
							syncLocalVarAlias(sourceMap, params, rootVar)
						}
					}
					return nil, nil
				}
				return nil, nil
			}
			recVal := preRecVal
			if mName == ".get(" && strings.TrimSpace(argExpr) == "" && isEmptyOptionalOrNilPainless(recVal) {
				return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
			}
			if res, handled, errR := evalRound54ParamMethodPreArgPainless(mName, recExpr, recVal, argExpr, sourceMap, params, depth+1); handled {
				return res, errR
			}
			if isEmptyOptionalOrNilPainless(recVal) && mName != ".orElse(" && mName != ".orElseGet(" && mName != ".orElseThrow(" && mName != ".ifPresent(" && mName != ".ifPresentOrElse(" && mName != ".or(" && mName != ".filter(" && mName != ".map(" && mName != ".flatMap(" {
				if mName == ".startsWith(" || mName == ".endsWith(" || mName == ".regionMatches(" || mName == ".containsAll(" || mName == ".removeAll(" || mName == ".retainAll(" || mName == ".contains(" || mName == ".containsKey(" || mName == ".containsValue(" || mName == ".matches(" || mName == ".find(" || mName == ".equals(" || mName == ".equalsIgnoreCase(" || mName == ".isAfter(" || mName == ".isBefore(" || mName == ".isEqual(" || mName == ".isSupported(" || mName == ".isValidYear(" || mName == ".contentEquals(" || mName == ".testBit(" || mName == ".isProbablePrime(" || mName == ".intersects(" {
					return false, nil
				}
				return nil, nil
			}
			switch mName {
			case ".sameFile(":
				return evalURLSameFileRound59(recVal, argExpr, sourceMap, params, depth+1)
			case ".subList(":
				args := splitTopLevelCommaPainless(argExpr)
				if tv, ok := recVal.([]any); ok {
					return evalListSubListRound58(tv, args, sourceMap, params, depth)
				}
				return newEmptyPainlessSlice(), nil
			case ".getOrDefault(":
				args := splitTopLevelCommaPainless(argExpr)
				if len(args) == 2 {
					kVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
					defVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
						if kVal != nil {
							if v, exists := lookupCtxMapKeyPainless(fmt.Sprintf("%v", kVal), sourceMap, params); exists && v != nil {
								return v, nil
							}
						}
						return defVal, nil
					}
					if tv, ok := recVal.(map[string]any); ok {
						kStr := encodePainlessMapKeyRound57(kVal)
						if !isInternalPainlessMapKey(tv, kStr) {
							if v, exists := tv[kStr]; exists && v != nil {
								return v, nil
							}
						}
						return defVal, nil
					}
				}
				return nil, nil
			case ".regionMatches(":
				args := splitTopLevelCommaPainless(argExpr)
				if s, ok := recVal.(string); ok && (len(args) == 4 || len(args) == 5) {
					ignoreCase := false
					offsetIdx := 0
					if len(args) == 5 {
						icVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if b, bOk := icVal.(bool); bOk {
							ignoreCase = b
						} else if icVal != nil {
							ignoreCase = strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", icVal)), "true")
						}
						offsetIdx = 1
					}
					toffVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[offsetIdx]), params, depth+1)
					otherVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[offsetIdx+1]), params, depth+1)
					ooffVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[offsetIdx+2]), params, depth+1)
					lenVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[offsetIdx+3]), params, depth+1)
					tf, tOk := toFloat64(toffVal)
					of, oOk := toFloat64(ooffVal)
					lf, lOk := toFloat64(lenVal)
					if !tOk || !oOk || !lOk || otherVal == nil {
						return false, nil
					}
					toff, ooff, rlen := int(tf), int(of), int(lf)
					sRunes := []rune(s)
					oRunes := []rune(fmt.Sprintf("%v", otherVal))
					if toff < 0 || ooff < 0 || rlen < 0 || toff+rlen > len(sRunes) || ooff+rlen > len(oRunes) {
						return false, nil
					}
					sub1 := string(sRunes[toff : toff+rlen])
					sub2 := string(oRunes[ooff : ooff+rlen])
					if ignoreCase {
						return strings.EqualFold(sub1, sub2), nil
					}
					return sub1 == sub2, nil
				}
				return false, nil
			case ".replace(":
				args := splitTopLevelCommaPainless(argExpr)
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					if len(args) == 3 {
						sVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						eVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						replVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
						sf, sOk := toFloat64(sVal)
						ef, eOk := toFloat64(eVal)
						if sOk && eOk {
							runes := []rune(sb.buf)
							start, end := int(sf), int(ef)
							if start < 0 {
								start = 0
							}
							if start > len(runes) {
								start = len(runes)
							}
							if end < start {
								end = start
							}
							if end > len(runes) {
								end = len(runes)
							}
							replStr := "null"
							if replVal != nil {
								replStr = fmt.Sprintf("%v", replVal)
							}
							next := string(runes[:start]) + replStr + string(runes[end:])
							if len(next) > MaxPainlessStringBytes {
								next = next[:MaxPainlessStringBytes]
							}
							sb.buf = next
						}
					}
					return sb, nil
				}
				if recMap, isMap := recVal.(map[string]any); isMap && recMap != nil {
					if err := checkMutableContainerPainless(getOrInitEvalBudget(params), recMap); err != nil {
						return nil, err
					}
					syncReplacedMap := func(keyStr string) {
						if ((recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil) ||
							recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
							syncSourceAliasToLocalVars(sourceMap, params, keyStr)
							return
						}
						for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
							if strings.HasPrefix(recExpr, pfx) {
								relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
								syncSourceAliasToLocalVars(sourceMap, params, relPath)
								if keyStr != "" {
									syncSourceAliasToLocalVars(sourceMap, params, relPath+"."+keyStr)
								}
								return
							}
						}
						cleanRec := strings.TrimSuffix(recExpr, "?")
						rawPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
						if len(rawPath) > 0 {
							syncLocalVarAlias(sourceMap, params, decodeBracketSeg(rawPath[0]))
						}
					}
					if len(args) == 2 {
						kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						newVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						keyStr := encodePainlessMapKeyRound57(kVal)
						if !isInternalPainlessMapKey(recMap, keyStr) {
							if cur, exists := recMap[keyStr]; exists {
								recMap[keyStr] = newVal
								syncReplacedMap(keyStr)
								return cur, nil
							}
						}
						return nil, nil
					}
					if len(args) == 3 {
						kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						oldVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						newVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
						if err != nil {
							return nil, err
						}
						keyStr := encodePainlessMapKeyRound57(kVal)
						if !isInternalPainlessMapKey(recMap, keyStr) {
							if cur, exists := recMap[keyStr]; exists && painlessJavaObjectEqualsWithBudget(cur, oldVal, sourceMap, params, depth+1) {
								recMap[keyStr] = newVal
								syncReplacedMap(keyStr)
								return true, nil
							}
						}
						return false, nil
					}
					return nil, nil
				}
				if len(args) == 2 {
					oldVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
					newVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if s, ok := recVal.(string); ok && oldVal != nil && newVal != nil {
						oldStr := fmt.Sprintf("%v", oldVal)
						newStr := fmt.Sprintf("%v", newVal)
						cnt := strings.Count(s, oldStr)
						if oldStr == "" {
							cnt = len([]rune(s)) + 1
						}
						outLen := int64(len(s)) + int64(cnt)*int64(len(newStr)-len(oldStr))
						if outLen > int64(MaxPainlessStringBytes) {
							return nil, fmt.Errorf("string replace output exceeds max length (%d bytes)", MaxPainlessStringBytes)
						}
						return strings.ReplaceAll(s, oldStr, newStr), nil
					}
				}
				return recVal, nil
			case ".replaceAll(", ".replaceFirst(":
				args := splitTopLevelCommaPainless(argExpr)
				if pm, isMatcher := recVal.(*painlessMatcher); isMatcher && pm != nil && len(args) == 1 {
					regStart := 0
					regEnd := len(pm.input)
					if pm.hasRegion {
						regStart = pm.regionStart
						regEnd = pm.regionEnd
					}
					pm.curPos = 0
					pm.lastMatch = nil
					pm.appendPos = 0
					normReplArg := normalizeMethodReferenceToLambdaPainless(args[0], 1)
					if arrowIdx := findNextUnquotedSubstr(normReplArg, "->", 0); arrowIdx > 0 {
						pNames := parsePainlessLambdaHeader(normReplArg[:arrowIdx])
						if len(pNames) > 0 && pm.re != nil {
							pName := pNames[0]
							body := normReplArg[arrowIdx+2:]
							var locs [][]int
							if mName == ".replaceFirst(" {
								if loc := pm.re.FindStringSubmatchIndex(pm.input[regStart:regEnd]); loc != nil {
									locs = [][]int{loc}
								}
							} else {
								locs = pm.re.FindAllStringSubmatchIndex(pm.input[regStart:regEnd], -1)
							}
							if len(locs) == 0 {
								return pm.input, nil
							}
							prev, hadPrev := params[pName]
							restoreParam := func() {
								if hadPrev {
									params[pName] = prev
								} else {
									delete(params, pName)
								}
							}
							budget := getOrInitEvalBudget(params)
							var out strings.Builder
							lastPos := 0
							for _, loc := range locs {
								if err := budget.step(); err != nil {
									restoreParam()
									return nil, err
								}
								shifted := make([]int, len(loc))
								for i, v := range loc {
									if v >= 0 {
										shifted[i] = v + regStart
									} else {
										shifted[i] = -1
									}
								}
								gap := pm.input[lastPos:shifted[0]]
								params[pName] = &painlessMatcher{
									re:          pm.re,
									pat:         pm.pat,
									input:       pm.input,
									curPos:      shifted[1],
									lastMatch:   shifted,
									hasRegion:   pm.hasRegion,
									regionStart: pm.regionStart,
									regionEnd:   pm.regionEnd,
								}
								mv, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
								if err != nil {
									restoreParam()
									return nil, err
								}
								if mv == nil {
									restoreParam()
									return nil, &painlessExceptionError{exType: "NullPointerException", message: "replacer returned null"}
								}
								replStr := fmt.Sprintf("%v", mv)
								expanded, expErr := expandJavaReplacementForMatchRound57(pm.re, pm.input, shifted, replStr)
								if expErr != nil {
									restoreParam()
									return nil, expErr
								}
								if int64(out.Len())+int64(len(gap))+int64(len(expanded))+int64(len(pm.input)-shifted[1]) > int64(MaxPainlessStringBytes) {
									restoreParam()
									return nil, fmt.Errorf("replaceAll output exceeds max length (%d bytes)", MaxPainlessStringBytes)
								}
								out.WriteString(gap)
								out.WriteString(expanded)
								lastPos = shifted[1]
							}
							out.WriteString(pm.input[lastPos:])
							restoreParam()
							return out.String(), nil
						}
						return pm.input, nil
					}
					replVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					if isEmptyOptionalOrNilPainless(replVal) {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "replacement"}
					}
					if pm.re != nil {
						subReplaced, repErr := applyJavaMatcherReplacement(pm.re, pm.input[regStart:regEnd], fmt.Sprintf("%v", replVal), mName == ".replaceFirst(")
						if repErr != nil {
							return nil, repErr
						}
						return pm.input[:regStart] + subReplaced + pm.input[regEnd:], nil
					}
					return pm.input, nil
				}
				if len(args) == 2 {
					rawPatExpr := strings.TrimSpace(args[0])
					patVal, err := evalRHSExprDepth(sourceMap, rawPatExpr, params, depth+1)
					if err != nil {
						return nil, err
					}
					replVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					if s, ok := recVal.(string); ok {
						if isEmptyOptionalOrNilPainless(patVal) || isEmptyOptionalOrNilPainless(replVal) {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "null argument"}
						}
						patStr := fmt.Sprintf("%v", patVal)
						if !isQuotedStringExprPainless(rawPatExpr) && isRawRegexLiteralPainless(patStr) && len(patStr) >= 2 && patStr[0] == '/' && patStr[len(patStr)-1] == '/' {
							patStr = strings.ReplaceAll(patStr[1:len(patStr)-1], `\/`, `/`)
						}
						re, compErr := compileJavaSplitOrReplaceRegexRound57(patStr)
						if compErr != nil {
							return nil, compErr
						}
						return applyJavaMatcherReplacement(re, s, fmt.Sprintf("%v", replVal), mName == ".replaceFirst(")
					}
				}
				return recVal, nil
			case ".substring(", ".subSequence(":
				args := splitTopLevelCommaPainless(argExpr)
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					recVal = sb.buf
				}
				if s, ok := recVal.(string); ok {
					return evalStringSubstringRound58(s, args, sourceMap, params, depth)
				}
				return recVal, nil
			case ".setCharAt(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 2 {
						idxVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						chVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if f, ok := toFloat64(idxVal); ok {
							idx := int(f)
							runes := []rune(sb.buf)
							if idx >= 0 && idx < len(runes) {
								var chRune rune
								if cf, cOk := toFloat64(chVal); cOk && cf >= 0 && cf <= 0x10FFFF {
									chRune = rune(int32(cf)) // #nosec G115 -- bounds-checked Unicode code point
								} else if chVal != nil {
									cr := []rune(fmt.Sprintf("%v", chVal))
									if len(cr) > 0 {
										chRune = cr[0]
									}
								}
								runes[idx] = chRune
								sb.buf = string(runes)
							}
						}
					}
					return sb, nil
				}
				return recVal, nil
			case ".ensureCapacity(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					return sb, nil
				}
				return recVal, nil
			case ".appendReplacement(":
				if pm, isMatcher := recVal.(*painlessMatcher); isMatcher && pm != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 2 {
						sbVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						replVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						if isEmptyOptionalOrNilPainless(sbVal) || isEmptyOptionalOrNilPainless(replVal) {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "null argument"}
						}
						if sb, isSB := sbVal.(*painlessStringBuilder); isSB && sb != nil {
							replStr := fmt.Sprintf("%v", replVal)
							expanded := replStr
							if pm.re != nil {
								var expErr error
								expanded, expErr = expandJavaReplacementForMatchRound57(pm.re, pm.input, pm.lastMatch, replStr)
								if expErr != nil {
									return nil, expErr
								}
							}
							startPos := pm.appendPos
							if pm.hasRegion && startPos < pm.regionStart {
								startPos = pm.regionStart
							}
							if startPos <= pm.lastMatch[0] {
								sb.buf += pm.input[startPos:pm.lastMatch[0]]
							}
							sb.buf += expanded
							if len(sb.buf) > MaxPainlessStringBytes {
								sb.buf = sb.buf[:MaxPainlessStringBytes]
							}
							pm.appendPos = pm.lastMatch[1]
						}
					}
					return pm, nil
				}
				return recVal, nil
			case ".appendTail(":
				if pm, isMatcher := recVal.(*painlessMatcher); isMatcher && pm != nil {
					sbVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if sb, isSB := sbVal.(*painlessStringBuilder); isSB && sb != nil {
						startPos := pm.appendPos
						if pm.hasRegion && startPos < pm.regionStart {
							startPos = pm.regionStart
						}
						if startPos >= 0 && startPos <= len(pm.input) {
							sb.buf += pm.input[startPos:]
						}
						if len(sb.buf) > MaxPainlessStringBytes {
							sb.buf = sb.buf[:MaxPainlessStringBytes]
						}
						return sb, nil
					}
					return sbVal, nil
				}
				return recVal, nil
			case ".region(":
				if pm, isMatcher := recVal.(*painlessMatcher); isMatcher && pm != nil {
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 2 {
						sVal, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err0 != nil {
							return nil, err0
						}
						eVal, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err1 != nil {
							return nil, err1
						}
						sf, sOk := toFloat64(sVal)
						ef, eOk := toFloat64(eVal)
						if sOk && eOk {
							runes := []rune(pm.input)
							st, en := int(sf), int(ef)
							if st < 0 || en < 0 || st > len(runes) || en > len(runes) || st > en {
								return nil, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: "Illegal region bounds"}
							}
							sByte := len(string(runes[:st]))
							eByte := len(string(runes[:en]))
							pm.hasRegion = true
							pm.regionStart = sByte
							pm.regionEnd = eByte
							pm.curPos = sByte
							pm.lastMatch = nil
							pm.appendPos = 0
						}
					}
					return pm, nil
				}
				return recVal, nil
			case ".atDay(":
				if yr, ok := recVal.(painlessYear); ok {
					dVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if df, dOk := toFloat64(dVal); dOk {
						dayOfYear := int(df)
						if err := validateJavaYearDayRound58(yr.year, dayOfYear); err != nil {
							return nil, err
						}
						return yr.atDay(dayOfYear), nil
					}
					return nil, nil
				}
				if tm, ok := parsePainlessDateTime(recVal); ok {
					dVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if df, dOk := toFloat64(dVal); dOk {
						day := int(df)
						if err := validateJavaDateRound58(int64(tm.Year()), int(tm.Month()), day); err != nil {
							return nil, err
						}
						return fmt.Sprintf("%04d-%02d-%02d", tm.Year(), int(tm.Month()), day), nil
					}
				}
				return nil, nil
			case ".atMonth(":
				if yr, ok := recVal.(painlessYear); ok {
					mVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if mVal == nil {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "month"}
					}
					if m, mOk := parseMonthNumberPainless(mVal); mOk {
						if err := validateJavaMonthRound58(m); err != nil {
							return nil, err
						}
						return yr.atMonth(m), nil
					}
					if mf, mfOk := toFloat64(mVal); mfOk {
						if err := validateJavaMonthRound58(int(mf)); err != nil {
							return nil, err
						}
					}
				}
				return nil, nil
			case ".atMonthDay(":
				if yr, ok := recVal.(painlessYear); ok {
					mdVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if mdVal == nil {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "monthDay"}
					}
					if md, mdOk := mdVal.(painlessMonthDay); mdOk {
						return yr.atMonthDay(md), nil
					}
				}
				return nil, nil
			case ".atYear(":
				if md, ok := recVal.(painlessMonthDay); ok {
					yVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if yf, yOk := toFloat64(yVal); yOk {
						if err := validateJavaYearRound58(int64(yf)); err != nil {
							return nil, err
						}
						return md.atYear(int(yf)), nil
					}
				}
				return nil, nil
			case ".isValidYear(":
				if md, ok := recVal.(painlessMonthDay); ok {
					yVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return false, err
					}
					if yf, yOk := toFloat64(yVal); yOk {
						return md.isValidYear(int(yf)), nil
					}
				}
				return false, nil
			case ".getLong(":
				cfVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if err != nil {
					return nil, err
				}
				if cf, ok := parseChronoFieldArgPainless(cfVal); ok {
					return evalGetChronoFieldPainless(recVal, cf)
				}
				return nil, nil
			case ".range(":
				cfVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if err != nil {
					return nil, err
				}
				if cf, ok := parseChronoFieldArgPainless(cfVal); ok {
					return evalTemporalRangePainless(recVal, cf)
				}
				return nil, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: fmt.Sprintf("Unsupported field: %v", cfVal)}
			case ".isSupported(":
				cfVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if err != nil {
					return false, err
				}
				if cf, ok := parseChronoFieldArgPainless(cfVal); ok {
					if isInstantReceiverExprPainless(recExpr, params) {
						return isInstantSupportedChronoFieldPainless(cf), nil
					}
					return evalIsSupportedChronoFieldPainless(recVal, cf), nil
				}
				if unit, ok := parseChronoUnitArgPainless(cfVal, argExpr); ok {
					if isInstantReceiverExprPainless(recExpr, params) {
						return evalIsSupportedChronoUnitPainless(recVal, "Instant.x", unit), nil
					}
					return evalIsSupportedChronoUnitPainless(recVal, recExpr, unit), nil
				}
				return false, nil
			case ".with(":
				wArgs := splitTopLevelCommaPainless(argExpr)
				if len(wArgs) == 2 {
					cfVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(wArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					newVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(wArgs[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					if cfVal == nil {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "field"}
					}
					if cf, ok := parseChronoFieldArgPainless(cfVal); ok {
						if isInstantReceiverExprPainless(recExpr, params) && !isInstantSupportedChronoFieldPainless(cf) {
							return nil, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: "Unsupported field: " + strings.ToUpper(string(cf))}
						}
						if iv, iOk := toInt64Painless(newVal); iOk {
							return evalWithChronoFieldPainless(recVal, cf, iv)
						}
						if nf, nOk := toFloat64(newVal); nOk {
							return evalWithChronoFieldPainless(recVal, cf, int64(nf))
						}
					}
				} else if len(wArgs) == 1 {
					adjVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(wArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					return evalWithTemporalAdjusterPainless(recVal, adjVal)
				}
				return recVal, nil
			case ".until(":
				uArgs := splitTopLevelCommaPainless(argExpr)
				if len(uArgs) == 1 {
					endVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(uArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					return evalLocalDateUntilPeriodPainless(recVal, endVal), nil
				} else if len(uArgs) >= 2 {
					endVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(uArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					unitVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(uArgs[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					return evalTemporalBetweenUnitPainless(unitVal, recVal, endVal)
				}
				return int64(0), nil
			case ".datesUntil(":
				dArgs := splitTopLevelCommaPainless(argExpr)
				if len(dArgs) >= 1 {
					endVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(dArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					var stepVal any
					if len(dArgs) >= 2 {
						stepVal, err = evalRHSExprDepth(sourceMap, strings.TrimSpace(dArgs[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
					}
					return evalLocalDateDatesUntilPainless(recVal, endVal, stepVal)
				}
				return []any{}, nil
			case ".between(":
				bArgs := splitTopLevelCommaPainless(argExpr)
				if len(bArgs) >= 2 {
					v1, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(bArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					v2, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(bArgs[1]), params, depth+1)
					if err != nil {
						return nil, err
					}
					return evalTemporalBetweenUnitPainless(recVal, v1, v2)
				}
				return int64(0), nil
			case ".atOffset(":
				offVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if err != nil {
					return nil, err
				}
				offSec, okO := parseZoneOffsetSecondsPainless(offVal)
				if !okO {
					return nil, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid ZoneOffset: %v", offVal)}
				}
				if s, isStr := recVal.(string); isStr {
					if !strings.Contains(s, "-") {
						if h, m, sec, n, okT := parseLocalTimeComponentsPainless(s); okT {
							return newPainlessOffsetTime(h, m, sec, n, offSec)
						}
					}
					if tm, okD := parsePainlessDateTime(s); okD {
						loc := time.FixedZone("UTC", offSec)
						zTm := time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond(), loc)
						return zTm.Format(time.RFC3339Nano), nil
					}
				}
				return nil, nil
			case ".atDate(":
				if tm, ok := parsePainlessDateTime(recVal); ok {
					dVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if dt, okD := parsePainlessDateTime(dVal); okD {
						tStr := formatLocalTimePainless(tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond())
						return fmt.Sprintf("%04d-%02d-%02dT%s", dt.Year(), int(dt.Month()), dt.Day(), tStr), nil
					}
				}
				return nil, nil
			case ".atTime(":
				if dt, ok := parsePainlessDateTime(recVal); ok {
					tArgs := splitTopLevelCommaPainless(argExpr)
					if len(tArgs) == 1 {
						tVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(tArgs[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						if tm, okT := parsePainlessDateTime(tVal); okT {
							tStr := formatLocalTimePainless(tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond())
							return fmt.Sprintf("%04d-%02d-%02dT%s", dt.Year(), int(dt.Month()), dt.Day(), tStr), nil
						}
					} else if len(tArgs) >= 2 {
						hVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(tArgs[0]), params, depth+1)
						mVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(tArgs[1]), params, depth+1)
						hf, _ := toFloat64(hVal)
						mf, _ := toFloat64(mVal)
						sec, nano := 0, 0
						if len(tArgs) >= 3 {
							sVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(tArgs[2]), params, depth+1)
							sf, _ := toFloat64(sVal)
							sec = int(sf)
						}
						if len(tArgs) >= 4 {
							nVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(tArgs[3]), params, depth+1)
							nf, _ := toFloat64(nVal)
							nano = int(nf)
						}
						tStr := formatLocalTimePainless(int(hf), int(mf), sec, nano)
						return fmt.Sprintf("%04d-%02d-%02dT%s", dt.Year(), int(dt.Month()), dt.Day(), tStr), nil
					}
				}
				return nil, nil
			case ".atStartOfDay(":
				if dt, ok := parsePainlessDateTime(recVal); ok {
					if strings.TrimSpace(argExpr) == "" {
						return fmt.Sprintf("%04d-%02d-%02dT00:00", dt.Year(), int(dt.Month()), dt.Day()), nil
					}
					zVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					loc := parseZoneLocationPainless(zVal)
					return time.Date(dt.Year(), dt.Month(), dt.Day(), 0, 0, 0, 0, loc).Format(time.RFC3339Nano), nil
				}
				return nil, nil
			case ".subtract(", ".multiply(", ".divide(", ".remainder(", ".pow(", ".setScale(", ".min(", ".max(",
				".movePointLeft(", ".movePointRight(", ".scaleByPowerOfTen(", ".divideToIntegralValue(", ".divideAndRemainder(", ".round(", ".abs(", ".negate(",
				".mod(", ".modPow(", ".modInverse(", ".gcd(", ".and(", ".xor(", ".andNot(", ".shiftLeft(", ".shiftRight(",
				".testBit(", ".setBit(", ".clearBit(", ".flipBit(", ".isProbablePrime(", ".toString(",
				".clear(", ".flip(", ".nextSetBit(", ".nextClearBit(", ".previousSetBit(", ".previousClearBit(", ".intersects(",
				".setEmptyValue(",
				".thenComparing(", ".thenComparingInt(", ".thenComparingLong(", ".thenComparingDouble(", ".compare(":
				return evalNumericBitSetJoinerComparatorMethodPainless(mName, recVal, argExpr, sourceMap, params, depth+1)
			case ".or(":
				if bs, isBS := recVal.(*painlessBitSet); isBS && bs != nil {
					otherVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					if otherBS, okO := otherVal.(*painlessBitSet); okO {
						if err := bs.or(otherBS); err != nil {
							return nil, err
						}
					}
					return nil, nil
				}
				if bi, isBI := recVal.(*painlessBigInteger); isBI && bi != nil {
					otherVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if err != nil {
						return nil, err
					}
					bi2, biErr := parsePainlessBigIntegerChecked(otherVal)
					if biErr != nil {
						return nil, biErr
					}
					if bi2 != nil {
						orRes := new(big.Int).Or(bi.val, bi2.val)
						if err := checkBigIntBitsPainless(orRes); err != nil {
							return nil, err
						}
						return newPainlessBigInteger(orRes), nil
					}
					return bi, nil
				}
				return recVal, nil
			case ".withPrefix(", ".withSuffix(", ".withDelimiter(", ".formatHex(", ".parseHex(", ".toHexDigits(", ".fromHexDigits(", ".fromHexDigitsToLong(", ".isHexDigit(", ".fromHexDigit(":
				return evalHexFormatMethodPainless(mName, recVal, argExpr, sourceMap, params, depth+1)
			case ".contentEquals(":
				cv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
				if err != nil {
					return false, err
				}
				if cv == nil {
					return false, nil
				}
				if sb, ok := cv.(*painlessStringBuilder); ok {
					if sb == nil {
						return false, nil
					}
					return fmt.Sprintf("%v", recVal) == sb.buf, nil
				}
				return fmt.Sprintf("%v", recVal) == fmt.Sprintf("%v", cv), nil
			case ".formatted(":
				fmtStr := fmt.Sprintf("%v", recVal)
				if strings.TrimSpace(argExpr) == "" {
					return fmtStr, nil
				}
				fArgs := splitTopLevelCommaPainless(argExpr)
				fmtArgs := make([]any, 0, len(fArgs))
				for _, a := range fArgs {
					av, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
					if err != nil {
						return "", err
					}
					if jn, isJN := av.(json.Number); isJN {
						if iv, err := jn.Int64(); err == nil {
							av = iv
						} else if fv, err := jn.Float64(); err == nil {
							av = fv
						}
					}
					fmtArgs = append(fmtArgs, av)
				}
				return safePainlessSprintfR77(fmtStr, fmtArgs)
			case ".floorKey(", ".ceilingKey(", ".lowerKey(", ".higherKey(", ".floorEntry(", ".ceilingEntry(", ".lowerEntry(", ".higherEntry(", ".headMap(", ".tailMap(", ".subMap(",
				".floor(", ".ceiling(", ".lower(", ".higher(", ".headSet(", ".tailSet(", ".subSet(",
				".offerFirst(", ".offerLast(", ".offer(", ".addFirst(", ".addLast(", ".push(", ".removeFirstOccurrence(", ".removeLastOccurrence(":
				return evalNavigableOrDequeMethodPainless(mName, recExpr, recVal, argExpr, sourceMap, params, depth+1)
			case ".append(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 1 {
						v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						addStr := "null"
						if v0 != nil {
							addStr = fmt.Sprintf("%v", v0)
						}
						if len(args) >= 3 {
							sVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
							eVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
							sf, sOk := toFloat64(sVal)
							ef, eOk := toFloat64(eVal)
							if sOk && eOk {
								r := []rune(addStr)
								st, en := int(sf), int(ef)
								if st < 0 {
									st = 0
								}
								if st > len(r) {
									st = len(r)
								}
								if en < st {
									en = st
								}
								if en > len(r) {
									en = len(r)
								}
								addStr = string(r[st:en])
							}
						}
						next := sb.buf + addStr
						if len(next) > MaxPainlessStringBytes {
							next = next[:MaxPainlessStringBytes]
						}
						sb.buf = next
					}
					return sb, nil
				}
				return recVal, nil
			case ".insert(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 2 {
						offVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						if err != nil {
							return nil, err
						}
						insVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						if of, ok := toFloat64(offVal); ok {
							runes := []rune(sb.buf)
							idx := int(of)
							if idx < 0 {
								idx = 0
							}
							if idx > len(runes) {
								idx = len(runes)
							}
							insStr := "null"
							if insVal != nil {
								insStr = fmt.Sprintf("%v", insVal)
							}
							next := string(runes[:idx]) + insStr + string(runes[idx:])
							if len(next) > MaxPainlessStringBytes {
								next = next[:MaxPainlessStringBytes]
							}
							sb.buf = next
						}
					}
					return sb, nil
				}
				return recVal, nil
			case ".delete(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					args := splitTopLevelCommaPainless(argExpr)
					if len(args) >= 2 {
						sVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						eVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						sf, sOk := toFloat64(sVal)
						ef, eOk := toFloat64(eVal)
						if sOk && eOk {
							runes := []rune(sb.buf)
							start, end := int(sf), int(ef)
							if start < 0 {
								start = 0
							}
							if start > len(runes) {
								start = len(runes)
							}
							if end < start {
								end = start
							}
							if end > len(runes) {
								end = len(runes)
							}
							sb.buf = string(runes[:start]) + string(runes[end:])
						}
					}
					return sb, nil
				}
				return recVal, nil
			case ".deleteCharAt(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					idxVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if f, ok := toFloat64(idxVal); ok {
						runes := []rune(sb.buf)
						idx := int(f)
						if idx >= 0 && idx < len(runes) {
							sb.buf = string(runes[:idx]) + string(runes[idx+1:])
						}
					}
					return sb, nil
				}
				return recVal, nil
			case ".setLength(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					lenVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(argExpr), params, depth+1)
					if f, ok := toFloat64(lenVal); ok {
						newLen := int(f)
						if newLen < 0 {
							newLen = 0
						}
						if newLen > MaxPainlessStringBytes {
							newLen = MaxPainlessStringBytes
						}
						runes := []rune(sb.buf)
						if newLen <= len(runes) {
							sb.buf = string(runes[:newLen])
						} else {
							sb.buf = sb.buf + strings.Repeat("\x00", newLen-len(runes))
						}
					}
					return sb, nil
				}
				return recVal, nil
			}
			argVal, argErr := evalRHSExprDepth(sourceMap, argExpr, params, depth+1)
			if argErr != nil {
				return nil, argErr
			}
			switch mName {
			case ".matcher(":
				inStr := ""
				if argVal != nil {
					inStr = fmt.Sprintf("%v", argVal)
				}
				if pp, ok := recVal.(*painlessPattern); ok && pp != nil {
					return &painlessMatcher{re: pp.re, pat: pp, input: inStr}, nil
				}
				patStr := fmt.Sprintf("%v", recVal)
				if !isQuotedStringExprPainless(recExpr) && isRawRegexLiteralPainless(patStr) && len(patStr) >= 2 && patStr[0] == '/' && patStr[len(patStr)-1] == '/' {
					patStr = strings.ReplaceAll(patStr[1:len(patStr)-1], `\/`, `/`)
				}
				re, _ := compilePainlessRegexp(patStr)
				return &painlessMatcher{re: re, pat: &painlessPattern{re: re, raw: patStr}, input: inStr}, nil
			case ".find(":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil && argVal != nil {
					if f, fOk := toFloat64(argVal); fOk {
						runeStart := int(f)
						runes := []rune(pm.input)
						if runeStart < 0 || runeStart > len(runes) {
							return false, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: "Illegal start index"}
						}
						pm.hasRegion = false
						pm.regionStart = 0
						pm.regionEnd = len(pm.input)
						pm.appendPos = 0
						if pm.re == nil {
							pm.lastMatch = nil
							return false, nil
						}
						bytePos := len(string(runes[:runeStart]))
						pm.curPos = bytePos
						shifted := findSubmatchIndexFromPosPainless(pm.re, pm.input, pm.curPos)
						if shifted == nil {
							pm.lastMatch = nil
							pm.curPos = len(pm.input) + 1
							return false, nil
						}
						pm.lastMatch = shifted
						if shifted[0] == shifted[1] {
							if shifted[1] < len(pm.input) {
								_, w := utf8.DecodeRuneInString(pm.input[shifted[1]:])
								if w <= 0 {
									w = 1
								}
								pm.curPos = shifted[1] + w
							} else {
								pm.curPos = len(pm.input) + 1
							}
						} else {
							pm.curPos = shifted[1]
						}
						return true, nil
					}
				}
				return false, nil
			case ".reset(":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil {
					if argVal != nil {
						pm.input = fmt.Sprintf("%v", argVal)
					} else {
						pm.input = ""
					}
					pm.curPos = 0
					pm.lastMatch = nil
					pm.appendPos = 0
					pm.hasRegion = false
					pm.regionStart = 0
					pm.regionEnd = len(pm.input)
					return pm, nil
				}
				return recVal, nil
			case ".getBytes(":
				csName := ""
				if argVal != nil {
					csName = fmt.Sprintf("%v", argVal)
				}
				return encodeStringBytesToPainlessByteSliceR77(fmt.Sprintf("%v", recVal), csName, params)
			case ".encodeToString(", ".encode(":
				if s, ok := recVal.(string); ok && strings.HasPrefix(s, "__base64_encoder:") {
					rawBytes := toBytesPainless(argVal)
					switch s {
					case "__base64_encoder:url":
						return base64.URLEncoding.EncodeToString(rawBytes), nil
					case "__base64_encoder:url:nopad":
						return base64.RawURLEncoding.EncodeToString(rawBytes), nil
					case "__base64_encoder:std:nopad":
						return base64.RawStdEncoding.EncodeToString(rawBytes), nil
					default:
						return base64.StdEncoding.EncodeToString(rawBytes), nil
					}
				}
				return "", nil
			case ".decode(":
				if s, ok := recVal.(string); ok && strings.HasPrefix(s, "__base64_decoder:") {
					var inStr string
					if _, isArr := argVal.([]any); isArr {
						inStr = strings.TrimSpace(string(toBytesPainless(argVal)))
					} else {
						inStr = strings.TrimSpace(fmt.Sprintf("%v", argVal))
					}
					if strings.HasPrefix(s, "__base64_decoder:mime") {
						inStr = strings.NewReplacer("\r", "", "\n", "").Replace(inStr)
					}
					if s == "__base64_decoder:url" {
						if dec, err := base64.URLEncoding.DecodeString(inStr); err == nil {
							return string(dec), nil
						}
						if dec, err := base64.RawURLEncoding.DecodeString(inStr); err == nil {
							return string(dec), nil
						}
						return "", &painlessExceptionError{exType: "IllegalArgumentException", message: "Illegal base64 character"}
					}
					if dec, err := base64.StdEncoding.DecodeString(inStr); err == nil {
						return string(dec), nil
					}
					if dec, err := base64.RawStdEncoding.DecodeString(inStr); err == nil {
						return string(dec), nil
					}
					return "", &painlessExceptionError{exType: "IllegalArgumentException", message: "Illegal base64 character"}
				}
				return "", nil
			case ".format(":
				if ot, isOT := recVal.(*painlessOffsetTime); isOT && ot != nil {
					if argVal == nil {
						return "", &painlessExceptionError{exType: "NullPointerException", message: "formatter"}
					}
					fStr := strings.TrimSpace(fmt.Sprintf("%v", argVal))
					if fStr == "ISO_OFFSET_TIME" || fStr == "DateTimeFormatter.ISO_OFFSET_TIME" || fStr == "ISO_TIME" || fStr == "DateTimeFormatter.ISO_TIME" {
						return ot.String(), nil
					}
					layout, loc := splitFormatterAndZonePainless(argVal)
					tm := time.Date(1970, 1, 1, ot.hour, ot.minute, ot.second, ot.nano, time.FixedZone("UTC", ot.offsetSeconds))
					if loc != nil {
						tm = tm.In(loc)
					}
					return tm.Format(layout), nil
				}
				if ot, isOT := argVal.(*painlessOffsetTime); isOT && ot != nil {
					fStr := strings.TrimSpace(fmt.Sprintf("%v", recVal))
					if fStr == "ISO_OFFSET_TIME" || fStr == "DateTimeFormatter.ISO_OFFSET_TIME" || fStr == "ISO_TIME" || fStr == "DateTimeFormatter.ISO_TIME" {
						return ot.String(), nil
					}
					layout, loc := splitFormatterAndZonePainless(recVal)
					tm := time.Date(1970, 1, 1, ot.hour, ot.minute, ot.second, ot.nano, time.FixedZone("UTC", ot.offsetSeconds))
					if loc != nil {
						tm = tm.In(loc)
					}
					return tm.Format(layout), nil
				}
				if isGoDateTimeLayoutPainless(recVal, recExpr) {
					if tm, ok := parsePainlessDateTime(argVal); ok {
						layout, loc := splitFormatterAndZonePainless(recVal)
						if loc != nil {
							tm = tm.In(loc)
						}
						return tm.Format(layout), nil
					}
				}
				if tm, ok := parsePainlessDateTime(recVal); ok {
					layout, loc := splitFormatterAndZonePainless(argVal)
					if loc != nil {
						tm = tm.In(loc)
					}
					return tm.Format(layout), nil
				}
				if tm, ok := parsePainlessDateTime(argVal); ok {
					layout, loc := splitFormatterAndZonePainless(recVal)
					if loc != nil {
						tm = tm.In(loc)
					}
					return tm.Format(layout), nil
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".withZone(":
				return attachZoneToFormatterPainless(recVal, argVal), nil
			case ".withLocale(":
				return recVal, nil
			case ".withZoneSameInstant(", ".withZoneSameLocal(":
				if tm, ok := parsePainlessDateTime(recVal); ok {
					loc := parseZoneLocationPainless(argVal)
					if mName == ".withZoneSameInstant(" {
						tm = tm.In(loc)
					} else {
						tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond(), loc)
					}
					return tm.Format(time.RFC3339Nano), nil
				}
				return recVal, nil
			case ".group(":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil && argVal != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					if gName, isStr := argVal.(string); isStr {
						idx := -1
						if pm.re != nil {
							idx = pm.re.SubexpIndex(gName)
						}
						if idx < 0 {
							return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "No group with name <" + gName + ">"}
						}
						if 2*idx+1 < len(pm.lastMatch) {
							sIdx, eIdx := pm.lastMatch[2*idx], pm.lastMatch[2*idx+1]
							if sIdx >= 0 && eIdx >= 0 {
								return pm.input[sIdx:eIdx], nil
							}
						}
						return nil, nil
					}
					if f, fOk := toFloat64(argVal); fOk {
						idx := int(f)
						if idx < 0 || (pm.re != nil && idx > pm.re.NumSubexp()) {
							return nil, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("No group %d", idx)}
						}
						if 2*idx+1 < len(pm.lastMatch) {
							sIdx, eIdx := pm.lastMatch[2*idx], pm.lastMatch[2*idx+1]
							if sIdx >= 0 && eIdx >= 0 {
								return pm.input[sIdx:eIdx], nil
							}
						}
						return nil, nil
					}
				}
				return nil, nil
			case ".start(", ".end(":
				if pm, ok := recVal.(*painlessMatcher); ok && pm != nil && argVal != nil {
					if len(pm.lastMatch) < 2 || pm.lastMatch[0] < 0 {
						return nil, &painlessExceptionError{exType: "IllegalStateException", message: "No match found"}
					}
					idx := -1
					if gName, isStr := argVal.(string); isStr {
						if pm.re != nil {
							idx = pm.re.SubexpIndex(gName)
						}
						if idx < 0 {
							return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "No group with name <" + gName + ">"}
						}
					} else if f, fOk := toFloat64(argVal); fOk {
						idx = int(f)
						if idx < 0 || (pm.re != nil && idx > pm.re.NumSubexp()) {
							return nil, &painlessExceptionError{exType: "IndexOutOfBoundsException", message: fmt.Sprintf("No group %d", idx)}
						}
					}
					if idx >= 0 && 2*idx+1 < len(pm.lastMatch) {
						pos := pm.lastMatch[2*idx]
						if mName == ".end(" {
							pos = pm.lastMatch[2*idx+1]
						}
						if pos >= 0 {
							return int64(utf8.RuneCountInString(pm.input[:pos])), nil
						}
					}
				}
				return int64(-1), nil
			case ".startsWith(":
				if s, ok := recVal.(string); ok {
					swArgs := splitTopLevelCommaPainless(argExpr)
					if len(swArgs) >= 2 {
						pVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(swArgs[0]), params, depth+1)
						if err != nil || pVal == nil {
							return false, err
						}
						offVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(swArgs[1]), params, depth+1)
						if err != nil {
							return false, err
						}
						toff, okOff := toInt64Painless(offVal)
						if !okOff {
							return false, nil
						}
						runes := []rune(s)
						if toff < 0 || int(toff) > len(runes) {
							return false, nil
						}
						return strings.HasPrefix(string(runes[int(toff):]), fmt.Sprintf("%v", pVal)), nil
					}
					if argVal != nil {
						return strings.HasPrefix(s, fmt.Sprintf("%v", argVal)), nil
					}
				}
				return false, nil
			case ".setValue(":
				if m, ok := recVal.(map[string]any); ok {
					oldVal := m["value"]
					m["value"] = argVal
					if pm, ok := m["__parent_map"].(map[string]any); ok {
						pm[encodePainlessMapKeyRound57(m["key"])] = argVal
					}
					return oldVal, nil
				}
				return nil, nil
			case ".endsWith(":
				if s, ok := recVal.(string); ok && argVal != nil {
					return strings.HasSuffix(s, fmt.Sprintf("%v", argVal)), nil
				}
				return false, nil
			case ".matches(":
				return evalRegexMatchPainlessErr(recVal, argVal, isRawRegexLiteralPainless(argExpr), true)
			case ".charAt(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					recVal = sb.buf
				}
				if s, ok := recVal.(string); ok {
					return evalStringCharAtOrCodePointRound58(s, argVal, false)
				}
				return nil, nil
			case ".codePointAt(":
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					recVal = sb.buf
				}
				if s, ok := recVal.(string); ok {
					return evalStringCharAtOrCodePointRound58(s, argVal, true)
				}
				return int64(-1), nil
			case ".repeat(":
				if s, ok := recVal.(string); ok {
					return evalStringRepeatRound58(s, argVal)
				}
				return "", nil
			case ".containsAll(":
				if tv, ok := recVal.([]any); ok {
					needles, err := requireNonNullCollectionArgRound59(argVal, "containsAll")
					if err != nil {
						return false, err
					}
					for _, needle := range needles {
						found := false
						for _, item := range tv {
							if painlessJavaObjectEqualsWithBudget(item, needle, sourceMap, params, depth+1) {
								found = true
								break
							}
						}
						if !found {
							return false, nil
						}
					}
					return true, nil
				}
				return false, nil
			case ".join(":
				if tv, ok := recVal.([]any); ok {
					sep := ""
					if argVal != nil {
						sep = fmt.Sprintf("%v", argVal)
					}
					parts := make([]string, len(tv))
					totalLen := int64(0)
					for i, item := range tv {
						parts[i] = fmt.Sprintf("%v", item)
						totalLen += int64(len(parts[i]))
						if i > 0 {
							totalLen += int64(len(sep))
						}
						if totalLen > int64(MaxPainlessStringBytes) {
							return nil, fmt.Errorf("string join output exceeds max length (%d bytes)", MaxPainlessStringBytes)
						}
					}
					return strings.Join(parts, sep), nil
				}
				return fmt.Sprintf("%v", recVal), nil
			case ".contains(":
				switch tv := recVal.(type) {
				case []any:
					for _, item := range tv {
						if painlessJavaObjectEqualsWithBudget(item, argVal, sourceMap, params, depth+1) {
							return true, nil
						}
					}
				case string:
					if argVal != nil {
						return strings.Contains(tv, fmt.Sprintf("%v", argVal)), nil
					}
				}
				return false, nil
			case ".containsKey(":
				if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil && argVal != nil {
					_, exists := lookupCtxMapKeyPainless(fmt.Sprintf("%v", argVal), sourceMap, params)
					return exists, nil
				}
				if m, ok := recVal.(map[string]any); ok {
					k := encodePainlessMapKeyRound57(argVal)
					if isInternalPainlessMapKey(m, k) {
						return false, nil
					}
					_, exists := m[k]
					return exists, nil
				}
				return false, nil
			case ".containsValue(":
				if m, ok := recVal.(map[string]any); ok {
					for k, v := range m {
						if isInternalPainlessMapKey(m, k) {
							continue
						}
						if painlessJavaObjectEqualsWithBudget(v, argVal, sourceMap, params, depth+1) {
							return true, nil
						}
					}
				}
				return false, nil
			case ".get(":
				if strings.TrimSpace(argExpr) == "" {
					return recVal, nil
				}
				if isoStr, isIso := argVal.(string); isIso && strings.HasPrefix(isoStr, "IsoFields.") {
					if zdt, isZ := recVal.(*ZonedDateTimeVal); isZ && zdt != nil {
						if iv, ok := evalChronoOrIsoFieldOnTimeRound61(zdt.Time, isoStr); ok {
							return iv, nil
						}
					} else if tm, ok := parsePainlessDateTime(recVal); ok {
						if iv, ok := evalChronoOrIsoFieldOnTimeRound61(tm, isoStr); ok {
							return iv, nil
						}
					}
				}
				if cf, ok := parseChronoFieldArgPainless(argVal); ok {
					if zdt, isZ := recVal.(*ZonedDateTimeVal); isZ && zdt != nil {
						if iv, ok := evalChronoOrIsoFieldOnTimeRound61(zdt.Time, string(cf)); ok {
							return iv, nil
						}
					}
					val, err := evalGetChronoFieldPainless(recVal, cf)
					if err != nil {
						return nil, err
					}
					if vr, errR := evalChronoFieldRangePainless(cf); errR == nil && vr != nil && !vr.isIntValue() {
						return nil, &painlessExceptionError{exType: "UnsupportedTemporalTypeException", message: fmt.Sprintf("Invalid field %s for get() method, use getLong() instead", cf)}
					}
					if val < math.MinInt32 || val > math.MaxInt32 {
						return nil, &painlessExceptionError{exType: "DateTimeException", message: fmt.Sprintf("Invalid value for %s (valid values -2147483648 - 2147483647): %d", cf, val)}
					}
					return val, nil
				}
				if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil && argVal != nil {
					v, _ := lookupCtxMapKeyPainless(fmt.Sprintf("%v", argVal), sourceMap, params)
					return v, nil
				}
				switch tv := recVal.(type) {
				case *painlessBitSet:
					gArgs := splitTopLevelCommaPainless(argExpr)
					if len(gArgs) >= 2 {
						v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(gArgs[0]), params, depth+1)
						if err0 != nil {
							return nil, err0
						}
						v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(gArgs[1]), params, depth+1)
						if err1 != nil {
							return nil, err1
						}
						i0, errI0 := extractInt64BoundArgPainless(v0)
						if errI0 != nil {
							return nil, errI0
						}
						i1, errI1 := extractInt64BoundArgPainless(v1)
						if errI1 != nil {
							return nil, errI1
						}
						if i1 > int64(maxBitSetBits) {
							return nil, &painlessExceptionError{
								exType:  "IllegalArgumentException",
								message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", i1, maxBitSetBits),
							}
						}
						return tv.getRange(int(i0), int(i1))
					}
					idx, errI := extractInt64BoundArgPainless(argVal)
					if errI != nil {
						return nil, errI
					}
					if idx > int64(math.MaxInt32) {
						return false, nil
					}
					return tv.get(int(idx))
				case map[string]any:
					kStr := encodePainlessMapKeyRound57(argVal)
					if isInternalPainlessMapKey(tv, kStr) {
						return nil, nil
					}
					return tv[kStr], nil
				case []any:
					idx, err := parseStrictListIndexRound59(argVal, len(tv), false)
					if err != nil {
						return nil, err
					}
					return tv[idx], nil
				}
				return nil, nil
			case ".indexOf(":
				args := splitTopLevelCommaPainless(argExpr)
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					recVal = sb.buf
				}
				switch tv := recVal.(type) {
				case string:
					runes := []rune(tv)
					if len(args) >= 2 {
						subVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						fromVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if subVal != nil {
							needle, okNeedle := resolveStringSearchNeedlePainless(subVal)
							if !okNeedle {
								return int64(-1), nil
							}
							fromIdx := 0
							if ff, ok := toFloat64(fromVal); ok {
								fromIdx = int(ff)
							}
							if fromIdx < 0 {
								fromIdx = 0
							}
							if fromIdx > len(runes) {
								return int64(-1), nil
							}
							tailStr := string(runes[fromIdx:])
							byteIdx := strings.Index(tailStr, needle)
							if byteIdx < 0 {
								return int64(-1), nil
							}
							return int64(fromIdx + utf8.RuneCountInString(tailStr[:byteIdx])), nil
						}
					} else if argVal != nil {
						needle, okNeedle := resolveStringSearchNeedlePainless(argVal)
						if !okNeedle {
							return int64(-1), nil
						}
						byteIdx := strings.Index(tv, needle)
						if byteIdx < 0 {
							return int64(-1), nil
						}
						return int64(utf8.RuneCountInString(tv[:byteIdx])), nil
					}
				case []any:
					for idx, item := range tv {
						if painlessJavaObjectEqualsWithBudget(item, argVal, sourceMap, params, depth+1) {
							return int64(idx), nil
						}
					}
				}
				return int64(-1), nil
			case ".lastIndexOf(":
				args := splitTopLevelCommaPainless(argExpr)
				if sb, isSB := recVal.(*painlessStringBuilder); isSB && sb != nil {
					recVal = sb.buf
				}
				switch tv := recVal.(type) {
				case string:
					runes := []rune(tv)
					if len(args) >= 2 {
						subVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
						fromVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if subVal != nil {
							needle, okNeedle := resolveStringSearchNeedlePainless(subVal)
							if !okNeedle {
								return int64(-1), nil
							}
							fromIdx := len(runes)
							if ff, ok := toFloat64(fromVal); ok {
								fromIdx = int(ff)
							}
							if fromIdx < 0 {
								return int64(-1), nil
							}
							subRunes := []rune(needle)
							maxEnd := fromIdx + len(subRunes)
							if maxEnd > len(runes) {
								maxEnd = len(runes)
							}
							headStr := string(runes[:maxEnd])
							byteIdx := strings.LastIndex(headStr, string(subRunes))
							if byteIdx < 0 {
								return int64(-1), nil
							}
							return int64(utf8.RuneCountInString(headStr[:byteIdx])), nil
						}
					} else if argVal != nil {
						needle, okNeedle := resolveStringSearchNeedlePainless(argVal)
						if !okNeedle {
							return int64(-1), nil
						}
						byteIdx := strings.LastIndex(tv, needle)
						if byteIdx < 0 {
							return int64(-1), nil
						}
						return int64(utf8.RuneCountInString(tv[:byteIdx])), nil
					}
				case []any:
					for idx := len(tv) - 1; idx >= 0; idx-- {
						if painlessJavaObjectEqualsWithBudget(tv[idx], argVal, sourceMap, params, depth+1) {
							return int64(idx), nil
						}
					}
				}
				return int64(-1), nil
			case ".splitOnToken(":
				if s, ok := recVal.(string); ok && argVal != nil {
					tokenStr := fmt.Sprintf("%v", argVal)
					return splitOnTokenBoundedPainlessR78(s, tokenStr, params)
				}
				return markTypedArraySliceRound59(getOrInitEvalBudget(params), []any{}, "String[]"), nil
			case ".split(":
				if pp, ok := recVal.(*painlessPattern); ok && pp != nil {
					splitArgs := splitTopLevelCommaPainless(argExpr)
					if len(splitArgs) == 0 {
						return []any{}, nil
					}
					v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(splitArgs[0]), params, depth+1)
					if err != nil {
						return nil, err
					}
					if isEmptyOptionalOrNilPainless(v0) {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke CharSequence.length() because input is null"}
					}
					inStr := fmt.Sprintf("%v", v0)
					limit := 0
					if len(splitArgs) >= 2 {
						v1, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(splitArgs[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						if li, lOk := extractExactIntegralPainless(v1, true); lOk {
							limit = int(li)
						} else if lf, lOk := toFloat64(v1); lOk {
							limit = int(lf)
						}
					}
					if pp.raw == "" {
						return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaSplitEmptyPatternRound57(inStr, limit), "String[]"), nil
					}
					return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaRegexSplitRound57(pp.re, inStr, limit), "String[]"), nil
				}
				if s, ok := recVal.(string); ok {
					args := splitTopLevelCommaPainless(argExpr)
					rawSepExpr := strings.TrimSpace(argExpr)
					sepVal := argVal
					limit := 0
					if len(args) >= 2 {
						rawSepExpr = strings.TrimSpace(args[0])
						var err error
						sepVal, err = evalRHSExprDepth(sourceMap, rawSepExpr, params, depth+1)
						if err != nil {
							return nil, err
						}
						limVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
						if err != nil {
							return nil, err
						}
						if li, lOk := extractExactIntegralPainless(limVal, true); lOk {
							limit = int(li)
						} else if lf, lOk := toFloat64(limVal); lOk {
							limit = int(lf)
						}
					}
					if !isQuotedStringExprPainless(recExpr) && isRawRegexLiteralPainless(s) && len(s) >= 2 && s[0] == '/' && s[len(s)-1] == '/' {
						if isEmptyOptionalOrNilPainless(sepVal) {
							return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke CharSequence.length() because input is null"}
						}
						patStr := strings.ReplaceAll(s[1:len(s)-1], `\/`, `/`)
						inputStr := fmt.Sprintf("%v", sepVal)
						if patStr == "" {
							return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaSplitEmptyPatternRound57(inputStr, limit), "String[]"), nil
						}
						re, compErr := compileJavaSplitOrReplaceRegexRound57(patStr)
						if compErr != nil {
							return nil, compErr
						}
						return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaRegexSplitRound57(re, inputStr, limit), "String[]"), nil
					}
					if isEmptyOptionalOrNilPainless(sepVal) {
						return nil, &painlessExceptionError{exType: "NullPointerException", message: "Cannot invoke String.length() because regex is null"}
					}
					sepStr := fmt.Sprintf("%v", sepVal)
					isRegexLit := isRawRegexLiteralPainless(rawSepExpr) || (!isQuotedStringExprPainless(rawSepExpr) && isRawRegexLiteralPainless(sepStr))
					if isRegexLit && len(sepStr) >= 2 && sepStr[0] == '/' && sepStr[len(sepStr)-1] == '/' {
						sepStr = strings.ReplaceAll(sepStr[1:len(sepStr)-1], `\/`, `/`)
					}
					if sepStr == "" {
						return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaSplitEmptyPatternRound57(s, limit), "String[]"), nil
					}
					re, compErr := compileJavaSplitOrReplaceRegexRound57(sepStr)
					if compErr != nil {
						return nil, compErr
					}
					return markTypedArraySliceRound59(getOrInitEvalBudget(params), javaRegexSplitRound57(re, s, limit), "String[]"), nil
				}
				return []any{}, nil
			case ".equals(":
				return painlessJavaObjectEqualsWithBudget(recVal, argVal, sourceMap, params, depth+1), nil
			case ".equalsIgnoreCase(":
				if argVal == nil {
					return false, nil
				}
				return strings.EqualFold(fmt.Sprintf("%v", recVal), fmt.Sprintf("%v", argVal)), nil
			case ".compareTo(":
				if yr1, ok1 := recVal.(painlessYear); ok1 {
					if yr2, ok2 := argVal.(painlessYear); ok2 {
						if yr1.year < yr2.year {
							return int64(-1), nil
						} else if yr1.year > yr2.year {
							return int64(1), nil
						}
						return int64(0), nil
					}
				}
				if md1, ok1 := recVal.(painlessMonthDay); ok1 {
					if md2, ok2 := argVal.(painlessMonthDay); ok2 {
						if md1.month != md2.month {
							return int64(md1.month - md2.month), nil
						}
						return int64(md1.day - md2.day), nil
					}
				}
				if bd1, isBD1 := recVal.(*painlessBigDecimal); isBD1 && bd1 != nil {
					if bd2, ok2 := parsePainlessBigDecimal(argVal); ok2 {
						return int64(compareBigDecimalPainless(bd1, bd2)), nil
					}
				}
				if bi1, isBI1 := recVal.(*painlessBigInteger); isBI1 && bi1 != nil {
					if bi2, ok2 := parsePainlessBigInteger(argVal); ok2 {
						return int64(bi1.val.Cmp(bi2.val)), nil
					}
				}
				if fa, ok1 := toFloat64WithRawPainless(recVal); ok1 {
					if fb, ok2 := toFloat64WithRawPainless(argVal); ok2 {
						return int64(compareJavaDoubleTotalOrderPainless(fa, fb)), nil
					}
				}
				return int64(strings.Compare(fmt.Sprintf("%v", recVal), fmt.Sprintf("%v", argVal))), nil
			case ".compareToIgnoreCase(":
				if argVal == nil {
					return int64(1), nil
				}
				return int64(strings.Compare(strings.ToLower(fmt.Sprintf("%v", recVal)), strings.ToLower(fmt.Sprintf("%v", argVal)))), nil
			case ".concat(":
				if arr, ok := recVal.([]any); ok {
					return applyArithmetic(arr, argVal, true), nil
				}
				if argVal == nil {
					return applyArithmetic(fmt.Sprintf("%v", recVal), "", true), nil
				}
				return applyArithmetic(fmt.Sprintf("%v", recVal), fmt.Sprintf("%v", argVal), true), nil
			case ".plusYears(", ".minusYears(", ".plusMonths(", ".minusMonths(", ".plusWeeks(", ".minusWeeks(", ".plusDays(", ".minusDays(",
				".plusHours(", ".minusHours(", ".plusMinutes(", ".minusMinutes(", ".plusSeconds(", ".minusSeconds(", ".plusMillis(", ".minusMillis(", ".plusNanos(", ".minusNanos(",
				".plus(", ".minus(", ".multipliedBy(",
				".withYear(", ".withMonth(", ".withDayOfMonth(", ".withDayOfYear(", ".withHour(", ".withMinute(", ".withSecond(", ".withNano(", ".truncatedTo(":
				if mName == ".plus(" {
					if bd, isBD := recVal.(*painlessBigDecimal); isBD && bd != nil {
						if mc, isMC := argVal.(painlessMathContext); isMC {
							return applyMathContextPainless(newPainlessBigDecimal(bd.unscaled, bd.scale), mc)
						}
						return newPainlessBigDecimal(bd.unscaled, bd.scale), nil
					}
				}
				if yr, isYr := recVal.(painlessYear); isYr {
					sign := int64(1)
					if mName == ".minusYears(" || mName == ".minus(" {
						sign = -1
					}
					if mName == ".plusYears(" || mName == ".minusYears(" {
						f, _ := toFloat64(argVal)
						newYr := yr.year + sign*int64(f)
						if err := validateJavaYearRound58(newYr); err != nil {
							return nil, err
						}
						return painlessYear{year: newYr}, nil
					}
					if mName == ".withYear(" {
						f, _ := toFloat64(argVal)
						newYr := int64(f)
						if err := validateJavaYearRound58(newYr); err != nil {
							return nil, err
						}
						return painlessYear{year: newYr}, nil
					}
					if mName == ".plus(" || mName == ".minus(" {
						args := splitTopLevelCommaPainless(argExpr)
						if len(args) >= 2 {
							amtVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
							if err != nil {
								return nil, err
							}
							uVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
							if err != nil {
								return nil, err
							}
							af, _ := toFloat64(amtVal)
							amt := int64(af)
							switch strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", uVal))) {
							case "YEARS":
								return painlessYear{year: yr.year + sign*amt}, nil
							case "DECADES":
								return painlessYear{year: yr.year + sign*amt*10}, nil
							case "CENTURIES":
								return painlessYear{year: yr.year + sign*amt*100}, nil
							case "MILLENNIA":
								return painlessYear{year: yr.year + sign*amt*1000}, nil
							}
						}
						if p, isPeriod := argVal.(painlessPeriod); isPeriod {
							return painlessYear{year: yr.year + sign*int64(p.years)}, nil
						}
						return yr, nil
					}
				}
				if md, isMD := recVal.(painlessMonthDay); isMD {
					if mName == ".withMonth(" {
						if mNum, okM := parseMonthNumberPainless(argVal); okM {
							if err := validateJavaMonthRound58(mNum); err != nil {
								return nil, err
							}
							return md.withMonth(mNum), nil
						}
						f, _ := toFloat64(argVal)
						mNum := int(f)
						if err := validateJavaMonthRound58(mNum); err != nil {
							return nil, err
						}
						return md.withMonth(mNum), nil
					}
					if mName == ".withDayOfMonth(" {
						f, _ := toFloat64(argVal)
						day := int(f)
						if err := validateJavaMonthDayRound58(md.month, day); err != nil {
							return nil, err
						}
						return md.withDayOfMonth(day), nil
					}
				}
				if mName == ".plus(" || mName == ".minus(" {
					if dow := parseDayOfWeekIndexPainless(recVal); dow >= 1 {
						if f, fOk := toFloat64(argVal); fOk {
							n := int(f)
							if mName == ".minus(" {
								n = -n
							}
							idx := ((dow-1+n)%7+7)%7 + 1
							return dayOfWeekNamePainless(idx), nil
						}
						return recVal, nil
					}
					if mo := parseMonthIndexPainless(recVal); mo >= 1 {
						if f, fOk := toFloat64(argVal); fOk {
							n := int(f)
							if mName == ".minus(" {
								n = -n
							}
							idx := ((mo-1+n)%12+12)%12 + 1
							return monthNamePainless(idx), nil
						}
						return recVal, nil
					}
				}
				if p, isPeriod := recVal.(painlessPeriod); isPeriod {
					if mName == ".plus(" || mName == ".minus(" {
						if p2, ok := parsePainlessPeriod(argVal); ok {
							if mName == ".minus(" {
								return painlessPeriod{years: p.years - p2.years, months: p.months - p2.months, days: p.days - p2.days}, nil
							}
							return painlessPeriod{years: p.years + p2.years, months: p.months + p2.months, days: p.days + p2.days}, nil
						}
						return p, nil
					}
					f, fOk := toFloat64(argVal)
					if !fOk {
						return p, nil
					}
					n := int(f)
					if strings.HasPrefix(mName, ".minus") {
						n = -n
					}
					switch mName {
					case ".plusYears(", ".minusYears(":
						p.years += n
					case ".plusMonths(", ".minusMonths(":
						p.months += n
					case ".plusDays(", ".minusDays(":
						p.days += n
					case ".multipliedBy(":
						p.years *= n
						p.months *= n
						p.days *= n
					}
					return p, nil
				}
				if dur, ok := parsePainlessDuration(recVal); ok {
					if mName == ".plus(" || mName == ".minus(" {
						pArgs := splitTopLevelCommaPainless(argExpr)
						sign := time.Duration(1)
						if mName == ".minus(" {
							sign = -1
						}
						if len(pArgs) >= 2 {
							nVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(pArgs[0]), params, depth+1)
							uVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(pArgs[1]), params, depth+1)
							if nf, nOk := toFloat64(nVal); nOk {
								n := time.Duration(int64(nf)) * sign
								unitStr := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", uVal))), "CHRONOUNIT.")
								switch unitStr {
								case "DAYS", "DAY":
									return dur + n*24*time.Hour, nil
								case "HOURS", "HOUR":
									return dur + n*time.Hour, nil
								case "MINUTES", "MINUTE":
									return dur + n*time.Minute, nil
								case "SECONDS", "SECOND":
									return dur + n*time.Second, nil
								case "MILLIS", "MILLISECONDS":
									return dur + n*time.Millisecond, nil
								case "MICROS", "MICROSECONDS":
									return dur + n*time.Microsecond, nil
								case "NANOS", "NANOSECONDS":
									return dur + n*time.Nanosecond, nil
								}
							}
							return dur, nil
						}
						if d2, ok2 := parsePainlessDuration(argVal); ok2 {
							return dur + sign*d2, nil
						}
						return dur, nil
					}
					f, fOk := toFloat64(argVal)
					if !fOk {
						return dur, nil
					}
					n := int64(f)
					if strings.HasPrefix(mName, ".minus") {
						n = -n
					}
					switch mName {
					case ".plusDays(", ".minusDays(":
						return dur + time.Duration(n)*24*time.Hour, nil
					case ".plusHours(", ".minusHours(":
						return dur + time.Duration(n)*time.Hour, nil
					case ".plusMinutes(", ".minusMinutes(":
						return dur + time.Duration(n)*time.Minute, nil
					case ".plusSeconds(", ".minusSeconds(":
						return dur + time.Duration(n)*time.Second, nil
					case ".plusMillis(", ".minusMillis(":
						return dur + time.Duration(n)*time.Millisecond, nil
					case ".plusNanos(", ".minusNanos(":
						return dur + time.Duration(n)*time.Nanosecond, nil
					case ".multipliedBy(":
						return dur * time.Duration(n), nil
					}
					return dur, nil
				}
				if tm, ok := parsePainlessDateTime(recVal); ok {
					rawRecStr := strings.TrimSpace(fmt.Sprintf("%v", recVal))
					isLocalDateOnly := len(rawRecStr) == 10 && rawRecStr[4] == '-' && rawRecStr[7] == '-'
					isYearMonthOnly := len(rawRecStr) == 7 && rawRecStr[4] == '-'
					isLocalTimeOnly := isLocalTimeOnlyStringPainless(recVal)
					isLocalDateTimeOnly := classifyTemporalStringKindPainless(rawRecStr) == "LocalDateTime"
					_, zid, hasZoneID := extractBracketedZoneIDPainless(rawRecStr)
					formatAdjusted := func(t time.Time) string {
						if isLocalTimeOnly {
							return formatLocalTimePainless(t.Hour(), t.Minute(), t.Second(), t.Nanosecond())
						}
						if isYearMonthOnly {
							return t.Format("2006-01")
						}
						if isLocalDateOnly {
							return t.Format("2006-01-02")
						}
						if isLocalDateTimeOnly {
							return formatLocalDateTimeZoneLessPainless(t)
						}
						if hasZoneID {
							return t.Format(time.RFC3339Nano) + "[" + zid + "]"
						}
						return t.Format(time.RFC3339Nano)
					}
					if mName == ".truncatedTo(" {
						unitStr := strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", argVal)))
						unitStr = strings.TrimPrefix(unitStr, "CHRONOUNIT.")
						switch unitStr {
						case "DAYS", "DAY":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), 0, 0, 0, 0, tm.Location())
						case "HOURS", "HOUR":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), 0, 0, 0, tm.Location())
						case "MINUTES", "MINUTE":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), 0, 0, tm.Location())
						case "SECONDS", "SECOND":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), tm.Second(), 0, tm.Location())
						case "MILLIS", "MILLISECONDS":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), tm.Second(), (tm.Nanosecond()/1e6)*1e6, tm.Location())
						case "MICROS", "MICROSECONDS":
							tm = time.Date(tm.Year(), tm.Month(), tm.Day(), tm.Hour(), tm.Minute(), tm.Second(), (tm.Nanosecond()/1e3)*1e3, tm.Location())
						}
						return formatAdjusted(tm), nil
					}
					if mName == ".plus(" || mName == ".minus(" {
						pArgs := splitTopLevelCommaPainless(argExpr)
						sign := 1
						if mName == ".minus(" {
							sign = -1
						}
						if len(pArgs) >= 2 {
							nVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(pArgs[0]), params, depth+1)
							uVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(pArgs[1]), params, depth+1)
							if nf, nOk := toFloat64(nVal); nOk {
								n := int64(nf) * int64(sign)
								unitStr := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", uVal))), "CHRONOUNIT.")
								switch unitStr {
								case "YEARS", "YEAR":
									tm = addMonthsClampedPainless(tm, int(n)*12)
								case "MONTHS", "MONTH":
									tm = addMonthsClampedPainless(tm, int(n))
								case "WEEKS", "WEEK":
									tm = tm.AddDate(0, 0, int(n)*7)
									isYearMonthOnly = false
								case "DAYS", "DAY":
									tm = tm.AddDate(0, 0, int(n))
									isYearMonthOnly = false
								case "HOURS", "HOUR":
									tm = tm.Add(time.Duration(n) * time.Hour)
									isLocalDateOnly = false
									isYearMonthOnly = false
								case "MINUTES", "MINUTE":
									tm = tm.Add(time.Duration(n) * time.Minute)
									isLocalDateOnly = false
									isYearMonthOnly = false
								case "SECONDS", "SECOND":
									tm = tm.Add(time.Duration(n) * time.Second)
									isLocalDateOnly = false
									isYearMonthOnly = false
								case "MILLIS", "MILLISECONDS":
									tm = tm.Add(time.Duration(n) * time.Millisecond)
									isLocalDateOnly = false
									isYearMonthOnly = false
								case "MICROS", "MICROSECONDS":
									tm = tm.Add(time.Duration(n) * time.Microsecond)
									isLocalDateOnly = false
									isYearMonthOnly = false
								case "NANOS", "NANOSECONDS":
									tm = tm.Add(time.Duration(n) * time.Nanosecond)
									isLocalDateOnly = false
									isYearMonthOnly = false
								}
							}
						} else if p, okP := parsePainlessPeriod(argVal); okP {
							tm = addMonthsClampedPainless(tm, sign*(p.years*12+p.months))
							tm = tm.AddDate(0, 0, sign*p.days)
							if p.days != 0 {
								isYearMonthOnly = false
							}
						} else if d, okD := parsePainlessDuration(argVal); okD {
							tm = tm.Add(time.Duration(sign) * d)
							isLocalDateOnly = false
							isYearMonthOnly = false
						}
						return formatAdjusted(tm), nil
					}
					f, fOk := toFloat64(argVal)
					if !fOk {
						return recVal, nil
					}
					n := int64(f)
					if strings.HasPrefix(mName, ".minus") {
						n = -n
					}
					switch mName {
					case ".plusYears(", ".minusYears(":
						tm = addMonthsClampedPainless(tm, int(n)*12)
					case ".plusMonths(", ".minusMonths(":
						tm = addMonthsClampedPainless(tm, int(n))
					case ".plusWeeks(", ".minusWeeks(":
						tm = tm.AddDate(0, 0, int(n)*7)
						isYearMonthOnly = false
					case ".plusDays(", ".minusDays(":
						tm = tm.AddDate(0, 0, int(n))
						isYearMonthOnly = false
					case ".plusHours(", ".minusHours(":
						tm = tm.Add(time.Duration(n) * time.Hour)
						isLocalDateOnly = false
						isYearMonthOnly = false
					case ".plusMinutes(", ".minusMinutes(":
						tm = tm.Add(time.Duration(n) * time.Minute)
						isLocalDateOnly = false
						isYearMonthOnly = false
					case ".plusSeconds(", ".minusSeconds(":
						tm = tm.Add(time.Duration(n) * time.Second)
						isLocalDateOnly = false
						isYearMonthOnly = false
					case ".plusMillis(", ".minusMillis(":
						tm = tm.Add(time.Duration(n) * time.Millisecond)
						isLocalDateOnly = false
						isYearMonthOnly = false
					case ".plusNanos(", ".minusNanos(":
						tm = tm.Add(time.Duration(n) * time.Nanosecond)
						isLocalDateOnly = false
						isYearMonthOnly = false
					case ".withYear(", ".withMonth(", ".withDayOfMonth(", ".withDayOfYear(", ".withHour(", ".withMinute(", ".withSecond(", ".withNano(":
						var wErr error
						tm, wErr = evalTemporalWithFieldRound58(mName, tm, n, &isLocalDateOnly, &isYearMonthOnly)
						if wErr != nil {
							return nil, wErr
						}
					}
					return formatAdjusted(tm), nil
				}
				return nil, nil
			case ".isAfter(", ".isBefore(", ".isEqual(":
				if yr1, ok1 := recVal.(painlessYear); ok1 {
					if yr2, ok2 := argVal.(painlessYear); ok2 {
						switch mName {
						case ".isAfter(":
							return yr1.year > yr2.year, nil
						case ".isBefore(":
							return yr1.year < yr2.year, nil
						case ".isEqual(":
							return yr1.year == yr2.year, nil
						}
					}
					return false, nil
				}
				if md1, ok1 := recVal.(painlessMonthDay); ok1 {
					if md2, ok2 := argVal.(painlessMonthDay); ok2 {
						switch mName {
						case ".isAfter(":
							return md1.month > md2.month || (md1.month == md2.month && md1.day > md2.day), nil
						case ".isBefore(":
							return md1.month < md2.month || (md1.month == md2.month && md1.day < md2.day), nil
						case ".isEqual(":
							return md1.month == md2.month && md1.day == md2.day, nil
						}
					}
					return false, nil
				}
				if tm1, ok1 := parsePainlessDateTime(recVal); ok1 {
					if tm2, ok2 := parsePainlessDateTime(argVal); ok2 {
						switch mName {
						case ".isAfter(":
							return tm1.After(tm2), nil
						case ".isBefore(":
							return tm1.Before(tm2), nil
						case ".isEqual(":
							return tm1.Equal(tm2), nil
						}
					}
				}
				return false, nil
			}
		}
	}

	if uVal, uHandled, uErr := evalTrailingUserObjectMethodCallPainless(sourceMap, rhs, params, depth+1); uHandled {
		return uVal, uErr
	}

	if staticVal, handled, err := evalStaticCallPainless(sourceMap, rhs, params, depth+1); handled {
		return staticVal, err
	}

	if callExpr, tailPath, ok := splitPostCallPropertyAccess(rhs); ok {
		callVal, err := evalRHSExprDepth(sourceMap, callExpr, params, depth+1)
		if err != nil || callVal == nil {
			return nil, err
		}
		if umv, isUMV := callVal.(*UpdateMetadataVal); isUMV && umv != nil {
			segs := strings.Split(tailPath, ".")
			if len(segs) == 1 {
				v, found, gErr := umv.getField(decodeBracketSeg(segs[0]))
				if gErr != nil {
					return nil, gErr
				}
				if found {
					return v, nil
				}
				return nil, nil
			}
		}
		return resolveParamPath(map[string]any{"_v": callVal}, append([]string{"_v"}, strings.Split(tailPath, ".")...)), nil
	}

	if strings.HasPrefix(rhs, "ctx.") || strings.HasPrefix(rhs, "ctx?.") {
		metaKey := decodeBracketSeg(strings.TrimPrefix(strings.TrimPrefix(rhs, "ctx?."), "ctx."))
		switch metaKey {
		case "op":
			if v, ok := params["_ctx_op"]; ok {
				return v, nil
			}
			return "index", nil
		case "_id":
			if v, ok := params["_ctx_id"]; ok {
				return v, nil
			}
			if v, ok := sourceMap["_id"]; ok {
				return v, nil
			}
			return nil, nil
		case "_index":
			if v, ok := params["_ctx_index"]; ok {
				return v, nil
			}
			if v, ok := sourceMap["_index"]; ok {
				return v, nil
			}
			return nil, nil
		case "_routing":
			if v, ok := params["_ctx_routing"]; ok {
				return v, nil
			}
			if v, ok := sourceMap["_routing"]; ok {
				return v, nil
			}
			return nil, nil
		case "_version":
			if v, ok := params["_ctx_version"]; ok {
				return v, nil
			}
			return nil, nil
		case "_source":
			if params["ctx"] == nil {
				return sourceMap, nil
			}
		case "_now":
			if v, ok := params["_now"]; ok && v != nil {
				if f, fOk := toFloat64(v); fOk {
					return int64(f), nil
				}
				return v, nil
			}
			return getOrInitEvalBudget(params).nowMillis, nil
		}
	}
	if rhs == "ctx" {
		nowVal := any(getOrInitEvalBudget(params).nowMillis)
		if v, ok := params["_now"]; ok && v != nil {
			if f, fOk := toFloat64(v); fOk {
				nowVal = int64(f)
			} else {
				nowVal = v
			}
		}
		ctxMap := map[string]any{
			"_source": sourceMap,
			"op":      "index",
			"_now":    nowVal,
		}
		if v, ok := params["_ctx_op"]; ok {
			ctxMap["op"] = v
		}
		if v, ok := params["_ctx_id"]; ok {
			ctxMap["_id"] = v
		} else if v, ok := sourceMap["__reindex_id"]; ok {
			ctxMap["_id"] = v
		} else if v, ok := sourceMap["_id"]; ok {
			ctxMap["_id"] = v
		}
		if v, ok := params["_ctx_index"]; ok {
			ctxMap["_index"] = v
		} else if v, ok := sourceMap["__reindex_index"]; ok {
			ctxMap["_index"] = v
		} else if v, ok := sourceMap["_index"]; ok {
			ctxMap["_index"] = v
		}
		if v, ok := params["_ctx_version"]; ok {
			ctxMap["_version"] = v
		} else if v, ok := sourceMap["__reindex_version"]; ok {
			ctxMap["_version"] = v
		}
		if v, ok := params["_ctx_routing"]; ok {
			ctxMap["_routing"] = v
		} else if v, ok := sourceMap["_routing"]; ok {
			ctxMap["_routing"] = v
		}
		return ctxMap, nil
	}
	if strings.HasPrefix(rhs, "emit(") && findMatchingDelimiter(rhs, 4, '(', ')') == len(rhs)-1 {
		argInner := strings.TrimSpace(rhs[5 : len(rhs)-1])
		if argInner == "" {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "emit requires at least 1 argument"}
		}
		args := splitTopLevelCommaPainless(argInner)
		evalArgs := make([]any, len(args))
		for i, aExpr := range args {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(aExpr), params, depth+1)
			if err != nil {
				return nil, err
			}
			evalArgs[i] = v
		}
		return coerceAndRecordEmitRound60(getOrInitEvalBudget(params), evalArgs)
	}
	if rhs == "ctx._source" || rhs == "ctx?._source" || rhs == "ctx._source?" || rhs == "ctx?._source?" {
		return sourceMap, nil
	}
	if strings.HasPrefix(rhs, "ctx._source.") || strings.HasPrefix(rhs, "ctx._source?.") ||
		strings.HasPrefix(rhs, "ctx?._source.") || strings.HasPrefix(rhs, "ctx?._source?.") {
		trimmed := rhs
		for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
			if strings.HasPrefix(trimmed, pfx) {
				trimmed = strings.TrimPrefix(trimmed, pfx)
				break
			}
		}
		path := strings.Split(trimmed, ".")
		if len(path) > 0 && strings.HasPrefix(decodeBracketSeg(path[0]), "__") {
			return nil, nil
		}
		return resolveParamPath(sourceMap, path), nil
	}
	if (strings.HasPrefix(rhs, "ctx.") || strings.HasPrefix(rhs, "ctx?.")) && params["ctx"] == nil {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(rhs, "ctx?."), "ctx.")
		path := strings.Split(trimmed, ".")
		if len(path) > 0 && strings.HasPrefix(decodeBracketSeg(path[0]), "__") {
			return nil, nil
		}
		return resolveParamPath(sourceMap, path), nil
	}
	for _, wProp := range []string{".lat", ".lon", ".top_left", ".bottom_right", ".topLeft", ".bottomRight", ".minLat", ".maxLat", ".minLon", ".maxLon", ".centroid", ".boundingBox", ".dimensionalType", ".shapeType", ".mercatorHeight", ".mercatorWidth", ".labelPosition", ".bytes", ".offset", ".zone", ".vector", ".vectorValue", ".dims", ".magnitude", ".value", ".values"} {
		if strings.HasSuffix(rhs, wProp) && shouldTryWrapperPropRound63(rhs, wProp) {
			recExpr := strings.TrimSpace(strings.TrimSuffix(rhs[:len(rhs)-len(wProp)], "?"))
			if recVal, err := evalRHSExprDepth(sourceMap, recExpr, params, depth+1); err == nil && recVal != nil {
				if _, isMap := recVal.(map[string]any); !isMap {
					if dv, isDV := recVal.(*DenseVectorVal); isDV && dv != nil && dv.isMissingVectorRound62() {
						switch wProp {
						case ".vector", ".vectorValue", ".dims", ".magnitude":
							return nil, newMissingDenseVectorDocValueErrorRound62()
						}
					}
					if wVal, wOk := resolveWrapperPropertyRound60(recVal, strings.TrimPrefix(wProp, ".")); wOk {
						return wVal, nil
					}
				}
			}
		}
	}
	for _, dProp := range []string{
		".year", ".monthValue", ".monthOfYear", ".month", ".monthEnum", ".dayOfMonth", ".dayOfYear", ".date",
		".hour", ".hourOfDay", ".minute", ".minuteOfHour", ".second", ".secondOfMinute",
		".nano", ".dayOfWeek", ".dayOfWeekEnum", ".millis",
	} {
		if strings.HasSuffix(rhs, dProp) {
			recExpr := strings.TrimSpace(strings.TrimSuffix(rhs[:len(rhs)-len(dProp)], "?"))
			if recVal, err := evalRHSExprDepth(sourceMap, recExpr, params, depth+1); err == nil && recVal != nil {
				if _, isMap := recVal.(map[string]any); !isMap {
					if wVal, wOk := resolveWrapperPropertyRound60(recVal, strings.TrimPrefix(dProp, ".")); wOk {
						return wVal, nil
					}
				}
				if tm, ok := parsePainlessDateTime(recVal); ok {
					switch dProp {
					case ".year":
						return int64(tm.Year()), nil
					case ".monthValue", ".monthOfYear":
						return int64(tm.Month()), nil
					case ".month", ".monthEnum":
						return newMonthEnumRound62(tm.Month()), nil
					case ".dayOfMonth", ".date":
						return int64(tm.Day()), nil
					case ".dayOfYear":
						return int64(tm.YearDay()), nil
					case ".hour", ".hourOfDay":
						return int64(tm.Hour()), nil
					case ".minute", ".minuteOfHour":
						return int64(tm.Minute()), nil
					case ".second", ".secondOfMinute":
						return int64(tm.Second()), nil
					case ".nano":
						return int64(tm.Nanosecond()), nil
					case ".dayOfWeek", ".dayOfWeekEnum":
						return newDayOfWeekEnumFromWeekdayRound60(tm.Weekday()), nil
					case ".millis":
						return tm.UnixMilli(), nil
					}
				}
			}
		}
	}
	if (strings.HasPrefix(rhs, "doc.") || strings.HasPrefix(rhs, "doc?.")) && !strings.Contains(rhs, "(") {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(rhs, "doc?."), "doc.")
		if strings.HasSuffix(trimmed, ".vectorValue") {
			return docVectorValueAndMagnitudeRound60(sourceMap, params, strings.TrimSuffix(trimmed, ".vectorValue"), false)
		}
		if strings.HasSuffix(trimmed, ".magnitude") {
			return docVectorValueAndMagnitudeRound60(sourceMap, params, strings.TrimSuffix(trimmed, ".magnitude"), true)
		}
		if strings.HasSuffix(trimmed, ".empty") {
			base := strings.TrimSuffix(trimmed, ".empty")
			if strings.HasSuffix(base, ".value") {
				val, err := evalRHSExprDepth(sourceMap, "doc."+base, params, depth+1)
				if err != nil || val == nil {
					return true, err
				}
				return fmt.Sprintf("%v", val) == "", nil
			}
			dv, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, strings.TrimSuffix(base, ".values"))
			if err != nil {
				return nil, err
			}
			return len(dv) == 0, nil
		}
		if strings.HasSuffix(trimmed, ".length") {
			base := strings.TrimSuffix(trimmed, ".length")
			if strings.HasSuffix(base, ".value") {
				val, err := evalRHSExprDepth(sourceMap, "doc."+base, params, depth+1)
				if err != nil || val == nil {
					return int64(0), err
				}
				if br, isBR := val.(*BytesRefVal); isBR && br != nil {
					return int64(br.Length), nil
				}
				if bb, isBB := val.(*ByteBufferVal); isBB && bb != nil {
					return bb.Limit(), nil
				}
				return int64(utf8.RuneCountInString(fmt.Sprintf("%v", val))), nil
			}
			dv, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, strings.TrimSuffix(base, ".values"))
			if err != nil {
				return nil, err
			}
			return int64(len(dv)), nil
		}
		if strings.HasSuffix(trimmed, ".values") {
			return resolveDocValuesSliceWithParamsRound60(sourceMap, params, strings.TrimSuffix(trimmed, ".values"))
		}
		// Check `.values.<idx>` or `.<idx>` after bracket expansion (`doc['tags'].values[0]` or `doc['tags'][0]`)
		if idx := strings.LastIndex(trimmed, ".values."); idx > 0 {
			dv, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, trimmed[:idx])
			if err != nil {
				return nil, err
			}
			tailSeg := decodeBracketSeg(trimmed[idx+len(".values."):])
			if sIdx, ok := parseSliceIndex(tailSeg, len(dv)); ok {
				return dv[sIdx], nil
			}
			return nil, nil
		}
		if lastDot := strings.LastIndexByte(trimmed, '.'); lastDot > 0 {
			tailSeg := decodeBracketSeg(trimmed[lastDot+1:])
			if isIntegerLiteral(tailSeg) {
				dv, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, strings.TrimSuffix(trimmed[:lastDot], ".values"))
				if err != nil {
					return nil, err
				}
				if sIdx, ok := parseSliceIndex(tailSeg, len(dv)); ok {
					return dv[sIdx], nil
				}
				return nil, nil
			}
		}
		dv, err := resolveDocValuesSliceWithParamsRound60(sourceMap, params, strings.TrimSuffix(trimmed, ".value"))
		if err != nil {
			return nil, err
		}
		if len(dv) == 0 {
			return nil, nil
		}
		return dv[0], nil
	}
	if strings.HasSuffix(rhs, ".empty") || strings.HasSuffix(rhs, ".length") {
		isLen := strings.HasSuffix(rhs, ".length")
		suf := ".empty"
		if isLen {
			suf = ".length"
		}
		recExpr := strings.TrimSpace(strings.TrimSuffix(rhs[:len(rhs)-len(suf)], "?"))
		var recVal any
		var err error
		if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
			recVal = sourceMap
		} else {
			recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
		}
		if err == nil && recVal != nil {
			switch tv := recVal.(type) {
			case string:
				if isLen {
					return int64(utf8.RuneCountInString(tv)), nil
				}
				return len(tv) == 0, nil
			case []any:
				if isLen {
					return int64(len(tv)), nil
				}
				return len(tv) == 0, nil
			case []float64:
				if isLen {
					return int64(len(tv)), nil
				}
				return len(tv) == 0, nil
			case *BytesRefVal:
				if tv != nil {
					if isLen {
						return int64(tv.Length), nil
					}
					return tv.Length == 0, nil
				}
			case *ByteBufferVal:
				if tv != nil {
					if isLen {
						return tv.Limit(), nil
					}
					return tv.Limit() == 0, nil
				}
			case *FieldVal:
				if tv != nil {
					if isLen {
						return tv.Size(), nil
					}
					return tv.IsEmpty(), nil
				}
			case *DenseVectorFieldVal:
				if tv != nil {
					if isLen {
						if !tv.Present || tv.Vec == nil {
							return int64(0), nil
						}
						return int64(len(tv.Vec.Floats)), nil
					}
					return tv.IsEmpty(), nil
				}
			case *DenseVectorVal:
				if tv != nil {
					if isLen {
						if tv.isMissingVectorRound62() {
							return nil, newMissingDenseVectorDocValueErrorRound62()
						}
						return int64(len(tv.Floats)), nil
					}
					return tv.isMissingVectorRound62(), nil
				}
			case map[string]any:
				if _, hasProp := tv[strings.TrimPrefix(suf, ".")]; !hasProp {
					if isLen {
						return int64(visiblePainlessMapLen(tv)), nil
					}
					return visiblePainlessMapLen(tv) == 0, nil
				}
			}
		}
	}
	if rhs == "params" {
		return params, nil
	}
	if rhs == "params._source" || rhs == "params?._source" {
		if rawSrc, ok := rawSourceFromSourceMapPainless(sourceMap); ok {
			return rawSrc, nil
		}
		return sourceMap, nil
	}
	if strings.HasPrefix(rhs, "params._source.") || strings.HasPrefix(rhs, "params?._source.") ||
		strings.HasPrefix(rhs, "params._source?.") || strings.HasPrefix(rhs, "params?._source?.") {
		trimmed := rhs
		for _, pfx := range []string{"params?._source?.", "params?._source.", "params._source?.", "params._source."} {
			if strings.HasPrefix(trimmed, pfx) {
				trimmed = strings.TrimPrefix(trimmed, pfx)
				break
			}
		}
		path := strings.Split(trimmed, ".")
		if len(path) > 0 && strings.HasPrefix(decodeBracketSeg(path[0]), "__") {
			return nil, nil
		}
		if rawSrc, ok := rawSourceFromSourceMapPainless(sourceMap); ok {
			return resolveParamPath(rawSrc, path), nil
		}
		return resolveParamPath(sourceMap, path), nil
	}
	if strings.HasPrefix(rhs, "params.") || strings.HasPrefix(rhs, "params?.") {
		trimmed := strings.TrimPrefix(strings.TrimPrefix(rhs, "params?."), "params.")
		paramPath := strings.Split(trimmed, ".")
		if len(paramPath) > 0 && isInternalPainlessMapKey(params, decodeBracketSeg(paramPath[0])) {
			return nil, nil
		}
		return resolveParamPath(params, paramPath), nil
	}
	if val, ok := params[decodeBracketSeg(rhs)]; ok {
		return val, nil
	}
	if uo, isThis := params["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil {
		if fVal, hasF := uo.fields[rhs]; hasF {
			return fVal, nil
		}
		if uo.class != nil {
			if sVal, hasS := uo.class.getStaticField(rhs); hasS {
				return sVal, nil
			}
		}
	}
	if curCls, isCC := params["__current_class"].(*painlessUserClass); isCC && curCls != nil {
		if sVal, hasS := curCls.getStaticField(rhs); hasS {
			return sVal, nil
		}
	}
	if dotIdx := strings.IndexByte(rhs, '.'); dotIdx > 0 {
		firstSeg := decodeBracketSeg(rhs[:dotIdx])
		if firstSeg == "super" {
			if uo, isThis := params["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil {
				fieldName := strings.TrimSpace(rhs[dotIdx+1:])
				if fVal, hasF := uo.fields[fieldName]; hasF {
					return fVal, nil
				}
			}
		}
		if b := getOrInitEvalBudget(params); b != nil && len(b.userClasses) > 0 {
			if uCls := b.userClasses[firstSeg]; uCls != nil {
				fieldName := strings.TrimSpace(rhs[dotIdx+1:])
				if sVal, hasS := uCls.getStaticField(fieldName); hasS {
					return sVal, nil
				}
			}
		}
		if _, ok := params[firstSeg]; ok {
			return resolveParamPath(params, strings.Split(rhs, ".")), nil
		}
	}
	if rhs == "null" {
		return nil, nil
	}
	constRhs := rhs
	for _, pkgPfx := range []string{"java.time.format.", "java.time.temporal.", "java.time.", "java.math.", "java.lang.", "java.util.regex.", "java.util.function.", "java.util.", "java.net.", "java.nio.charset."} {
		if strings.HasPrefix(constRhs, pkgPfx) {
			constRhs = strings.TrimPrefix(constRhs, pkgPfx)
			break
		}
	}
	switch constRhs {
	case "[]", "new ArrayList()", "new LinkedList()", "new ArrayDeque()", "new PriorityQueue()":
		return newEmptyPainlessSlice(), nil
	case "new HashSet()", "new LinkedHashSet()", "new TreeSet()":
		return markSetSliceRound59(getOrInitEvalBudget(params), newEmptyPainlessSlice()), nil
	case "[:]", "{}", "new HashMap()", "new LinkedHashMap()", "new TreeMap()":
		return map[string]any{}, nil
	case "new StringBuilder()", "new StringBuffer()":
		return &painlessStringBuilder{}, nil
	case "new BitSet()":
		return &painlessBitSet{}, nil
	case "Year.MIN_VALUE":
		return int64(-999999999), nil
	case "Year.MAX_VALUE":
		return int64(999999999), nil
	case "Period.ZERO":
		return painlessPeriod{}, nil
	case "Duration.ZERO":
		return time.Duration(0), nil
	case "LocalTime.MIN", "LocalTime.MIDNIGHT":
		return "00:00", nil
	case "LocalTime.NOON":
		return "12:00", nil
	case "LocalTime.MAX":
		return "23:59:59.999999999", nil
	case "BigDecimal.ZERO":
		return newPainlessBigDecimal(big.NewInt(0), 0), nil
	case "BigDecimal.ONE":
		return newPainlessBigDecimal(big.NewInt(1), 0), nil
	case "BigDecimal.TWO":
		return newPainlessBigDecimal(big.NewInt(2), 0), nil
	case "BigDecimal.TEN":
		return newPainlessBigDecimal(big.NewInt(10), 0), nil
	case "BigInteger.ZERO":
		return newPainlessBigInteger(big.NewInt(0)), nil
	case "BigInteger.ONE":
		return newPainlessBigInteger(big.NewInt(1)), nil
	case "BigInteger.TWO":
		return newPainlessBigInteger(big.NewInt(2)), nil
	case "BigInteger.TEN":
		return newPainlessBigInteger(big.NewInt(10)), nil
	case "MathContext.UNLIMITED":
		return painlessMathContext{precision: 0, roundingMode: "HALF_UP"}, nil
	case "MathContext.DECIMAL32":
		return painlessMathContext{precision: 7, roundingMode: "HALF_EVEN"}, nil
	case "MathContext.DECIMAL64":
		return painlessMathContext{precision: 16, roundingMode: "HALF_EVEN"}, nil
	case "MathContext.DECIMAL128":
		return painlessMathContext{precision: 34, roundingMode: "HALF_EVEN"}, nil
	case "String.CASE_INSENSITIVE_ORDER":
		return &painlessComparator{kind: "caseInsensitive"}, nil
	case "RoundingMode.UP", "BigDecimal.ROUND_UP":
		return "UP", nil
	case "RoundingMode.DOWN", "BigDecimal.ROUND_DOWN":
		return "DOWN", nil
	case "RoundingMode.CEILING", "BigDecimal.ROUND_CEILING":
		return "CEILING", nil
	case "RoundingMode.FLOOR", "BigDecimal.ROUND_FLOOR":
		return "FLOOR", nil
	case "RoundingMode.HALF_UP", "BigDecimal.ROUND_HALF_UP":
		return "HALF_UP", nil
	case "RoundingMode.HALF_DOWN", "BigDecimal.ROUND_HALF_DOWN":
		return "HALF_DOWN", nil
	case "RoundingMode.HALF_EVEN", "BigDecimal.ROUND_HALF_EVEN":
		return "HALF_EVEN", nil
	case "RoundingMode.UNNECESSARY", "BigDecimal.ROUND_UNNECESSARY":
		return "UNNECESSARY", nil
	case "ChronoUnit.YEARS", "ChronoUnit.MONTHS", "ChronoUnit.WEEKS", "ChronoUnit.DAYS",
		"ChronoUnit.HALF_DAYS", "ChronoUnit.HOURS", "ChronoUnit.MINUTES", "ChronoUnit.SECONDS",
		"ChronoUnit.MILLIS", "ChronoUnit.MICROS", "ChronoUnit.NANOS",
		"ChronoUnit.DECADES", "ChronoUnit.CENTURIES", "ChronoUnit.MILLENNIA",
		"ChronoUnit.ERAS", "ChronoUnit.FOREVER":
		return strings.TrimPrefix(constRhs, "ChronoUnit."), nil
	case "Math.PI", "StrictMath.PI":
		return math.Pi, nil
	case "Math.E", "StrictMath.E":
		return math.E, nil
	case "Integer.MAX_VALUE":
		return int64(math.MaxInt32), nil
	case "Integer.MIN_VALUE":
		return int64(math.MinInt32), nil
	case "Long.MAX_VALUE":
		return int64(math.MaxInt64), nil
	case "Long.MIN_VALUE":
		return int64(math.MinInt64), nil
	case "Short.MAX_VALUE":
		return int64(math.MaxInt16), nil
	case "Short.MIN_VALUE":
		return int64(math.MinInt16), nil
	case "Byte.MAX_VALUE":
		return int64(math.MaxInt8), nil
	case "Byte.MIN_VALUE":
		return int64(math.MinInt8), nil
	case "Double.MAX_VALUE":
		return math.MaxFloat64, nil
	case "Double.MIN_VALUE":
		return math.SmallestNonzeroFloat64, nil
	case "Float.MAX_VALUE":
		return float64(math.MaxFloat32), nil
	case "Float.MIN_VALUE":
		return float64(math.SmallestNonzeroFloat32), nil
	case "Double.NaN", "Float.NaN":
		return math.NaN(), nil
	case "Double.POSITIVE_INFINITY", "Float.POSITIVE_INFINITY":
		return math.Inf(1), nil
	case "Double.NEGATIVE_INFINITY", "Float.NEGATIVE_INFINITY":
		return math.Inf(-1), nil
	case "Integer.SIZE", "Float.SIZE":
		return int64(32), nil
	case "Long.SIZE", "Double.SIZE":
		return int64(64), nil
	case "Short.SIZE", "Character.SIZE":
		return int64(16), nil
	case "Byte.SIZE":
		return int64(8), nil
	case "Integer.BYTES", "Float.BYTES":
		return int64(4), nil
	case "Long.BYTES", "Double.BYTES":
		return int64(8), nil
	case "Short.BYTES", "Character.BYTES":
		return int64(2), nil
	case "Byte.BYTES":
		return int64(1), nil
	case "Character.MIN_RADIX":
		return int64(2), nil
	case "Character.MAX_RADIX":
		return int64(36), nil
	case "Character.MIN_CODE_POINT", "Character.MIN_VALUE":
		return int64(0), nil
	case "Character.MAX_CODE_POINT":
		return int64(0x10FFFF), nil
	case "Character.MIN_SUPPLEMENTARY_CODE_POINT":
		return int64(0x010000), nil
	case "Character.MIN_HIGH_SURROGATE":
		return int64(0xD800), nil
	case "Character.MAX_HIGH_SURROGATE":
		return int64(0xDBFF), nil
	case "Character.MIN_LOW_SURROGATE":
		return int64(0xDC00), nil
	case "Character.MAX_LOW_SURROGATE", "Character.MAX_SURROGATE":
		return int64(0xDFFF), nil
	case "Character.MIN_SURROGATE":
		return int64(0xD800), nil
	case "Character.MAX_VALUE":
		return int64(0xFFFF), nil
	case "Pattern.UNIX_LINES":
		return int64(1), nil
	case "Pattern.CASE_INSENSITIVE":
		return int64(2), nil
	case "Pattern.COMMENTS":
		return int64(4), nil
	case "Pattern.MULTILINE":
		return int64(8), nil
	case "Pattern.LITERAL":
		return int64(16), nil
	case "Pattern.DOTALL":
		return int64(32), nil
	case "Pattern.UNICODE_CASE":
		return int64(64), nil
	case "Pattern.CANON_EQ":
		return int64(128), nil
	case "Pattern.UNICODE_CHARACTER_CLASS":
		return int64(256), nil
	case "DateTimeFormatter.ISO_LOCAL_DATE", "DateTimeFormatter.ISO_DATE":
		return "2006-01-02", nil
	case "DateTimeFormatter.BASIC_ISO_DATE":
		return "20060102", nil
	case "DateTimeFormatter.ISO_LOCAL_TIME", "DateTimeFormatter.ISO_TIME":
		return "15:04:05.999999999", nil
	case "DateTimeFormatter.ISO_LOCAL_DATE_TIME":
		return "2006-01-02T15:04:05", nil
	case "DateTimeFormatter.ISO_OFFSET_TIME":
		return "15:04:05Z07:00", nil
	case "DateTimeFormatter.ISO_OFFSET_DATE_TIME", "DateTimeFormatter.ISO_ZONED_DATE_TIME", "DateTimeFormatter.ISO_INSTANT", "DateTimeFormatter.ISO_DATE_TIME":
		return time.RFC3339Nano, nil
	case "ZoneOffset.UTC":
		return "Z", nil
	case "ZoneOffset.MIN":
		return "-18:00", nil
	case "ZoneOffset.MAX":
		return "+18:00", nil
	case "OffsetTime.MIN":
		ot, _ := newPainlessOffsetTime(0, 0, 0, 0, -18*3600)
		return ot, nil
	case "OffsetTime.MAX":
		ot, _ := newPainlessOffsetTime(23, 59, 59, 999999999, 18*3600)
		return ot, nil
	case "DayOfWeek.MONDAY", "DayOfWeek.TUESDAY", "DayOfWeek.WEDNESDAY", "DayOfWeek.THURSDAY", "DayOfWeek.FRIDAY", "DayOfWeek.SATURDAY", "DayOfWeek.SUNDAY":
		return strings.TrimPrefix(constRhs, "DayOfWeek."), nil
	case "Month.JANUARY", "Month.FEBRUARY", "Month.MARCH", "Month.APRIL", "Month.MAY", "Month.JUNE", "Month.JULY", "Month.AUGUST", "Month.SEPTEMBER", "Month.OCTOBER", "Month.NOVEMBER", "Month.DECEMBER":
		return strings.TrimPrefix(constRhs, "Month."), nil
	case "StandardCharsets.UTF_8":
		return "UTF-8", nil
	case "StandardCharsets.US_ASCII":
		return "US-ASCII", nil
	case "StandardCharsets.ISO_8859_1":
		return "ISO-8859-1", nil
	case "StandardCharsets.UTF_16":
		return "UTF-16", nil
	case "StandardCharsets.UTF_16BE":
		return "UTF-16BE", nil
	case "StandardCharsets.UTF_16LE":
		return "UTF-16LE", nil
	}
	if strings.HasPrefix(constRhs, "ChronoField.") {
		return painlessChronoField(strings.TrimPrefix(constRhs, "ChronoField.")), nil
	}
	if strings.HasPrefix(constRhs, "IsoFields.") {
		return constRhs, nil
	}
	if strings.HasPrefix(constRhs, "java.time.temporal.IsoFields.") {
		return "IsoFields." + strings.TrimPrefix(constRhs, "java.time.temporal.IsoFields."), nil
	}
	if strings.HasPrefix(constRhs, "TextStyle.") {
		return strings.TrimPrefix(constRhs, "TextStyle."), nil
	}
	if strings.HasPrefix(constRhs, "Locale.") {
		return strings.TrimPrefix(constRhs, "Locale."), nil
	}
	if strings.HasPrefix(rhs, "[") && strings.HasSuffix(rhs, "]") && findMatchingDelimiter(rhs, 0, '[', ']') == len(rhs)-1 {
		inner := strings.TrimSpace(rhs[1 : len(rhs)-1])
		if inner == ":" {
			return map[string]any{}, nil
		}
		if inner == "" {
			return newEmptyPainlessSlice(), nil
		}
		if inner != "" {
			items := splitTopLevelCommaPainless(inner)
			firstColon := -1
			firstQ := -1
			if len(items) > 0 {
				firstColon = findTopLevelOpPainless(items[0], ":")
				firstQ = findTopLevelOpPainless(items[0], "?")
			}
			if firstColon > 0 && (firstQ < 0 || firstQ > firstColon) {
				mOut := make(map[string]any, len(items))
				for _, entry := range items {
					cIdx := findTopLevelOpPainless(entry, ":")
					if cIdx <= 0 {
						continue
					}
					kVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(entry[:cIdx]), params, depth+1)
					if err != nil {
						return nil, err
					}
					vVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(entry[cIdx+1:]), params, depth+1)
					if err != nil {
						return nil, err
					}
					mOut[fmt.Sprintf("%v", kVal)] = vVal
				}
				return mOut, nil
			}
			listOut := make([]any, 0, len(items))
			for _, itemExpr := range items {
				vVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(itemExpr), params, depth+1)
				if err != nil {
					return nil, err
				}
				listOut = append(listOut, vVal)
			}
			return listOut, nil
		}
	}
	if (strings.HasPrefix(rhs, "'") && strings.HasSuffix(rhs, "'")) ||
		(strings.HasPrefix(rhs, `"`) && strings.HasSuffix(rhs, `"`)) {
		if len(rhs) >= 2 {
			return unescapePainlessString(rhs[1 : len(rhs)-1]), nil
		}
	}
	numStr := stripNumericUnderscoresPainless(rhs)
	if v, ok := parseHexOrBinaryIntLiteralPainless(numStr); ok {
		return v, nil
	}
	var numSuffix byte
	if reNumericLiteralSuffix.MatchString(numStr) {
		numSuffix = numStr[len(numStr)-1]
		numStr = numStr[:len(numStr)-1]
	}
	if strings.HasPrefix(numStr, ".") && len(numStr) > 1 && numStr[1] >= '0' && numStr[1] <= '9' {
		numStr = "0" + numStr
	} else if strings.HasPrefix(numStr, "-.") && len(numStr) > 2 && numStr[2] >= '0' && numStr[2] <= '9' {
		numStr = "-0." + numStr[2:]
	}
	dec := json.NewDecoder(strings.NewReader(numStr))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err == nil && strings.TrimSpace(numStr[dec.InputOffset():]) == "" {
		if jn, ok := parsed.(json.Number); ok {
			if numSuffix == 'f' || numSuffix == 'F' {
				if fv, err := jn.Float64(); err == nil {
					return float64(float32(fv)), nil
				}
			}
			if numSuffix == 'd' || numSuffix == 'D' {
				if fv, err := jn.Float64(); err == nil {
					return fv, nil
				}
			}
			if iv, err := jn.Int64(); err == nil {
				return iv, nil
			}
			if fv, err := jn.Float64(); err == nil {
				return fv, nil
			}
		}
		return parsed, nil
	}
	if rhs == "ctx" && (params == nil || params["ctx"] == nil) && sourceMap != nil {
		if isUpdateOrUBQCtxGuardActiveRound61(params) {
			return map[string]any{"_source": sourceMap}, nil
		}
		return sourceMap, nil
	}
	if rhs == "_source" && (params == nil || params["_source"] == nil) && sourceMap != nil {
		if rawSrc, ok := rawSourceFromSourceMapPainless(sourceMap); ok {
			return rawSrc, nil
		}
		return sourceMap, nil
	}
	if reIdentOnly.MatchString(rhs) && params != nil && rhs != "params" && rhs != "ctx" && rhs != "doc" && rhs != "_source" {
		if oos, ok := params["__out_of_scope_vars"].(map[string]bool); ok && oos[rhs] {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("Variable [%s] is not defined", rhs)}
		}
		if params["__in_user_func"] == true {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("Variable [%s] is not defined", rhs)}
		}
	}
	return rhs, nil
}

func matchTrailingMethodCallPainless(s, mName string) (recExpr, argExpr string, ok bool) {
	rec, arg, _, matched := matchTrailingMethodCallWithNullSafePainless(s, mName)
	return rec, arg, matched
}

func splitTopLevelCommaPainless(s string) []string {
	var parts []string
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	lastStart := 0
	for i := 0; i < len(s); i++ {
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
		case ',':
			if depth == 0 {
				parts = append(parts, s[lastStart:i])
				lastStart = i + 1
			}
		}
	}
	if strings.TrimSpace(s[lastStart:]) != "" {
		parts = append(parts, s[lastStart:])
	}
	return parts
}

func unescapePainlessString(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			case '\'':
				sb.WriteByte('\'')
			case '"':
				sb.WriteByte('"')
			case '\\':
				sb.WriteByte('\\')
			case 'u':
				if dec, nextIdx, ok := tryDecodeUnicodeEscapeRound59(s, i); ok {
					sb.WriteString(dec)
					i = nextIdx
				} else {
					sb.WriteByte('\\')
					sb.WriteByte('u')
				}
			default:
				sb.WriteByte('\\')
				sb.WriteByte(s[i])
			}
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func isHexDigitBytePainless(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func stripNumericUnderscoresPainless(s string) string {
	if !strings.Contains(s, "_") {
		return s
	}
	t := strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+")
	if len(t) == 0 || ((t[0] < '0' || t[0] > '9') && t[0] != '.') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '_' {
			if i > 0 && i+1 < len(s) && isHexDigitBytePainless(s[i-1]) && isHexDigitBytePainless(s[i+1]) {
				continue
			}
			return s
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func stripConstructorGenericsPainless(s string) string {
	if !strings.Contains(s, "new ") || !strings.Contains(s, "<") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			out.WriteByte(s[i])
			continue
		}
		if strings.HasPrefix(s[i:], "new ") && (i == 0 || !isIdentByte(s[i-1])) {
			j := i + 4
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			clsStart := j
			for j < len(s) && (isIdentByte(s[j]) || s[j] == '.') {
				j++
			}
			if j > clsStart {
				k := j
				for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
					k++
				}
				if k < len(s) && s[k] == '<' {
					closeAngle := findMatchingDelimiter(s, k, '<', '>')
					if closeAngle > k {
						afterAngle := strings.TrimSpace(s[closeAngle+1:])
						if strings.HasPrefix(afterAngle, "(") {
							out.WriteString(s[i:j])
							i = closeAngle
							continue
						}
					}
				}
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func evalCollectionConstructorPainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	if strings.HasPrefix(rhs, "(new ") {
		closeOuter := findMatchingDelimiter(rhs, 0, '(', ')')
		if closeOuter > 0 {
			outerTail := strings.TrimSpace(rhs[closeOuter+1:])
			if outerTail == "" || strings.HasPrefix(outerTail, ".") || strings.HasPrefix(outerTail, "?.") || strings.HasPrefix(outerTail, "[") {
				innerVal, ok, err := evalCollectionConstructorPainless(sourceMap, strings.TrimSpace(rhs[1:closeOuter]), params, depth+1)
				if err != nil || !ok {
					return innerVal, ok, err
				}
				if outerTail == "" {
					return innerVal, true, nil
				}
				tmpKey := fmt.Sprintf("__painless_new_tmp_%d", depth)
				prevTmp, hadTmp := params[tmpKey]
				params[tmpKey] = innerVal
				val, err := evalRHSExprDepth(sourceMap, expandDynamicBrackets(tmpKey+outerTail, sourceMap, params, depth+1), params, depth+1)
				if hadTmp {
					params[tmpKey] = prevTmp
				} else {
					delete(params, tmpKey)
				}
				return val, true, err
			}
		}
	}
	if !strings.HasPrefix(rhs, "new ") {
		return nil, false, nil
	}
	rest := strings.TrimSpace(rhs[4:])
	idx := 0
	for idx < len(rest) && (isIdentByte(rest[idx]) || rest[idx] == '.') {
		idx++
	}
	if idx == 0 {
		return nil, false, nil
	}
	clsName := rest[:idx]
	if lastDot := strings.LastIndexByte(clsName, '.'); lastDot >= 0 {
		clsName = clsName[lastDot+1:]
	}
	remAfterType := strings.TrimSpace(rest[idx:])
	if strings.HasPrefix(remAfterType, "<") {
		closeAngle := findMatchingDelimiter(remAfterType, 0, '<', '>')
		if closeAngle >= 0 {
			remAfterType = strings.TrimSpace(remAfterType[closeAngle+1:])
		}
	}
	if strings.HasPrefix(remAfterType, "[") {
		return evalNewArrayConstructorPainless(sourceMap, clsName, remAfterType, params, depth)
	}
	isList := false
	isSet := false
	isMap := false
	isStringBuilder := false
	isString := false
	isBigDecimal := false
	isBigInteger := false
	isMathContext := false
	isBitSet := false
	isStringJoiner := false
	isUUID := false
	isRound54Ctor := false
	var userCls *painlessUserClass
	switch clsName {
	case "ArrayList", "LinkedList", "ArrayDeque", "PriorityQueue":
		isList = true
	case "HashSet", "LinkedHashSet", "TreeSet":
		isSet = true
	case "HashMap", "LinkedHashMap", "TreeMap":
		isMap = true
	case "StringBuilder", "StringBuffer":
		isStringBuilder = true
	case "String":
		isString = true
	case "BigDecimal":
		isBigDecimal = true
	case "BigInteger":
		isBigInteger = true
	case "MathContext":
		isMathContext = true
	case "BitSet":
		isBitSet = true
	case "StringJoiner":
		isStringJoiner = true
	case "UUID":
		isUUID = true
	case "IntSummaryStatistics", "LongSummaryStatistics", "DoubleSummaryStatistics", "URI", "URL", "Locale":
		isRound54Ctor = true
	default:
		if b := getOrInitEvalBudget(params); b != nil && b.userClasses != nil {
			userCls = b.userClasses[clsName]
		}
		if userCls == nil {
			return nil, false, nil
		}
	}
	rem := remAfterType
	if !strings.HasPrefix(rem, "(") {
		return nil, false, nil
	}
	closeParen := findMatchingDelimiter(rem, 0, '(', ')')
	if closeParen < 0 {
		return nil, false, nil
	}
	argStr := strings.TrimSpace(rem[1:closeParen])
	tail := strings.TrimSpace(rem[closeParen+1:])
	if tail != "" && !strings.HasPrefix(tail, ".") && !strings.HasPrefix(tail, "?.") {
		return nil, false, nil
	}

	var ctorVal any
	if isRound54Ctor {
		v, handled, err := evalRound54ConstructorPainless(clsName, argStr, sourceMap, params, depth+1)
		if err != nil {
			return nil, true, err
		}
		if !handled {
			return nil, false, nil
		}
		ctorVal = v
	} else if isString {
		if argStr == "" {
			ctorVal = ""
		} else {
			cArgs := splitTopLevelCommaPainless(argStr)
			arg0Val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if len(cArgs) == 1 {
				switch tv := arg0Val.(type) {
				case nil:
					ctorVal = ""
				case *painlessStringBuilder:
					if tv == nil {
						ctorVal = ""
					} else {
						ctorVal = tv.buf
					}
				case string:
					ctorVal = tv
				case []any:
					allStrings := len(tv) > 0
					for _, el := range tv {
						if _, okS := el.(string); !okS {
							allStrings = false
							break
						}
					}
					if allStrings {
						var sb strings.Builder
						for _, el := range tv {
							sb.WriteString(el.(string))
						}
						ctorVal = sb.String()
					} else {
						ctorVal = string(toBytesPainless(tv))
					}
				default:
					ctorVal = fmt.Sprintf("%v", tv)
				}
			} else if len(cArgs) == 2 {
				if _, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1); err != nil {
					return nil, true, err
				}
				ctorVal = string(toBytesPainless(arg0Val))
			} else {
				offVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
				if err != nil {
					return nil, true, err
				}
				lenVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[2]), params, depth+1)
				if err != nil {
					return nil, true, err
				}
				if len(cArgs) >= 4 {
					if _, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[3]), params, depth+1); err != nil {
						return nil, true, err
					}
				}
				offF, _ := toFloat64(offVal)
				lenF, _ := toFloat64(lenVal)
				off, ln := int(offF), int(lenF)
				if arr, isArr := arg0Val.([]any); isArr && len(arr) > 0 {
					allStrings := true
					for _, el := range arr {
						if _, okS := el.(string); !okS {
							allStrings = false
							break
						}
					}
					if allStrings {
						if off < 0 {
							off = 0
						}
						if off > len(arr) {
							off = len(arr)
						}
						end := off + ln
						if end < off {
							end = off
						}
						if end > len(arr) {
							end = len(arr)
						}
						var sb strings.Builder
						for _, el := range arr[off:end] {
							sb.WriteString(el.(string))
						}
						ctorVal = sb.String()
					}
				}
				if ctorVal == nil {
					rawBytes := toBytesPainless(arg0Val)
					if off < 0 {
						off = 0
					}
					if off > len(rawBytes) {
						off = len(rawBytes)
					}
					end := off + ln
					if end < off {
						end = off
					}
					if end > len(rawBytes) {
						end = len(rawBytes)
					}
					ctorVal = string(rawBytes[off:end])
				}
			}
		}
	} else if isStringBuilder {
		sb := &painlessStringBuilder{}
		if argStr != "" {
			argVal, err := evalRHSExprDepth(sourceMap, argStr, params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if !isNumericValuePainless(argVal) && argVal != nil {
				s := fmt.Sprintf("%v", argVal)
				if len(s) > MaxPainlessStringBytes {
					s = s[:MaxPainlessStringBytes]
				}
				sb.buf = s
			}
		}
		ctorVal = sb
	} else if isList || isSet {
		outSlice := newEmptyPainlessSlice()
		if argStr != "" {
			cArgs := splitTopLevelCommaPainless(argStr)
			if len(cArgs) == 1 {
				var argVal any
				expArg := strings.TrimSpace(expandDynamicBrackets(argStr, sourceMap, params, depth+1))
				if (strings.HasPrefix(expArg, "doc.") || strings.HasPrefix(expArg, "doc?.")) &&
					!strings.HasSuffix(expArg, ".value") && !strings.Contains(expArg, ".value.") && !strings.Contains(expArg, ".values.") && !strings.Contains(expArg, "(") {
					docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(expArg, "doc?."), "doc."), ".values")
					argVal = resolveDocValuesSlice(sourceMap, docPath)
				} else {
					var err error
					argVal, err = evalRHSExprDepth(sourceMap, argStr, params, depth+1)
					if err != nil {
						return nil, true, err
					}
				}
				if srcSlice, ok := argVal.([]any); ok {
					if isSet {
						capHint := len(srcSlice)
						if capHint == 0 {
							capHint = 1
						}
						outSlice = make([]any, 0, capHint)
						for _, item := range srcSlice {
							seen := false
							for _, ex := range outSlice {
								if painlessJavaObjectEquals(item, ex) {
									seen = true
									break
								}
							}
							if !seen {
								outSlice = append(outSlice, item)
							}
						}
					} else {
						if len(srcSlice) == 0 {
							outSlice = newEmptyPainlessSlice()
						} else {
							outSlice = make([]any, len(srcSlice))
							copy(outSlice, srcSlice)
						}
					}
				}
			}
		}
		if (clsName == "TreeSet" || clsName == "PriorityQueue") && len(outSlice) > 1 {
			_ = sortPainlessSliceInPlace(outSlice, "", sourceMap, params, depth+1)
		}
		if isSet {
			outSlice = markSetSliceRound59(getOrInitEvalBudget(params), outSlice)
		}
		ctorVal = outSlice
	} else if isUUID {
		uArgs := splitTopLevelCommaPainless(argStr)
		if len(uArgs) < 2 {
			return nil, true, &painlessExceptionError{exType: "IllegalArgumentException", message: "UUID(long, long) requires 2 arguments"}
		}
		msbVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(uArgs[0]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		lsbVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(uArgs[1]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		msb, _ := toInt64Painless(msbVal)
		lsb, _ := toInt64Painless(lsbVal)
		uMsb := uint64(msb) // #nosec G115 -- intentional 64-bit UUID MSB bit pattern
		uLsb := uint64(lsb) // #nosec G115 -- intentional 64-bit UUID LSB bit pattern
		ctorVal = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
			(uMsb>>32)&0xffffffff,
			(uMsb>>16)&0xffff,
			uMsb&0xffff,
			(uLsb>>48)&0xffff,
			uLsb&0xffffffffffff,
		)
	} else if isMap {
		outMap := map[string]any{}
		if argStr != "" {
			mArgs := splitTopLevelCommaPainless(argStr)
			if len(mArgs) == 1 {
				argVal, err := evalRHSExprDepth(sourceMap, argStr, params, depth+1)
				if err != nil {
					return nil, true, err
				}
				if srcMap, ok := argVal.(map[string]any); ok {
					outMap = make(map[string]any, len(srcMap))
					for k, v := range srcMap {
						outMap[k] = v
					}
				}
			}
		}
		ctorVal = outMap
	} else if isBigDecimal {
		if argStr == "" {
			ctorVal = newPainlessBigDecimal(big.NewInt(0), 0)
		} else {
			cArgs := splitTopLevelCommaPainless(argStr)
			arg0Val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if bi, isBI := arg0Val.(*painlessBigInteger); isBI && bi != nil && len(cArgs) >= 2 {
				arg1Val, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
				if err1 != nil {
					return nil, true, err1
				}
				if mc, isMC := arg1Val.(painlessMathContext); isMC {
					bd, mcErr := applyMathContextPainless(newPainlessBigDecimal(bi.val, 0), mc)
					if mcErr != nil {
						return nil, true, mcErr
					}
					ctorVal = bd
				} else if sc64, errSc := extractInt64BoundArgPainless(arg1Val); errSc == nil {
					if err := checkBigIntBitsPainless(bi.val); err != nil {
						return nil, true, err
					}
					if sc64 < -int64(maxBigDecimalScale) || sc64 > int64(maxBigDecimalScale) {
						return nil, true, &painlessExceptionError{
							exType:  "ArithmeticException",
							message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", sc64, maxBigDecimalScale, maxBigDecimalScale),
						}
					}
					bd := newPainlessBigDecimal(bi.val, int(sc64))
					if len(cArgs) >= 3 {
						arg2Val, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[2]), params, depth+1)
						if err2 != nil {
							return nil, true, err2
						}
						if mc, isMC := arg2Val.(painlessMathContext); isMC {
							var mcErr error
							bd, mcErr = applyMathContextPainless(bd, mc)
							if mcErr != nil {
								return nil, true, mcErr
							}
						}
					}
					ctorVal = bd
				} else {
					return nil, true, errSc
				}
			}
			if ctorVal == nil {
				bd, bdErr := parsePainlessBigDecimalChecked(arg0Val)
				if bdErr != nil {
					return nil, true, bdErr
				}
				if bd == nil {
					return nil, true, &painlessExceptionError{
						exType:  "NumberFormatException",
						message: fmt.Sprintf("For input string: %q", fmt.Sprintf("%v", arg0Val)),
					}
				}
				if len(cArgs) >= 2 {
					arg1Val, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
					if err1 != nil {
						return nil, true, err1
					}
					if mc, isMC := arg1Val.(painlessMathContext); isMC {
						var mcErr error
						bd, mcErr = applyMathContextPainless(bd, mc)
						if mcErr != nil {
							return nil, true, mcErr
						}
					}
				}
				ctorVal = bd
			}
		}
	} else if isBigInteger {
		cArgs := splitTopLevelCommaPainless(argStr)
		if len(cArgs) == 0 {
			ctorVal = newPainlessBigInteger(big.NewInt(0))
		} else {
			arg0Val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, isArr := arg0Val.([]any); isArr && len(cArgs) == 1 {
				if len(arr) == 0 {
					return nil, true, &painlessExceptionError{exType: "NumberFormatException", message: "Zero length BigInteger"}
				}
				bi, biErr := newPainlessBigIntegerFromBytesChecked(toBytesPainless(arr))
				if biErr != nil {
					return nil, true, biErr
				}
				ctorVal = bi
			} else {
				radix := 10
				if len(cArgs) >= 2 {
					rVal, rErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
					if rErr != nil {
						return nil, true, rErr
					}
					if rv, okR := toInt64Painless(rVal); okR {
						radix = int(rv)
					}
				}
				if radix < 2 || radix > 36 {
					return nil, true, &painlessExceptionError{exType: "NumberFormatException", message: fmt.Sprintf("Radix out of range: %d", radix)}
				}
				s := strings.TrimSpace(fmt.Sprintf("%v", arg0Val))
				if s == "" {
					return nil, true, &painlessExceptionError{exType: "NumberFormatException", message: "Zero length BigInteger"}
				}
				trimmedBI := strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(s, "-"), "+"), "0")
				if len(trimmedBI) > maxBigIntBits+2 {
					return nil, true, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigInteger precision exceeds maximum bit length (%d bits)", maxBigIntBits),
					}
				}
				bi := new(big.Int)
				if _, ok := bi.SetString(s, radix); !ok {
					return nil, true, &painlessExceptionError{exType: "NumberFormatException", message: fmt.Sprintf("For input string: %q", s)}
				}
				if err := checkBigIntBitsPainless(bi); err != nil {
					return nil, true, err
				}
				ctorVal = newPainlessBigInteger(bi)
			}
		}
	} else if isMathContext {
		cArgs := splitTopLevelCommaPainless(argStr)
		prec := 0
		mode := "HALF_UP"
		if len(cArgs) >= 1 {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[0]), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			if pv, okP := toInt64Painless(v0); okP {
				if pv < 0 {
					return nil, true, &painlessExceptionError{exType: "IllegalArgumentException", message: "Digits < 0"}
				}
				prec = int(pv)
			} else if s0, isS := v0.(string); isS {
				for _, f := range strings.Fields(s0) {
					if strings.HasPrefix(f, "precision=") {
						prec, _ = strconv.Atoi(strings.TrimPrefix(f, "precision="))
					} else if strings.HasPrefix(f, "roundingMode=") {
						mode = normalizeRoundingModePainless(strings.TrimPrefix(f, "roundingMode="))
					}
				}
			}
		}
		if len(cArgs) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
			if err1 != nil {
				return nil, true, err1
			}
			mode = normalizeRoundingModePainless(fmt.Sprintf("%v", v1))
		}
		ctorVal = painlessMathContext{precision: prec, roundingMode: mode}
	} else if isBitSet {
		if argStr != "" {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(argStr), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			nbits, errN := extractInt64BoundArgPainless(v0)
			if errN != nil {
				return nil, true, errN
			}
			if nbits < 0 {
				return nil, true, &painlessExceptionError{exType: "NegativeArraySizeException", message: fmt.Sprintf("nbits < 0: %d", nbits)}
			}
			if nbits > int64(maxBitSetBits) {
				return nil, true, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("BitSet size %d exceeds maximum (%d bits)", nbits, maxBitSetBits)}
			}
		}
		ctorVal = &painlessBitSet{}
	} else if isStringJoiner {
		cArgs := splitTopLevelCommaPainless(argStr)
		sj := &painlessStringJoiner{}
		if len(cArgs) >= 1 {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[0]), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			if v0 == nil {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "The delimiter must not be null"}
			}
			sj.delim = fmt.Sprintf("%v", v0)
		}
		if len(cArgs) >= 3 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[1]), params, depth+1)
			if err1 != nil {
				return nil, true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(cArgs[2]), params, depth+1)
			if err2 != nil {
				return nil, true, err2
			}
			if v1 == nil || v2 == nil {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "The prefix and suffix must not be null"}
			}
			sj.prefix = fmt.Sprintf("%v", v1)
			sj.suffix = fmt.Sprintf("%v", v2)
		}
		ctorVal = sj
	} else if userCls != nil {
		uObj, err := instantiateUserClassPainless(userCls, argStr, sourceMap, params, depth+1)
		if err != nil {
			return nil, true, err
		}
		ctorVal = uObj
	}

	if tail != "" {
		prevTmp, hadTmp := params["__ctor_res"]
		params["__ctor_res"] = ctorVal
		res, err := evalRHSExprDepth(sourceMap, "__ctor_res"+tail, params, depth+1)
		if hadTmp {
			params["__ctor_res"] = prevTmp
		} else {
			delete(params, "__ctor_res")
		}
		return res, true, err
	}
	return ctorVal, true, nil
}

func defaultZeroForJavaArrayTypePainless(clsName string) any {
	switch clsName {
	case "int", "long", "short", "byte", "char":
		return int64(0)
	case "double", "float":
		return float64(0)
	case "boolean":
		return false
	default:
		return nil
	}
}

func allocMultiDimArrayPainless(dims []int, hasTrailingEmptyDim bool, clsName string, budget *evalBudget) ([]any, error) {
	if len(dims) == 0 {
		return newEmptyPainlessSlice(), nil
	}
	n := dims[0]
	if n < 0 {
		return nil, &painlessExceptionError{exType: "NegativeArraySizeException", message: strconv.Itoa(n)}
	}
	if n > MaxPainlessSliceItems {
		return nil, fmt.Errorf("painless array size %d exceeds maximum (%d)", n, MaxPainlessSliceItems)
	}
	if err := recordAllocatedElementsRound61(budget, n); err != nil {
		return nil, err
	}
	var out []any
	if n == 0 {
		out = newEmptyPainlessSlice()
	} else {
		out = make([]any, n)
	}
	if len(dims) == 1 {
		if hasTrailingEmptyDim {
			return out, nil
		}
		defVal := defaultZeroForJavaArrayTypePainless(clsName)
		for i := 0; i < n; i++ {
			if budget != nil {
				if err := budget.step(); err != nil {
					return nil, err
				}
			}
			out[i] = defVal
		}
		return out, nil
	}
	for i := 0; i < n; i++ {
		if budget != nil {
			if err := budget.step(); err != nil {
				return nil, err
			}
		}
		sub, err := allocMultiDimArrayPainless(dims[1:], hasTrailingEmptyDim, clsName, budget)
		if err != nil {
			return nil, err
		}
		out[i] = sub
	}
	return out, nil
}

func evalArrayBraceInitializerPainless(sourceMap map[string]any, braceExpr string, clsName string, dimDepth int, params map[string]any, depth int) ([]any, error) {
	braceExpr = strings.TrimSpace(braceExpr)
	if len(braceExpr) < 2 || braceExpr[0] != '{' || braceExpr[len(braceExpr)-1] != '}' {
		return newEmptyPainlessSlice(), nil
	}
	inner := strings.TrimSpace(braceExpr[1 : len(braceExpr)-1])
	if inner == "" {
		return newEmptyPainlessSlice(), nil
	}
	parts := splitTopLevelCommaPainless(inner)
	if len(parts) > 0 && strings.TrimSpace(parts[len(parts)-1]) == "" {
		parts = parts[:len(parts)-1]
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		ps := strings.TrimSpace(p)
		if strings.HasPrefix(ps, "{") && strings.HasSuffix(ps, "}") {
			sub, err := evalArrayBraceInitializerPainless(sourceMap, ps, clsName, dimDepth-1, params, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, sub)
			continue
		}
		val, err := evalRHSExprDepth(sourceMap, ps, params, depth+1)
		if err != nil {
			return nil, err
		}
		if dimDepth <= 1 {
			switch clsName {
			case "int", "long", "short", "byte", "Integer", "Long", "Short", "Byte":
				if f, ok := toFloat64(val); ok {
					val = int64(f)
				}
			case "double", "float", "Double", "Float":
				if f, ok := toFloat64(val); ok {
					val = f
				}
			}
		}
		out = append(out, val)
	}
	return out, nil
}

func evalNewArrayConstructorPainless(sourceMap map[string]any, clsName string, rem string, params map[string]any, depth int) (any, bool, error) {
	pos := 0
	var dimExprs []string
	seenEmptyDim := false
	totalDims := 0
	for pos < len(rem) {
		for pos < len(rem) && (rem[pos] == ' ' || rem[pos] == '\t') {
			pos++
		}
		if pos >= len(rem) || rem[pos] != '[' {
			break
		}
		closeBr := findMatchingDelimiter(rem, pos, '[', ']')
		if closeBr < 0 {
			return nil, false, nil
		}
		dimInner := strings.TrimSpace(rem[pos+1 : closeBr])
		totalDims++
		if dimInner == "" {
			seenEmptyDim = true
		} else if !seenEmptyDim {
			dimExprs = append(dimExprs, dimInner)
		} else {
			// A non-empty bracket after an empty dimension bracket is chained indexing on the newly created array
			break
		}
		pos = closeBr + 1
	}
	if totalDims == 0 {
		return nil, false, nil
	}
	afterDims := strings.TrimSpace(rem[pos:])
	var arrVal any
	var tail string
	if strings.HasPrefix(afterDims, "{") {
		closeBrace := findMatchingDelimiter(afterDims, 0, '{', '}')
		if closeBrace < 0 {
			return nil, false, nil
		}
		initList, err := evalArrayBraceInitializerPainless(sourceMap, afterDims[:closeBrace+1], clsName, totalDims, params, depth+1)
		if err != nil {
			return nil, true, err
		}
		arrVal = tagMultiDimArraySliceRound59(getOrInitEvalBudget(params), initList, clsName, totalDims)
		tail = strings.TrimSpace(afterDims[closeBrace+1:])
	} else {
		if len(dimExprs) == 0 {
			return nil, false, nil
		}
		dims := make([]int, len(dimExprs))
		for i, de := range dimExprs {
			dv, err := evalRHSExprDepth(sourceMap, de, params, depth+1)
			if err != nil {
				return nil, true, err
			}
			f, ok := toFloat64(dv)
			if !ok {
				return nil, false, nil
			}
			dims[i] = int(f)
		}
		budget := getOrInitEvalBudget(params)
		allocSlice, err := allocMultiDimArrayPainless(dims, seenEmptyDim, clsName, budget)
		if err != nil {
			return nil, true, err
		}
		arrVal = tagMultiDimArraySliceRound59(budget, allocSlice, clsName, totalDims)
		tail = afterDims
	}
	if tail != "" {
		if !strings.HasPrefix(tail, ".") && !strings.HasPrefix(tail, "?.") && !strings.HasPrefix(tail, "[") {
			return nil, false, nil
		}
		prevTmp, hadTmp := params["__ctor_res"]
		params["__ctor_res"] = arrVal
		res, err := evalRHSExprDepth(sourceMap, expandDynamicBrackets("__ctor_res"+tail, sourceMap, params, depth+1), params, depth+1)
		if hadTmp {
			params["__ctor_res"] = prevTmp
		} else {
			delete(params, "__ctor_res")
		}
		return res, true, err
	}
	return arrVal, true, nil
}

func hasTopLevelBooleanOrRegexOp(s string) bool {
	s = stripConstructorGenericsPainless(s)
	if strings.HasPrefix(s, "!") && !strings.HasPrefix(s, "!=") {
		if opIdx, _ := findTopLevelAddSub(s); opIdx < 0 {
			return true
		}
	}
	if len(splitTopLevelCondOp(s, "||")) > 1 || len(splitTopLevelCondOp(s, "&&")) > 1 {
		return true
	}
	for _, op := range []string{"==~", "=~", "!~", "===", "!==", "==", "!=", ">=", "<=", ">", "<", " instanceof "} {
		if findTopLevelOpPainless(s, op) > 0 {
			return true
		}
	}
	return false
}

func isPrimitiveTypeCastKeyword(s string) bool {
	s = strings.TrimSpace(s)
	for strings.HasSuffix(s, "[]") {
		s = strings.TrimSpace(strings.TrimSuffix(s, "[]"))
	}
	switch s {
	case "int", "long", "double", "float", "short", "byte", "char", "String", "boolean",
		"Integer", "Long", "Double", "Float", "Short", "Byte", "Character", "Boolean",
		"def", "Object", "List", "Map", "Set", "Collection", "Number":
		return true
	}
	return false
}

func splitLeadingTypeCastPainless(s string) (castType, rest string, ok bool) {
	if !strings.HasPrefix(s, "(") {
		return "", "", false
	}
	closeP := findMatchingDelimiter(s, 0, '(', ')')
	if closeP <= 1 || closeP >= len(s)-1 {
		return "", "", false
	}
	cand := strings.TrimSpace(s[1:closeP])
	if !isPrimitiveTypeCastKeyword(cand) {
		return "", "", false
	}
	tail := strings.TrimSpace(s[closeP+1:])
	if tail == "" {
		return "", "", false
	}
	return cand, tail, true
}

func isCastPrefixOnly(prev string) bool {
	cur := strings.TrimSpace(prev)
	strippedAny := false
	for strings.HasSuffix(cur, ")") {
		openIdx := -1
		for i := len(cur) - 2; i >= 0; i-- {
			if cur[i] == '(' && findMatchingDelimiter(cur, i, '(', ')') == len(cur)-1 {
				openIdx = i
				break
			}
		}
		if openIdx < 0 || !isPrimitiveTypeCastKeyword(strings.TrimSpace(cur[openIdx+1:len(cur)-1])) {
			break
		}
		strippedAny = true
		cur = strings.TrimSpace(cur[:openIdx])
	}
	if !strippedAny {
		return false
	}
	if cur == "" {
		return true
	}
	lastChar := cur[len(cur)-1]
	return lastChar == '+' || lastChar == '-' || lastChar == '*' || lastChar == '/' || lastChar == '%' ||
		lastChar == '(' || lastChar == ',' || lastChar == '?' || lastChar == ':' || lastChar == '=' ||
		lastChar == '<' || lastChar == '>' || lastChar == '!' || lastChar == '~' || lastChar == '&' || lastChar == '|' || lastChar == '^'
}

func findTopLevelAddSub(expr string) (int, bool) {
	inQuotes := byte(0)
	inRegexClass := false
	depth := 0
	lastIdx := -1
	lastIsAdd := false
	for i := 0; i < len(expr); i++ {
		if stepQuoteState(expr, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := expr[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '+', '-':
			if depth == 0 && i > 0 {
				if (i+1 < len(expr) && expr[i+1] == c) || expr[i-1] == c {
					continue
				}
				if (expr[i-1] == 'e' || expr[i-1] == 'E') && i >= 2 && ((expr[i-2] >= '0' && expr[i-2] <= '9') || expr[i-2] == '.') {
					continue
				}
				prev := strings.TrimSpace(expr[:i])
				if len(prev) > 0 && !isCastPrefixOnly(prev) {
					lastChar := prev[len(prev)-1]
					isPostfixIncDec := (lastChar == '+' || lastChar == '-') && len(prev) >= 3 && prev[len(prev)-2] == lastChar &&
						isBracketReceiverByte(prev[len(prev)-3])
					if (isPostfixIncDec || (lastChar != '+' && lastChar != '-')) && lastChar != '*' && lastChar != '/' && lastChar != '%' && lastChar != '(' &&
						lastChar != ',' && lastChar != '?' && lastChar != ':' && lastChar != '=' && lastChar != '<' && lastChar != '>' && lastChar != '!' && lastChar != '~' &&
						lastChar != '&' && lastChar != '|' && lastChar != '^' {
						lastIdx = i
						lastIsAdd = c == '+'
					}
				}
			}
		}
	}
	return lastIdx, lastIsAdd
}

func findTopLevelMulDiv(expr string) (int, byte) {
	inQuotes := byte(0)
	inRegexClass := false
	depth := 0
	lastIdx := -1
	lastOp := byte(0)
	for i := 0; i < len(expr); i++ {
		if stepQuoteState(expr, i, &inQuotes, &inRegexClass) {
			continue
		}
		c := expr[i]
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '*', '/', '%':
			if depth == 0 && i > 0 {
				lastIdx = i
				lastOp = c
			}
		}
	}
	return lastIdx, lastOp
}

func applyMulDiv(a, b any, op byte) any {
	return applyMulDivRound58(a, b, op)
}

func applyArithmetic(a, b any, isAdd bool) any {
	if isAdd {
		if aSlice, ok := a.([]any); ok {
			if len(aSlice) >= MaxPainlessSliceItems {
				return aSlice[:MaxPainlessSliceItems]
			}
			if bSlice, ok2 := b.([]any); ok2 {
				rem := MaxPainlessSliceItems - len(aSlice)
				if len(bSlice) > rem {
					bSlice = bSlice[:rem]
				}
				out := make([]any, 0, len(aSlice)+len(bSlice)+1)
				out = append(out, aSlice...)
				out = append(out, bSlice...)
				return out
			}
			out := make([]any, 0, len(aSlice)+1)
			out = append(out, aSlice...)
			out = append(out, b)
			return out
		}
		if aMap, ok := a.(map[string]any); ok {
			if bMap, ok2 := b.(map[string]any); ok2 {
				out := make(map[string]any, len(aMap)+len(bMap))
				for k, v := range aMap {
					out[k] = v
				}
				for k, v := range bMap {
					out[k] = v
				}
				return out
			}
		}
		_, aIsStr := a.(string)
		_, bIsStr := b.(string)
		if aIsStr || bIsStr {
			as := formatValueForStringConcatPainless(a)
			if len(as) >= MaxPainlessStringBytes {
				return as[:MaxPainlessStringBytes]
			}
			bs := formatValueForStringConcatPainless(b)
			if len(as)+len(bs) > MaxPainlessStringBytes {
				bs = bs[:MaxPainlessStringBytes-len(as)]
			}
			return as + bs
		}
	}
	if res, ok := applyNumericAddSubRound58(a, b, isAdd); ok {
		return res
	}
	if isAdd {
		as := formatValueForStringConcatPainless(a)
		if len(as) >= MaxPainlessStringBytes {
			return as[:MaxPainlessStringBytes]
		}
		bs := formatValueForStringConcatPainless(b)
		if len(as)+len(bs) > MaxPainlessStringBytes {
			bs = bs[:MaxPainlessStringBytes-len(as)]
		}
		return as + bs
	}
	return a
}

func toFloat64(v any) (float64, bool) {
	var f float64
	var ok bool
	switch val := v.(type) {
	case nil:
		return 0, true
	case *painlessBigDecimal:
		if val == nil {
			return 0, true
		}
		f, ok = val.float64Value(), true
	case *painlessBigInteger:
		if val == nil {
			return 0, true
		}
		f, ok = val.float64Value(), true
	case int:
		f, ok = float64(val), true
	case int32:
		f, ok = float64(val), true
	case int64:
		f, ok = float64(val), true
	case float32:
		f, ok = float64(val), true
	case float64:
		f, ok = val, true
	case *ZonedDateTimeVal:
		if val != nil {
			f, ok = float64(val.ToEpochMilli()), true
		}
	case json.Number:
		parsed, err := val.Float64()
		f, ok = parsed, err == nil
	case string:
		parsed, err := strconv.ParseFloat(val, 64)
		if err == nil {
			f, ok = parsed, true
		} else if len(val) >= 10 && val[4] == '-' && val[7] == '-' {
			for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"} {
				if t, tErr := time.Parse(layout, strings.TrimSpace(val)); tErr == nil {
					f, ok = float64(t.UTC().UnixMilli()), true
					break
				}
			}
		}
	default:
		return 0, false
	}
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func hasElseKeywordPrefix(s string) bool {
	return strings.HasPrefix(s, "else") && (len(s) == 4 || !isIdentByte(s[4]))
}

func hasCatchOrFinallyPrefix(s string) bool {
	if strings.HasPrefix(s, "catch") && (len(s) == 5 || !isIdentByte(s[5])) {
		return true
	}
	if strings.HasPrefix(s, "finally") && (len(s) == 7 || !isIdentByte(s[7])) {
		return true
	}
	return false
}

func stripLeadingLoopLabelPainless(s string) (label, rest string, ok bool) {
	t := strings.TrimSpace(s)
	colonIdx := strings.IndexByte(t, ':')
	if colonIdx <= 0 {
		return "", "", false
	}
	lbl := strings.TrimSpace(t[:colonIdx])
	if !reIdentOnly.MatchString(lbl) || lbl == "default" || lbl == "case" {
		return "", "", false
	}
	after := strings.TrimSpace(t[colonIdx+1:])
	for _, kw := range []string{"for", "while", "do"} {
		if strings.HasPrefix(after, kw) && (len(after) == len(kw) || after[len(kw)] == ' ' || after[len(kw)] == '\t' || after[len(kw)] == '\n' || after[len(kw)] == '(' || after[len(kw)] == '{') {
			return lbl, after, true
		}
	}
	return "", "", false
}

func hasDoWhileContinuation(curr, rem string) bool {
	t := strings.TrimSpace(curr)
	if _, stripped, ok := stripLeadingLoopLabelPainless(t); ok {
		t = stripped
	}
	if strings.HasPrefix(t, "do") && (len(t) == 2 || !isIdentByte(t[2])) {
		return strings.HasPrefix(rem, "while") && (len(rem) == 5 || !isIdentByte(rem[5]))
	}
	return false
}

func hasTrailingContinuationOp(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	for _, sfx := range []string{"&&", "||", "?:", "===", "!==", "==", "!=", ">=", "<=", "=~", "==~", ">>>", "<<", ">>", "?."} {
		if strings.HasSuffix(t, sfx) {
			return true
		}
	}
	if strings.HasSuffix(t, "++") || strings.HasSuffix(t, "--") {
		return false
	}
	last := t[len(t)-1]
	return last == '+' || last == '-' || last == '*' || last == '/' || last == '%' ||
		last == '&' || last == '|' || last == '^' || last == '<' || last == '>' ||
		last == ',' || last == '?' || last == ':' || last == '=' || last == '.'
}

func parseSliceIndex(seg string, length int) (int, bool) {
	idx, err := strconv.Atoi(seg)
	if err != nil {
		return 0, false
	}
	if idx < 0 {
		idx = length + idx
	}
	if idx < 0 || idx >= length {
		return 0, false
	}
	return idx, true
}

func resolveDocValuesSlice(sourceMap map[string]any, fieldPath string) []any {
	if sourceMap == nil || fieldPath == "" {
		return []any{}
	}
	val := resolveParamPath(sourceMap, strings.Split(fieldPath, "."))
	if val == nil && (strings.HasSuffix(fieldPath, ".keyword") || strings.HasSuffix(fieldPath, "\x00keyword")) {
		kwTrimmed := strings.TrimSuffix(strings.TrimSuffix(fieldPath, ".keyword"), "\x00keyword")
		val = resolveParamPath(sourceMap, strings.Split(kwTrimmed, "."))
	}
	if val == nil && (fieldPath == "_id" || fieldPath == "_id.keyword" || fieldPath == "_id\x00keyword") {
		val = sourceMap["__meta_id"]
	}
	if val == nil && (fieldPath == "_index" || fieldPath == "_index.keyword" || fieldPath == "_index\x00keyword") {
		val = sourceMap["__meta_index"]
	}
	if val == nil && fieldPath == "_version" {
		val = sourceMap["__meta_version"]
	}
	if val == nil && fieldPath == "_seq_no" {
		val = sourceMap["__meta_seq_no"]
	}
	if val == nil {
		return []any{}
	}
	if slice, ok := val.([]any); ok {
		out := make([]any, 0, len(slice))
		for _, item := range slice {
			if item != nil {
				out = append(out, item)
			}
		}
		return out
	}
	return []any{val}
}

func resolveParamPath(params map[string]any, path []string) any {
	var curr any = params
	for i, rawSeg := range path {
		seg := decodeBracketSeg(rawSeg)
		if slice, isSlice := curr.([]any); isSlice {
			if idx, ok := parseSliceIndex(seg, len(slice)); ok {
				curr = slice[idx]
				continue
			}
			if i == len(path)-1 {
				if seg == "length" {
					return int64(len(slice))
				}
				if seg == "empty" {
					return len(slice) == 0
				}
			}
			var projected []any
			for _, elem := range slice {
				if em, ok := elem.(map[string]any); ok {
					if v := resolveParamPath(em, path[i:]); v != nil {
						if subSlice, isSub := v.([]any); isSub {
							projected = append(projected, subSlice...)
						} else {
							projected = append(projected, v)
						}
					}
				}
			}
			if len(projected) == 0 {
				return nil
			}
			return projected
		}
		if strVal, isStr := curr.(string); isStr {
			if i == len(path)-1 {
				if seg == "length" {
					return int64(utf8.RuneCountInString(strVal))
				}
				if seg == "empty" {
					return len(strVal) == 0
				}
			}
			if tProp, ok := resolveTemporalStringPropertyRound62(strVal, seg); ok {
				curr = tProp
				continue
			}
		}
		if uo, isUO := curr.(*painlessUserObject); isUO {
			if uo == nil || uo.fields == nil {
				return nil
			}
			curr = uo.fields[seg]
			continue
		}
		if fd, isFD := curr.(*FieldDocVal); isFD {
			if fd == nil {
				return nil
			}
			curr = fd.Doc
		}
		if _, isMap := curr.(map[string]any); !isMap {
			if wVal, wOk := resolveWrapperPropertyRound60(curr, seg); wOk {
				curr = wVal
				continue
			}
		}
		m, ok := curr.(map[string]any)
		if !ok {
			return nil
		}
		if i == 0 {
			if uo, isThis := m["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil && seg != "this" {
				shadowed := false
				if mp, okMP := m["__method_params"].(map[string]bool); okMP && mp[seg] {
					shadowed = true
				}
				if sl, okSL := m["__script_locals"].(map[string]bool); okSL && sl[seg] {
					shadowed = true
				}
				if !shadowed {
					if fVal, hasField := uo.fields[seg]; hasField {
						curr = fVal
						continue
					}
				}
			}
		}
		val, exists := m[seg]
		if !exists {
			if i == len(path)-1 {
				if seg == "empty" {
					return visiblePainlessMapLen(m) == 0
				}
				if seg == "length" {
					return int64(visiblePainlessMapLen(m))
				}
			}
			if strings.Contains(seg, ".") {
				return resolveParamPath(m, append(strings.Split(seg, "."), path[i+1:]...))
			} else if i < len(path)-1 {
				decodedRest := make([]string, len(path)-i)
				for j := i; j < len(path); j++ {
					decodedRest[j-i] = decodeBracketSeg(path[j])
				}
				if flatVal, flatOk := m[strings.Join(decodedRest, ".")]; flatOk {
					return flatVal
				}
			}
		}
		curr = val
	}
	return curr
}

func setValueAtPath(root map[string]any, path []string, val any) {
	if len(path) == 0 {
		return
	}
	if len(path) > 1 {
		decoded := make([]string, len(path))
		for i, p := range path {
			decoded[i] = decodeBracketSeg(p)
		}
		delete(root, strings.Join(decoded, "."))
	}
	var curr any = root
	for i := 0; i < len(path)-1; i++ {
		seg := decodeBracketSeg(path[i])
		switch node := curr.(type) {
		case map[string]any:
			next, exists := node[seg]
			if !exists || next == nil {
				nextMap := make(map[string]any)
				node[seg] = nextMap
				curr = nextMap
				continue
			}
			if _, isMap := next.(map[string]any); isMap {
				curr = next
				continue
			}
			if _, isSlice := next.([]any); isSlice {
				curr = next
				continue
			}
			if _, isUO := next.(*painlessUserObject); isUO {
				curr = next
				continue
			}
			nextMap := make(map[string]any)
			node[seg] = nextMap
			curr = nextMap
		case []any:
			idx, ok := parseSliceIndex(seg, len(node))
			if !ok {
				return
			}
			if node[idx] == nil {
				node[idx] = make(map[string]any)
			}
			curr = node[idx]
		case *painlessUserObject:
			if node == nil || node.fields == nil {
				return
			}
			curr = node.fields[seg]
		default:
			return
		}
	}
	lastSeg := decodeBracketSeg(path[len(path)-1])
	switch node := curr.(type) {
	case *painlessUserObject:
		if node != nil && node.fields != nil {
			node.fields[lastSeg] = val
			if root != nil {
				if mp, okMP := root["__method_params"].(map[string]bool); !okMP || !mp[lastSeg] {
					if _, exists := root[lastSeg]; exists {
						root[lastSeg] = val
					}
				}
			}
		}
	case map[string]any:
		if len(path) == 1 {
			if uo, isThis := node["this"].(*painlessUserObject); isThis && uo != nil && uo.fields != nil && lastSeg != "this" {
				shadowed := false
				if mp, okMP := node["__method_params"].(map[string]bool); okMP && mp[lastSeg] {
					shadowed = true
				}
				if !shadowed {
					if _, hasField := uo.fields[lastSeg]; hasField {
						uo.fields[lastSeg] = val
						node[lastSeg] = val
						return
					}
				}
			}
		}
		if strings.Contains(lastSeg, ".") {
			if _, flatExists := node[lastSeg]; !flatExists {
				subSegs := strings.Split(lastSeg, ".")
				if resolveParamPath(node, subSegs) != nil {
					setValueAtPath(node, subSegs, val)
					return
				}
			}
		}
		node[lastSeg] = val
	case []any:
		if idx, ok := parseSliceIndex(lastSeg, len(node)); ok {
			node[idx] = val
		}
	}
}

func splitTopLevelSemicolonPainless(s string) []string {
	var parts []string
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	last := 0
	for i := 0; i < len(s); i++ {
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
		case ';':
			if depth == 0 {
				parts = append(parts, s[last:i])
				last = i + 1
			}
		}
	}
	parts = append(parts, s[last:])
	return parts
}

func evalInstanceOfPainless(val any, typeName string) bool {
	if val == nil {
		return false
	}
	typeName = strings.TrimSpace(typeName)
	for _, pfx := range []string{"java.time.temporal.", "java.time.", "java.math.", "java.lang.", "java.util.regex.", "java.util.function.", "java.util.", "java.net."} {
		typeName = strings.TrimPrefix(typeName, pfx)
	}
	if val == painlessEmptyOptional {
		return typeName == "Optional" || typeName == "Object" || typeName == "def"
	}
	if strings.HasSuffix(typeName, "]") {
		if _, ok := val.([]any); ok {
			return true
		}
		if _, ok := val.([]float64); ok {
			return typeName == "float[]" || typeName == "double[]" || typeName == "Object[]" || typeName == "def[]"
		}
		return false
	}
	switch typeName {
	case "List", "ArrayList", "LinkedList", "Set", "HashSet", "LinkedHashSet", "TreeSet", "NavigableSet", "SortedSet", "Deque", "ArrayDeque", "Queue", "PriorityQueue", "Collection":
		_, ok := val.([]any)
		return ok
	case "Map", "HashMap", "LinkedHashMap", "TreeMap", "NavigableMap", "SortedMap":
		if m, ok := val.(map[string]any); ok {
			_, isStats := isSummaryStatisticsMapPainless(m)
			return !isStats
		}
		return false
	case "IntSummaryStatistics", "LongSummaryStatistics", "DoubleSummaryStatistics":
		if m, ok := val.(map[string]any); ok {
			st, isStats := isSummaryStatisticsMapPainless(m)
			return isStats && st == typeName
		}
		return false
	case "UUID":
		s, ok := val.(string)
		if !ok {
			return false
		}
		_, valid := parseAndFormatUUIDPainless(s)
		return valid
	case "HexFormat":
		_, ok := val.(painlessHexFormat)
		return ok
	case "Optional", "OptionalInt", "OptionalLong", "OptionalDouble":
		opt, ok := val.(*painlessOptional)
		return ok && opt != nil && opt.kind == typeName
	case "Clock":
		_, ok := val.(*painlessClock)
		return ok
	case "OffsetTime":
		_, ok := parsePainlessOffsetTime(val)
		return ok
	case "ZoneOffset":
		_, ok := parseZoneOffsetSecondsPainless(val)
		return ok
	case "ZoneId":
		if _, ok := parseZoneOffsetSecondsPainless(val); ok {
			return true
		}
		if s, ok := val.(string); ok && s != "" {
			_, err := time.LoadLocation(s)
			return err == nil
		}
		return false
	case "URI":
		_, ok := val.(*painlessURI)
		return ok
	case "URL":
		_, ok := val.(*painlessURL)
		return ok
	case "Predicate":
		if _, ok := val.(*painlessPredicate); ok {
			return true
		}
		_, ok := val.(*PainlessLambda)
		return ok
	case "BiPredicate", "Supplier", "IntSupplier", "LongSupplier", "DoubleSupplier", "BooleanSupplier",
		"Function", "BiFunction", "IntFunction", "LongFunction", "DoubleFunction",
		"UnaryOperator", "BinaryOperator", "Consumer", "BiConsumer", "Runnable":
		_, ok := val.(*PainlessLambda)
		return ok
	case "Metadata":
		if _, ok := val.(*UpdateMetadataVal); ok {
			return true
		}
		_, ok := val.(map[string]any)
		return ok
	case "Version":
		_, ok := val.(*VersionVal)
		return ok
	case "GeoPoint":
		_, ok := val.(*GeoPointVal)
		return ok
	case "BytesRef":
		_, ok := val.(*BytesRefVal)
		return ok
	case "ByteBuffer":
		_, ok := val.(*ByteBufferVal)
		return ok
	case "DayOfWeek", "DayOfWeekEnum":
		if _, ok := val.(DayOfWeekEnum); ok {
			return true
		}
		if _, ok := val.(*DayOfWeekEnum); ok {
			return true
		}
		if s, ok := val.(string); ok {
			return parseDayOfWeekIndexPainless(s) > 0
		}
		return false
	case "String", "CharSequence":
		_, ok := val.(string)
		return ok
	case "StringBuilder", "StringBuffer":
		_, ok := val.(*painlessStringBuilder)
		return ok
	case "Period":
		_, ok := val.(painlessPeriod)
		return ok
	case "Duration":
		_, ok := val.(time.Duration)
		return ok
	case "Matcher", "MatchResult":
		_, ok := val.(*painlessMatcher)
		return ok
	case "Pattern":
		if _, ok := val.(*painlessPattern); ok {
			return true
		}
		if s, ok := val.(string); ok && len(s) >= 2 && s[0] == '/' {
			return true
		}
		return false
	case "Class":
		_, ok := val.(painlessClassObject)
		return ok
	case "BigDecimal":
		_, ok := val.(*painlessBigDecimal)
		return ok
	case "BigInteger":
		_, ok := val.(*painlessBigInteger)
		return ok
	case "MathContext":
		_, ok := val.(painlessMathContext)
		return ok
	case "TemporalAdjuster", "TemporalAdjusters":
		_, ok := val.(*painlessTemporalAdjuster)
		return ok
	case "Comparator":
		_, ok := val.(*painlessComparator)
		return ok
	case "BitSet":
		_, ok := val.(*painlessBitSet)
		return ok
	case "StringJoiner":
		_, ok := val.(*painlessStringJoiner)
		return ok
	case "RoundingMode":
		_, ok := val.(string)
		return ok
	case "Year":
		_, ok := val.(painlessYear)
		return ok
	case "MonthDay":
		_, ok := val.(painlessMonthDay)
		return ok
	case "ChronoField":
		_, ok := val.(painlessChronoField)
		return ok
	case "LocalTime":
		return isLocalTimeOnlyStringPainless(val)
	case "YearMonth":
		s, isStr := val.(string)
		if !isStr {
			return false
		}
		_, ok := parsePainlessDateTime(s)
		return ok && classifyTemporalStringKindPainless(s) == "YearMonth"
	case "LocalDate":
		s, isStr := val.(string)
		if !isStr {
			return false
		}
		_, ok := parsePainlessDateTime(s)
		return ok && classifyTemporalStringKindPainless(s) == "LocalDate"
	case "LocalDateTime":
		s, isStr := val.(string)
		if !isStr {
			return false
		}
		_, ok := parsePainlessDateTime(s)
		return ok && classifyTemporalStringKindPainless(s) == "LocalDateTime"
	case "ZonedDateTime", "OffsetDateTime", "Instant":
		if _, isZ := val.(*ZonedDateTimeVal); isZ && typeName != "Instant" {
			return true
		}
		if _, isI := val.(*InstantVal); isI && typeName == "Instant" {
			return true
		}
		if _, isT := val.(time.Time); isT {
			return true
		}
		s, isStr := val.(string)
		if !isStr {
			return false
		}
		_, ok := parsePainlessDateTime(s)
		return ok && classifyTemporalStringKindPainless(s) == "ZonedDateTime"
	case "Boolean", "boolean":
		_, ok := val.(bool)
		return ok
	case "Number":
		switch val.(type) {
		case int, int8, int16, int32, int64, float32, float64, json.Number, *painlessBigDecimal, *painlessBigInteger:
			return true
		default:
			return false
		}
	case "Integer", "Long", "Double", "Float", "Short", "Byte", "int", "long", "double", "float", "short", "byte":
		switch val.(type) {
		case int, int8, int16, int32, int64, float32, float64, json.Number:
			return true
		default:
			return false
		}
	case "Object", "def":
		return true
	default:
		if uo, ok := val.(*painlessUserObject); ok && uo != nil && uo.class != nil {
			return uo.class.isInstanceOf(typeName)
		}
		return false
	}
}

func splitPostCallPropertyAccess(s string) (callExpr, tailPath string, ok bool) {
	depth := 0
	inQuotes := byte(0)
	inRegexClass := false
	lastCallEnd := -1
	for i := 0; i < len(s); i++ {
		if stepQuoteState(s, i, &inQuotes, &inRegexClass) {
			continue
		}
		ch := s[i]
		if ch == '(' || ch == '[' {
			depth++
			continue
		}
		if ch == ')' || ch == ']' {
			if depth > 0 {
				depth--
			}
			if depth == 0 && i+1 < len(s) {
				if s[i+1] == '.' || (i+2 < len(s) && s[i+1:i+3] == "?.") {
					lastCallEnd = i
				}
			}
		}
	}
	if depth != 0 || lastCallEnd <= 0 || lastCallEnd >= len(s)-1 {
		return "", "", false
	}
	rest := s[lastCallEnd+1:]
	rest = strings.TrimPrefix(rest, "?")
	rest = strings.TrimPrefix(rest, ".")
	if rest == "" || strings.ContainsAny(rest, "(),+-*/?:=!<>|& ") {
		return "", "", false
	}
	rest = strings.ReplaceAll(rest, "?.", ".")
	return strings.TrimSpace(s[:lastCallEnd+1]), rest, true
}

func putAllAtPath(root map[string]any, path []string, values map[string]any) {
	if len(path) == 0 {
		for k, v := range values {
			root[k] = v
		}
		return
	}
	if existing, ok := resolveParamPath(root, path).(map[string]any); ok && existing != nil {
		for k, v := range values {
			existing[k] = v
		}
		return
	}
	cp := make(map[string]any, len(values))
	for k, v := range values {
		cp[k] = v
	}
	setValueAtPath(root, path, cp)
}

func removeKeyValueAtPath(root map[string]any, parentPath []string, keyVal, expectedVal any) bool {
	var targetMap map[string]any
	if len(parentPath) == 0 {
		targetMap = root
	} else {
		targetMap, _ = resolveParamPath(root, parentPath).(map[string]any)
	}
	if targetMap == nil {
		return false
	}
	k := fmt.Sprintf("%v", keyVal)
	if len(parentPath) > 0 {
		k = encodePainlessMapKeyRound57(keyVal)
	} else if keyVal == nil {
		return false
	}
	cur, exists := targetMap[k]
	if !exists || !painlessJavaObjectEquals(cur, expectedVal) {
		return false
	}
	delete(targetMap, k)
	return true
}

func removeKeyOrIndexAtPath(root map[string]any, parentPath []string, keyOrIdx any) any {
	if len(parentPath) == 0 {
		if root == nil || keyOrIdx == nil {
			return nil
		}
		k := fmt.Sprintf("%v", keyOrIdx)
		if old, exists := root[k]; exists {
			delete(root, k)
			return old
		}
		if strings.Contains(k, ".") {
			segs := strings.Split(k, ".")
			return removeKeyOrIndexAtPath(root, segs[:len(segs)-1], segs[len(segs)-1])
		}
		return nil
	}
	switch target := resolveParamPath(root, parentPath).(type) {
	case map[string]any:
		k := encodePainlessMapKeyRound57(keyOrIdx)
		if old, exists := target[k]; exists {
			delete(target, k)
			return old
		}
		return nil
	case []any:
		removeAt := func(idx int) any {
			old := target[idx]
			next := make([]any, 0, len(target)-1)
			next = append(next, target[:idx]...)
			next = append(next, target[idx+1:]...)
			setValueAtPath(root, parentPath, next)
			syncSliceHeaderAliasesRound60(root, target, next)
			return old
		}
		if _, isStr := keyOrIdx.(string); !isStr {
			if idx, ok := parseSliceIndex(fmt.Sprintf("%v", keyOrIdx), len(target)); ok {
				return removeAt(idx)
			}
		}
		for idx, elem := range target {
			if painlessJavaObjectEquals(elem, keyOrIdx) {
				_ = removeAt(idx)
				return true
			}
		}
		return false
	}
	return nil
}

func appendToSlice(root map[string]any, path []string, val any) error {
	existing, ok := resolveParamPath(root, path).([]any)
	if !ok {
		existing = []any{}
	}
	if len(existing) >= MaxPainlessSliceItems {
		return fmt.Errorf("painless array at %q exceeded maximum size (%d)", strings.Join(path, "."), MaxPainlessSliceItems)
	}
	var colKind string
	if len(path) == 1 && root != nil {
		colKind, _ = root["__col_kind_"+decodeBracketSeg(path[0])].(string)
	}
	if colKind == "TreeSet" || colKind == "Set" {
		for _, item := range existing {
			if painlessJavaObjectEquals(item, val) {
				return nil
			}
		}
	}
	next := append(existing, val)
	if (colKind == "TreeSet" || colKind == "PriorityQueue") && len(next) > 1 {
		_ = sortPainlessSliceInPlace(next, "", nil, root, 1)
	}
	next = propagateSliceTagsRound59(getOrInitEvalBudget(root), existing, next)
	setValueAtPath(root, path, next)
	syncSliceHeaderAliasesRound60(root, existing, next)
	return nil
}

func isGoDateTimeLayoutPainless(v any, expr string) bool {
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
		if hasZone {
			s = body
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
			if tm, err := time.Parse(layout, s); err == nil {
				if hasZone {
					if zLoc, okZ := loadStrictZoneLocationPainless(zid); okZ {
						tm = tm.In(zLoc)
					}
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

func evalBitwiseOrShiftPainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	tiers := [][]string{
		{"|"},
		{"^"},
		{"&"},
		{">>>", "<<", ">>"},
	}
	for _, tier := range tiers {
		idx, op := findLastTopLevelOpPainless(rhs, tier...)
		if idx <= 0 {
			continue
		}
		leftExpr := strings.TrimSpace(rhs[:idx])
		rightExpr := strings.TrimSpace(rhs[idx+len(op):])
		leftVal, err := evalRHSExprDepth(sourceMap, leftExpr, params, depth+1)
		if err != nil {
			return nil, true, err
		}
		rightVal, err := evalRHSExprDepth(sourceMap, rightExpr, params, depth+1)
		if err != nil {
			return nil, true, err
		}
		res, opErr := evalBitwiseOrShiftOpRound57(leftExpr, rightExpr, leftVal, rightVal, op, params)
		return res, true, opErr
	}
	return nil, false, nil
}

func removeIfCondFromSlice(sourceMap, root map[string]any, arrPath []string, paramName, condExpr string, params map[string]any) (bool, error) {
	existing, ok := resolveParamPath(root, arrPath).([]any)
	if !ok {
		return false, nil
	}
	rawBody := strings.TrimSpace(condExpr)
	budget := getOrInitEvalBudget(params)
	preExistingKeys := make(map[string]bool, len(params))
	itemParams := make(map[string]any, len(params)+2)
	for k, v := range params {
		preExistingKeys[k] = true
		itemParams[k] = v
	}
	loopDeclared := make(map[string]bool)
	itemParams["__loop_declared"] = loopDeclared
	itemParams["__eval_budget"] = budget
	filtered := make([]any, 0, len(existing))
	var iterErr error
	for _, item := range existing {
		if err := budget.step(); err != nil {
			iterErr = err
			break
		}
		itemParams[paramName] = item
		matched, err := evalPainlessPredicateLambda(rawBody, sourceMap, itemParams, 1)
		if err != nil {
			iterErr = err
			break
		}
		if matched {
			continue
		}
		filtered = append(filtered, item)
	}
	syncLoopScopeBack(params, itemParams, preExistingKeys, map[string]bool{paramName: true}, loopDeclared)
	if iterErr != nil {
		return false, iterErr
	}
	changed := len(filtered) != len(existing)
	setValueAtPath(root, arrPath, filtered)
	return changed, nil
}

func deepMergeMap(dst, src map[string]any) {
	for k, v := range src {
		if srcSubMap, ok := v.(map[string]any); ok {
			if dstSubMap, ok := dst[k].(map[string]any); ok {
				deepMergeMap(dstSubMap, srcSubMap)
				continue
			}
		}
		dst[k] = v
	}
}

func clearAtPath(root map[string]any, path []string) {
	if len(path) == 0 {
		for k := range root {
			if !isInternalPainlessMapKey(root, k) {
				delete(root, k)
			}
		}
		return
	}
	switch target := resolveParamPath(root, path).(type) {
	case map[string]any:
		for k := range target {
			if !isInternalPainlessMapKey(target, k) {
				delete(target, k)
			}
		}
	case []any:
		setValueAtPath(root, path, propagateSliceTagsRound59(getOrInitEvalBudget(root), target, []any{}))
	case *painlessBitSet:
		if target != nil {
			target.words = nil
		}
	}
}

func comparePainlessValues(a, b any) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	if ua, okA := a.(*painlessURI); okA && ua != nil {
		if ub, okB := b.(*painlessURI); okB && ub != nil {
			return int(ua.compareTo(ub))
		}
	}
	if ota, okA := a.(*painlessOffsetTime); okA && ota != nil {
		if otb, okB := b.(*painlessOffsetTime); okB && otb != nil {
			return int(ota.compareTo(otb))
		}
	}
	if ya, okA := a.(painlessYear); okA {
		if yb, okB := b.(painlessYear); okB {
			if ya.year < yb.year {
				return -1
			}
			if ya.year > yb.year {
				return 1
			}
			return 0
		}
	}
	if ma, okA := a.(painlessMonthDay); okA {
		if mb, okB := b.(painlessMonthDay); okB {
			if ma.month != mb.month {
				if ma.month < mb.month {
					return -1
				}
				return 1
			}
			if ma.day < mb.day {
				return -1
			}
			if ma.day > mb.day {
				return 1
			}
			return 0
		}
	}
	if ba, okA := a.(*painlessBigDecimal); okA && ba != nil {
		if bb, okB := parsePainlessBigDecimal(b); okB && bb != nil {
			return compareBigDecimalPainless(ba, bb)
		}
	}
	if bb, okB := b.(*painlessBigDecimal); okB && bb != nil {
		if ba, okA := parsePainlessBigDecimal(a); okA && ba != nil {
			return compareBigDecimalPainless(ba, bb)
		}
	}
	if ia, okA := a.(*painlessBigInteger); okA && ia != nil && ia.val != nil {
		if ib, okB := parsePainlessBigInteger(b); okB && ib != nil && ib.val != nil {
			return ia.val.Cmp(ib.val)
		}
	}
	if ib, okB := b.(*painlessBigInteger); okB && ib != nil && ib.val != nil {
		if ia, okA := parsePainlessBigInteger(a); okA && ia != nil && ia.val != nil {
			return ia.val.Cmp(ib.val)
		}
	}
	fa, okA := toFloat64WithRawPainless(a)
	fb, okB := toFloat64WithRawPainless(b)
	if okA && okB {
		return compareJavaDoubleTotalOrderPainless(fa, fb)
	}
	return strings.Compare(formatValueForStringPainless(a), formatValueForStringPainless(b))
}

func evalPainlessComparatorPair(cmpExpr string, a, b any, sourceMap, params map[string]any, depth int) (int, error) {
	cmpExpr = strings.TrimSpace(cmpExpr)
	if cmpExpr == "" || cmpExpr == "null" {
		return comparePainlessValues(a, b), nil
	}
	if findNextUnquotedSubstr(cmpExpr, "->", 0) < 0 && findTopLevelSubstrPainless(cmpExpr, "::") < 0 {
		if cmpVal, err := evalRHSExprDepth(sourceMap, cmpExpr, params, depth+1); err == nil {
			if pc, ok := cmpVal.(*painlessComparator); ok && pc != nil {
				return evalComparatorObjectPairPainless(pc, a, b, sourceMap, params, depth+1)
			}
		}
	} else if strings.HasPrefix(cmpExpr, "Comparator.") || strings.HasPrefix(cmpExpr, "java.util.Comparator.") || strings.HasPrefix(cmpExpr, "Collections.") || strings.HasPrefix(cmpExpr, "String.CASE_INSENSITIVE_ORDER") {
		if cmpVal, err := evalRHSExprDepth(sourceMap, cmpExpr, params, depth+1); err == nil {
			if pc, ok := cmpVal.(*painlessComparator); ok && pc != nil {
				return evalComparatorObjectPairPainless(pc, a, b, sourceMap, params, depth+1)
			}
		}
	} else if dotIdx := strings.IndexByte(cmpExpr, '.'); dotIdx > 0 && params != nil {
		rootIdent := strings.TrimSpace(cmpExpr[:dotIdx])
		if _, isPC := params[rootIdent].(*painlessComparator); isPC {
			if cmpVal, err := evalRHSExprDepth(sourceMap, cmpExpr, params, depth+1); err == nil {
				if pc, ok := cmpVal.(*painlessComparator); ok && pc != nil {
					return evalComparatorObjectPairPainless(pc, a, b, sourceMap, params, depth+1)
				}
			}
		}
	}
	cmpExpr = normalizeMethodReferenceToLambdaPainless(cmpExpr, 2)
	if arrowIdx := strings.Index(cmpExpr, "->"); arrowIdx > 0 {
		pNames := parsePainlessLambdaHeader(cmpExpr[:arrowIdx])
		if len(pNames) >= 2 {
			pA, pB := pNames[0], pNames[1]
			body := strings.TrimSpace(cmpExpr[arrowIdx+2:])
			prevA, hadA := params[pA]
			prevB, hadB := params[pB]
			params[pA] = a
			params[pB] = b
			res, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
			if hadA {
				params[pA] = prevA
			} else {
				delete(params, pA)
			}
			if hadB {
				params[pB] = prevB
			} else {
				delete(params, pB)
			}
			if err != nil {
				return 0, err
			}
			if f, ok := toFloat64(res); ok {
				if f < 0 {
					return -1, nil
				}
				if f > 0 {
					return 1, nil
				}
				return 0, nil
			}
		}
	}
	return comparePainlessValues(a, b), nil
}

func normalizeMethodReferenceToLambdaPainless(expr string, arity int) string {
	expr = strings.TrimSpace(expr)
	if findNextUnquotedSubstr(expr, "->", 0) >= 0 {
		return expr
	}
	for len(expr) >= 2 && expr[0] == '(' && expr[len(expr)-1] == ')' && findMatchingDelimiter(expr, 0, '(', ')') == len(expr)-1 {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	ccIdx := findTopLevelSubstrPainless(expr, "::")
	if ccIdx <= 0 {
		return expr
	}
	target := strings.TrimSpace(expr[:ccIdx])
	method := strings.TrimSpace(expr[ccIdx+2:])
	if target == "" || method == "" {
		return expr
	}
	for i := 0; i < len(method); i++ {
		if !isIdentByte(method[i]) {
			return expr
		}
	}
	for _, pfx := range []string{"java.util.stream.", "java.util.regex.", "java.util.", "java.lang.", "java.math.", "java.time."} {
		if strings.HasPrefix(target, pfx) {
			target = strings.TrimPrefix(target, pfx)
			break
		}
	}
	if strings.HasSuffix(target, ">") {
		if openA := strings.IndexByte(target, '<'); openA > 0 {
			target = strings.TrimSpace(target[:openA])
		}
	}
	if arity == 0 {
		if method == "new" {
			switch target {
			case "String":
				return `() -> ""`
			case "ArrayList", "LinkedList":
				return "() -> new ArrayList()"
			case "HashMap", "LinkedHashMap", "TreeMap":
				return "() -> new HashMap()"
			case "HashSet", "LinkedHashSet", "TreeSet":
				return "() -> new HashSet()"
			case "StringBuilder", "StringBuffer":
				return "() -> new StringBuilder()"
			default:
				return "() -> new " + target + "()"
			}
		}
		return "() -> " + target + "." + method + "()"
	}
	if arity == 2 {
		switch target + "::" + method {
		case "Integer::sum", "Long::sum", "Double::sum", "Float::sum", "Short::sum", "Byte::sum":
			return "(__mr0, __mr1) -> __mr0 + __mr1"
		case "Integer::max", "Long::max", "Double::max", "Float::max", "Math::max", "StrictMath::max":
			return "(__mr0, __mr1) -> Math.max(__mr0, __mr1)"
		case "Integer::min", "Long::min", "Double::min", "Float::min", "Math::min", "StrictMath::min":
			return "(__mr0, __mr1) -> Math.min(__mr0, __mr1)"
		case "Integer::compare", "Long::compare", "Double::compare", "Float::compare", "Short::compare", "Byte::compare", "Boolean::compare":
			return "(__mr0, __mr1) -> " + target + ".compare(__mr0, __mr1)"
		case "String::concat":
			return "(__mr0, __mr1) -> __mr0.concat(__mr1)"
		case "String::compareTo", "Integer::compareTo", "Long::compareTo", "Double::compareTo", "Float::compareTo", "BigDecimal::compareTo":
			return "(__mr0, __mr1) -> __mr0.compareTo(__mr1)"
		case "String::compareToIgnoreCase":
			return "(__mr0, __mr1) -> __mr0.compareToIgnoreCase(__mr1)"
		case "BigDecimal::add", "BigDecimal::subtract", "BigDecimal::multiply", "BigDecimal::min", "BigDecimal::max":
			return "(__mr0, __mr1) -> __mr0." + method + "(__mr1)"
		}
		return "(__mr0, __mr1) -> " + target + "." + method + "(__mr0, __mr1)"
	}
	// Default: arity == 1
	if method == "new" {
		switch target {
		case "ArrayList", "LinkedList":
			return "__mr0 -> new ArrayList()"
		case "HashMap", "LinkedHashMap", "TreeMap":
			return "__mr0 -> new HashMap()"
		case "HashSet", "LinkedHashSet", "TreeSet":
			return "__mr0 -> new HashSet()"
		case "StringBuilder", "StringBuffer":
			return "__mr0 -> new StringBuilder(__mr0)"
		case "String":
			return "__mr0 -> new String(__mr0)"
		case "BigDecimal":
			return "__mr0 -> new BigDecimal(__mr0)"
		default:
			return "__mr0 -> new " + target + "(__mr0)"
		}
	}
	switch target + "::" + method {
	case "Objects::nonNull":
		return "__mr0 -> __mr0 != null"
	case "Objects::isNull":
		return "__mr0 -> __mr0 == null"
	case "Objects::toString":
		return "__mr0 -> Objects.toString(__mr0)"
	case "String::valueOf":
		return "__mr0 -> String.valueOf(__mr0)"
	case "Integer::parseInt", "Integer::valueOf":
		return "__mr0 -> Integer.parseInt(__mr0)"
	case "Long::parseLong", "Long::valueOf":
		return "__mr0 -> Long.parseLong(__mr0)"
	case "Double::parseDouble", "Double::valueOf":
		return "__mr0 -> Double.parseDouble(__mr0)"
	case "Float::parseFloat", "Float::valueOf":
		return "__mr0 -> Float.parseFloat(__mr0)"
	case "Short::parseShort", "Short::valueOf":
		return "__mr0 -> Short.parseShort(__mr0)"
	case "Byte::parseByte", "Byte::valueOf":
		return "__mr0 -> Byte.parseByte(__mr0)"
	case "Boolean::parseBoolean", "Boolean::valueOf":
		return "__mr0 -> Boolean.parseBoolean(__mr0)"
	case "BigDecimal::valueOf":
		return "__mr0 -> BigDecimal.valueOf(__mr0)"
	case "Math::abs", "StrictMath::abs":
		return "__mr0 -> Math.abs(__mr0)"
	}
	switch target {
	case "String", "CharSequence", "Object", "Number", "Integer", "Long", "Double", "Float", "Short", "Byte", "Boolean",
		"BigDecimal", "Collection", "List", "ArrayList", "Set", "HashSet", "Map", "HashMap", "Map.Entry", "Entry", "Optional",
		"LocalDate", "LocalTime", "LocalDateTime", "ZonedDateTime", "OffsetDateTime", "Instant", "YearMonth",
		"MatchResult", "Matcher", "URI", "URL", "OffsetTime", "ZoneId", "ZoneOffset":
		switch method {
		case "toLowerCase", "toUpperCase", "trim", "strip", "stripLeading", "stripTrailing", "length", "isEmpty", "isBlank",
			"toString", "toPlainString", "getKey", "getValue", "stream", "size", "intValue", "longValue", "doubleValue", "floatValue",
			"shortValue", "byteValue", "get", "getAsInt", "getAsLong", "getAsDouble", "isPresent", "abs", "negate", "plus",
			"stripTrailingZeros", "scale", "precision", "signum", "toLocalDate", "toLocalTime", "toEpochDay", "toSecondOfDay", "toNanoOfDay", "toEpochMilli",
			"group", "start", "end", "getId", "getOffset", "toASCIIString", "toExternalForm":
			return "__mr0 -> __mr0." + method + "()"
		}
	}
	return "__mr0 -> " + target + "." + method + "(__mr0)"
}

func sortPainlessSliceInPlace(arr []any, cmpExpr string, sourceMap, params map[string]any, depth int) error {
	if len(arr) <= 1 {
		return nil
	}
	cmpExpr = strings.TrimSpace(cmpExpr)
	if cmpExpr != "" && cmpExpr != "null" {
		tryEvalCmpObj := findTopLevelSubstrPainless(cmpExpr, "->") < 0 && findTopLevelSubstrPainless(cmpExpr, "::") < 0
		if !tryEvalCmpObj && (strings.HasPrefix(cmpExpr, "Comparator.") || strings.HasPrefix(cmpExpr, "java.util.Comparator.") || strings.HasPrefix(cmpExpr, "Collections.") || strings.HasPrefix(cmpExpr, "String.CASE_INSENSITIVE_ORDER")) {
			tryEvalCmpObj = true
		}
		if !tryEvalCmpObj {
			if dotIdx := strings.IndexByte(cmpExpr, '.'); dotIdx > 0 && params != nil {
				if _, isPC := params[strings.TrimSpace(cmpExpr[:dotIdx])].(*painlessComparator); isPC {
					tryEvalCmpObj = true
				}
			}
		}
		if tryEvalCmpObj {
			if cmpVal, err := evalRHSExprDepth(sourceMap, cmpExpr, params, depth+1); err == nil {
				if pc, ok := cmpVal.(*painlessComparator); ok && pc != nil {
					var sortErr error
					sort.SliceStable(arr, func(i, j int) bool {
						if sortErr != nil {
							return false
						}
						c, cErr := evalComparatorObjectPairPainless(pc, arr[i], arr[j], sourceMap, params, depth+1)
						if cErr != nil {
							sortErr = cErr
							return false
						}
						return c < 0
					})
					return sortErr
				}
			}
		}
	}
	reversed := false
	if strings.HasSuffix(cmpExpr, ".reversed()") {
		reversed = true
		cmpExpr = strings.TrimSpace(strings.TrimSuffix(cmpExpr, ".reversed()"))
	}
	cmpExpr = normalizeMethodReferenceToLambdaPainless(cmpExpr, 2)
	if arrowIdx := strings.Index(cmpExpr, "->"); arrowIdx > 0 {
		lhs := strings.TrimSpace(cmpExpr[:arrowIdx])
		lhs = strings.TrimPrefix(strings.TrimSuffix(lhs, ")"), "(")
		paramParts := strings.Split(lhs, ",")
		if len(paramParts) == 2 {
			fA := strings.Fields(paramParts[0])
			fB := strings.Fields(paramParts[1])
			if len(fA) > 0 && len(fB) > 0 {
				pA := fA[len(fA)-1]
				pB := fB[len(fB)-1]
				body := strings.TrimSpace(cmpExpr[arrowIdx+2:])
				preExistingKeys := make(map[string]bool, len(params))
				cmpParams := make(map[string]any, len(params)+2)
				for k, v := range params {
					preExistingKeys[k] = true
					cmpParams[k] = v
				}
				loopDeclared := make(map[string]bool)
				cmpParams["__loop_declared"] = loopDeclared
				var sortErr error
				sort.SliceStable(arr, func(i, j int) bool {
					if sortErr != nil {
						return false
					}
					if reversed {
						cmpParams[pA] = arr[j]
						cmpParams[pB] = arr[i]
					} else {
						cmpParams[pA] = arr[i]
						cmpParams[pB] = arr[j]
					}
					res, err := evalPainlessLambdaBody(body, sourceMap, cmpParams, depth+1)
					if err != nil {
						sortErr = err
						return false
					}
					if res == nil {
						return false
					}
					if f, ok := toFloat64(res); ok {
						return f < 0
					}
					if b, ok := res.(bool); ok {
						return b
					}
					return false
				})
				syncLoopScopeBack(params, cmpParams, preExistingKeys, map[string]bool{pA: true, pB: true}, loopDeclared)
				return sortErr
			}
		}
	}
	sort.SliceStable(arr, func(i, j int) bool {
		if reversed {
			return comparePainlessValues(arr[i], arr[j]) > 0
		}
		return comparePainlessValues(arr[i], arr[j]) < 0
	})
	return nil
}

func parseHexOrBinaryIntLiteralPainless(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 3 {
		return 0, false
	}
	sign := int64(1)
	switch s[0] {
	case '-':
		sign = -1
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if len(s) < 3 || s[0] != '0' {
		return 0, false
	}
	base := 0
	switch s[1] {
	case 'x', 'X':
		base = 16
	case 'b', 'B':
		base = 2
	default:
		return 0, false
	}
	digits := s[2:]
	if strings.HasSuffix(digits, "L") || strings.HasSuffix(digits, "l") {
		digits = digits[:len(digits)-1]
	}
	digits = strings.ReplaceAll(digits, "_", "")
	if digits == "" {
		return 0, false
	}
	if sign < 0 {
		if iv, err := strconv.ParseInt("-"+digits, base, 64); err == nil {
			return iv, true
		}
		return 0, false
	}
	if iv, err := strconv.ParseInt(digits, base, 64); err == nil {
		return iv, true
	}
	return 0, false
}

func parsePainlessLambdaHeader(lhs string) []string {
	lhs = strings.TrimSpace(lhs)
	lhs = strings.TrimPrefix(strings.TrimSuffix(lhs, ")"), "(")
	if strings.TrimSpace(lhs) == "" {
		return nil
	}
	parts := strings.Split(lhs, ",")
	names := make([]string, 0, len(parts))
	for _, p := range parts {
		fields := strings.Fields(strings.TrimSpace(p))
		if len(fields) > 0 {
			names = append(names, fields[len(fields)-1])
		}
	}
	return names
}

func evalPainlessLambdaBody(body string, sourceMap, params map[string]any, depth int) (any, error) {
	budget := getOrInitEvalBudget(params)
	if err := budget.step(); err != nil {
		return nil, err
	}
	body = strings.TrimSpace(body)
	if (strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}")) || isTopLevelAssignmentStmt(body) {
		inner := body
		if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
			inner = strings.TrimSpace(body[1 : len(body)-1])
		}
		preExistingKeys := make(map[string]bool, len(params))
		lambdaParams := make(map[string]any, len(params)+2)
		for k, v := range params {
			if k == "_return_val" || k == "_last_expr_val" || k == "__has_value_return" || k == "__has_empty_return" {
				continue
			}
			preExistingKeys[k] = true
			lambdaParams[k] = v
		}
		loopDeclared := make(map[string]bool)
		lambdaParams["__loop_declared"] = loopDeclared
		ctxOp := ""
		err := execBlock(sourceMap, inner, lambdaParams, &ctxOp, budget)
		if err != nil && !errors.Is(err, errPainlessReturn) {
			return nil, err
		}
		var retVal any
		if rv, hasRet := lambdaParams["_return_val"]; hasRet {
			retVal = rv
		} else {
			retVal = lambdaParams["_last_expr_val"]
		}
		delete(lambdaParams, "_return_val")
		delete(lambdaParams, "_last_expr_val")
		delete(lambdaParams, "__has_value_return")
		delete(lambdaParams, "__has_empty_return")
		syncLoopScopeBack(params, lambdaParams, preExistingKeys, nil, loopDeclared)
		if ctxOp != "" {
			params["_ctx_op"] = ctxOp
		}
		return retVal, nil
	}
	body = strings.TrimSpace(strings.TrimSuffix(body, ";"))
	if strings.HasPrefix(body, "return ") || strings.HasPrefix(body, "return(") {
		body = strings.TrimSpace(strings.TrimPrefix(body, "return"))
	}
	return evalRHSExprDepth(sourceMap, body, params, depth+1)
}

func evalPainlessPredicateLambda(body string, sourceMap, params map[string]any, depth int) (bool, error) {
	body = strings.TrimSpace(body)
	if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
		val, err := evalPainlessLambdaBody(body, sourceMap, params, depth)
		if err != nil {
			return false, err
		}
		if b, ok := val.(bool); ok {
			return b, nil
		}
		if val != nil {
			return strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", val)), "true"), nil
		}
		return false, nil
	}
	condBody := strings.TrimSpace(strings.TrimSuffix(body, ";"))
	if strings.HasPrefix(condBody, "return ") || strings.HasPrefix(condBody, "return(") {
		condBody = strings.TrimSpace(strings.TrimPrefix(condBody, "return"))
	}
	return evalConditionDepthErr(sourceMap, condBody, params, depth)
}

func execPainlessListReplaceAllWithRec(recExpr, argExpr string, preRecVal any, hasPreRec bool, sourceMap, params map[string]any, depth int) (bool, error) {
	argExpr = normalizeMethodReferenceToLambdaPainless(argExpr, 1)
	arrowIdx := findNextUnquotedSubstr(argExpr, "->", 0)
	if arrowIdx <= 0 {
		return false, nil
	}
	pNames := parsePainlessLambdaHeader(argExpr[:arrowIdx])
	if len(pNames) == 0 {
		return false, nil
	}
	pName := pNames[0]
	body := strings.TrimSpace(argExpr[arrowIdx+2:])

	var recVal any
	if hasPreRec {
		recVal = preRecVal
	} else if (recExpr == "ctx" || recExpr == "ctx?") && params["ctx"] == nil {
		recVal = sourceMap
	} else {
		var err error
		recVal, err = evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
		if err != nil {
			return true, err
		}
	}
	if _, isMatcher := recVal.(*painlessMatcher); isMatcher {
		return false, nil
	}
	if recMap, isMap := recVal.(map[string]any); isMap && recMap != nil && len(pNames) >= 2 {
		if err := checkMutableContainerPainless(getOrInitEvalBudget(params), recMap); err != nil {
			return true, err
		}
		kName, vName := pNames[0], pNames[1]
		prevK, hadK := params[kName]
		prevV, hadV := params[vName]
		keys := visiblePainlessMapKeys(recMap)
		for _, k := range keys {
			params[kName] = k
			params[vName] = recMap[k]
			newVal, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
			if err != nil {
				if hadK {
					params[kName] = prevK
				} else {
					delete(params, kName)
				}
				if hadV {
					params[vName] = prevV
				} else {
					delete(params, vName)
				}
				return true, err
			}
			recMap[k] = newVal
		}
		if hadK {
			params[kName] = prevK
		} else {
			delete(params, kName)
		}
		if hadV {
			params[vName] = prevV
		} else {
			delete(params, vName)
		}
		if recExpr == "ctx" || recExpr == "ctx?" || recExpr == "ctx._source" || recExpr == "ctx?._source" || recExpr == "ctx._source?" || recExpr == "ctx?._source?" {
			for _, k := range keys {
				sourceMap[k] = recMap[k]
				syncSourceAliasToLocalVars(sourceMap, params, k)
			}
			return true, nil
		}
		for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
			if strings.HasPrefix(recExpr, pfx) {
				relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
				syncSourceAliasToLocalVars(sourceMap, params, relPath)
				return true, nil
			}
		}
		cleanRec := strings.TrimSuffix(recExpr, "?")
		mapPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
		if len(mapPath) > 0 {
			syncLocalVarAlias(sourceMap, params, decodeBracketSeg(mapPath[0]))
		}
		return true, nil
	}
	arr, ok := recVal.([]any)
	if !ok {
		return true, nil
	}
	if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
		return true, err
	}
	prevVal, hadPrev := params[pName]
	for i, item := range arr {
		params[pName] = item
		newVal, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
		if err != nil {
			if hadPrev {
				params[pName] = prevVal
			} else {
				delete(params, pName)
			}
			return true, err
		}
		arr[i] = newVal
	}
	if hadPrev {
		params[pName] = prevVal
	} else {
		delete(params, pName)
	}
	for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
		if strings.HasPrefix(recExpr, pfx) {
			relPath := strings.TrimSuffix(strings.TrimPrefix(recExpr, pfx), "?")
			syncSourceAliasToLocalVars(sourceMap, params, relPath)
			return true, nil
		}
	}
	cleanRec := strings.TrimSuffix(recExpr, "?")
	arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
	if len(arrPath) > 0 {
		syncLocalVarAlias(sourceMap, params, decodeBracketSeg(arrPath[0]))
	}
	return true, nil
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
		groups := make(map[string]any)
		for _, el := range items {
			keyVal, err := evalOne(el)
			if err != nil {
				return nil, err
			}
			kStr := encodePainlessMapKeyRound57(keyVal)
			bucket, _ := groups[kStr].([]any)
			if err := chargeBoundedSliceAllocationR78(budget, 1, "groupBy"); err != nil {
				return nil, err
			}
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
	items, ok := recVal.([]any)
	if !ok {
		switch rv := recVal.(type) {
		case []int64:
			var total int64
			for _, v := range rv {
				total += v
			}
			return total, nil
		case []float64:
			var total float64
			for _, v := range rv {
				total += v
			}
			return total, nil
		}
		return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "unsupported receiver for sum"}
	}
	budget := getOrInitEvalBudget(params)
	var sumInt int64
	var sumFloat float64
	hasFloat := false
	argTrim := strings.TrimSpace(argExpr)
	var pNames []string
	var body string
	if argTrim != "" {
		lam := normalizeMethodReferenceToLambdaPainless(argTrim, 1)
		arrowIdx := findNextUnquotedSubstr(lam, "->", 0)
		if arrowIdx <= 0 {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "expected lambda argument in sum"}
		}
		pNames = parsePainlessLambdaHeader(lam[:arrowIdx])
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
							keyStr := fmt.Sprintf("%v", kVal)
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
		if cur, exists := m[keyStr]; exists && cur != nil {
			return cur, nil
		}
		if arrowIdx <= 0 {
			return nil, nil
		}
		pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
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
		cur, exists := m[keyStr]
		if mName == ".computeIfPresent(" && (!exists || cur == nil) {
			return nil, nil
		}
		if arrowIdx <= 0 {
			return cur, nil
		}
		pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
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
				srcStream, lErr = splitLinesBoundedPainlessR78(fmt.Sprintf("%v", recVal), params)
				if lErr != nil {
					return nil, true, lErr
				}
			}
		case ".chars()", ".codePoints()":
			streamKind = "IntStream"
			if recVal != nil {
				var rErr error
				srcStream, rErr = stringRunesToInt64SliceBoundedR78(fmt.Sprintf("%v", recVal), params)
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
				srcStream = bs.streamSlice()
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
			sum := 0.0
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
				if f, okF := toFloat64WithRawPainless(it); okF {
					sum += f
				}
			}
			if cnt == 0 {
				terminalVal = nil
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
					cmp := comparePainlessValues(it, best)
					if (step.name == "min" && cmp < 0) || (step.name == "max" && cmp >= 0) {
						best = it
					}
				} else {
					pair := []any{best, it}
					if err := sortPainlessSliceInPlace(pair, cmpArg, sourceMap, params, depth+1); err != nil {
						return nil, true, err
					}
					if step.name == "min" {
						best = pair[0]
					} else {
						best = pair[1]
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
	cExpr := strings.TrimSpace(collectorExpr)
	if strings.HasPrefix(cExpr, "Collectors.joining(") && strings.HasSuffix(cExpr, ")") {
		joinArgStr := strings.TrimSpace(cExpr[len("Collectors.joining(") : len(cExpr)-1])
		joinArgs := splitTopLevelCommaPainless(joinArgStr)
		delim, prefix, suffix := "", "", ""
		if len(joinArgs) >= 1 {
			if dv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[0]), params, depth+1); err == nil && dv != nil {
				delim = fmt.Sprintf("%v", dv)
			}
		}
		if len(joinArgs) >= 3 {
			if pv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[1]), params, depth+1); err == nil && pv != nil {
				prefix = fmt.Sprintf("%v", pv)
			}
			if sv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(joinArgs[2]), params, depth+1); err == nil && sv != nil {
				suffix = fmt.Sprintf("%v", sv)
			}
		}
		parts := make([]string, len(items))
		for i, it := range items {
			parts[i] = formatValueForStringPainless(it)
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
		for _, it := range items {
			if isUnmodSet && (it == nil || it == painlessEmptyOptional) {
				return nil, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Collectors.toUnmodifiableSet does not permit null elements",
				}
			}
			seen := false
			for _, ex := range dedup {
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
		out := make([]any, 0, len(items))
		for _, it := range items {
			if isSet {
				seen := false
				for _, ex := range out {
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
			sum := 0.0
			if arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(fnExpr[:arrowIdx])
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
						if sumPfx == "Collectors.summingDouble(" || sumPfx == "Collectors.averagingDouble(" {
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
				return sum / float64(len(items)), nil
			}
			if sumPfx == "Collectors.summingDouble(" {
				return sum, nil
			}
			return int64(sum), nil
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
				vp := parsePainlessLambdaHeader(vFn[:vArrow])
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
									message: fmt.Sprintf("Duplicate key %s (attempted merging values %v and %v)", formatValueForStringPainless(kVal), prevEntry, vVal),
								}
							}
							mFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(mapArgs[2]), 2)
							if mArrow := findNextUnquotedSubstr(mFn, "->", 0); mArrow > 0 {
								mp := parsePainlessLambdaHeader(mFn[:mArrow])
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
						} else if subArr, ok := mv.([]any); ok {
							for _, el := range subArr {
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
			return newPainlessOptional("Optional", true, best), nil
		}
	}
	if strings.Contains(cExpr, "toSet") {
		return evalStreamCollectorPainless("Collectors.toSet()", items, sourceMap, params, depth)
	}
	return items, nil
}

func isOptionalCollectorExprPainless(collectorExpr string) bool {
	cExpr := strings.TrimSpace(collectorExpr)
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

func chargeBoundedSliceAllocationR78(budget *evalBudget, n int, kind string) error {
	if n > MaxPainlessSliceItems {
		return fmt.Errorf("%s length %d exceeds maximum (%d)", kind, n, MaxPainlessSliceItems)
	}
	return recordAllocatedElementsRound61(budget, n)
}

func stringToCharArrayBoundedR78(s string, params map[string]any) ([]any, error) {
	n := utf8.RuneCountInString(s)
	budget := getOrInitEvalBudget(params)
	if err := chargeBoundedSliceAllocationR78(budget, n, "char[]"); err != nil {
		return nil, err
	}
	out := make([]any, 0, n)
	for _, r := range s {
		out = append(out, string(r))
	}
	return markTypedArraySliceRound59(budget, out, "char[]"), nil
}

func stringRunesToInt64SliceBoundedR78(s string, params map[string]any) ([]any, error) {
	n := utf8.RuneCountInString(s)
	budget := getOrInitEvalBudget(params)
	if err := chargeBoundedSliceAllocationR78(budget, n, "IntStream"); err != nil {
		return nil, err
	}
	out := make([]any, 0, n)
	for _, r := range s {
		out = append(out, int64(r))
	}
	return out, nil
}

func splitOnTokenBoundedPainlessR78(s, tokenStr string, params map[string]any) ([]any, error) {
	budget := getOrInitEvalBudget(params)
	if tokenStr == "" {
		return markTypedArraySliceRound59(budget, []any{}, "String[]"), nil
	}
	n := strings.Count(s, tokenStr) + 1
	if err := chargeBoundedSliceAllocationR78(budget, n, "String[]"); err != nil {
		return nil, err
	}
	parts := strings.Split(s, tokenStr)
	out := make([]any, len(parts))
	for i, p := range parts {
		out[i] = p
	}
	return markTypedArraySliceRound59(budget, out, "String[]"), nil
}

func splitLinesBoundedPainlessR78(s string, params map[string]any) ([]any, error) {
	if s != "" {
		normalized := strings.TrimSuffix(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"), "\n")
		n := strings.Count(normalized, "\n") + 1
		if err := chargeBoundedSliceAllocationR78(getOrInitEvalBudget(params), n, "lines"); err != nil {
			return nil, err
		}
		parts := strings.Split(normalized, "\n")
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, nil
	}
	return []any{}, nil
}

func splitLinesPainless(s string) []any {
	if s == "" {
		return []any{}
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSuffix(s, "\n")
	parts := strings.Split(s, "\n")
	out := make([]any, len(parts))
	for i, p := range parts {
		out[i] = p
	}
	return out
}

func resolveStringSearchNeedlePainless(subVal any) (string, bool) {
	if subVal == nil {
		return "", false
	}
	switch tv := subVal.(type) {
	case int:
		if tv < 0 || tv > 0x10FFFF {
			return "", false
		}
		return string(rune(tv)), true // #nosec G115 -- bounds checked in 0..0x10FFFF
	case int64:
		if tv < 0 || tv > 0x10FFFF {
			return "", false
		}
		return string(rune(tv)), true // #nosec G115 -- bounds checked in 0..0x10FFFF
	case float64:
		if tv == float64(int64(tv)) {
			cp := int64(tv)
			if cp < 0 || cp > 0x10FFFF {
				return "", false
			}
			return string(rune(cp)), true // #nosec G115 -- bounds checked in 0..0x10FFFF
		}
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			if iv < 0 || iv > 0x10FFFF {
				return "", false
			}
			return string(rune(iv)), true // #nosec G115 -- bounds checked in 0..0x10FFFF
		}
	}
	return fmt.Sprintf("%v", subVal), true
}

func encodeStringBytesToPainlessByteSliceR77(s, charset string, params map[string]any) ([]any, error) {
	raw := encodeStringBytesPainlessR77(s, charset)
	budget := getOrInitEvalBudget(params)
	if err := chargeBoundedSliceAllocationR78(budget, len(raw), "byte[]"); err != nil {
		return nil, err
	}
	out := make([]any, len(raw))
	for i, b := range raw {
		if b < 128 {
			out[i] = int64(b)
		} else {
			out[i] = int64(b) - 256
		}
	}
	return markTypedArraySliceRound59(budget, out, "byte[]"), nil
}

func encodeStringBytesPainlessR77(s, charset string) []byte {
	cs := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(charset, "StandardCharsets.")))
	switch cs {
	case "", "UTF-8", "UTF_8", "UTF8":
		return []byte(s)
	case "ISO-8859-1", "ISO_8859_1", "LATIN1":
		out := make([]byte, 0, len(s))
		for _, r := range s {
			if r >= 0 && r <= 0xFF {
				out = append(out, byte(r)) // #nosec G115 -- bounds checked in 0..0xFF
			} else {
				out = append(out, '?')
			}
		}
		return out
	case "US-ASCII", "US_ASCII", "ASCII":
		out := make([]byte, 0, len(s))
		for _, r := range s {
			if r >= 0 && r <= 0x7F {
				out = append(out, byte(r)) // #nosec G115 -- bounds checked in 0..0x7F
			} else {
				out = append(out, '?')
			}
		}
		return out
	case "UTF-16BE", "UTF_16BE":
		u := utf16.Encode([]rune(s))
		out := make([]byte, 0, len(u)*2)
		for _, code := range u {
			out = binary.BigEndian.AppendUint16(out, code)
		}
		return out
	case "UTF-16LE", "UTF_16LE":
		u := utf16.Encode([]rune(s))
		out := make([]byte, 0, len(u)*2)
		for _, code := range u {
			out = binary.LittleEndian.AppendUint16(out, code)
		}
		return out
	default:
		return []byte(s)
	}
}

func toBytesPainless(v any) []byte {
	if v == nil {
		return nil
	}
	switch tv := v.(type) {
	case []byte:
		return tv
	case string:
		return []byte(tv)
	case []any:
		out := make([]byte, len(tv))
		for i, item := range tv {
			if f, ok := toFloat64(item); ok {
				out[i] = byte(int64(f)) // #nosec G115 -- intentional Java byte array element truncation
			} else if s, ok := item.(string); ok && len(s) > 0 {
				out[i] = s[0]
			}
		}
		return out
	default:
		return []byte(fmt.Sprintf("%v", v))
	}
}

func syncMutatedListExprPainless(listExpr string, arr []any, sourceMap, params map[string]any) {
	listExpr = strings.TrimSpace(expandDynamicBrackets(listExpr, sourceMap, params, 0))
	for _, pfx := range []string{"ctx?._source?.", "ctx?._source.", "ctx._source?.", "ctx._source."} {
		if strings.HasPrefix(listExpr, pfx) {
			relPath := strings.TrimSuffix(strings.TrimPrefix(listExpr, pfx), "?")
			setValueAtPath(sourceMap, strings.Split(relPath, "."), arr)
			syncSourceAliasToLocalVars(sourceMap, params, relPath)
			return
		}
	}
	cleanRec := strings.TrimSuffix(listExpr, "?")
	arrPath := normalizeLocalLHSPath(strings.Split(cleanRec, "."), params)
	if len(arrPath) > 0 {
		rootVar := decodeBracketSeg(arrPath[0])
		if _, exists := params[rootVar]; exists {
			setValueAtPath(params, arrPath, arr)
			syncLocalVarAlias(sourceMap, params, rootVar)
		}
	}
}

func lookupCtxMapKeyPainless(kStr string, sourceMap, params map[string]any) (any, bool) {
	switch kStr {
	case "_index":
		if v, ok := params["_ctx_index"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["__reindex_index"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["_index"]; ok {
			return v, v != nil
		}
		return nil, false
	case "_id":
		if v, ok := params["_ctx_id"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["__reindex_id"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["_id"]; ok {
			return v, v != nil
		}
		return nil, false
	case "_routing":
		if v, ok := params["_ctx_routing"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["_routing"]; ok {
			return v, v != nil
		}
		return nil, false
	case "_version":
		if v, ok := params["_ctx_version"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["__reindex_version"]; ok {
			return v, v != nil
		}
		if v, ok := sourceMap["_version"]; ok {
			return v, v != nil
		}
		return nil, false
	case "op":
		if v, ok := params["_ctx_op"]; ok {
			return v, true
		}
		return "index", true
	case "_now":
		if v, ok := params["_now"]; ok && v != nil {
			if f, fOk := toFloat64(v); fOk {
				return int64(f), true
			}
			return v, true
		}
		return getOrInitEvalBudget(params).nowMillis, true
	case "_source":
		return sourceMap, sourceMap != nil
	default:
		if sourceMap != nil && !isInternalPainlessMapKey(sourceMap, kStr) {
			v, exists := sourceMap[kStr]
			return v, exists
		}
		return nil, false
	}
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
			case 'M':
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
			case 'd':
				if len(tok) == 1 {
					sb.WriteString("2")
				} else {
					sb.WriteString("02")
				}
			case 'H':
				sb.WriteString("15")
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
				sb.WriteString(strings.Repeat("0", len(tok)))
			case 'n', 'N':
				sb.WriteString("999999999")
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
				case 2:
					sb.WriteString("Z0700")
				default:
					sb.WriteString("Z07:00")
				}
			case 'x':
				switch len(tok) {
				case 1:
					sb.WriteString("-07")
				case 2:
					sb.WriteString("-0700")
				default:
					sb.WriteString("-07:00")
				}
			case 'Z':
				if len(tok) >= 4 {
					sb.WriteString("Z07:00")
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

func resolveDateTimeFormatterLayoutPainless(fmtVal any) string {
	if fmtVal == nil {
		return time.RFC3339Nano
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", fmtVal))
	if idx := strings.Index(s, "@@"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	switch s {
	case "ISO_LOCAL_DATE", "ISO_DATE", "DateTimeFormatter.ISO_LOCAL_DATE", "DateTimeFormatter.ISO_DATE":
		return "2006-01-02"
	case "ISO_LOCAL_TIME", "ISO_TIME", "DateTimeFormatter.ISO_LOCAL_TIME", "DateTimeFormatter.ISO_TIME":
		return "15:04:05"
	case "ISO_OFFSET_TIME", "DateTimeFormatter.ISO_OFFSET_TIME":
		return "15:04:05Z07:00"
	case "BASIC_ISO_DATE", "DateTimeFormatter.BASIC_ISO_DATE":
		return "20060102"
	case "ISO_LOCAL_DATE_TIME", "DateTimeFormatter.ISO_LOCAL_DATE_TIME":
		return "2006-01-02T15:04:05"
	case "ISO_OFFSET_DATE_TIME", "ISO_ZONED_DATE_TIME", "ISO_INSTANT", "ISO_DATE_TIME",
		"DateTimeFormatter.ISO_OFFSET_DATE_TIME", "DateTimeFormatter.ISO_ZONED_DATE_TIME",
		"DateTimeFormatter.ISO_INSTANT", "DateTimeFormatter.ISO_DATE_TIME":
		return time.RFC3339Nano
	}
	if !strings.Contains(s, "2006") && !strings.Contains(s, "01") && !strings.Contains(s, "02") && !strings.Contains(s, "15") &&
		!strings.Contains(s, "Mon") && !strings.Contains(s, "Jan") && !strings.Contains(s, "PM") && !strings.Contains(s, "MST") && !strings.Contains(s, "Z07") {
		return translateJavaDateTimePatternToGo(s)
	}
	return s
}

func parseZoneLocationPainless(zVal any) *time.Location {
	if zVal == nil {
		return time.UTC
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", zVal))
	if s == "" || strings.EqualFold(s, "Z") || strings.EqualFold(s, "UTC") || strings.EqualFold(s, "GMT") || s == "ZoneOffset.UTC" {
		return time.UTC
	}
	if strings.HasPrefix(s, "UTC+") || strings.HasPrefix(s, "UTC-") || strings.HasPrefix(s, "GMT+") || strings.HasPrefix(s, "GMT-") {
		s = s[3:]
	}
	if len(s) >= 2 && (s[0] == '+' || s[0] == '-') {
		sign := 1
		if s[0] == '-' {
			sign = -1
		}
		rest := s[1:]
		var hrs, mins int
		if strings.Contains(rest, ":") {
			parts := strings.SplitN(rest, ":", 2)
			hrs, _ = strconv.Atoi(parts[0])
			mins, _ = strconv.Atoi(parts[1])
		} else if len(rest) == 4 {
			hrs, _ = strconv.Atoi(rest[:2])
			mins, _ = strconv.Atoi(rest[2:])
		} else {
			hrs, _ = strconv.Atoi(rest)
		}
		offsetSec := sign * (hrs*3600 + mins*60)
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
	var total time.Duration
	parsedAny := false
	for i := 0; i < len(s); {
		if s[i] == 'T' {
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
		val, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return 0, false
		}
		if partNeg {
			val = -val
		}
		unit := s[i]
		i++
		var d time.Duration
		if !inTime && unit == 'D' {
			d = time.Duration(val * float64(24*time.Hour))
		} else if inTime {
			switch unit {
			case 'H':
				d = time.Duration(val * float64(time.Hour))
			case 'M':
				d = time.Duration(val * float64(time.Minute))
			case 'S':
				d = time.Duration(val * float64(time.Second))
			default:
				return 0, false
			}
		} else {
			return 0, false
		}
		total += d
		parsedAny = true
	}
	if !parsedAny {
		return 0, false
	}
	if neg {
		total = -total
	}
	return total, true
}

func isNumericValuePainless(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64, json.Number, *painlessBigDecimal, *painlessBigInteger, *big.Float, *big.Int:
		return true
	default:
		return false
	}
}

func toInt64Painless(v any) (int64, bool) {
	switch tv := v.(type) {
	case *painlessBigDecimal:
		if tv == nil {
			return 0, false
		}
		return tv.longValue(), true
	case *painlessBigInteger:
		if tv == nil {
			return 0, false
		}
		return tv.longValue(), true
	case int:
		return int64(tv), true
	case int64:
		return tv, true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return int64(tv), true
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return iv, true
		}
		if fv, err := tv.Float64(); err == nil {
			return int64(fv), true
		}
	case string:
		s := strings.TrimSpace(tv)
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if f, ok := toFloat64(tv); ok {
			return int64(f), true
		}
	}
	return 0, false
}

func normalizeJavaNamedGroupsPainless(pat string) string {
	if !strings.Contains(pat, "(?<") {
		return pat
	}
	var sb strings.Builder
	sb.Grow(len(pat) + 8)
	inClass := false
	for i := 0; i < len(pat); i++ {
		if pat[i] == '\\' && i+1 < len(pat) {
			sb.WriteByte(pat[i])
			sb.WriteByte(pat[i+1])
			i++
			continue
		}
		if pat[i] == '[' {
			inClass = true
			sb.WriteByte(pat[i])
			continue
		}
		if pat[i] == ']' && inClass {
			inClass = false
			sb.WriteByte(pat[i])
			continue
		}
		if !inClass && i+3 < len(pat) && pat[i] == '(' && pat[i+1] == '?' && pat[i+2] == '<' && pat[i+3] != '=' && pat[i+3] != '!' {
			sb.WriteString("(?P<")
			i += 2
			continue
		}
		sb.WriteByte(pat[i])
	}
	return sb.String()
}

func compilePainlessRegexp(pat string) (*regexp.Regexp, error) {
	if len(pat) > MaxRegexPatternLen {
		return nil, &painlessExceptionError{
			exType:  "IllegalArgumentException",
			message: fmt.Sprintf("regex pattern length [%d] exceeds maximum allowed length [%d]", len(pat), MaxRegexPatternLen),
		}
	}
	return CompileBoundedRegex(normalizeJavaNamedGroupsPainless(pat))
}

func inspectStartAnchorPainless(pat string) (anchorType byte, multiline bool) {
	s := pat
	for len(s) > 0 {
		if strings.HasPrefix(s, "(?") {
			idx := 2
			neg := false
			localM := multiline
			validFlags := true
			for idx < len(s) && s[idx] != ')' && s[idx] != ':' {
				ch := s[idx]
				switch ch {
				case '-':
					neg = true
				case 'm':
					localM = !neg
				case 'i', 's', 'U':
				default:
					validFlags = false
				}
				if !validFlags {
					break
				}
				idx++
			}
			if validFlags && idx < len(s) && (s[idx] == ')' || s[idx] == ':') {
				multiline = localM
				s = s[idx+1:]
				continue
			}
		}
		if strings.HasPrefix(s, "(") && !strings.HasPrefix(s, "(?") {
			s = s[1:]
			continue
		}
		break
	}
	branches := splitTopLevelRegexBranchesPainless(s)
	if len(branches) == 0 {
		return 0, multiline
	}
	var commonAnchor byte
	for _, br := range branches {
		var bAnchor byte
		if strings.HasPrefix(br, `\A`) {
			bAnchor = 'A'
		} else if strings.HasPrefix(br, "^") {
			bAnchor = '^'
		} else {
			return 0, multiline
		}
		if commonAnchor == 0 {
			commonAnchor = bAnchor
		} else if commonAnchor != bAnchor {
			commonAnchor = '^'
		}
	}
	return commonAnchor, multiline
}

func inspectEndAnchorPainless(pat string) (anchorType byte, multiline bool) {
	s := pat
	for len(s) > 0 {
		if strings.HasPrefix(s, "(?") {
			idx := 2
			neg := false
			localM := multiline
			validFlags := true
			for idx < len(s) && s[idx] != ')' && s[idx] != ':' {
				ch := s[idx]
				switch ch {
				case '-':
					neg = true
				case 'm':
					localM = !neg
				case 'i', 's', 'U':
				default:
					validFlags = false
				}
				if !validFlags {
					break
				}
				idx++
			}
			if validFlags && idx < len(s) && s[idx] == ')' {
				multiline = localM
				s = s[idx+1:]
				continue
			}
			if validFlags && idx < len(s) && s[idx] == ':' {
				if closeIdx := findMatchingDelimiter(s, 0, '(', ')'); closeIdx == len(s)-1 {
					multiline = localM
					s = s[idx+1 : closeIdx]
					continue
				}
			}
		}
		if len(s) >= 2 && s[0] == '(' && !strings.HasPrefix(s, "(?") {
			if closeIdx := findMatchingDelimiter(s, 0, '(', ')'); closeIdx == len(s)-1 {
				s = s[1:closeIdx]
				continue
			}
		}
		break
	}
	branches := splitTopLevelRegexBranchesPainless(s)
	if len(branches) == 0 {
		return 0, multiline
	}
	countTrailingBackslashes := func(str string) int {
		n := 0
		for i := len(str) - 1; i >= 0 && str[i] == '\\'; i-- {
			n++
		}
		return n
	}
	var commonAnchor byte
	for _, br := range branches {
		var bAnchor byte
		if (strings.HasSuffix(br, `\z`) || strings.HasSuffix(br, `\Z`)) && countTrailingBackslashes(br[:len(br)-1])%2 == 1 {
			bAnchor = 'z'
		} else if strings.HasSuffix(br, "$") && countTrailingBackslashes(br[:len(br)-1])%2 == 0 {
			bAnchor = '$'
		} else {
			return 0, multiline
		}
		if commonAnchor == 0 {
			commonAnchor = bAnchor
		} else if commonAnchor != bAnchor {
			commonAnchor = '$'
		}
	}
	return commonAnchor, multiline
}

func splitTopLevelRegexBranchesPainless(s string) []string {
	var out []string
	depth := 0
	inClass := false
	last := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '[' {
			inClass = true
			continue
		}
		if s[i] == ']' && inClass {
			inClass = false
			continue
		}
		if inClass {
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '|':
			if depth == 0 {
				out = append(out, s[last:i])
				last = i + 1
			}
		}
	}
	out = append(out, s[last:])
	return out
}

func findSubmatchIndexFromPosPainless(re *regexp.Regexp, input string, pos int) []int {
	if re == nil || pos < 0 || pos > len(input) {
		return nil
	}
	if pos > 0 {
		anchor, multiline := inspectStartAnchorPainless(re.String())
		if anchor == 'A' {
			return nil
		}
		if anchor == '^' {
			if !multiline {
				return nil
			}
			if input[pos-1] != '\n' {
				nlIdx := strings.IndexByte(input[pos:], '\n')
				if nlIdx < 0 {
					return nil
				}
				pos += nlIdx + 1
			}
		}
	}
	loc := re.FindStringSubmatchIndex(input[pos:])
	if loc == nil {
		return nil
	}
	shifted := make([]int, len(loc))
	for i, v := range loc {
		if v >= 0 {
			shifted[i] = v + pos
		} else {
			shifted[i] = -1
		}
	}
	return shifted
}

func formatArraysToStringPainless(arr []any, deep bool) string {
	return formatArraysToStringCycleSafeRound60(arr, deep)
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
	var years, months, days int
	parsedAny := false
	for i := 0; i < len(s); {
		partSign := 1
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
		val, err := strconv.Atoi(s[start:i])
		if err != nil {
			return painlessPeriod{}, false
		}
		val *= neg * partSign
		unit := s[i]
		i++
		switch unit {
		case 'Y':
			years += val
		case 'M':
			months += val
		case 'W':
			days += val * 7
		case 'D':
			days += val
		default:
			return painlessPeriod{}, false
		}
		parsedAny = true
	}
	if !parsedAny {
		return painlessPeriod{}, false
	}
	return painlessPeriod{years: years, months: months, days: days}, true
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

func attachZoneToFormatterPainless(fmtVal, zVal any) string {
	base := "ISO_ZONED_DATE_TIME"
	if fmtVal != nil {
		base = strings.TrimSpace(fmt.Sprintf("%v", fmtVal))
		if idx := strings.Index(base, "@@"); idx >= 0 {
			base = strings.TrimSpace(base[:idx])
		}
	}
	zStr := "UTC"
	if zVal != nil {
		zStr = strings.TrimSpace(fmt.Sprintf("%v", zVal))
	}
	return base + "@@" + zStr
}

func splitFormatterAndZonePainless(fmtVal any) (string, *time.Location) {
	layout := resolveDateTimeFormatterLayoutPainless(fmtVal)
	if fmtVal == nil {
		return layout, nil
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", fmtVal))
	if idx := strings.Index(s, "@@"); idx >= 0 {
		zPart := strings.TrimSpace(s[idx+2:])
		if zPart != "" {
			return layout, parseZoneLocationPainless(zPart)
		}
	}
	return layout, nil
}

func parseAndFormatUUIDPainless(s string) (string, bool) {
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return "", false
	}
	maxLens := []int{8, 4, 4, 4, 12}
	var out [5]string
	for i, p := range parts {
		if len(p) == 0 || len(p) > maxLens[i] {
			return "", false
		}
		val, err := strconv.ParseUint(p, 16, 64)
		if err != nil {
			return "", false
		}
		out[i] = fmt.Sprintf("%0*x", maxLens[i], val)
	}
	return strings.Join(out[:], "-"), true
}

func evalOptionalOrElseThrowSupplierPainless(argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	trimmed := strings.TrimSpace(argExpr)
	if trimmed == "" {
		return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
	}
	if strings.HasSuffix(trimmed, "::new") {
		exType := strings.TrimSpace(strings.TrimSuffix(trimmed, "::new"))
		for _, pfx := range []string{"java.util.", "java.lang."} {
			exType = strings.TrimPrefix(exType, pfx)
		}
		if exType == "" {
			exType = "NoSuchElementException"
		}
		return nil, &painlessExceptionError{exType: exType, message: ""}
	}
	normArg := normalizeMethodReferenceToLambdaPainless(trimmed, 0)
	if arrowIdx := findNextUnquotedSubstr(normArg, "->", 0); arrowIdx >= 0 {
		body := strings.TrimSpace(normArg[arrowIdx+2:])
		if strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}") {
			body = strings.TrimSpace(body[1 : len(body)-1])
		}
		body = strings.TrimSuffix(strings.TrimSpace(body), ";")
		if strings.HasPrefix(body, "return ") {
			body = strings.TrimSpace(strings.TrimPrefix(body, "return "))
		} else if strings.HasPrefix(body, "throw ") {
			body = strings.TrimSpace(strings.TrimPrefix(body, "throw "))
		}
		if strings.HasPrefix(body, "new ") {
			rest := strings.TrimSpace(body[4:])
			if openP := strings.IndexByte(rest, '('); openP > 0 {
				if closeP := findMatchingDelimiter(rest, openP, '(', ')'); closeP > openP {
					exType := strings.TrimSpace(rest[:openP])
					for _, pfx := range []string{"java.util.", "java.lang."} {
						exType = strings.TrimPrefix(exType, pfx)
					}
					msgArg := strings.TrimSpace(rest[openP+1 : closeP])
					msgStr := ""
					if msgArg != "" {
						mv, err := evalRHSExprDepth(sourceMap, msgArg, params, depth+1)
						if err != nil {
							return nil, err
						}
						if mv != nil {
							msgStr = fmt.Sprintf("%v", mv)
						}
					}
					return nil, &painlessExceptionError{exType: exType, message: msgStr}
				}
			}
		}
		val, err := evalPainlessLambdaBody(normArg[arrowIdx+2:], sourceMap, params, depth+1)
		if err != nil {
			return nil, err
		}
		if m, ok := val.(map[string]any); ok {
			if exType, hasEx := m["__exc_type"].(string); hasEx && exType != "" {
				msg, _ := m["message"].(string)
				return nil, &painlessExceptionError{exType: exType, message: msg}
			}
		}
	}
	return nil, &painlessExceptionError{exType: "NoSuchElementException", message: "No value present"}
}

func translateEscapesPainless(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	n := len(s)
	for i := 0; i < n; i++ {
		if s[i] != '\\' || i+1 >= n {
			sb.WriteByte(s[i])
			continue
		}
		i++
		c := s[i]
		switch c {
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'n':
			sb.WriteByte('\n')
		case 'r':
			sb.WriteByte('\r')
		case 's':
			sb.WriteByte(' ')
		case 't':
			sb.WriteByte('\t')
		case '\'':
			sb.WriteByte('\'')
		case '"':
			sb.WriteByte('"')
		case '\\':
			sb.WriteByte('\\')
		case '\n':
			// Line continuation: discard backslash and newline
		case '\r':
			if i+1 < n && s[i+1] == '\n' {
				i++
			}
		default:
			if c >= '0' && c <= '7' {
				maxDigits := 3
				if c > '3' {
					maxDigits = 2
				}
				octVal := int(c - '0')
				digits := 1
				for digits < maxDigits && i+1 < n && s[i+1] >= '0' && s[i+1] <= '7' {
					i++
					octVal = octVal*8 + int(s[i]-'0')
					digits++
				}
				sb.WriteByte(byte(octVal)) // #nosec G115 -- octal escape in 0..255
			} else {
				sb.WriteByte(c)
			}
		}
	}
	return sb.String()
}

func evalUUIDZeroArgMethodPainless(mSuffix string, recVal any) (any, error) {
	s, ok := parseAndFormatUUIDPainless(strings.TrimSpace(fmt.Sprintf("%v", recVal)))
	if !ok {
		return int64(0), nil
	}
	parts := strings.Split(s, "-")
	p0, _ := strconv.ParseUint(parts[0], 16, 64)
	p1, _ := strconv.ParseUint(parts[1], 16, 64)
	p2, _ := strconv.ParseUint(parts[2], 16, 64)
	p3, _ := strconv.ParseUint(parts[3], 16, 64)
	p4, _ := strconv.ParseUint(parts[4], 16, 64)
	msb := (p0 << 32) | (p1 << 16) | p2
	lsb := (p3 << 48) | p4
	switch mSuffix {
	case ".getMostSignificantBits()":
		return int64(msb), nil // #nosec G115 -- intentional 64-bit signed UUID MSB
	case ".getLeastSignificantBits()":
		return int64(lsb), nil // #nosec G115 -- intentional 64-bit signed UUID LSB
	case ".version()":
		return int64((msb >> 12) & 0x0f), nil // #nosec G115 -- 4-bit version
	case ".variant()":
		if (lsb >> 63) == 0 {
			return int64(0), nil
		}
		if ((lsb >> 62) & 0x3) == 2 {
			return int64(2), nil
		}
		return int64((lsb >> 61) & 0x7), nil // #nosec G115 -- 3-bit variant
	}
	return int64(0), nil
}

func evalHexFormatMethodPainless(mName string, recVal any, argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	hf, ok := recVal.(painlessHexFormat)
	if !ok {
		hf = painlessHexFormat{}
	}
	args := splitTopLevelCommaPainless(argExpr)
	switch mName {
	case ".withPrefix(":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, err
			}
			hf.prefix = fmt.Sprintf("%v", v)
		}
		return hf, nil
	case ".withSuffix(":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, err
			}
			hf.suffix = fmt.Sprintf("%v", v)
		}
		return hf, nil
	case ".withDelimiter(":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, err
			}
			hf.delimiter = fmt.Sprintf("%v", v)
		}
		return hf, nil
	case ".formatHex(":
		if len(args) == 0 {
			return "", nil
		}
		v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return "", err
		}
		raw := toBytesPainless(v0)
		if len(args) >= 3 {
			fVal, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err1 != nil {
				return "", err1
			}
			tVal, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
			if err2 != nil {
				return "", err2
			}
			fromIdx, _ := toInt64Painless(fVal)
			toIdx, _ := toInt64Painless(tVal)
			if fromIdx < 0 || toIdx < fromIdx || int(toIdx) > len(raw) {
				return "", &painlessExceptionError{
					exType:  "IndexOutOfBoundsException",
					message: fmt.Sprintf("Range [%d, %d) out of bounds for length %d", fromIdx, toIdx, len(raw)),
				}
			}
			raw = raw[int(fromIdx):int(toIdx)]
		}
		if len(raw) == 0 {
			return "", nil
		}
		parts := make([]string, len(raw))
		for i, b := range raw {
			var h string
			if hf.upperCase {
				h = fmt.Sprintf("%02X", b)
			} else {
				h = fmt.Sprintf("%02x", b)
			}
			parts[i] = hf.prefix + h + hf.suffix
		}
		return strings.Join(parts, hf.delimiter), nil
	case ".parseHex(":
		if len(args) == 0 {
			return []any{}, nil
		}
		v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, err
		}
		s := fmt.Sprintf("%v", v0)
		if len(args) >= 3 {
			fVal, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err1 != nil {
				return nil, err1
			}
			tVal, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
			if err2 != nil {
				return nil, err2
			}
			fromIdx, _ := toInt64Painless(fVal)
			toIdx, _ := toInt64Painless(tVal)
			if fromIdx < 0 || toIdx < fromIdx || int(toIdx) > len(s) {
				return nil, &painlessExceptionError{
					exType:  "IndexOutOfBoundsException",
					message: fmt.Sprintf("Range [%d, %d) out of bounds for length %d", fromIdx, toIdx, len(s)),
				}
			}
			s = s[int(fromIdx):int(toIdx)]
		}
		if s == "" {
			return []any{}, nil
		}
		parseTwoHex := func(pair string) (int64, error) {
			if len(pair) != 2 {
				return 0, &painlessExceptionError{exType: "IllegalArgumentException", message: "invalid hex pair"}
			}
			bv, pErr := strconv.ParseUint(pair, 16, 8)
			if pErr != nil {
				return 0, &painlessExceptionError{exType: "IllegalArgumentException", message: pErr.Error()}
			}
			return int64(bv), nil
		}
		if hf.delimiter != "" {
			tokens := strings.Split(s, hf.delimiter)
			out := make([]any, 0, len(tokens))
			for _, tok := range tokens {
				if !strings.HasPrefix(tok, hf.prefix) || !strings.HasSuffix(tok, hf.suffix) || len(tok) != len(hf.prefix)+2+len(hf.suffix) {
					return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "invalid hex token"}
				}
				hexPair := tok[len(hf.prefix) : len(tok)-len(hf.suffix)]
				bv, pErr := parseTwoHex(hexPair)
				if pErr != nil {
					return nil, pErr
				}
				out = append(out, bv)
			}
			return out, nil
		}
		stepLen := len(hf.prefix) + 2 + len(hf.suffix)
		if len(s)%stepLen != 0 {
			return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "invalid hex string length"}
		}
		out := make([]any, 0, len(s)/stepLen)
		for i := 0; i < len(s); i += stepLen {
			tok := s[i : i+stepLen]
			if !strings.HasPrefix(tok, hf.prefix) || !strings.HasSuffix(tok, hf.suffix) {
				return nil, &painlessExceptionError{exType: "IllegalArgumentException", message: "invalid hex affix"}
			}
			hexPair := tok[len(hf.prefix) : len(tok)-len(hf.suffix)]
			bv, pErr := parseTwoHex(hexPair)
			if pErr != nil {
				return nil, pErr
			}
			out = append(out, bv)
		}
		return out, nil
	case ".toHexDigits(":
		if len(args) == 0 {
			return "", nil
		}
		raw0 := strings.TrimSpace(args[0])
		v0, err := evalRHSExprDepth(sourceMap, raw0, params, depth+1)
		if err != nil {
			return "", err
		}
		digits := 8
		if len(args) >= 2 {
			dVal, errD := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if errD != nil {
				return "", errD
			}
			if dInt, okD := toInt64Painless(dVal); okD {
				if dInt < 0 || dInt > 16 {
					return "", &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("digits out of range: %d", dInt)}
				}
				digits = int(dInt)
			}
		} else if strings.HasPrefix(raw0, "(byte)") {
			digits = 2
		} else if strings.HasPrefix(raw0, "(short)") || strings.HasPrefix(raw0, "(char)") {
			digits = 4
		} else if strings.HasPrefix(raw0, "(long)") || strings.HasSuffix(strings.ToUpper(raw0), "L") {
			digits = 16
		} else if s, okS := v0.(string); okS && utf8.RuneCountInString(s) == 1 {
			r, _ := utf8.DecodeRuneInString(s)
			if hf.upperCase {
				return fmt.Sprintf("%04X", uint16(r)), nil // #nosec G115 -- char code unit
			}
			return fmt.Sprintf("%04x", uint16(r)), nil // #nosec G115 -- char code unit
		} else if iv, okI := toInt64Painless(v0); okI && (iv > math.MaxInt32 || iv < math.MinInt32) {
			digits = 16
		}
		if digits == 0 {
			return "", nil
		}
		iv, _ := toInt64Painless(v0)
		uVal := uint64(iv) // #nosec G115 -- bit pattern formatting
		if digits < 16 {
			uVal &= (uint64(1) << (digits * 4)) - 1
		}
		if hf.upperCase {
			return fmt.Sprintf("%0*X", digits, uVal), nil
		}
		return fmt.Sprintf("%0*x", digits, uVal), nil
	case ".fromHexDigits(", ".fromHexDigitsToLong(":
		if len(args) == 0 {
			return int64(0), nil
		}
		v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return int64(0), err
		}
		s := fmt.Sprintf("%v", v0)
		if len(args) >= 3 {
			fVal, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err1 != nil {
				return int64(0), err1
			}
			tVal, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
			if err2 != nil {
				return int64(0), err2
			}
			fromIdx, _ := toInt64Painless(fVal)
			toIdx, _ := toInt64Painless(tVal)
			if fromIdx < 0 || toIdx < fromIdx || int(toIdx) > len(s) {
				return int64(0), &painlessExceptionError{
					exType:  "IndexOutOfBoundsException",
					message: fmt.Sprintf("Range [%d, %d) out of bounds for length %d", fromIdx, toIdx, len(s)),
				}
			}
			s = s[int(fromIdx):int(toIdx)]
		}
		maxLen := 8
		if mName == ".fromHexDigitsToLong(" {
			maxLen = 16
		}
		if len(s) == 0 || len(s) > maxLen {
			return int64(0), &painlessExceptionError{exType: "NumberFormatException", message: fmt.Sprintf("For input string: %q", s)}
		}
		uVal, pErr := strconv.ParseUint(s, 16, 64)
		if pErr != nil {
			return int64(0), &painlessExceptionError{exType: "NumberFormatException", message: fmt.Sprintf("For input string: %q", s)}
		}
		if mName == ".fromHexDigits(" {
			return int64(int32(uint32(uVal))), nil // #nosec G115 -- Java 32-bit int result
		}
		return int64(uVal), nil // #nosec G115 -- Java 64-bit long result
	case ".isHexDigit(":
		if len(args) == 0 {
			return false, nil
		}
		v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return false, err
		}
		var ch rune
		if s, okS := v0.(string); okS && len(s) > 0 {
			ch, _ = utf8.DecodeRuneInString(s)
		} else if iv, okI := toInt64Painless(v0); okI {
			ch = rune(iv) // #nosec G115 -- char code point
		}
		return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'), nil
	case ".fromHexDigit(":
		if len(args) == 0 {
			return int64(0), &painlessExceptionError{exType: "NumberFormatException", message: "empty"}
		}
		v0, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return int64(0), err
		}
		var ch rune
		if s, okS := v0.(string); okS && len(s) > 0 {
			ch, _ = utf8.DecodeRuneInString(s)
		} else if iv, okI := toInt64Painless(v0); okI {
			ch = rune(iv) // #nosec G115 -- char code point
		}
		switch {
		case ch >= '0' && ch <= '9':
			return int64(ch - '0'), nil
		case ch >= 'a' && ch <= 'f':
			return int64(ch - 'a' + 10), nil
		case ch >= 'A' && ch <= 'F':
			return int64(ch - 'A' + 10), nil
		default:
			return int64(0), &painlessExceptionError{exType: "NumberFormatException", message: fmt.Sprintf("not a hexadecimal digit: %q", ch)}
		}
	}
	return recVal, nil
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
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[0]
			v := tv[k]
			delete(tv, k)
			if bm, ok := tv["__backing_map"].(map[string]any); ok && bm != nil {
				delete(bm, k)
			}
			syncMutatedMapExprPainless(recExpr, sourceMap, params)
			return map[string]any{"key": k, "value": v}, nil
		case ".pollLastEntry()":
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), tv); err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, nil
			}
			k := keys[len(keys)-1]
			v := tv[k]
			delete(tv, k)
			if bm, ok := tv["__backing_map"].(map[string]any); ok && bm != nil {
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
					skipAccum += int(sk)
					continue
				}
			}
			break
		} else if st.name == "limit" {
			if lv, err := evalRHSExprDepth(sourceMap, st.args, params, depth+1); err == nil {
				if lim, ok := toInt64Painless(lv); ok && lim >= 0 && skipAccum+int(lim) < maxItems {
					maxItems = skipAccum + int(lim)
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
	if len(nextParams) == 0 {
		return []any{seedVal}, nil
	}
	nextParam := nextParams[0]
	nextBody := nextExpr[nextArrow+2:]

	var hasNextParam, hasNextBody string
	if hasNextExpr != "" {
		if hnArrow := findNextUnquotedSubstr(hasNextExpr, "->", 0); hnArrow > 0 {
			if hnp := parsePainlessLambdaHeader(hasNextExpr[:hnArrow]); len(hnp) > 0 {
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

func evalNumericBitSetJoinerComparatorMethodPainless(mName string, recVal any, argExpr string, sourceMap, params map[string]any, depth int) (any, error) {
	args := splitTopLevelCommaPainless(argExpr)
	evalArg := func(idx int) (any, error) {
		if idx < 0 || idx >= len(args) {
			return nil, nil
		}
		return evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
	}
	// BigDecimal methods
	if bd, ok := recVal.(*painlessBigDecimal); ok && bd != nil && bd.unscaled != nil {
		switch mName {
		case ".subtract(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			res, subErr := bd.subChecked(other)
			if subErr != nil {
				return nil, subErr
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					return applyMathContextPainless(res, mc)
				}
			}
			return res, nil
		case ".multiply(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					res, mulErr := bd.mulChecked(other)
					if mulErr != nil {
						return nil, mulErr
					}
					return applyMathContextPainless(res, mc)
				}
			}
			return bd.mulChecked(other)
		case ".divide(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			if other.unscaled.Sign() == 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Division by zero"}
			}
			if err := checkBigDecimalBoundsPainless(bd); err != nil {
				return nil, err
			}
			if err := checkBigDecimalBoundsPainless(other); err != nil {
				return nil, err
			}
			if len(args) == 1 {
				prefScale64 := int64(bd.scale) - int64(other.scale)
				if prefScale64 > int64(maxBigDecimalScale) || prefScale64 < -int64(maxBigDecimalScale) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigDecimal divide scale %d exceeds bounds [-%d, %d]", prefScale64, maxBigDecimalScale, maxBigDecimalScale),
					}
				}
				res, dErr := divideExactBigDecimalPainless(bd, other)
				if dErr != nil {
					return nil, dErr
				}
				if err := checkBigDecimalBoundsPainless(res); err != nil {
					return nil, err
				}
				return res, nil
			}
			a1, err1 := evalArg(1)
			if err1 != nil {
				return nil, err1
			}
			if mc, okMC := a1.(painlessMathContext); okMC {
				return divideBigDecimalWithMathContextPainless(bd, other, mc)
			}
			if len(args) == 2 {
				if modeStr, isStr := a1.(string); isStr {
					return bd.div(other, bd.scale, normalizeRoundingModePainless(modeStr))
				}
				sc64, scErr := extractInt64BoundArgPainless(a1)
				if scErr != nil {
					return nil, scErr
				}
				if sc64 < -int64(maxBigDecimalScale) || sc64 > int64(maxBigDecimalScale) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", sc64, maxBigDecimalScale, maxBigDecimalScale),
					}
				}
				return bd.div(other, int(sc64), "HALF_UP")
			}
			if len(args) >= 3 {
				sc64, scErr := extractInt64BoundArgPainless(a1)
				if scErr != nil {
					return nil, scErr
				}
				if sc64 < -int64(maxBigDecimalScale) || sc64 > int64(maxBigDecimalScale) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", sc64, maxBigDecimalScale, maxBigDecimalScale),
					}
				}
				a2, err2 := evalArg(2)
				if err2 != nil {
					return nil, err2
				}
				return bd.div(other, int(sc64), normalizeRoundingModePainless(a2))
			}
			return bd.div(other, bd.scale, "HALF_UP")
		case ".remainder(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			if other.unscaled.Sign() == 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Division by zero"}
			}
			_, rem, errD := bd.divideAndRemainder(other)
			if errD != nil {
				return nil, errD
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					return applyMathContextPainless(rem, mc)
				}
			}
			return rem, nil
		case ".divideToIntegralValue(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, okO := parsePainlessBigDecimal(a0)
			if !okO {
				return nil, nil
			}
			q, _, errD := bd.divideAndRemainder(other)
			if errD != nil {
				return nil, errD
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					return applyMathContextPainless(q, mc)
				}
			}
			return q, nil
		case ".divideAndRemainder(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, okO := parsePainlessBigDecimal(a0)
			if !okO {
				return nil, nil
			}
			q, rem, errD := bd.divideAndRemainder(other)
			if errD != nil {
				return nil, errD
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					var errMC error
					q, errMC = applyMathContextPainless(q, mc)
					if errMC != nil {
						return nil, errMC
					}
					rem, errMC = applyMathContextPainless(rem, mc)
					if errMC != nil {
						return nil, errMC
					}
				}
			}
			return []any{q, rem}, nil
		case ".pow(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < 0 || n64 > int64(maxBigDecimalPow) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal pow exponent %d exceeds bounds [0, %d]", n64, maxBigDecimalPow),
				}
			}
			if err := checkBigDecimalBoundsPainless(bd); err != nil {
				return nil, err
			}
			n := int(n64)
			if bd.scale != 0 && n > 0 {
				if int64(bd.scale) > int64(maxBigDecimalScale)/int64(n) || int64(bd.scale) < -int64(maxBigDecimalScale)/int64(n) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigDecimal pow scale %d*%d exceeds bounds [-%d, %d]", bd.scale, n, maxBigDecimalScale, maxBigDecimalScale),
					}
				}
			}
			var resUnscaled *big.Int
			if bd.unscaled.Sign() == 0 {
				if n == 0 {
					resUnscaled = big.NewInt(1)
				} else {
					resUnscaled = big.NewInt(0)
				}
			} else if bd.unscaled.Cmp(big.NewInt(1)) == 0 {
				resUnscaled = big.NewInt(1)
			} else if bd.unscaled.Cmp(big.NewInt(-1)) == 0 {
				if n%2 == 1 {
					resUnscaled = big.NewInt(-1)
				} else {
					resUnscaled = big.NewInt(1)
				}
			} else {
				if bd.unscaled.BitLen() > 1 && int64(bd.unscaled.BitLen()-1)*n64 >= int64(maxBigIntBits) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigDecimal pow result exceeds maximum bit length (%d)", maxBigIntBits),
					}
				}
				resUnscaled = new(big.Int).Exp(bd.unscaled, big.NewInt(n64), nil)
				if err := checkBigIntBitsPainless(resUnscaled); err != nil {
					return nil, err
				}
			}
			res := &painlessBigDecimal{
				unscaled: resUnscaled,
				scale:    bd.scale * n,
			}
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				if mc, okMC := a1.(painlessMathContext); okMC {
					return applyMathContextPainless(res, mc)
				}
			}
			return res, nil
		case ".setScale(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			sc64, errSc := extractInt64BoundArgPainless(a0)
			if errSc != nil {
				return nil, errSc
			}
			if sc64 < -int64(maxBigDecimalScale) || sc64 > int64(maxBigDecimalScale) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", sc64, maxBigDecimalScale, maxBigDecimalScale),
				}
			}
			mode := "UNNECESSARY"
			if len(args) >= 2 {
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				mode = normalizeRoundingModePainless(a1)
			}
			return bd.setScale(int(sc64), mode)
		case ".min(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			if bd.cmp(other) <= 0 {
				return bd, nil
			}
			return other, nil
		case ".max(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, bdErr := parsePainlessBigDecimalChecked(a0)
			if bdErr != nil {
				return nil, bdErr
			}
			if other == nil {
				return nil, nil
			}
			if bd.cmp(other) >= 0 {
				return bd, nil
			}
			return other, nil
		case ".movePointLeft(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if err := checkBigDecimalBoundsPainless(bd); err != nil {
				return nil, err
			}
			if n64 < -int64(maxBigDecimalScale)*2 || n64 > int64(maxBigDecimalScale)*2 {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal movePointLeft(%d) exceeds scale bounds [-%d, %d]", n64, maxBigDecimalScale, maxBigDecimalScale),
				}
			}
			newScale := int64(bd.scale) + n64
			if err := checkBigDecimalScalePainless(int(newScale)); err != nil {
				return nil, err
			}
			return &painlessBigDecimal{
				unscaled: new(big.Int).Set(bd.unscaled),
				scale:    int(newScale),
			}, nil
		case ".movePointRight(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if err := checkBigDecimalBoundsPainless(bd); err != nil {
				return nil, err
			}
			if n64 < -int64(maxBigDecimalScale)*2 || n64 > int64(maxBigDecimalScale)*2 {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal movePointRight(%d) exceeds scale bounds [-%d, %d]", n64, maxBigDecimalScale, maxBigDecimalScale),
				}
			}
			newScale := int64(bd.scale) - n64
			if err := checkBigDecimalScalePainless(int(newScale)); err != nil {
				return nil, err
			}
			return &painlessBigDecimal{
				unscaled: new(big.Int).Set(bd.unscaled),
				scale:    int(newScale),
			}, nil
		case ".scaleByPowerOfTen(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if err := checkBigDecimalBoundsPainless(bd); err != nil {
				return nil, err
			}
			if n64 < -int64(maxBigDecimalScale)*2 || n64 > int64(maxBigDecimalScale)*2 {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigDecimal scaleByPowerOfTen(%d) exceeds scale bounds [-%d, %d]", n64, maxBigDecimalScale, maxBigDecimalScale),
				}
			}
			newScale := int64(bd.scale) - n64
			if err := checkBigDecimalScalePainless(int(newScale)); err != nil {
				return nil, err
			}
			return &painlessBigDecimal{
				unscaled: new(big.Int).Set(bd.unscaled),
				scale:    int(newScale),
			}, nil
		case ".round(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if mc, okMC := a0.(painlessMathContext); okMC {
				return applyMathContextPainless(bd, mc)
			}
			return bd, nil
		case ".abs(":
			res := &painlessBigDecimal{unscaled: new(big.Int).Abs(bd.unscaled), scale: bd.scale}
			if len(args) >= 1 && strings.TrimSpace(argExpr) != "" {
				a0, err := evalArg(0)
				if err != nil {
					return nil, err
				}
				if mc, okMC := a0.(painlessMathContext); okMC {
					return applyMathContextPainless(res, mc)
				}
			}
			return res, nil
		case ".negate(":
			res := &painlessBigDecimal{unscaled: new(big.Int).Neg(bd.unscaled), scale: bd.scale}
			if len(args) >= 1 && strings.TrimSpace(argExpr) != "" {
				a0, err := evalArg(0)
				if err != nil {
					return nil, err
				}
				if mc, okMC := a0.(painlessMathContext); okMC {
					return applyMathContextPainless(res, mc)
				}
			}
			return res, nil
		case ".toString(":
			return bd.String(), nil
		}
	}

	// BigInteger methods
	if bi, ok := recVal.(*painlessBigInteger); ok && bi != nil && bi.val != nil {
		if err := checkBigIntBitsPainless(bi.val); err != nil {
			return nil, err
		}
		switch mName {
		case ".subtract(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, biErr := parsePainlessBigIntegerChecked(a0)
			if biErr != nil {
				return nil, biErr
			}
			if other != nil {
				res := new(big.Int).Sub(bi.val, other.val)
				if err := checkBigIntBitsPainless(res); err != nil {
					return nil, err
				}
				return newPainlessBigInteger(res), nil
			}
		case ".multiply(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			other, biErr := parsePainlessBigIntegerChecked(a0)
			if biErr != nil {
				return nil, biErr
			}
			if other != nil {
				if bi.val.Sign() != 0 && other.val.Sign() != 0 {
					if int64(bi.val.BitLen()-1)+int64(other.val.BitLen()-1) >= int64(maxBigIntBits) {
						return nil, &painlessExceptionError{
							exType:  "ArithmeticException",
							message: fmt.Sprintf("BigInteger product exceeds maximum bit length (%d)", maxBigIntBits),
						}
					}
				}
				res := new(big.Int).Mul(bi.val, other.val)
				if err := checkBigIntBitsPainless(res); err != nil {
					return nil, err
				}
				return newPainlessBigInteger(res), nil
			}
		case ".divide(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if other.val.Sign() == 0 {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger divide by zero"}
				}
				return newPainlessBigInteger(new(big.Int).Quo(bi.val, other.val)), nil
			}
		case ".remainder(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if other.val.Sign() == 0 {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger divide by zero"}
				}
				return newPainlessBigInteger(new(big.Int).Rem(bi.val, other.val)), nil
			}
		case ".divideAndRemainder(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if other.val.Sign() == 0 {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger divide by zero"}
				}
				q, r := new(big.Int).QuoRem(bi.val, other.val, new(big.Int))
				return []any{newPainlessBigInteger(q), newPainlessBigInteger(r)}, nil
			}
		case ".mod(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if other.val.Sign() <= 0 {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger: modulus not positive"}
				}
				return newPainlessBigInteger(new(big.Int).Mod(bi.val, other.val)), nil
			}
		case ".modPow(":
			if len(args) >= 2 {
				a0, err0 := evalArg(0)
				if err0 != nil {
					return nil, err0
				}
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				expBI, okE := parsePainlessBigInteger(a0)
				modBI, okM := parsePainlessBigInteger(a1)
				if okE && okM {
					if modBI.val.Sign() <= 0 {
						return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger: modulus not positive"}
					}
					if modBI.val.Cmp(big.NewInt(1)) == 0 {
						return newPainlessBigInteger(big.NewInt(0)), nil
					}
					base := new(big.Int).Set(bi.val)
					exp := new(big.Int).Set(expBI.val)
					if exp.Sign() < 0 {
						inv := new(big.Int).ModInverse(base, modBI.val)
						if inv == nil {
							return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger not invertible"}
						}
						base = inv
						exp.Neg(exp)
					}
					return newPainlessBigInteger(new(big.Int).Exp(base, exp, modBI.val)), nil
				}
			}
		case ".modInverse(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if modBI, okM := parsePainlessBigInteger(a0); okM {
				if modBI.val.Sign() <= 0 {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger: modulus not positive"}
				}
				if modBI.val.Cmp(big.NewInt(1)) == 0 {
					return newPainlessBigInteger(big.NewInt(0)), nil
				}
				inv := new(big.Int).ModInverse(bi.val, modBI.val)
				if inv == nil {
					return nil, &painlessExceptionError{exType: "ArithmeticException", message: "BigInteger not invertible"}
				}
				return newPainlessBigInteger(inv), nil
			}
		case ".gcd(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				aAbs := new(big.Int).Abs(bi.val)
				bAbs := new(big.Int).Abs(other.val)
				if aAbs.Sign() == 0 {
					return newPainlessBigInteger(bAbs), nil
				}
				if bAbs.Sign() == 0 {
					return newPainlessBigInteger(aAbs), nil
				}
				return newPainlessBigInteger(new(big.Int).GCD(nil, nil, aAbs, bAbs)), nil
			}
		case ".pow(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			exp, errE := extractInt64BoundArgPainless(a0)
			if errE != nil {
				return nil, errE
			}
			if exp < 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Negative exponent"}
			}
			if bi.val.Sign() == 0 {
				if exp == 0 {
					return newPainlessBigInteger(big.NewInt(1)), nil
				}
				return newPainlessBigInteger(big.NewInt(0)), nil
			}
			if bi.val.Cmp(big.NewInt(1)) == 0 {
				return newPainlessBigInteger(big.NewInt(1)), nil
			}
			if bi.val.Cmp(big.NewInt(-1)) == 0 {
				if exp&1 == 1 {
					return newPainlessBigInteger(big.NewInt(-1)), nil
				}
				return newPainlessBigInteger(big.NewInt(1)), nil
			}
			if exp > int64(maxBigIntBits) || int64(bi.val.BitLen()-1)*exp >= int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger pow(%d) exceeds maximum bit length (%d)", exp, maxBigIntBits),
				}
			}
			res := new(big.Int).Exp(bi.val, big.NewInt(exp), nil)
			if err := checkBigIntBitsPainless(res); err != nil {
				return nil, err
			}
			return newPainlessBigInteger(res), nil
		case ".min(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if bi.val.Cmp(other.val) <= 0 {
					return bi, nil
				}
				return other, nil
			}
		case ".max(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				if bi.val.Cmp(other.val) >= 0 {
					return bi, nil
				}
				return other, nil
			}
		case ".and(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				return newPainlessBigInteger(new(big.Int).And(bi.val, other.val)), nil
			}
		case ".xor(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				return newPainlessBigInteger(new(big.Int).Xor(bi.val, other.val)), nil
			}
		case ".andNot(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := parsePainlessBigInteger(a0); okO {
				return newPainlessBigInteger(new(big.Int).AndNot(bi.val, other.val)), nil
			}
		case ".shiftLeft(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < -int64(maxBigIntBits) || n64 > int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger shiftLeft(%d) exceeds maximum bit length (%d)", n64, maxBigIntBits),
				}
			}
			if n64 >= 0 {
				if bi.val.Sign() != 0 && int64(bi.val.BitLen())+n64 > int64(maxBigIntBits) {
					return nil, &painlessExceptionError{
						exType:  "ArithmeticException",
						message: fmt.Sprintf("BigInteger shiftLeft result exceeds maximum bit length (%d)", maxBigIntBits),
					}
				}
				return newPainlessBigInteger(new(big.Int).Lsh(bi.val, uint(n64))), nil // #nosec G115 -- checked 0 <= n64 <= maxBigIntBits
			}
			return newPainlessBigInteger(new(big.Int).Rsh(bi.val, uint(-n64))), nil // #nosec G115 -- checked -maxBigIntBits <= n64 < 0
		case ".shiftRight(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < -int64(maxBigIntBits) || n64 > int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger shiftRight(%d) exceeds maximum bit length (%d)", n64, maxBigIntBits),
				}
			}
			if n64 >= 0 {
				return newPainlessBigInteger(new(big.Int).Rsh(bi.val, uint(n64))), nil // #nosec G115 -- checked 0 <= n64 <= maxBigIntBits
			}
			mag := -n64
			if bi.val.Sign() != 0 && int64(bi.val.BitLen())+mag > int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger shiftRight result exceeds maximum bit length (%d)", maxBigIntBits),
				}
			}
			return newPainlessBigInteger(new(big.Int).Lsh(bi.val, uint(mag))), nil // #nosec G115 -- checked 0 < mag <= maxBigIntBits
		case ".testBit(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Negative bit address"}
			}
			if n64 > int64(math.MaxInt32) {
				return bi.val.Sign() < 0, nil
			}
			return bi.val.Bit(int(n64)) == 1, nil
		case ".setBit(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Negative bit address"}
			}
			if n64 >= int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger setBit(%d) exceeds maximum bit length (%d)", n64, maxBigIntBits),
				}
			}
			return newPainlessBigInteger(new(big.Int).SetBit(bi.val, int(n64), 1)), nil
		case ".clearBit(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Negative bit address"}
			}
			if n64 >= int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger clearBit(%d) exceeds maximum bit length (%d)", n64, maxBigIntBits),
				}
			}
			return newPainlessBigInteger(new(big.Int).SetBit(bi.val, int(n64), 0)), nil
		case ".flipBit(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			n64, errN := extractInt64BoundArgPainless(a0)
			if errN != nil {
				return nil, errN
			}
			if n64 < 0 {
				return nil, &painlessExceptionError{exType: "ArithmeticException", message: "Negative bit address"}
			}
			if n64 >= int64(maxBigIntBits) {
				return nil, &painlessExceptionError{
					exType:  "ArithmeticException",
					message: fmt.Sprintf("BigInteger flipBit(%d) exceeds maximum bit length (%d)", n64, maxBigIntBits),
				}
			}
			n := int(n64)
			b := uint(1)
			if bi.val.Bit(n) == 1 {
				b = 0
			}
			return newPainlessBigInteger(new(big.Int).SetBit(bi.val, n, b)), nil
		case ".isProbablePrime(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if nf, okN := toFloat64(a0); okN {
				certainty := int(nf)
				if certainty <= 0 {
					return true, nil
				}
				if bi.val.Sign() <= 0 {
					return false, nil
				}
				reps := (certainty + 1) / 2
				if reps < 1 {
					reps = 1
				}
				if reps > 50 {
					reps = 50
				}
				return bi.val.ProbablyPrime(reps), nil
			}
		case ".toString(":
			if strings.TrimSpace(argExpr) == "" {
				return bi.val.String(), nil
			}
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if nf, okN := toFloat64(a0); okN {
				radix := int(nf)
				if radix < 2 || radix > 36 {
					radix = 10
				}
				return bi.val.Text(radix), nil
			}
		}
	}

	// BitSet methods
	if bs, ok := recVal.(*painlessBitSet); ok && bs != nil {
		budget := getOrInitEvalBudget(params)
		switch mName {
		case ".and(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := a0.(*painlessBitSet); okO {
				bs.and(other)
				return nil, nil
			}
		case ".xor(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := a0.(*painlessBitSet); okO {
				if err := bs.xor(other); err != nil {
					return nil, err
				}
				return nil, nil
			}
		case ".andNot(":
			a0, err := evalArg(0)
			if err != nil {
				return nil, err
			}
			if other, okO := a0.(*painlessBitSet); okO {
				bs.andNot(other)
				return nil, nil
			}
		case ".clear(":
			if strings.TrimSpace(argExpr) == "" {
				bs.words = nil
				return nil, nil
			}
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			i0, errI0 := extractInt64BoundArgPainless(a0)
			if errI0 != nil {
				return nil, errI0
			}
			if len(args) == 1 {
				if i0 >= int64(maxBitSetBits) {
					return nil, &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", i0, maxBitSetBits),
					}
				}
				if err := bs.clearBit(int(i0)); err != nil {
					return nil, err
				}
				return nil, nil
			}
			a1, err1 := evalArg(1)
			if err1 != nil {
				return nil, err1
			}
			i1, errI1 := extractInt64BoundArgPainless(a1)
			if errI1 != nil {
				return nil, errI1
			}
			if i1 > int64(maxBitSetBits) {
				return nil, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", i1, maxBitSetBits),
				}
			}
			if err := bs.setRange(int(i0), int(i1), false, budget); err != nil {
				return nil, err
			}
			return nil, nil
		case ".flip(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			i0, errI0 := extractInt64BoundArgPainless(a0)
			if errI0 != nil {
				return nil, errI0
			}
			if len(args) == 1 {
				if i0 >= int64(maxBitSetBits) {
					return nil, &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: fmt.Sprintf("BitSet bitIndex %d exceeds maximum (%d)", i0, maxBitSetBits),
					}
				}
				if err := bs.flip(int(i0)); err != nil {
					return nil, err
				}
				return nil, nil
			}
			a1, err1 := evalArg(1)
			if err1 != nil {
				return nil, err1
			}
			i1, errI1 := extractInt64BoundArgPainless(a1)
			if errI1 != nil {
				return nil, errI1
			}
			if i1 > int64(maxBitSetBits) {
				return nil, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("BitSet toIndex %d exceeds maximum (%d)", i1, maxBitSetBits),
				}
			}
			if err := bs.flipRange(int(i0), int(i1), budget); err != nil {
				return nil, err
			}
			return nil, nil
		case ".nextSetBit(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			f0, _ := toFloat64(a0)
			return bs.nextSetBit(int(f0))
		case ".nextClearBit(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			f0, _ := toFloat64(a0)
			return bs.nextClearBit(int(f0))
		case ".previousSetBit(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			f0, _ := toFloat64(a0)
			return bs.previousSetBit(int(f0))
		case ".previousClearBit(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			f0, _ := toFloat64(a0)
			return bs.previousClearBit(int(f0))
		case ".intersects(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			if other, okO := a0.(*painlessBitSet); okO {
				return bs.intersects(other), nil
			}
			return false, nil
		case ".toString(":
			return bs.String(), nil
		}
	}

	// StringJoiner methods
	if sj, ok := recVal.(*painlessStringJoiner); ok && sj != nil {
		switch mName {
		case ".setEmptyValue(":
			a0, err0 := evalArg(0)
			if err0 != nil {
				return nil, err0
			}
			if a0 == nil {
				return nil, fmt.Errorf("NullPointerException: The empty value must not be null")
			}
			ev := fmt.Sprintf("%v", a0)
			sj.emptyVal = &ev
			return sj, nil
		case ".toString(":
			return sj.String(), nil
		}
	}

	// Comparator methods
	if pc, ok := recVal.(*painlessComparator); ok && pc != nil {
		switch mName {
		case ".thenComparing(", ".thenComparingInt(", ".thenComparingLong(", ".thenComparingDouble(":
			if len(args) == 0 {
				return pc, nil
			}
			arg0Raw := strings.TrimSpace(args[0])
			var nextCmp *painlessComparator
			if len(args) >= 2 {
				cVal, errC := evalArg(1)
				if errC != nil {
					return nil, errC
				}
				var keySubCmp *painlessComparator
				if subC, okSub := cVal.(*painlessComparator); okSub {
					keySubCmp = subC
				} else {
					keySubCmp = &painlessComparator{kind: "lambda", lambdaExpr: strings.TrimSpace(args[1])}
				}
				nextCmp = &painlessComparator{
					kind:    "comparing",
					keyExpr: arg0Raw,
					keyCmp:  keySubCmp,
				}
			} else if mName == ".thenComparing(" {
				// Could be a Comparator object or a key extractor lambda/method ref
				if findTopLevelSubstrPainless(arg0Raw, "->") < 0 && findTopLevelSubstrPainless(arg0Raw, "::") < 0 {
					if v0, err0 := evalArg(0); err0 == nil {
						if subC, okSub := v0.(*painlessComparator); okSub {
							nextCmp = subC
						}
					}
				}
				if nextCmp == nil {
					nextCmp = &painlessComparator{
						kind:    "comparing",
						keyExpr: arg0Raw,
					}
				}
			} else {
				nextCmp = &painlessComparator{
					kind:    "comparing",
					keyExpr: arg0Raw,
				}
			}
			cloned := pc.clone()
			cloned.thenList = append(cloned.thenList, nextCmp)
			return cloned, nil
		case ".compare(":
			if len(args) >= 2 {
				a0, err0 := evalArg(0)
				if err0 != nil {
					return nil, err0
				}
				a1, err1 := evalArg(1)
				if err1 != nil {
					return nil, err1
				}
				cRes, errC := evalComparatorObjectPairPainless(pc, a0, a1, sourceMap, params, depth+1)
				if errC != nil {
					return nil, errC
				}
				return int64(cRes), nil
			}
		}
	}

	if mName == ".toString(" && strings.TrimSpace(argExpr) == "" && recVal != nil {
		return formatValueForStringPainless(recVal), nil
	}
	return nil, nil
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

func evalLocalDateUntilPeriodPainless(recVal, endVal any) painlessPeriod {
	t1, ok1 := parsePainlessDateTime(recVal)
	t2, ok2 := parsePainlessDateTime(endVal)
	if !ok1 || !ok2 {
		return painlessPeriod{}
	}
	totalMonths := (t2.Year()-t1.Year())*12 + int(t2.Month()-t1.Month())
	days := t2.Day() - t1.Day()
	if totalMonths > 0 && days < 0 {
		totalMonths--
		shifted := addMonthsClampedPainless(t1, totalMonths)
		days = int(t2.Sub(shifted).Hours() / 24)
	} else if totalMonths < 0 && days > 0 {
		totalMonths++
		shifted := addMonthsClampedPainless(t1, totalMonths)
		days = -int(shifted.Sub(t2).Hours() / 24)
	}
	return painlessPeriod{
		years:  totalMonths / 12,
		months: totalMonths % 12,
		days:   days,
	}
}

func evalTemporalBetweenUnitPainless(unitVal, v1, v2 any) (int64, error) {
	unit := strings.ToUpper(strings.TrimSpace(fmt.Sprintf("%v", unitVal)))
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
	switch unit {
	case "NANOS":
		return t2.Sub(t1).Nanoseconds(), nil
	case "MICROS":
		return t2.Sub(t1).Microseconds(), nil
	case "MILLIS":
		return t2.Sub(t1).Milliseconds(), nil
	case "SECONDS":
		return int64(t2.Sub(t1) / time.Second), nil
	case "MINUTES":
		return int64(t2.Sub(t1) / time.Minute), nil
	case "HOURS":
		return int64(t2.Sub(t1) / time.Hour), nil
	case "HALF_DAYS":
		return int64(t2.Sub(t1) / (12 * time.Hour)), nil
	case "DAYS":
		d1 := time.Date(t1.Year(), t1.Month(), t1.Day(), 0, 0, 0, 0, time.UTC)
		d2 := time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
		return int64(d2.Sub(d1).Hours() / 24), nil
	case "WEEKS":
		d1 := time.Date(t1.Year(), t1.Month(), t1.Day(), 0, 0, 0, 0, time.UTC)
		d2 := time.Date(t2.Year(), t2.Month(), t2.Day(), 0, 0, 0, 0, time.UTC)
		return int64(d2.Sub(d1).Hours() / (24 * 7)), nil
	case "MONTHS", "YEARS", "DECADES", "CENTURIES", "MILLENNIA":
		p := evalLocalDateUntilPeriodPainless(t1, t2)
		totalM := int64(p.years*12 + p.months)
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

func evalLocalDateDatesUntilPainless(recVal, endVal, stepVal any) ([]any, error) {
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
	if stepVal == nil {
		out := []any{}
		for cur := d1; cur.Before(d2) && len(out) < maxDates; cur = cur.AddDate(0, 0, 1) {
			out = append(out, cur.Format("2006-01-02"))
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
		out = append(out, cur.Format("2006-01-02"))
	}
	return out, nil
}

func evalArraysCompareOrMismatchPainless(args []string, isMismatch bool, sourceMap, params map[string]any, depth int) (int64, error) {
	if len(args) < 2 {
		return 0, nil
	}
	evalArg := func(idx int) (any, error) {
		return evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
	}
	v0, err0 := evalArg(0)
	if err0 != nil {
		return 0, err0
	}
	var aSlice, bSlice []any
	var cmpArg string
	var cmpObj *painlessComparator
	if len(args) >= 6 {
		// Range overload: (a, aFromIndex, aToIndex, b, bFromIndex, bToIndex[, cmp])
		aFull, okA := v0.([]any)
		if !okA {
			return 0, fmt.Errorf("NullPointerException: array is null")
		}
		afV, err := evalArg(1)
		if err != nil {
			return 0, err
		}
		atV, err := evalArg(2)
		if err != nil {
			return 0, err
		}
		v3, err := evalArg(3)
		if err != nil {
			return 0, err
		}
		bFull, okB := v3.([]any)
		if !okB {
			return 0, fmt.Errorf("NullPointerException: array is null")
		}
		bfV, err := evalArg(4)
		if err != nil {
			return 0, err
		}
		btV, err := evalArg(5)
		if err != nil {
			return 0, err
		}
		afF, _ := toFloat64(afV)
		atF, _ := toFloat64(atV)
		bfF, _ := toFloat64(bfV)
		btF, _ := toFloat64(btV)
		af, at, bf, bt := int(afF), int(atF), int(bfF), int(btF)
		if af > at || bf > bt {
			return 0, fmt.Errorf("IllegalArgumentException: fromIndex > toIndex")
		}
		if af < 0 || at > len(aFull) || bf < 0 || bt > len(bFull) {
			return 0, fmt.Errorf("ArrayIndexOutOfBoundsException: range out of bounds")
		}
		aSlice = aFull[af:at]
		bSlice = bFull[bf:bt]
		if len(args) >= 7 {
			cmpArg = strings.TrimSpace(args[6])
			if cv, errC := evalArg(6); errC == nil {
				if pc, okPC := cv.(*painlessComparator); okPC {
					cmpObj = pc
				}
			}
		}
	} else {
		v1, err1 := evalArg(1)
		if err1 != nil {
			return 0, err1
		}
		if v0 == nil && v1 == nil {
			if isMismatch {
				return -1, nil
			}
			return 0, nil
		}
		if v0 == nil {
			if isMismatch {
				return 0, fmt.Errorf("NullPointerException: Cannot read the array length because \"a\" is null")
			}
			return -1, nil
		}
		if v1 == nil {
			if isMismatch {
				return 0, fmt.Errorf("NullPointerException: Cannot read the array length because \"b\" is null")
			}
			return 1, nil
		}
		aOk, okA := v0.([]any)
		bOk, okB := v1.([]any)
		if !okA || !okB {
			return 0, nil
		}
		aSlice = aOk
		bSlice = bOk
		if len(args) >= 3 {
			cmpArg = strings.TrimSpace(args[2])
			if cv, errC := evalArg(2); errC == nil {
				if pc, okPC := cv.(*painlessComparator); okPC {
					cmpObj = pc
				}
			}
		}
	}

	minLen := len(aSlice)
	if len(bSlice) < minLen {
		minLen = len(bSlice)
	}
	for i := 0; i < minLen; i++ {
		var c int
		var errC error
		if cmpObj != nil {
			c, errC = evalComparatorObjectPairPainless(cmpObj, aSlice[i], bSlice[i], sourceMap, params, depth+1)
		} else if cmpArg != "" && cmpArg != "null" {
			c, errC = evalPainlessComparatorPair(cmpArg, aSlice[i], bSlice[i], sourceMap, params, depth+1)
		} else {
			c = comparePainlessValues(aSlice[i], bSlice[i])
		}
		if errC != nil {
			return 0, errC
		}
		if c != 0 {
			if isMismatch {
				return int64(i), nil
			}
			if c < 0 {
				return -1, nil
			}
			return 1, nil
		}
	}
	if len(aSlice) == len(bSlice) {
		if isMismatch {
			return -1, nil
		}
		return 0, nil
	}
	if isMismatch {
		return int64(minLen), nil
	}
	if len(aSlice) < len(bSlice) {
		return -1, nil
	}
	return 1, nil
}

func instantiateUserClassPainless(cls *painlessUserClass, argStr string, sourceMap, params map[string]any, depth int) (*painlessUserObject, error) {
	allFields := cls.allInstanceFields()
	uo := &painlessUserObject{
		class:  cls,
		fields: make(map[string]any, len(allFields)),
	}
	// Zero-initialize all instance fields upfront per JLS §12.5; declared field
	// initializers run class-by-class immediately after super(...) in
	// runUserClassConstructorChainPainless.
	for _, f := range allFields {
		uo.fields[f.name] = defaultZeroForPrimitiveTypeRound57(f.typeName)
	}
	// Evaluate constructor arguments
	var argVals []any
	if strings.TrimSpace(argStr) != "" {
		rawArgs := splitTopLevelCommaPainless(argStr)
		argVals = make([]any, 0, len(rawArgs))
		for _, ra := range rawArgs {
			if pred, okPred := tryBuildLambdaPredicateArgPainless(ra, params); okPred {
				argVals = append(argVals, pred)
				continue
			}
			av, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(ra), params, depth+1)
			if err != nil {
				return nil, err
			}
			argVals = append(argVals, av)
		}
	}
	if err := runUserClassConstructorChainPainless(uo, cls, argVals, sourceMap, params, depth+1); err != nil {
		return nil, err
	}
	return uo, nil
}

func evalTrailingUserObjectMethodCallPainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	if !strings.HasSuffix(rhs, ")") {
		return nil, false, nil
	}
	openIdx := -1
	inQuotes := byte(0)
	inRegexClass := false
	for i := 0; i < len(rhs)-1; i++ {
		if stepQuoteState(rhs, i, &inQuotes, &inRegexClass) {
			continue
		}
		if rhs[i] == '(' && findMatchingDelimiter(rhs, i, '(', ')') == len(rhs)-1 {
			openIdx = i
			break
		}
	}
	if openIdx <= 0 {
		return nil, false, nil
	}
	prefix := strings.TrimSpace(rhs[:openIdx])
	dotIdx := -1
	pDepth := 0
	pQuotes := byte(0)
	pRegex := false
	for i := 0; i < len(prefix); i++ {
		if stepQuoteState(prefix, i, &pQuotes, &pRegex) {
			continue
		}
		switch prefix[i] {
		case '(', '[', '{':
			pDepth++
		case ')', ']', '}':
			if pDepth > 0 {
				pDepth--
			}
		case '.':
			if pDepth == 0 {
				dotIdx = i
			}
		}
	}
	if dotIdx <= 0 {
		return nil, false, nil
	}
	isSafeNav := strings.HasSuffix(strings.TrimSpace(prefix[:dotIdx]), "?")
	recExpr := strings.TrimSpace(strings.TrimSuffix(prefix[:dotIdx], "?"))
	methodName := strings.TrimSpace(prefix[dotIdx+1:])
	if methodName == "" {
		return nil, false, nil
	}
	for i := 0; i < len(methodName); i++ {
		if !isIdentByte(methodName[i]) {
			return nil, false, nil
		}
	}
	recVal, err := evalRHSExprDepth(sourceMap, recExpr, params, depth+1)
	if err != nil {
		if shouldPropagateReceiverEvalErrorRound57(err) {
			return nil, true, err
		}
		return nil, false, nil
	}
	if recVal == nil {
		if !isSafeNav && isNullUserMethodReceiverRound57(recExpr, methodName, params, getOrInitEvalBudget(params)) {
			return nil, true, &painlessExceptionError{
				exType:  "NullPointerException",
				message: "Cannot invoke method " + methodName + "() on null object",
			}
		}
		return nil, false, nil
	}
	if r60Res, r60Handled, r60Err := evalRound60ReceiverMethod(recVal, methodName, strings.TrimSpace(rhs[openIdx+1:len(rhs)-1]), sourceMap, params, depth+1); r60Handled {
		return r60Res, true, r60Err
	}
	uo, ok := recVal.(*painlessUserObject)
	if !ok || uo == nil || uo.class == nil {
		return nil, false, nil
	}
	if len(uo.class.findMethod(methodName)) == 0 {
		return nil, false, nil
	}
	argStr := strings.TrimSpace(rhs[openIdx+1 : len(rhs)-1])
	res, errM := evalUserObjectMethodPainless(uo, methodName, argStr, sourceMap, params, depth+1)
	return res, true, errM
}

func evalUserObjectMethodPainless(uo *painlessUserObject, methodName, argStr string, sourceMap, params map[string]any, depth int) (any, error) {
	if uo == nil || uo.class == nil {
		return nil, nil
	}
	return evalUserClassMethodOnClassPainless(uo, uo.class, methodName, argStr, false, sourceMap, params, depth)
}

func normalizeJSONNumbersPainlessR69(v any) any {
	switch tv := v.(type) {
	case json.Number:
		s := tv.String()
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return fv
		}
		return s
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = normalizeJSONNumbersPainlessR69(val)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, val := range tv {
			out[i] = normalizeJSONNumbersPainlessR69(val)
		}
		return out
	default:
		return v
	}
}

type painlessIterator struct {
	items []any
	pos   int
}
