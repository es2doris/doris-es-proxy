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
	"crypto/md5" // #nosec G501 -- Painless Digest.md5 compatibility
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- Painless Digest.sha1 compatibility
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
)

func evalStaticCallPainless(sourceMap map[string]any, rhs string, params map[string]any, depth int) (any, bool, error) {
	openParen := strings.IndexByte(rhs, '(')
	if openParen <= 0 || !strings.HasSuffix(rhs, ")") || findMatchingDelimiter(rhs, openParen, '(', ')') != len(rhs)-1 {
		return nil, false, nil
	}
	fnName := strings.TrimSpace(rhs[:openParen])
	for _, pfx := range []string{"java.time.format.", "java.time.temporal.", "java.time.", "java.math.", "java.lang.", "java.util.stream.", "java.util.regex.", "java.util.function.", "java.util.", "java.net.", "java.nio.charset."} {
		if strings.HasPrefix(fnName, pfx) {
			fnName = strings.TrimPrefix(fnName, pfx)
			break
		}
	}
	if strings.HasPrefix(fnName, "StrictMath.") {
		fnName = "Math." + strings.TrimPrefix(fnName, "StrictMath.")
	}
	argStr := strings.TrimSpace(rhs[openParen+1 : len(rhs)-1])
	args := splitTopLevelCommaPainless(argStr)
	if res, handled, err := evalRound60StaticOrBuiltinCall(fnName, args, argStr, sourceMap, params, depth+1); handled {
		return res, true, err
	}
	if res, handled, err := evalJavaTimeFactoryRound58(fnName, args, sourceMap, params, depth+1); handled {
		return res, true, err
	}
	if res, handled, err := evalRound54StaticCallPainless(fnName, args, argStr, sourceMap, params, depth+1); handled {
		if err == nil && strings.HasSuffix(fnName, "Set") {
			if s, ok := res.([]any); ok {
				res = markSetSliceRound59(getOrInitEvalBudget(params), s)
			}
		}
		return res, true, err
	}
	if res, handled, err := evalMathStaticCallRound58(fnName, args, sourceMap, params, depth+1); handled {
		return res, true, err
	}

	evalNumArg := func(idx int) (float64, bool) {
		if idx >= len(args) {
			return 0, false
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
		if err != nil || v == nil {
			return 0, false
		}
		return toFloat64(v)
	}
	evalInt64Arg := func(idx int) (int64, bool) {
		if idx >= len(args) {
			return 0, false
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
		if err != nil || v == nil {
			return 0, false
		}
		return toInt64Painless(v)
	}
	evalInt64OrFloatArg := func(idx int) (int64, bool) {
		if idx >= len(args) {
			return 0, false
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
		if err != nil || v == nil {
			return 0, false
		}
		if iv, ok := toInt64Painless(v); ok {
			return iv, true
		}
		if f, ok := toFloat64(v); ok {
			return int64(f), true
		}
		return 0, false
	}
	evalRequiredInt64Arg := func(idx int) (int64, error) {
		if idx >= len(args) {
			return 0, &painlessExceptionError{exType: "IllegalArgumentException", message: "missing integer argument"}
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
		if err != nil {
			return 0, err
		}
		if v == nil || v == painlessEmptyOptional {
			return 0, &painlessExceptionError{exType: "NullPointerException", message: "Cannot unbox null integer argument"}
		}
		iv, ok := toInt64Painless(v)
		if !ok {
			return 0, &painlessExceptionError{exType: "ClassCastException", message: fmt.Sprintf("Cannot cast %T to integer", v)}
		}
		return iv, nil
	}
	switch fnName {
	case "Integer.parseInt", "Long.parseLong", "Short.parseShort", "Byte.parseByte",
		"Integer.valueOf", "Long.valueOf", "Short.valueOf", "Byte.valueOf":
		iv, err := parseJavaSignedIntegralPainless(fnName, args, sourceMap, params, depth)
		return iv, true, err
	case "Double.parseDouble", "Float.parseFloat", "Double.valueOf", "Float.valueOf":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return float64(0), true, err
			}
			bitWidth := 64
			if strings.HasPrefix(fnName, "Float.") {
				bitWidth = 32
			}
			fv, pErr := parseJavaFloatingPainless(v, bitWidth, strings.HasSuffix(fnName, ".valueOf"))
			return fv, true, pErr
		}
		return float64(0), true, nil
	case "Boolean.valueOf", "Boolean.parseBoolean":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			if b, ok := v.(bool); ok {
				return b, true, nil
			}
			return strings.EqualFold(FormatValueSafe(v), "true"), true, nil
		}
		return false, true, nil
	case "Integer.toString", "Long.toString", "Short.toString", "Byte.toString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			base := 10
			if len(args) >= 2 {
				if bf, ok := evalNumArg(1); ok && int(bf) >= 2 && int(bf) <= 36 {
					base = int(bf)
				}
			}
			var iv int64
			var okInt bool
			if iv, okInt = toInt64Painless(v); !okInt {
				if f, ok := toFloat64(v); ok {
					iv = int64(f)
					okInt = true
				}
			}
			if okInt {
				switch fnName {
				case "Integer.toString":
					iv = int64(int32(iv)) // #nosec G115 -- intentional Java 32-bit signed integer wrap
				case "Short.toString":
					iv = int64(int16(iv)) // #nosec G115 -- intentional Java 16-bit signed short wrap
				case "Byte.toString":
					iv = int64(int8(iv)) // #nosec G115 -- intentional Java 8-bit signed byte wrap
				}
				return strconv.FormatInt(iv, base), true, nil
			}
			return FormatValueSafe(v), true, nil
		}
		return "", true, nil
	case "Double.toString", "Float.toString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if f, ok := toFloat64WithRawPainless(v); ok {
				bitWidth := 64
				if fnName == "Float.toString" {
					bitWidth = 32
				}
				return formatJavaFloatingPainless(f, bitWidth), true, nil
			}
			s, err := evalUserObjectToStringWithBudgetR83(v, sourceMap, params, depth, false)
			return s, true, err
		}
		return "", true, nil
	case "Boolean.toString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "false", true, err
			}
			if b, ok := v.(bool); ok {
				if b {
					return "true", true, nil
				}
				return "false", true, nil
			}
			if strings.EqualFold(strings.TrimSpace(FormatValueSafe(v)), "true") {
				return "true", true, nil
			}
		}
		return "false", true, nil
	case "Integer.toHexString", "Integer.toBinaryString", "Integer.toOctalString",
		"Long.toHexString", "Long.toBinaryString", "Long.toOctalString":
		if iv, ok := evalInt64Arg(0); ok {
			base := 16
			if strings.HasSuffix(fnName, "BinaryString") {
				base = 2
			} else if strings.HasSuffix(fnName, "OctalString") {
				base = 8
			}
			if strings.HasPrefix(fnName, "Integer.") {
				return strconv.FormatUint(uint64(uint32(int32(iv))), base), true, nil // #nosec G115 -- intentional Java 32-bit unsigned two's-complement formatting
			}
			return strconv.FormatUint(uint64(iv), base), true, nil // #nosec G115 -- intentional Java 64-bit unsigned two's-complement formatting
		}
		return "0", true, nil
	case "Integer.toUnsignedString", "Long.toUnsignedString":
		if iv, ok := evalInt64Arg(0); ok {
			base := 10
			if len(args) >= 2 {
				if bf, okB := evalNumArg(1); okB && int(bf) >= 2 && int(bf) <= 36 {
					base = int(bf)
				}
			}
			if fnName == "Integer.toUnsignedString" {
				return strconv.FormatUint(uint64(uint32(int32(iv))), base), true, nil // #nosec G115 -- intentional Java 32-bit unsigned formatting
			}
			return strconv.FormatUint(uint64(iv), base), true, nil // #nosec G115 -- intentional Java 64-bit unsigned formatting
		}
		return "0", true, nil
	case "Integer.parseUnsignedInt", "Long.parseUnsignedLong":
		iv, err := parseJavaUnsignedIntegralPainless(fnName, args, sourceMap, params, depth)
		return iv, true, err
	case "Integer.compareUnsigned", "Long.compareUnsigned":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			var ux, uy uint64
			if fnName == "Integer.compareUnsigned" {
				ux = uint64(uint32(int32(x))) // #nosec G115 -- intentional Java 32-bit unsigned comparison
				uy = uint64(uint32(int32(y))) // #nosec G115 -- intentional Java 32-bit unsigned comparison
			} else {
				ux = uint64(x) // #nosec G115 -- intentional Java 64-bit unsigned comparison
				uy = uint64(y) // #nosec G115 -- intentional Java 64-bit unsigned comparison
			}
			if ux < uy {
				return int64(-1), true, nil
			}
			if ux > uy {
				return int64(1), true, nil
			}
		}
		return int64(0), true, nil
	case "Integer.divideUnsigned", "Long.divideUnsigned":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			if fnName == "Integer.divideUnsigned" {
				ux := uint32(int32(x)) // #nosec G115 -- intentional Java 32-bit unsigned division
				uy := uint32(int32(y)) // #nosec G115 -- intentional Java 32-bit unsigned division
				if uy == 0 {
					return int64(0), true, &painlessExceptionError{exType: "ArithmeticException", message: "/ by zero"}
				}
				return int64(int32(ux / uy)), true, nil // #nosec G115 -- intentional Java 32-bit signed return
			}
			ux := uint64(x) // #nosec G115 -- intentional Java 64-bit unsigned division
			uy := uint64(y) // #nosec G115 -- intentional Java 64-bit unsigned division
			if uy == 0 {
				return int64(0), true, &painlessExceptionError{exType: "ArithmeticException", message: "/ by zero"}
			}
			return int64(ux / uy), true, nil // #nosec G115 -- intentional Java 64-bit signed return
		}
		return int64(0), true, nil
	case "Integer.remainderUnsigned", "Long.remainderUnsigned":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			if fnName == "Integer.remainderUnsigned" {
				ux := uint32(int32(x)) // #nosec G115 -- intentional Java 32-bit unsigned remainder
				uy := uint32(int32(y)) // #nosec G115 -- intentional Java 32-bit unsigned remainder
				if uy == 0 {
					return int64(0), true, &painlessExceptionError{exType: "ArithmeticException", message: "/ by zero"}
				}
				return int64(int32(ux % uy)), true, nil // #nosec G115 -- intentional Java 32-bit signed return
			}
			ux := uint64(x) // #nosec G115 -- intentional Java 64-bit unsigned remainder
			uy := uint64(y) // #nosec G115 -- intentional Java 64-bit unsigned remainder
			if uy == 0 {
				return int64(0), true, &painlessExceptionError{exType: "ArithmeticException", message: "/ by zero"}
			}
			return int64(ux % uy), true, nil // #nosec G115 -- intentional Java 64-bit signed return
		}
		return int64(0), true, nil
	case "Integer.compare", "Long.compare", "Short.compare", "Byte.compare":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return int64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return int64(0), true, err2
			}
			if i1, ok1 := toInt64Painless(v1); ok1 {
				if i2, ok2 := toInt64Painless(v2); ok2 {
					if i1 < i2 {
						return int64(-1), true, nil
					}
					if i1 > i2 {
						return int64(1), true, nil
					}
					return int64(0), true, nil
				}
			}
			f1, ok1 := toFloat64WithRawPainless(v1)
			f2, ok2 := toFloat64WithRawPainless(v2)
			if ok1 && ok2 {
				if f1 < f2 {
					return int64(-1), true, nil
				}
				if f1 > f2 {
					return int64(1), true, nil
				}
			}
		}
		return int64(0), true, nil
	case "Double.compare", "Float.compare":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return int64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return int64(0), true, err2
			}
			f1, ok1 := toFloat64WithRawPainless(v1)
			f2, ok2 := toFloat64WithRawPainless(v2)
			if ok1 && ok2 {
				if fnName == "Float.compare" {
					f1 = float64(float32(f1))
					f2 = float64(float32(f2))
				}
				return int64(compareJavaDoubleTotalOrderPainless(f1, f2)), true, nil
			}
		}
		return int64(0), true, nil
	case "Boolean.compare":
		if len(args) >= 2 {
			v1, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			v2, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			b1, ok1 := v1.(bool)
			if !ok1 {
				b1 = strings.EqualFold(strings.TrimSpace(FormatValueSafe(v1)), "true")
			}
			b2, ok2 := v2.(bool)
			if !ok2 {
				b2 = strings.EqualFold(strings.TrimSpace(FormatValueSafe(v2)), "true")
			}
			if b1 == b2 {
				return int64(0), true, nil
			}
			if b1 {
				return int64(1), true, nil
			}
			return int64(-1), true, nil
		}
		return int64(0), true, nil
	case "BigInteger.valueOf":
		if len(args) >= 1 {
			if iv, ok := evalInt64Arg(0); ok {
				return newPainlessBigInteger(big.NewInt(iv)), true, nil
			}
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			if bi, ok := parsePainlessBigInteger(v0); ok {
				return bi, true, nil
			}
		}
		return newPainlessBigInteger(big.NewInt(0)), true, nil
	case "BitSet.valueOf":
		if len(args) >= 1 {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			bs, bsErr := newPainlessBitSetFromValueOfChecked(v0)
			if bsErr != nil {
				return nil, true, bsErr
			}
			return bs, true, nil
		}
		return &painlessBitSet{}, true, nil
	case "BigDecimal.valueOf":
		if len(args) >= 1 {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err0 != nil {
				return nil, true, err0
			}
			if len(args) >= 2 {
				if iv, ok1 := toInt64Painless(v0); ok1 {
					v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if err1 != nil {
						return nil, true, err1
					}
					sc64, errSc := extractInt64BoundArgPainless(v1)
					if errSc != nil {
						return nil, true, errSc
					}
					if sc64 < -int64(maxBigDecimalScale) || sc64 > int64(maxBigDecimalScale) {
						return nil, true, &painlessExceptionError{
							exType:  "ArithmeticException",
							message: fmt.Sprintf("BigDecimal scale %d exceeds bounds [-%d, %d]", sc64, maxBigDecimalScale, maxBigDecimalScale),
						}
					}
					return newPainlessBigDecimal(big.NewInt(iv), int(sc64)), true, nil
				}
			}
			bd, bdErr := parsePainlessBigDecimalChecked(v0)
			if bdErr != nil {
				return nil, true, bdErr
			}
			if bd != nil {
				return bd, true, nil
			}
			return nil, true, &painlessExceptionError{
				exType:  "NumberFormatException",
				message: fmt.Sprintf("Cannot convert %s to BigDecimal", FormatValueSafe(v0)),
			}
		}
		return newPainlessBigDecimal(big.NewInt(0), 0), true, nil
	case "RoundingMode.valueOf":
		if len(args) >= 1 {
			v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err0 != nil {
				return "", true, err0
			}
			if v0 == nil || v0 == painlessEmptyOptional {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "RoundingMode name is null"}
			}
			if iv, ok := toInt64Painless(v0); ok {
				switch iv {
				case 0:
					return "UP", true, nil
				case 1:
					return "DOWN", true, nil
				case 2:
					return "CEILING", true, nil
				case 3:
					return "FLOOR", true, nil
				case 4:
					return "HALF_UP", true, nil
				case 5:
					return "HALF_DOWN", true, nil
				case 6:
					return "HALF_EVEN", true, nil
				case 7:
					return "UNNECESSARY", true, nil
				default:
					return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("Invalid RoundingMode ordinal: %d", iv)}
				}
			}
			modeName := strings.TrimSpace(FormatValueSafe(v0))
			switch modeName {
			case "UP", "DOWN", "CEILING", "FLOOR", "HALF_UP", "HALF_DOWN", "HALF_EVEN", "UNNECESSARY":
				return modeName, true, nil
			default:
				return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: fmt.Sprintf("No enum constant java.math.RoundingMode.%s", modeName)}
			}
		}
		return "HALF_UP", true, nil
	case "Integer.sum", "Long.sum":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			if fnName == "Integer.sum" {
				return int64(int32(x) + int32(y)), true, nil // #nosec G115 -- intentional Java 32-bit signed integer wrap
			}
			return x + y, true, nil
		}
		return int64(0), true, nil
	case "Double.sum", "Float.sum":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return float64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return float64(0), true, err2
			}
			f1, ok1 := toFloat64WithRawPainless(v1)
			f2, ok2 := toFloat64WithRawPainless(v2)
			if ok1 && ok2 {
				if fnName == "Float.sum" {
					return float64(float32(f1) + float32(f2)), true, nil
				}
				return f1 + f2, true, nil
			}
		}
		return float64(0), true, nil
	case "Integer.max", "Long.max":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			if x >= y {
				return x, true, nil
			}
			return y, true, nil
		}
		return int64(0), true, nil
	case "Integer.min", "Long.min":
		x, ok1 := evalInt64Arg(0)
		y, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			if x <= y {
				return x, true, nil
			}
			return y, true, nil
		}
		return int64(0), true, nil
	case "Double.max", "Float.max":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return float64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return float64(0), true, err2
			}
			f1, ok1 := toFloat64WithRawPainless(v1)
			f2, ok2 := toFloat64WithRawPainless(v2)
			if ok1 && ok2 {
				if fnName == "Float.max" {
					return float64(float32(javaFloatingMaxPainless(float64(float32(f1)), float64(float32(f2))))), true, nil
				}
				return javaFloatingMaxPainless(f1, f2), true, nil
			}
		}
		return float64(0), true, nil
	case "Double.min", "Float.min":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return float64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return float64(0), true, err2
			}
			f1, ok1 := toFloat64WithRawPainless(v1)
			f2, ok2 := toFloat64WithRawPainless(v2)
			if ok1 && ok2 {
				if fnName == "Float.min" {
					return float64(float32(javaFloatingMinPainless(float64(float32(f1)), float64(float32(f2))))), true, nil
				}
				return javaFloatingMinPainless(f1, f2), true, nil
			}
		}
		return float64(0), true, nil
	case "Integer.bitCount", "Long.bitCount":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.bitCount" {
				return int64(bits.OnesCount32(uint32(int32(iv)))), true, nil // #nosec G115 -- intentional Java 32-bit bitCount
			}
			return int64(bits.OnesCount64(uint64(iv))), true, nil // #nosec G115 -- intentional Java 64-bit bitCount
		}
		return int64(0), true, nil
	case "Integer.highestOneBit", "Long.highestOneBit":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.highestOneBit" {
				u := uint32(int32(iv)) // #nosec G115 -- intentional Java 32-bit bit manipulation
				if u == 0 {
					return int64(0), true, nil
				}
				return int64(int32(uint32(1) << (31 - bits.LeadingZeros32(u)))), true, nil // #nosec G115 -- intentional Java 32-bit signed return
			}
			u := uint64(iv) // #nosec G115 -- intentional Java 64-bit bit manipulation
			if u == 0 {
				return int64(0), true, nil
			}
			return int64(uint64(1) << (63 - bits.LeadingZeros64(u))), true, nil // #nosec G115 -- intentional Java 64-bit signed return
		}
		return int64(0), true, nil
	case "Integer.lowestOneBit", "Long.lowestOneBit":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.lowestOneBit" {
				s := int32(iv) // #nosec G115 -- intentional Java 32-bit signed wrap
				return int64(s & -s), true, nil
			}
			return iv & -iv, true, nil
		}
		return int64(0), true, nil
	case "Integer.numberOfLeadingZeros", "Long.numberOfLeadingZeros":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.numberOfLeadingZeros" {
				return int64(bits.LeadingZeros32(uint32(int32(iv)))), true, nil // #nosec G115 -- intentional Java 32-bit leading zeros
			}
			return int64(bits.LeadingZeros64(uint64(iv))), true, nil // #nosec G115 -- intentional Java 64-bit leading zeros
		}
		return int64(0), true, nil
	case "Integer.numberOfTrailingZeros", "Long.numberOfTrailingZeros":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.numberOfTrailingZeros" {
				return int64(bits.TrailingZeros32(uint32(int32(iv)))), true, nil // #nosec G115 -- intentional Java 32-bit trailing zeros
			}
			return int64(bits.TrailingZeros64(uint64(iv))), true, nil // #nosec G115 -- intentional Java 64-bit trailing zeros
		}
		return int64(0), true, nil
	case "Integer.rotateLeft", "Long.rotateLeft", "Integer.rotateRight", "Long.rotateRight":
		iv, ok1 := evalInt64Arg(0)
		dist, ok2 := evalInt64Arg(1)
		if ok1 && ok2 {
			k := int(dist)
			if strings.HasSuffix(fnName, "Right") {
				k = -k
			}
			if strings.HasPrefix(fnName, "Integer.") {
				return int64(int32(bits.RotateLeft32(uint32(int32(iv)), k))), true, nil // #nosec G115 -- intentional Java 32-bit rotate
			}
			return int64(bits.RotateLeft64(uint64(iv), k)), true, nil // #nosec G115 -- intentional Java 64-bit rotate
		}
		return int64(0), true, nil
	case "Integer.reverse", "Long.reverse":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.reverse" {
				return int64(int32(bits.Reverse32(uint32(int32(iv))))), true, nil // #nosec G115 -- intentional Java 32-bit bit reverse
			}
			return int64(bits.Reverse64(uint64(iv))), true, nil // #nosec G115 -- intentional Java 64-bit bit reverse
		}
		return int64(0), true, nil
	case "Integer.reverseBytes", "Long.reverseBytes", "Short.reverseBytes":
		if iv, ok := evalInt64Arg(0); ok {
			switch fnName {
			case "Integer.reverseBytes":
				return int64(int32(bits.ReverseBytes32(uint32(int32(iv))))), true, nil // #nosec G115 -- intentional Java 32-bit byte reverse
			case "Short.reverseBytes":
				return int64(int16(bits.ReverseBytes16(uint16(int16(iv))))), true, nil // #nosec G115 -- intentional Java 16-bit byte reverse
			default:
				return int64(bits.ReverseBytes64(uint64(iv))), true, nil // #nosec G115 -- intentional Java 64-bit byte reverse
			}
		}
		return int64(0), true, nil
	case "Integer.signum", "Long.signum":
		if iv, ok := evalInt64Arg(0); ok {
			if fnName == "Integer.signum" {
				iv = int64(int32(iv)) // #nosec G115 -- intentional Java 32-bit signum
			}
			if iv > 0 {
				return int64(1), true, nil
			}
			if iv < 0 {
				return int64(-1), true, nil
			}
		}
		return int64(0), true, nil
	case "Integer.decode", "Long.decode", "Short.decode", "Byte.decode":
		iv, err := decodeJavaIntegralPainless(fnName, args, sourceMap, params, depth)
		return iv, true, err
	case "Double.isNaN", "Float.isNaN":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			if f, ok := isRawFloatingValPainless(v); ok {
				return math.IsNaN(f), true, nil
			}
		}
		return false, true, nil
	case "Double.isInfinite", "Float.isInfinite":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			if f, ok := isRawFloatingValPainless(v); ok {
				return math.IsInf(f, 0), true, nil
			}
		}
		return false, true, nil
	case "Double.isFinite", "Float.isFinite":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			if f, ok := isRawFloatingValPainless(v); ok {
				return !math.IsNaN(f) && !math.IsInf(f, 0), true, nil
			}
			if isNumericValuePainless(v) {
				return true, true, nil
			}
		}
		return false, true, nil
	case "Objects.equals":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return false, true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return false, true, err2
			}
			return painlessJavaObjectEqualsWithBudget(v1, v2, sourceMap, params, depth+1), true, nil
		}
		return false, true, nil
	case "Objects.isNull":
		if len(args) >= 1 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return false, true, err1
			}
			return isEmptyOptionalOrNilPainless(v1), true, nil
		}
		return true, true, nil
	case "Objects.nonNull":
		if len(args) >= 1 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return false, true, err1
			}
			return !isEmptyOptionalOrNilPainless(v1), true, nil
		}
		return false, true, nil
	case "Objects.toString":
		if len(args) >= 1 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return "", true, err1
			}
			if v1 == nil {
				if len(args) >= 2 {
					v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if err2 != nil {
						return "", true, err2
					}
					if v2 == nil {
						return nil, true, nil
					}
					s, err := evalUserObjectToStringWithBudgetR83(v2, sourceMap, params, depth, false)
					return s, true, err
				}
				return "null", true, nil
			}
			if m, okM := v1.(map[string]any); okM {
				if _, isStats := isSummaryStatisticsMapPainless(m); isStats {
					return formatSummaryStatisticsToStringPainless(m), true, nil
				}
			}
			s, err := evalUserObjectToStringWithBudgetR83(v1, sourceMap, params, depth, false)
			return s, true, err
		}
		return "null", true, nil
	case "Objects.requireNonNull":
		if len(args) >= 1 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return nil, true, err1
			}
			if v1 == nil {
				msg := "null"
				if len(args) >= 2 {
					if mVal, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1); err2 == nil && mVal != nil {
						msg = FormatValueSafe(mVal)
					}
				}
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: msg}
			}
			return v1, true, nil
		}
		return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "null"}
	case "Objects.requireNonNullElse":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return nil, true, err1
			}
			if v1 != nil {
				return v1, true, nil
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return nil, true, err2
			}
			if v2 == nil {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "defaultObj"}
			}
			return v2, true, nil
		}
		return nil, true, nil
	case "String.valueOf", "String.copyValueOf":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if arr, ok := v.([]any); ok {
				if ValidateAcyclicValue(arr) != nil {
					return FormatValueSafe(arr), true, nil
				}
				chars := make([]rune, 0, len(arr))
				for _, el := range arr {
					if s, okS := el.(string); okS {
						for _, r := range s {
							chars = append(chars, r)
						}
					} else if iv, okI := toInt64Painless(el); okI {
						chars = append(chars, rune(iv)) // #nosec G115 -- char code point
					} else if el != nil {
						for _, r := range formatValueForStringPainless(el) {
							chars = append(chars, r)
						}
					}
				}
				if len(args) >= 3 {
					offVal, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
					if err1 != nil {
						return "", true, err1
					}
					cntVal, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
					if err2 != nil {
						return "", true, err2
					}
					off, _ := toInt64Painless(offVal)
					cnt, _ := toInt64Painless(cntVal)
					if off < 0 || cnt < 0 || off > int64(len(chars)) || cnt > int64(len(chars))-off {
						return "", true, &painlessExceptionError{
							exType:  "IndexOutOfBoundsException",
							message: fmt.Sprintf("offset %d, count %d, length %d", off, cnt, len(chars)),
						}
					}
					return string(chars[int(off):int(off+cnt)]), true, nil
				}
				return string(chars), true, nil
			}
			if v == nil {
				if fnName == "String.copyValueOf" {
					return "", true, &painlessExceptionError{exType: "NullPointerException", message: "Cannot read the array length because \"data\" is null"}
				}
				return "null", true, nil
			}
			if m, okM := v.(map[string]any); okM {
				if _, isStats := isSummaryStatisticsMapPainless(m); isStats {
					return formatSummaryStatisticsToStringPainless(m), true, nil
				}
			}
			s, err := evalUserObjectToStringWithBudgetR83(v, sourceMap, params, depth, false)
			return s, true, err
		}
		return "", true, nil
	case "String.format":
		if len(args) >= 1 {
			fmtArgIdx := 0
			firstRaw := strings.TrimSpace(args[0])
			if len(args) >= 2 && (strings.HasPrefix(firstRaw, "Locale.") || strings.Contains(firstRaw, "Locale.forLanguageTag(")) {
				// Validate Locale expression side effects if any, then use second argument as format string.
				if _, err := evalRHSExprDepth(sourceMap, firstRaw, params, depth+1); err != nil {
					return "", true, err
				}
				fmtArgIdx = 1
			}
			fmtVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[fmtArgIdx]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if fmtVal == nil || fmtVal == painlessEmptyOptional {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "format"}
			}
			fmtStr := FormatValueSafe(fmtVal)
			fmtArgs := make([]any, 0, len(args)-fmtArgIdx-1)
			for _, a := range args[fmtArgIdx+1:] {
				av, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
				if err != nil {
					return "", true, err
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
			formatted, fErr := safePainlessSprintfR77(fmtStr, fmtArgs)
			if fErr != nil {
				return "", true, fErr
			}
			if cErr := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), len(formatted), "String.format"); cErr != nil {
				return "", true, cErr
			}
			return formatted, true, nil
		}
		return "", true, nil
	case "String.join":
		if len(args) >= 2 {
			sepVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if sepVal == nil || sepVal == painlessEmptyOptional {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "delimiter"}
			}
			sepStr := FormatValueSafe(sepVal)
			joinBounded := func(items []any) (string, error) {
				parts := make([]string, len(items))
				totalLen := int64(0)
				for i, item := range items {
					parts[i] = formatValueForStringPainless(item)
					totalLen += int64(len(parts[i]))
					if i > 0 {
						totalLen += int64(len(sepStr))
					}
					if totalLen > int64(MaxPainlessStringBytes) {
						return "", fmt.Errorf("string join output exceeds max length (%d bytes)", MaxPainlessStringBytes)
					}
				}
				if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(totalLen), "String.join"); err != nil {
					return "", err
				}
				return strings.Join(parts, sepStr), nil
			}
			if len(args) == 2 {
				colExpr := strings.TrimSpace(args[1])
				var colVal any
				if (strings.HasPrefix(colExpr, "doc.") || strings.HasPrefix(colExpr, "doc?.")) &&
					!strings.HasSuffix(colExpr, ".value") && !strings.Contains(colExpr, ".values.") &&
					!strings.Contains(colExpr, ".value.") && !strings.Contains(colExpr, "(") {
					docPath := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(colExpr, "doc?."), "doc."), ".values")
					colVal = resolveDocValuesSlice(sourceMap, docPath)
				} else {
					var err error
					colVal, err = evalRHSExprDepth(sourceMap, colExpr, params, depth+1)
					if err != nil {
						return "", true, err
					}
				}
				if colVal == nil || colVal == painlessEmptyOptional {
					return "", true, &painlessExceptionError{exType: "NullPointerException", message: "elements"}
				}
				if tv, ok := colVal.([]any); ok {
					res, jErr := joinBounded(tv)
					return res, true, jErr
				}
				if fv, isFV := colVal.(*FieldVal); isFV && fv != nil {
					res, jErr := joinBounded(fv.Values)
					return res, true, jErr
				}
				sOut := formatValueForStringPainless(colVal)
				if len(sOut) > MaxPainlessStringBytes {
					return "", true, fmt.Errorf("string join output exceeds max length (%d bytes)", MaxPainlessStringBytes)
				}
				if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), len(sOut), "String.join"); err != nil {
					return "", true, err
				}
				return sOut, true, nil
			}
			items := make([]any, 0, len(args)-1)
			for i := 1; i < len(args); i++ {
				itemVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[i]), params, depth+1)
				if err != nil {
					return "", true, err
				}
				items = append(items, itemVal)
			}
			res, jErr := joinBounded(items)
			return res, true, jErr
		}
		return "", true, nil
	case "Encoding.encodeBase64":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			raw := toBytesPainless(v)
			estLen := (int64(len(raw)) + 2) / 3 * 4
			if estLen > int64(MaxPainlessStringBytes) {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("Encoding.encodeBase64 output exceeds max length (%d bytes)", MaxPainlessStringBytes),
				}
			}
			if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(estLen), "Encoding.encodeBase64"); err != nil {
				return "", true, err
			}
			return base64.StdEncoding.EncodeToString(raw), true, nil
		}
		return "", true, nil
	case "Encoding.decodeBase64":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			s := strings.TrimSpace(FormatValueSafe(v))
			if len(s) > MaxPainlessStringBytes*2 {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes),
				}
			}
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if dec, dErr := enc.DecodeString(s); dErr == nil {
					if len(dec) > MaxPainlessStringBytes {
						return "", true, &painlessExceptionError{
							exType:  "IllegalArgumentException",
							message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes),
						}
					}
					if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), len(dec), "Encoding.decodeBase64"); err != nil {
						return "", true, err
					}
					return string(dec), true, nil
				}
			}
		}
		return "", true, nil
	case "Encoding.encodeHex", "Hex.encodeHexString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			raw := toBytesPainless(v)
			estLen := int64(len(raw)) * 2
			if estLen > int64(MaxPainlessStringBytes) {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("%s output exceeds max length (%d bytes)", fnName, MaxPainlessStringBytes),
				}
			}
			if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(estLen), fnName); err != nil {
				return "", true, err
			}
			return hex.EncodeToString(raw), true, nil
		}
		return "", true, nil
	case "Encoding.decodeHex":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			s := strings.TrimSpace(FormatValueSafe(v))
			if len(s) > MaxPainlessStringBytes*2 {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("string length exceeds Painless maximum (%d bytes)", MaxPainlessStringBytes),
				}
			}
			if dec, dErr := hex.DecodeString(s); dErr == nil {
				if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), len(dec), "Encoding.decodeHex"); err != nil {
					return "", true, err
				}
				return string(dec), true, nil
			}
		}
		return "", true, nil
	case "Base64.getEncoder", "Base64.getMimeEncoder":
		return "__base64_encoder:std", true, nil
	case "Base64.getUrlEncoder":
		return "__base64_encoder:url", true, nil
	case "Base64.getDecoder":
		return "__base64_decoder:std", true, nil
	case "Base64.getMimeDecoder":
		return "__base64_decoder:mime", true, nil
	case "Base64.getUrlDecoder":
		return "__base64_decoder:url", true, nil
	case "HexFormat.of":
		return painlessHexFormat{}, true, nil
	case "HexFormat.ofDelimiter":
		delim := ""
		if len(args) >= 1 {
			dv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if dv != nil {
				delim = FormatValueSafe(dv)
			}
		}
		return painlessHexFormat{delimiter: delim}, true, nil
	case "HexFormat.fromHexDigits", "HexFormat.fromHexDigitsToLong", "HexFormat.isHexDigit", "HexFormat.fromHexDigit":
		mName := "." + strings.TrimPrefix(fnName, "HexFormat.") + "("
		res, err := evalHexFormatMethodPainless(mName, painlessHexFormat{}, strings.Join(args, ", "), sourceMap, params, depth+1)
		return res, true, err
	case "Digest.sha256", "Digest.md5", "Digest.sha1", "Digest.sha384", "Digest.sha512":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			raw := toBytesPainless(v)
			switch fnName {
			case "Digest.sha256":
				sum := sha256.Sum256(raw)
				return hex.EncodeToString(sum[:]), true, nil
			case "Digest.md5":
				sum := md5.Sum(raw) // #nosec G401 -- intentional Painless Digest.md5 support
				return hex.EncodeToString(sum[:]), true, nil
			case "Digest.sha1":
				sum := sha1.Sum(raw) // #nosec G401 -- intentional Painless Digest.sha1 support
				return hex.EncodeToString(sum[:]), true, nil
			case "Digest.sha384":
				sum := sha512.Sum384(raw)
				return hex.EncodeToString(sum[:]), true, nil
			case "Digest.sha512":
				sum := sha512.Sum512(raw)
				return hex.EncodeToString(sum[:]), true, nil
			}
		}
		return "", true, nil
	case "Json.dump":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			cloned, cErr := CloneValueCycleSafe(v)
			if cErr != nil {
				return "", true, cErr
			}
			bw := &boundedJSONWriterR89{limit: MaxPainlessStringBytes + 1}
			enc := json.NewEncoder(bw)
			if err := enc.Encode(cloned); err != nil {
				if errors.Is(err, errBoundedJSONExceededR89) {
					budget := getOrInitEvalBudget(params)
					_ = chargeBoundedStringAllocationR84(budget, MaxPainlessStringBytes, "Json.dump")
					return "", true, &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: fmt.Sprintf("Json.dump output exceeds max length (%d bytes)", MaxPainlessStringBytes),
					}
				}
				return "", true, err
			}
			out := strings.TrimSuffix(bw.buf.String(), "\n")
			if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), len(out), "Json.dump"); err != nil {
				return "", true, err
			}
			return out, true, nil
		}
		return "null", true, nil
	case "Json.load":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			rawStr := FormatValueSafe(v)
			if len(rawStr) > MaxPainlessStringBytes {
				return nil, true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("Json.load input exceeds max length (%d bytes)", MaxPainlessStringBytes),
				}
			}
			dec := json.NewDecoder(strings.NewReader(rawStr))
			dec.UseNumber()
			var parsed any
			if err := dec.Decode(&parsed); err != nil {
				return nil, true, &painlessExceptionError{exType: "JsonParseException", message: err.Error()}
			}
			norm, nErr := normalizeJSONNumbersBoundedR87(parsed, newWalkBudgetR83(), getOrInitEvalBudget(params), "Json.load")
			if nErr != nil {
				return nil, true, nErr
			}
			return norm, true, nil
		}
		return nil, true, nil
	case "Debug.explain":
		var val any
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			val = v
		}
		cls := painlessClassForValuePainless(val)
		return nil, true, &painlessExceptionError{
			exType:  "painless_explain_error",
			message: fmt.Sprintf("to_string=[%s], java_class=[%s]", FormatValueSafe(val), cls.fullName),
		}
	case "Arrays.asList", "Stream.of":
		if argStr == "" {
			return newEmptyPainlessSlice(), true, nil
		}
		budget := getOrInitEvalBudget(params)
		out := make([]any, 0, len(args))
		for i, a := range args {
			rawArg := strings.TrimSpace(a)
			av, err := evalRHSExprDepth(sourceMap, rawArg, params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if fnName == "Arrays.asList" && len(args) == 1 {
				if av == nil || av == painlessEmptyOptional {
					castType, _, hasCast := splitLeadingTypeCastRound59(rawArg, params)
					if !hasCast || strings.HasSuffix(castType, "[]") {
						return nil, true, &painlessExceptionError{
							exType:  "NullPointerException",
							message: "Arrays.asList: array is null",
						}
					}
					return []any{nil}, true, nil
				}
				if arrSlice, isArrSlice := av.([]any); isArrSlice {
					if arrType, isTypedArr := getTypedArraySliceRound59(budget, arrSlice); isTypedArr {
						baseT, dims := splitArrayBaseAndDimsRound59(arrType)
						if dims > 1 || (dims == 1 && !isJavaPrimitiveCastTypeRound59(baseT)) {
							cp := make([]any, len(arrSlice))
							copy(cp, arrSlice)
							return cp, true, nil
						}
					}
				}
			}
			_ = i
			out = append(out, av)
		}
		return out, true, nil
	case "List.of", "Set.of":
		budget := getOrInitEvalBudget(params)
		if argStr == "" {
			out := allocUnmodSlicePainless(0)
			markUnmodSlicePainless(budget, out)
			if fnName == "Set.of" {
				out = markSetSliceRound59(budget, out)
			}
			return out, true, nil
		}
		out := allocUnmodSlicePainless(len(args))
		for _, a := range args {
			av, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if av == nil || av == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: fmt.Sprintf("%s does not permit null elements", fnName),
				}
			}
			if fnName == "Set.of" {
				for _, existing := range out {
					if painlessJavaObjectEquals(existing, av) {
						return nil, true, &painlessExceptionError{
							exType:  "IllegalArgumentException",
							message: fmt.Sprintf("duplicate element: %s", FormatValueSafe(av)),
						}
					}
				}
			}
			out = append(out, av)
		}
		markUnmodSlicePainless(budget, out)
		if fnName == "Set.of" {
			out = markSetSliceRound59(budget, out)
		}
		return out, true, nil
	case "List.copyOf", "Set.copyOf":
		if len(args) == 0 {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "coll is null"}
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		if v == nil || v == painlessEmptyOptional {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "coll is null"}
		}
		srcSlice, ok := v.([]any)
		if !ok {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "coll is not a Collection"}
		}
		budget := getOrInitEvalBudget(params)
		out := allocUnmodSlicePainless(len(srcSlice))
		for _, item := range srcSlice {
			if item == nil || item == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: fmt.Sprintf("%s does not permit null elements", fnName),
				}
			}
			if fnName == "Set.copyOf" {
				seen := false
				for _, ex := range out {
					if err := budget.step(); err != nil {
						return nil, true, err
					}
					if painlessJavaObjectEquals(item, ex) {
						seen = true
						break
					}
				}
				if seen {
					continue
				}
			}
			out = append(out, item)
		}
		markUnmodSlicePainless(budget, out)
		if fnName == "Set.copyOf" {
			out = markSetSliceRound59(budget, out)
		}
		return out, true, nil
	case "Map.copyOf":
		if len(args) == 0 {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "map is null"}
		}
		v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		if v == nil || v == painlessEmptyOptional {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "map is null"}
		}
		srcMap, ok := v.(map[string]any)
		if !ok {
			return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "map is not a Map"}
		}
		out := make(map[string]any, len(srcMap))
		for k, val := range srcMap {
			if isInternalPainlessMapKey(srcMap, k) {
				continue
			}
			if k == painlessNullMapKey || val == nil || val == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Map.copyOf does not permit null keys or values",
				}
			}
			out[k] = val
		}
		markUnmodMapPainless(getOrInitEvalBudget(params), out)
		return out, true, nil
	case "Arrays.sort":
		if len(args) >= 1 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			arr, err := requireNonNullArrayArgRound59(listVal, "sort")
			if err != nil {
				return nil, true, err
			}
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
				return nil, true, err
			}
			fromIdx, toIdx := 0, len(arr)
			cmpExpr := ""
			if len(args) == 2 {
				cmpExpr = strings.TrimSpace(args[1])
			} else if len(args) >= 3 {
				fi, fErr := evalRequiredInt64Arg(1)
				if fErr != nil {
					return nil, true, fErr
				}
				ti, tErr := evalRequiredInt64Arg(2)
				if tErr != nil {
					return nil, true, tErr
				}
				fromIdx, toIdx = int(fi), int(ti)
				if err := checkArraysRangeBoundsRound59(len(arr), fromIdx, toIdx); err != nil {
					return nil, true, err
				}
				if len(args) >= 4 {
					cmpExpr = strings.TrimSpace(args[3])
				}
			}
			if cmpExpr == "null" {
				cmpExpr = ""
			}
			if err := sortPainlessSliceInPlace(arr[fromIdx:toIdx], cmpExpr, sourceMap, params, depth+1); err != nil {
				return nil, true, err
			}
			syncMutatedListExprPainless(args[0], arr, sourceMap, params)
			return arr, true, nil
		}
		return nil, true, nil
	case "Arrays.binarySearch":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return int64(-1), true, err
			}
			arr, err := requireNonNullArrayArgRound59(listVal, "binarySearch")
			if err != nil {
				return int64(-1), true, err
			}
			fromIdx, toIdx := 0, len(arr)
			keyIdx := 1
			cmpExpr := ""
			if len(args) == 3 {
				cmpExpr = strings.TrimSpace(args[2])
			} else if len(args) >= 4 {
				fi, fErr := evalRequiredInt64Arg(1)
				if fErr != nil {
					return int64(-1), true, fErr
				}
				ti, tErr := evalRequiredInt64Arg(2)
				if tErr != nil {
					return int64(-1), true, tErr
				}
				fromIdx, toIdx = int(fi), int(ti)
				if err := checkArraysRangeBoundsRound59(len(arr), fromIdx, toIdx); err != nil {
					return int64(-1), true, err
				}
				keyIdx = 3
				if len(args) >= 5 {
					cmpExpr = strings.TrimSpace(args[4])
				}
			}
			if cmpExpr == "null" {
				cmpExpr = ""
			}
			low, high := fromIdx, toIdx-1
			keyVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[keyIdx]), params, depth+1)
			if err != nil {
				return int64(-1), true, err
			}
			for low <= high {
				mid := int(uint(low+high) >> 1)
				var cmp int
				if cmpExpr != "" {
					var cmpErr error
					cmp, cmpErr = evalPainlessComparatorPair(cmpExpr, arr[mid], keyVal, sourceMap, params, depth+1)
					if cmpErr != nil {
						return int64(-1), true, cmpErr
					}
				} else {
					cmp = comparePainlessValues(arr[mid], keyVal)
				}
				if cmp < 0 {
					low = mid + 1
				} else if cmp > 0 {
					high = mid - 1
				} else {
					return int64(mid), true, nil
				}
			}
			return int64(-(low + 1)), true, nil
		}
		return int64(-1), true, nil
	case "Arrays.fill":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			arr, err := requireNonNullArrayArgRound59(listVal, "fill")
			if err != nil {
				return nil, true, err
			}
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
				return nil, true, err
			}
			fromIdx, toIdx := 0, len(arr)
			valIdx := 1
			if len(args) >= 4 {
				fi, fErr := evalRequiredInt64Arg(1)
				if fErr != nil {
					return nil, true, fErr
				}
				ti, tErr := evalRequiredInt64Arg(2)
				if tErr != nil {
					return nil, true, tErr
				}
				fromIdx, toIdx = int(fi), int(ti)
				if err := checkArraysRangeBoundsRound59(len(arr), fromIdx, toIdx); err != nil {
					return nil, true, err
				}
				valIdx = 3
			}
			fillVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[valIdx]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			budget := getOrInitEvalBudget(params)
			for i := fromIdx; i < toIdx; i++ {
				if err := budget.step(); err != nil {
					return nil, true, err
				}
				arr[i] = fillVal
			}
			syncMutatedListExprPainless(args[0], arr, sourceMap, params)
			return arr, true, nil
		}
		return nil, true, nil
	case "Arrays.copyOf":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			ni, nErr := evalRequiredInt64Arg(1)
			if nErr != nil {
				return nil, true, nErr
			}
			out, cErr := evalArraysCopyOfRound59(listVal, int(ni), getOrInitEvalBudget(params))
			return out, true, cErr
		}
		return []any{}, true, nil
	case "Arrays.copyOfRange":
		if len(args) >= 3 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			fi, fErr := evalRequiredInt64Arg(1)
			if fErr != nil {
				return nil, true, fErr
			}
			ti, tErr := evalRequiredInt64Arg(2)
			if tErr != nil {
				return nil, true, tErr
			}
			out, cErr := evalArraysCopyOfRangeRound59(listVal, int(fi), int(ti), getOrInitEvalBudget(params))
			return out, true, cErr
		}
		return []any{}, true, nil
	case "Arrays.equals", "Arrays.deepEquals":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return false, true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return false, true, err2
			}
			if v1 == nil && v2 == nil {
				return true, true, nil
			}
			a1, ok1 := v1.([]any)
			a2, ok2 := v2.([]any)
			if !ok1 || !ok2 || len(a1) != len(a2) {
				return false, true, nil
			}
			if fnName == "Arrays.deepEquals" {
				return painlessDeepEquals(a1, a2), true, nil
			}
			for i := range a1 {
				if !painlessJavaObjectEquals(a1[i], a2[i]) {
					return false, true, nil
				}
			}
			return true, true, nil
		}
		return false, true, nil
	case "Arrays.toString", "Arrays.deepToString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "null", true, err
			}
			if v == nil {
				return "null", true, nil
			}
			if arr, ok := v.([]any); ok {
				return formatArraysToStringPainless(arr, fnName == "Arrays.deepToString"), true, nil
			}
			s, err := evalUserObjectToStringWithBudgetR83(v, sourceMap, params, depth, false)
			return s, true, err
		}
		return "null", true, nil
	case "Arrays.hashCode", "Arrays.deepHashCode":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return int64(0), true, err
			}
			return evalArraysHashCodeRound59(v, fnName == "Arrays.deepHashCode", sourceMap, params, depth+1), true, nil
		}
		return int64(0), true, nil
	case "Arrays.setAll", "Arrays.parallelSetAll":
		if len(args) >= 2 {
			arrVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			arr, err := requireNonNullArrayArgRound59(arrVal, strings.TrimPrefix(fnName, "Arrays."))
			if err != nil {
				return nil, true, err
			}
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
				return nil, true, err
			}
			genExpr := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(args[1]), 1)
			if genExpr == "null" {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "generator is null"}
			}
			if arrowIdx := findNextUnquotedSubstr(genExpr, "->", 0); arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(genExpr[:arrowIdx])
				if err := checkLambdaParamNamesR89(pNames); err != nil {
					return nil, true, err
				}
				if len(pNames) > 0 {
					pName := pNames[0]
					body := strings.TrimSpace(genExpr[arrowIdx+2:])
					prev, hadPrev := params[pName]
					for i := range arr {
						params[pName] = int64(i)
						val, lErr := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
						if lErr != nil {
							if hadPrev {
								params[pName] = prev
							} else {
								delete(params, pName)
							}
							return nil, true, lErr
						}
						arr[i] = val
					}
					if hadPrev {
						params[pName] = prev
					} else {
						delete(params, pName)
					}
					syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				}
			}
			return arr, true, nil
		}
		return nil, true, nil
	case "Arrays.parallelPrefix":
		if len(args) >= 2 {
			arrVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			arr, err := requireNonNullArrayArgRound59(arrVal, "parallelPrefix")
			if err != nil {
				return nil, true, err
			}
			if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
				return nil, true, err
			}
			fromIdx, toIdx := 0, len(arr)
			opArgIdx := 1
			if len(args) >= 4 {
				fi, fErr := evalRequiredInt64Arg(1)
				if fErr != nil {
					return nil, true, fErr
				}
				ti, tErr := evalRequiredInt64Arg(2)
				if tErr != nil {
					return nil, true, tErr
				}
				fromIdx, toIdx = int(fi), int(ti)
				if err := checkArraysRangeBoundsRound59(len(arr), fromIdx, toIdx); err != nil {
					return nil, true, err
				}
				opArgIdx = 3
			}
			opExpr := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(args[opArgIdx]), 2)
			if opExpr == "null" {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "op is null"}
			}
			if arrowIdx := findNextUnquotedSubstr(opExpr, "->", 0); arrowIdx > 0 {
				pNames := parsePainlessLambdaHeader(opExpr[:arrowIdx])
				if err := checkLambdaParamNamesR89(pNames); err != nil {
					return nil, true, err
				}
				if len(pNames) >= 2 {
					pA, pB := pNames[0], pNames[1]
					body := strings.TrimSpace(opExpr[arrowIdx+2:])
					prevA, hadA := params[pA]
					prevB, hadB := params[pB]
					for i := fromIdx + 1; i < toIdx; i++ {
						params[pA] = arr[i-1]
						params[pB] = arr[i]
						val, lErr := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
						if lErr != nil {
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
							return nil, true, lErr
						}
						arr[i] = val
					}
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
					syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				}
			}
			return arr, true, nil
		}
		return nil, true, nil
	case "Arrays.compare":
		res, err := evalArraysCompareOrMismatchPainless(args, false, sourceMap, params, depth+1)
		return res, true, err
	case "Arrays.mismatch":
		res, err := evalArraysCompareOrMismatchPainless(args, true, sourceMap, params, depth+1)
		return res, true, err
	case "Arrays.stream":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			arr, err := requireNonNullArrayArgRound59(v, "stream")
			if err != nil {
				return nil, true, err
			}
			fromIdx, toIdx := 0, len(arr)
			if len(args) >= 3 {
				fi, fErr := evalRequiredInt64Arg(1)
				if fErr != nil {
					return nil, true, fErr
				}
				ti, tErr := evalRequiredInt64Arg(2)
				if tErr != nil {
					return nil, true, tErr
				}
				fromIdx, toIdx = int(fi), int(ti)
				if err := checkArraysRangeBoundsRound59(len(arr), fromIdx, toIdx); err != nil {
					return nil, true, err
				}
			}
			out := make([]any, toIdx-fromIdx)
			copy(out, arr[fromIdx:toIdx])
			return out, true, nil
		}
		return []any{}, true, nil
	case "IntStream.range", "IntStream.rangeClosed", "LongStream.range", "LongStream.rangeClosed":
		if len(args) >= 2 {
			start, err1 := evalRequiredInt64Arg(0)
			if err1 != nil {
				return nil, true, err1
			}
			end, err2 := evalRequiredInt64Arg(1)
			if err2 != nil {
				return nil, true, err2
			}
			return newPainlessRangeStreamRound59(fnName, start, end), true, nil
		}
		return []any{}, true, nil
	case "IntStream.of", "LongStream.of":
		if argStr == "" {
			return []any{}, true, nil
		}
		out := make([]any, 0, len(args))
		for _, a := range args {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, ok := v.([]any); ok && len(args) == 1 {
				for _, item := range arr {
					if f, okF := toFloat64(item); okF {
						out = append(out, int64(f))
					} else {
						out = append(out, item)
					}
				}
				return out, true, nil
			}
			if f, okF := toFloat64(v); okF {
				out = append(out, int64(f))
			} else {
				out = append(out, v)
			}
		}
		return out, true, nil
	case "DoubleStream.of":
		if argStr == "" {
			return []any{}, true, nil
		}
		out := make([]any, 0, len(args))
		for _, a := range args {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, ok := v.([]any); ok && len(args) == 1 {
				for _, item := range arr {
					if f, okF := toFloat64WithRawPainless(item); okF {
						out = append(out, f)
					} else {
						out = append(out, item)
					}
				}
				return out, true, nil
			}
			if f, okF := toFloat64WithRawPainless(v); okF {
				out = append(out, f)
			} else {
				out = append(out, v)
			}
		}
		return out, true, nil
	case "Stream.empty", "IntStream.empty", "LongStream.empty", "DoubleStream.empty":
		return []any{}, true, nil
	case "Stream.concat", "IntStream.concat", "LongStream.concat", "DoubleStream.concat":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return nil, true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return nil, true, err2
			}
			if v1 == nil || v1 == painlessEmptyOptional || v2 == nil || v2 == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: fnName + ": stream is null",
				}
			}
			return &painlessConcatStream{
				kind:  strings.Split(fnName, ".")[0],
				left:  v1,
				right: v2,
			}, true, nil
		}
		return []any{}, true, nil
	case "Map.of":
		budget := getOrInitEvalBudget(params)
		if argStr == "" {
			out := make(map[string]any)
			markUnmodMapPainless(budget, out)
			return out, true, nil
		}
		if len(args)%2 != 0 {
			return nil, true, &painlessExceptionError{
				exType:  "IllegalArgumentException",
				message: fmt.Sprintf("Map.of requires an even number of arguments, got %d", len(args)),
			}
		}
		out := make(map[string]any, len(args)/2)
		seenKeys := make([]any, 0, len(args)/2)
		for i := 0; i+1 < len(args); i += 2 {
			kv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[i]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			vv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[i+1]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if kv == nil || kv == painlessEmptyOptional || vv == nil || vv == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Map.of does not permit null keys or values",
				}
			}
			dispKey := formatValueForStringPainless(kv)
			kStr := encodePainlessMapKeyRound57(kv)
			for _, sk := range seenKeys {
				if painlessJavaObjectEquals(sk, kv) {
					return nil, true, &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: fmt.Sprintf("duplicate key: %s", dispKey),
					}
				}
			}
			if _, dup := out[kStr]; dup {
				return nil, true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("duplicate key: %s", dispKey),
				}
			}
			seenKeys = append(seenKeys, kv)
			out[kStr] = vv
		}
		markUnmodMapPainless(budget, out)
		return out, true, nil
	case "Map.entry":
		if len(args) < 2 {
			return nil, true, &painlessExceptionError{
				exType:  "IllegalArgumentException",
				message: "Map.entry requires key and value arguments",
			}
		}
		kv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		vv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
		if err != nil {
			return nil, true, err
		}
		if kv == nil || kv == painlessEmptyOptional || vv == nil || vv == painlessEmptyOptional {
			return nil, true, &painlessExceptionError{
				exType:  "NullPointerException",
				message: "Map.entry does not permit null key or value",
			}
		}
		entry := map[string]any{"key": kv, "value": vv}
		markUnmodMapPainless(getOrInitEvalBudget(params), entry)
		return entry, true, nil
	case "Map.ofEntries":
		budget := getOrInitEvalBudget(params)
		if argStr == "" {
			out := make(map[string]any)
			markUnmodMapPainless(budget, out)
			return out, true, nil
		}
		out := make(map[string]any, len(args))
		seenKeys := make([]any, 0, len(args))
		for _, a := range args {
			ev, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(a), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if ev == nil || ev == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Map.ofEntries does not permit null entries",
				}
			}
			em, ok := ev.(map[string]any)
			if !ok || em == nil {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Map.ofEntries entry is null",
				}
			}
			if kVal, hasK := em["key"]; hasK {
				vVal, hasV := em["value"]
				if !hasV || kVal == nil || kVal == painlessEmptyOptional || vVal == nil || vVal == painlessEmptyOptional {
					return nil, true, &painlessExceptionError{
						exType:  "NullPointerException",
						message: "Map.ofEntries does not permit null keys or values",
					}
				}
				dispKey := formatValueForStringPainless(kVal)
				kStr := encodePainlessMapKeyRound57(kVal)
				for _, sk := range seenKeys {
					if painlessJavaObjectEquals(sk, kVal) {
						return nil, true, &painlessExceptionError{
							exType:  "IllegalArgumentException",
							message: fmt.Sprintf("duplicate key: %s", dispKey),
						}
					}
				}
				if _, dup := out[kStr]; dup {
					return nil, true, &painlessExceptionError{
						exType:  "IllegalArgumentException",
						message: fmt.Sprintf("duplicate key: %s", dispKey),
					}
				}
				seenKeys = append(seenKeys, kVal)
				out[kStr] = vVal
			} else {
				for k, v := range em {
					if isInternalPainlessMapKey(em, k) {
						continue
					}
					if v == nil || v == painlessEmptyOptional {
						return nil, true, &painlessExceptionError{
							exType:  "NullPointerException",
							message: "Map.ofEntries does not permit null values",
						}
					}
					if _, dup := out[k]; dup {
						return nil, true, &painlessExceptionError{
							exType:  "IllegalArgumentException",
							message: fmt.Sprintf("duplicate key: %s", k),
						}
					}
					seenKeys = append(seenKeys, k)
					out[k] = v
				}
			}
		}
		markUnmodMapPainless(budget, out)
		return out, true, nil
	case "Charset.forName":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if v != nil {
				return strings.ToUpper(strings.TrimSpace(FormatValueSafe(v))), true, nil
			}
		}
		return "UTF-8", true, nil
	case "Charset.defaultCharset":
		return "UTF-8", true, nil
	case "Collections.emptyList", "Collections.emptySet":
		budget := getOrInitEvalBudget(params)
		out := allocUnmodSlicePainless(0)
		markUnmodSlicePainless(budget, out)
		if fnName == "Collections.emptySet" {
			out = markSetSliceRound59(budget, out)
		}
		return out, true, nil
	case "Collections.emptyMap":
		out := make(map[string]any)
		markUnmodMapPainless(getOrInitEvalBudget(params), out)
		return out, true, nil
	case "Collections.singletonList", "Collections.singleton":
		budget := getOrInitEvalBudget(params)
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			out := allocUnmodSlicePainless(1)
			out = append(out, v)
			markUnmodSlicePainless(budget, out)
			if fnName == "Collections.singleton" {
				out = markSetSliceRound59(budget, out)
			}
			return out, true, nil
		}
		out := allocUnmodSlicePainless(0)
		markUnmodSlicePainless(budget, out)
		if fnName == "Collections.singleton" {
			out = markSetSliceRound59(budget, out)
		}
		return out, true, nil
	case "Collections.singletonMap":
		budget := getOrInitEvalBudget(params)
		if len(args) >= 2 {
			kv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			vv, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			out := map[string]any{encodePainlessMapKeyRound57(kv): vv}
			markUnmodMapPainless(budget, out)
			return out, true, nil
		}
		out := make(map[string]any)
		markUnmodMapPainless(budget, out)
		return out, true, nil
	case "Collections.min", "Collections.max":
		if len(args) >= 1 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if listVal == nil || listVal == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "Collection is null"}
			}
			if arr, ok := listVal.([]any); ok {
				if len(arr) == 0 {
					return nil, true, &painlessExceptionError{exType: "NoSuchElementException", message: "Collection is empty"}
				}
				if len(args) >= 2 && strings.TrimSpace(args[1]) != "" {
					cmpExpr := strings.TrimSpace(args[1])
					best := arr[0]
					for _, it := range arr[1:] {
						cmp, err := evalPainlessComparatorPair(cmpExpr, it, best, sourceMap, params, depth+1)
						if err != nil {
							return nil, true, err
						}
						if (fnName == "Collections.min" && cmp < 0) || (fnName == "Collections.max" && cmp > 0) {
							best = it
						}
					}
					return best, true, nil
				}
				best := arr[0]
				for _, it := range arr[1:] {
					cmp := comparePainlessValues(it, best)
					if (fnName == "Collections.min" && cmp < 0) || (fnName == "Collections.max" && cmp > 0) {
						best = it
					}
				}
				return best, true, nil
			}
		}
		return nil, true, nil
	case "Collections.binarySearch":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return int64(-1), true, err
			}
			arr, ok := listVal.([]any)
			if !ok {
				return int64(-1), true, nil
			}
			keyVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return int64(-1), true, err
			}
			cmpExpr := ""
			if len(args) >= 3 {
				cmpExpr = strings.TrimSpace(args[2])
			}
			low, high := 0, len(arr)-1
			for low <= high {
				mid := int(uint(low+high) >> 1)
				var cmp int
				if cmpExpr != "" {
					var cmpErr error
					cmp, cmpErr = evalPainlessComparatorPair(cmpExpr, arr[mid], keyVal, sourceMap, params, depth+1)
					if cmpErr != nil {
						return int64(-1), true, cmpErr
					}
				} else {
					cmp = comparePainlessValues(arr[mid], keyVal)
				}
				if cmp < 0 {
					low = mid + 1
				} else if cmp > 0 {
					high = mid - 1
				} else {
					return int64(mid), true, nil
				}
			}
			return int64(-(low + 1)), true, nil
		}
		return int64(-1), true, nil
	case "Collections.frequency":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return int64(0), true, err
			}
			needle, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return int64(0), true, err
			}
			if arr, ok := listVal.([]any); ok {
				budget := getOrInitEvalBudget(params)
				var count int64
				for _, it := range arr {
					if err := budget.step(); err != nil {
						return int64(0), true, err
					}
					if painlessJavaObjectEquals(it, needle) {
						count++
					}
				}
				return count, true, nil
			}
		}
		return int64(0), true, nil
	case "Collections.disjoint":
		if len(args) >= 2 {
			c1Val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return true, true, err
			}
			c2Val, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return true, true, err
			}
			a1, ok1 := c1Val.([]any)
			a2, ok2 := c2Val.([]any)
			if ok1 && ok2 {
				budget := getOrInitEvalBudget(params)
				for _, x := range a1 {
					if err := budget.step(); err != nil {
						return false, true, err
					}
					for _, y := range a2 {
						if err := budget.step(); err != nil {
							return false, true, err
						}
						if painlessJavaObjectEquals(x, y) {
							return false, true, nil
						}
					}
				}
			}
		}
		return true, true, nil
	case "Collections.nCopies":
		res, err := evalCollectionsNCopiesRound58(args, sourceMap, params, depth+1)
		return res, true, err
	case "Collections.swap":
		if len(args) >= 3 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			i1, ok1 := evalInt64Arg(1)
			i2, ok2 := evalInt64Arg(2)
			if arr, ok := listVal.([]any); ok && ok1 && ok2 {
				if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
					return nil, true, err
				}
				if i1 < 0 || i1 >= int64(len(arr)) {
					return nil, true, &painlessExceptionError{
						exType:  "IndexOutOfBoundsException",
						message: fmt.Sprintf("Index %d out of bounds for length %d", i1, len(arr)),
					}
				}
				if i2 < 0 || i2 >= int64(len(arr)) {
					return nil, true, &painlessExceptionError{
						exType:  "IndexOutOfBoundsException",
						message: fmt.Sprintf("Index %d out of bounds for length %d", i2, len(arr)),
					}
				}
				i, j := int(i1), int(i2)
				arr[i], arr[j] = arr[j], arr[i]
				syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				return arr, true, nil
			}
		}
		return nil, true, nil
	case "Collections.fill":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			fillVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, ok := listVal.([]any); ok {
				budget := getOrInitEvalBudget(params)
				if err := checkMutableContainerPainless(budget, arr); err != nil {
					return nil, true, err
				}
				for i := range arr {
					if err := budget.step(); err != nil {
						return nil, true, err
					}
					arr[i] = fillVal
				}
				syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				return arr, true, nil
			}
		}
		return nil, true, nil
	case "Collections.rotate":
		if len(args) >= 2 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			dist, okDist := evalInt64Arg(1)
			if arr, ok := listVal.([]any); ok && okDist {
				budget := getOrInitEvalBudget(params)
				if err := checkMutableContainerPainless(budget, arr); err != nil {
					return nil, true, err
				}
				n := len(arr)
				if n > 1 {
					d := int(dist % int64(n))
					if d < 0 {
						d += n
					}
					if d > 0 {
						tmp := make([]any, n)
						for i := 0; i < n; i++ {
							if err := budget.step(); err != nil {
								return nil, true, err
							}
							tmp[(i+d)%n] = arr[i]
						}
						copy(arr, tmp)
						syncMutatedListExprPainless(args[0], arr, sourceMap, params)
					}
				}
				return arr, true, nil
			}
		}
		return nil, true, nil
	case "Collections.replaceAll":
		if len(args) >= 3 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			oldVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			newVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[2]), params, depth+1)
			if err != nil {
				return false, true, err
			}
			if arr, ok := listVal.([]any); ok {
				budget := getOrInitEvalBudget(params)
				if err := checkMutableContainerPainless(budget, arr); err != nil {
					return false, true, err
				}
				changed := false
				for i, it := range arr {
					if err := budget.step(); err != nil {
						return false, true, err
					}
					if painlessJavaObjectEquals(it, oldVal) {
						arr[i] = newVal
						changed = true
					}
				}
				if changed {
					syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				}
				return changed, true, nil
			}
		}
		return false, true, nil
	case "Collections.sort":
		if len(args) >= 1 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, ok := listVal.([]any); ok {
				if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
					return nil, true, err
				}
				cmpExpr := ""
				if len(args) >= 2 {
					cmpExpr = strings.TrimSpace(args[1])
				}
				if err := sortPainlessSliceInPlace(arr, cmpExpr, sourceMap, params, depth+1); err != nil {
					return nil, true, err
				}
				syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				return arr, true, nil
			}
		}
		return nil, true, nil
	case "Collections.reverse":
		if len(args) >= 1 {
			listVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if arr, ok := listVal.([]any); ok {
				if err := checkMutableContainerPainless(getOrInitEvalBudget(params), arr); err != nil {
					return nil, true, err
				}
				for i, j := 0, len(arr)-1; i < j; i, j = i+1, j-1 {
					arr[i], arr[j] = arr[j], arr[i]
				}
				syncMutatedListExprPainless(args[0], arr, sourceMap, params)
				return arr, true, nil
			}
		}
		return nil, true, nil
	case "DateTimeFormatter.ofPattern":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if v == nil {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "pattern"}
			}
			pat := FormatValueSafe(v)
			if err := validateJavaDateTimePatternRound58(pat); err != nil {
				return "", true, err
			}
			return painlessDateTimeFormatter{layout: translateJavaDateTimePatternToGo(pat)}, true, nil
		}
		return painlessDateTimeFormatter{layout: time.RFC3339Nano}, true, nil
	case "ZoneId.of":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if v == nil || v == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "zoneId"}
			}
			zid := strings.TrimSpace(FormatValueSafe(v))
			if _, ok := loadStrictZoneLocationPainless(zid); !ok {
				return nil, true, &painlessExceptionError{exType: "DateTimeException", message: "Invalid ID for region-based ZoneId: " + zid}
			}
			return zid, true, nil
		}
		return "UTC", true, nil
	case "ZoneOffset.of":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if v == nil || v == painlessEmptyOptional {
				return nil, true, &painlessExceptionError{exType: "NullPointerException", message: "offsetId"}
			}
			offStr := strings.TrimSpace(FormatValueSafe(v))
			sec, ok := parseZoneOffsetSecondsPainless(offStr)
			if !ok || sec < -18*3600 || sec > 18*3600 {
				return nil, true, &painlessExceptionError{exType: "DateTimeException", message: "Invalid ID for ZoneOffset: " + offStr}
			}
			return offStr, true, nil
		}
		return "UTC", true, nil
	case "Instant.now":
		nowMs := time.Now().UTC().UnixMilli()
		if b := getOrInitEvalBudget(params); b != nil && b.nowMillis > 0 {
			nowMs = b.nowMillis
		}
		if len(args) >= 1 && strings.TrimSpace(args[0]) != "" {
			cVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if clk, isClk := cVal.(*painlessClock); isClk && clk != nil {
				return clk.currentTime(nowMs).UTC().Format(time.RFC3339Nano), true, nil
			}
		}
		return time.UnixMilli(nowMs).UTC().Format(time.RFC3339Nano), true, nil
	case "ZonedDateTime.now", "OffsetDateTime.now", "LocalDateTime.now", "LocalDate.now", "LocalTime.now", "YearMonth.now", "Year.now", "MonthDay.now":
		nowMs := time.Now().UTC().UnixMilli()
		if b := getOrInitEvalBudget(params); b != nil && b.nowMillis > 0 {
			nowMs = b.nowMillis
		}
		tm := time.UnixMilli(nowMs).UTC()
		if len(args) >= 1 && strings.TrimSpace(args[0]) != "" {
			zVal, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if clk, isClk := zVal.(*painlessClock); isClk && clk != nil {
				tm = clk.currentTime(nowMs)
			} else {
				loc := parseZoneLocationPainless(zVal)
				tm = time.UnixMilli(nowMs).In(loc)
			}
		}
		switch fnName {
		case "LocalDate.now":
			return tm.Format("2006-01-02"), true, nil
		case "LocalTime.now":
			return formatLocalTimePainless(tm.Hour(), tm.Minute(), tm.Second(), tm.Nanosecond()), true, nil
		case "YearMonth.now":
			return tm.Format("2006-01"), true, nil
		case "Year.now":
			return painlessYear{year: int64(tm.Year())}, true, nil
		case "MonthDay.now":
			return painlessMonthDay{month: int(tm.Month()), day: tm.Day()}, true, nil
		case "LocalDateTime.now":
			return tm.Format("2006-01-02T15:04:05.999999999"), true, nil
		default:
			return tm.Format(time.RFC3339Nano), true, nil
		}
	case "Year.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "Year.isLeap":
		if len(args) >= 1 {
			if y, ok := evalNumArg(0); ok {
				return (painlessYear{year: int64(y)}).isLeap(), true, nil
			}
		}
		return false, true, nil
	case "Year.from":
		if len(args) >= 1 {
			v, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if yr, ok := v.(painlessYear); ok {
				return yr, true, nil
			}
			if tm, ok := parsePainlessDateTime(v); ok {
				return painlessYear{year: int64(tm.Year())}, true, nil
			}
		}
		return nil, true, nil
	case "MonthDay.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "MonthDay.from":
		if len(args) >= 1 {
			v, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if md, ok := v.(painlessMonthDay); ok {
				return md, true, nil
			}
			if tm, ok := parsePainlessDateTime(v); ok {
				return painlessMonthDay{month: int(tm.Month()), day: tm.Day()}, true, nil
			}
		}
		return nil, true, nil
	case "YearMonth.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "DayOfWeek.valueOf":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if v == nil || v == painlessEmptyOptional {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "Name is null"}
			}
			s, ok := v.(string)
			if !ok {
				return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.DayOfWeek." + FormatValueSafe(v)}
			}
			switch s {
			case "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY", "SUNDAY":
				return s, true, nil
			default:
				return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.DayOfWeek." + s}
			}
		}
		return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.DayOfWeek"}
	case "Month.valueOf":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			if v == nil || v == painlessEmptyOptional {
				return "", true, &painlessExceptionError{exType: "NullPointerException", message: "Name is null"}
			}
			s, ok := v.(string)
			if !ok {
				return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.Month." + FormatValueSafe(v)}
			}
			switch s {
			case "JANUARY", "FEBRUARY", "MARCH", "APRIL", "MAY", "JUNE",
				"JULY", "AUGUST", "SEPTEMBER", "OCTOBER", "NOVEMBER", "DECEMBER":
				return s, true, nil
			default:
				return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.Month." + s}
			}
		}
		return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "No enum constant java.time.Month"}
	case "Instant.ofEpochMilli":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.UnixMilli(iv).UTC().Format(time.RFC3339Nano), true, nil
		}
		return nil, true, nil
	case "Instant.ofEpochSecond":
		if sec, ok := evalInt64OrFloatArg(0); ok {
			var nsec int64
			if len(args) >= 2 {
				if nv, ok2 := evalInt64OrFloatArg(1); ok2 {
					nsec = nv
				}
			}
			return time.Unix(sec, nsec).UTC().Format(time.RFC3339Nano), true, nil
		}
		return nil, true, nil
	case "Instant.parse", "ZonedDateTime.parse", "LocalDateTime.parse", "LocalDate.parse", "OffsetDateTime.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "ZonedDateTime.ofInstant":
		if len(args) >= 2 {
			instVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			zVal, _ := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if tm, ok := parsePainlessDateTime(instVal); ok {
				loc := parseZoneLocationPainless(zVal)
				return tm.In(loc).Format(time.RFC3339Nano), true, nil
			}
		}
		return nil, true, nil
	case "LocalDate.ofEpochDay":
		if days, ok := evalInt64OrFloatArg(0); ok {
			tm := time.Unix(days*86400, 0).UTC()
			return tm.Format("2006-01-02"), true, nil
		}
		return nil, true, nil
	case "LocalTime.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "Duration.between":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return time.Duration(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return time.Duration(0), true, err2
			}
			if ot1, okOT1 := v1.(*painlessOffsetTime); okOT1 && ot1 != nil {
				if ot2, okOT2 := parsePainlessOffsetTime(v2); okOT2 && ot2 != nil {
					return time.Duration(ot2.toEpochNanoOnZeroDay() - ot1.toEpochNanoOnZeroDay()), true, nil
				}
			}
			if ot2, okOT2 := v2.(*painlessOffsetTime); okOT2 && ot2 != nil {
				if ot1, okOT1 := parsePainlessOffsetTime(v1); okOT1 && ot1 != nil {
					return time.Duration(ot2.toEpochNanoOnZeroDay() - ot1.toEpochNanoOnZeroDay()), true, nil
				}
			}
			t1, ok1 := parsePainlessDateTime(v1)
			t2, ok2 := parsePainlessDateTime(v2)
			if ok1 && ok2 {
				return t2.Sub(t1), true, nil
			}
		}
		return time.Duration(0), true, nil
	case "Duration.ofDays":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.Duration(iv) * 24 * time.Hour, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.ofHours":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.Duration(iv) * time.Hour, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.ofMinutes":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.Duration(iv) * time.Minute, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.ofSeconds":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			dur := time.Duration(iv) * time.Second
			if len(args) >= 2 {
				if nv, ok2 := evalInt64OrFloatArg(1); ok2 {
					dur += time.Duration(nv) * time.Nanosecond
				}
			}
			return dur, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.ofMillis":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.Duration(iv) * time.Millisecond, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.ofNanos":
		if iv, ok := evalInt64OrFloatArg(0); ok {
			return time.Duration(iv) * time.Nanosecond, true, nil
		}
		return time.Duration(0), true, nil
	case "Duration.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "Period.of":
		if len(args) >= 3 {
			y, _ := evalNumArg(0)
			m, _ := evalNumArg(1)
			d, _ := evalNumArg(2)
			return painlessPeriod{years: int(y), months: int(m), days: int(d)}, true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.ofYears":
		if y, ok := evalNumArg(0); ok {
			return painlessPeriod{years: int(y)}, true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.ofMonths":
		if m, ok := evalNumArg(0); ok {
			return painlessPeriod{months: int(m)}, true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.ofWeeks":
		if w, ok := evalNumArg(0); ok {
			return painlessPeriod{days: int(w) * 7}, true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.ofDays":
		if d, ok := evalNumArg(0); ok {
			return painlessPeriod{days: int(d)}, true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.between":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return painlessPeriod{}, true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return painlessPeriod{}, true, err2
			}
			return evalLocalDateUntilPeriodPainless(v1, v2), true, nil
		}
		return painlessPeriod{}, true, nil
	case "Period.parse":
		res, err := parseStrictJavaTemporalPainless(fnName, args, sourceMap, params, depth)
		return res, true, err
	case "ChronoUnit.YEARS.between", "ChronoUnit.MONTHS.between", "ChronoUnit.WEEKS.between", "ChronoUnit.DAYS.between", "ChronoUnit.HALF_DAYS.between", "ChronoUnit.HOURS.between", "ChronoUnit.MINUTES.between", "ChronoUnit.SECONDS.between", "ChronoUnit.MILLIS.between", "ChronoUnit.MICROS.between", "ChronoUnit.NANOS.between", "ChronoUnit.DECADES.between", "ChronoUnit.CENTURIES.between", "ChronoUnit.MILLENNIA.between":
		if len(args) >= 2 {
			v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err1 != nil {
				return int64(0), true, err1
			}
			v2, err2 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if err2 != nil {
				return int64(0), true, err2
			}
			unitName := strings.TrimSuffix(strings.TrimPrefix(fnName, "ChronoUnit."), ".between")
			res, errB := evalTemporalBetweenUnitPainless(unitName, v1, v2)
			return res, true, errB
		}
		return int64(0), true, nil
	case "TemporalAdjusters.firstDayOfMonth", "TemporalAdjusters.lastDayOfMonth", "TemporalAdjusters.firstDayOfNextMonth",
		"TemporalAdjusters.firstDayOfYear", "TemporalAdjusters.lastDayOfYear", "TemporalAdjusters.firstDayOfNextYear",
		"TemporalAdjusters.next", "TemporalAdjusters.nextOrSame", "TemporalAdjusters.previous", "TemporalAdjusters.previousOrSame",
		"TemporalAdjusters.firstInMonth", "TemporalAdjusters.lastInMonth", "TemporalAdjusters.dayOfWeekInMonth":
		res, err := evalTemporalAdjustersStaticPainless(fnName, args, sourceMap, params, depth+1)
		return res, true, err
	case "Comparator.naturalOrder", "Comparator.reverseOrder", "Collections.reverseOrder",
		"Comparator.nullsFirst", "Comparator.nullsLast",
		"Comparator.comparing", "Comparator.comparingInt", "Comparator.comparingLong", "Comparator.comparingDouble":
		res, err := evalComparatorStaticPainless(fnName, args, sourceMap, params, depth+1)
		return res, true, err
	case "Character.charCount", "Character.toChars", "Character.toString", "Character.valueOf",
		"Character.isValidCodePoint", "Character.isBmpCodePoint", "Character.isSupplementaryCodePoint",
		"Character.isHighSurrogate", "Character.isLowSurrogate", "Character.isSurrogate", "Character.isSurrogatePair",
		"Character.toCodePoint", "Character.codePointAt", "Character.codePointBefore", "Character.codePointCount",
		"Character.getNumericValue", "Character.getType", "Character.compare",
		"Character.isDigit", "Character.isLetter", "Character.isLetterOrDigit", "Character.isAlphabetic",
		"Character.isWhitespace", "Character.isSpaceChar", "Character.isUpperCase", "Character.isLowerCase",
		"Character.isTitleCase", "Character.toUpperCase", "Character.toLowerCase", "Character.toTitleCase",
		"Character.isIdeographic", "Character.isJavaIdentifierStart", "Character.isJavaIdentifierPart",
		"Character.isISOControl", "Character.isDefined", "Character.digit", "Character.forDigit", "Character.reverseBytes",
		"Character.highSurrogate", "Character.lowSurrogate", "Character.isMirrored", "Character.hashCode", "Character.getName":
		res, err := evalCharacterStaticPainless(fnName, args, sourceMap, params, depth+1)
		return res, true, err
	case "UUID.randomUUID":
		var b [16]byte
		_, _ = rand.Read(b[:])
		b[6] = (b[6] & 0x0f) | 0x40
		b[8] = (b[8] & 0x3f) | 0x80
		return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), true, nil
	case "UUID.nameUUIDFromBytes":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			sum := md5.Sum(toBytesPainless(v)) // #nosec G401 -- Java UUID.nameUUIDFromBytes specifies MD5 (UUID v3)
			sum[6] = (sum[6] & 0x0f) | 0x30
			sum[8] = (sum[8] & 0x3f) | 0x80
			return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]), true, nil
		}
		return "", true, nil
	case "UUID.fromString":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			s := strings.TrimSpace(FormatValueSafe(v))
			formatted, ok := parseAndFormatUUIDPainless(s)
			if !ok {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("Invalid UUID string: %s", s),
				}
			}
			return formatted, true, nil
		}
		return "", true, &painlessExceptionError{exType: "IllegalArgumentException", message: "Invalid UUID string"}
	case "Pattern.compile":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return nil, true, err
			}
			if isEmptyOptionalOrNilPainless(v) {
				return nil, true, &painlessExceptionError{
					exType:  "NullPointerException",
					message: "Cannot invoke String.length() because regex is null",
				}
			}
			if pp, isPP := v.(*painlessPattern); isPP && pp != nil && len(args) == 1 {
				return pp, true, nil
			}
			patStr := FormatValueSafe(v)
			flags := 0
			if len(args) >= 2 {
				fVal, fErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
				if fErr != nil {
					return nil, true, fErr
				}
				if ff, ok := toFloat64(fVal); ok {
					flags = int(ff)
				}
			}
			pp, compErr := compileJavaPatternWithFlagsRound58(patStr, flags, "")
			return pp, true, compErr
		}
		return nil, true, nil
	case "Pattern.matches":
		if len(args) >= 2 {
			patVal, patErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if patErr != nil {
				return false, true, patErr
			}
			inVal, inErr := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
			if inErr != nil {
				return false, true, inErr
			}
			matched, mErr := evalRegexMatchPainlessErr(inVal, patVal, isRawRegexLiteralPainless(strings.TrimSpace(args[0])), true)
			return matched, true, mErr
		}
		return false, true, nil
	case "Pattern.quote":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			s := FormatValueSafe(v)
			estLen := int64(len(s))
			for i := 0; i < len(s); i++ {
				if strings.IndexByte(`\.+*?()|[]{}^$`, s[i]) >= 0 {
					estLen++
				}
			}
			if estLen > int64(MaxPainlessStringBytes) {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("Pattern.quote output exceeds max length (%d bytes)", MaxPainlessStringBytes),
				}
			}
			if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(estLen), "Pattern.quote"); err != nil {
				return "", true, err
			}
			return regexp.QuoteMeta(s), true, nil
		}
		return "", true, nil
	case "Matcher.quoteReplacement":
		if len(args) >= 1 {
			v, err := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
			if err != nil {
				return "", true, err
			}
			s := FormatValueSafe(v)
			estLen := int64(len(s))
			for i := 0; i < len(s); i++ {
				if s[i] == '\\' || s[i] == '$' {
					estLen++
				}
			}
			if estLen > int64(MaxPainlessStringBytes) {
				return "", true, &painlessExceptionError{
					exType:  "IllegalArgumentException",
					message: fmt.Sprintf("Matcher.quoteReplacement output exceeds max length (%d bytes)", MaxPainlessStringBytes),
				}
			}
			if err := chargeBoundedStringAllocationR84(getOrInitEvalBudget(params), int(estLen), "Matcher.quoteReplacement"); err != nil {
				return "", true, err
			}
			s = strings.ReplaceAll(s, `\`, `\\`)
			s = strings.ReplaceAll(s, `$`, `\$`)
			return s, true, nil
		}
		return "", true, nil
	}
	budget := getOrInitEvalBudget(params)
	if params != nil {
		if thisObj, isUO := params["this"].(*painlessUserObject); isUO && thisObj != nil && thisObj.class != nil && thisObj.class.methods[fnName] != nil {
			res, err := evalUserObjectMethodPainless(thisObj, fnName, argStr, sourceMap, params, depth+1)
			return res, true, err
		}
	}
	if res, handled, err := evalUserFuncCallRound59(fnName, argStr, args, sourceMap, params, budget, depth); handled {
		return res, true, err
	}
	return nil, false, nil
}

func evalTemporalAdjustersStaticPainless(fnName string, args []string, sourceMap, params map[string]any, depth int) (any, error) {
	fnName = strings.TrimPrefix(fnName, "TemporalAdjusters.")
	switch fnName {
	case "firstDayOfMonth", "lastDayOfMonth", "firstDayOfNextMonth", "firstDayOfYear", "lastDayOfYear", "firstDayOfNextYear":
		return &painlessTemporalAdjuster{kind: fnName}, nil
	case "next", "nextOrSame", "previous", "previousOrSame", "firstInMonth", "lastInMonth":
		if len(args) < 1 {
			return nil, nil
		}
		v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err0 != nil {
			return nil, err0
		}
		dow, okD := parseDayOfWeekNumberPainless(v0)
		if !okD {
			return nil, nil
		}
		return &painlessTemporalAdjuster{kind: fnName, dow: dow}, nil
	case "dayOfWeekInMonth":
		if len(args) < 2 {
			return nil, nil
		}
		v0, err0 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[0]), params, depth+1)
		if err0 != nil {
			return nil, err0
		}
		v1, err1 := evalRHSExprDepth(sourceMap, strings.TrimSpace(args[1]), params, depth+1)
		if err1 != nil {
			return nil, err1
		}
		ordF, okO := toFloat64(v0)
		dow, okD := parseDayOfWeekNumberPainless(v1)
		if !okO || !okD {
			return nil, nil
		}
		return &painlessTemporalAdjuster{kind: fnName, ordinal: int(ordF), dow: dow}, nil
	}
	return nil, nil
}

func evalComparatorStaticPainless(fnName string, args []string, sourceMap, params map[string]any, depth int) (any, error) {
	fnName = strings.TrimPrefix(strings.TrimPrefix(fnName, "Comparator."), "Collections.")
	switch fnName {
	case "naturalOrder":
		return &painlessComparator{kind: "natural"}, nil
	case "reverseOrder":
		if len(args) >= 1 {
			arg0Raw := strings.TrimSpace(args[0])
			if arg0Raw != "" && arg0Raw != "null" {
				var subC *painlessComparator
				if v0, err0 := evalRHSExprDepth(sourceMap, arg0Raw, params, depth+1); err0 == nil {
					if pc, okSub := v0.(*painlessComparator); okSub {
						subC = pc
					}
				}
				if subC == nil {
					subC = &painlessComparator{kind: "lambda", lambdaExpr: arg0Raw}
				}
				return subC.cloneReversed(), nil
			}
		}
		return &painlessComparator{kind: "reverse"}, nil
	case "nullsFirst", "nullsLast":
		var inner *painlessComparator
		if len(args) >= 1 && strings.TrimSpace(args[0]) != "" {
			arg0Raw := strings.TrimSpace(args[0])
			if v0, err0 := evalRHSExprDepth(sourceMap, arg0Raw, params, depth+1); err0 == nil {
				if subC, okSub := v0.(*painlessComparator); okSub {
					inner = subC
				}
			}
			if inner == nil && arg0Raw != "null" {
				inner = &painlessComparator{kind: "lambda", lambdaExpr: arg0Raw}
			}
		}
		return &painlessComparator{kind: fnName, inner: inner}, nil
	case "comparing", "comparingInt", "comparingLong", "comparingDouble":
		if len(args) < 1 {
			return &painlessComparator{kind: "natural"}, nil
		}
		keyExpr := strings.TrimSpace(args[0])
		var keyCmp *painlessComparator
		if len(args) >= 2 {
			arg1Raw := strings.TrimSpace(args[1])
			if v1, err1 := evalRHSExprDepth(sourceMap, arg1Raw, params, depth+1); err1 == nil {
				if subC, okSub := v1.(*painlessComparator); okSub {
					keyCmp = subC
				}
			}
			if keyCmp == nil && arg1Raw != "null" {
				keyCmp = &painlessComparator{kind: "lambda", lambdaExpr: arg1Raw}
			}
		}
		return &painlessComparator{
			kind:    "comparing",
			keyExpr: keyExpr,
			keyCmp:  keyCmp,
		}, nil
	}
	return nil, nil
}

func evalComparatorKeyExtractPainless(keyExpr string, item any, sourceMap, params map[string]any, depth int) (any, error) {
	keyFn := normalizeMethodReferenceToLambdaPainless(strings.TrimSpace(keyExpr), 1)
	if arrowIdx := findNextUnquotedSubstr(keyFn, "->", 0); arrowIdx > 0 {
		pNames := parsePainlessLambdaHeader(keyFn[:arrowIdx])
		if err := checkLambdaParamNamesR89(pNames); err != nil {
			return nil, err
		}
		if len(pNames) > 0 {
			pName := pNames[0]
			body := strings.TrimSpace(keyFn[arrowIdx+2:])
			prev, hadPrev := params[pName]
			params[pName] = item
			kv, err := evalPainlessLambdaBody(body, sourceMap, params, depth+1)
			if hadPrev {
				params[pName] = prev
			} else {
				delete(params, pName)
			}
			return kv, err
		}
	}
	return item, nil
}

func evalComparatorObjectPairPainless(pc *painlessComparator, a, b any, sourceMap, params map[string]any, depth int) (int, error) {
	if pc == nil {
		return comparePainlessValues(a, b), nil
	}
	var c int
	switch pc.kind {
	case "natural":
		if a == nil || b == nil {
			return 0, fmt.Errorf("NullPointerException: Cannot compare null with naturalOrder")
		}
		c = comparePainlessValues(a, b)
	case "reverse":
		if a == nil || b == nil {
			return 0, fmt.Errorf("NullPointerException: Cannot compare null with reverseOrder")
		}
		c = -comparePainlessValues(a, b)
	case "caseInsensitive":
		if a == nil || b == nil {
			return 0, fmt.Errorf("NullPointerException: Cannot compare null with CASE_INSENSITIVE_ORDER")
		}
		sa := strings.ToLower(FormatValueSafe(a))
		sb := strings.ToLower(FormatValueSafe(b))
		if sa < sb {
			c = -1
		} else if sa > sb {
			c = 1
		}
	case "nullsFirst":
		if a == nil && b == nil {
			c = 0
		} else if a == nil {
			c = -1
		} else if b == nil {
			c = 1
		} else if pc.inner != nil {
			var err error
			c, err = evalComparatorObjectPairPainless(pc.inner, a, b, sourceMap, params, depth+1)
			if err != nil {
				return 0, err
			}
		}
	case "nullsLast":
		if a == nil && b == nil {
			c = 0
		} else if a == nil {
			c = 1
		} else if b == nil {
			c = -1
		} else if pc.inner != nil {
			var err error
			c, err = evalComparatorObjectPairPainless(pc.inner, a, b, sourceMap, params, depth+1)
			if err != nil {
				return 0, err
			}
		}
	case "comparing":
		ka, errA := evalComparatorKeyExtractPainless(pc.keyExpr, a, sourceMap, params, depth+1)
		if errA != nil {
			return 0, errA
		}
		kb, errB := evalComparatorKeyExtractPainless(pc.keyExpr, b, sourceMap, params, depth+1)
		if errB != nil {
			return 0, errB
		}
		if pc.keyCmp != nil {
			var errK error
			c, errK = evalComparatorObjectPairPainless(pc.keyCmp, ka, kb, sourceMap, params, depth+1)
			if errK != nil {
				return 0, errK
			}
		} else {
			c = comparePainlessValues(ka, kb)
		}
	case "wrap":
		if pc.inner != nil {
			var err error
			c, err = evalComparatorObjectPairPainless(pc.inner, a, b, sourceMap, params, depth+1)
			if err != nil {
				return 0, err
			}
		} else {
			c = comparePainlessValues(a, b)
		}
	case "lambda":
		var errL error
		c, errL = evalPainlessComparatorPair(pc.lambdaExpr, a, b, sourceMap, params, depth+1)
		if errL != nil {
			return 0, errL
		}
	default:
		c = comparePainlessValues(a, b)
	}
	if pc.reversed {
		c = -c
	}
	if c != 0 {
		return c, nil
	}
	for _, nextCmp := range pc.thenList {
		nc, errN := evalComparatorObjectPairPainless(nextCmp, a, b, sourceMap, params, depth+1)
		if errN != nil {
			return 0, errN
		}
		if nc != 0 {
			return nc, nil
		}
	}
	return 0, nil
}

func evalCharacterStaticPainless(fnName string, args []string, sourceMap, params map[string]any, depth int) (any, error) {
	fnName = strings.TrimPrefix(fnName, "Character.")
	evalArg := func(idx int) (any, error) {
		if idx < 0 || idx >= len(args) {
			return nil, nil
		}
		return evalRHSExprDepth(sourceMap, strings.TrimSpace(args[idx]), params, depth+1)
	}
	toCodePoint := func(v any) (int32, bool) {
		if s, ok := v.(string); ok {
			if u, okS := parseSurrogateCharStringRound59(s); okS {
				return int32(u), true
			}
			rs := []rune(s)
			if len(rs) == 1 {
				return rs[0], true
			}
			// UTF-16 code unit if surrogate
			u16 := utf16.Encode(rs)
			if len(u16) == 1 {
				return int32(u16[0]), true
			}
		}
		if f, ok := toFloat64(v); ok {
			return int32(f), true // #nosec G115 -- code point fits int32
		}
		return 0, false
	}
	a0, err0 := evalArg(0)
	if err0 != nil {
		return nil, err0
	}
	switch fnName {
	case "charCount":
		cp, ok := toCodePoint(a0)
		if !ok {
			return nil, nil
		}
		if cp >= 0x10000 {
			return int64(2), nil
		}
		return int64(1), nil
	case "toChars":
		cp, ok := toCodePoint(a0)
		if !ok {
			return nil, nil
		}
		if cp < 0 || cp > 0x10FFFF {
			return nil, fmt.Errorf("IllegalArgumentException: Not a valid Unicode code point: 0x%X", cp)
		}
		if cp < 0x10000 {
			return []any{string(rune(cp))}, nil
		}
		r1, r2 := utf16.EncodeRune(rune(cp))
		return []any{fmt.Sprintf("\\u%04x", uint16(r1)), fmt.Sprintf("\\u%04x", uint16(r2))}, nil // #nosec G115 -- surrogate fits uint16
	case "toString", "valueOf":
		cp, ok := toCodePoint(a0)
		if !ok {
			return FormatValueSafe(a0), nil
		}
		if cp < 0 || cp > 0x10FFFF {
			return nil, fmt.Errorf("IllegalArgumentException: Not a valid Unicode code point: 0x%X", cp)
		}
		return string(rune(cp)), nil
	case "isValidCodePoint":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0 && cp <= 0x10FFFF, nil
	case "isBmpCodePoint":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0 && cp <= 0xFFFF, nil
	case "isSupplementaryCodePoint":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0x10000 && cp <= 0x10FFFF, nil
	case "isHighSurrogate":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0xD800 && cp <= 0xDBFF, nil
	case "isLowSurrogate":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0xDC00 && cp <= 0xDFFF, nil
	case "isSurrogate":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		return cp >= 0xD800 && cp <= 0xDFFF, nil
	case "isSurrogatePair":
		if len(args) < 2 {
			return false, nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		hi, okH := toCodePoint(a0)
		lo, okL := toCodePoint(a1)
		if !okH || !okL {
			return false, nil
		}
		return hi >= 0xD800 && hi <= 0xDBFF && lo >= 0xDC00 && lo <= 0xDFFF, nil
	case "toCodePoint":
		if len(args) < 2 {
			return int64(0), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		hi, okH := toCodePoint(a0)
		lo, okL := toCodePoint(a1)
		if !okH || !okL {
			return int64(0), nil
		}
		return int64(utf16.DecodeRune(rune(hi), rune(lo))), nil
	case "codePointAt":
		if len(args) < 2 {
			return int64(0), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		idxF, _ := toFloat64(a1)
		idx := int(idxF)
		u16 := utf16.Encode([]rune(FormatValueSafe(a0)))
		if idx < 0 || idx >= len(u16) {
			return nil, fmt.Errorf("StringIndexOutOfBoundsException: index %d, length %d", idx, len(u16))
		}
		c1 := u16[idx]
		if c1 >= 0xD800 && c1 <= 0xDBFF && idx+1 < len(u16) {
			c2 := u16[idx+1]
			if c2 >= 0xDC00 && c2 <= 0xDFFF {
				return int64(utf16.DecodeRune(rune(c1), rune(c2))), nil
			}
		}
		return int64(c1), nil
	case "codePointBefore":
		if len(args) < 2 {
			return int64(0), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		idxF, _ := toFloat64(a1)
		idx := int(idxF)
		u16 := utf16.Encode([]rune(FormatValueSafe(a0)))
		if idx <= 0 || idx > len(u16) {
			return nil, fmt.Errorf("StringIndexOutOfBoundsException: index %d, length %d", idx, len(u16))
		}
		c2 := u16[idx-1]
		if c2 >= 0xDC00 && c2 <= 0xDFFF && idx-2 >= 0 {
			c1 := u16[idx-2]
			if c1 >= 0xD800 && c1 <= 0xDBFF {
				return int64(utf16.DecodeRune(rune(c1), rune(c2))), nil
			}
		}
		return int64(c2), nil
	case "codePointCount":
		if len(args) < 3 {
			return int64(0), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		a2, err2 := evalArg(2)
		if err2 != nil {
			return nil, err2
		}
		bF, _ := toFloat64(a1)
		eF, _ := toFloat64(a2)
		beginIdx, endIdx := int(bF), int(eF)
		u16 := utf16.Encode([]rune(FormatValueSafe(a0)))
		if beginIdx < 0 || endIdx > len(u16) || beginIdx > endIdx {
			return nil, fmt.Errorf("IndexOutOfBoundsException: beginIndex %d, endIndex %d, length %d", beginIdx, endIdx, len(u16))
		}
		n := endIdx - beginIdx
		for i := beginIdx; i < endIdx; {
			if u16[i] >= 0xD800 && u16[i] <= 0xDBFF {
				i++
				if i < endIdx && u16[i] >= 0xDC00 && u16[i] <= 0xDFFF {
					n--
					i++
				}
			} else {
				i++
			}
		}
		return int64(n), nil
	case "getNumericValue":
		cp, ok := toCodePoint(a0)
		if !ok {
			return int64(-1), nil
		}
		r := rune(cp)
		if r >= '0' && r <= '9' {
			return int64(r - '0'), nil
		}
		if r >= 'a' && r <= 'z' {
			return int64(r - 'a' + 10), nil
		}
		if r >= 'A' && r <= 'Z' {
			return int64(r - 'A' + 10), nil
		}
		if r >= 0xFF10 && r <= 0xFF19 {
			return int64(r - 0xFF10), nil
		}
		if r >= 0xFF21 && r <= 0xFF3A {
			return int64(r - 0xFF21 + 10), nil
		}
		if r >= 0xFF41 && r <= 0xFF5A {
			return int64(r - 0xFF41 + 10), nil
		}
		if r >= 0x0660 && r <= 0x0669 {
			return int64(r - 0x0660), nil
		}
		if unicode.IsNumber(r) {
			return int64(-2), nil
		}
		return int64(-1), nil
	case "getType":
		cp, ok := toCodePoint(a0)
		if !ok {
			return int64(0), nil
		}
		r := rune(cp)
		switch {
		case unicode.Is(unicode.Lu, r):
			return int64(1), nil // UPPERCASE_LETTER
		case unicode.Is(unicode.Ll, r):
			return int64(2), nil // LOWERCASE_LETTER
		case unicode.Is(unicode.Lt, r):
			return int64(3), nil // TITLECASE_LETTER
		case unicode.Is(unicode.Lm, r):
			return int64(4), nil // MODIFIER_LETTER
		case unicode.Is(unicode.Lo, r):
			return int64(5), nil // OTHER_LETTER
		case unicode.Is(unicode.Mn, r):
			return int64(6), nil // NON_SPACING_MARK
		case unicode.Is(unicode.Me, r):
			return int64(7), nil // ENCLOSING_MARK
		case unicode.Is(unicode.Mc, r):
			return int64(8), nil // COMBINING_SPACING_MARK
		case unicode.Is(unicode.Nd, r):
			return int64(9), nil // DECIMAL_DIGIT_NUMBER
		case unicode.Is(unicode.Nl, r):
			return int64(10), nil // LETTER_NUMBER
		case unicode.Is(unicode.No, r):
			return int64(11), nil // OTHER_NUMBER
		case unicode.Is(unicode.Zs, r):
			return int64(12), nil // SPACE_SEPARATOR
		case unicode.Is(unicode.Zl, r):
			return int64(13), nil // LINE_SEPARATOR
		case unicode.Is(unicode.Zp, r):
			return int64(14), nil // PARAGRAPH_SEPARATOR
		case unicode.Is(unicode.Cc, r):
			return int64(15), nil // CONTROL
		case unicode.Is(unicode.Cf, r):
			return int64(16), nil // FORMAT
		case unicode.Is(unicode.Co, r):
			return int64(18), nil // PRIVATE_USE
		case unicode.Is(unicode.Cs, r):
			return int64(19), nil // SURROGATE
		case unicode.Is(unicode.Pd, r):
			return int64(20), nil // DASH_PUNCTUATION
		case unicode.Is(unicode.Ps, r):
			return int64(21), nil // START_PUNCTUATION
		case unicode.Is(unicode.Pe, r):
			return int64(22), nil // END_PUNCTUATION
		case unicode.Is(unicode.Pc, r):
			return int64(23), nil // CONNECTOR_PUNCTUATION
		case unicode.Is(unicode.Po, r):
			return int64(24), nil // OTHER_PUNCTUATION
		case unicode.Is(unicode.Sm, r):
			return int64(25), nil // MATH_SYMBOL
		case unicode.Is(unicode.Sc, r):
			return int64(26), nil // CURRENCY_SYMBOL
		case unicode.Is(unicode.Sk, r):
			return int64(27), nil // MODIFIER_SYMBOL
		case unicode.Is(unicode.So, r):
			return int64(28), nil // OTHER_SYMBOL
		case unicode.Is(unicode.Pi, r):
			return int64(29), nil // INITIAL_QUOTE_PUNCTUATION
		case unicode.Is(unicode.Pf, r):
			return int64(30), nil // FINAL_QUOTE_PUNCTUATION
		default:
			return int64(0), nil // UNASSIGNED
		}
	case "compare":
		if len(args) < 2 {
			return int64(0), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		c1, _ := toCodePoint(a0)
		c2, _ := toCodePoint(a1)
		return int64(c1 - c2), nil
	case "isDigit":
		cp, ok := toCodePoint(a0)
		return ok && unicode.IsDigit(rune(cp)), nil
	case "isLetter":
		cp, ok := toCodePoint(a0)
		return ok && unicode.IsLetter(rune(cp)), nil
	case "isLetterOrDigit":
		cp, ok := toCodePoint(a0)
		return ok && (unicode.IsLetter(rune(cp)) || unicode.IsDigit(rune(cp))), nil
	case "isAlphabetic":
		cp, ok := toCodePoint(a0)
		return ok && (unicode.IsLetter(rune(cp)) || unicode.Is(unicode.Nl, rune(cp)) || unicode.Is(unicode.Other_Alphabetic, rune(cp))), nil
	case "isWhitespace":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		r := rune(cp)
		if r == 0x00A0 || r == 0x2007 || r == 0x202F {
			return false, nil
		}
		return unicode.IsSpace(r) || r == 0x001C || r == 0x001D || r == 0x001E || r == 0x001F, nil
	case "isSpaceChar":
		cp, ok := toCodePoint(a0)
		return ok && (unicode.Is(unicode.Zs, rune(cp)) || unicode.Is(unicode.Zl, rune(cp)) || unicode.Is(unicode.Zp, rune(cp))), nil
	case "isUpperCase":
		cp, ok := toCodePoint(a0)
		return ok && unicode.IsUpper(rune(cp)), nil
	case "isLowerCase":
		cp, ok := toCodePoint(a0)
		return ok && unicode.IsLower(rune(cp)), nil
	case "isTitleCase":
		cp, ok := toCodePoint(a0)
		return ok && unicode.IsTitle(rune(cp)), nil
	case "toUpperCase":
		cp, ok := toCodePoint(a0)
		if !ok {
			return a0, nil
		}
		if _, isStr := a0.(string); isStr {
			return string(unicode.ToUpper(rune(cp))), nil
		}
		return int64(unicode.ToUpper(rune(cp))), nil
	case "toLowerCase":
		cp, ok := toCodePoint(a0)
		if !ok {
			return a0, nil
		}
		if _, isStr := a0.(string); isStr {
			return string(unicode.ToLower(rune(cp))), nil
		}
		return int64(unicode.ToLower(rune(cp))), nil
	case "toTitleCase":
		cp, ok := toCodePoint(a0)
		if !ok {
			return a0, nil
		}
		if _, isStr := a0.(string); isStr {
			return string(unicode.ToTitle(rune(cp))), nil
		}
		return int64(unicode.ToTitle(rune(cp))), nil
	case "isIdeographic":
		cp, ok := toCodePoint(a0)
		return ok && unicode.Is(unicode.Ideographic, rune(cp)), nil
	case "isJavaIdentifierStart":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		r := rune(cp)
		return unicode.IsLetter(r) || unicode.Is(unicode.Nl, r) || unicode.Is(unicode.Sc, r) || unicode.Is(unicode.Pc, r), nil
	case "isJavaIdentifierPart":
		cp, ok := toCodePoint(a0)
		if !ok {
			return false, nil
		}
		r := rune(cp)
		return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Nl, r) ||
			unicode.Is(unicode.Sc, r) || unicode.Is(unicode.Pc, r) || unicode.Is(unicode.Mc, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) ||
			(r >= 0x0000 && r <= 0x0008) || (r >= 0x000E && r <= 0x001B) || (r >= 0x007F && r <= 0x009F), nil
	case "isISOControl":
		cp, ok := toCodePoint(a0)
		return ok && ((cp >= 0x0000 && cp <= 0x001F) || (cp >= 0x007F && cp <= 0x009F)), nil
	case "isDefined":
		cp, ok := toCodePoint(a0)
		return ok && cp >= 0 && cp <= 0x10FFFF && !unicode.Is(unicode.Co, rune(cp)), nil
	case "digit":
		if len(args) < 2 {
			return int64(-1), nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		cp, ok := toCodePoint(a0)
		rf, okR := toFloat64(a1)
		if !ok || !okR {
			return int64(-1), nil
		}
		radix := int32(rf) // #nosec G115 -- radix fits int32
		if radix < 2 || radix > 36 {
			return int64(-1), nil
		}
		var d int32 = -1
		switch {
		case cp >= '0' && cp <= '9':
			d = cp - '0'
		case cp >= 'a' && cp <= 'z':
			d = cp - 'a' + 10
		case cp >= 'A' && cp <= 'Z':
			d = cp - 'A' + 10
		}
		if d >= 0 && d < radix {
			return int64(d), nil
		}
		return int64(-1), nil
	case "forDigit":
		if len(args) < 2 {
			return "\x00", nil
		}
		a1, err1 := evalArg(1)
		if err1 != nil {
			return nil, err1
		}
		df, okD := toFloat64(a0)
		rf, okR := toFloat64(a1)
		if !okD || !okR {
			return "\x00", nil
		}
		d, radix := int(df), int(rf)
		if d < 0 || d >= radix || radix < 2 || radix > 36 {
			return "\x00", nil
		}
		if d < 10 {
			return string(rune('0' + d)), nil // #nosec G115 -- d bounded to [0, 9]
		}
		return string(rune('a' + d - 10)), nil // #nosec G115 -- d bounded to [10, 35]
	case "reverseBytes":
		cp, ok := toCodePoint(a0)
		if !ok {
			return int64(0), nil
		}
		u := uint16(cp) // #nosec G115 -- char is 16-bit
		rev := (u >> 8) | (u << 8)
		return int64(rev), nil
	}
	if res, handled, err := evalCharacterExtraStaticRound59(fnName, a0, toCodePoint); handled {
		return res, err
	}
	return nil, nil
}

var errBoundedJSONExceededR89 = errors.New("bounded json output limit exceeded")

type boundedJSONWriterR89 struct {
	buf   bytes.Buffer
	limit int
}

func (w *boundedJSONWriterR89) Write(p []byte) (int, error) {
	if len(p) > w.limit-w.buf.Len() {
		return 0, errBoundedJSONExceededR89
	}
	return w.buf.Write(p)
}
