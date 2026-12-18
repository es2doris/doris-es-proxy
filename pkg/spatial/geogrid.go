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

package spatial

import (
	"math"
	"strconv"
	"strings"
)

const geohashBase32Alphabet = "0123456789bcdefghjkmnpqrstuvwxyz"

// EncodeGeohash encodes a (lat, lon) coordinate into a base-32 geohash of length precision (clamped to [1, 12]).
func EncodeGeohash(lat, lon float64, precision int) string {
	if precision < 1 {
		precision = 1
	}
	if precision > 12 {
		precision = 12
	}
	latMin, latMax := -90.0, 90.0
	lonMin, lonMax := -180.0, 180.0
	var out strings.Builder
	out.Grow(precision)
	isEven := true
	bit := 0
	chIdx := 0
	for out.Len() < precision {
		if isEven {
			mid := (lonMin + lonMax) / 2.0
			if lon >= mid {
				chIdx = (chIdx << 1) | 1
				lonMin = mid
			} else {
				chIdx <<= 1
				lonMax = mid
			}
		} else {
			mid := (latMin + latMax) / 2.0
			if lat >= mid {
				chIdx = (chIdx << 1) | 1
				latMin = mid
			} else {
				chIdx <<= 1
				latMax = mid
			}
		}
		isEven = !isEven
		bit++
		if bit == 5 {
			out.WriteByte(geohashBase32Alphabet[chIdx])
			bit = 0
			chIdx = 0
		}
	}
	return out.String()
}

// DecodeGeohashBBox decodes a base-32 geohash string into its geographic bounding box.
func DecodeGeohashBBox(hash string) (latMin, latMax, lonMin, lonMax float64, ok bool) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if hash == "" {
		return 0, 0, 0, 0, false
	}
	latMin, latMax = -90.0, 90.0
	lonMin, lonMax = -180.0, 180.0
	isEven := true
	for i := 0; i < len(hash); i++ {
		idx := strings.IndexByte(geohashBase32Alphabet, hash[i])
		if idx < 0 {
			return 0, 0, 0, 0, false
		}
		for mask := 16; mask > 0; mask >>= 1 {
			if isEven {
				mid := (lonMin + lonMax) / 2.0
				if idx&mask != 0 {
					lonMin = mid
				} else {
					lonMax = mid
				}
			} else {
				mid := (latMin + latMax) / 2.0
				if idx&mask != 0 {
					latMin = mid
				} else {
					latMax = mid
				}
			}
			isEven = !isEven
		}
	}
	return latMin, latMax, lonMin, lonMax, true
}

// DecodeGeotileBounds decodes a `zoom/x/y` geotile key into its Web-Mercator bounding box and coordinates.
func DecodeGeotileBounds(tileStr string) (topLat, leftLon, botLat, rightLon float64, zoom, x, y int, ok bool) {
	parts := strings.Split(strings.TrimSpace(tileStr), "/")
	if len(parts) != 3 {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	z, errZ := strconv.Atoi(parts[0])
	tx, errX := strconv.Atoi(parts[1])
	ty, errY := strconv.Atoi(parts[2])
	if errZ != nil || errX != nil || errY != nil || z < 0 || z > 29 {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	maxTile := int(1 << uint(z))
	if tx < 0 || ty < 0 || tx >= maxTile || ty >= maxTile {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	n := math.Pow(2.0, float64(z))
	leftLon = float64(tx)/n*360.0 - 180.0
	rightLon = float64(tx+1)/n*360.0 - 180.0
	latFromY := func(yf float64) float64 {
		return math.Atan(math.Sinh(math.Pi*(1.0-2.0*yf/n))) * 180.0 / math.Pi
	}
	topLat = latFromY(float64(ty))
	botLat = latFromY(float64(ty + 1))
	return topLat, leftLon, botLat, rightLon, z, tx, ty, true
}
