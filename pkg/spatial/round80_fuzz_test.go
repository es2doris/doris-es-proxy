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
	"testing"
)

func FuzzRound80GeohashGeotileAndBBoxCells(f *testing.F) {
	f.Add("u4pruydqqvj", "12/2048/1536", 37.7749, -122.4194, uint8(3))
	f.Add("ezs42", "4/8/6", -33.8688, 151.2093, uint8(2))
	f.Add("", "99/999999/999999", 89.9, 179.9, uint8(0))

	f.Fuzz(func(t *testing.T, geohash, geotile string, lat, lon float64, res uint8) {
		if len(geohash) > 64 || len(geotile) > 64 {
			return
		}
		_, _, _, _, _ = DecodeGeohashBBox(geohash)
		_, _, _, _, _, _, _, _ = DecodeGeotileBounds(geotile)

		if math.IsNaN(lat) || math.IsInf(lat, 0) || math.IsNaN(lon) || math.IsInf(lon, 0) {
			return
		}
		// Keep latitude/longitude within finite geographic range and res bounded <= 3 so BBoxToCells stays fast.
		if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
			return
		}
		r := int(res % 4)
		cell, err := LatLonToCell(lat, lon, r)
		if err == nil && IsValidCell(cell) {
			_, _ = CellToLatLon(cell)
			_ = CellToBoundary(cell)
			_ = GridDisk(cell, 1)
			_, _ = CellToParent(cell, 0)
			if r < 3 {
				_, _ = CellToChildren(cell, r+1)
			}
		}
		topLat := math.Min(90, lat+0.5)
		botLat := math.Max(-90, lat-0.5)
		leftLon := math.Max(-180, lon-0.5)
		rightLon := math.Min(180, lon+0.5)
		_, _ = BBoxToCells(topLat, leftLon, botLat, rightLon, int(res%3))
		// Round 93: also exercise degenerate point bbox and inverted bounds without panicking.
		_, _ = BBoxToCells(lat, lon, lat, lon, int(res%3))
		_, _ = BBoxToCells(botLat, rightLon, topLat, leftLon, int(res%3))
	})
}
