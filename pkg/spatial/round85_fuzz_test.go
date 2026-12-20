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

func FuzzRound85_GeogridAndH3HierarchyBounds(f *testing.F) {
	f.Add("u4pruydqqvj", "12/2048/1362", 37.7749, -122.4194, 5, 2)
	f.Add("s000000000000", "0/0/0", -89.9, 179.9, 0, 1)
	f.Add("", "99/-1/999", 0.0, 0.0, 15, 3)
	f.Fuzz(func(t *testing.T, gh, tile string, lat, lon float64, res, childDelta int) {
		if len(gh) > 32 {
			gh = gh[:32]
		}
		if len(tile) > 64 {
			tile = tile[:64]
		}
		_, _, _, _, _ = DecodeGeohashBBox(gh)
		_, _, _, _, _, _, _, _ = DecodeGeotileBounds(tile)
		if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
			return
		}
		if res < 0 {
			res = 0
		}
		if res > 15 {
			res = 15
		}
		encoded := EncodeGeohash(lat, lon, res)
		if encoded != "" {
			_, _, _, _, _ = DecodeGeohashBBox(encoded)
		}
		if cell, err := StringToCell(gh); err == nil && IsValidCell(cell) {
			_ = IsPentagon(cell)
			_ = CellToBoundary(cell)
			if r := Resolution(cell); r > 0 {
				_, _ = CellToParent(cell, r-1)
			}
			if childDelta >= 1 && childDelta <= 2 && Resolution(cell)+childDelta <= 10 {
				_, _ = CellToCenterChild(cell, Resolution(cell)+childDelta)
			}
		}
	})
}
