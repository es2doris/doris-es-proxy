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
			clat, clon := CellToLatLon(cell)
			if math.IsNaN(clat) || math.IsInf(clat, 0) || clat < -90.0001 || clat > 90.0001 ||
				math.IsNaN(clon) || math.IsInf(clon, 0) || clon < -180.0001 || clon > 180.0001 {
				t.Fatalf("CellToLatLon out of bounds for cell=%x: (%v, %v)", cell, clat, clon)
			}
			boundary := CellToBoundary(cell)
			if len(boundary) < 5 {
				t.Fatalf("CellToBoundary too short for cell=%x: len=%d", cell, len(boundary))
			}
			disk := GridDisk(cell, 1)
			foundSelf := false
			for _, d := range disk {
				if !IsValidCell(d) {
					t.Fatalf("GridDisk returned invalid cell %x from %x", d, cell)
				}
				if d == cell {
					foundSelf = true
				}
			}
			if !foundSelf {
				t.Fatalf("GridDisk(%x, 1) did not contain origin cell: %v", cell, disk)
			}
			parent, perr := CellToParent(cell, 0)
			if perr != nil {
				t.Fatalf("CellToParent(%x, 0) unexpected err: %v", cell, perr)
			}
			if !IsValidCell(parent) {
				t.Fatalf("CellToParent(%x, 0) returned invalid parent %x", cell, parent)
			}
			if r == 0 && parent != cell {
				t.Fatalf("CellToParent(%x, 0) for res=0 = %x, want self", cell, parent)
			}
			if r < 3 {
				children, cerr := CellToChildren(cell, r+1)
				if cerr != nil {
					t.Fatalf("CellToChildren(%x, %d) unexpected err: %v", cell, r+1, cerr)
				}
				if len(children) == 0 {
					t.Fatalf("CellToChildren(%x, %d) returned empty slice", cell, r+1)
				}
				for _, ch := range children {
					if !IsValidCell(ch) {
						t.Fatalf("CellToChildren returned invalid child %x for parent %x", ch, cell)
					}
					cp, cperr := CellToParent(ch, r)
					if cperr != nil || cp != cell {
						t.Fatalf("child %x parent=%x (err=%v), want %x", ch, cp, cperr, cell)
					}
				}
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
