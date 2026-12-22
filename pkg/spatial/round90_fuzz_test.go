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

func FuzzRound90_H3HierarchyCompactionAndRoundTripInvariants(f *testing.F) {
	f.Add(52.374081, 4.912350, 5, 1)
	f.Add(37.7749, -122.4194, 7, 2)
	f.Add(-89.9, 179.9, 0, 1)
	f.Add(0.0, 0.0, 14, 0)
	f.Add(math.NaN(), 0.0, 5, 1)

	f.Fuzz(func(t *testing.T, lat, lon float64, res, k int) {
		if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
			if _, err := LatLonToCell(lat, lon, res); err == nil {
				t.Fatalf("LatLonToCell accepted non-finite coords (%v, %v)", lat, lon)
			}
			return
		}
		if res < 0 {
			res = 0
		}
		if res > MaxRes {
			res = MaxRes
		}
		if k < -1 {
			k = -1
		}
		if k > 3 {
			k = 3
		}

		h, err := LatLonToCell(lat, lon, res)
		if err != nil {
			t.Fatalf("LatLonToCell(%v, %v, %d) failed: %v", lat, lon, res, err)
		}
		if !IsValidCell(h) || Resolution(h) != res {
			t.Fatalf("LatLonToCell returned invalid cell %#x (valid=%v gotRes=%d wantRes=%d)", h, IsValidCell(h), Resolution(h), res)
		}

		s := CellToString(h)
		parsed, err := StringToCell(s)
		if err != nil || parsed != h {
			t.Fatalf("StringToCell(CellToString(%#x)) = (%#x, %v)", h, parsed, err)
		}

		cLat, cLon := CellToLatLon(h)
		if math.IsNaN(cLat) || math.IsNaN(cLon) || math.IsInf(cLat, 0) || math.IsInf(cLon, 0) {
			t.Fatalf("CellToLatLon(%#x) returned non-finite (%v, %v)", h, cLat, cLon)
		}
		if cLat < -90.0001 || cLat > 90.0001 || cLon < -180.0001 || cLon > 180.0001 {
			t.Fatalf("CellToLatLon(%#x) out of range: (%v, %v)", h, cLat, cLon)
		}

		boundary := CellToBoundary(h)
		minVerts := 6
		if IsPentagon(h) {
			minVerts = 5
		}
		if len(boundary) < minVerts || len(boundary) > 10 {
			t.Fatalf("CellToBoundary(%#x) got %d verts, want [%d, 10] (pentagon=%v)", h, len(boundary), minVerts, IsPentagon(h))
		}
		for i, v := range boundary {
			if math.IsNaN(v[0]) || math.IsNaN(v[1]) || math.IsInf(v[0], 0) || math.IsInf(v[1], 0) {
				t.Fatalf("CellToBoundary(%#x) vert %d non-finite: %v", h, i, v)
			}
		}

		if res > 0 {
			parent, err := CellToParent(h, res-1)
			if err != nil || !IsValidCell(parent) || Resolution(parent) != res-1 {
				t.Fatalf("CellToParent(%#x, %d) = (%#x, %v)", h, res-1, parent, err)
			}
			_ = IsResClassIII(parent)
		}

		if res < MaxRes {
			cc, err := CellToCenterChild(h, res+1)
			if err != nil || !IsValidCell(cc) || Resolution(cc) != res+1 {
				t.Fatalf("CellToCenterChild(%#x, %d) = (%#x, %v)", h, res+1, cc, err)
			}
			back, err := CellToParent(cc, res)
			if err != nil || back != h {
				t.Fatalf("CellToParent(CellToCenterChild(%#x)) = (%#x, %v), want %#x", h, back, err, h)
			}
			children, err := CellToChildren(h, res+1)
			if err != nil {
				t.Fatalf("CellToChildren(%#x, %d) failed: %v", h, res+1, err)
			}
			if len(children) > maxGridCellsLimit {
				t.Fatalf("CellToChildren(%#x, %d) exceeded limit: %d", h, res+1, len(children))
			}
			for _, ch := range children {
				if !IsValidCell(ch) || Resolution(ch) != res+1 {
					t.Fatalf("CellToChildren returned invalid child %#x", ch)
				}
				p, err := CellToParent(ch, res)
				if err != nil || p != h {
					t.Fatalf("child %#x parent = (%#x, %v), want %#x", ch, p, err, h)
				}
			}
		}

		if res <= 10 {
			nonCh, err := CellNonChildren(h)
			if err == nil && len(nonCh) > maxGridCellsLimit {
				t.Fatalf("CellNonChildren(%#x) exceeded limit: %d", h, len(nonCh))
			}
		}

		disk := GridDisk(h, k)
		if k < 0 {
			if len(disk) != 0 {
				t.Fatalf("GridDisk(%#x, %d) returned %d cells, want 0", h, k, len(disk))
			}
		} else {
			if len(disk) > maxGridCellsLimit {
				t.Fatalf("GridDisk(%#x, %d) exceeded limit: %d", h, k, len(disk))
			}
			for _, dc := range disk {
				if !IsValidCell(dc) || Resolution(dc) != res {
					t.Fatalf("GridDisk returned invalid cell %#x", dc)
				}
			}
		}
	})
}
