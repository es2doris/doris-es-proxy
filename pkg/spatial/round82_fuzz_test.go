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

func FuzzRound82_BBoxAndPolygonToCells(f *testing.F) {
	f.Add(37.7, -122.5, 37.8, -122.4, 7, 6)
	f.Add(-90.0, -180.0, 90.0, 180.0, 12, 5)
	f.Add(0.0, 179.0, 10.0, -179.0, 8, 12)
	f.Add(85.0, -179.5, -85.0, 179.5, 1, 1)
	f.Add(math.NaN(), 0.0, 1.0, 1.0, 3, 20)
	f.Fuzz(func(t *testing.T, lat1, lon1, lat2, lon2 float64, res, ghPrec int) {
		if math.IsNaN(lat1) || math.IsNaN(lon1) || math.IsNaN(lat2) || math.IsNaN(lon2) ||
			math.IsInf(lat1, 0) || math.IsInf(lon1, 0) || math.IsInf(lat2, 0) || math.IsInf(lon2, 0) {
			return
		}
		if res < 0 {
			res = 0
		}
		if res > 15 {
			res = 15
		}
		checkCells := func(label string, cells []uint64, err error) {
			if err != nil {
				return
			}
			if len(cells) > maxGridCellsLimit {
				t.Fatalf("%s returned %d cells > maxGridCellsLimit %d (res=%d)", label, len(cells), maxGridCellsLimit, res)
			}
			for _, c := range cells {
				if !IsValidCell(c) || Resolution(c) != res {
					t.Fatalf("%s returned invalid cell %#x (valid=%v gotRes=%d wantRes=%d)", label, c, IsValidCell(c), Resolution(c), res)
				}
			}
		}
		cells, err := BBoxToCells(lat1, lon1, lat2, lon2, res)
		checkCells("BBoxToCells", cells, err)
		ring := [][2]float64{{lon1, lat1}, {lon2, lat1}, {lon2, lat2}, {lon1, lat2}, {lon1, lat1}}
		pCells, pErr := PolygonToCells(ring, nil, res)
		checkCells("PolygonToCells", pCells, pErr)
		iCells, iErr := PolygonIntersectingCells(ring, nil, res)
		checkCells("PolygonIntersectingCells", iCells, iErr)
		gh := EncodeGeohash(lat1, lon1, ghPrec)
		if gh != "" {
			latMin, latMax, lonMin, lonMax, ok := DecodeGeohashBBox(gh)
			if !ok {
				t.Fatalf("DecodeGeohashBBox(%q) failed for lat=%v lon=%v prec=%d", gh, lat1, lon1, ghPrec)
			}
			if math.IsNaN(latMin) || math.IsNaN(latMax) || math.IsNaN(lonMin) || math.IsNaN(lonMax) ||
				math.IsInf(latMin, 0) || math.IsInf(latMax, 0) || math.IsInf(lonMin, 0) || math.IsInf(lonMax, 0) {
				t.Fatalf("DecodeGeohashBBox(%q) returned non-finite bounds: [%v,%v] [%v,%v]", gh, latMin, latMax, lonMin, lonMax)
			}
			if latMin > latMax || lonMin > lonMax {
				t.Fatalf("DecodeGeohashBBox(%q) returned unordered bounds: lat=[%v,%v] lon=[%v,%v]", gh, latMin, latMax, lonMin, lonMax)
			}
			if lat1 >= -90.0 && lat1 <= 90.0 && lon1 >= -180.0 && lon1 <= 180.0 {
				const eps = 1e-9
				if lat1 < latMin-eps || lat1 > latMax+eps || lon1 < lonMin-eps || lon1 > lonMax+eps {
					t.Fatalf("DecodeGeohashBBox(%q) bounds lat=[%v,%v] lon=[%v,%v] do not contain (%v,%v)", gh, latMin, latMax, lonMin, lonMax, lat1, lon1)
				}
			}
		}
	})
}
