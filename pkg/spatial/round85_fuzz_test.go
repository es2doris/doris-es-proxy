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
		if latMin, latMax, lonMin, lonMax, ok := DecodeGeohashBBox(gh); ok {
			if latMin > latMax || lonMin > lonMax || latMin < -90.0-1e-9 || latMax > 90.0+1e-9 || lonMin < -180.0-1e-9 || lonMax > 180.0+1e-9 {
				t.Fatalf("invalid geohash bbox for %q: lat=[%v,%v] lon=[%v,%v]", gh, latMin, latMax, lonMin, lonMax)
			}
		}
		if topLat, leftLon, botLat, rightLon, zoom, x, y, ok := DecodeGeotileBounds(tile); ok {
			if zoom < 0 || zoom > 29 || topLat < botLat || rightLon < leftLon || x < 0 || y < 0 {
				t.Fatalf("invalid geotile bounds for %q: zoom=%d x=%d y=%d lat=[%v,%v] lon=[%v,%v]", tile, zoom, x, y, botLat, topLat, leftLon, rightLon)
			}
		}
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
			if len(encoded) < 1 || len(encoded) > 12 {
				t.Fatalf("EncodeGeohash precision out of [1,12]: got len %d for res=%d", len(encoded), res)
			}
			latMin, latMax, lonMin, lonMax, ok := DecodeGeohashBBox(encoded)
			if !ok || latMin > latMax || lonMin > lonMax {
				t.Fatalf("DecodeGeohashBBox failed on encoded geohash %q: ok=%v lat=[%v,%v] lon=[%v,%v]", encoded, ok, latMin, latMax, lonMin, lonMax)
			}
		}
		if cell, err := StringToCell(gh); err == nil && IsValidCell(cell) {
			_ = IsPentagon(cell)
			if boundary := CellToBoundary(cell); len(boundary) < 3 {
				t.Fatalf("CellToBoundary returned %d vertices for valid cell %s", len(boundary), gh)
			}
			r := Resolution(cell)
			if r > 0 {
				parent, err := CellToParent(cell, r-1)
				if err != nil {
					t.Fatalf("CellToParent(%s, %d) failed: %v", gh, r-1, err)
				}
				if !IsValidCell(parent) || Resolution(parent) != r-1 {
					t.Fatalf("invalid parent %#x (res=%d) for cell %s (res=%d)", parent, Resolution(parent), gh, r)
				}
			}
			if childDelta >= 1 && childDelta <= 2 && r+childDelta <= 10 {
				child, err := CellToCenterChild(cell, r+childDelta)
				if err == nil {
					if !IsValidCell(child) || Resolution(child) != r+childDelta {
						t.Fatalf("invalid center child %#x (res=%d) for cell %s", child, Resolution(child), gh)
					}
					if back, pErr := CellToParent(child, r); pErr != nil || back != cell {
						t.Fatalf("CellToParent(CellToCenterChild(%s)) = %#x (err=%v), want %#x", gh, back, pErr, cell)
					}
				}
			}
		}
	})
}
