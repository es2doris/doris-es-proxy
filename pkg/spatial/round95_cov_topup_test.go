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

func TestRound95CovTopup_H3BoundaryAndLimitPaths(t *testing.T) {
	t.Parallel()

	// geoAzDistanceRads clamping at extreme angles/distances and antipodal points.
	for _, tc := range []struct {
		p  latLng
		az float64
		d  float64
	}{
		{latLng{lat: pi2 - 1e-12, lng: 0}, 0, 1e-6},
		{latLng{lat: -pi2 + 1e-12, lng: 0}, math.Pi, 1e-6},
		{latLng{lat: 0, lng: 0}, math.Pi / 2, math.Pi / 2},
		{latLng{lat: degsToRads(45), lng: 0}, degsToRads(30), math.Pi - 1e-9},
	} {
		_ = geoAzDistanceRads(tc.p, tc.az, tc.d)
	}

	// BBoxToCells at high resolution hitting chunk/step limits (fast O(1) error).
	if _, err := BBoxToCells(80, -170, -80, 170, 15); err == nil {
		t.Fatal("expected ErrCellLimitExceeded for giant res-15 bbox")
	}
	if _, err := BBoxToCells(10, 170, -10, -170, 12); err == nil {
		t.Fatal("expected ErrCellLimitExceeded for antimeridian res-12 bbox")
	}

	// PolygonIntersectingCells with hole loop exceeding step limit at res 15.
	outer := [][2]float64{{0, 0}, {0, 30}, {30, 30}, {30, 0}}
	hole := [][2]float64{{5, 5}, {5, 25}, {25, 25}, {25, 5}}
	if _, err := PolygonIntersectingCells(outer, [][][2]float64{hole}, 15); err == nil {
		t.Fatal("expected ErrCellLimitExceeded for res-15 polygon with hole")
	}

	// BBoxToCells checking corners inside cell (tiny bbox strictly inside a res-1 cell).
	h, err := LatLonToCell(37.77, -122.42, 1)
	if err != nil {
		t.Fatalf("LatLonToCell: %v", err)
	}
	cLat, cLon := CellToLatLon(h)
	cells, err := BBoxToCells(cLat+0.01, cLon-0.01, cLat-0.01, cLon+0.01, 1)
	if err != nil || len(cells) == 0 {
		t.Fatalf("expected non-empty cells for tiny interior bbox, got %v err=%v", cells, err)
	}
	// Antimeridian tiny bbox at res 1.
	antiCells, err := BBoxToCells(1, 179.9, -1, -179.9, 1)
	if err != nil || len(antiCells) == 0 {
		t.Fatalf("expected non-empty cells for antimeridian res-1 bbox, got %v err=%v", antiCells, err)
	}

	// h3ToParent / CellNonChildren at res 0 and valid mid res.
	if _, err := CellNonChildren(h); err != nil {
		t.Fatalf("CellNonChildren failed: %v", err)
	}
	// Pentagon cells exercise rotation branches in h3NeighborRotations.
	for _, bc := range getRes0Cells() {
		if IsPentagon(bc) {
			_ = GridDisk(bc, 1)
			if _, err := CellNonChildren(bc); err != nil {
				t.Fatalf("CellNonChildren pentagon failed: %v", err)
			}
			break
		}
	}
}
