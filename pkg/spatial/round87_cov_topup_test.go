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

func TestRound87Cov_H3EdgeAndBoundaryPaths(t *testing.T) {
	t.Parallel()

	// Invalid resolution check in IsValidCell
	invalidHighRes := (uint64(1) << h3ModeOffset) | (uint64(16) << h3ResOffset)
	if IsValidCell(invalidHighRes) {
		t.Fatal("expected cell with res 16 to be invalid")
	}

	// CellToLatLon & CellToBoundary on invalid cell
	if lat, lon := CellToLatLon(0); lat != 0 || lon != 0 {
		t.Fatalf("expected (0,0) for invalid cell, got (%v,%v)", lat, lon)
	}
	if b := CellToBoundary(0); b != nil {
		t.Fatalf("expected nil boundary for invalid cell, got %v", b)
	}

	// gridDiskMaxSize overflow
	if _, ok := gridDiskMaxSize(1000); ok {
		t.Fatal("expected gridDiskMaxSize(1000) to exceed limit")
	}

	// geoAzDistanceRads clamping paths with extreme distance / polar latitudes
	_ = geoAzDistanceRads(latLng{lat: degsToRads(89.999999), lng: 0}, 0, math.Pi)
	_ = geoAzDistanceRads(latLng{lat: degsToRads(-89.999999), lng: 0}, math.Pi, math.Pi)
	_ = geoAzDistanceRads(latLng{lat: degsToRads(0), lng: 0}, math.Pi/2, math.Pi/2)
	_ = greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: math.Pi})

	// geoToHex2d antipodal point
	_, _ = geoToHex2d(latLng{lat: 0, lng: math.Pi}, 1)

	// BBoxToCells single point and antimeridian crossing
	cells, err := BBoxToCells(37.77, -122.42, 37.77, -122.42, 5)
	if err != nil || len(cells) != 1 {
		t.Fatalf("expected 1 cell for degenerate bbox, got %d err=%v", len(cells), err)
	}
	// Very large resolution bbox hitting cell limit
	if _, err := BBoxToCells(80, -170, -80, 170, 10); err == nil {
		t.Fatal("expected ErrCellLimitExceeded for giant res-10 bbox")
	}

	// PolygonToCells & PolygonIntersectingCells hitting cell limit at high resolution
	bigPoly := [][2]float64{{0, 0}, {0, 40}, {40, 40}, {40, 0}}
	if _, err := PolygonToCells(bigPoly, nil, 9); err == nil {
		t.Fatal("expected error for giant res-9 polygon")
	}
	if _, err := PolygonIntersectingCells(bigPoly, nil, 9); err == nil {
		t.Fatal("expected error for giant res-9 intersecting polygon")
	}

	// CellNonChildren on valid cell and res-0 pentagon neighbor rotations
	h, err := LatLonToCell(37.77, -122.42, 3)
	if err != nil {
		t.Fatalf("LatLonToCell failed: %v", err)
	}
	if _, err := CellNonChildren(h); err != nil {
		t.Fatalf("CellNonChildren failed: %v", err)
	}

	// Walk all pentagons at res 1 and call GridDisk(p, 1) to cover pentagon neighbor rotation branches
	for bc := 0; bc < numBaseCells; bc++ {
		if !isBaseCellPentagon(bc) {
			continue
		}
		p := h3SetBaseCell(uint64(1)<<h3ModeOffset|uint64(1)<<h3ResOffset, bc)
		_ = GridDisk(p, 1)
		var rot int
		for dir := 1; dir <= 6; dir++ {
			_, _ = h3NeighborRotations(p, dir, &rot)
		}
	}
}
