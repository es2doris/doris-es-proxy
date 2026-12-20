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

func TestRound85Cov_H3BoundaryAndMathClamps(t *testing.T) {
	t.Parallel()

	// IsValidCell with resolution > MaxRes (never happens with 4-bit res since MaxRes=15,
	// testCellToLatLon / CellToBoundary on invalid cells with valid IsValidCell shape if possible).
	if lat, lon := CellToLatLon(uint64(h3CellMode)<<h3ModeOffset | (uint64(122) << h3BCOffset)); lat != 0 || lon != 0 {
		t.Fatalf("expected (0,0) for invalid base cell, got (%v,%v)", lat, lon)
	}
	if b := CellToBoundary(0); b != nil {
		t.Fatalf("expected nil boundary for cell 0, got %v", b)
	}

	// gridDiskMaxSize overflow / limit check.
	if sz, ok := gridDiskMaxSize(10000); ok || sz != 0 {
		t.Fatalf("expected gridDiskMaxSize(10000) to exceed limit, got (%d, %v)", sz, ok)
	}

	// geoAzDistanceRads near-polar / extreme distance clamping paths.
	pole := latLng{lat: degsToRads(89.9999999999), lng: 0}
	_ = geoAzDistanceRads(pole, math.Pi, math.Pi)
	_ = geoAzDistanceRads(latLng{lat: degsToRads(-89.9999999999), lng: 0}, 0, math.Pi)
	_ = geoAzDistanceRads(latLng{lat: 0.1, lng: 0}, math.Pi/2, math.Pi/2-1e-12)
	_ = geoAzDistanceRads(latLng{lat: 0.1, lng: 0}, -math.Pi/2, math.Pi/2-1e-12)

	// greatCircleDistanceRads antipodal points.
	d := greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: math.Pi})
	if math.Abs(d-math.Pi) > 1e-9 {
		t.Fatalf("expected antipodal distance pi, got %v", d)
	}

	// geoToHex2d on antipode of face center.
	for face := 0; face < 20; face++ {
		c := faceCenterGeo[face]
		_, _ = geoToHex2d(latLng{lat: -c.lat, lng: constrainLng(c.lng + math.Pi)}, 0)
	}

	// cellBoundariesOverlapInterior with strictly crossing edges.
	polyA := [][2]float64{{0, 0}, {0, 2}, {2, 2}, {2, 0}}
	polyB := [][2]float64{{1, -1}, {1, 3}, {3, 3}, {3, -1}}
	if !cellBoundariesOverlapInterior(polyA, polyB) {
		t.Fatal("expected crossing boundaries to overlap interior")
	}

	// BBoxToCells single point, corner crossing, and antimeridian wrap.
	single, err := BBoxToCells(37.7749, -122.4194, 37.7749, -122.4194, 5)
	if err != nil || len(single) != 1 {
		t.Fatalf("expected 1 cell for single-point bbox, got %d (err=%v)", len(single), err)
	}
	wrapped, err := BBoxToCells(5, 179, -5, -179, 1)
	if err != nil || len(wrapped) == 0 {
		t.Fatalf("expected cells for antimeridian bbox, got %d (err=%v)", len(wrapped), err)
	}

	// CellNonChildren on res 0 cell.
	res0 := getRes0Cells()
	if len(res0) > 0 {
		if _, err := CellNonChildren(res0[0]); err != nil {
			t.Fatalf("unexpected error in CellNonChildren: %v", err)
		}
	}

	// Sweep neighbors across a couple of pentagon base cells at res 1 to exercise rotation branches fast.
	pentCount := 0
	for _, bc := range res0 {
		if !isBaseCellPentagon(h3GetBaseCell(bc)) {
			continue
		}
		children, err := CellToChildren(bc, 1)
		if err != nil {
			continue
		}
		for _, ch := range children {
			_ = GridDisk(ch, 1)
		}
		pentCount++
		if pentCount >= 2 {
			break
		}
	}
}
