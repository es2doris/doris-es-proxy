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
	"errors"
	"math"
	"testing"
)

func TestRound84Cov_H3ValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	// IsValidCell with out-of-range resolution (15 is MaxRes; test invalid high bit / mode / reserved / baseCell).
	if IsValidCell(uint64(1) << h3MaxOffset) {
		t.Fatal("expected high-bit cell to be invalid")
	}
	if IsValidCell(uint64(h3CellMode)<<h3ModeOffset | (uint64(1) << h3ReservedOffset)) {
		t.Fatal("expected cell with reserved bits to be invalid")
	}
	if IsValidCell(uint64(h3CellMode)<<h3ModeOffset | (uint64(122) << h3BCOffset)) {
		t.Fatal("expected base cell 122 to be invalid")
	}
	// CellToLatLon / CellToBoundary on invalid cell.
	if lat, lon := CellToLatLon(0); lat != 0 || lon != 0 {
		t.Fatalf("expected (0,0) for invalid cell, got (%v, %v)", lat, lon)
	}
	if b := CellToBoundary(0); b != nil {
		t.Fatalf("expected nil boundary for invalid cell, got %v", b)
	}
	// LatLonToCell invalid resolution / NaN / Inf.
	if _, err := LatLonToCell(0, 0, -1); !errors.Is(err, ErrInvalidResolution) {
		t.Fatalf("expected ErrInvalidResolution, got %v", err)
	}
	if _, err := LatLonToCell(math.NaN(), 0, 5); !errors.Is(err, ErrInvalidCoordinate) {
		t.Fatalf("expected ErrInvalidCoordinate, got %v", err)
	}

	// Great circle distance antipodal / identical edge cases (h3 L470-474).
	dSame := greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: 0})
	if dSame != 0 {
		t.Fatalf("expected 0 distance for identical points, got %v", dSame)
	}
	dAnti := greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: math.Pi})
	if math.Abs(dAnti-math.Pi) > 1e-9 {
		t.Fatalf("expected pi distance for antipodal points, got %v", dAnti)
	}

	// geoAzPosRad clamping / poles / general azimuth (h3 L432-459).
	pNorth := geoAzDistanceRads(latLng{lat: degsToRads(45), lng: degsToRads(10)}, 0, degsToRads(45))
	if math.Abs(radsToDegs(pNorth.lat)-90) > 1e-6 {
		t.Fatalf("expected north pole, got lat=%v", radsToDegs(pNorth.lat))
	}
	pGen := geoAzDistanceRads(latLng{lat: degsToRads(89.999), lng: 0}, degsToRads(90), degsToRads(0.5))
	if math.IsNaN(pGen.lat) || math.IsNaN(pGen.lng) {
		t.Fatalf("expected valid point near pole, got %+v", pGen)
	}

	// gridDiskMaxSize boundary checks (h3 L1501-1507).
	if _, ok := gridDiskMaxSize(-1); ok {
		t.Fatal("expected false for negative k")
	}
	if sz, ok := gridDiskMaxSize(0); !ok || sz != 1 {
		t.Fatalf("expected (1, true) for k=0, got (%d, %v)", sz, ok)
	}
	if _, ok := gridDiskMaxSize(100000); ok {
		t.Fatal("expected false for oversized k")
	}

	// geoToHex2d near icosahedral face center & antipode (h3 L813-817).
	for res := 0; res <= 2; res++ {
		_, v := geoToHex2d(faceCenterGeo[0], res)
		if math.IsNaN(v.x) || math.IsNaN(v.y) {
			t.Fatalf("unexpected NaN at face center res=%d", res)
		}
	}

	// PolygonToCells ErrCellLimitExceeded on huge boundary at high resolution (h3 L1995-2012).
	bigOuter := [][2]float64{
		{0, 0},
		{0, 10},
		{10, 10},
		{10, 0},
		{0, 0},
	}
	if _, err := PolygonToCells(bigOuter, nil, 15); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge res-15 polygon, got %v", err)
	}
	// Hole exceeding boundary step limit (h3 L2010-2012).
	smallOuter := [][2]float64{
		{0, 0},
		{0, 0.001},
		{0.001, 0.001},
		{0.001, 0},
		{0, 0},
	}
	bigHole := [][2]float64{
		{0, 0},
		{0, 10},
		{10, 10},
		{10, 0},
		{0, 0},
	}
	if _, err := PolygonToCells(smallOuter, [][][2]float64{bigHole}, 15); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge res-15 hole, got %v", err)
	}

	// Exercise pentagon base cell neighbors & rotations across all 12 pentagons (h3 L1454-1456).
	for bc := 0; bc < numBaseCells; bc++ {
		if !isBaseCellPentagon(bc) {
			continue
		}
		h := (uint64(h3CellMode) << h3ModeOffset) | (uint64(2) << h3ResOffset) | (uint64(bc) << h3BCOffset)
		// Clear unused digits to 7 (invalid digit marker for higher resolutions).
		for r := 3; r <= MaxRes; r++ {
			h |= uint64(7) << uint((MaxRes-r)*h3PerDigitOffset)
		}
		ring := GridDisk(h, 2)
		if len(ring) == 0 {
			t.Fatalf("expected non-empty GridDisk around pentagon base cell %d", bc)
		}
	}
}
