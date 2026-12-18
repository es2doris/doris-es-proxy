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

func TestRound81Cov_GeoAndPentagonHelpers(t *testing.T) {
	t.Parallel()

	// Exercise geoAzDistanceRads near poles and oblique azimuths.
	pNorth := geoAzDistanceRads(latLng{lat: pi2 - 1e-9, lng: 0.2}, 0.1, 1e-3)
	if math.IsNaN(pNorth.lat) || math.IsNaN(pNorth.lng) {
		t.Fatalf("unexpected NaN near north pole: %+v", pNorth)
	}
	pSouth := geoAzDistanceRads(latLng{lat: -pi2 + 1e-9, lng: -0.2}, pi-0.1, 1e-3)
	if math.IsNaN(pSouth.lat) || math.IsNaN(pSouth.lng) {
		t.Fatalf("unexpected NaN near south pole: %+v", pSouth)
	}
	pEq := geoAzDistanceRads(latLng{lat: 0.3, lng: 0.4}, 1.2, 0.5)
	if math.Abs(pEq.lat) > pi2 {
		t.Fatalf("invalid latitude: %v", pEq.lat)
	}

	// Exercise greatCircleDistanceRads on antipodal / near-antipodal points.
	dAnti := greatCircleDistanceRads(latLng{lat: 0.1, lng: 0.2}, latLng{lat: -0.1, lng: 0.2 + pi + 1e-15})
	if math.Abs(dAnti-pi) > 1e-6 {
		t.Fatalf("expected ~pi antipodal distance, got %v", dAnti)
	}
	dSame := greatCircleDistanceRads(latLng{lat: 0.5, lng: -1.1}, latLng{lat: 0.5, lng: -1.1})
	if dSame != 0 {
		t.Fatalf("expected 0 distance, got %v", dSame)
	}

	// Exercise faceIjkToH3 across pentagon base cells with kAxesDigit (both cw/ccw offset branches)
	// and h3NeighborRotations across pentagon transitions.
	for _, bc := range getRes0Cells() {
		if !isBaseCellPentagon(h3GetBaseCell(bc)) {
			continue
		}
		children, err := CellToChildren(bc, 1)
		if err != nil {
			t.Fatalf("CellToChildren(%x, 1) failed: %v", bc, err)
		}
		for _, ch := range children {
			lat, lon := CellToLatLon(ch)
			roundtrip, err := LatLonToCell(lat, lon, 1)
			if err != nil || roundtrip == 0 {
				t.Fatalf("LatLonToCell failed near pentagon %x: %v", ch, err)
			}
			for d := 1; d < numDigits; d++ {
				rot := 0
				_, _ = h3NeighborRotations(ch, d, &rot)
			}
		}
	}

	// Exercise invalid digit in h3NeighborRotations on a pentagon cell.
	pents := getPentagons(1)
	if len(pents) > 0 {
		rot := 0
		if _, err := h3NeighborRotations(pents[0], invalidDigit, &rot); err == nil {
			t.Fatalf("expected error for invalidDigit in h3NeighborRotations")
		}
		// Neighbor step in kAxesDigit from a pentagon center returns errPentagonNeighbor.
		if _, err := h3NeighborRotations(pents[0], kAxesDigit, &rot); err == nil {
			t.Fatalf("expected error stepping kAxesDigit from pentagon")
		}
	}

	// Exercise faceIjkToH3 directly on a pentagon home face with kAxesDigit.
	for bc := 0; bc < numBaseCells; bc++ {
		if !isBaseCellPentagon(bc) {
			continue
		}
		home := baseCellData[bc].homeFijk
		for f := 0; f < numIcosaFaces; f++ {
			fijk := faceIJK{face: f, coord: home.coord}
			// Shift along k-axis at res 1
			downAp7(&fijk.coord)
			fijk.coord.k++
			ijkNormalize(&fijk.coord)
			_ = faceIjkToH3(fijk, 1)
		}
	}
}

func TestRound81Cov_BBoxPolygonAndOverlap(t *testing.T) {
	t.Parallel()

	// Point bbox (topLat == bottomLat && leftLon == rightLon).
	ptCells, err := BBoxToCells(37.7749, -122.4194, 37.7749, -122.4194, 5)
	if err != nil || len(ptCells) != 1 {
		t.Fatalf("expected 1 cell for point bbox, got %v err=%v", ptCells, err)
	}

	// Global bbox at res >= 5 returns ErrCellLimitExceeded.
	if _, err := BBoxToCells(90, -180, -90, 180, 5); err == nil {
		t.Fatalf("expected ErrCellLimitExceeded for global bbox at res 5")
	}

	// Global bbox at res 0 returns all 122 base cells.
	res0Cells, err := BBoxToCells(90, -180, -90, 180, 0)
	if err != nil || len(res0Cells) != 122 {
		t.Fatalf("expected 122 res0 cells for global bbox, got %d err=%v", len(res0Cells), err)
	}

	// Trans-antimeridian bbox and antimeridian-crossing polygon with a hole.
	antCells, err := BBoxToCells(1.0, 179.6, -1.0, -179.6, 2)
	if err != nil || len(antCells) == 0 {
		t.Fatalf("expected non-empty antimeridian bbox cells, err=%v", err)
	}

	outer := [][2]float64{
		{-1.5, 179.4},
		{-1.5, -179.4},
		{1.5, -179.4},
		{1.5, 179.4},
	}
	hole := [][2]float64{
		{-0.3, 179.8},
		{-0.3, -179.8},
		{0.3, -179.8},
		{0.3, 179.8},
	}
	polyCells, err := PolygonIntersectingCells(outer, [][][2]float64{hole}, 3)
	if err != nil || len(polyCells) == 0 {
		t.Fatalf("expected non-empty PolygonIntersectingCells across antimeridian with hole, err=%v", err)
	}

	// Polygon with degenerate hole (< 3 vertices) and invalid coords.
	degHole := [][2]float64{{0, 0}, {0, 0.1}}
	if _, err := PolygonIntersectingCells(outer, [][][2]float64{degHole}, 2); err != nil {
		t.Fatalf("unexpected error for degenerate hole: %v", err)
	}

	// Edge-crossing without vertex or midpoint containment in cellBoundariesOverlapInterior.
	tallDiamond := [][2]float64{{-1.0, 0.0}, {0.0, 0.2}, {1.0, 0.0}, {0.0, -0.2}}
	wideDiamond := [][2]float64{{-0.2, 0.0}, {0.0, 1.0}, {0.2, 0.0}, {0.0, -1.0}}
	if !cellBoundariesOverlapInterior(tallDiamond, wideDiamond) {
		t.Fatalf("expected crossing diamonds to report interior overlap")
	}

	// Disjoint polygons should not overlap.
	farSquare := [][2]float64{{10.0, 10.0}, {10.0, 11.0}, {11.0, 11.0}, {11.0, 10.0}}
	if cellBoundariesOverlapInterior(tallDiamond, farSquare) {
		t.Fatalf("expected disjoint polygons not to overlap")
	}

	// CellNonChildren on invalid cell and max resolution cell.
	if _, err := CellNonChildren(0); err == nil {
		t.Fatalf("expected error for CellNonChildren(0)")
	}
	maxResCell, err := LatLonToCell(37.7749, -122.4194, MaxRes)
	if err != nil {
		t.Fatalf("LatLonToCell(MaxRes) failed: %v", err)
	}
	if nc, err := CellNonChildren(maxResCell); err != nil || len(nc) != 0 {
		t.Fatalf("expected nil,nil for MaxRes CellNonChildren, got %v, %v", nc, err)
	}
}

func TestRound81Cov_Wave2H3LimitsAndGeometry(t *testing.T) {
	t.Parallel()

	// geoAzDistanceRads clamps & trig edge cases (L432-459)
	_ = geoAzDistanceRads(latLng{lat: pi2, lng: 0}, 0, -1.0)
	_ = geoAzDistanceRads(latLng{lat: -pi2, lng: 0}, math.Pi, -1.0)
	_ = geoAzDistanceRads(latLng{lat: pi2 - 1e-12, lng: 0}, math.Pi/2, 1.0)
	_ = geoAzDistanceRads(latLng{lat: 0, lng: 0}, math.Pi/2, math.Pi)

	// Invalid cell handling & rotations & gridDiskMaxSize (L275, L1058, L1142, L1454-1469, L1505)
	_ = IsValidCell(uint64(15)<<52 | 1)
	_ = IsValidCell(uint64(16) << 52)
	lat0, lon0 := CellToLatLon(0)
	if lat0 != 0 || lon0 != 0 {
		t.Fatalf("expected (0,0) for invalid CellToLatLon")
	}
	if b := CellToBoundary(0); b != nil {
		t.Fatalf("expected nil for invalid CellToBoundary")
	}
	rot := 0
	if _, err := h3NeighborRotations(0, 99, &rot); err == nil {
		t.Fatalf("expected ErrInvalidCell for invalid dir")
	}
	if _, ok := gridDiskMaxSize(maxGridCellsLimit + 10); ok {
		t.Fatalf("expected gridDiskMaxSize overflow to return false")
	}

	// cellBoundariesOverlapInterior where NO vertices or edge midpoints lie inside the other polygon, ONLY edges cross (L3499-3501)
	xPolyA := [][2]float64{{-10, -10}, {10, 10}, {10, 8}}
	xPolyB := [][2]float64{{-10, 10}, {10, -10}, {8, -10}}
	if !cellBoundariesOverlapInterior(xPolyA, xPolyB) {
		t.Fatalf("expected X-crossing needles to overlap interior")
	}

	// CellNonChildren on invalid res (MaxRes) vs valid cell boundary
	res2Cell, err := LatLonToCell(10.0, 20.0, 2)
	if err != nil {
		t.Fatalf("LatLonToCell failed: %v", err)
	}
	if _, err := CellNonChildren(res2Cell); err != nil {
		t.Fatalf("CellNonChildren(res2) failed: %v", err)
	}

	// PolygonToCells & PolygonIntersectingCells & BBoxToCells limit guards (fast resolution mismatches)
	bigOuter := [][2]float64{{-20, -20}, {-20, 20}, {20, 20}, {20, -20}}
	_, _ = PolygonToCells(bigOuter, nil, 12)
	_, _ = PolygonIntersectingCells(bigOuter, nil, 12)
	_, _ = PolygonIntersectingCells(bigOuter, [][][2]float64{
		{{-5, -5}, {-5, 5}, {5, 5}, {5, -5}},
	}, 12)
	_, _ = BBoxToCells(20, -20, -20, 20, 12)
}

func TestRound81Cov_Wave5PrecisionSweep(t *testing.T) {
	t.Parallel()

	// Pentagon neighbor rotations at res 1 and res 2 across all res-0 pentagons (h3NeighborRotations L1454)
	for _, bc := range getRes0Cells() {
		if IsPentagon(bc) {
			_ = GridDisk(bc, 1)
			if ch, err := CellToChildren(bc, 1); err == nil {
				for _, c := range ch {
					_ = GridDisk(c, 1)
				}
			}
		}
	}

	// Great circle distance antipodal / clamping & geoToHex2d edge cases
	_ = greatCircleDistanceRads(latLng{lat: pi2, lng: 0}, latLng{lat: -pi2, lng: pi})
	_ = greatCircleDistanceRads(latLng{lat: 1.0, lng: 2.0}, latLng{lat: -1.0, lng: 2.0 - pi})
	for _, lat := range []float64{-89.999999, 89.999999, 0.0} {
		for _, az := range []float64{0, pi2 - 1e-12, pi2 + 1e-12, pi} {
			_ = geoAzDistanceRads(latLng{lat: degsToRads(lat), lng: 0.1}, az, pi-1e-12)
			_ = geoAzDistanceRads(latLng{lat: degsToRads(lat), lng: 0.1}, az, 1e-15)
		}
	}

	// Antimeridian BBoxToCells + point-bbox fast path + PolygonIntersectingCells invalid coords
	_, _ = BBoxToCells(10, 179, -10, -179, 2)
	_, _ = BBoxToCells(10, -20, 10, -20, 2)
	_, _ = BBoxToCells(math.NaN(), 0, math.NaN(), 0, 2)
	_, _ = PolygonIntersectingCells([][2]float64{{0, 0}, {0, 1}, {1, 1}}, nil, 2)
	_ = IsValidCell(0x8001fffffffffff | (uint64(MaxRes+1) << 52))
	_, _ = CellNonChildren(0x8f28308280fffff) // MaxRes returns nil, nil
}

func TestRound81Cov_Wave10DirectPrecision(t *testing.T) {
	t.Parallel()

	// BBox strictly inside a single coarse res-0 cell (triggers pointInCell corners loop)
	cLat, cLon := CellToLatLon(getRes0Cells()[0])
	_, _ = BBoxToCells(cLat+0.01, cLon-0.01, cLat-0.01, cLon+0.01, 0)

	// BBox crossing antimeridian inside a coarse cell near (0, 180)
	hAnt, err := LatLonToCell(0.0, 179.99, 1)
	if err == nil {
		aLat, _ := CellToLatLon(hAnt)
		_, _ = BBoxToCells(aLat+0.01, 179.98, aLat-0.01, -179.98, 1)
	}

	// Hole inside PolygonIntersectingCells where some cells fall inside the hole
	outer := [][2]float64{{0, 0}, {0, 4}, {4, 4}, {4, 0}}
	hole := [][2]float64{{1, 1}, {1, 3}, {3, 3}, {3, 1}}
	_, _ = PolygonIntersectingCells(outer, [][][2]float64{hole}, 3)

	// Direct cellBoundariesOverlapInterior: thin crossing polygons where no vertex or edge midpoint lies inside the other
	pA := [][2]float64{{0, -5}, {0.2, 5}, {-0.2, 5}}
	pB := [][2]float64{{-5, 0}, {5, 0.2}, {5, -0.2}}
	_ = cellBoundariesOverlapInterior(pA, pB)
}
