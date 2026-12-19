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

func TestRound82Cov_SpatialHelpersAndBranches(t *testing.T) {
	t.Parallel()

	// gridDiskMaxSize exceeding maxGridCellsLimit.
	if sz, ok := gridDiskMaxSize(600); ok || sz != 0 {
		t.Fatalf("expected gridDiskMaxSize(600) to fail, got sz=%d ok=%v", sz, ok)
	}
	if sz, ok := gridDiskMaxSize(10000); ok || sz != 0 {
		t.Fatalf("expected gridDiskMaxSize(10000) to fail, got sz=%d ok=%v", sz, ok)
	}

	// loopSphericalAreaKm2R82 with fewer than 3 vertices.
	if area := loopSphericalAreaKm2R82(nil); area != 0 {
		t.Fatalf("expected 0 area for nil loop, got %v", area)
	}
	if area := loopSphericalAreaKm2R82([]latLng{{0, 0}, {0.1, 0.1}}); area != 0 {
		t.Fatalf("expected 0 area for 2-point loop, got %v", area)
	}

	// cellBoundariesOverlapInterior with crossing edges.
	sqA := [][2]float64{{0, 0}, {0, 1}, {1, 1}, {1, 0}}
	sqB := [][2]float64{{0.5, 0.5}, {0.5, 1.5}, {1.5, 1.5}, {1.5, 0.5}}
	if !cellBoundariesOverlapInterior(sqA, sqB) {
		t.Fatalf("expected overlapping squares to return true")
	}

	// BBoxToCells corner inside cell whose center is outside bbox.
	centerCell, err := LatLonToCell(37.7749, -122.4194, 1)
	if err != nil {
		t.Fatalf("LatLonToCell failed: %v", err)
	}
	verts := CellToBoundary(centerCell)
	if len(verts) > 0 {
		// Pick a tiny box around a vertex (far from cell center).
		v := verts[0]
		cells, err := BBoxToCells(v[0]+0.001, v[1]-0.001, v[0]-0.001, v[1]+0.001, 1)
		if err != nil {
			t.Fatalf("BBoxToCells around vertex failed: %v", err)
		}
		if len(cells) == 0 {
			t.Fatalf("expected non-empty cells around vertex")
		}
	}

	// Also test antimeridian-crossing tiny box around a cell vertex.
	antiCell, err := LatLonToCell(10.0, 179.9, 1)
	if err == nil {
		cLat, _ := CellToLatLon(antiCell)
		if _, err := BBoxToCells(cLat+0.5, 179.95, cLat-0.5, -179.95, 2); err != nil {
			t.Fatalf("antimeridian BBoxToCells failed: %v", err)
		}
	}

	// Exercise geoAzDistanceRads and greatCircleDistanceRads with antipodal / pole inputs.
	p1 := latLng{lat: degsToRads(0), lng: degsToRads(0)}
	p2 := latLng{lat: degsToRads(0), lng: degsToRads(180)}
	if d := greatCircleDistanceRads(p1, p2); math.Abs(d-math.Pi) > 1e-6 {
		t.Fatalf("expected ~pi for antipodal distance, got %v", d)
	}
	_ = geoAzDistanceRads(latLng{lat: pi2 - 1e-12, lng: 0}, 0, 1e-12)
	_ = geoAzDistanceRads(latLng{lat: -pi2 + 1e-12, lng: 0}, math.Pi, 1e-12)

	// Exercise h3NeighborRotations around pentagon base cells to reach CCW rotation branch.
	hitCCW := false
	for bc := 0; bc < 122 && !hitCCW; bc++ {
		if !isBaseCellPentagon(bc) {
			continue
		}
		// Build a res-0 pentagon cell and walk its neighbors to find a neighbor base cell
		// whose transition into this pentagon uses CCW offset.
		pent := h3Init
		pent = h3SetResolution(pent, 0)
		pent = h3SetBaseCell(pent, bc)
		for dir := 1; dir <= 6; dir++ {
			rot := 0
			nbr, err := h3NeighborRotations(pent, dir, &rot)
			if err != nil || nbr == 0 {
				continue
			}
			// Walk back from a res-1 child of nbr in all directions.
			children, err := CellToChildren(nbr, 1)
			if err != nil {
				continue
			}
			for _, ch := range children {
				for d2 := 1; d2 <= 6; d2++ {
					r2 := 0
					out, err2 := h3NeighborRotations(ch, d2, &r2)
					if err2 == nil && out != 0 && h3GetBaseCell(out) == bc && h3LeadingNonZeroDigit(out) == kAxesDigit {
						hitCCW = true
					}
				}
			}
		}
	}

	// PolygonIntersectingCells with a polygon whose edge misses a cell center inside.
	cLat, cLon := CellToLatLon(centerCell)
	outer := [][2]float64{
		{cLat - 0.5, cLon - 0.5},
		{cLat - 0.5, cLon + 0.5},
		{cLat + 0.5, cLon + 0.5},
		{cLat + 0.5, cLon - 0.5},
	}
	if cells, err := PolygonIntersectingCells(outer, nil, 1); err != nil || len(cells) == 0 {
		t.Fatalf("PolygonIntersectingCells failed: err=%v len=%d", err, len(cells))
	}

	// CellNonChildren on a valid res-1 cell and invalid cell.
	if nc, err := CellNonChildren(centerCell); err != nil || len(nc) == 0 {
		t.Fatalf("CellNonChildren failed: err=%v len=%d", err, len(nc))
	}
	if nc, err := CellNonChildren(0); err == nil || nc != nil {
		t.Fatalf("CellNonChildren(0) expected error, got (%v, %v)", nc, err)
	}
}
