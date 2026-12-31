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

func TestRound98CovE_H3EdgeAndBBoxPaths(t *testing.T) {
	t.Parallel()

	// Exercise geoAzDistanceRads clamping near poles and extreme angles/distances.
	for _, tc := range []struct {
		p  latLng
		az float64
		d  float64
	}{
		{latLng{lat: pi2 - 1e-9, lng: 0}, 1e-7, 1e-5},
		{latLng{lat: -pi2 + 1e-9, lng: 0}, math.Pi - 1e-7, 1e-5},
		{latLng{lat: pi2 - 1e-4, lng: 0}, math.Pi / 2, 1e-3},
		{latLng{lat: pi2 - 1e-4, lng: 0}, -math.Pi / 2, 1e-3},
		{latLng{lat: 1e-12, lng: 0}, math.Pi/2 + 1e-12, math.Pi},
		{latLng{lat: -pi2 + 1e-4, lng: 0.5}, math.Pi / 4, 1e-2},
		{latLng{lat: math.Nextafter(pi2, 0), lng: 0}, 0.01, math.Nextafter(0.01, 1)},
	} {
		_ = geoAzDistanceRads(tc.p, tc.az, tc.d)
	}

	// Exercise greatCircleDistanceRads on near-antipodal and identical points.
	_ = greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: math.Pi})
	_ = greatCircleDistanceRads(latLng{lat: pi2, lng: 0}, latLng{lat: -pi2, lng: math.Pi})
	_ = greatCircleDistanceRads(latLng{lat: math.Pi/2 - 1e-15, lng: 0.1}, latLng{lat: -math.Pi/2 + 1e-15, lng: 0.1 + math.Pi})

	// Exercise h3NeighborRotations across all 12 pentagons and their res-1/res-2 children.
	for bc := 0; bc < numBaseCells; bc++ {
		if !isBaseCellPentagon(bc) {
			continue
		}
		h0 := h3SetResolution(h3SetBaseCell(h3SetMode(h3Init, h3CellMode), bc), 0)
		children, err := CellToChildren(h0, 2)
		if err != nil {
			t.Fatalf("CellToChildren(bc=%d): %v", bc, err)
		}
		for _, ch := range children {
			for d := 1; d < numDigits; d++ {
				rot := 0
				_, _ = h3NeighborRotations(ch, d, &rot)
			}
		}
	}

	// Exercise BBoxToCells corner-inside-cell path (L2366): tiny bbox strictly inside a res-2 hex.
	centerCell, err := LatLonToCell(37.7749, -122.4194, 2)
	if err != nil {
		t.Fatalf("LatLonToCell: %v", err)
	}
	cLat, cLon := CellToLatLon(centerCell)
	cells, err := BBoxToCells(cLat+0.001, cLon-0.001, cLat-0.001, cLon+0.001, 2)
	if err != nil || len(cells) == 0 {
		t.Fatalf("BBoxToCells tiny bbox failed: cells=%v err=%v", cells, err)
	}
	// Also tiny bbox crossing antimeridian near a cell center.
	cAM, err := LatLonToCell(0.0, 179.9999, 1)
	if err != nil {
		t.Fatalf("LatLonToCell antimeridian: %v", err)
	}
	amLat, amLon := CellToLatLon(cAM)
	cellsAM, err := BBoxToCells(amLat+0.0005, amLon-0.0005, amLat-0.0005, amLon+0.0005, 1)
	if err != nil || len(cellsAM) == 0 {
		t.Fatalf("BBoxToCells antimeridian tiny bbox failed: cells=%v err=%v", cellsAM, err)
	}
	// Exercise tiny bbox on a res-0 cell whose center is not at (0,0) with corners inside the cell.
	b0 := CellToBoundary(centerCell)
	if len(b0) >= 3 {
		mLat := (cLat + b0[0][0]) / 2
		mLon := (cLon + b0[0][1]) / 2
		if _, err := BBoxToCells(mLat+0.0001, mLon-0.0001, mLat-0.0001, mLon+0.0001, 2); err != nil {
			t.Fatalf("BBoxToCells offset tiny bbox failed: %v", err)
		}
	}

	// Exercise gridDiskMaxSize around boundary values.
	if _, ok := gridDiskMaxSize(576); !ok {
		t.Fatal("expected k=576 to fit within maxGridCellsLimit")
	}
	if _, ok := gridDiskMaxSize(577); ok {
		t.Fatal("expected k=577 to exceed maxGridCellsLimit")
	}
	if _, ok := gridDiskMaxSize(-1); ok {
		t.Fatal("expected k=-1 to be rejected")
	}
}
