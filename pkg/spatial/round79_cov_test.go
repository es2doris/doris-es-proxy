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

func TestH3SpatialHelpersAndBoundaryErrorsR79(t *testing.T) {
	t.Parallel()

	// geoAzDistanceRads: polar and clamping edge cases
	pNorth := latLng{lat: pi2 - 1e-9, lng: 0.25}
	p2 := geoAzDistanceRads(pNorth, 0.0, 1e-4)
	if math.IsNaN(p2.lat) || math.IsNaN(p2.lng) {
		t.Fatalf("unexpected NaN from north geoAzDistanceRads: %+v", p2)
	}
	pSouth := latLng{lat: -pi2 + 1e-9, lng: 0.25}
	p3 := geoAzDistanceRads(pSouth, pi, 1e-4)
	if math.IsNaN(p3.lat) || math.IsNaN(p3.lng) {
		t.Fatalf("unexpected NaN from south geoAzDistanceRads: %+v", p3)
	}
	// Oblique azimuth near pole triggers sinlng/coslng clamping
	_ = geoAzDistanceRads(latLng{lat: pi2 - 1e-7, lng: 0.0}, 1.23, 0.5)
	_ = geoAzDistanceRads(latLng{lat: -pi2 + 1e-7, lng: 0.0}, 2.45, 0.5)

	// greatCircleDistanceRads: identical and antipodal points
	if d := greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: 0}); d != 0 {
		t.Fatalf("expected 0 distance, got %v", d)
	}
	if d := greatCircleDistanceRads(latLng{lat: pi2, lng: 0}, latLng{lat: -pi2, lng: pi}); math.IsNaN(d) {
		t.Fatalf("expected valid antipodal distance, got NaN")
	}

	// geoToHex2d at face centers and distant points
	f, v := geoToHex2d(faceCenterGeo[0], 3)
	if f != 0 || math.IsNaN(v.x) || math.IsNaN(v.y) {
		t.Fatalf("unexpected faceCenter geoToHex2d: face=%d v=%+v", f, v)
	}
}

func TestH3PolygonAndBBoxWithHolesAndLimitsR79(t *testing.T) {
	t.Parallel()

	outer := [][2]float64{
		{37.70, -122.52},
		{37.70, -122.35},
		{37.82, -122.35},
		{37.82, -122.52},
	}
	hole := [][2]float64{
		{37.74, -122.46},
		{37.74, -122.40},
		{37.78, -122.40},
		{37.78, -122.46},
	}

	cells, err := PolygonToCells(outer, [][][2]float64{hole}, 6)
	if err != nil || len(cells) == 0 {
		t.Fatalf("PolygonToCells with hole failed: cells=%d err=%v", len(cells), err)
	}

	inter, err := PolygonIntersectingCells(outer, [][][2]float64{hole}, 6)
	if err != nil || len(inter) < len(cells) {
		t.Fatalf("PolygonIntersectingCells with hole failed: inter=%d cells=%d err=%v", len(inter), len(cells), err)
	}

	// Antimeridian polygon with hole
	antiOuter := [][2]float64{
		{-10.0, 179.0},
		{-10.0, -179.0},
		{-8.0, -179.0},
		{-8.0, 179.0},
	}
	antiHole := [][2]float64{
		{-9.2, 179.5},
		{-9.2, -179.5},
		{-8.8, -179.5},
		{-8.8, 179.5},
	}
	if _, err := PolygonToCells(antiOuter, [][][2]float64{antiHole}, 3); err != nil {
		t.Fatalf("antimeridian PolygonToCells failed: %v", err)
	}
	if _, err := PolygonIntersectingCells(antiOuter, [][][2]float64{antiHole}, 3); err != nil {
		t.Fatalf("antimeridian PolygonIntersectingCells failed: %v", err)
	}

	// ErrCellLimitExceeded paths for huge polygon at high resolution
	hugeOuter := [][2]float64{
		{-40, -40},
		{-40, 40},
		{40, 40},
		{40, -40},
	}
	if _, err := PolygonToCells(hugeOuter, nil, 12); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded from PolygonToCells, got %v", err)
	}
	if _, err := PolygonIntersectingCells(hugeOuter, nil, 12); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded from PolygonIntersectingCells, got %v", err)
	}

	// BBoxToCells: normal wide box (>60 deg), antimeridian, and limit exceeded
	if got, err := BBoxToCells(10, -50, -10, 50, 1); err != nil || len(got) == 0 {
		t.Fatalf("wide BBoxToCells failed: len=%d err=%v", len(got), err)
	}
	if got, err := BBoxToCells(5, 175, -5, -175, 2); err != nil || len(got) == 0 {
		t.Fatalf("antimeridian BBoxToCells failed: len=%d err=%v", len(got), err)
	}
	if _, err := BBoxToCells(50, -50, -50, 50, 10); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded from BBoxToCells, got %v", err)
	}
}

func TestH3CellNonChildrenEdgeCasesR79(t *testing.T) {
	t.Parallel()

	if _, err := CellNonChildren(0); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for 0, got %v", err)
	}
	cMax, err := LatLonToCell(37.7749, -122.4194, MaxRes)
	if err != nil {
		t.Fatalf("LatLonToCell MaxRes failed: %v", err)
	}
	if nonCh, err := CellNonChildren(cMax); err != nil || nonCh != nil {
		t.Fatalf("expected nil,nil at MaxRes, got nonCh=%v err=%v", nonCh, err)
	}
	pent := getPentagons(2)[0]
	if nonCh, err := CellNonChildren(pent); err != nil || len(nonCh) == 0 {
		t.Fatalf("expected pentagon non-children, got len=%d err=%v", len(nonCh), err)
	}
}
