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

func TestRound80TopB_SpatialPolygonAndBBoxLimits(t *testing.T) {
	t.Parallel()

	validOuter := [][2]float64{
		{0.0, 0.0},
		{0.0, 0.01},
		{0.01, 0.01},
		{0.01, 0.0},
	}

	// Invalid hole loop (NaN coordinate)
	if _, err := PolygonToCells(validOuter, [][][2]float64{{{math.NaN(), 0.002}, {0.004, 0.004}, {0.002, 0.004}}}, 5); err == nil {
		t.Fatalf("expected error for hole with NaN coordinate")
	}
	if _, err := PolygonIntersectingCells(validOuter, [][][2]float64{{{math.NaN(), 0.002}, {0.004, 0.004}, {0.002, 0.004}}}, 5); err == nil {
		t.Fatalf("expected error for hole with NaN coordinate")
	}

	// PolygonIntersectingCells: hole loop exceeding boundary step limit after small outer loop passes
	tinyOuter := [][2]float64{
		{0.0, 0.0},
		{0.0, 0.0001},
		{0.0001, 0.0001},
	}
	hugeHole := [][2]float64{
		{-45.0, -45.0},
		{-45.0, 45.0},
		{45.0, 45.0},
		{45.0, -45.0},
	}
	if _, err := PolygonIntersectingCells(tinyOuter, [][][2]float64{hugeHole}, 12); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge hole in PolygonIntersectingCells, got %v", err)
	}

	// BBoxToCells: bottom edge near south pole fits, top edge at equator exceeds step limit (line 2450)
	if _, err := BBoxToCells(0.0, -10.0, -89.999999, 10.0, 13); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded on top edge seedLine, got %v", err)
	}

	// BBoxToCells: bottom+top+west fit within 1M steps, east edge pushes totalSteps over 1M (line 2456)
	// At res=12, pentRadiusKm ~ 0.0094 km => half ~ 0.0047 km => ~212 steps/km (~23,600 steps/deg at equator).
	// A 0.01 deg x 17 deg box: bottom (~236) + top (~236) + west (~401k) < 1M, plus east (~401k) -> try 18 deg height?
	// Let's use 19 deg latitude span (~450k steps per vertical edge) and 0.01 deg lon span (~240 steps per horizontal edge):
	// bottom + top + west ~= 450k < 1M; + east ~= 900k. With 22 deg span: ~520k per vertical edge -> bottom+top+west ~520k < 1M, + east ~1.04M > 1M!
	if _, err := BBoxToCells(22.0, 0.0, 0.0, 0.01, 12); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded on east edge seedLine, got %v", err)
	}
}

func TestRound80TopB_SpatialGeometryAndPentagons(t *testing.T) {
	t.Parallel()

	// segmentsIntersectDeg: o4 == 0 && onSeg(cx, cy, dx, dy, bx, by)
	// Segment AB ends at (1, 1), which lies on segment CD from (0, 0) to (2, 2); A=(0, 2) is off CD.
	if !segmentsIntersectDeg(0, 2, 1, 1, 0, 0, 2, 2) {
		t.Fatalf("expected endpoint B on segment CD to intersect")
	}

	// cellBoundariesOverlapInterior: two crossed rectangles whose vertices and edge midpoints are outside each other
	rectA := [][2]float64{
		{-1.0, -3.0},
		{-1.0, 3.0},
		{1.0, 3.0},
		{1.0, -3.0},
	}
	rectB := [][2]float64{
		{-3.0, -1.0},
		{-3.0, 1.0},
		{3.0, 1.0},
		{3.0, -1.0},
	}
	// Notice vertices of rectA are at (±1, ±3) (outside rectB's lon [-1,1]), midpoints are at (±1,0) on boundary or (0, ±3) outside!
	// Wait: midpoints of top/bottom edges of rectA are (1, 0) and (-1, 0) which lie ON rectB's boundary (tolSq -> pointStrictlyIn returns false!).
	// Wait: rectB's top/bottom midpoints are (3,0), (-3,0) outside, and left/right midpoints are (0,-1), (0,1) ON rectA's boundary!
	// So checkVertsAndMids returns false for both, and edge-crossing loop (line 3494) returns true!
	if !cellBoundariesOverlapInterior(rectA, rectB) {
		t.Fatalf("expected crossed rectangles to overlap interior via edge crossing")
	}

	// Pentagon rotation paths in faceIjkToH3 and h3NeighborRotations
	for _, pent := range getPentagons(1) {
		for _, nbr := range GridDisk(pent, 2) {
			if !IsValidCell(nbr) {
				t.Fatalf("invalid cell from pentagon GridDisk: %#x", nbr)
			}
			lat, lon := CellToLatLon(nbr)
			if _, err := LatLonToCell(lat, lon, 1); err != nil {
				t.Fatalf("LatLonToCell failed near pentagon: %v", err)
			}
			_ = CellToBoundary(nbr)
		}
	}
	for _, pent := range getPentagons(2) {
		for _, nbr := range GridDisk(pent, 1) {
			lat, lon := CellToLatLon(nbr)
			_, _ = LatLonToCell(lat, lon, 2)
		}
	}

	// Direct faceIjkToH3 with kAxesDigit leading on non-cw pentagon and invalid coords
	if got := faceIjkToH3(faceIJK{face: 0, coord: coordIJK{i: maxFaceCoord + 1}}, 0); got != 0 {
		t.Fatalf("expected 0 for out-of-bounds res 0 faceIJK, got %#x", got)
	}
	if got := faceIjkToH3(faceIJK{face: 0, coord: coordIJK{i: 1000, j: 1000}}, 1); got != 0 {
		t.Fatalf("expected 0 for out-of-bounds res 1 faceIJK, got %#x", got)
	}
	if d := unitIjkToDigit(coordIJK{i: 2, j: 0, k: 0}); d != invalidDigit {
		t.Fatalf("expected invalidDigit, got %d", d)
	}

	// Invalid cell paths
	if lat, lon := CellToLatLon(0); lat != 0 || lon != 0 {
		t.Fatalf("expected 0,0 for invalid cell, got %v,%v", lat, lon)
	}
	if b := CellToBoundary(0); b != nil {
		t.Fatalf("expected nil boundary for invalid cell, got %v", b)
	}
	if ch, err := CellNonChildren(0); !errors.Is(err, ErrInvalidCell) || ch != nil {
		t.Fatalf("expected ErrInvalidCell for CellNonChildren(0), got ch=%v err=%v", ch, err)
	}
}

func TestRound80TopUpB_GeoAzDistancePolesAndGreatCircle(t *testing.T) {
	t.Parallel()

	// geoAzDistanceRads due north to North Pole & due south to South Pole (h3.go:409-464)
	northPole := geoAzDistanceRads(latLng{lat: 0, lng: 0.5}, 0.0, pi2)
	if math.Abs(northPole.lat-pi2) > 1e-6 || northPole.lng != 0 {
		t.Fatalf("expected North Pole, got %+v", northPole)
	}
	southPole := geoAzDistanceRads(latLng{lat: 0, lng: 0.5}, math.Pi, pi2)
	if math.Abs(southPole.lat+pi2) > 1e-6 || southPole.lng != 0 {
		t.Fatalf("expected South Pole, got %+v", southPole)
	}
	// General azimuth landing right at North Pole / South Pole via asin clamping
	nearNP := geoAzDistanceRads(latLng{lat: pi2 - 1e-7, lng: 0.2}, 0.1, 1e-7)
	if math.Abs(nearNP.lat-pi2) > 1e-5 {
		t.Fatalf("expected near North Pole, got %+v", nearNP)
	}
	nearSP := geoAzDistanceRads(latLng{lat: -pi2 + 1e-7, lng: 0.2}, 3.1, 1e-7)
	if math.Abs(nearSP.lat+pi2) > 1e-5 {
		t.Fatalf("expected near South Pole, got %+v", nearSP)
	}
	// Mid-latitude oblique move + tiny distance early return
	same := geoAzDistanceRads(latLng{lat: 0.5, lng: 0.5}, 1.0, 1e-18)
	if same.lat != 0.5 || same.lng != 0.5 {
		t.Fatalf("expected zero distance return p1, got %+v", same)
	}
	oblique := geoAzDistanceRads(latLng{lat: 0.5, lng: 0.5}, 1.23, 0.45)
	dist := greatCircleDistanceRads(latLng{lat: 0.5, lng: 0.5}, oblique)
	if math.Abs(dist-0.45) > 1e-5 {
		t.Fatalf("expected great circle ~0.45, got %v", dist)
	}
	// Antipodal points clamping in greatCircleDistanceRads
	if anti := greatCircleDistanceRads(latLng{lat: 0, lng: 0}, latLng{lat: 0, lng: math.Pi}); math.Abs(anti-math.Pi) > 1e-6 {
		t.Fatalf("expected antipodal pi, got %v", anti)
	}
}
