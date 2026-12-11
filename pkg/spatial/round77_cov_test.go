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

func TestRound77PolygonAndBBoxEdgeCases(t *testing.T) {
	t.Parallel()

	// PolygonToCells with < 3 vertices returns nil, nil.
	if cells, err := PolygonToCells([][2]float64{{10, 20}, {10, 21}}, nil, 3); err != nil || cells != nil {
		t.Fatalf("expected nil, nil for 2-vertex polygon, got cells=%v err=%v", cells, err)
	}

	// PolygonToCells with a small outer loop and huge res-15 hole triggers ErrCellLimitExceeded in hole estimateLoopSteps.
	smallOuter := [][2]float64{{0, 0}, {0, 0.01}, {0.01, 0}}
	hugeHole := [][2]float64{{-50, -50}, {-50, 50}, {50, 50}, {50, -50}}
	if _, err := PolygonToCells(smallOuter, [][][2]float64{hugeHole}, 15); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge res-15 hole, got %v", err)
	}

	// BBoxToCells point box (topLat == bottomLat && leftLon == rightLon).
	ptCells, err := BBoxToCells(37.7749, -122.4194, 37.7749, -122.4194, 5)
	if err != nil || len(ptCells) != 1 {
		t.Fatalf("expected single cell for point bbox, got len=%d err=%v", len(ptCells), err)
	}
	wantPt, _ := LatLonToCell(37.7749, -122.4194, 5)
	if ptCells[0] != wantPt {
		t.Fatalf("expected cell %x, got %x", wantPt, ptCells[0])
	}

	// BBoxToCells clamping topLat > 90 and bottomLat < -90, plus global box res >= 5 error.
	if _, err := BBoxToCells(95, -180, -95, 180, 5); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for global box at res 5, got %v", err)
	}
	clampedCells, err := BBoxToCells(95, -10, -95, 10, 0)
	if err != nil || len(clampedCells) == 0 {
		t.Fatalf("expected clamped bbox at res 0 to succeed, got len=%d err=%v", len(clampedCells), err)
	}

	// BBoxToCells transmeridian box and sub-cell box.
	transCells, err := BBoxToCells(0.05, 179.95, -0.05, -179.95, 3)
	if err != nil || len(transCells) == 0 {
		t.Fatalf("expected transmeridian BBoxToCells to return cells, got len=%d err=%v", len(transCells), err)
	}
	// BBoxToCells chunked box (dlon > 60) at low res and budget overflow at high res.
	wideCells, err := BBoxToCells(5, -100, -5, 100, 1)
	if err != nil || len(wideCells) == 0 {
		t.Fatalf("expected wide BBoxToCells at res 1 to succeed, got len=%d err=%v", len(wideCells), err)
	}
	if _, err := BBoxToCells(5, -100, -5, 100, 12); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for wide BBoxToCells at res 12, got %v", err)
	}

	// PolygonIntersectingCells uncovered branches: <3 vertices, huge outer, huge hole, and hole loop traversal.
	if cells, err := PolygonIntersectingCells([][2]float64{{0, 0}, {0, 1}}, nil, 3); err != nil || cells != nil {
		t.Fatalf("expected nil,nil for <3 vertices PolygonIntersectingCells, got %v err=%v", cells, err)
	}
	if _, err := PolygonIntersectingCells([][2]float64{{-50, -50}, {-50, 50}, {50, 50}, {50, -50}}, nil, 15); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge outer PolygonIntersectingCells at res 15, got %v", err)
	}
	if _, err := PolygonIntersectingCells(smallOuter, [][][2]float64{hugeHole}, 15); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for huge hole PolygonIntersectingCells at res 15, got %v", err)
	}
	outer := [][2]float64{{37.70, -122.50}, {37.70, -122.35}, {37.82, -122.35}, {37.82, -122.50}}
	innerHole := [][2]float64{{37.74, -122.45}, {37.74, -122.40}, {37.78, -122.40}, {37.78, -122.45}}
	icells, err := PolygonIntersectingCells(outer, [][][2]float64{innerHole}, 4)
	if err != nil || len(icells) == 0 {
		t.Fatalf("expected PolygonIntersectingCells with hole at res 4 to return cells, got len=%d err=%v", len(icells), err)
	}
}

func TestRound77CellBoundariesOverlapInterior(t *testing.T) {
	t.Parallel()

	// Short rings (< 3 vertices) return false.
	tri := [][2]float64{{0, 0}, {0, 1}, {1, 0}}
	if cellBoundariesOverlapInterior([][2]float64{{0, 0}, {0, 1}}, tri) {
		t.Fatalf("expected false when cellA has < 3 vertices")
	}
	if cellBoundariesOverlapInterior(tri, [][2]float64{{0, 0}}) {
		t.Fatalf("expected false when cellB has < 3 vertices")
	}

	// Degenerate zero-edge-length ring (minEdgeLen returns 0).
	degen := [][2]float64{{0.2, 0.2}, {0.2, 0.2}, {0.2, 0.2}}
	if !cellBoundariesOverlapInterior(degen, tri) {
		t.Fatalf("expected degenerate point inside tri to overlap")
	}

	// Antimeridian shift: cellA around +179.5, cellB around -179.5 (overlapping via +/-360 shift).
	cellA := [][2]float64{{0, 179.0}, {0, 181.0}, {1, 181.0}, {1, 179.0}}
	cellB := [][2]float64{{0.2, -179.8}, {0.2, -179.2}, {0.8, -179.2}, {0.8, -179.8}}
	if !cellBoundariesOverlapInterior(cellA, cellB) {
		t.Fatalf("expected antimeridian-shifted overlapping boxes to return true")
	}
	// Opposite shift direction (cellB at +179.5, cellA at -179.5).
	if !cellBoundariesOverlapInterior(cellB, cellA) {
		t.Fatalf("expected reverse antimeridian-shifted overlapping boxes to return true")
	}

	// Crossing "+" bars: no vertex or midpoint of either polygon lies strictly inside the other,
	// yet edges cross strictly in the interior.
	vertBar := [][2]float64{{-1, -0.2}, {-1, 0.2}, {1, 0.2}, {1, -0.2}}
	horizBar := [][2]float64{{-0.2, -1}, {0.2, -1}, {0.2, 1}, {-0.2, 1}}
	if !cellBoundariesOverlapInterior(vertBar, horizBar) {
		t.Fatalf("expected crossing + bars to overlap interiors via edge intersection")
	}

	// Disjoint boxes return false.
	farBox := [][2]float64{{10, 10}, {10, 11}, {11, 11}, {11, 10}}
	if cellBoundariesOverlapInterior(vertBar, farBox) {
		t.Fatalf("expected disjoint boxes not to overlap")
	}
}

func TestRound77H3HelpersAndGeometryEdgeCases(t *testing.T) {
	t.Parallel()

	// posAngleRads negative tiny underflow branch (tmp >= twoPi after +twoPi) & constrainLng NaN/Inf.
	if got := posAngleRads(-1e-17); got < 0 || got >= twoPi {
		t.Fatalf("expected posAngleRads(-1e-17) in [0, 2pi), got %v", got)
	}
	if got := constrainLng(math.NaN()); !math.IsNaN(got) {
		t.Fatalf("expected NaN from constrainLng(NaN), got %v", got)
	}
	if got := constrainLng(math.Inf(-1)); !math.IsInf(got, -1) {
		t.Fatalf("expected -Inf from constrainLng(-Inf), got %v", got)
	}

	// geoToHex2d at exact face center (r < h3Epsilon) and hex2dToGeo substrate on Class III res.
	face, v := geoToHex2d(faceCenterGeo[0], 0)
	if face != 0 || v != (vec2d{}) {
		t.Fatalf("expected face 0 zero vec2d at faceCenterGeo[0], got face=%d v=%+v", face, v)
	}
	subGeo := hex2dToGeo(vec2d{x: 1.0, y: 0.5}, 0, 1, true)
	if math.IsNaN(subGeo.lat) || math.IsNaN(subGeo.lng) {
		t.Fatalf("expected valid geo from substrate hex2dToGeo, got %+v", subGeo)
	}

	// h3ToFaceIjk invalid baseCell.
	badBC := h3SetBaseCell(h3Init, numBaseCells)
	if _, err := h3ToFaceIjk(badBC); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for invalid base cell, got %v", err)
	}

	// zeroIndexDigits with start > end, CellToCenterChild error branches, iterCellsChildren invalid/zero.
	valid5, err := LatLonToCell(37.7749, -122.4194, 5)
	if err != nil {
		t.Fatalf("LatLonToCell failed: %v", err)
	}
	if got := zeroIndexDigits(valid5, 5, 3); got != valid5 {
		t.Fatalf("expected zeroIndexDigits(start>end) to be identity, got %x vs %x", got, valid5)
	}
	if _, err := CellToCenterChild(0, 5); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for CellToCenterChild(0,5), got %v", err)
	}
	if _, err := CellToCenterChild(valid5, 3); !errors.Is(err, ErrInvalidResolution) {
		t.Fatalf("expected ErrInvalidResolution for coarser child res, got %v", err)
	}
	if _, err := CellToCenterChild(valid5, MaxRes+1); !errors.Is(err, ErrInvalidResolution) {
		t.Fatalf("expected ErrInvalidResolution for > MaxRes, got %v", err)
	}
	itInvalid := iterInitParent(0, 1)
	if itInvalid.h != 0 || itInvalid.parentRes != -1 {
		t.Fatalf("expected empty iterator for h=0, got %+v", itInvalid)
	}
	itInvalid.step() // should be a safe no-op

	res0, err := LatLonToCell(0, 0, 0)
	if err != nil {
		t.Fatalf("LatLonToCell(0,0,0) failed: %v", err)
	}
	if _, err := CellToChildren(res0, 10); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for diff=10, got %v", err)
	}

	// h3NeighborRotations error paths.
	rot := 0
	if _, err := h3NeighborRotations(valid5, -1, &rot); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for dir=-1, got %v", err)
	}
	if _, err := h3NeighborRotations(badBC, iAxesDigit, &rot); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for bad baseCell, got %v", err)
	}
	badDigit := h3SetIndexDigit(valid5, 5, invalidDigit)
	if _, err := h3NeighborRotations(badDigit, iAxesDigit, &rot); !errors.Is(err, ErrInvalidCell) {
		t.Fatalf("expected ErrInvalidCell for invalid digit, got %v", err)
	}

	// gridDiskBFS & gridDiskUnsafe edge cases.
	if got := gridDiskBFS(valid5, 1, 0); got != nil {
		t.Fatalf("expected nil for limit<=0 in gridDiskBFS, got %v", got)
	}
	if got := gridDiskBFS(valid5, 3, 4); got != nil {
		t.Fatalf("expected nil when BFS hits limit=4, got len=%d", len(got))
	}
	pents := getPentagons(2)
	if got, ok := gridDiskUnsafe(pents[0], 1); ok || got != nil {
		t.Fatalf("expected gridDiskUnsafe to reject pentagon")
	}
	if got, ok := gridDiskUnsafe(valid5, 600); ok || got != nil {
		t.Fatalf("expected gridDiskUnsafe to reject excessive k=600")
	}

	// hexRadiusKm(0), bboxFromLoop(nil), unwrapPolygonAround(nil, 0).
	if r := hexRadiusKm(0); r != 0 {
		t.Fatalf("expected 0 from hexRadiusKm(0), got %v", r)
	}
	if b := bboxFromLoop(nil); b != (geoBBox{}) {
		t.Fatalf("expected zero geoBBox for nil loop, got %+v", b)
	}
	if u := unwrapPolygonAround(nil, 0); u != nil {
		t.Fatalf("expected nil from unwrapPolygonAround(nil, 0), got %v", u)
	}

	// pointInsideLoop exact vertex lat & lng perturbation branches.
	square := loopToRads([][2]float64{{0, 0}, {0, 1}, {1, 1}, {1, 0}})
	sqBox := bboxFromLoop(square)
	if !pointInsideLoop(square, sqBox, latLng{lat: degsToRads(0.5), lng: degsToRads(0.5)}) {
		t.Fatalf("expected center inside square")
	}
	// Exact lat == a.lat (0) and lng == aLng (0).
	_ = pointInsideLoop(square, sqBox, latLng{lat: 0, lng: 0})

	// segmentsIntersectDeg o2==0 and o4==0 endpoint-on-segment cases.
	if !segmentsIntersectDeg(0, 0, 2, 2, 0, 1, 2, 2) {
		t.Fatalf("expected o2==0 endpoint (2,2) on segment to return true")
	}
	if !segmentsIntersectDeg(0, 1, 2, 2, 0, 0, 2, 2) {
		t.Fatalf("expected o4==0 endpoint (2,2) on segment to return true")
	}

	// cellEdgesIntersectLoops with short cellVerts / short ring.
	if cellEdgesIntersectLoops(0, [][2]float64{{0, 0}, {0, 1}}, [][2]float64{{0, 0}, {1, 1}, {1, 0}}, nil) {
		t.Fatalf("expected false for <3 cellVerts")
	}
	if cellEdgesIntersectLoops(0, [][2]float64{{0, 0}, {0, 1}, {1, 0}}, [][2]float64{{0, 0}}, nil) {
		t.Fatalf("expected false for <2 outer ring")
	}
	for _, p := range getPentagons(2) {
		if disk := GridDisk(p, 2); len(disk) == 0 {
			t.Fatalf("expected non-empty GridDisk around pentagon %x", p)
		}
	}
	for _, p := range getPentagons(3) {
		rot := 0
		for dir := kAxesDigit; dir <= ijAxesDigit; dir++ {
			_, _ = h3NeighborRotations(p, dir, &rot)
		}
	}
}
