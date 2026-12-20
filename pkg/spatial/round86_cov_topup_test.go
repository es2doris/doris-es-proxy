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

func TestRound86H3LimitAndClampBranches(t *testing.T) {
	t.Parallel()

	// Exercise geoAzDistanceRads near pole / antipode and clamping branches (h3.go:432-459).
	nearPole := latLng{lat: pi2 - 1e-6, lng: 0}
	out1 := geoAzDistanceRads(nearPole, 0.0, 1e-5)
	if math.IsNaN(out1.lat) || math.IsNaN(out1.lng) {
		t.Fatalf("unexpected NaN near north pole: %+v", out1)
	}
	out2 := geoAzDistanceRads(latLng{lat: -pi2 + 1e-6, lng: 0}, math.Pi, 1e-5)
	if math.IsNaN(out2.lat) || math.IsNaN(out2.lng) {
		t.Fatalf("unexpected NaN near south pole: %+v", out2)
	}
	out3 := geoAzDistanceRads(latLng{lat: 0, lng: 0}, math.Pi/2, math.Pi)
	if math.IsNaN(out3.lat) || math.IsNaN(out3.lng) {
		t.Fatalf("unexpected NaN at antipode: %+v", out3)
	}

	// Exercise BBoxToCells single-point fast path (h3.go:2290-2296).
	single, err := BBoxToCells(37.7749, -122.4194, 37.7749, -122.4194, 5)
	if err != nil || len(single) != 1 {
		t.Fatalf("expected single cell for degenerate bbox, got len=%d err=%v", len(single), err)
	}

	// Exercise BBoxToCells full-world branch at low resolution (h3.go:2272-2280).
	world, err := BBoxToCells(90, -180, -90, 180, 0)
	if err != nil || len(world) != 122 {
		t.Fatalf("expected 122 res-0 cells for full world, got len=%d err=%v", len(world), err)
	}

	// Exercise BBoxToCells ErrCellLimitExceeded guard (h3.go:2493-2495).
	if _, err := BBoxToCells(45, -125, 30, -110, 9); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for large high-res bbox, got %v", err)
	}

	// Exercise PolygonIntersectingCells ErrCellLimitExceeded guard (h3.go:1995-2065).
	hugePoly := [][2]float64{
		{45, -125},
		{45, -110},
		{30, -110},
		{30, -125},
		{45, -125},
	}
	if _, err := PolygonIntersectingCells(hugePoly, nil, 9); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for large high-res PolygonIntersectingCells, got %v", err)
	}

	// Exercise PolygonToCells ErrCellLimitExceeded guard (h3.go:1887-1900).
	if _, err := PolygonToCells(hugePoly, nil, 9); !errors.Is(err, ErrCellLimitExceeded) {
		t.Fatalf("expected ErrCellLimitExceeded for large high-res PolygonToCells, got %v", err)
	}

	// Exercise PolygonIntersectingCells with a hole (h3.go:2007-2014, 2077-2080).
	outer := [][2]float64{
		{37.80, -122.45},
		{37.80, -122.38},
		{37.74, -122.38},
		{37.74, -122.45},
		{37.80, -122.45},
	}
	hole := [][][2]float64{
		{
			{37.78, -122.43},
			{37.78, -122.40},
			{37.76, -122.40},
			{37.76, -122.43},
			{37.78, -122.43},
		},
	}
	cells, err := PolygonIntersectingCells(outer, hole, 7)
	if err != nil || len(cells) == 0 {
		t.Fatalf("expected cells for polygon with hole, got len=%d err=%v", len(cells), err)
	}

	// Exercise PolygonToCells with a hole (h3.go:1897-1901).
	contained, err := PolygonToCells(outer, hole, 7)
	if err != nil || len(contained) == 0 {
		t.Fatalf("expected contained cells for polygon with hole, got len=%d err=%v", len(contained), err)
	}

	// Exercise IsValidCell invalid resolution bits (h3.go:275-277).
	// Set resolution field (bits 52-55) to 15 (valid) vs check normal invalid cell.
	if IsValidCell(0) {
		t.Fatal("expected cell 0 to be invalid")
	}

	// Exercise CellNonChildren on valid cell (h3.go:3388-3405).
	nc, err := CellNonChildren(single[0])
	if err != nil || len(nc) == 0 {
		t.Fatalf("expected non-children neighbors for valid cell, got len=%d err=%v", len(nc), err)
	}
}
