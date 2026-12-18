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
	"testing"
)

func TestRound82_SpatialAreaLimitAndEncodeGeohash(t *testing.T) {
	t.Parallel()

	bigOuter := [][2]float64{{-20, -20}, {-20, 20}, {20, 20}, {20, -20}}
	for _, tc := range []struct {
		name string
		fn   func() ([]uint64, error)
	}{
		{"PolygonToCells", func() ([]uint64, error) { return PolygonToCells(bigOuter, nil, 10) }},
		{"PolygonIntersectingCells", func() ([]uint64, error) { return PolygonIntersectingCells(bigOuter, nil, 10) }},
		{"BBoxToCells", func() ([]uint64, error) { return BBoxToCells(20, -20, -20, 20, 10) }},
	} {
		if _, err := tc.fn(); !errors.Is(err, ErrCellLimitExceeded) {
			t.Fatalf("%s expected ErrCellLimitExceeded, got %v", tc.name, err)
		}
	}

	// Thin diagonal bbox must NOT be falsely rejected by polygon area guard.
	thinDiag := [][2]float64{{0.0, 0.0}, {1.0, 1.0}, {1.05, 0.95}, {0.05, -0.05}}
	if cells, err := PolygonToCells(thinDiag, nil, 8); err != nil || len(cells) == 0 {
		t.Fatalf("thin diagonal polygon should succeed at res 8, err=%v len=%d", err, len(cells))
	}

	if got := EncodeGeohash(40.7128, -74.0060, 5); got != "dr5re" {
		t.Fatalf("EncodeGeohash(40.7128, -74.0060, 5) = %q, want dr5re", got)
	}
	if got := EncodeGeohash(0, 0, 0); len(got) != 1 {
		t.Fatalf("expected precision clamp min 1, got %q", got)
	}
	if got := EncodeGeohash(0, 0, 20); len(got) != 12 {
		t.Fatalf("expected precision clamp max 12, got %q", got)
	}
}
