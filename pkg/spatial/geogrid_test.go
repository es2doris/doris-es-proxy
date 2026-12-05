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

func TestDecodeGeohashBBox(t *testing.T) {
	t.Parallel()
	latMin, latMax, lonMin, lonMax, ok := DecodeGeohashBBox(" u09tun ")
	if !ok {
		t.Fatal("expected valid geohash decode")
	}
	if latMin >= latMax || lonMin >= lonMax || latMin < 48.8 || latMax > 48.9 || lonMin < 2.25 || lonMax > 2.35 {
		t.Fatalf("unexpected Paris bbox: lat=[%v,%v] lon=[%v,%v]", latMin, latMax, lonMin, lonMax)
	}

	latMinU, latMaxU, lonMinU, lonMaxU, okU := DecodeGeohashBBox("U09TUN")
	if !okU || latMinU != latMin || latMaxU != latMax || lonMinU != lonMin || lonMaxU != lonMax {
		t.Fatalf("expected case-insensitive geohash match, got ok=%v", okU)
	}

	// Single-char corner cell ("0" covers bottom-left bit pattern)
	lMin, lMax, gMin, gMax, ok0 := DecodeGeohashBBox("0")
	if !ok0 || lMin != -90 || gMin != -180 || lMax >= 0 || gMax >= 0 {
		t.Fatalf("unexpected bbox for '0': [%v,%v] [%v,%v] ok=%v", lMin, lMax, gMin, gMax, ok0)
	}

	for _, bad := range []string{"", "   ", "abc!def", "a"} {
		if _, _, _, _, badOK := DecodeGeohashBBox(bad); badOK {
			t.Fatalf("expected DecodeGeohashBBox(%q) to fail", bad)
		}
	}
}

func TestDecodeGeotileBounds(t *testing.T) {
	t.Parallel()
	top, left, bot, right, z, x, y, ok := DecodeGeotileBounds("0/0/0")
	if !ok || z != 0 || x != 0 || y != 0 {
		t.Fatalf("expected valid zoom-0 tile, got z=%d x=%d y=%d ok=%v", z, x, y, ok)
	}
	if left != -180 || right != 180 || math.Abs(top-85.05112878) > 1e-6 || math.Abs(bot+85.05112878) > 1e-6 {
		t.Fatalf("unexpected world tile bounds: top=%v left=%v bot=%v right=%v", top, left, bot, right)
	}

	top2, left2, bot2, right2, z2, x2, y2, ok2 := DecodeGeotileBounds(" 2/1/1 ")
	if !ok2 || z2 != 2 || x2 != 1 || y2 != 1 {
		t.Fatalf("expected valid 2/1/1 tile, got z=%d x=%d y=%d ok=%v", z2, x2, y2, ok2)
	}
	if left2 != -90 || right2 != 0 || top2 <= bot2 || bot2 < 0 {
		t.Fatalf("unexpected 2/1/1 bounds: top=%v left=%v bot=%v right=%v", top2, left2, bot2, right2)
	}

	for _, bad := range []string{"", "1/2", "1/2/3/4", "a/0/0", "0/a/0", "0/0/a", "-1/0/0", "30/0/0", "1/2/0", "1/0/2", "1/-1/0", "1/0/-1"} {
		if _, _, _, _, _, _, _, badOK := DecodeGeotileBounds(bad); badOK {
			t.Fatalf("expected DecodeGeotileBounds(%q) to fail", bad)
		}
	}
}
