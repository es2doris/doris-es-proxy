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

func FuzzRound82_BBoxAndPolygonToCells(f *testing.F) {
	f.Add(37.7, -122.5, 37.8, -122.4, 7, 6)
	f.Add(-90.0, -180.0, 90.0, 180.0, 12, 5)
	f.Add(0.0, 179.0, 10.0, -179.0, 8, 12)
	f.Add(85.0, -179.5, -85.0, 179.5, 1, 1)
	f.Add(math.NaN(), 0.0, 1.0, 1.0, 3, 20)
	f.Fuzz(func(t *testing.T, lat1, lon1, lat2, lon2 float64, res, ghPrec int) {
		if math.IsNaN(lat1) || math.IsNaN(lon1) || math.IsNaN(lat2) || math.IsNaN(lon2) ||
			math.IsInf(lat1, 0) || math.IsInf(lon1, 0) || math.IsInf(lat2, 0) || math.IsInf(lon2, 0) {
			return
		}
		if res < 0 {
			res = 0
		}
		if res > 15 {
			res = 15
		}
		_, _ = BBoxToCells(lat1, lon1, lat2, lon2, res)
		ring := [][2]float64{{lon1, lat1}, {lon2, lat1}, {lon2, lat2}, {lon1, lat2}, {lon1, lat1}}
		_, _ = PolygonToCells(ring, nil, res)
		_, _ = PolygonIntersectingCells(ring, nil, res)
		gh := EncodeGeohash(lat1, lon1, ghPrec)
		if gh != "" {
			_, _, _, _, _ = DecodeGeohashBBox(gh)
		}
	})
}
