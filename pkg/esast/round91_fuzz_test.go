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

package esast

import (
	"encoding/json"
	"testing"
)

func FuzzRound91_GeoShapeCirclePipelineAggUnitAndRuntimeMappings(f *testing.F) {
	f.Add(`{"query":{"geo_shape":{"loc":{"shape":{"type":"circle","coordinates":[1.0,2.0],"radius":"5km"}}}}}`)
	f.Add(`{"aggs":{"h":{"date_histogram":{"field":"ts","calendar_interval":"hour"},"aggs":{"c":{"sum":{"field":"x"}},"d":{"derivative":{"buckets_path":"c","unit":"minute"}}}}}}`)
	f.Add(`{"runtime_mappings":{"rt_kw":{"type":"keyword","script":{"source":"emit('a')"}}},"query":{"term":{"rt_kw":"a"}}}`)
	f.Add(`{"query":{"geo_distance":{"distance":"1km","loc":"POINT Z (-73.98 40.75 10)"}}}`)
	f.Add(`{"query":{"geo_distance":{"distance":"1km","loc":"ſoint (1 2)"}}}`)
	f.Add(`{"query":{"geo_distance":{"distance":"2km","loc":"point (10 20)"}}}`)
	f.Add(`{"aggs":{"r":{"range":{"field":"x","ranges":[{"to":10},{"from":10}]}}},"runtime_mappings":{"rt_geo":{"type":"geo_point"}}}`)

	f.Fuzz(func(_ *testing.T, raw string) {
		if len(raw) > 8192 {
			return
		}
		var req SearchRequest
		_ = json.Unmarshal([]byte(raw), &req)
		_ = req.EffectiveAggs()
		_, _, _ = ParseGeoPoint(raw)
		if req.Query != nil && req.Query.GeoDistance != nil {
			_, _, _ = ParseGeoPoint(req.Query.GeoDistance.Field)
			_, _, _ = ParseGeoDistanceMeters(req.Query.GeoDistance.Distance)
		}
	})
}
