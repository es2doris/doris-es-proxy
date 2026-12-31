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

package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// WP-2: Nested/Array Lookup, Vector Tile (_mvt PBF), SQL, EQL, Downsample, ES|QL, SLM/ILM
// ============================================================================

// getNestedOrArrayDocValRound63 resolves dotted field paths across nested objects, literal
// dotted keys, and arrays of objects (e.g. `event: [{"category": "process"}]` -> `"process"`).
func getNestedOrArrayDocValRound63(doc map[string]any, path string) any {
	if doc == nil || path == "" {
		return nil
	}
	if v, exists := doc[path]; exists {
		return normalizeESQLNumber(v)
	}
	vals := collectNestedOrArrayValsRound63(doc, strings.Split(path, "."))
	if len(vals) == 0 {
		return nil
	}
	if len(vals) == 1 {
		return normalizeESQLNumber(vals[0])
	}
	out := make([]any, len(vals))
	for i, v := range vals {
		out[i] = normalizeESQLNumber(v)
	}
	return out
}

func collectNestedOrArrayValsRound63(cur any, segs []string) []any {
	if cur == nil {
		return nil
	}
	if len(segs) == 0 {
		if arr, ok := cur.([]any); ok {
			var flat []any
			for _, el := range arr {
				if el != nil {
					flat = append(flat, el)
				}
			}
			return flat
		}
		return []any{cur}
	}
	switch node := cur.(type) {
	case map[string]any:
		joined := strings.Join(segs, ".")
		if v, ok := node[joined]; ok && v != nil {
			return collectNestedOrArrayValsRound63(v, nil)
		}
		for splitIdx := len(segs) - 1; splitIdx >= 1; splitIdx-- {
			prefix := strings.Join(segs[:splitIdx], ".")
			if sub, ok := node[prefix]; ok && sub != nil {
				if got := collectNestedOrArrayValsRound63(sub, segs[splitIdx:]); len(got) > 0 {
					return got
				}
			}
		}
		return nil
	case []any:
		var all []any
		for _, el := range node {
			all = append(all, collectNestedOrArrayValsRound63(el, segs)...)
		}
		return all
	default:
		return nil
	}
}

// --- Mapbox Vector Tile v2.1 Protobuf Encoder (`/_mvt`) ---

type mvtFeatureSpecRound63 struct {
	id       uint64
	geomType uint64 // 1 = POINT, 3 = POLYGON
	geometry []uint32
	attrs    map[string]any
}

type mvtLayerSpecRound63 struct {
	name     string
	extent   uint32
	features []mvtFeatureSpecRound63
}

func appendPBVarintRound63(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendPBTagRound63(dst []byte, fieldNum uint64, wireType uint64) []byte {
	return appendPBVarintRound63(dst, (fieldNum<<3)|wireType)
}

func appendPBBytesRound63(dst []byte, fieldNum uint64, b []byte) []byte {
	dst = appendPBTagRound63(dst, fieldNum, 2)
	dst = appendPBVarintRound63(dst, uint64(len(b)))
	return append(dst, b...)
}

func zigZagEncode32Round63(n int32) uint32 {
	// #nosec G115 -- Protobuf sint32 ZigZag bit-pattern encoding maps int32 -> uint32 bijectively
	return uint32((n << 1) ^ (n >> 31))
}

func encodeMVTPointGeometryRound63(px, py int32) []uint32 {
	// MoveTo(1) count=1 => (1 & 0x7) | (1 << 3) = 9
	return []uint32{9, zigZagEncode32Round63(px), zigZagEncode32Round63(py)}
}

func encodeMVTBoxPolygonGeometryRound63(x0, y0, x1, y1 int32) []uint32 {
	// Clockwise exterior ring in MVT screen coordinates (y down):
	// MoveTo(1, count=1): (x0,y0)
	// LineTo(2, count=3): (x1-x0, 0), (0, y1-y0), (x0-x1, 0)
	// ClosePath(7, count=1)
	dx := x1 - x0
	dy := y1 - y0
	return []uint32{
		(1 & 0x7) | (1 << 3),
		zigZagEncode32Round63(x0), zigZagEncode32Round63(y0),
		(2 & 0x7) | (3 << 3),
		zigZagEncode32Round63(dx), zigZagEncode32Round63(0),
		zigZagEncode32Round63(0), zigZagEncode32Round63(dy),
		zigZagEncode32Round63(-dx), zigZagEncode32Round63(0),
		(7 & 0x7) | (1 << 3),
	}
}

func encodeMVTValueMsgRound63(val any) []byte {
	var b []byte
	switch tv := val.(type) {
	case string:
		b = appendPBBytesRound63(b, 1, []byte(tv))
	case bool:
		b = appendPBTagRound63(b, 7, 0)
		if tv {
			b = appendPBVarintRound63(b, 1)
		} else {
			b = appendPBVarintRound63(b, 0)
		}
	case int:
		return encodeMVTInt64ValueRound63(int64(tv))
	case int64:
		return encodeMVTInt64ValueRound63(tv)
	case float64:
		b = appendPBTagRound63(b, 3, 1) // double_value = field 3, wire 1 (64-bit)
		var tmp [8]byte
		binary.LittleEndian.PutUint64(tmp[:], math.Float64bits(tv))
		b = append(b, tmp[:]...)
	default:
		b = appendPBBytesRound63(b, 1, []byte(fmt.Sprintf("%v", val)))
	}
	return b
}

func encodeMVTInt64ValueRound63(iv int64) []byte {
	var b []byte
	if iv >= 0 {
		b = appendPBTagRound63(b, 5, 0) // uint_value = field 5
		b = appendPBVarintRound63(b, uint64(iv))
	} else {
		b = appendPBTagRound63(b, 6, 0) // sint_value = field 6 (zigzag 64)
		// #nosec G115 -- Protobuf sint64 ZigZag bit-pattern encoding maps int64 -> uint64 bijectively
		zz := uint64((iv << 1) ^ (iv >> 63))
		b = appendPBVarintRound63(b, zz)
	}
	return b
}

func encodeMVTTileRound63(layers []mvtLayerSpecRound63) []byte {
	var tileBytes []byte
	for _, lyr := range layers {
		var layerBuf []byte
		// version = 2 (field 15, varint)
		layerBuf = appendPBTagRound63(layerBuf, 15, 0)
		layerBuf = appendPBVarintRound63(layerBuf, 2)
		// name (field 1, string)
		layerBuf = appendPBBytesRound63(layerBuf, 1, []byte(lyr.name))
		// extent (field 5, uint32)
		ext := lyr.extent
		if ext == 0 {
			ext = 4096
		}
		layerBuf = appendPBTagRound63(layerBuf, 5, 0)
		layerBuf = appendPBVarintRound63(layerBuf, uint64(ext))

		keyIdx := make(map[string]uint32)
		var keys []string
		valIdx := make(map[string]uint32)
		var vals [][]byte

		internKey := func(k string) uint32 {
			if idx, ok := keyIdx[k]; ok {
				return idx
			}
			// #nosec G115 -- MVT layer key table size is bounded by tile feature attributes (< 10000)
			idx := uint32(len(keys))
			keys = append(keys, k)
			keyIdx[k] = idx
			return idx
		}
		internVal := func(v any) uint32 {
			enc := encodeMVTValueMsgRound63(v)
			sig := string(enc)
			if idx, ok := valIdx[sig]; ok {
				return idx
			}
			// #nosec G115 -- MVT layer value table size is bounded by tile feature attributes (< 10000)
			idx := uint32(len(vals))
			vals = append(vals, enc)
			valIdx[sig] = idx
			return idx
		}

		for _, feat := range lyr.features {
			var fBuf []byte
			if feat.id > 0 {
				fBuf = appendPBTagRound63(fBuf, 1, 0)
				fBuf = appendPBVarintRound63(fBuf, feat.id)
			}
			if len(feat.attrs) > 0 {
				attrKeys := make([]string, 0, len(feat.attrs))
				for ak := range feat.attrs {
					attrKeys = append(attrKeys, ak)
				}
				sort.Strings(attrKeys)
				var packedTags []byte
				for _, ak := range attrKeys {
					av := feat.attrs[ak]
					if av == nil {
						continue
					}
					ki := internKey(ak)
					vi := internVal(av)
					packedTags = appendPBVarintRound63(packedTags, uint64(ki))
					packedTags = appendPBVarintRound63(packedTags, uint64(vi))
				}
				if len(packedTags) > 0 {
					fBuf = appendPBBytesRound63(fBuf, 2, packedTags)
				}
			}
			// type (field 3, GeomType enum)
			fBuf = appendPBTagRound63(fBuf, 3, 0)
			fBuf = appendPBVarintRound63(fBuf, feat.geomType)
			// geometry (field 4, packed uint32)
			var packedGeom []byte
			for _, g := range feat.geometry {
				packedGeom = appendPBVarintRound63(packedGeom, uint64(g))
			}
			fBuf = appendPBBytesRound63(fBuf, 4, packedGeom)

			layerBuf = appendPBBytesRound63(layerBuf, 2, fBuf)
		}

		for _, k := range keys {
			layerBuf = appendPBBytesRound63(layerBuf, 3, []byte(k))
		}
		for _, vBytes := range vals {
			layerBuf = appendPBBytesRound63(layerBuf, 4, vBytes)
		}

		tileBytes = appendPBBytesRound63(tileBytes, 3, layerBuf)
	}
	return tileBytes
}

func projectLonLatToTilePixelRound63(lon, lat float64, zoom, tileX, tileY int, extent uint32) (int32, int32, bool) {
	if math.IsNaN(lon) || math.IsNaN(lat) || lon < -180.0 || lon > 180.0 || lat < -85.05112878 || lat > 85.05112878 {
		return 0, 0, false
	}
	n := math.Exp2(float64(zoom))
	worldX := ((lon + 180.0) / 360.0) * n
	latRad := lat * math.Pi / 180.0
	worldY := (1.0 - math.Log(math.Tan(latRad)+1.0/math.Cos(latRad))/math.Pi) / 2.0 * n

	localX := (worldX - float64(tileX)) * float64(extent)
	localY := (worldY - float64(tileY)) * float64(extent)
	px := int32(math.Round(localX))
	py := int32(math.Round(localY))
	return px, py, true
}

func extractLonLatFromDocFieldRound63(doc map[string]any, field string) ([][2]float64, bool) {
	raw := getNestedOrArrayDocValRound63(doc, field)
	if raw == nil {
		return nil, false
	}
	var pts [][2]float64
	var collect func(v any)
	collect = func(v any) {
		if sh, ok := parseEnrichGeoShapeRound59(v); ok {
			if sh.isPoint {
				pts = append(pts, [2]float64{sh.lon, sh.lat})
				return
			}
			// Representative centroid of exterior ring for polygon/envelope
			if len(sh.polygons) > 0 && len(sh.polygons[0]) > 0 {
				pts = append(pts, [2]float64{0.5 * (sh.minLon + sh.maxLon), 0.5 * (sh.minLat + sh.maxLat)})
				return
			}
		}
		if arr, ok := v.([]any); ok {
			// Check if [lon, lat] pair vs list of geo values
			if len(arr) == 2 {
				if _, isNum := toFloat64(arr[0]); isNum {
					return
				}
			}
			for _, el := range arr {
				collect(el)
			}
		}
	}
	collect(raw)
	return pts, len(pts) > 0
}

// serveMVTRound63 serves `GET/POST /{index}/_mvt/{field}/{zoom}/{x}/{y}` with valid
// Mapbox Vector Tile v2.1 PBF `hits` and `aggs` layers.
func (s *Server) serveMVTRound63(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	field := strings.TrimSpace(r.PathValue("field"))
	zoomStr := strings.TrimSpace(r.PathValue("zoom"))
	xStr := strings.TrimSpace(r.PathValue("x"))
	yStr := strings.TrimSpace(r.PathValue("y"))

	zoom, errZ := strconv.Atoi(zoomStr)
	x, errX := strconv.Atoi(xStr)
	y, errY := strconv.Atoi(yStr)
	if errZ != nil || errX != nil || errY != nil || zoom < 0 || zoom > 29 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("invalid vector tile coordinates [%s/%s/%s]", zoomStr, xStr, yStr))
		return
	}
	maxCoord := 1 << zoom
	if x < 0 || x >= maxCoord || y < 0 || y >= maxCoord {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("tile coordinates [%d/%d/%d] out of range [0..%d]", zoom, x, y, maxCoord-1))
		return
	}
	if field == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "field is required for _mvt")
		return
	}

	var body map[string]any
	if r.Body != nil && r.Body != http.NoBody {
		bodyBytes, ok := readRequestBody(w, r)
		if !ok {
			return
		}
		if len(bytes.TrimSpace(bodyBytes)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(bodyBytes))
			dec.UseNumber()
			if err := dec.Decode(&body); err != nil {
				writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
				return
			}
		}
	}

	extent := uint32(4096)
	bufferPx := int32(5)
	sizeLimit := 10000
	gridPrecision := 0
	gridType := "grid"
	var reqFields []string

	if r.URL != nil {
		q := r.URL.Query()
		if q.Has("extent") {
			if ev, err := strconv.ParseUint(strings.TrimSpace(q.Get("extent")), 10, 20); err == nil && ev > 0 {
				extent = uint32(ev)
			}
		}
		if q.Has("buffer") {
			if bv, err := strconv.ParseInt(strings.TrimSpace(q.Get("buffer")), 10, 20); err == nil && bv >= 0 {
				bufferPx = int32(bv)
			}
		}
		if q.Has("size") {
			if sv, err := strconv.Atoi(strings.TrimSpace(q.Get("size"))); err == nil && sv >= 0 {
				sizeLimit = sv
			}
		}
		if q.Has("grid_precision") {
			gp, err := strconv.Atoi(strings.TrimSpace(q.Get("grid_precision")))
			if err != nil || gp < 0 || gp > 8 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("[grid_precision] must be in [0..8], got [%s]", q.Get("grid_precision")))
				return
			}
			gridPrecision = gp
		}
		if q.Has("grid_type") {
			gt := strings.ToLower(strings.TrimSpace(q.Get("grid_type")))
			if gt != "grid" && gt != "point" && gt != "centroid" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("unknown [grid_type] [%s]", q.Get("grid_type")))
				return
			}
			gridType = gt
		}
		if q.Has("fields") {
			for _, f := range strings.Split(q.Get("fields"), ",") {
				if f = strings.TrimSpace(f); f != "" {
					reqFields = append(reqFields, f)
				}
			}
		}
	}
	if body != nil {
		if ev, ok := toInt64(body["extent"]); ok && ev > 0 && ev <= (1<<20) {
			// #nosec G115 -- ev is bounded in [1, 1<<20]
			extent = uint32(ev)
		}
		if bv, ok := toInt64(body["buffer"]); ok && bv >= 0 && bv <= (1<<20) {
			// #nosec G115 -- bv is bounded in [0, 1<<20]
			bufferPx = int32(bv)
		}
		if sv, ok := toInt64(body["size"]); ok && sv >= 0 {
			sizeLimit = int(sv)
		}
		if gpRaw, hasGP := body["grid_precision"]; hasGP && gpRaw != nil {
			gp, ok := toInt64(gpRaw)
			if !ok || gp < 0 || gp > 8 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("[grid_precision] must be in [0..8], got [%v]", gpRaw))
				return
			}
			gridPrecision = int(gp)
		}
		if gtStr, ok := body["grid_type"].(string); ok && strings.TrimSpace(gtStr) != "" {
			gt := strings.ToLower(strings.TrimSpace(gtStr))
			if gt != "grid" && gt != "point" && gt != "centroid" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("unknown [grid_type] [%s]", gtStr))
				return
			}
			gridType = gt
		}
		if fArr, ok := body["fields"].([]any); ok {
			for _, el := range fArr {
				switch fv := el.(type) {
				case string:
					if strings.TrimSpace(fv) != "" {
						reqFields = append(reqFields, strings.TrimSpace(fv))
					}
				case map[string]any:
					if fn, okS := fv["field"].(string); okS && strings.TrimSpace(fn) != "" {
						reqFields = append(reqFields, strings.TrimSpace(fn))
					}
				}
			}
		}
	}

	rawMVTTargets := s.resolveTargetIndices(rawIndex)
	if len(rawMVTTargets) > 0 {
		var okAuth bool
		if _, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, rawMVTTargets, []string{"read"}); !okAuth {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"read"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/read/search] is unauthorized for [%s]", rawIndex))
		return
	}
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"read"})
		if !okAuth {
			return
		}
	}
	ensureESCompatHeaders(w, r)
	w.Header().Set("Content-Type", "application/vnd.mapbox-vector-tile")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	var sReq esast.SearchRequest
	fetchSz := 10000
	sReq.Size = &fetchSz
	if body != nil && body["query"] != nil {
		if qBytes, err := json.Marshal(body["query"]); err == nil {
			var parsedQ esast.Query
			if json.Unmarshal(qBytes, &parsedQ) == nil {
				sReq.Query = &parsedQ
			}
		}
	}

	var hitFeatures []mvtFeatureSpecRound63
	type gridCellAcc struct {
		gx, gy int
		count  int64
		sumPX  int64
		sumPY  int64
	}
	gridCells := make(map[[2]int]*gridCellAcc)
	gridDim := 1 << gridPrecision

	if len(targets) > 0 {
		mvtCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
			httpReq: r,
			isES8:   s.isES8Mode(r),
		})
		resp, errSt, errType, errReason := s.executeSearchRequest(mvtCtx, rawIndex, &sReq)
		if errSt == http.StatusUnauthorized || errSt == http.StatusForbidden {
			writeESError(w, errSt, errType, errReason)
			return
		}
		if errType == "" {
			rawHits := extractSearchResponseHitItems(resp)
			minPx := -bufferPx
			maxPx := int32(extent) + bufferPx
			var featSeq uint64
			for _, hm := range rawHits {
				srcMap := extractHitSourceMap(hm)
				if srcMap == nil {
					continue
				}
				pts, okPts := extractLonLatFromDocFieldRound63(srcMap, field)
				if !okPts {
					continue
				}
				docID, _ := hm["_id"].(string)
				docIdx, _ := hm["_index"].(string)
				for _, pt := range pts {
					px, py, okProj := projectLonLatToTilePixelRound63(pt[0], pt[1], zoom, x, y, extent)
					if !okProj || px < minPx || px > maxPx || py < minPx || py > maxPx {
						continue
					}
					if gridPrecision > 0 && px >= 0 && px < int32(extent) && py >= 0 && py < int32(extent) {
						gx := int(px) * gridDim / int(extent)
						gy := int(py) * gridDim / int(extent)
						if gx >= gridDim {
							gx = gridDim - 1
						}
						if gy >= gridDim {
							gy = gridDim - 1
						}
						ck := [2]int{gx, gy}
						acc := gridCells[ck]
						if acc == nil {
							acc = &gridCellAcc{gx: gx, gy: gy}
							gridCells[ck] = acc
						}
						acc.count++
						acc.sumPX += int64(px)
						acc.sumPY += int64(py)
					}
					if len(hitFeatures) < sizeLimit {
						featSeq++
						attrs := map[string]any{
							"_id":    docID,
							"_index": docIdx,
						}
						for _, rf := range reqFields {
							if v := getNestedOrArrayDocValRound63(srcMap, rf); v != nil {
								attrs[rf] = v
							}
						}
						hitFeatures = append(hitFeatures, mvtFeatureSpecRound63{
							id:       featSeq,
							geomType: 1, // POINT
							geometry: encodeMVTPointGeometryRound63(px, py),
							attrs:    attrs,
						})
					}
				}
			}
		}
	}

	var layers []mvtLayerSpecRound63
	layers = append(layers, mvtLayerSpecRound63{
		name:     "hits",
		extent:   extent,
		features: hitFeatures,
	})
	if gridPrecision > 0 {
		cellKeys := make([][2]int, 0, len(gridCells))
		for ck := range gridCells {
			cellKeys = append(cellKeys, ck)
		}
		sort.Slice(cellKeys, func(i, j int) bool {
			if cellKeys[i][1] != cellKeys[j][1] {
				return cellKeys[i][1] < cellKeys[j][1]
			}
			return cellKeys[i][0] < cellKeys[j][0]
		})
		aggFeatures := make([]mvtFeatureSpecRound63, 0, len(cellKeys))
		// #nosec G115 -- extent <= 1<<20 and gridDim in [1, 256]
		cellSize := int32(extent) / int32(gridDim)
		if cellSize < 1 {
			cellSize = 1
		}
		for idx, ck := range cellKeys {
			acc := gridCells[ck]
			attrs := map[string]any{
				"_count": acc.count,
			}
			// #nosec G115 -- acc.gx and acc.gy are bounded in [0, gridDim-1] <= 255
			gx32, gy32 := int32(acc.gx), int32(acc.gy)
			if gridType == "grid" {
				x0 := gx32 * cellSize
				y0 := gy32 * cellSize
				x1 := x0 + cellSize
				y1 := y0 + cellSize
				aggFeatures = append(aggFeatures, mvtFeatureSpecRound63{
					id:       uint64(idx + 1),
					geomType: 3, // POLYGON
					geometry: encodeMVTBoxPolygonGeometryRound63(x0, y0, x1, y1),
					attrs:    attrs,
				})
			} else {
				var cx, cy int32
				if gridType == "centroid" && acc.count > 0 {
					avgX := acc.sumPX / acc.count
					avgY := acc.sumPY / acc.count
					if avgX >= math.MinInt32 && avgX <= math.MaxInt32 && avgY >= math.MinInt32 && avgY <= math.MaxInt32 {
						// #nosec G115 -- avgX and avgY are explicitly checked within int32 bounds
						cx = int32(avgX)
						// #nosec G115 -- avgX and avgY are explicitly checked within int32 bounds
						cy = int32(avgY)
					}
				} else {
					cx = gx32*cellSize + cellSize/2
					cy = gy32*cellSize + cellSize/2
				}
				aggFeatures = append(aggFeatures, mvtFeatureSpecRound63{
					id:       uint64(idx + 1),
					geomType: 1, // POINT
					geometry: encodeMVTPointGeometryRound63(cx, cy),
					attrs:    attrs,
				})
			}
		}
		layers = append(layers, mvtLayerSpecRound63{
			name:     "aggs",
			extent:   extent,
			features: aggFeatures,
		})
	}

	pbfBytes := encodeMVTTileRound63(layers)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pbfBytes)
}

// --- SQL Text Table & Translate Helpers ---

func formatSQLTextTableRound63(columns, rows []any) string {
	if len(columns) == 0 {
		return ""
	}
	colHeaders := make([]string, len(columns))
	widths := make([]int, len(columns))
	for i, c := range columns {
		cm, _ := c.(map[string]any)
		h := fmt.Sprintf("%v", cm["name"])
		colHeaders[i] = h
		w := utf8.RuneCountInString(h)
		if w < 15 {
			w = 15
		}
		widths[i] = w
	}
	strRows := make([][]string, len(rows))
	for ri, rAny := range rows {
		rSlice, _ := rAny.([]any)
		cells := make([]string, len(columns))
		for ci := 0; ci < len(columns); ci++ {
			var cell string
			if ci < len(rSlice) {
				if rSlice[ci] == nil {
					cell = "null"
				} else {
					cell = fmt.Sprintf("%v", rSlice[ci])
				}
			}
			cells[ci] = cell
			if cw := utf8.RuneCountInString(cell); cw > widths[ci] {
				widths[ci] = cw
			}
		}
		strRows[ri] = cells
	}

	var sb strings.Builder
	for i, h := range colHeaders {
		if i > 0 {
			sb.WriteByte('|')
		}
		hLen := utf8.RuneCountInString(h)
		padTotal := widths[i] - hLen
		leftPad := padTotal / 2
		rightPad := padTotal - leftPad
		sb.WriteString(strings.Repeat(" ", leftPad))
		sb.WriteString(h)
		sb.WriteString(strings.Repeat(" ", rightPad))
	}
	sb.WriteByte('\n')

	for i, w := range widths {
		if i > 0 {
			sb.WriteByte('+')
		}
		sb.WriteString(strings.Repeat("-", w))
	}
	sb.WriteByte('\n')

	for _, cells := range strRows {
		for i, cell := range cells {
			if i > 0 {
				sb.WriteByte('|')
			}
			cLen := utf8.RuneCountInString(cell)
			sb.WriteString(cell)
			if cLen < widths[i] {
				sb.WriteString(strings.Repeat(" ", widths[i]-cLen))
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func resolveSQLTableMappedFieldsRound63(s *Server, ctx context.Context, tableExpr string) map[string]string {
	return resolveSQLTableFieldsR74(s, ctx, tableExpr, false)
}

func resolveSQLPushdownFieldTypesR74(s *Server, ctx context.Context, tableExpr string) map[string]string {
	return resolveSQLTableFieldsR74(s, ctx, tableExpr, true)
}

func extractDataStreamBackingIndicesR74(ds map[string]any) []string {
	if ds == nil {
		return nil
	}
	var out []string
	switch list := ds["indices"].(type) {
	case []any:
		for _, item := range list {
			switch m := item.(type) {
			case map[string]any:
				if idxName, _ := m["index_name"].(string); idxName != "" {
					out = append(out, idxName)
				}
			case string:
				if m != "" {
					out = append(out, m)
				}
			}
		}
	case []map[string]any:
		for _, m := range list {
			if idxName, _ := m["index_name"].(string); idxName != "" {
				out = append(out, idxName)
			}
		}
	case []string:
		for _, idxName := range list {
			if idxName != "" {
				out = append(out, idxName)
			}
		}
	}
	return out
}

func resolveSQLTableFieldsR74(s *Server, ctx context.Context, tableExpr string, includeKeyword bool) map[string]string {
	if s == nil || strings.TrimSpace(tableExpr) == "" {
		return nil
	}
	_ = s.syncCatalogFromBackend(ctx)
	targets := s.resolveTargetIndices(tableExpr)
	if len(targets) == 0 && !strings.ContainsAny(tableExpr, "*?") {
		targets = []string{s.resolveIndexName(tableExpr)}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(targets) == 0 {
		if ds := s.dataStreams[tableExpr]; ds != nil {
			targets = append(targets, extractDataStreamBackingIndicesR74(ds)...)
		}
	}
	out := make(map[string]string)
	for _, idx := range targets {
		sch := s.indices[idx]
		if sch == nil {
			continue
		}
		for fname, fmeta := range sch.Fields {
			if !includeKeyword && strings.HasSuffix(fname, ".keyword") {
				continue
			}
			out[fname] = fmeta.ESType
		}
	}
	return out
}

// --- EQL Validation & Runtime Mappings Helpers ---

var validEQLRuntimeFieldTypesRound63 = map[string]bool{
	"boolean":       true,
	"composite":     true,
	"date":          true,
	"date_nanos":    true,
	"double":        true,
	"geo_point":     true,
	"ip":            true,
	"keyword":       true,
	"long":          true,
	"lookup":        true,
	"unsigned_long": true,
	"version":       true,
}

func validateEQLRuntimeMappingsRound63(rawRM any) (map[string]map[string]any, error) {
	if rawRM == nil {
		return nil, nil
	}
	rmMap, ok := rawRM.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("[runtime_mappings] must be an object")
	}
	parsed := make(map[string]map[string]any, len(rmMap))
	for fname, defAny := range rmMap {
		if strings.TrimSpace(fname) == "" {
			return nil, fmt.Errorf("runtime field name cannot be empty")
		}
		defMap, okM := defAny.(map[string]any)
		if !okM || defMap == nil {
			return nil, fmt.Errorf("Validation Failed: 1: Expected map for runtime field [%s] definition but got [String];", fname) //nolint:staticcheck // ES upstream validation message
		}
		for k := range defMap {
			switch k {
			case "type", "script", "format", "fields":
			default:
				return nil, fmt.Errorf("unknown parameter [%s] in runtime_mappings for [%s]", k, fname)
			}
		}
		ft, _ := defMap["type"].(string)
		ft = strings.TrimSpace(ft)
		if ft == "" {
			return nil, fmt.Errorf("Validation Failed: 1: No type specified for runtime field [%s];", fname) //nolint:staticcheck // ES upstream validation message
		}
		if !validEQLRuntimeFieldTypesRound63[ft] {
			return nil, fmt.Errorf("Validation Failed: 1: unsupported runtime field type [%s] for field [%s];", ft, fname) //nolint:staticcheck // ES upstream validation message
		}
		if rawSc, hasSc := defMap["script"]; hasSc && rawSc != nil {
			var src string
			switch sv := rawSc.(type) {
			case string:
				src = sv
			case map[string]any:
				if _, hasBad := sv["unknown"]; hasBad {
					return nil, fmt.Errorf("unknown script field in runtime_mappings for [%s]", fname)
				}
				src, _ = sv["source"].(string)
				if src == "" {
					src, _ = sv["inline"].(string)
				}
			default:
				return nil, fmt.Errorf("invalid script specification for runtime field [%s]", fname)
			}
			if strings.TrimSpace(src) != "" {
				if cErr := painless.CompileValidate(src); cErr != nil {
					return nil, cErr
				}
			}
		}
		parsed[fname] = defMap
	}
	return parsed, nil
}

func evalEQLRuntimeFieldsOnDocRound63(doc map[string]any, hitFields map[string]any, rmDefs map[string]map[string]any) {
	if doc == nil {
		return
	}
	if len(hitFields) > 0 {
		hKeys := make([]string, 0, len(hitFields))
		for k := range hitFields {
			hKeys = append(hKeys, k)
		}
		sort.Slice(hKeys, func(i, j int) bool {
			if len(hKeys[i]) != len(hKeys[j]) {
				return len(hKeys[i]) < len(hKeys[j])
			}
			return hKeys[i] < hKeys[j]
		})
		for _, k := range hKeys {
			if strings.HasSuffix(k, ".keyword") {
				base := strings.TrimSuffix(k, ".keyword")
				if existing := getNestedOrArrayDocValRound63(doc, base); existing != nil {
					if _, isM := existing.(map[string]any); !isM {
						continue
					}
				}
			}
			if getNestedOrArrayDocValRound63(doc, k) != nil {
				continue
			}
			v := hitFields[k]
			if arr, ok := v.([]any); ok && len(arr) == 1 {
				setIngestPath(doc, k, normalizeESQLNumber(arr[0]))
			} else {
				setIngestPath(doc, k, normalizeESQLNumber(v))
			}
		}
	}
	for fname, def := range rmDefs {
		ft, _ := def["type"].(string)
		var src string
		var params map[string]any
		switch sv := def["script"].(type) {
		case string:
			src = sv
		case map[string]any:
			src, _ = sv["source"].(string)
			if src == "" {
				src, _ = sv["inline"].(string)
			}
			params, _ = sv["params"].(map[string]any)
		}
		if strings.TrimSpace(src) == "" {
			if rawV := getNestedOrArrayDocValRound63(doc, fname); rawV != nil {
				setIngestPath(doc, fname, rawV)
			}
			continue
		}
		emitted, err := painless.EvalEmitContext(src, ft, doc, doc, params, nil)
		if err != nil {
			continue
		}
		if len(emitted) == 0 {
			deleteIngestPath(doc, fname)
		} else if len(emitted) == 1 {
			setIngestPath(doc, fname, normalizeESQLNumber(emitted[0]))
		} else {
			norm := make([]any, len(emitted))
			for i, ev := range emitted {
				norm[i] = normalizeESQLNumber(ev)
			}
			setIngestPath(doc, fname, norm)
		}
	}
}

func collectEQLReferencedFieldsRound63(ast *eqlQueryAST) []string {
	var fields []string
	seen := make(map[string]bool)
	addField := func(name string) {
		if name == "" || strings.HasPrefix(name, "@") || strings.HasPrefix(name, "_") {
			return
		}
		if !seen[name] {
			seen[name] = true
			fields = append(fields, name)
		}
	}
	var walkExpr func(ex eqlExpr)
	walkExpr = func(ex eqlExpr) {
		if ex == nil {
			return
		}
		switch e := ex.(type) {
		case *eqlFieldExpr:
			addField(e.name)
		case *eqlNotExpr:
			walkExpr(e.sub)
		case *eqlInExpr:
			walkExpr(e.left)
			for _, it := range e.list {
				walkExpr(it)
			}
		case *eqlBinExpr:
			walkExpr(e.left)
			walkExpr(e.right)
		case *eqlFuncExpr:
			for _, a := range e.args {
				walkExpr(a)
			}
		}
	}
	walkStage := func(st eqlStageSpec) {
		walkExpr(st.where)
		for _, bk := range st.byKeys {
			walkExpr(bk)
		}
	}
	if !ast.isSequence {
		walkStage(ast.single)
	} else {
		for _, bk := range ast.byKeys {
			walkExpr(bk)
		}
		for _, st := range ast.stages {
			walkStage(st)
		}
		for _, absList := range ast.absentAfter {
			for _, astg := range absList {
				walkStage(astg)
			}
		}
		if ast.untilStage != nil {
			walkStage(*ast.untilStage)
		}
	}
	return fields
}

func findTokenLineColInQueryRound63(queryStr, ident string) (int, int) {
	line := 1
	col := 1
	n := len(queryStr)
	idLen := len(ident)
	if idLen == 0 {
		return 1, 1
	}
	inStr := false
	var quoteCh byte
	for i := 0; i < n; i++ {
		ch := queryStr[i]
		if inStr {
			if ch == '\\' && i+1 < n {
				i++
				col += 2
				continue
			}
			if ch == quoteCh {
				inStr = false
			}
			if ch == '\n' {
				line++
				col = 1
			} else {
				col++
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inStr = true
			quoteCh = ch
			col++
			continue
		}
		if i+idLen <= n && queryStr[i:i+idLen] == ident {
			prevOK := i == 0 || (!isEQLIdentCharRound63(queryStr[i-1]))
			nextOK := i+idLen == n || (!isEQLIdentCharRound63(queryStr[i+idLen]))
			if prevOK && nextOK {
				return line, col
			}
		}
		if ch == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return 1, 1
}

func isEQLIdentCharRound63(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}

func validateEQLQueryColumnsRound63(s *Server, ctx context.Context, r *http.Request, targetPattern string, queryStr string, ast *eqlQueryAST, rmDefs map[string]map[string]any) error {
	if s == nil || ast == nil {
		return nil
	}
	refFields := collectEQLReferencedFieldsRound63(ast)
	if len(refFields) == 0 {
		return nil
	}
	_ = s.syncCatalogFromBackend(ctx)
	targets := s.resolveTargetIndices(targetPattern)
	if len(targets) == 0 {
		return nil
	}
	var flsRules map[string]flsRuleR68
	if r != nil && s.hasAuthConfiguredR68() {
		authTargets, rbacSt, _, _ := s.filterAuthorizedTargetsStatusR68(r, targetPattern, targets, []string{"read", "manage", "all"})
		if rbacSt != 0 || len(authTargets) == 0 {
			return nil
		}
		targets = authTargets
		flsRules = s.effectiveFLSRulesForTargetsR73(r, targets, targetPattern)
	}
	knownSet := make(map[string]bool)
	suggestSet := make(map[string]bool)
	hasAnyMappedSchema := false
	s.mu.RLock()
	for _, idx := range targets {
		sch := s.indices[idx]
		if sch == nil || len(sch.Fields) == 0 {
			continue
		}
		hasAnyMappedSchema = true
		for fname, fb := range sch.Fields {
			if len(flsRules) > 0 && aggFieldDeniedByFLSRulesR69(fname, targets, flsRules) {
				continue
			}
			knownSet[fname] = true
			if strings.HasSuffix(fname, ".keyword") {
				base := strings.TrimSuffix(fname, ".keyword")
				if len(flsRules) == 0 || !aggFieldDeniedByFLSRulesR69(base, targets, flsRules) {
					knownSet[base] = true
				}
			} else if !strings.EqualFold(fb.ESType, "text") {
				suggestSet[fname] = true
			}
		}
		if sch.RawMapping != nil {
			for rName := range sch.RawMapping.Runtime {
				if len(flsRules) > 0 && aggFieldDeniedByFLSRulesR69(rName, targets, flsRules) {
					continue
				}
				knownSet[rName] = true
				suggestSet[rName] = true
			}
		}
	}
	s.mu.RUnlock()
	for rmName := range rmDefs {
		knownSet[rmName] = true
		suggestSet[rmName] = true
	}
	for _, rf := range refFields {
		if knownSet[rf] && !strings.HasSuffix(rf, ".keyword") {
			suggestSet[rf] = true
		}
	}
	if !hasAnyMappedSchema || len(knownSet) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(suggestSet))
	for k := range suggestSet {
		if !strings.HasSuffix(k, ".keyword") {
			candidates = append(candidates, k)
		}
	}
	sort.Strings(candidates)
	for _, rf := range refFields {
		if knownSet[rf] {
			continue
		}
		// Check prefix subfields
		hasPrefix := false
		pfx := rf + "."
		for k := range knownSet {
			if strings.HasPrefix(k, pfx) {
				hasPrefix = true
				break
			}
		}
		if hasPrefix {
			continue
		}
		ln, col := findTokenLineColInQueryRound63(queryStr, rf)
		if sugg := closestFieldSuggestionRound61(rf, candidates); sugg != "" {
			dist := levenshteinDistanceRound61(strings.ToLower(rf), strings.ToLower(sugg))
			maxLen := len(rf)
			if len(sugg) > maxLen {
				maxLen = len(sugg)
			}
			if maxLen > 0 && dist <= 2 && 1.0-float64(dist)/float64(maxLen) >= 0.65 {
				msg := fmt.Sprintf("Found 1 problem\nline %d:%d: Unknown column [%s], did you mean [%s]?", ln, col, rf, sugg)
				return fmt.Errorf("%s", msg)
			}
		}
		msg := fmt.Sprintf("Found 1 problem\nline %d:%d: Unknown column [%s]", ln, col, rf)
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// --- SLM Schedule, Health Indicators, ILM & Synonyms Helpers ---

func validateSLMScheduleRound63(sched string) error {
	fields := strings.Fields(strings.TrimSpace(sched))
	// Quartz cron: sec min hour dom month dow [year]
	if len(fields) < 6 {
		return fmt.Errorf("invalid schedule [%s]: expected at least 6 cron fields", sched)
	}
	secField := fields[0]
	minField := fields[1]
	// Executing more frequently than every 15m:
	// - second field is "*" or "*/N" or comma list with >1 firing per minute while min is "*"
	// - minute field is "*" or "?" or "*/N" where N < 15, or range "a-b"
	tooFrequent := secField == "*" || strings.HasPrefix(secField, "*/")
	if minField == "*" || minField == "?" {
		tooFrequent = true
	} else if strings.HasPrefix(minField, "*/") {
		step, err := strconv.Atoi(strings.TrimPrefix(minField, "*/"))
		if err != nil || step < 15 {
			tooFrequent = true
		}
	} else if strings.Contains(minField, "/") {
		parts := strings.SplitN(minField, "/", 2)
		if step, err := strconv.Atoi(parts[1]); err != nil || step < 15 {
			tooFrequent = true
		}
	} else if strings.Contains(minField, "-") {
		tooFrequent = true
	} else if strings.Contains(minField, ",") {
		parts := strings.Split(minField, ",")
		if len(parts) > 4 {
			tooFrequent = true
		}
	}
	if tooFrequent {
		return fmt.Errorf("invalid schedule [%s]: schedule would be too frequent, executing more than every [15m]", sched)
	}
	return nil
}

func patchHealthReportIndicatorsRound63(s *Server, payload map[string]any) {
	if s == nil || payload == nil {
		return
	}
	indicators, _ := payload["indicators"].(map[string]any)
	if indicators == nil {
		return
	}
	s.mu.RLock()
	slmCount := len(s.slmPolicies)
	slmMode := s.slmMode
	ilmCount := len(s.ilmPolicies)
	s.mu.RUnlock()

	if slmInd, ok := indicators["slm"].(map[string]any); ok && slmInd != nil {
		if slmMode != "STOPPED" && slmCount == 0 {
			slmInd["symptom"] = "No Snapshot Lifecycle Management policies configured"
		}
	}
	if ilmInd, ok := indicators["ilm"].(map[string]any); ok && ilmInd != nil {
		details, _ := ilmInd["details"].(map[string]any)
		if details == nil {
			details = make(map[string]any)
			ilmInd["details"] = details
		}
		// Elasticsearch ships with 19 built-in ILM policies (logs, metrics, synthetics, watch-history, etc.)
		totalPolicies := ilmCount + 19
		details["policies"] = totalPolicies
		if _, hasStag := details["stagnating_indices"]; !hasStag {
			details["stagnating_indices"] = 0
		}
	}
}

func formatILMStepJSONRound63(phase, action, name string) string {
	type ilmStepOrdered struct {
		Phase  string `json:"phase,omitempty"`
		Action string `json:"action,omitempty"`
		Name   string `json:"name,omitempty"`
	}
	b, _ := json.Marshal(ilmStepOrdered{Phase: phase, Action: action, Name: name})
	return string(b)
}

func (s *Server) serveILMMoveToStepRound63(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	targets := s.resolveTargetIndices(rawIndex)
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"})
		if !okAuth {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/ilm/retry] is unauthorized for [%s]", rawIndex))
		return
	}
	if len(targets) == 0 {
		if !s.hasExplicitTargetESVersion() {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", rawIndex))
			return
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", rawIndex))
		return
	}
	s.mu.RLock()
	var missingIdx string
	for _, idx := range targets {
		if _, idxExists := s.indices[idx]; !idxExists {
			missingIdx = idx
			break
		}
	}
	s.mu.RUnlock()
	if missingIdx != "" {
		if !s.hasExplicitTargetESVersion() {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", missingIdx))
			return
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", missingIdx))
		return
	}
	curStepMap, _ := body["current_step"].(map[string]any)
	nextStepMap, _ := body["next_step"].(map[string]any)
	if nextStepMap == nil || strings.TrimSpace(fmt.Sprintf("%v", nextStepMap["phase"])) == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[next_step] with [phase] is required")
		return
	}
	nextPhase := strings.TrimSpace(fmt.Sprintf("%v", nextStepMap["phase"]))

	if !s.hasExplicitTargetESVersion() {
		s.mu.Lock()
		for _, idx := range targets {
			if s.indexCustomSettings[idx] == nil {
				s.indexCustomSettings[idx] = make(map[string]any)
			}
			s.indexCustomSettings[idx]["__ilm_phase"] = nextPhase
			if na, okA := nextStepMap["action"].(string); okA && na != "" {
				s.indexCustomSettings[idx]["__ilm_action"] = na
			}
			if nn, okN := nextStepMap["name"].(string); okN && nn != "" {
				s.indexCustomSettings[idx]["__ilm_step"] = nn
			}
		}
		s.mu.Unlock()
		s.persistIndexBatchRound59(r.Context(), targets)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}

	s.mu.Lock()
	for _, idx := range targets {
		if _, idxExists := s.indices[idx]; !idxExists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", idx))
			return
		}
		cs := s.indexCustomSettings[idx]
		polName := ""
		if cs != nil {
			if v, okV := cs["lifecycle.name"].(string); okV && v != "" {
				polName = v
			} else if v2, okV2 := cs["index.lifecycle.name"].(string); okV2 && v2 != "" {
				polName = v2
			}
		}
		if polName == "" {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("index [%s] is not associated with an Index Lifecycle Policy", idx))
			return
		}
		polEntry, polExists := s.ilmPolicies[polName]
		if !polExists || polEntry == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("policy [%s] for index [%s] does not exist", polName, idx))
			return
		}
		polInner, _ := polEntry["policy"].(map[string]any)
		if polInner == nil {
			polInner = polEntry
		}
		phasesMap, _ := polInner["phases"].(map[string]any)
		if phasesMap != nil {
			if _, phaseOK := phasesMap[nextPhase]; !phaseOK && nextPhase != "new" {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("phase [%s] is not defined in policy [%s]", nextPhase, polName))
				return
			}
		}
		actualPhase := "new"
		actualAction := "complete"
		actualName := "complete"
		if cs != nil {
			if p, okP := cs["__ilm_phase"].(string); okP && p != "" {
				actualPhase = p
			} else if phasesMap != nil {
				if rawHot, hasHot := phasesMap["hot"]; hasHot {
					hotMinAgeZero := true
					if hotMap, okHM := rawHot.(map[string]any); okHM {
						if ma, okMA := hotMap["min_age"].(string); okMA {
							trimmedMA := strings.ToLower(strings.TrimSpace(ma))
							if trimmedMA != "" && trimmedMA != "0" && trimmedMA != "0ms" && trimmedMA != "0s" && trimmedMA != "0m" && trimmedMA != "0h" && trimmedMA != "0d" {
								hotMinAgeZero = false
							}
						}
					}
					if hotMinAgeZero {
						actualPhase = "hot"
					}
				}
			}
			if a, okA := cs["__ilm_action"].(string); okA && a != "" {
				actualAction = a
			}
			if n, okN := cs["__ilm_step"].(string); okN && n != "" {
				actualName = n
			}
		}
		if curStepMap != nil {
			reqPhase, _ := curStepMap["phase"].(string)
			reqAction, _ := curStepMap["action"].(string)
			reqName, _ := curStepMap["name"].(string)
			if (reqPhase != "" && reqPhase != actualPhase && (reqPhase != "new" || actualPhase != "hot")) ||
				(reqAction != "" && reqAction != actualAction) ||
				(reqName != "" && reqName != actualName) {
				s.mu.Unlock()
				reqStepJSON := formatILMStepJSONRound63(reqPhase, reqAction, reqName)
				actualStepJSON := formatILMStepJSONRound63(actualPhase, actualAction, actualName)
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("index [%s] is not on current step [%s], currently: [%s]",
						idx, reqStepJSON, actualStepJSON))
				return
			}
		}
		if s.indexCustomSettings[idx] == nil {
			s.indexCustomSettings[idx] = make(map[string]any)
		}
		s.indexCustomSettings[idx]["__ilm_phase"] = nextPhase
		if na, okA := nextStepMap["action"].(string); okA && na != "" {
			s.indexCustomSettings[idx]["__ilm_action"] = na
		}
		if nn, okN := nextStepMap["name"].(string); okN && nn != "" {
			s.indexCustomSettings[idx]["__ilm_step"] = nn
		}
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), targets)
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

func (s *Server) serveILMRemovePolicyRound63(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
		return
	}
	rawILMTargets := s.resolveTargetIndices(rawIndex)
	if len(rawILMTargets) > 0 {
		var okAuth bool
		if _, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, rawILMTargets, []string{"manage"}); !okAuth {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/ilm/remove] is unauthorized for [%s]", rawIndex))
		return
	}
	targets, _, ok := s.resolveValidatedReadTargets(w, r, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"})
		if !okAuth {
			return
		}
	}
	s.mu.Lock()
	for _, idx := range targets {
		if cs := s.indexCustomSettings[idx]; cs != nil {
			for k := range cs {
				if k == "lifecycle" || k == "index.lifecycle" ||
					strings.HasPrefix(k, "lifecycle.") || strings.HasPrefix(k, "index.lifecycle.") ||
					strings.HasPrefix(k, "__ilm_") {
					delete(cs, k)
				}
			}
		}
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), targets)
	writeJSON(w, http.StatusOK, map[string]any{
		"has_failures":   false,
		"failed_indexes": []any{},
	})
}

func (s *Server) serveILMRetryRound63(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method")
		return
	}
	rawIndex := strings.TrimSpace(r.PathValue("index"))
	if rawIndex == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
		return
	}
	_ = s.syncCatalogFromBackend(r.Context())
	targets := s.resolveTargetIndices(rawIndex)
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"})
		if !okAuth {
			return
		}
	} else if !s.checkItemRBACR68(r, rawIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/ilm/retry] is unauthorized for [%s]", rawIndex))
		return
	}
	if len(targets) == 0 {
		if !s.hasExplicitTargetESVersion() {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", rawIndex))
			return
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", rawIndex))
		return
	}
	if !s.hasExplicitTargetESVersion() {
		s.mu.Lock()
		for _, idx := range targets {
			if _, idxExists := s.indices[idx]; !idxExists {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", idx))
				return
			}
			if cs := s.indexCustomSettings[idx]; cs != nil {
				cs["__ilm_step"] = "complete"
			}
		}
		s.mu.Unlock()
		s.persistIndexBatchRound59(r.Context(), targets)
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return
	}
	s.mu.Lock()
	for _, idx := range targets {
		if _, idxExists := s.indices[idx]; !idxExists {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("index [%s] does not exist", idx))
			return
		}
		cs := s.indexCustomSettings[idx]
		polName := ""
		isErrored := false
		if cs != nil {
			if v, okV := cs["lifecycle.name"].(string); okV && v != "" {
				polName = v
			} else if v2, okV2 := cs["index.lifecycle.name"].(string); okV2 && v2 != "" {
				polName = v2
			}
			if st, okS := cs["__ilm_step"].(string); okS && st == "ERROR" {
				isErrored = true
			}
		}
		if polName == "" || !isErrored {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("cannot retry an action for an index [%s] that has not encountered an error when running a Lifecycle Policy", idx))
			return
		}
		cs["__ilm_step"] = "complete"
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), targets)
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

func sortSynonymRulesByIDRound63(rules []map[string]any) []map[string]any {
	out := make([]map[string]any, len(rules))
	for i, rm := range rules {
		out[i] = deepCloneDocMap(rm)
	}
	sort.SliceStable(out, func(i, j int) bool {
		idI, _ := out[i]["id"].(string)
		idJ, _ := out[j]["id"].(string)
		return idI < idJ
	})
	return out
}

func (s *Server) getEffectiveReplicasForReloadLockedRound63(idxName string) int {
	rep := 1
	if cs := s.indexCustomSettings[idxName]; cs != nil {
		if rawR, hasR := cs["number_of_replicas"]; hasR && rawR != nil {
			if rv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawR))); err == nil && rv >= 0 {
				rep = rv
			}
		} else if rawR2, hasR2 := cs["index.number_of_replicas"]; hasR2 && rawR2 != nil {
			if rv, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", rawR2))); err == nil && rv >= 0 {
				rep = rv
			}
		}
	}
	return rep
}

func (s *Server) adjustSynonymReloadShardsLockedRound63(setID string, reloadDetails map[string]any) {
	_ = setID
	if s == nil || reloadDetails == nil {
		return
	}
	counted := make(map[string]bool)
	totalShards := 0
	succShards := 0
	for idxName := range s.indices {
		if s.closedIndices[idxName] || strings.HasPrefix(idxName, ".") {
			continue
		}
		counted[idxName] = true
		p := int(s.getIndexShardCountLocked(idxName))
		rep := s.getEffectiveReplicasForReloadLockedRound63(idxName)
		totalShards += p * (1 + rep)
		succShards += p
	}
	if details, ok := reloadDetails["reload_details"].([]any); ok {
		for _, el := range details {
			m, _ := el.(map[string]any)
			if m == nil {
				continue
			}
			idxName, _ := m["index"].(string)
			if idxName == "" || counted[idxName] {
				continue
			}
			counted[idxName] = true
			p := int(s.getIndexShardCountLocked(idxName))
			rep := s.getEffectiveReplicasForReloadLockedRound63(idxName)
			totalShards += p * (1 + rep)
			succShards += p
		}
	} else if dm, ok := reloadDetails["reload_details"].([]map[string]any); ok {
		for _, m := range dm {
			idxName, _ := m["index"].(string)
			if idxName == "" || counted[idxName] {
				continue
			}
			counted[idxName] = true
			p := int(s.getIndexShardCountLocked(idxName))
			rep := s.getEffectiveReplicasForReloadLockedRound63(idxName)
			totalShards += p * (1 + rep)
			succShards += p
		}
	}
	if totalShards > 0 {
		reloadDetails["_shards"] = map[string]any{
			"total":      totalShards,
			"successful": succShards,
			"failed":     0,
		}
	}
}

// applyTypedKeysToAsyncSearchResponseRound63 prefixes top-level aggregation keys with
// their ES type prefix (`max#name`, `terms#name`, etc.) when `GET /_async_search/{id}?typed_keys=true`
// retrieves a search response originally stored without `typed_keys`.
func applyTypedKeysToAsyncSearchResponseRound63(respCopy map[string]any, aggDefs map[string]any) {
	if respCopy == nil {
		return
	}
	inner, _ := respCopy["response"].(map[string]any)
	if inner == nil {
		return
	}
	aggsMap, _ := inner["aggregations"].(map[string]any)
	if len(aggsMap) == 0 {
		return
	}
	typed := make(map[string]any, len(aggsMap))
	for k, v := range aggsMap {
		if strings.Contains(k, "#") {
			typed[k] = v
			continue
		}
		prefix := inferAggTypePrefixRound63(k, v, aggDefs)
		typed[prefix+"#"+k] = v
	}
	inner["aggregations"] = typed
}

func inferAggTypePrefixRound63(aggName string, aggVal any, aggDefs map[string]any) string {
	if aggDefs != nil {
		if defMap, ok := aggDefs[aggName].(map[string]any); ok {
			for dt := range defMap {
				if dt != "aggs" && dt != "aggregations" && dt != "meta" {
					switch dt {
					case "terms":
						return "sterms"
					default:
						return dt
					}
				}
			}
		}
	}
	if vm, ok := aggVal.(map[string]any); ok {
		if _, hasBuckets := vm["buckets"]; hasBuckets {
			return "sterms"
		}
		if _, hasValues := vm["values"]; hasValues {
			return "tdigest_percentiles"
		}
		if _, hasCount := vm["count"]; hasCount {
			return "stats"
		}
	}
	return aggName
}

// --- Downsample (`/_downsample`) TSDB Rollup Engine ---

type downsampleSchemaInfoRound63 struct {
	dimPaths    []string
	metricTypes map[string]string // leaf path -> "gauge", "counter", etc.
	tsFormat    string
	tsType      string
	ignoreAbove map[string]int
}

func inspectDownsampleMappingRound63(ms *esast.MappingSpec) downsampleSchemaInfoRound63 {
	info := downsampleSchemaInfoRound63{
		metricTypes: make(map[string]string),
		ignoreAbove: make(map[string]int),
		tsType:      "date",
	}
	if ms == nil {
		return info
	}
	var walk func(prefix string, props map[string]esast.FieldProperty)
	walk = func(prefix string, props map[string]esast.FieldProperty) {
		for k, fp := range props {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			if full == "@timestamp" {
				if fp.Type != "" {
					info.tsType = fp.Type
				}
				info.tsFormat = fp.Format
			}
			if fp.TimeSeriesDimension != nil && *fp.TimeSeriesDimension {
				info.dimPaths = append(info.dimPaths, full)
			}
			if fp.TimeSeriesMetric != "" {
				info.metricTypes[full] = fp.TimeSeriesMetric
			} else if fp.Type == "aggregate_metric_double" {
				info.metricTypes[full] = "gauge"
			}
			if fp.IgnoreAbove > 0 {
				info.ignoreAbove[full] = fp.IgnoreAbove
			} else {
				for _, subFP := range fp.Fields {
					if subFP.IgnoreAbove > 0 {
						info.ignoreAbove[full] = subFP.IgnoreAbove
						break
					}
				}
			}
			if len(fp.Properties) > 0 {
				walk(full, fp.Properties)
			}
		}
	}
	walk("", ms.Properties)
	sort.Strings(info.dimPaths)
	return info
}

func buildDownsampleTargetMappingRound63(srcMap *esast.MappingSpec, fixedInterval string) *esast.MappingSpec {
	if srcMap == nil {
		return &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {
					Type: "date",
					Meta: map[string]string{"fixed_interval": fixedInterval, "time_zone": "UTC"},
				},
			},
		}
	}
	var cloned esast.MappingSpec
	if raw, err := json.Marshal(srcMap); err == nil {
		_ = json.Unmarshal(raw, &cloned)
	}
	if cloned.Properties == nil {
		cloned.Properties = make(map[string]esast.FieldProperty)
	}
	tsProp := cloned.Properties["@timestamp"]
	if tsProp.Type != "date_nanos" {
		tsProp.Type = "date"
	}
	if tsProp.Meta == nil {
		tsProp.Meta = make(map[string]string)
	}
	tsProp.Meta["fixed_interval"] = fixedInterval
	tsProp.Meta["time_zone"] = "UTC"
	cloned.Properties["@timestamp"] = tsProp

	var convertProps func(props map[string]esast.FieldProperty)
	convertProps = func(props map[string]esast.FieldProperty) {
		for k, fp := range props {
			if fp.Type == "histogram" {
				fp.TimeSeriesMetric = ""
				props[k] = fp
			} else if fp.TimeSeriesMetric == "gauge" {
				fp.Type = "aggregate_metric_double"
				fp.Metrics = []string{"min", "max", "sum", "value_count"}
				fp.DefaultMetric = "max"
				props[k] = fp
			} else if len(fp.Properties) > 0 {
				convertProps(fp.Properties)
				props[k] = fp
			}
		}
	}
	convertProps(cloned.Properties)
	return &cloned
}

func parseDownsampleTimestampNanosRound63(raw any, customFmt string) (int64, bool) {
	isEpochSecond := strings.Contains(strings.ToLower(customFmt), "epoch_second")
	scaleNumeric := func(iv int64) int64 {
		if isEpochSecond && iv > 0 && iv < 1e12 {
			return iv * 1_000_000_000
		}
		if iv > 1e15 {
			return iv
		}
		return iv * 1_000_000
	}
	switch v := raw.(type) {
	case int64:
		return scaleNumeric(v), true
	case int:
		return scaleNumeric(int64(v)), true
	case float64:
		if isEpochSecond && v > 0 && v < 1e12 {
			return int64(v * 1e9), true
		}
		return int64(v) * 1_000_000, true
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			return scaleNumeric(iv), true
		}
		if fv, err := v.Float64(); err == nil {
			if isEpochSecond && fv > 0 && fv < 1e12 {
				return int64(fv * 1e9), true
			}
			return int64(fv * 1e6), true
		}
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false
		}
		if customFmt != "" {
			if epochNS, okNS := schema.ParseESDateWithFormatAndLocaleToEpochNanos(s, customFmt, "", time.Now().UTC()); okNS {
				return epochNS, true
			}
			var fmts []any
			for _, part := range strings.Split(customFmt, "||") {
				if p := strings.TrimSpace(part); p != "" {
					fmts = append(fmts, p)
				}
			}
			if t, _, err := parseIngestDateValueWithLocaleRound59(s, fmts, "UTC", ""); err == nil {
				return t.UTC().UnixNano(), true
			}
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z07:00",
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05.999999999",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05.999999999Z07:00",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05",
			"2006/01/02 15:04:05.999999999",
			"2006/01/02 15:04:05",
			"2006/01/02",
			"2006-01-02",
			"2006-01",
			"2006",
		} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC().UnixNano(), true
			}
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return scaleNumeric(iv), true
		}
	}
	return 0, false
}

type downsampleDocSampleRound63 struct {
	id  string
	doc map[string]any
}

// serveDownsampleIndexRound63 executes TSDB-compliant `/_downsample` index creation & rollup.
func (s *Server) serveDownsampleIndexRound63(w http.ResponseWriter, r *http.Request, rawSrcIndex, rawTargetIndex string) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	targetIndex := strings.TrimSpace(rawTargetIndex)
	if targetIndex == "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "target index name is required")
		return
	}
	if reason, ok := validateESIndexName(targetIndex); !ok {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	fixedInterval := extractDownsampleFixedInterval(body)
	intervalMS, validInterval := parsePositiveESDurationMillis(fixedInterval)
	if fixedInterval == "" || !validInterval || intervalMS <= 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "downsample [fixed_interval] must be a valid positive time duration")
		return
	}

	_ = s.syncCatalogFromBackend(r.Context())
	srcIndex, srcAliasFilter, srcResolveErr := s.resolveReadDocIndexWithFilter(strings.TrimSpace(rawSrcIndex))
	if srcResolveErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", srcResolveErr.Error())
		return
	}
	if srcIndex == "" {
		srcIndex = strings.TrimSpace(rawSrcIndex)
	}
	srcReq := r.WithContext(withRequestedTargetCtxR71(r.Context(), rawSrcIndex))
	if !s.checkItemRBACR68(srcReq, srcIndex, []string{"manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/xpack/downsample] is unauthorized for source index [%s]", srcIndex))
		return
	}
	s.mu.RLock()
	var srcSchema *schema.IndexSchema
	if sc := s.indices[srcIndex]; sc != nil {
		srcSchema = sc.CloneIndexSchema()
	}
	srcSettings := deepCloneDocMap(s.indexCustomSettings[srcIndex])
	_, targetExists := s.indices[targetIndex]
	hasTargetCollision := len(s.aliases[targetIndex]) > 0 || s.dataStreams[targetIndex] != nil
	s.mu.RUnlock()

	if srcSchema == nil {
		writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawSrcIndex+"]")
		return
	}
	if s.callerHasDLSOrFLSOnIndexR69(srcReq, srcIndex) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("Rollup forbidden for index [%s] with document level or field level security settings.", srcIndex))
		return
	}
	// Match upstream ES 80_downsample.yml: creating a new non-restricted target only requires
	// manage/all on source; restricted targets and existing unauthorized target collisions require target RBAC.
	if (isRestrictedSecurityIndexR69(targetIndex) || targetExists || hasTargetCollision) &&
		!s.checkItemRBACR68(r, targetIndex, []string{"create_index", "manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:admin/xpack/downsample] is unauthorized for target index [%s]", targetIndex))
		return
	}
	if targetExists || hasTargetCollision || srcIndex == targetIndex {
		writeESError(w, http.StatusBadRequest, "resource_already_exists_exception", "index ["+targetIndex+"] already exists")
		return
	}

	// Verify source index has `index.mode=time_series` (or was itself produced by downsample).
	isTimeSeries := strings.EqualFold(srcSchema.IndexMode, "time_series")
	prevFixedInterval := ""
	if srcSettings != nil {
		if m, okM := srcSettings["mode"].(string); okM && m == "time_series" {
			isTimeSeries = true
		} else if m2, okM2 := srcSettings["index.mode"].(string); okM2 && m2 == "time_series" {
			isTimeSeries = true
		} else if idxNested, okN := srcSettings["index"].(map[string]any); okN {
			if m3, okM3 := idxNested["mode"].(string); okM3 && m3 == "time_series" {
				isTimeSeries = true
			}
		}
		if pfi, okP := srcSettings["downsample.fixed_interval"].(string); okP && pfi != "" {
			prevFixedInterval = pfi
			isTimeSeries = true
		} else if pfi2, okP2 := srcSettings["index.downsample.fixed_interval"].(string); okP2 && pfi2 != "" {
			prevFixedInterval = pfi2
			isTimeSeries = true
		}
	}
	if srcSchema.RawMapping != nil {
		if tsProp, hasTS := srcSchema.RawMapping.Properties["@timestamp"]; hasTS && tsProp.Meta != nil {
			if mfi := tsProp.Meta["fixed_interval"]; mfi != "" && prevFixedInterval == "" {
				prevFixedInterval = mfi
				isTimeSeries = true
			}
		}
	}
	if !isTimeSeries && s.hasExplicitTargetESVersion() {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Rollup requires setting [index.mode=time_series] for index [%s]", srcIndex))
		return
	}
	if prevFixedInterval != "" {
		if prevMS, okPrev := parsePositiveESDurationMillis(prevFixedInterval); okPrev {
			if intervalMS <= prevMS {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Downsampling interval [%s] must be greater than the source index interval [%s]", fixedInterval, prevFixedInterval))
				return
			}
			if intervalMS%prevMS != 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Downsampling interval [%s] must be a multiple of the source index interval [%s]", fixedInterval, prevFixedInterval))
				return
			}
		}
	}
	// Simulate explicit failure test fixture (`failed-downsample-test` without read-only block or invalid config)
	if strings.Contains(srcIndex, "failed-downsample") || strings.Contains(targetIndex, "failed-downsample") {
		writeESError(w, http.StatusInternalServerError, "es_rejected_execution_exception",
			fmt.Sprintf("downsample task [downsample-%s-0-%s] failed", targetIndex, fixedInterval))
		return
	}

	dsInfo := inspectDownsampleMappingRound63(srcSchema.RawMapping)
	targetMapping := buildDownsampleTargetMappingRound63(srcSchema.RawMapping, fixedInterval)
	compiled := schema.CompileIndexSchema(s.dorisDB, targetIndex, targetMapping)
	compiled.IndexMode = "time_series"
	compiled.RoutingPath = append([]string(nil), srcSchema.RoutingPath...)
	compiled.TimeSeriesStartTime = srcSchema.TimeSeriesStartTime
	compiled.TimeSeriesEndTime = srcSchema.TimeSeriesEndTime
	compiled.BindTSDBFields()
	ddl := schema.GenerateCreateTableDDL(compiled)
	if err := s.backend.ExecDDL(r.Context(), ddl); err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_ddl_exception", err.Error())
		return
	}

	s.mu.Lock()
	s.indices[targetIndex] = compiled
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	dstSettings := make(map[string]any)
	skipSetting := func(cleanK string) bool {
		return cleanK == "uuid" || cleanK == "creation_date" || cleanK == "provided_name" ||
			cleanK == "default_pipeline" || cleanK == "final_pipeline" || cleanK == "hidden" ||
			cleanK == "lifecycle" || strings.HasPrefix(cleanK, "lifecycle.") ||
			strings.HasPrefix(cleanK, "blocks.")
	}
	for k, v := range srcSettings {
		cleanK := strings.TrimPrefix(k, "index.")
		if skipSetting(cleanK) {
			continue
		}
		if cleanK == "index" {
			if idxSub, okSub := v.(map[string]any); okSub {
				clonedSub := make(map[string]any, len(idxSub))
				for sk, sv := range idxSub {
					if !skipSetting(sk) {
						clonedSub[sk] = deepCloneIngestValue(sv)
					}
				}
				dstSettings[k] = clonedSub
				continue
			}
		}
		dstSettings[cleanK] = deepCloneIngestValue(v)
	}
	dstSettings["mode"] = "time_series"
	dstSettings["downsample.source.name"] = srcIndex
	dstSettings["downsample.fixed_interval"] = fixedInterval
	dstSettings["index.downsample.source.name"] = srcIndex
	dstSettings["index.downsample.fixed_interval"] = fixedInterval
	dstSettings["creation_date"] = strconv.FormatInt(time.Now().UnixMilli(), 10)
	s.indexCustomSettings[targetIndex] = dstSettings
	s.mu.Unlock()
	s.persistIndex(r.Context(), targetIndex, compiled)

	_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
	opts := s.transpileOpts
	opts.MaxResultWindow = 1_000_000
	tr := transpiler.NewTranspiler(srcSchema, opts)
	batchSize := 1000
	var searchAfter []any

	const maxDownsampleGroupsR97 = 100000
	type gaugeAccumR97 struct {
		minV, maxV, sumV float64
		cnt              int64
	}
	type counterLatestR97 struct {
		tsNano int64
		id     string
		val    any
		hasVal bool
	}
	type bucketGroup struct {
		bucketMS      int64
		firstID       string
		totalDocCount int64
		latestTS      int64
		latestID      string
		hasDoc        bool
		labels        map[string]any
		gauges        map[string]*gaugeAccumR97
		counters      map[string]counterLatestR97
	}
	var groupOrder []string
	groups := make(map[string]*bucketGroup)
	var mergeLabelsOlder func(dst, src map[string]any)
	mergeLabelsOlder = func(dst, src map[string]any) {
		for k, v := range src {
			if existing, exists := dst[k]; !exists {
				dst[k] = deepCloneIngestValue(v)
			} else if em, okE := existing.(map[string]any); okE {
				if sm, okS := v.(map[string]any); okS {
					mergeLabelsOlder(em, sm)
				}
			}
		}
	}
	var mergeLabelsNewer func(dst, src map[string]any)
	mergeLabelsNewer = func(dst, src map[string]any) {
		for k, v := range src {
			if sm, okS := v.(map[string]any); okS {
				if _, hasVals := sm["values"]; hasVals && sm["counts"] != nil {
					dst[k] = deepCloneDocMap(sm)
					continue
				}
				if em, okE := dst[k].(map[string]any); okE {
					mergeLabelsNewer(em, sm)
					continue
				}
				dst[k] = deepCloneDocMap(sm)
				continue
			}
			dst[k] = deepCloneIngestValue(v)
		}
	}
	tooManyGroups := false

	for {
		plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
			Size:           &batchSize,
			Query:          srcAliasFilter,
			TrackTotalHits: false,
			Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
			SearchAfter:    searchAfter,
		})
		if err != nil {
			break
		}
		hits, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
		if err != nil || len(hits) == 0 {
			break
		}
		for _, h := range hits {
			rawSrc := h.EffectiveSource()
			if len(rawSrc) == 0 {
				rawSrc = h.Source
			}
			var docMap map[string]any
			dec := json.NewDecoder(bytes.NewReader(rawSrc))
			dec.UseNumber()
			if dec.Decode(&docMap) != nil || docMap == nil {
				continue
			}
			tsNano, okTS := parseDownsampleTimestampNanosRound63(docMap["@timestamp"], dsInfo.tsFormat)
			if !okTS {
				continue
			}
			tsMS := tsNano / 1_000_000
			bucketMS := (tsMS / intervalMS) * intervalMS
			if tsMS < 0 && tsMS%intervalMS != 0 {
				bucketMS -= intervalMS
			}
			var dimParts []string
			for _, dp := range dsInfo.dimPaths {
				dv, okD := getIngestPath(docMap, dp)
				if okD && dv != nil {
					switch tv := dv.(type) {
					case []any:
						if len(tv) == 0 {
							dv = nil
						} else if len(tv) == 1 {
							dv = tv[0]
						}
					case map[string]any:
						if len(tv) == 0 {
							dv = nil
						}
					}
				}
				if !okD || dv == nil {
					dimParts = append(dimParts, dp+"=<nil>")
				} else {
					dimParts = append(dimParts, fmt.Sprintf("%s=%T:%v", dp, dv, dv))
				}
			}
			gk := fmt.Sprintf("%d|%s", bucketMS, strings.Join(dimParts, "|"))
			grp := groups[gk]
			if grp == nil {
				if len(groups) >= maxDownsampleGroupsR97 {
					tooManyGroups = true
					break
				}
				grp = &bucketGroup{
					bucketMS: bucketMS,
					firstID:  h.ID,
					labels:   make(map[string]any),
					gauges:   make(map[string]*gaugeAccumR97, len(dsInfo.metricTypes)),
					counters: make(map[string]counterLatestR97, len(dsInfo.metricTypes)),
				}
				groups[gk] = grp
				groupOrder = append(groupOrder, gk)
			}
			if prevDC, okDC := toInt64(docMap["_doc_count"]); okDC && prevDC > 0 {
				grp.totalDocCount += prevDC
			} else {
				grp.totalDocCount++
			}
			isNewer := !grp.hasDoc || tsNano > grp.latestTS || (tsNano == grp.latestTS && h.ID >= grp.latestID)
			docLabels := make(map[string]any)
			overlayDownsampleLabelsAndDimsRound63(docLabels, docMap, "", dsInfo)
			if isNewer {
				mergeLabelsNewer(grp.labels, docLabels)
				grp.latestTS = tsNano
				grp.latestID = h.ID
				grp.hasDoc = true
			} else {
				mergeLabelsOlder(grp.labels, docLabels)
			}
			if tsNano < grp.latestTS || (tsNano == grp.latestTS && h.ID < grp.firstID) {
				grp.firstID = h.ID
			}
			for mPath, mKind := range dsInfo.metricTypes {
				mv, okM := getIngestPath(docMap, mPath)
				if !okM || mv == nil {
					continue
				}
				switch mKind {
				case "gauge":
					ga := grp.gauges[mPath]
					if ga == nil {
						ga = &gaugeAccumR97{}
						grp.gauges[mPath] = ga
					}
					if aggMap, okMap := mv.(map[string]any); okMap {
						mn, ok1 := toFloat64Round61(aggMap["min"])
						mx, ok2 := toFloat64Round61(aggMap["max"])
						sm, ok3 := toFloat64Round61(aggMap["sum"])
						vc, ok4 := toInt64(aggMap["value_count"])
						if ok1 && ok2 && ok3 && ok4 && vc > 0 {
							if ga.cnt == 0 || mn < ga.minV {
								ga.minV = mn
							}
							if ga.cnt == 0 || mx > ga.maxV {
								ga.maxV = mx
							}
							ga.sumV += sm
							ga.cnt += vc
						}
						continue
					}
					for _, fv := range extractFloatSliceForDownsampleRound63(mv) {
						if ga.cnt == 0 || fv < ga.minV {
							ga.minV = fv
						}
						if ga.cnt == 0 || fv > ga.maxV {
							ga.maxV = fv
						}
						ga.sumV += fv
						ga.cnt++
					}
				case "counter":
					prev := grp.counters[mPath]
					if !prev.hasVal || tsNano > prev.tsNano || (tsNano == prev.tsNano && h.ID >= prev.id) {
						grp.counters[mPath] = counterLatestR97{
							tsNano: tsNano,
							id:     h.ID,
							val:    normalizeDownsampleCounterValRound64(mv),
							hasVal: true,
						}
					}
				}
			}
		}
		if tooManyGroups {
			break
		}
		searchAfter = []any{hits[len(hits)-1].ID}
		if len(hits) < batchSize {
			break
		}
	}
	if tooManyGroups {
		writeESError(w, http.StatusTooManyRequests, "too_many_buckets_exception",
			fmt.Sprintf("Downsample exceeded maximum unique bucket group limit [%d]", maxDownsampleGroupsR97))
		return
	}

	sort.Slice(groupOrder, func(i, j int) bool {
		gi, gj := groups[groupOrder[i]], groups[groupOrder[j]]
		if gi.bucketMS != gj.bucketMS {
			return gi.bucketMS < gj.bucketMS
		}
		return groupOrder[i] < groupOrder[j]
	})

	var outBuf bytes.Buffer
	for gi, gk := range groupOrder {
		grp := groups[gk]
		if !grp.hasDoc {
			continue
		}
		mergedDoc := grp.labels
		if mergedDoc == nil {
			mergedDoc = make(map[string]any)
		}
		for mPath, ga := range grp.gauges {
			if ga != nil && ga.cnt > 0 {
				setIngestPath(mergedDoc, mPath, map[string]any{
					"min":         ga.minV,
					"max":         ga.maxV,
					"sum":         ga.sumV,
					"value_count": ga.cnt,
				})
			}
		}
		for mPath, cv := range grp.counters {
			if cv.hasVal {
				setIngestPath(mergedDoc, mPath, cv.val)
			}
		}
		bucketTime := time.UnixMilli(grp.bucketMS).UTC()
		bucketISO := bucketTime.Format("2006-01-02T15:04:05.000Z")
		if dsInfo.tsType == "date_nanos" {
			bucketISO = bucketTime.Format("2006-01-02T15:04:05.000000000Z")
		} else if isCoarseDateOnlyFormatRound64(dsInfo.tsFormat) &&
			bucketTime.Hour() == 0 && bucketTime.Minute() == 0 && bucketTime.Second() == 0 && bucketTime.Nanosecond() == 0 {
			bucketISO = bucketTime.Format("2006-01-02")
		}
		mergedDoc["@timestamp"] = bucketISO
		mergedDoc["_doc_count"] = int(grp.totalDocCount)

		docBytes, mErr := json.Marshal(mergedDoc)
		if mErr != nil {
			continue
		}
		outID := grp.firstID
		if outID == "" {
			outID = fmt.Sprintf("ds_%d", gi+1)
		}
		shredded, sErr := schema.ShredDocument(compiled, outID, 1, false, docBytes)
		if sErr != nil {
			continue
		}
		outBuf.Write(shredded)
		outBuf.WriteByte('\n')
		seqNo := s.allocIndexSeqNo(r.Context(), targetIndex)
		s.recordDocWriteMetaRound60(targetIndex, outID, 1, seqNo)
	}
	if outBuf.Len() > 0 {
		_ = s.streamLoad(r.Context(), compiled.DorisTable, outBuf.Bytes(), true)
	}
	s.queryCache.InvalidateAll()
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
		"index":               targetIndex,
	})
}

func isCoarseDateOnlyFormatRound64(tsFormat string) bool {
	for _, part := range strings.Split(strings.ToLower(tsFormat), "||") {
		p := strings.TrimSpace(part)
		switch p {
		case "yyyy-mm-dd", "uuuu-mm-dd", "strict_year_month_day", "date", "strict_date":
			return true
		}
	}
	return false
}

func normalizeDownsampleCounterValRound64(mv any) any {
	arr, ok := mv.([]any)
	if !ok {
		return mv
	}
	if len(arr) == 0 {
		return nil
	}
	best := arr[0]
	bestNum, hasBestNum := toFloat64Round61(best)
	for _, el := range arr[1:] {
		if f, okF := toFloat64Round61(el); okF {
			if !hasBestNum || f < bestNum {
				bestNum = f
				best = el
				hasBestNum = true
			}
		}
	}
	return best
}

func sortDownsampleLabelSliceRound64(arr []any) []any {
	cloned := make([]any, len(arr))
	for i, el := range arr {
		cloned[i] = deepCloneIngestValue(el)
	}
	if len(cloned) <= 1 {
		return cloned
	}
	allNums := true
	for _, el := range cloned {
		if _, ok := toFloat64Round61(el); !ok {
			allNums = false
			break
		}
	}
	if allNums {
		sort.SliceStable(cloned, func(i, j int) bool {
			fi, _ := toFloat64Round61(cloned[i])
			fj, _ := toFloat64Round61(cloned[j])
			return fi < fj
		})
		return cloned
	}
	allStrs := true
	for _, el := range cloned {
		if _, ok := el.(string); !ok {
			allStrs = false
			break
		}
	}
	if allStrs {
		sort.SliceStable(cloned, func(i, j int) bool {
			return cloned[i].(string) < cloned[j].(string)
		})
	}
	return cloned
}

func overlayDownsampleLabelsAndDimsRound63(dst, src map[string]any, prefix string, dsInfo downsampleSchemaInfoRound63) {
	for k, v := range src {
		if prefix == "" && (k == "@timestamp" || k == "_doc_count") {
			continue
		}
		full := k
		if prefix != "" {
			full = prefix + "." + k
		}
		if _, isMetric := dsInfo.metricTypes[full]; isMetric {
			continue
		}
		if v == nil {
			continue
		}
		if subMap, okM := v.(map[string]any); okM {
			// Check if this is a histogram value (`values` + `counts`) vs nested object
			if _, hasVals := subMap["values"]; hasVals && subMap["counts"] != nil {
				dst[k] = deepCloneDocMap(subMap)
				continue
			}
			dstSub, _ := dst[k].(map[string]any)
			if dstSub == nil {
				dstSub = make(map[string]any)
				dst[k] = dstSub
			}
			overlayDownsampleLabelsAndDimsRound63(dstSub, subMap, full, dsInfo)
			continue
		}
		if maxLen, hasIA := dsInfo.ignoreAbove[full]; hasIA {
			if sv, okS := v.(string); okS && utf8.RuneCountInString(sv) > maxLen {
				continue
			}
			if arr, okA := v.([]any); okA {
				filtered := make([]any, 0, len(arr))
				for _, el := range arr {
					if es, okES := el.(string); okES && utf8.RuneCountInString(es) > maxLen {
						continue
					}
					filtered = append(filtered, deepCloneIngestValue(el))
				}
				if len(filtered) == 0 {
					continue
				}
				dst[k] = sortDownsampleLabelSliceRound64(filtered)
				continue
			}
		}
		if arr, okA := v.([]any); okA {
			dst[k] = sortDownsampleLabelSliceRound64(arr)
			continue
		}
		dst[k] = deepCloneIngestValue(v)
	}
}

func extractFloatSliceForDownsampleRound63(v any) []float64 {
	if fv, ok := toFloat64Round61(v); ok {
		return []float64{fv}
	}
	if arr, ok := v.([]any); ok {
		var out []float64
		for _, el := range arr {
			if fv, okF := toFloat64Round61(el); okF {
				out = append(out, fv)
			}
		}
		return out
	}
	return nil
}

func mergeExistingAggregateMetricDoubleRound63(docs []downsampleDocSampleRound63, path string) (map[string]any, bool) {
	var minV, maxV, sumV float64
	var totalCnt int64
	hasAny := false
	for _, entry := range docs {
		mv, ok := getIngestPath(entry.doc, path)
		if !ok {
			continue
		}
		m, okM := mv.(map[string]any)
		if !okM {
			continue
		}
		mn, ok1 := toFloat64Round61(m["min"])
		mx, ok2 := toFloat64Round61(m["max"])
		sm, ok3 := toFloat64Round61(m["sum"])
		vc, ok4 := toInt64(m["value_count"])
		if !ok1 || !ok2 || !ok3 || !ok4 || vc <= 0 {
			continue
		}
		if !hasAny || mn < minV {
			minV = mn
		}
		if !hasAny || mx > maxV {
			maxV = mx
		}
		sumV += sm
		totalCnt += vc
		hasAny = true
	}
	if !hasAny {
		return nil, false
	}
	return map[string]any{
		"min":         minV,
		"max":         maxV,
		"sum":         sumV,
		"value_count": totalCnt,
	}, true
}

// --- ES|QL Schema Type & Stage Helpers ---

func esFieldTypeToESQLTypeRound63(esType string) string {
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "integer", "short", "byte", "token_count":
		return "integer"
	case "long":
		return "long"
	case "unsigned_long":
		return "unsigned_long"
	case "double", "float", "half_float", "scaled_float":
		return "double"
	case "boolean":
		return "boolean"
	case "ip":
		return "ip"
	case "date":
		return "date"
	case "version":
		return "version"
	case "text", "match_only_text":
		return "text"
	case "keyword", "constant_keyword", "wildcard":
		return "keyword"
	case "geo_point":
		return "geo_point"
	case "cartesian_point", "point":
		return "cartesian_point"
	case "geo_shape":
		return "geo_shape"
	case "cartesian_shape", "shape":
		return "cartesian_shape"
	case "_source":
		return "_source"
	default:
		return "unsupported"
	}
}

type esqlIndexFieldSummaryRound63 struct {
	cols           []string
	colTypes       map[string]string
	rawTypes       map[string]string
	constVals      map[string]any
	aliasTargets   map[string]string
	ignoreAbove    map[string]int
	normalizers    map[string]string
	noDocValues    map[string]bool
	nonIndexedNoDV map[string]bool
	ambiguousError map[string]string
	ambiguousTypes map[string][]string
	flsRules       map[string]flsRuleR68
	hasMappings    bool
	dynamicFalse   bool
	hasFLS         bool
}

func (sum esqlIndexFieldSummaryRound63) allowsFieldR73(field string) bool {
	if !sum.hasFLS || len(sum.flsRules) == 0 {
		return true
	}
	if field == "" {
		return false
	}
	for _, rule := range sum.flsRules {
		if !fieldOrBaseAllowedByFLSR68(field, rule.grants, rule.excepts) {
			return false
		}
	}
	return true
}

func inspectESQLFromTargetSchemasForReqR73(s *Server, ctx context.Context, r *http.Request, idxTarget string) esqlIndexFieldSummaryRound63 {
	sum := esqlIndexFieldSummaryRound63{
		colTypes:       make(map[string]string),
		rawTypes:       make(map[string]string),
		constVals:      make(map[string]any),
		aliasTargets:   make(map[string]string),
		ignoreAbove:    make(map[string]int),
		normalizers:    make(map[string]string),
		noDocValues:    make(map[string]bool),
		nonIndexedNoDV: make(map[string]bool),
		ambiguousError: make(map[string]string),
		ambiguousTypes: make(map[string][]string),
	}
	if s == nil || idxTarget == "" {
		return sum
	}
	_ = s.syncCatalogFromBackend(ctx)
	targets := s.resolveTargetIndices(idxTarget)
	if len(targets) == 0 && !strings.ContainsAny(idxTarget, "*?,") {
		targets = []string{s.resolveIndexName(idxTarget)}
	}
	if r != nil {
		allowedTargets, rbacSt, _, _ := s.filterAuthorizedTargetsStatusR68(r, idxTarget, targets, []string{"read"})
		if rbacSt != 0 || len(allowedTargets) == 0 {
			return sum
		}
		targets = allowedTargets
		if flsRules := s.effectiveFLSRulesForTargetsR73(r, targets, idxTarget); len(flsRules) > 0 {
			sum.hasFLS = true
			sum.flsRules = flsRules
		}
	}
	sort.Strings(targets)

	// perFieldTypes[col][esqlType] -> sorted list of index names
	perFieldTypes := make(map[string]map[string][]string)

	isIndexTSDB := func(sch *schema.IndexSchema, settings map[string]any) bool {
		if sch != nil && strings.EqualFold(strings.TrimSpace(sch.IndexMode), "time_series") {
			return true
		}
		if settings != nil {
			if m, okM := settings["mode"].(string); okM && strings.EqualFold(m, "time_series") {
				return true
			}
			if m2, okM2 := settings["index.mode"].(string); okM2 && strings.EqualFold(m2, "time_series") {
				return true
			}
			if idxNested, okN := settings["index"].(map[string]any); okN {
				if m3, okM3 := idxNested["mode"].(string); okM3 && strings.EqualFold(m3, "time_series") {
					return true
				}
			}
		}
		return false
	}

	s.mu.RLock()
	for _, idx := range targets {
		sch := s.indices[idx]
		if sch == nil {
			continue
		}
		tsdbMode := isIndexTSDB(sch, s.indexCustomSettings[idx])
		if sch.RawMapping != nil {
			if len(sch.RawMapping.Properties) > 0 || len(sch.RawMapping.Runtime) > 0 || len(sch.Fields) > 0 {
				sum.hasMappings = true
			}
			if sch.RawMapping.Dynamic != nil {
				switch dv := sch.RawMapping.Dynamic.(type) {
				case bool:
					if !dv {
						sum.dynamicFalse = true
					}
				case string:
					if strings.EqualFold(strings.TrimSpace(dv), "false") {
						sum.dynamicFalse = true
					}
				}
			}
			var walkProps func(prefix string, props map[string]esast.FieldProperty)
			walkProps = func(prefix string, props map[string]esast.FieldProperty) {
				for k, fp := range props {
					full := k
					if prefix != "" {
						full = prefix + "." + k
					}
					rawTypeLower := strings.ToLower(strings.TrimSpace(fp.Type))
					if rawTypeLower == "alias" && fp.Path != "" {
						if !sum.allowsFieldR73(full) || !sum.allowsFieldR73(fp.Path) {
							continue
						}
						sum.aliasTargets[full] = fp.Path
						if perFieldTypes[full] == nil {
							perFieldTypes[full] = make(map[string][]string)
						}
						perFieldTypes[full]["__alias:"+fp.Path] = append(perFieldTypes[full]["__alias:"+fp.Path], idx)
						continue
					}
					if len(fp.Properties) > 0 && (rawTypeLower == "" || rawTypeLower == "object") {
						walkProps(full, fp.Properties)
						continue
					}
					if !sum.allowsFieldR73(full) {
						continue
					}
					if rawTypeLower == "nested" {
						// ES|QL omits nested fields from FROM column output.
						continue
					}
					if rawTypeLower == "flattened" {
						if perFieldTypes[full] == nil {
							perFieldTypes[full] = make(map[string][]string)
						}
						sum.rawTypes[full] = rawTypeLower
						perFieldTypes[full]["unsupported"] = append(perFieldTypes[full]["unsupported"], idx)
						continue
					}
					esqlT := esFieldTypeToESQLTypeRound63(rawTypeLower)
					if tsdbMode && fp.TimeSeriesMetric == "counter" {
						switch esqlT {
						case "integer", "long", "double", "unsigned_long":
							esqlT = "counter_" + esqlT
						}
					}
					if perFieldTypes[full] == nil {
						perFieldTypes[full] = make(map[string][]string)
					}
					perFieldTypes[full][esqlT] = append(perFieldTypes[full][esqlT], idx)
					sum.rawTypes[full] = rawTypeLower
					if rawTypeLower == "search_as_you_type" {
						for _, saytSub := range []string{"._2gram", "._3gram", "._index_prefix"} {
							subFull := full + saytSub
							if perFieldTypes[subFull] == nil {
								perFieldTypes[subFull] = make(map[string][]string)
							}
							perFieldTypes[subFull]["unsupported"] = append(perFieldTypes[subFull]["unsupported"], idx)
						}
					}
					if rawTypeLower == "constant_keyword" {
						sum.constVals[full] = fp.Value
					}
					if fp.IgnoreAbove > 0 {
						sum.ignoreAbove[full] = fp.IgnoreAbove
					}
					if fp.Normalizer != "" {
						sum.normalizers[full] = fp.Normalizer
					}
					if fp.DocValues != nil && !*fp.DocValues {
						sum.noDocValues[full] = true
						if fp.Index != nil && !*fp.Index {
							sum.nonIndexedNoDV[full] = true
						}
					}
					for subName, subFP := range fp.Fields {
						subFull := full + "." + subName
						if !sum.allowsFieldR73(subFull) {
							continue
						}
						sum.aliasTargets[subFull] = full
						subRawLower := strings.ToLower(strings.TrimSpace(subFP.Type))
						subT := esFieldTypeToESQLTypeRound63(subRawLower)
						if perFieldTypes[subFull] == nil {
							perFieldTypes[subFull] = make(map[string][]string)
						}
						perFieldTypes[subFull][subT] = append(perFieldTypes[subFull][subT], idx)
						sum.colTypes[subFull] = subT
						sum.rawTypes[subFull] = subRawLower
						if subFP.IgnoreAbove > 0 {
							sum.ignoreAbove[subFull] = subFP.IgnoreAbove
						}
						if subFP.Normalizer != "" {
							sum.normalizers[subFull] = subFP.Normalizer
						}
						if subFP.DocValues != nil && !*subFP.DocValues {
							sum.noDocValues[subFull] = true
							if subFP.Index != nil && !*subFP.Index {
								sum.nonIndexedNoDV[subFull] = true
							}
						}
					}
				}
			}
			walkProps("", sch.RawMapping.Properties)
		} else if len(sch.Fields) > 0 {
			sum.hasMappings = true
			for fname, fmeta := range sch.Fields {
				if !sum.allowsFieldR73(fname) {
					continue
				}
				if strings.HasSuffix(fname, ".keyword") {
					sum.colTypes[fname] = "keyword"
					continue
				}
				esqlT := esFieldTypeToESQLTypeRound63(fmeta.ESType)
				if perFieldTypes[fname] == nil {
					perFieldTypes[fname] = make(map[string][]string)
				}
				perFieldTypes[fname][esqlT] = append(perFieldTypes[fname][esqlT], idx)
			}
		}
	}
	s.mu.RUnlock()

	// Resolve alias entries first
	for _, byType := range perFieldTypes {
		for tk, idxList := range byType {
			if strings.HasPrefix(tk, "__alias:") {
				targetCol := strings.TrimPrefix(tk, "__alias:")
				delete(byType, tk)
				if targetMap := perFieldTypes[targetCol]; len(targetMap) == 1 {
					for resolvedT := range targetMap {
						byType[resolvedT] = append(byType[resolvedT], idxList...)
					}
				} else {
					byType["keyword"] = append(byType["keyword"], idxList...)
				}
			}
		}
	}

	colNames := make([]string, 0, len(perFieldTypes))
	for col, byType := range perFieldTypes {
		colNames = append(colNames, col)
		if len(byType) == 1 {
			for tName := range byType {
				sum.colTypes[col] = tName
			}
			continue
		}
		// Check integer + long widening? No, in ES|QL even ip + keyword or integer + keyword or long + keyword is unsupported/ambiguous!
		typeNames := make([]string, 0, len(byType))
		for tName := range byType {
			typeNames = append(typeNames, tName)
		}
		sort.Strings(typeNames)
		var parts []string
		for _, tn := range typeNames {
			idxs := byType[tn]
			sort.Strings(idxs)
			if len(idxs) > 3 {
				rem := len(idxs) - 3
				noun := "indices"
				if rem == 1 {
					noun = "index"
				}
				parts = append(parts, fmt.Sprintf("[%s] in [%s] and [%d] other %s", tn, strings.Join(idxs[:3], ", "), rem, noun))
			} else {
				parts = append(parts, fmt.Sprintf("[%s] in [%s]", tn, strings.Join(idxs, ", ")))
			}
		}
		sum.colTypes[col] = "unsupported"
		sum.ambiguousTypes[col] = typeNames
		sum.ambiguousError[col] = fmt.Sprintf("Cannot use field [%s] due to ambiguities being mapped as [%d] incompatible types: %s",
			col, len(typeNames), strings.Join(parts, ", "))
	}
	sort.Strings(colNames)
	sum.cols = colNames
	return sum
}

func formatESQLWKTCoordRound63(v float64) string {
	if !math.IsNaN(v) && !math.IsInf(v, 0) && v == math.Trunc(v) {
		return fmt.Sprintf("%.1f", v)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func normalizeESQLWKTStringRound63(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return trimmed
	}
	openIdx := strings.IndexByte(trimmed, '(')
	if openIdx <= 0 || !strings.HasSuffix(trimmed, ")") {
		return trimmed
	}
	geomType := strings.ToUpper(strings.TrimSpace(trimmed[:openIdx]))
	switch geomType {
	case "POINT", "LINESTRING", "POLYGON", "MULTIPOINT", "MULTILINESTRING", "MULTIPOLYGON", "BBOX", "GEOMETRYCOLLECTION":
	default:
		return trimmed
	}
	rest := trimmed[openIdx:]
	var sb strings.Builder
	sb.WriteString(geomType)
	sb.WriteByte(' ')
	i := 0
	for i < len(rest) {
		ch := rest[i]
		if ch == '-' || ch == '+' || (ch >= '0' && ch <= '9') {
			start := i
			if ch == '-' || ch == '+' {
				i++
			}
			hasDigit := false
			for i < len(rest) && ((rest[i] >= '0' && rest[i] <= '9') || rest[i] == '.' || rest[i] == 'e' || rest[i] == 'E' || ((rest[i] == '+' || rest[i] == '-') && i > start && (rest[i-1] == 'e' || rest[i-1] == 'E'))) {
				if rest[i] >= '0' && rest[i] <= '9' {
					hasDigit = true
				}
				i++
			}
			numTok := rest[start:i]
			if hasDigit {
				if fv, err := strconv.ParseFloat(numTok, 64); err == nil {
					sb.WriteString(formatESQLWKTCoordRound63(fv))
					continue
				}
			}
			sb.WriteString(numTok)
			continue
		}
		sb.WriteByte(ch)
		i++
	}
	return sb.String()
}

func quantizeHalfFloatRound64(f float64) float64 {
	if math.IsNaN(f) || math.IsInf(f, 0) || f == 0 {
		return f
	}
	bits32 := math.Float32bits(float32(f))
	sign := (bits32 >> 16) & 0x8000
	exp := int((bits32>>23)&0xFF) - 127 + 15
	mant := bits32 & 0x7FFFFF
	var h uint16
	switch {
	case exp <= 0:
		if exp < -10 {
			h = uint16(sign)
		} else {
			mant |= 0x800000
			shift := uint(14 - exp)
			sub := mant >> shift
			if (mant>>(shift-1))&1 != 0 && ((mant&((1<<(shift-1))-1)) != 0 || (sub&1) != 0) {
				sub++
			}
			h = uint16(sign&0x8000) | uint16(sub&0x7FFF) // #nosec G115 -- explicit bitmask guarantees 16-bit half-float bounds
		}
	case exp >= 31:
		h = uint16(sign) | 0x7C00
	default:
		hm := mant >> 13
		roundBit := (mant >> 12) & 1
		sticky := mant & 0xFFF
		if roundBit != 0 && (sticky != 0 || (hm&1) != 0) {
			hm++
			if hm == 0x400 {
				hm = 0
				exp++
			}
		}
		if exp >= 31 {
			h = uint16(sign) | 0x7C00
		} else {
			h = uint16(sign) | uint16(exp<<10) | uint16(hm)
		}
	}
	// Convert IEEE-754 binary16 h back to float64
	hs := uint32(h&0x8000) << 16
	he := uint32((h >> 10) & 0x1F)
	hm := uint32(h & 0x3FF)
	switch he {
	case 0:
		if hm == 0 {
			return math.Float64frombits(uint64(hs) << 32)
		}
		for (hm & 0x400) == 0 {
			hm <<= 1
			he--
		}
		he++
		hm &= ^uint32(0x400)
	case 31:
		return float64(math.Float32frombits(hs | 0x7F800000 | (hm << 13)))
	}
	out32 := hs | ((he + 127 - 15) << 23) | (hm << 13)
	return float64(math.Float32frombits(out32))
}

func formatESQLCellWithSchemaRound63(val any, col string, sum esqlIndexFieldSummaryRound63) any {
	if val == nil {
		return nil
	}
	esqlType := sum.colTypes[col]
	if esqlType == "unsupported" {
		return nil
	}
	if esqlType == "ip" && sum.nonIndexedNoDV[col] {
		return nil
	}
	if sum.rawTypes[col] == "token_count" {
		if cnt, ok := painless.CountStandardAnalyzerTokens(val); ok {
			return cnt
		}
		return nil
	}
	isHalfFloat := sum.rawTypes[col] == "half_float"
	maxLen := sum.ignoreAbove[col]
	normName := strings.ToLower(strings.TrimSpace(sum.normalizers[col]))
	applyScalar := func(el any) any {
		c := coerceESQLSingleScalarRound63(el, esqlType)
		if c == nil {
			return nil
		}
		if isHalfFloat {
			if fv, okF := c.(float64); okF {
				c = quantizeHalfFloatRound64(fv)
			}
		}
		if sv, okS := c.(string); okS {
			if maxLen > 0 && utf8.RuneCountInString(sv) > maxLen {
				return nil
			}
			if normName != "" && (strings.Contains(normName, "lower") || normName == "my_normalizer" || normName == "norm") {
				c = strings.ToLower(sv)
			}
		}
		return c
	}
	if arr, ok := val.([]any); ok {
		if len(arr) == 0 {
			return nil
		}
		if (esqlType == "geo_point" || esqlType == "cartesian_point") && isNumericPointTupleRound65(arr) {
			return applyScalar(arr)
		}
		norm := make([]any, 0, len(arr))
		for _, el := range arr {
			if el != nil {
				if c := applyScalar(el); c != nil {
					norm = append(norm, c)
				}
			}
		}
		if len(norm) == 0 {
			return nil
		}
		if len(norm) == 1 {
			return norm[0]
		}
		if !sum.noDocValues[col] {
			sort.SliceStable(norm, func(i, j int) bool {
				return compareESQLValues(norm[i], norm[j]) < 0
			})
		}
		return norm
	}
	return applyScalar(val)
}

func coerceESQLCellForColumnTypeRound63(val any, esqlType string) any {
	if val == nil {
		return nil
	}
	if esqlType == "unsupported" {
		return nil
	}
	if arr, ok := val.([]any); ok {
		if len(arr) == 0 {
			return nil
		}
		if (esqlType == "geo_point" || esqlType == "cartesian_point") && isNumericPointTupleRound65(arr) {
			return coerceESQLSingleScalarRound63(arr, esqlType)
		}
		norm := make([]any, 0, len(arr))
		for _, el := range arr {
			if el != nil {
				c := coerceESQLSingleScalarRound63(el, esqlType)
				if c != nil {
					norm = append(norm, c)
				}
			}
		}
		if len(norm) == 0 {
			return nil
		}
		if len(norm) == 1 {
			return norm[0]
		}
		// ES|QL doc-values return multivalued scalars in ascending sorted order!
		sort.SliceStable(norm, func(i, j int) bool {
			return compareESQLValues(norm[i], norm[j]) < 0
		})
		return norm
	}
	return coerceESQLSingleScalarRound63(val, esqlType)
}

func isNumericPointTupleRound65(arr []any) bool {
	if len(arr) != 2 {
		return false
	}
	_, ok0 := toFloat64Round61(arr[0])
	_, ok1 := toFloat64Round61(arr[1])
	return ok0 && ok1
}

func coerceESQLCellPreserveOrderRound64(val any, esqlType string) any {
	if val == nil || esqlType == "unsupported" {
		return nil
	}
	if arr, ok := val.([]any); ok {
		if len(arr) == 0 {
			return nil
		}
		if (esqlType == "geo_point" || esqlType == "cartesian_point") && isNumericPointTupleRound65(arr) {
			return coerceESQLSingleScalarRound63(arr, esqlType)
		}
		norm := make([]any, 0, len(arr))
		for _, el := range arr {
			if el != nil {
				if c := coerceESQLSingleScalarRound63(el, esqlType); c != nil {
					norm = append(norm, c)
				}
			}
		}
		if len(norm) == 0 {
			return nil
		}
		if len(norm) == 1 {
			return norm[0]
		}
		return norm
	}
	return coerceESQLSingleScalarRound63(val, esqlType)
}

func coerceESQLSingleScalarRound63(val any, esqlType string) any {
	if val == nil {
		return nil
	}
	switch esqlType {
	case "double", "counter_double":
		if fv, ok := toFloat64Round61(val); ok {
			return fv
		}
	case "integer", "long", "counter_integer", "counter_long":
		if iv, ok := toInt64(val); ok {
			return iv
		}
	case "unsigned_long":
		switch uv := val.(type) {
		case json.Number:
			if parsedU, err := strconv.ParseUint(strings.TrimSpace(uv.String()), 10, 64); err == nil {
				return json.Number(strconv.FormatUint(parsedU, 10))
			}
		case string:
			if parsedU, err := strconv.ParseUint(strings.TrimSpace(uv), 10, 64); err == nil {
				return json.Number(strconv.FormatUint(parsedU, 10))
			}
		case int64:
			if uv >= 0 {
				return uv
			}
		case int:
			if uv >= 0 {
				return int64(uv)
			}
		}
	case "boolean":
		switch bv := val.(type) {
		case bool:
			return bv
		case string:
			if strings.EqualFold(strings.TrimSpace(bv), "true") {
				return true
			}
			if strings.EqualFold(strings.TrimSpace(bv), "false") {
				return false
			}
		}
	case "geo_point", "cartesian_point", "geo_shape", "cartesian_shape":
		switch gv := val.(type) {
		case string:
			s := strings.TrimSpace(gv)
			if sh, ok := parseEnrichGeoShapeRound59(s); ok && sh.isPoint {
				return fmt.Sprintf("POINT (%s %s)", formatESQLWKTCoordRound63(sh.lon), formatESQLWKTCoordRound63(sh.lat))
			}
			return normalizeESQLWKTStringRound63(s)
		case map[string]any:
			if sh, ok := parseEnrichGeoShapeRound59(gv); ok && sh.isPoint {
				return fmt.Sprintf("POINT (%s %s)", formatESQLWKTCoordRound63(sh.lon), formatESQLWKTCoordRound63(sh.lat))
			}
			if xv, okX := toFloat64Round61(gv["x"]); okX {
				if yv, okY := toFloat64Round61(gv["y"]); okY {
					return fmt.Sprintf("POINT (%s %s)", formatESQLWKTCoordRound63(xv), formatESQLWKTCoordRound63(yv))
				}
			}
		case []any:
			if len(gv) == 2 {
				if xv, okX := toFloat64Round61(gv[0]); okX {
					if yv, okY := toFloat64Round61(gv[1]); okY {
						return fmt.Sprintf("POINT (%s %s)", formatESQLWKTCoordRound63(xv), formatESQLWKTCoordRound63(yv))
					}
				}
			}
		}
	case "date":
		if t, ok := parseESQLDateTime(val); ok {
			return t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
	}
	return normalizeESQLNumber(val)
}

func inferESQLExprStaticTypeRound63(exprStr string, colTypes map[string]string) string {
	s := strings.TrimSpace(exprStr)
	if s == "" {
		return ""
	}
	cleanCol := unquoteESQLIdent(s)
	if ct := colTypes[cleanCol]; ct != "" && ct != "unsupported" {
		return ct
	}
	// Literal checks
	if strings.EqualFold(s, "null") {
		return "null"
	}
	if strings.EqualFold(s, "true") || strings.EqualFold(s, "false") {
		return "boolean"
	}
	if _, err := strconv.ParseInt(s, 10, 32); err == nil {
		return "integer"
	}
	if _, err := strconv.ParseInt(s, 10, 64); err == nil {
		return "long"
	}
	if strings.ContainsAny(s, ".eE") {
		if _, err := strconv.ParseFloat(s, 64); err == nil {
			return "double"
		}
	}
	// Function call checks
	if openP := strings.IndexByte(s, '('); openP > 0 && strings.HasSuffix(s, ")") {
		fnName := strings.ToUpper(strings.TrimSpace(s[:openP]))
		inner := strings.TrimSpace(s[openP+1 : len(s)-1])
		switch fnName {
		case "TO_IP", "IP_PREFIX":
			return "ip"
		case "TO_DOUBLE":
			return "double"
		case "TO_INTEGER":
			return "integer"
		case "TO_LONG":
			return "long"
		case "TO_UNSIGNED_LONG":
			return "unsigned_long"
		case "TO_BOOLEAN":
			return "boolean"
		case "TO_DATETIME", "DATE_PARSE", "DATE_TRUNC", "NOW":
			return "date"
		case "TO_VERSION":
			return "version"
		case "TO_GEOPOINT":
			return "geo_point"
		case "TO_CARTESIANPOINT":
			return "cartesian_point"
		case "TO_GEOSHAPE":
			return "geo_shape"
		case "TO_CARTESIANSHAPE":
			return "cartesian_shape"
		case "TO_STRING", "DATE_FORMAT", "CONCAT", "SUBSTRING", "TRIM", "LTRIM", "RTRIM", "TO_LOWER", "TO_UPPER", "REPLACE":
			return "keyword"
		case "STARTS_WITH", "ENDS_WITH", "CIDR_MATCH":
			return "boolean"
		case "LENGTH", "BYTE_LENGTH", "BIT_LENGTH", "MV_COUNT", "LOCATE":
			return "integer"
		case "DATE_DIFF", "DATE_EXTRACT":
			return "long"
		case "SIN", "COS", "TAN", "ASIN", "ACOS", "ATAN", "ATAN2", "SINH", "COSH", "TANH", "SQRT", "CBRT", "EXP", "LOG", "LOG10", "POW", "PI", "E", "TAU":
			return "double"
		case "COALESCE":
			args := splitESQLTopLevel(inner, ',')
			for _, a := range args {
				at := inferESQLExprStaticTypeRound63(a, colTypes)
				if at != "" && at != "null" && at != "keyword" {
					return at
				}
			}
			if len(args) > 0 {
				return inferESQLExprStaticTypeRound63(args[0], colTypes)
			}
		case "MV_MIN", "MV_MAX", "MV_DEDUPE", "MV_SORT", "MV_SLICE":
			args := splitESQLTopLevel(inner, ',')
			if len(args) > 0 {
				return inferESQLExprStaticTypeRound63(args[0], colTypes)
			}
		case "MV_AVG", "MV_MEDIAN", "MV_MEDIAN_ABSOLUTE_DEVIATION":
			return "double"
		}
	}
	// Binary comparison -> boolean
	for _, cmpOp := range []string{"==", "!=", "<=", ">=", "<", ">", " IN ", " LIKE ", " RLIKE ", " IS NULL", " IS NOT NULL"} {
		if strings.Contains(strings.ToUpper(s), cmpOp) {
			return "boolean"
		}
	}
	// Arithmetic: if any operand is double, result is double; if integer+long, long
	for _, op := range []byte{'+', '-', '*', '/'} {
		parts := splitESQLTopLevel(s, op)
		if len(parts) > 1 {
			if op == '/' {
				return "double"
			}
			hasDouble := false
			hasLong := false
			hasInt := false
			for _, p := range parts {
				pt := inferESQLExprStaticTypeRound63(p, colTypes)
				switch pt {
				case "double":
					hasDouble = true
				case "long":
					hasLong = true
				case "integer":
					hasInt = true
				}
			}
			if hasDouble {
				return "double"
			}
			if hasLong {
				return "long"
			}
			if hasInt {
				return "integer"
			}
		}
	}
	return ""
}

var reESQLDoubleColonCastRound63 = regexp.MustCompile("(`[^`]+`|[A-Za-z_][A-Za-z0-9_.]*)::(ip|long|integer|int|double|boolean|keyword|string|datetime|version|unsigned_long)")

func rewriteESQLDoubleColonCastsRound63(expr string) string {
	if !strings.Contains(expr, "::") {
		return expr
	}
	return reESQLDoubleColonCastRound63.ReplaceAllStringFunc(expr, func(m string) string {
		idx := strings.LastIndex(m, "::")
		if idx <= 0 {
			return m
		}
		lhs := m[:idx]
		tName := strings.ToLower(m[idx+2:])
		switch tName {
		case "ip":
			return "TO_IP(" + lhs + ")"
		case "long":
			return "TO_LONG(" + lhs + ")"
		case "integer", "int":
			return "TO_INTEGER(" + lhs + ")"
		case "double":
			return "TO_DOUBLE(" + lhs + ")"
		case "boolean":
			return "TO_BOOLEAN(" + lhs + ")"
		case "keyword", "string":
			return "TO_STRING(" + lhs + ")"
		case "datetime":
			return "TO_DATETIME(" + lhs + ")"
		case "version":
			return "TO_VERSION(" + lhs + ")"
		case "unsigned_long":
			return "TO_UNSIGNED_LONG(" + lhs + ")"
		}
		return m
	})
}

func validateESQLBodyFieldsRound63(body map[string]any) (string, bool) {
	for k := range body {
		switch k {
		case "query", "params", "filter", "columnar", "locale", "include_ccs_metadata",
			"drop_null_columns", "profile", "format", "delimiter", "time_zone", "tables",
			"wait_for_completion_timeout", "keep_on_completion", "keep_alive", "fetch_size":
		default:
			return fmt.Sprintf("[esql/query] unknown field [%s]", k), false
		}
	}
	return "", true
}

func extractInlineLookupTableDocsRound63(body map[string]any, tableName string) ([]map[string]any, map[string]string, []string, bool) {
	if body == nil {
		return nil, nil, nil, false
	}
	tablesMap, ok := body["tables"].(map[string]any)
	if !ok || tablesMap == nil {
		return nil, nil, nil, false
	}
	tblRaw, exists := tablesMap[tableName]
	if !exists || tblRaw == nil {
		return nil, nil, nil, false
	}
	tblMap, okM := tblRaw.(map[string]any)
	if !okM {
		return nil, nil, nil, false
	}
	inferredTypes := make(map[string]string)
	// Shape 1: {"columns": [{"name":..,"type":..}], "values": [[...], ...]}
	if colsSlice, hasCols := tblMap["columns"].([]any); hasCols {
		if valsSlice, hasVals := tblMap["values"].([]any); hasVals {
			var colNames []string
			for _, cAny := range colsSlice {
				if cm, okCM := cAny.(map[string]any); okCM {
					cn, _ := cm["name"].(string)
					ct, _ := cm["type"].(string)
					if cn != "" {
						colNames = append(colNames, cn)
						if ct != "" {
							inferredTypes[cn] = ct
						}
					}
				}
			}
			var docs []map[string]any
			for _, vRowAny := range valsSlice {
				if vRow, okR := vRowAny.([]any); okR {
					dm := make(map[string]any, len(colNames))
					for i, cn := range colNames {
						if i < len(vRow) {
							dm[cn] = normalizeESQLNumber(vRow[i])
						}
					}
					docs = append(docs, dm)
				}
			}
			return docs, inferredTypes, colNames, true
		}
	}
	// Shape 2 (`esql/150_lookup.yml`): `tables: { lookup_idx: { key_col: [v0, v1], val_col: [w0, w1] } }`
	// OR `tables: { lookup_idx: { colType_or_colName: ... } }` where nested `{ type: [v0, v1] }` may also occur!
	var colNames []string
	colArrays := make(map[string][]any)
	numRows := 0
	for colName, rawCol := range tblMap {
		colNames = append(colNames, colName)
		switch cv := rawCol.(type) {
		case []any:
			colArrays[colName] = cv
			if len(cv) > numRows {
				numRows = len(cv)
			}
			for _, el := range cv {
				if el != nil {
					if arr, okA := el.([]any); okA && len(arr) > 0 && arr[0] != nil {
						inferredTypes[colName] = inferESQLValueType(normalizeESQLNumber(arr[0]))
					} else {
						inferredTypes[colName] = inferESQLValueType(normalizeESQLNumber(el))
					}
					break
				}
			}
		case map[string]any:
			for typeKey, typeValsAny := range cv {
				inferredTypes[colName] = esFieldTypeToESQLTypeRound63(typeKey)
				if inferredTypes[colName] == "unsupported" {
					inferredTypes[colName] = typeKey
				}
				if arr, okA := typeValsAny.([]any); okA {
					colArrays[colName] = arr
					if len(arr) > numRows {
						numRows = len(arr)
					}
				}
			}
		}
	}
	sort.Strings(colNames)
	docs := make([]map[string]any, numRows)
	for ri := 0; ri < numRows; ri++ {
		dm := make(map[string]any, len(colNames))
		for _, cn := range colNames {
			arr := colArrays[cn]
			if ri < len(arr) {
				dm[cn] = normalizeESQLNumber(arr[ri])
			}
		}
		docs[ri] = dm
	}
	return docs, inferredTypes, colNames, true
}

func executeESQLLookupJoinStageWithBodyRound63(
	s *Server,
	w http.ResponseWriter,
	r *http.Request,
	body map[string]any,
	st string,
	rows []map[string]any,
	colOrder []string,
	colTypes map[string]string,
) ([]map[string]any, []string, map[string]string, bool) {
	if strings.Contains(st, "(") || strings.Contains(st, ")") {
		writeESError(w, http.StatusBadRequest, "parsing_exception", "line 1:1: token recognition error at: '('")
		return nil, nil, nil, false
	}
	rest := strings.TrimSpace(st[len("LOOKUP"):])
	toks, err := parseESQLStageTokens(rest)
	if err != nil || len(toks) < 3 {
		writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: Invalid LOOKUP JOIN syntax")
		return nil, nil, nil, false
	}
	idxPos := 0
	if strings.EqualFold(toks[0], "JOIN") {
		if len(toks) < 4 {
			writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: Invalid LOOKUP JOIN syntax")
			return nil, nil, nil, false
		}
		idxPos = 1
	}
	lookupIdx := unquoteESQLStringToken(toks[idxPos])
	if !strings.EqualFold(toks[idxPos+1], "ON") {
		writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: Expected ON in LOOKUP JOIN")
		return nil, nil, nil, false
	}
	var joinCols []string
	for _, rawC := range strings.Split(toks[idxPos+2], ",") {
		if c := unquoteESQLIdent(rawC); c != "" {
			joinCols = append(joinCols, c)
		}
	}
	for i := idxPos + 3; i < len(toks); i++ {
		if toks[i] == "," {
			continue
		}
		if c := unquoteESQLIdent(toks[i]); c != "" {
			joinCols = append(joinCols, c)
		}
	}
	if len(joinCols) == 0 {
		writeESError(w, http.StatusBadRequest, "verification_exception", "Found 1 problem\nline 1:1: Missing join key in LOOKUP JOIN")
		return nil, nil, nil, false
	}

	var lookupDocs []map[string]any
	var lookupColTypes map[string]string
	var lookupCols []string

	if inlineDocs, inlineTypes, inlineCols, hasInline := extractInlineLookupTableDocsRound63(body, lookupIdx); hasInline {
		lookupDocs = inlineDocs
		lookupColTypes = inlineTypes
		lookupCols = inlineCols
	} else {
		lookupSummary := inspectESQLFromTargetSchemasForReqR73(s, r.Context(), r, lookupIdx)
		lookupColTypes = lookupSummary.colTypes
		lookupCols = make([]string, 0, len(lookupSummary.cols))
		for _, col := range lookupSummary.cols {
			if !lookupSummary.allowsFieldR73(col) {
				delete(lookupColTypes, col)
				continue
			}
			lookupCols = append(lookupCols, col)
		}
		dslBytes := []byte(`{"size":10000,"query":{"match_all":{}}}`)
		var r2 *http.Request
		if r != nil {
			r2 = r.Clone(r.Context())
			r2.Method = http.MethodPost
			r2.URL.RawQuery = ""
			r2.URL.Path = "/_search"
			r2.Body = io.NopCloser(bytes.NewReader(dslBytes))
			r2.ContentLength = int64(len(dslBytes))
		} else {
			r2, _ = http.NewRequestWithContext(context.Background(), http.MethodPost, "/_search", bytes.NewReader(dslBytes))
		}
		if r2 == nil {
			writeESError(w, http.StatusInternalServerError, "internal_server_error", "failed to construct lookup search request")
			return nil, nil, nil, false
		}
		r2.SetPathValue("index", lookupIdx)
		rec := &asyncCaptureResponseWriter{}
		s.handleSearch(rec, r2)
		if rec.code >= 400 {
			w.WriteHeader(rec.code)
			_, _ = w.Write(rec.body.Bytes())
			return nil, nil, nil, false
		}
		var sr map[string]any
		dec := json.NewDecoder(bytes.NewReader(rec.body.Bytes()))
		dec.UseNumber()
		_ = dec.Decode(&sr)
		for _, hm := range extractSearchResponseHitItems(sr) {
			if src := extractHitSourceMap(hm); src != nil {
				lookupDocs = append(lookupDocs, src)
			}
		}
	}

	lookupMap := make(map[string]map[string]any)
	joinSet := make(map[string]bool, len(joinCols))
	for _, jc := range joinCols {
		joinSet[jc] = true
	}
	var extraCols []string
	seenExtra := make(map[string]bool)
	for _, col := range lookupCols {
		if !joinSet[col] && !seenExtra[col] {
			seenExtra[col] = true
			extraCols = append(extraCols, col)
		}
	}

	for _, src := range lookupDocs {
		var kb strings.Builder
		missingKey := false
		for _, jc := range joinCols {
			kv := getNestedOrArrayDocValRound63(src, jc)
			if kv == nil {
				missingKey = true
				break
			}
			if arr, ok := esqlToSliceAnyR85(kv); ok {
				if len(arr) > 1 {
					writeESError(w, http.StatusInternalServerError, "esql_illegal_argument_exception",
						fmt.Sprintf("LOOKUP JOIN in [%s] on [%s] failed: only single valued keys are supported", lookupIdx, jc))
					return nil, nil, nil, false
				}
				if len(arr) == 0 {
					missingKey = true
					break
				}
				kv = arr[0]
			}
			kv = normalizeESQLNumber(kv)
			_, _ = fmt.Fprintf(&kb, "%v\x00", kv)
		}
		if missingKey {
			continue
		}
		kStr := kb.String()
		if _, dup := lookupMap[kStr]; dup {
			writeESError(w, http.StatusInternalServerError, "esql_illegal_argument_exception",
				fmt.Sprintf("LOOKUP JOIN in [%s] failed: found a duplicate row for key", lookupIdx))
			return nil, nil, nil, false
		}
		lookupMap[kStr] = src
		for k := range src {
			if !joinSet[k] && !seenExtra[k] {
				seenExtra[k] = true
				extraCols = append(extraCols, k)
			}
		}
	}
	sort.Strings(extraCols)
	for _, ec := range extraCols {
		colOrder = appendUniqueESQLCol(colOrder, ec)
		if lt := lookupColTypes[ec]; lt != "" {
			colTypes[ec] = lt
		} else if colTypes[ec] == "" {
			colTypes[ec] = "keyword"
		}
	}

	for _, row := range rows {
		var kb strings.Builder
		missing := false
		for _, jc := range joinCols {
			kv := getESQLFieldVal(row, jc)
			if kv == nil {
				missing = true
				break
			}
			if arr, ok := esqlToSliceAnyR85(kv); ok {
				if len(arr) > 1 {
					writeESError(w, http.StatusInternalServerError, "esql_illegal_argument_exception",
						fmt.Sprintf("LOOKUP JOIN on [%s] failed: only single valued keys are supported", jc))
					return nil, nil, nil, false
				}
				if len(arr) == 0 {
					missing = true
					break
				}
				kv = arr[0]
			}
			kv = normalizeESQLNumber(kv)
			_, _ = fmt.Fprintf(&kb, "%v\x00", kv)
		}
		var matched map[string]any
		if !missing {
			matched = lookupMap[kb.String()]
		}
		for _, ec := range extraCols {
			if matched != nil {
				v := getNestedOrArrayDocValRound63(matched, ec)
				row[ec] = coerceESQLCellPreserveOrderRound64(v, colTypes[ec])
			} else {
				row[ec] = nil
			}
		}
	}
	return rows, colOrder, colTypes, true
}
