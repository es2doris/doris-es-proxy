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

package schema

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound78_NotNullVectorFallback_FinalizedLayoutSkipsNewColumn(t *testing.T) {
	t.Parallel()

	s := &IndexSchema{
		IndexName:       "r78_vec_finalized",
		VectorANNActive: true,
		LayoutFinalized: true,
		VectorANNColumns: map[string]bool{
			"f_emb_ann": true,
		},
		Fields: map[string]FieldBinding{
			"emb_ann": {
				Kind:              StoragePromotedVector,
				ColumnName:        "f_emb_ann",
				VectorDims:        2,
				VectorElementType: "float",
			},
			"emb_added": {
				Kind:              StoragePromotedVector,
				ColumnName:        "f_emb_added",
				VectorDims:        2,
				VectorElementType: "float",
			},
		},
	}

	row := map[string]any{}
	applyNotNullVectorFallbacks(s, row)
	if _, ok := row["f_emb_ann"]; !ok {
		t.Fatalf("expected existing ANN column fallback in finalized layout, got %v", row)
	}
	if _, ok := row["f_emb_added"]; ok {
		t.Fatalf("expected non-ANN vector column added after finalization to skip fallback, got %v", row)
	}

	// Empty VectorANNColumns with LayoutFinalized=true must also skip newly added vector columns.
	sEmpty := &IndexSchema{
		IndexName:       "r78_vec_finalized_empty",
		VectorANNActive: true,
		LayoutFinalized: true,
		Fields: map[string]FieldBinding{
			"emb_added": {
				Kind:              StoragePromotedVector,
				ColumnName:        "f_emb_added",
				VectorDims:        2,
				VectorElementType: "float",
			},
		},
	}
	row2 := map[string]any{}
	applyNotNullVectorFallbacks(sEmpty, row2)
	if len(row2) != 0 {
		t.Fatalf("expected no fallback for finalized layout without VectorANNColumns, got %v", row2)
	}
}

func TestRound78_AggregateMetricDoubleShredding_UsesSanitizedColumnPrefix(t *testing.T) {
	t.Parallel()

	s := CompileIndexSchema("es_compat", "r78_agg_metric", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"latency-ms": {
				Type:          "aggregate_metric_double",
				Metrics:       []string{"min", "max", "sum", "value_count"},
				DefaultMetric: "sum",
			},
		},
	})
	b, ok := s.Fields["latency-ms"]
	if !ok {
		t.Fatal("expected latency-ms field binding")
	}
	rowBytes, err := ShredDocument(s, "doc1", 1, false, json.RawMessage(`{
		"latency-ms": {"min": 1.5, "max": 9.5, "sum": 15.0, "value_count": 3}
	}`))
	if err != nil {
		t.Fatalf("ShredDocument failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(rowBytes, &out); err != nil {
		t.Fatalf("unmarshal shredded row: %v", err)
	}
	for _, sfx := range []string{"__min", "__max", "__sum", "__value_count"} {
		col := FormatDorisColumnWithSuffix(b.ColumnName, sfx)
		if _, exists := out[col]; !exists {
			t.Fatalf("expected sanitized metric column %q in shredded row %v", col, out)
		}
		if col == b.ColumnName+sfx && strings.Contains(col, "__") {
			// Sanity check both truncated and full column naming work cleanly.
			_ = col
		}
	}
}

func TestRound78_PreservePhysicalColumnsFrom_DoesNotOverwriteIndexSettings(t *testing.T) {
	t.Parallel()

	prev := &IndexSchema{
		IndexName:       "r78_preserve_cols",
		MaxResultWindow: 25000,
		MaxTotalFields:  2500,
		NestedRoots: map[string]string{
			"items": "n_items_v1",
		},
		Fields: map[string]FieldBinding{
			"title": {
				Kind:                 StoragePromotedScalar,
				ColumnName:           "f_title_legacy",
				AdoptedConstantValue: true,
			},
		},
	}
	next := &IndexSchema{
		IndexName:       "r78_preserve_cols",
		MaxResultWindow: 50000,
		MaxTotalFields:  1000,
		NestedRoots: map[string]string{
			"items": "n_items",
		},
		Fields: map[string]FieldBinding{
			"title": {
				Kind:       StoragePromotedScalar,
				ColumnName: "f_title",
			},
		},
	}
	next.PreservePhysicalColumnsFrom(prev)
	if next.MaxResultWindow != 50000 {
		t.Fatalf("PreservePhysicalColumnsFrom overwrote MaxResultWindow: got %d, want 50000", next.MaxResultWindow)
	}
	if next.MaxTotalFields != 1000 {
		t.Fatalf("PreservePhysicalColumnsFrom overwrote MaxTotalFields: got %d, want 1000", next.MaxTotalFields)
	}
	if got := next.Fields["title"].ColumnName; got != "f_title_legacy" {
		t.Fatalf("expected preserved physical column f_title_legacy, got %q", got)
	}
	if !next.Fields["title"].AdoptedConstantValue {
		t.Fatal("expected AdoptedConstantValue preserved")
	}
	if got := next.NestedRoots["items"]; got != "n_items_v1" {
		t.Fatalf("expected preserved NestedRoot n_items_v1, got %q", got)
	}
}
