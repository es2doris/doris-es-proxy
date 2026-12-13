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

package transpiler

import (
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound78_IsANNVectorColumn_RespectsLayoutFinalized(t *testing.T) {
	t.Parallel()

	sc := &schema.IndexSchema{
		IndexName:       "r78_ann_guard",
		VectorANNActive: true,
		LayoutFinalized: true,
		VectorANNColumns: map[string]bool{
			"f_emb_ann": true,
		},
		Fields: map[string]schema.FieldBinding{
			"emb_ann": {
				Kind:              schema.StoragePromotedVector,
				ColumnName:        "f_emb_ann",
				VectorDims:        3,
				VectorElementType: "float",
			},
			"emb_new": {
				Kind:              schema.StoragePromotedVector,
				ColumnName:        "f_emb_new",
				VectorDims:        3,
				VectorElementType: "float",
			},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{})
	if !tr.isANNVectorColumnR70(sc.Fields["emb_ann"]) {
		t.Fatal("expected pre-finalization ANN column to remain eligible")
	}
	if tr.isANNVectorColumnR70(sc.Fields["emb_new"]) {
		t.Fatal("expected post-finalization vector column without ANN index to be excluded")
	}

	scEmpty := &schema.IndexSchema{
		IndexName:       "r78_ann_guard_empty",
		VectorANNActive: true,
		LayoutFinalized: true,
		Fields: map[string]schema.FieldBinding{
			"emb_new": {
				Kind:              schema.StoragePromotedVector,
				ColumnName:        "f_emb_new",
				VectorDims:        3,
				VectorElementType: "float",
			},
		},
	}
	trEmpty := NewTranspiler(scEmpty, TranspilerOptions{})
	if trEmpty.isANNVectorColumnR70(scEmpty.Fields["emb_new"]) {
		t.Fatal("expected finalized schema with empty VectorANNColumns to exclude post-finalization vector column")
	}
}
