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
	"strings"
	"testing"
)

func TestRound86_Schema_CollectAllTextWithIgnoreAbove(t *testing.T) {
	t.Parallel()
	sch := &IndexSchema{
		Fields: map[string]FieldBinding{
			"short_kw": {ESType: "keyword", IgnoreAbove: 5},
			"nested.v": {ESType: "keyword", IgnoreAbove: 4},
		},
	}
	var sb strings.Builder
	collectAllTextWithSchema(map[string]any{
		"short_kw": "123456",
		"nested": map[string]any{
			"v": []any{"ok", "toolong"},
		},
	}, sch, nil, &sb)
	got := sb.String()
	if got != "ok" {
		t.Fatalf("expected only 'ok' within ignore_above bounds, got %q", got)
	}
}
