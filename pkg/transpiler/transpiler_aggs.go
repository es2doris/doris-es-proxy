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
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func (t *Transpiler) buildAggsCTESQL(baseWhere, userWhere, aliasWhere, postFilterSQL string, aggs map[string]esast.AggSpec) string {
	if len(aggs) == 0 && (postFilterSQL == "" || postFilterSQL == "TRUE") {
		return fmt.Sprintf(
			"SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `%s`.`%s` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (%s)",
			schema.EscapeDorisBacktickIdent(t.Schema.DorisDB),
			schema.EscapeDorisBacktickIdent(t.Schema.DorisTable),
			baseWhere,
		)
	}
	if !hasGlobalOrJoinAgg(aggs) {
		var branches []string
		metaWhere := ""
		if postFilterSQL != "" && postFilterSQL != "TRUE" {
			metaWhere = " WHERE " + postFilterSQL
			branches = append(branches,
				"SELECT '__meta_query_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`")
		}
		branches = append(branches,
			"SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`"+metaWhere)

		subIdx := 0
		t.appendAggBranches(&branches, &subIdx, "", "", aggs)

		return fmt.Sprintf(
			"WITH `base_matched` AS (SELECT * FROM `%s`.`%s` WHERE `__DORIS_DELETE_SIGN__` = 0 AND (%s))\n%s",
			schema.EscapeDorisBacktickIdent(t.Schema.DorisDB),
			schema.EscapeDorisBacktickIdent(t.Schema.DorisTable),
			baseWhere,
			wrapUnionBranchesWithOuterOrderByR63(branches),
		)
	}

	effectiveUserWhere := userWhere

	var branches []string
	var metaConds []string
	var queryMetaConds []string
	if effectiveUserWhere != "" && effectiveUserWhere != "TRUE" {
		metaConds = append(metaConds, fmt.Sprintf("(%s)", effectiveUserWhere))
		queryMetaConds = append(queryMetaConds, fmt.Sprintf("(%s)", effectiveUserWhere))
	}
	if postFilterSQL != "" && postFilterSQL != "TRUE" {
		metaConds = append(metaConds, fmt.Sprintf("(%s)", postFilterSQL))
		queryMetaWhere := ""
		if len(queryMetaConds) > 0 {
			queryMetaWhere = " WHERE " + strings.Join(queryMetaConds, " AND ")
		}
		branches = append(branches,
			"SELECT '__meta_query_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`"+queryMetaWhere)
	}
	metaWhere := ""
	if len(metaConds) > 0 {
		metaWhere = " WHERE " + strings.Join(metaConds, " AND ")
	}
	branches = append(branches,
		"SELECT '__meta_total' AS `_agg_name`, '_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`"+metaWhere)

	topExtraWhere := ""
	if effectiveUserWhere != "" && effectiveUserWhere != "TRUE" {
		topExtraWhere = effectiveUserWhere
	}
	subIdx := 0
	t.appendAggBranches(&branches, &subIdx, "", topExtraWhere, aggs)

	cteWhere := "`__DORIS_DELETE_SIGN__` = 0"
	if aliasWhere != "" && aliasWhere != "TRUE" {
		cteWhere = fmt.Sprintf("`__DORIS_DELETE_SIGN__` = 0 AND (%s)", aliasWhere)
	}
	return fmt.Sprintf(
		"WITH `base_matched` AS (SELECT * FROM `%s`.`%s` WHERE %s)\n%s",
		schema.EscapeDorisBacktickIdent(t.Schema.DorisDB),
		schema.EscapeDorisBacktickIdent(t.Schema.DorisTable),
		cteWhere,
		wrapUnionBranchesWithOuterOrderByR63(branches),
	)
}

func (t *Transpiler) appendAggBranches(
	branches *[]string,
	subIdx *int,
	prefix string,
	extraWhere string,
	aggs map[string]esast.AggSpec,
) {
	aggNames := make([]string, 0, len(aggs))
	for k := range aggs {
		aggNames = append(aggNames, k)
	}
	sort.Strings(aggNames)

	wherePrefix := ""
	if extraWhere != "" {
		wherePrefix = fmt.Sprintf("(%s) AND ", extraWhere)
	}

	for _, name := range aggNames {
		fullAggName := name
		if prefix != "" {
			fullAggName = prefix + "." + name
		}
		spec := aggs[name]
		switch {
		case t.appendRound62TopLevelAggBranch(branches, subIdx, fullAggName, extraWhere, wherePrefix, spec):

		case spec.Global != nil:
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_global' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
				quoteStr(fullAggName),
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendAggBranches(branches, subIdx, fullAggName, "", subAggs)
			}

		case spec.ReverseNested != nil:
			wClause := ""
			if extraWhere != "" {
				wClause = " WHERE " + extraWhere
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_reverse_nested' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched`%s",
				quoteStr(fullAggName), wClause,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendAggBranches(branches, subIdx, fullAggName, extraWhere, subAggs)
			}

		case spec.EffectiveTerms() != nil:
			termsSpec := spec.EffectiveTerms()
			termsExtraWhere := extraWhere
			termsWherePrefix := wherePrefix
			if termsSpec.BackgroundFilter != nil {
				bgCond := t.CompileQuery(termsSpec.BackgroundFilter, false, nil)
				bgSafe := bgCond.EffectiveSafeWhere()
				if bgSafe != "" && bgSafe != "1=1" {
					if termsExtraWhere != "" {
						termsExtraWhere = fmt.Sprintf("(%s) AND (%s)", termsExtraWhere, bgSafe)
					} else {
						termsExtraWhere = bgSafe
					}
					termsWherePrefix = fmt.Sprintf("(%s) AND ", termsExtraWhere)
				}
			}
			effField := termsSpec.Field
			if effField == "" && termsSpec.Script != nil {
				if df, ok := extractSimpleDocFieldFromScript(termsSpec.Script); ok {
					effField = df
				}
			}
			_, b := t.resolveFieldInNestedCtx(effField, true, nil)
			termsOrderSQL, simpleOrder := resolveSimpleTermsOrderR90(termsSpec, b)
			var termsIncludeValues, termsExcludeValues []string
			var hasTermsIncludeValues, hasTermsExcludeValues bool
			if strings.TrimSpace(termsSpec.Format) == "" {
				termsIncludeValues, hasTermsIncludeValues = extractSimpleTermsFilterValuesR79(termsSpec.ParsedInclude, b, effField)
				termsExcludeValues, hasTermsExcludeValues = extractSimpleTermsFilterValuesR79(termsSpec.ParsedExclude, b, effField)
			}
			pushMinDoc := t.effectiveTermsMinDocCountSQLR80(termsSpec)
			hasChildPipeline := specHasChildBucketPipelineAggR80(spec.SubAggs())
			size := t.maxAggBuckets()
			if capSz := t.capBucketSize(termsSpec.Size); capSz > size {
				size = capSz
			}
			useSemiJoin := !spec.IsSignificantTerms() && !t.Opts.MultiIndex && simpleOrder && !hasChildPipeline &&
				termsSpec.MissingOrder == "" && termsSpec.ValueType == "" && !termsSpec.MissingBucket
			semiJoinLimit := size
			effTermsSize := termsSpec.Size
			if effTermsSize <= 0 {
				effTermsSize = 10
			}
			if useSemiJoin &&
				termsSpec.ShardSize == nil && pushMinDoc <= 1 &&
				termsSpec.ParsedInclude == nil && termsSpec.ParsedExclude == nil &&
				b.ESType != "ip" && b.ESType != "version" &&
				effTermsSize < semiJoinLimit {
				semiJoinLimit = effTermsSize
			}
			buildParentSQL := func(buildFn func(int) string) (string, string) {
				fullSQL := buildFn(size)
				if semiJoinLimit == size {
					return fullSQL, fullSQL
				}
				return fullSQL, buildFn(semiJoinLimit)
			}
			*subIdx++
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				arrCol := b.EffectiveArrayColumn(true)
				elemValExpr := "`_elem`"
				if termsSpec.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(termsSpec.Script, effField, "`_elem`", nil); ok {
						elemValExpr = scriptExpr
					}
				} else if effField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						elemValExpr = "CASE WHEN `_elem` IS NULL THEN NULL WHEN LOWER(CAST(`_elem` AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END"
					} else if b.EffectiveLowercase(!strings.HasSuffix(effField, ".keyword")) {
						elemValExpr = "LOWER(CAST(`_elem` AS STRING))"
					}
				}
				arrCountExpr := "COUNT(DISTINCT `_id`)"
				arrHaving := buildTermsHavingSQLWithMinDocR80(pushMinDoc, arrCountExpr, hasTermsIncludeValues, termsIncludeValues, hasTermsExcludeValues, termsExcludeValues)
				if termsSpec.Missing != nil || termsSpec.MissingBucket {
					missingLit := "'__ES_MISSING_BUCKET__'"
					if termsSpec.Missing != nil {
						missingLit = quoteStr(formatMissingScalar(termsSpec.Missing))
					}
					coalescedElem := fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, missingLit)
					explodeFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) `_t` AS `_elem`", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
					wCond := ""
					if termsExtraWhere != "" {
						wCond = "WHERE " + termsExtraWhere + " "
					}
					innerParentSQL, semiJoinParentSQL := buildParentSQL(func(lim int) string {
						return fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM %s %s"+
								"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d",
							quoteStr(fullAggName), coalescedElem, arrCountExpr, explodeFrom, wCond, arrHaving, termsOrderSQL, lim,
						)
					})
					*branches = append(*branches, fmt.Sprintf(
						"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
						innerParentSQL, *subIdx,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						subWhere := "TRUE"
						if termsExtraWhere != "" {
							subWhere = termsExtraWhere
						}
						if useSemiJoin {
							subWhere = appendTopTermsSemiJoinWhereR80(subWhere, coalescedElem, semiJoinParentSQL, *subIdx)
						}
						dedupIdx := *subIdx
						dedupFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, coalescedElem, dedupIdx, explodeFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
						t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx), dedupFrom, "1=1", subAggs)
					}
				} else {
					bucketKeyExpr := fmt.Sprintf("CAST(%s AS STRING)", elemValExpr)
					innerParentSQL, semiJoinParentSQL := buildParentSQL(func(lim int) string {
						return fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM `base_matched` LATERAL VIEW EXPLODE(`%s`) `_t` AS `_elem` "+
								"WHERE %s`_elem` IS NOT NULL "+
								"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d",
							quoteStr(fullAggName), bucketKeyExpr, arrCountExpr, arrCol, termsWherePrefix, arrHaving, termsOrderSQL, lim,
						)
					})
					*branches = append(*branches, fmt.Sprintf(
						"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
						innerParentSQL, *subIdx,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						explodeFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_t` AS `_elem`", arrCol)
						explodeWhere := fmt.Sprintf("%s`_elem` IS NOT NULL", termsWherePrefix)
						if useSemiJoin {
							explodeWhere = appendTopTermsSemiJoinWhereR80(explodeWhere, bucketKeyExpr, semiJoinParentSQL, *subIdx)
						}
						dedupIdx := *subIdx
						dedupFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, bucketKeyExpr, dedupIdx, explodeFrom, explodeWhere, dedupIdx, dedupIdx, dedupIdx)
						t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx),
							dedupFrom, "1=1", subAggs)
					}
				}
			} else {
				col := t.sqlColumnRef(effField, true, nil)
				if effField != "" && t.isAutoPartitionDateField(b) {
					col = t.autoPartitionEpochExprForBinding(effField, b)
				} else if b.Kind == schema.StoragePromotedScalar && b.ESType == "unsigned_long" && effField != "" {
					col = t.sqlTypedColumnRef(effField, uint64(math.MaxUint64), true, nil)
				}
				rawCol := col
				if termsSpec.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(termsSpec.Script, effField, col, nil); ok {
						col = scriptExpr
						rawCol = scriptExpr
					}
				} else if effField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						col = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", rawCol, rawCol)
					} else if b.EffectiveLowercase(!strings.HasSuffix(effField, ".keyword")) {
						col = fmt.Sprintf("LOWER(CAST(%s AS STRING))", rawCol)
					}
				}
				scalarCountExpr := t.sqlDocCountSumExpr()
				if termsSpec.Missing != nil || termsSpec.MissingBucket {
					scalarHaving := buildTermsHavingSQLWithMinDocR80(pushMinDoc, scalarCountExpr, hasTermsIncludeValues, termsIncludeValues, hasTermsExcludeValues, termsExcludeValues)
					missingLit := "'__ES_MISSING_BUCKET__'"
					if termsSpec.Missing != nil {
						missingLit = quoteStr(formatMissingScalar(termsSpec.Missing))
					}
					coalescedCol := fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, missingLit)
					wCond := ""
					if termsExtraWhere != "" {
						wCond = "WHERE " + termsExtraWhere + " "
					}
					innerParentSQL, semiJoinParentSQL := buildParentSQL(func(lim int) string {
						return fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM `base_matched` "+
								"%s"+
								"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d",
							quoteStr(fullAggName), coalescedCol, scalarCountExpr, wCond, scalarHaving, termsOrderSQL, lim,
						)
					})
					*branches = append(*branches, fmt.Sprintf(
						"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
						innerParentSQL, *subIdx,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						subWhere := "TRUE"
						if termsExtraWhere != "" {
							subWhere = termsExtraWhere
						}
						if useSemiJoin {
							subWhere = appendTopTermsSemiJoinWhereR80(subWhere, coalescedCol, semiJoinParentSQL, *subIdx)
						}
						t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, coalescedCol,
							"`base_matched`", subWhere, subAggs)
					}
				} else {
					bucketKeyExpr := fmt.Sprintf("CAST(%s AS STRING)", col)
					scalarWhereExtra := termsExtraWhere
					if hasTermsIncludeValues && len(termsIncludeValues) > 0 {
						incPred := buildChunkedInPredicateR80(bucketKeyExpr, termsIncludeValues, false)
						if scalarWhereExtra != "" {
							scalarWhereExtra = fmt.Sprintf("(%s) AND (%s)", scalarWhereExtra, incPred)
						} else {
							scalarWhereExtra = incPred
						}
					}
					if hasTermsExcludeValues && len(termsExcludeValues) > 0 {
						excPred := buildChunkedInPredicateR80(bucketKeyExpr, termsExcludeValues, true)
						if scalarWhereExtra != "" {
							scalarWhereExtra = fmt.Sprintf("(%s) AND (%s)", scalarWhereExtra, excPred)
						} else {
							scalarWhereExtra = excPred
						}
					}
					scalarWherePrefix := ""
					if scalarWhereExtra != "" {
						scalarWherePrefix = fmt.Sprintf("(%s) AND ", scalarWhereExtra)
					}
					scalarHaving := buildTermsHavingSQLWithMinDocR80(pushMinDoc, scalarCountExpr, false, nil, false, nil)
					innerParentSQL, semiJoinParentSQL := buildParentSQL(func(lim int) string {
						return fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM `base_matched` "+
								"WHERE %s%s IS NOT NULL "+
								"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d",
							quoteStr(fullAggName), bucketKeyExpr, scalarCountExpr, scalarWherePrefix, rawCol, scalarHaving, termsOrderSQL, lim,
						)
					})
					*branches = append(*branches, fmt.Sprintf(
						"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
						innerParentSQL, *subIdx,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						subWhere := fmt.Sprintf("%s%s IS NOT NULL", scalarWherePrefix, rawCol)
						if useSemiJoin {
							subWhere = appendTopTermsSemiJoinWhereR80(subWhere, bucketKeyExpr, semiJoinParentSQL, *subIdx)
						}
						t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, bucketKeyExpr,
							"`base_matched`", subWhere, subAggs)
					}
				}
			}

		case spec.Nested != nil:
			var corrCol string
			var ok bool
			if t.Schema != nil {
				corrCol, ok = t.Schema.NestedRoots[spec.Nested.Path]
			}
			if !ok && schemaHasNestedObjectPathR65(t.Schema, spec.Nested.Path) {
				corrCol = "n__" + schema.SanitizeDorisIdentifier(spec.Nested.Path)
				ok = true
			}
			if !ok {
				if t.Schema != nil && (len(t.Schema.Fields) > 0 || len(t.Schema.NestedRoots) > 0 || t.Schema.DorisTable != "") {
					if schemaHasMappedNonNestedPathR66(t.Schema, spec.Nested.Path) {
						if t.searchErr == nil {
							t.searchErr = fmt.Errorf("[nested] failed to find nested object under path [%s]", spec.Nested.Path)
						}
						continue
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, '_nested_doc_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(CAST([] AS ARRAY<STRING>)) `_nt` AS `_nel` WHERE %s`_nel` IS NOT NULL",
						quoteStr(fullAggName), wherePrefix,
					))
					continue
				}
				corrCol = "n__" + schema.SanitizeDorisIdentifier(spec.Nested.Path)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_nested_doc_count' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel` WHERE %s`_nel` IS NOT NULL",
				quoteStr(fullAggName), corrCol, wherePrefix,
			))
			subAggs := spec.SubAggs()
			subNames := make([]string, 0, len(subAggs))
			for sk := range subAggs {
				subNames = append(subNames, sk)
			}
			sort.Strings(subNames)
			nestedRelJSON := func(f string) string {
				return quoteStr(t.nestedRelativeJSONPath(f, true, spec.Nested.Path))
			}
			for _, subName := range subNames {
				subSpec := subAggs[subName]
				subFull := fullAggName + "." + subName
				switch {
				case subSpec.ReverseNested != nil:
					rnWhere := fmt.Sprintf("`%s` IS NOT NULL AND array_size(`%s`) > 0", corrCol, corrCol)
					if extraWhere != "" {
						rnWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, rnWhere)
					}
					rnPathRaw, _ := subSpec.ReverseNested["path"].(string)
					rnPath := strings.TrimSpace(rnPathRaw)
					if rnPath != "" && t.Schema != nil {
						t.appendAggBranches(branches, subIdx, fullAggName, rnWhere, map[string]esast.AggSpec{
							subName: {
								Nested: &esast.NestedAggSpec{Path: rnPath},
								Aggs:   subSpec.SubAggs(),
							},
						})
					} else {
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, '_reverse_nested' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
								"FROM `base_matched` WHERE %s",
							quoteStr(subFull), rnWhere,
						))
						if rnSubAggs := subSpec.SubAggs(); len(rnSubAggs) > 0 {
							t.appendAggBranches(branches, subIdx, subFull, rnWhere, rnSubAggs)
						}
					}
				case subSpec.EffectiveTerms() != nil:
					subTerms := subSpec.EffectiveTerms()
					size := t.maxAggBuckets()
					if capSz := t.capBucketSize(subTerms.Size); capSz > size {
						size = capSz
					}
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effField := subTerms.Field
					if effField == "" && subTerms.Script != nil {
						if df, ok := extractSimpleDocFieldFromScript(subTerms.Script); ok {
							effField = df
						}
					}
					relJSONPath := nestedRelJSON(effField)
					rawElemExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					isNestedMultiVal := false
					var mvTbl, mvElem, mvArrExpr, mvRawCol string
					if effField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effField, true, nestedElemCtx)
						isNestedMultiVal = nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued
						if isNestedMultiVal {
							*subIdx++
							mvTbl = fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem = fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvRawCol = rawElemExpr
							mvArrExpr = sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effField, true, spec.Nested.Path), mvRawCol)
							rawElemExpr = mvElem
						}
					}
					if subTerms.Script != nil {
						overrideExpr := ""
						if effField != "" {
							overrideExpr = rawElemExpr
						}
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subTerms.Script, effField, overrideExpr, nestedElemCtx); ok {
							rawElemExpr = fmt.Sprintf("CAST(%s AS STRING)", scriptExpr)
						}
					} else if effField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effField, true, nestedElemCtx)
						if effectiveDorisScalarType(nb) == schema.DorisBoolean {
							rawElemExpr = fmt.Sprintf("CAST(CASE WHEN %s IS NULL THEN NULL WHEN LOWER(%s) IN ('true', '1') THEN 'true' ELSE 'false' END AS STRING)", rawElemExpr, rawElemExpr)
						} else if nb.EffectiveLowercase(!strings.HasSuffix(effField, ".keyword")) {
							rawElemExpr = fmt.Sprintf("CAST(LOWER(%s) AS STRING)", rawElemExpr)
						}
					}
					*subIdx++
					termsDocCountExpr := "COUNT(*)"
					if isNestedMultiVal {
						termsDocCountExpr = nestedObjDocCountExprR97("`_nel`")
					}
					var bucketExpr, fromExpr, whereExpr string
					if subTerms.Missing != nil || subTerms.MissingBucket {
						missingLit := "'__ES_MISSING_BUCKET__'"
						if subTerms.Missing != nil {
							missingLit = quoteStr(formatMissingScalar(subTerms.Missing))
						}
						bucketExpr = fmt.Sprintf("COALESCE(%s, %s)", rawElemExpr, missingLit)
						fromExpr = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
						if isNestedMultiVal {
							fromExpr = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", fromExpr, mvRawCol, mvArrExpr, mvArrExpr, mvTbl, mvElem)
						}
						whereExpr = "1=1"
						wCond := ""
						if wherePrefix != "" {
							whereExpr = strings.TrimSuffix(wherePrefix, " AND ")
							wCond = "WHERE " + whereExpr + " "
						}
						*branches = append(*branches, fmt.Sprintf(
							"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
								"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM %s "+
								"%s"+
								"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
								") `_agg_sub_%d`",
							quoteStr(subFull), bucketExpr, termsDocCountExpr, fromExpr, wCond, size, *subIdx,
						))
					} else {
						bucketExpr = rawElemExpr
						fromExpr = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
						if isNestedMultiVal {
							fromExpr = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", fromExpr, mvArrExpr, mvTbl, mvElem)
							whereExpr = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						} else {
							whereExpr = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawElemExpr)
						}
						*branches = append(*branches, fmt.Sprintf(
							"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
								"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
								"FROM %s "+
								"WHERE %s "+
								"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
								") `_agg_sub_%d`",
							quoteStr(subFull), bucketExpr, termsDocCountExpr, fromExpr, whereExpr, size, *subIdx,
						))
					}
					if nestedChildSubs := subSpec.SubAggs(); len(nestedChildSubs) > 0 {
						nextKeyExpr, nextFrom, nextWhere := bucketExpr, fromExpr, whereExpr
						if isNestedMultiVal {
							nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, fromExpr, whereExpr, bucketExpr, nestedElemCtx)
						}
						t.appendGroupedBucketSubAggsWithNested(
							branches,
							subIdx,
							subFull,
							nextKeyExpr,
							nextFrom,
							nextWhere,
							nestedElemCtx,
							nestedChildSubs,
						)
					}
				case subSpec.Avg != nil, subSpec.Sum != nil, subSpec.Min != nil, subSpec.Max != nil:
					var fn, field string
					var miss, script any
					switch {
					case subSpec.Avg != nil:
						fn, field, miss, script = "AVG", subSpec.Avg.Field, subSpec.Avg.Missing, subSpec.Avg.Script
					case subSpec.Sum != nil:
						fn, field, miss, script = "SUM", subSpec.Sum.Field, subSpec.Sum.Missing, subSpec.Sum.Script
					case subSpec.Min != nil:
						fn, field, miss, script = "MIN", subSpec.Min.Field, subSpec.Min.Missing, subSpec.Min.Script
					case subSpec.Max != nil:
						fn, field, miss, script = "MAX", subSpec.Max.Field, subSpec.Max.Missing, subSpec.Max.Script
					}
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					if field == "" && script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(script); ok {
							field = docF
						}
					}
					relJSONPath := nestedRelJSON(field)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					numExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawJsonExpr)
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawJsonExpr)
					if field != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(field, false, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(field, false, spec.Nested.Path), rawJsonExpr)
							if miss != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							numExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if miss != nil {
						if mf, ok := resolveHistogramMissingFloat(miss); ok {
							if field != "" {
								numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					if script != nil {
						overrideExpr := ""
						if field != "" {
							overrideExpr = numExpr
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, field, overrideExpr, nestedElemCtx); ok {
							numExpr = scriptExpr
							if miss != nil && field == "" {
								if mf, ok := resolveHistogramMissingFloat(miss); ok {
									numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
								}
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					havingClause := ""
					if fn == "AVG" || fn == "MIN" || fn == "MAX" {
						havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", numExpr)
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s%s",
						quoteStr(subFull), fn, numExpr, nFrom, nWhere, havingClause,
					))
				case subSpec.EffectiveStats() != nil:
					statsSpec := subSpec.EffectiveStats()
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effStatsField := statsSpec.Field
					if effStatsField == "" && statsSpec.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(statsSpec.Script); ok {
							effStatsField = docF
						}
					}
					relJSONPath := nestedRelJSON(effStatsField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					numExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawJsonExpr)
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawJsonExpr)
					if effStatsField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effStatsField, false, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effStatsField, false, spec.Nested.Path), rawJsonExpr)
							if statsSpec.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							numExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if statsSpec.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(statsSpec.Missing); ok {
							if effStatsField != "" {
								numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					if statsSpec.Script != nil {
						overrideExpr := ""
						if effStatsField != "" {
							overrideExpr = numExpr
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(statsSpec.Script, effStatsField, overrideExpr, nestedElemCtx); ok {
							numExpr = scriptExpr
							if statsSpec.Missing != nil && effStatsField == "" {
								if mf, ok := resolveHistogramMissingFloat(statsSpec.Missing); ok {
									numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
								}
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					statOps := []struct{ key, fn string }{
						{"_stats_count", "COUNT"},
						{"_stats_min", "MIN"},
						{"_stats_max", "MAX"},
						{"_stats_avg", "AVG"},
						{"_stats_sum", "SUM"},
					}
					if subSpec.ExtendedStats != nil {
						statOps = append(statOps, struct{ key, fn string }{"_stats_std", "STDDEV_POP"})
					}
					for _, statOp := range statOps {
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
								"FROM %s WHERE %s",
							quoteStr(subFull), quoteStr(statOp.key), statOp.fn, numExpr, nFrom, nWhere,
						))
					}
				case subSpec.Percentiles != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effPctField := subSpec.Percentiles.Field
					if effPctField == "" && subSpec.Percentiles.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.Percentiles.Script); ok {
							effPctField = docF
						}
					}
					relJSONPath := nestedRelJSON(effPctField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					numExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawJsonExpr)
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawJsonExpr)
					if effPctField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effPctField, false, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effPctField, false, spec.Nested.Path), rawJsonExpr)
							if subSpec.Percentiles.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							numExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.Percentiles.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Percentiles.Missing); ok {
							if effPctField != "" {
								numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					if subSpec.Percentiles.Script != nil {
						overrideExpr := ""
						if effPctField != "" {
							overrideExpr = numExpr
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Percentiles.Script, effPctField, overrideExpr, nestedElemCtx); ok {
							numExpr = scriptExpr
							if subSpec.Percentiles.Missing != nil && effPctField == "" {
								if mf, ok := resolveHistogramMissingFloat(subSpec.Percentiles.Missing); ok {
									numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
								}
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					for _, pct := range subSpec.Percentiles.EffectivePercents() {
						q := pct / 100.0
						if q < 0 {
							q = 0
						} else if q > 1 {
							q = 1
						}
						pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
						if !strings.Contains(pctKey, ".") {
							pctKey += ".0"
						}
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
								"FROM %s WHERE %s HAVING COUNT(%s) > 0",
							quoteStr(subFull), quoteStr(pctKey), numExpr, strconv.FormatFloat(q, 'f', -1, 64), nFrom, nWhere, numExpr,
						))
					}
					*branches = append(*branches, sqlCollectRawValuesBranch(
						subFull, numExpr, nFrom, nWhere,
					))
				case subSpec.PercentileRanks != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effPRField := subSpec.PercentileRanks.Field
					if effPRField == "" && subSpec.PercentileRanks.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.PercentileRanks.Script); ok {
							effPRField = docF
						}
					}
					relJSONPath := nestedRelJSON(effPRField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					numExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawJsonExpr)
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawJsonExpr)
					if effPRField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effPRField, false, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effPRField, false, spec.Nested.Path), rawJsonExpr)
							if subSpec.PercentileRanks.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							numExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.PercentileRanks.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.PercentileRanks.Missing); ok {
							if effPRField != "" {
								numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					if subSpec.PercentileRanks.Script != nil {
						overrideExpr := ""
						if effPRField != "" {
							overrideExpr = numExpr
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.PercentileRanks.Script, effPRField, overrideExpr, nestedElemCtx); ok {
							numExpr = scriptExpr
							if subSpec.PercentileRanks.Missing != nil && effPRField == "" {
								if mf, ok := resolveHistogramMissingFloat(subSpec.PercentileRanks.Missing); ok {
									numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
								}
							}
							if subSpec.PercentileRanks.Missing != nil {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
							} else {
								nWhere = fmt.Sprintf("%s(%s) IS NOT NULL", wherePrefix, numExpr)
							}
						}
					}
					for _, val := range subSpec.PercentileRanks.Values {
						valKey := strconv.FormatFloat(val, 'f', -1, 64)
						if !strings.Contains(valKey, ".") {
							valKey += ".0"
						}
						valLit := strconv.FormatFloat(val, 'f', -1, 64)
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN %s <= %s THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` "+
								"FROM %s WHERE %s",
							quoteStr(subFull), quoteStr(valKey), numExpr, valLit, nFrom, nWhere,
						))
					}
					*branches = append(*branches, sqlCollectRawValuesBranch(
						subFull, numExpr, nFrom, nWhere,
					))
				case subSpec.Boxplot != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effBoxField := subSpec.Boxplot.Field
					if effBoxField == "" && subSpec.Boxplot.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.Boxplot.Script); ok {
							effBoxField = docF
						}
					}
					relJSONPath := nestedRelJSON(effBoxField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					numExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rawJsonExpr)
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, rawJsonExpr)
					if effBoxField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effBoxField, false, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effBoxField, false, spec.Nested.Path), rawJsonExpr)
							if subSpec.Boxplot.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							numExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.Boxplot.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Boxplot.Missing); ok {
							if effBoxField != "" {
								numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					if subSpec.Boxplot.Script != nil {
						overrideExpr := ""
						if effBoxField != "" {
							overrideExpr = numExpr
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Boxplot.Script, effBoxField, overrideExpr, nestedElemCtx); ok {
							numExpr = scriptExpr
							if subSpec.Boxplot.Missing != nil && effBoxField == "" {
								if mf, ok := resolveHistogramMissingFloat(subSpec.Boxplot.Missing); ok {
									numExpr = fmt.Sprintf("COALESCE(%s, %s)", numExpr, strconv.FormatFloat(mf, 'f', -1, 64))
								}
							}
							nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
						}
					}
					for _, pct := range []float64{0.0, 25.0, 50.0, 75.0, 100.0} {
						q := pct / 100.0
						pctKey := fmt.Sprintf("%.1f", pct)
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
								"FROM %s WHERE %s HAVING COUNT(%s) > 0",
							quoteStr(subFull), quoteStr(pctKey), numExpr, strconv.FormatFloat(q, 'f', -1, 64), nFrom, nWhere, numExpr,
						))
					}
					*branches = append(*branches, sqlCollectRawValuesBranch(
						subFull, numExpr, nFrom, nWhere,
					))
				case subSpec.StringStats != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effSSField := subSpec.StringStats.Field
					if effSSField == "" && subSpec.StringStats.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.StringStats.Script); ok {
							effSSField = docF
						}
					}
					relJSONPath := nestedRelJSON(effSSField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					valExpr := rawJsonExpr
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, valExpr)
					if effSSField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effSSField, true, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effSSField, true, spec.Nested.Path), rawJsonExpr)
							if subSpec.StringStats.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							valExpr = mvElem
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.StringStats.Missing != nil {
						if effSSField != "" {
							valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.StringStats.Missing)))
						} else {
							valExpr = quoteStr(formatMissingScalar(subSpec.StringStats.Missing))
						}
						nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
					}
					if subSpec.StringStats.Script != nil {
						overrideExpr := ""
						if effSSField != "" {
							overrideExpr = valExpr
						}
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.StringStats.Script, effSSField, overrideExpr, nestedElemCtx); ok {
							valExpr = scriptExpr
							if subSpec.StringStats.Missing != nil && effSSField == "" {
								valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.StringStats.Missing)))
							}
							if subSpec.StringStats.Missing != nil {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
							} else {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL AND (%s) IS NOT NULL", wherePrefix, valExpr)
							}
						}
					}
					lenExpr := fmt.Sprintf("CAST(CHAR_LENGTH(CAST(%s AS STRING)) AS DOUBLE)", valExpr)
					for _, op := range []struct{ key, fn string }{
						{"_stats_count", "COUNT"},
						{"_stats_min", "MIN"},
						{"_stats_max", "MAX"},
						{"_stats_avg", "AVG"},
					} {
						*branches = append(*branches, fmt.Sprintf(
							"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
								"FROM %s WHERE %s",
							quoteStr(subFull), quoteStr(op.key), op.fn, lenExpr, nFrom, nWhere,
						))
					}
				case subSpec.Cardinality != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effCardField := subSpec.Cardinality.Field
					if effCardField == "" && subSpec.Cardinality.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.Cardinality.Script); ok {
							effCardField = docF
						}
					}
					relJSONPath := nestedRelJSON(effCardField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					valExpr := rawJsonExpr
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, valExpr)
					if effCardField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effCardField, true, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effCardField, true, spec.Nested.Path), rawJsonExpr)
							if subSpec.Cardinality.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							valExpr = mvElem
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.Cardinality.Missing != nil {
						if effCardField != "" {
							valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.Cardinality.Missing)))
						}
						nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
					}
					if subSpec.Cardinality.Script != nil {
						overrideExpr := ""
						if effCardField != "" {
							overrideExpr = valExpr
						}
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.Cardinality.Script, effCardField, overrideExpr, nestedElemCtx); ok {
							valExpr = scriptExpr
							if subSpec.Cardinality.Missing != nil && effCardField == "" {
								valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.Cardinality.Missing)))
							}
							if subSpec.Cardinality.Missing != nil {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
							} else {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL AND (%s) IS NOT NULL", wherePrefix, valExpr)
							}
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT %s) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s",
						quoteStr(subFull), valExpr, nFrom, nWhere,
					))
				case subSpec.ValueCount != nil:
					nestedElemCtx := &nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"}
					effVCField := subSpec.ValueCount.Field
					if effVCField == "" && subSpec.ValueCount.Script != nil {
						if docF, ok := extractSimpleDocFieldFromScript(subSpec.ValueCount.Script); ok {
							effVCField = docF
						}
					}
					relJSONPath := nestedRelJSON(effVCField)
					rawJsonExpr := fmt.Sprintf("json_extract_string(`_nel`, %s)", relJSONPath)
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					valExpr := rawJsonExpr
					nWhere := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, valExpr)
					if effVCField != "" && t.Schema != nil {
						_, nb := t.resolveFieldInNestedCtx(effVCField, true, nestedElemCtx)
						if nb.Kind == schema.StorageNestedSubfield && nb.NestedPath == spec.Nested.Path && nb.IsMultiValued {
							*subIdx++
							mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
							mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
							mvArr := sqlNestedMaybeArrayExprR97("`_nel`", t.nestedRelativeJSONPath(effVCField, true, spec.Nested.Path), rawJsonExpr)
							if subSpec.ValueCount.Missing != nil {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", nFrom, rawJsonExpr, mvArr, mvArr, mvTbl, mvElem)
							} else {
								nFrom = fmt.Sprintf("%s LATERAL VIEW EXPLODE(%s) %s AS %s", nFrom, mvArr, mvTbl, mvElem)
							}
							valExpr = mvElem
							nWhere = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, mvElem)
						}
					}
					if subSpec.ValueCount.Missing != nil {
						if effVCField != "" {
							valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.ValueCount.Missing)))
						}
						nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
					}
					if subSpec.ValueCount.Script != nil {
						overrideExpr := ""
						if effVCField != "" {
							overrideExpr = valExpr
						}
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.ValueCount.Script, effVCField, overrideExpr, nestedElemCtx); ok {
							valExpr = scriptExpr
							if subSpec.ValueCount.Missing != nil && effVCField == "" {
								valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", valExpr, quoteStr(formatMissingScalar(subSpec.ValueCount.Missing)))
							}
							if subSpec.ValueCount.Missing != nil {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
							} else {
								nWhere = fmt.Sprintf("%s`_nel` IS NOT NULL AND (%s) IS NOT NULL", wherePrefix, valExpr)
							}
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s",
						quoteStr(subFull), valExpr, nFrom, nWhere,
					))
				default:
					nFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_nt` AS `_nel`", corrCol)
					nWhere := fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
					t.appendGroupedBucketSubAggsWithNested(
						branches,
						subIdx,
						fullAggName,
						"'_nested_doc_count'",
						nFrom,
						nWhere,
						&nestedCtx{nestedPath: spec.Nested.Path, elemVar: "`_nel`"},
						map[string]esast.AggSpec{subName: subSpec},
					)
				}
			}

		case spec.Filter != nil:
			prevInFilter := t.inFilterAggQuery
			t.inFilterAggQuery = true
			cond := t.CompileQuery(spec.Filter, false, nil)
			t.inFilterAggQuery = prevInFilter
			condSafe := cond.EffectiveSafeWhere()
			combinedWhere := condSafe
			if extraWhere != "" {
				combinedWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, condSafe)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_filter' AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s",
				quoteStr(fullAggName), t.sqlDocCountSumExpr(), combinedWhere,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendAggBranches(branches, subIdx, fullAggName, combinedWhere, subAggs)
			}

		case spec.Filters != nil && (len(spec.Filters.Filters) > 0 || len(spec.Filters.AnonymousFilters) > 0 || spec.Filters.OtherBucket):
			var matchedConds []string
			if spec.Filters.IsAnonymous {
				for i, fq := range spec.Filters.AnonymousFilters {
					fk := strconv.Itoa(i)
					prevInFilter := t.inFilterAggQuery
					t.inFilterAggQuery = true
					cond := t.CompileQuery(&fq, false, nil)
					t.inFilterAggQuery = prevInFilter
					condSafe := cond.EffectiveSafeWhere()
					matchedConds = append(matchedConds, fmt.Sprintf("(%s)", condSafe))
					combinedWhere := condSafe
					if extraWhere != "" {
						combinedWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, condSafe)
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` WHERE %s",
						quoteStr(fullAggName), quoteStr(fk), t.sqlDocCountSumExpr(), combinedWhere,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						t.appendBucketScopedSubAggs(branches, subIdx, fullAggName, fk, combinedWhere, subAggs)
					}
				}
			} else {
				fKeys := make([]string, 0, len(spec.Filters.Filters))
				for fk := range spec.Filters.Filters {
					fKeys = append(fKeys, fk)
				}
				sort.Strings(fKeys)
				for _, fk := range fKeys {
					fq := spec.Filters.Filters[fk]
					prevInFilter := t.inFilterAggQuery
					t.inFilterAggQuery = true
					cond := t.CompileQuery(&fq, false, nil)
					t.inFilterAggQuery = prevInFilter
					condSafe := cond.EffectiveSafeWhere()
					matchedConds = append(matchedConds, fmt.Sprintf("(%s)", condSafe))
					combinedWhere := condSafe
					if extraWhere != "" {
						combinedWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, condSafe)
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` WHERE %s",
						quoteStr(fullAggName), quoteStr(fk), t.sqlDocCountSumExpr(), combinedWhere,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						t.appendBucketScopedSubAggs(branches, subIdx, fullAggName, fk, combinedWhere, subAggs)
					}
				}
			}
			if spec.Filters.OtherBucket {
				otherKey := spec.Filters.EffectiveOtherBucketKey()
				otherWhere := "TRUE"
				if len(matchedConds) > 0 {
					otherWhere = fmt.Sprintf("NOT COALESCE(%s, FALSE)", strings.Join(matchedConds, " OR "))
				}
				if extraWhere != "" {
					otherWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, otherWhere)
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s",
					quoteStr(fullAggName), quoteStr(otherKey), t.sqlDocCountSumExpr(), otherWhere,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					t.appendBucketScopedSubAggs(branches, subIdx, fullAggName, otherKey, otherWhere, subAggs)
				}
			}

		case spec.Missing != nil:
			missingWhere := "FALSE"
			if spec.Missing.Missing == nil {
				existsPred := t.compileExistsPredicate(spec.Missing.Field, nil)
				missingWhere = fmt.Sprintf("%sNOT (%s)", wherePrefix, existsPred)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_missing' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s",
				quoteStr(fullAggName), missingWhere,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendAggBranches(branches, subIdx, fullAggName, missingWhere, subAggs)
			}

		case spec.Cardinality != nil:
			effCardField := spec.Cardinality.Field
			if effCardField == "" && spec.Cardinality.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.Cardinality.Script); ok {
					effCardField = docF
				}
			}
			_, b := t.resolveFieldInNestedCtx(effCardField, true, nil)
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				arrCol := b.EffectiveArrayColumn(true)
				valExpr := "`_elem`"
				explodeExpr := fmt.Sprintf("`%s`", arrCol)
				wClause := fmt.Sprintf(" WHERE %s`_elem` IS NOT NULL", wherePrefix)
				if spec.Cardinality.Missing != nil {
					missLit := quoteStr(formatMissingScalar(spec.Cardinality.Missing))
					valExpr = fmt.Sprintf("COALESCE(`_elem`, %s)", missLit)
					explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
					wClause = ""
					if extraWhere != "" {
						wClause = " WHERE " + extraWhere
					}
				}
				if spec.Cardinality.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(spec.Cardinality.Script, effCardField, valExpr, nil); ok {
						valExpr = scriptExpr
					}
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT %s) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_t` AS `_elem`%s",
					quoteStr(fullAggName), valExpr, explodeExpr, wClause,
				))
			} else {
				col := t.sqlColumnRef(effCardField, true, nil)
				if effCardField != "" && t.isAutoPartitionDateField(b) {
					col = t.autoPartitionEpochMillisSQLExpr(effCardField, b)
				}
				if spec.Cardinality.Missing != nil && effCardField != "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(spec.Cardinality.Missing)))
				}
				if spec.Cardinality.Script != nil {
					overrideExpr := ""
					if effCardField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(spec.Cardinality.Script, effCardField, overrideExpr, nil); ok {
						col = scriptExpr
					}
				}
				if spec.Cardinality.Missing != nil && effCardField == "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(spec.Cardinality.Missing)))
				}
				wClause := ""
				if extraWhere != "" {
					wClause = " WHERE " + extraWhere
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT %s) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched`%s",
					quoteStr(fullAggName), col, wClause,
				))
			}

		case spec.Avg != nil:
			t.appendMetricAggBranchWithMissingAndScript(branches, fullAggName, "AVG", spec.Avg.Field, extraWhere, spec.Avg.Missing, spec.Avg.Script)
		case spec.Sum != nil:
			t.appendMetricAggBranchWithMissingAndScript(branches, fullAggName, "SUM", spec.Sum.Field, extraWhere, spec.Sum.Missing, spec.Sum.Script)
		case spec.Min != nil:
			t.appendMetricAggBranchWithMissingAndScript(branches, fullAggName, "MIN", spec.Min.Field, extraWhere, spec.Min.Missing, spec.Min.Script)
		case spec.Max != nil:
			t.appendMetricAggBranchWithMissingAndScript(branches, fullAggName, "MAX", spec.Max.Field, extraWhere, spec.Max.Missing, spec.Max.Script)
		case spec.ValueCount != nil:
			t.appendValueCountAggBranchWithMissingAndScript(branches, fullAggName, spec.ValueCount.Field, extraWhere, spec.ValueCount.Missing, spec.ValueCount.Script)

		case spec.Rate != nil:
			if spec.Rate.Field == "" && spec.Rate.Script == nil {
				countExpr := "COUNT(`_id`)"
				if t.useDocCountFieldSQL() {
					countExpr = t.sqlDocCountSumExpr()
				}
				wClause := ""
				if extraWhere != "" {
					wClause = " WHERE " + extraWhere
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` FROM `base_matched`%s",
					quoteStr(fullAggName), countExpr, wClause,
				))
			} else if strings.EqualFold(spec.Rate.Mode, "value_count") {
				t.appendValueCountAggBranchWithMissingAndScript(branches, fullAggName, spec.Rate.Field, extraWhere, nil, spec.Rate.Script)
			} else {
				t.appendMetricAggBranchWithMissingAndScript(branches, fullAggName, "SUM", spec.Rate.Field, extraWhere, nil, spec.Rate.Script)
			}

		case spec.EffectiveStats() != nil:
			statsSpec := spec.EffectiveStats()
			effStatsField := statsSpec.Field
			if effStatsField == "" && statsSpec.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(statsSpec.Script); ok {
					effStatsField = docF
				}
			}
			b := t.Schema.ResolveField(effStatsField)
			statOps := []struct{ key, fn string }{
				{"_stats_count", "COUNT"},
				{"_stats_min", "MIN"},
				{"_stats_max", "MAX"},
				{"_stats_avg", "AVG"},
				{"_stats_sum", "SUM"},
			}
			if spec.ExtendedStats != nil {
				statOps = append(statOps, struct{ key, fn string }{"_stats_std", "STDDEV_POP"})
			}
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effStatsField, b, nil)
				wCond := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
				hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
				hCnt := "TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)"
				histStatExprs := []struct{ key, expr string }{
					{"_stats_count", fmt.Sprintf("COALESCE(SUM(%s), 0)", hCnt)},
					{"_stats_min", fmt.Sprintf("COALESCE(MIN(%s), 0)", hVal)},
					{"_stats_max", fmt.Sprintf("COALESCE(MAX(%s), 0)", hVal)},
					{"_stats_avg", fmt.Sprintf("COALESCE(SUM((%s) * (%s)) / NULLIF(SUM(%s), 0), 0)", hVal, hCnt, hCnt)},
					{"_stats_sum", fmt.Sprintf("COALESCE(SUM((%s) * (%s)), 0)", hVal, hCnt)},
				}
				for _, hs := range histStatExprs {
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s",
						quoteStr(fullAggName), quoteStr(hs.key), hs.expr, hArrExpr, wCond,
					))
				}
			} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				arrCol := b.EffectiveArrayColumn(true)
				valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
				if b.ESType == "date_nanos" {
					valExpr = "(TRY_CAST(`_nel` AS DOUBLE) / 1000000.0)"
				}
				explodeExpr := fmt.Sprintf("`%s`", arrCol)
				wCond := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
				if statsSpec.Missing != nil {
					if mf, ok := resolveHistogramMissingFloat(statsSpec.Missing); ok {
						valExpr = fmt.Sprintf("COALESCE(%s, %s)", valExpr, strconv.FormatFloat(mf, 'f', -1, 64))
						explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
						wCond = ""
						if extraWhere != "" {
							wCond = " WHERE " + extraWhere
						}
					}
				}
				if statsSpec.Script != nil {
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(statsSpec.Script, effStatsField, valExpr, nil); ok {
						valExpr = scriptExpr
					}
				}
				for _, statOp := range statOps {
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s",
						quoteStr(fullAggName), quoteStr(statOp.key), statOp.fn, valExpr, explodeExpr, wCond,
					))
				}
			} else {
				col := t.sqlNumericColumnRef(effStatsField, nil)
				if statsSpec.Missing != nil && effStatsField != "" {
					if mf, ok := resolveHistogramMissingFloat(statsSpec.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
					}
				}
				if statsSpec.Script != nil {
					overrideExpr := ""
					if effStatsField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(statsSpec.Script, effStatsField, overrideExpr, nil); ok {
						col = scriptExpr
					}
				}
				if statsSpec.Missing != nil && effStatsField == "" {
					if mf, ok := resolveHistogramMissingFloat(statsSpec.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
					}
				}
				wClause := ""
				if extraWhere != "" {
					wClause = " WHERE " + extraWhere
				}
				for _, statOp := range statOps {
					aggCol := castScalarNumericAggColForDoris(statOp.fn, col, b)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched`%s",
						quoteStr(fullAggName), quoteStr(statOp.key), statOp.fn, aggCol, wClause,
					))
				}
			}

		case spec.StringStats != nil:
			effSSField := spec.StringStats.Field
			if effSSField == "" && spec.StringStats.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.StringStats.Script); ok {
					effSSField = docF
				}
			}
			b := t.Schema.ResolveEffectiveField(effSSField, true)
			statOps := []struct{ key, fn string }{
				{"_stats_count", "COUNT"},
				{"_stats_min", "MIN"},
				{"_stats_max", "MAX"},
				{"_stats_avg", "AVG"},
			}
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				arrCol := b.EffectiveArrayColumn(true)
				valExpr := "CAST(`_nel` AS STRING)"
				explodeExpr := fmt.Sprintf("`%s`", arrCol)
				wCond := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
				if spec.StringStats.Missing != nil {
					missLit := quoteStr(formatMissingScalar(spec.StringStats.Missing))
					valExpr = fmt.Sprintf("COALESCE(CAST(`_nel` AS STRING), %s)", missLit)
					explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
					wCond = ""
					if extraWhere != "" {
						wCond = " WHERE " + extraWhere
					}
				}
				if spec.StringStats.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(spec.StringStats.Script, effSSField, valExpr, nil); ok {
						valExpr = fmt.Sprintf("CAST(%s AS STRING)", scriptExpr)
					}
				}
				lenExpr := fmt.Sprintf("CAST(CHAR_LENGTH(%s) AS DOUBLE)", valExpr)
				for _, statOp := range statOps {
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s",
						quoteStr(fullAggName), quoteStr(statOp.key), statOp.fn, lenExpr, explodeExpr, wCond,
					))
				}
			} else {
				col := t.sqlColumnRef(effSSField, true, nil)
				notNullCond := fmt.Sprintf("%s IS NOT NULL", col)
				if spec.StringStats.Missing != nil && effSSField != "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(spec.StringStats.Missing)))
					notNullCond = ""
				}
				if spec.StringStats.Script != nil {
					overrideExpr := ""
					if effSSField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(spec.StringStats.Script, effSSField, overrideExpr, nil); ok {
						col = scriptExpr
						notNullCond = fmt.Sprintf("%s IS NOT NULL", col)
					}
				}
				if spec.StringStats.Missing != nil && effSSField == "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(spec.StringStats.Missing)))
					notNullCond = ""
				}
				wClause := ""
				if notNullCond != "" {
					wClause = fmt.Sprintf(" WHERE %s%s", wherePrefix, notNullCond)
				} else if extraWhere != "" {
					wClause = " WHERE " + extraWhere
				}
				lenExpr := fmt.Sprintf("CAST(CHAR_LENGTH(CAST(%s AS STRING)) AS DOUBLE)", col)
				for _, statOp := range statOps {
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched`%s",
						quoteStr(fullAggName), quoteStr(statOp.key), statOp.fn, lenExpr, wClause,
					))
				}
			}

		case spec.Boxplot != nil:
			effBpField := spec.Boxplot.Field
			if effBpField == "" && spec.Boxplot.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.Boxplot.Script); ok {
					effBpField = docF
				}
			}
			b := t.Schema.ResolveField(effBpField)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effBpField, b, nil)
				wCond := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
				hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
				hCnt := "TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)"
				for _, bp := range []struct {
					key string
					q   float64
				}{
					{"0.0", 0.0},
					{"25.0", 0.25},
					{"50.0", 0.50},
					{"75.0", 0.75},
					{"100.0", 1.0},
				} {
					*branches = append(*branches, sqlExactHistogramPercentileBranch(fullAggName, bp.key, hVal, hCnt, hArrExpr, wCond, bp.q))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			for _, bp := range []struct {
				key string
				q   float64
			}{
				{"0.0", 0.0},
				{"25.0", 0.25},
				{"50.0", 0.50},
				{"75.0", 0.75},
				{"100.0", 1.0},
			} {
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
					valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
					explodeExpr := fmt.Sprintf("`%s`", arrCol)
					wCond := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
					if spec.Boxplot.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(spec.Boxplot.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(`_nel` AS DOUBLE), %s)", strconv.FormatFloat(mf, 'f', -1, 64))
							explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
							wCond = ""
							if extraWhere != "" {
								wCond = " WHERE " + extraWhere
							}
						}
					}
					if spec.Boxplot.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Boxplot.Script, effBpField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %.4f), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s HAVING COUNT(%s) > 0",
						quoteStr(fullAggName), quoteStr(bp.key), valExpr, bp.q, explodeExpr, wCond, valExpr,
					))
				} else {
					col := t.sqlNumericColumnRef(effBpField, nil)
					if spec.Boxplot.Missing != nil && effBpField != "" {
						if mf, ok := resolveHistogramMissingFloat(spec.Boxplot.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					if spec.Boxplot.Script != nil {
						overrideExpr := ""
						if effBpField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Boxplot.Script, effBpField, overrideExpr, nil); ok {
							col = scriptExpr
						}
					}
					if spec.Boxplot.Missing != nil && effBpField == "" {
						if mf, ok := resolveHistogramMissingFloat(spec.Boxplot.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					wClause := ""
					if extraWhere != "" {
						wClause = " WHERE " + extraWhere
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %.4f), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched`%s HAVING COUNT(%s) > 0",
						quoteStr(fullAggName), quoteStr(bp.key), col, bp.q, wClause, col,
					))
					if bp.key == "0.0" {
						*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, col, "`base_matched`", fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)))
					}
				}
			}
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
				explodeExpr := fmt.Sprintf("`%s`", arrCol)
				wCond := fmt.Sprintf("%s`_nel` IS NOT NULL", wherePrefix)
				if spec.Boxplot.Missing != nil {
					if mf, ok := resolveHistogramMissingFloat(spec.Boxplot.Missing); ok {
						valExpr = fmt.Sprintf("COALESCE(TRY_CAST(`_nel` AS DOUBLE), %s)", strconv.FormatFloat(mf, 'f', -1, 64))
						explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
						wCond = extraWhere
					}
				}
				if spec.Boxplot.Script != nil {
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Boxplot.Script, effBpField, valExpr, nil); ok {
						valExpr = scriptExpr
					}
				}
				*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, valExpr, fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`", explodeExpr), wCond))
			}

		case spec.Percentiles != nil:
			effPctField := spec.Percentiles.Field
			if effPctField == "" && spec.Percentiles.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.Percentiles.Script); ok {
					effPctField = docF
				}
			}
			b := t.Schema.ResolveField(effPctField)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effPctField, b, nil)
				wCond := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
				hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
				hCnt := "TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)"
				for _, pct := range spec.Percentiles.EffectivePercents() {
					q := pct / 100.0
					if q < 0 {
						q = 0
					} else if q > 1 {
						q = 1
					}
					pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
					if !strings.Contains(pctKey, ".") {
						pctKey += ".0"
					}
					*branches = append(*branches, sqlExactHistogramPercentileBranch(fullAggName, pctKey, hVal, hCnt, hArrExpr, wCond, q))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			emittedRawPct := false
			for _, pct := range spec.Percentiles.EffectivePercents() {
				q := pct / 100.0
				if q < 0 {
					q = 0
				} else if q > 1 {
					q = 1
				}
				pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
				if !strings.Contains(pctKey, ".") {
					pctKey += ".0"
				}
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
					valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
					explodeExpr := fmt.Sprintf("`%s`", arrCol)
					wCond := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
					if spec.Percentiles.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(spec.Percentiles.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(`_nel` AS DOUBLE), %s)", strconv.FormatFloat(mf, 'f', -1, 64))
							explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
							wCond = ""
							if extraWhere != "" {
								wCond = " WHERE " + extraWhere
							}
						}
					}
					if spec.Percentiles.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Percentiles.Script, effPctField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s HAVING COUNT(%s) > 0",
						quoteStr(fullAggName), quoteStr(pctKey), valExpr, strconv.FormatFloat(q, 'f', -1, 64), explodeExpr, wCond, valExpr,
					))
					if !emittedRawPct {
						emittedRawPct = true
						*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, valExpr, fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`", explodeExpr), wCond))
					}
				} else {
					col := t.sqlNumericColumnRef(effPctField, nil)
					if spec.Percentiles.Missing != nil && effPctField != "" {
						if mf, ok := resolveHistogramMissingFloat(spec.Percentiles.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					if spec.Percentiles.Script != nil {
						overrideExpr := ""
						if effPctField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Percentiles.Script, effPctField, overrideExpr, nil); ok {
							col = scriptExpr
						}
					}
					if spec.Percentiles.Missing != nil && effPctField == "" {
						if mf, ok := resolveHistogramMissingFloat(spec.Percentiles.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					wClause := ""
					if extraWhere != "" {
						wClause = " WHERE " + extraWhere
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched`%s HAVING COUNT(%s) > 0",
						quoteStr(fullAggName), quoteStr(pctKey), col, strconv.FormatFloat(q, 'f', -1, 64), wClause, col,
					))
					if !emittedRawPct {
						emittedRawPct = true
						*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, col, "`base_matched`", fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)))
					}
				}
			}

		case spec.PercentileRanks != nil:
			effPrField := spec.PercentileRanks.Field
			if effPrField == "" && spec.PercentileRanks.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.PercentileRanks.Script); ok {
					effPrField = docF
				}
			}
			b := t.Schema.ResolveField(effPrField)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effPrField, b, nil)
				wCond := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
				hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
				hCnt := "TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)"
				for _, val := range spec.PercentileRanks.Values {
					valKey := strconv.FormatFloat(val, 'f', -1, 64)
					if !strings.Contains(valKey, ".") {
						valKey += ".0"
					}
					valLit := strconv.FormatFloat(val, 'f', -1, 64)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN %s <= %s THEN %s ELSE 0.0 END) / NULLIF(SUM(%s), 0), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s HAVING SUM(%s) > 0",
						quoteStr(fullAggName), quoteStr(valKey), hVal, valLit, hCnt, hCnt, hArrExpr, wCond, hCnt,
					))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			emittedRawPR := false
			for _, val := range spec.PercentileRanks.Values {
				valKey := strconv.FormatFloat(val, 'f', -1, 64)
				if !strings.Contains(valKey, ".") {
					valKey += ".0"
				}
				valLit := strconv.FormatFloat(val, 'f', -1, 64)
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
					valExpr := "TRY_CAST(`_nel` AS DOUBLE)"
					explodeExpr := fmt.Sprintf("`%s`", arrCol)
					wCond := fmt.Sprintf(" WHERE %s`_nel` IS NOT NULL", wherePrefix)
					if spec.PercentileRanks.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(spec.PercentileRanks.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(`_nel` AS DOUBLE), %s)", strconv.FormatFloat(mf, 'f', -1, 64))
							explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
							wCond = ""
							if extraWhere != "" {
								wCond = " WHERE " + extraWhere
							}
						}
					}
					if spec.PercentileRanks.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.PercentileRanks.Script, effPrField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN %s <= %s THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`%s",
						quoteStr(fullAggName), quoteStr(valKey), valExpr, valLit, explodeExpr, wCond,
					))
					if !emittedRawPR {
						emittedRawPR = true
						*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, valExpr, fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(%s) `_nt` AS `_nel`", explodeExpr), wCond))
					}
				} else {
					col := t.sqlNumericColumnRef(effPrField, nil)
					wCond := fmt.Sprintf(" WHERE %s%s IS NOT NULL", wherePrefix, col)
					if spec.PercentileRanks.Missing != nil && effPrField != "" {
						if mf, ok := resolveHistogramMissingFloat(spec.PercentileRanks.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							wCond = ""
							if extraWhere != "" {
								wCond = " WHERE " + extraWhere
							}
						}
					}
					if spec.PercentileRanks.Script != nil {
						overrideExpr := ""
						if effPrField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.PercentileRanks.Script, effPrField, overrideExpr, nil); ok {
							col = scriptExpr
							if spec.PercentileRanks.Missing == nil {
								wCond = fmt.Sprintf(" WHERE %s%s IS NOT NULL", wherePrefix, col)
							}
						}
					}
					if spec.PercentileRanks.Missing != nil && effPrField == "" {
						if mf, ok := resolveHistogramMissingFloat(spec.PercentileRanks.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							wCond = ""
							if extraWhere != "" {
								wCond = " WHERE " + extraWhere
							}
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN %s <= %s THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched`%s",
						quoteStr(fullAggName), quoteStr(valKey), col, valLit, wCond,
					))
					if !emittedRawPR {
						emittedRawPR = true
						*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, col, "`base_matched`", wCond))
					}
				}
			}

		case spec.DateHistogram != nil:
			effDHField := spec.DateHistogram.Field
			if effDHField == "" && spec.DateHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.DateHistogram.Script); ok {
					effDHField = docF
				}
			}
			b := t.Schema.ResolveField(effDHField)
			arrCol := b.EffectiveArrayColumn(true)
			col := t.sqlNumericColumnRef(effDHField, nil)
			fromClause := "`base_matched`"
			notNullCond := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				col = "TRY_CAST(`_elem` AS DOUBLE)"
				if b.ESType == "date_nanos" {
					col = "(TRY_CAST(`_elem` AS DOUBLE) / 1000000.0)"
				}
				fromClause = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_t` AS `_elem`", arrCol)
				notNullCond = fmt.Sprintf("%s`_elem` IS NOT NULL", wherePrefix)
				if spec.DateHistogram.Missing != nil {
					if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, spec.DateHistogram.Missing); ok {
						fromClause = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) `_t` AS `_elem`", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
						col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
				if spec.DateHistogram.Script != nil {
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.DateHistogram.Script, effDHField, col, nil); ok {
						col = scriptExpr
					}
				}
			} else {
				if spec.DateHistogram.Missing != nil && effDHField != "" {
					if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, spec.DateHistogram.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
				if spec.DateHistogram.Script != nil {
					overrideExpr := ""
					if effDHField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.DateHistogram.Script, effDHField, overrideExpr, nil); ok {
						col = scriptExpr
						if spec.DateHistogram.Missing == nil {
							notNullCond = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)
						}
					}
				}
				if spec.DateHistogram.Missing != nil && effDHField == "" {
					if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, spec.DateHistogram.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
			}
			maxOp := "<="
			if t.Opts.ES8Compat {
				maxOp = "<"
			}
			if spec.DateHistogram.HardBounds != nil {
				if minMs, okMin := t.resolveDateHistogramBoundMs(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Min); okMin {
					notNullCond = fmt.Sprintf("(%s) AND (%s >= %d)", notNullCond, col, minMs)
				}
				if maxMs, okMax := t.resolveDateHistogramBoundMs(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Max); okMax {
					notNullCond = fmt.Sprintf("(%s) AND (%s %s %d)", notNullCond, col, maxOp, maxMs)
				}
			}
			isRangeDH := schema.IsRangeFieldType(b.ESType) && spec.DateHistogram.Script == nil
			if isRangeDH {
				_, _, rawLoSQL, rawHiSQL := t.rangeFieldBoundsAndRawSQL(effDHField, b, nil)
				var hardMin, hardMax, extMin, extMax *float64
				if spec.DateHistogram.HardBounds != nil {
					hardMin = t.resolveDateHistogramBoundFloatPtr(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Min)
					hardMax = t.resolveDateHistogramBoundFloatPtr(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Max)
				}
				if spec.DateHistogram.ExtendedBounds != nil {
					extMin = t.resolveDateHistogramBoundFloatPtr(b, spec.DateHistogram.Format, spec.DateHistogram.ExtendedBounds.Min)
					extMax = t.resolveDateHistogramBoundFloatPtr(b, spec.DateHistogram.Format, spec.DateHistogram.ExtendedBounds.Max)
				}
				effLoSQL, effHiSQL := rangeHistogramClampedBoundsSQL(rawLoSQL, rawHiSQL, hardMin, hardMax, extMin, extMax)
				ivMs := spec.DateHistogram.EffectiveIntervalMs()
				if ivMs <= 0 {
					ivMs = 86400000
				}
				fromClause, col = buildDateRangeBucketExplodeSQLR63("`base_matched`", effLoSQL, effHiSQL, ivMs)
				notNullCond = fmt.Sprintf("%s((%s) IS NOT NULL OR (%s) IS NOT NULL) AND (%s) <= (%s)", wherePrefix, rawLoSQL, rawHiSQL, effLoSQL, effHiSQL)
				if spec.DateHistogram.HardBounds != nil {
					if minMs, okMin := t.resolveDateHistogramBoundMs(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Min); okMin {
						notNullCond = fmt.Sprintf("(%s) AND (%s >= %d)", notNullCond, col, minMs)
					}
					if maxMs, okMax := t.resolveDateHistogramBoundMs(b, spec.DateHistogram.Format, spec.DateHistogram.HardBounds.Max); okMax {
						notNullCond = fmt.Sprintf("(%s) AND (%s <= %d)", notNullCond, col, maxMs)
					}
				}
			}
			bucketExpr := t.buildDateHistogramBucketKeySQL(spec.DateHistogram, col)
			dhCountExpr := "COUNT(*)"
			if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || isRangeDH {
				dhCountExpr = "COUNT(DISTINCT `_id`)"
			}
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s "+
					"WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY TRY_CAST(`_bucket_key` AS BIGINT) ASC"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), bucketExpr, dhCountExpr, fromClause, notNullCond, *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				subBucketExpr := bucketExpr
				subFromClause := fromClause
				subWhereCond := notNullCond
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || isRangeDH {
					dedupIdx := *subIdx
					subFromClause = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, bucketExpr, dedupIdx, fromClause, notNullCond, dedupIdx, dedupIdx, dedupIdx)
					subBucketExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
					subWhereCond = "1=1"
				}
				t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, subBucketExpr,
					subFromClause, subWhereCond, subAggs)
			}

		case spec.Histogram != nil:
			interval := spec.Histogram.Interval
			if interval <= 0 {
				interval = 1.0
			}
			offset := spec.Histogram.Offset
			effHField := spec.Histogram.Field
			if effHField == "" && spec.Histogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.Histogram.Script); ok {
					effHField = docF
				}
			}
			b := t.Schema.ResolveField(effHField)
			arrCol := b.EffectiveArrayColumn(true)
			col := t.sqlNumericColumnRef(effHField, nil)
			fromClause := "`base_matched`"
			notNullCond := fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)
			hCountExpr := "COUNT(*)"
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effHField, b, nil)
				fromClause = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`", hArrExpr)
				col = "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
				hCountExpr = "COALESCE(SUM(TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS DOUBLE)), 0)"
				notNullCond = fmt.Sprintf("%s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
			} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				col = "TRY_CAST(`_elem` AS DOUBLE)"
				fromClause = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_t` AS `_elem`", arrCol)
				notNullCond = fmt.Sprintf("%s`_elem` IS NOT NULL", wherePrefix)
				if spec.Histogram.Missing != nil {
					if missVal, ok := resolveHistogramMissingFloat(spec.Histogram.Missing); ok {
						fromClause = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) `_t` AS `_elem`", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
						col = fmt.Sprintf("COALESCE(TRY_CAST(`_elem` AS DOUBLE), %s)", strconv.FormatFloat(missVal, 'f', -1, 64))
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
				if spec.Histogram.Script != nil {
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Histogram.Script, effHField, col, nil); ok {
						col = scriptExpr
					}
				}
				hCountExpr = "COUNT(DISTINCT `_id`)"
			} else {
				if spec.Histogram.Missing != nil && effHField != "" {
					if missVal, ok := resolveHistogramMissingFloat(spec.Histogram.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
				if spec.Histogram.Script != nil {
					overrideExpr := ""
					if effHField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compileMetricScriptExprWithOverride(spec.Histogram.Script, effHField, overrideExpr, nil); ok {
						col = scriptExpr
						if spec.Histogram.Missing == nil {
							notNullCond = fmt.Sprintf("%s%s IS NOT NULL", wherePrefix, col)
						}
					}
				}
				if spec.Histogram.Missing != nil && effHField == "" {
					if missVal, ok := resolveHistogramMissingFloat(spec.Histogram.Missing); ok {
						col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
						notNullCond = "1=1"
						if extraWhere != "" {
							notNullCond = extraWhere
						}
					}
				}
			}
			hMaxOp := "<="
			if t.Opts.ES8Compat {
				hMaxOp = "<"
			}
			if spec.Histogram.HardBounds != nil {
				if minF, okMin := resolveHistogramMissingFloat(spec.Histogram.HardBounds.Min); okMin {
					notNullCond = fmt.Sprintf("(%s) AND (%s >= %s)", notNullCond, col, strconv.FormatFloat(minF, 'f', -1, 64))
				}
				if maxF, okMax := resolveHistogramMissingFloat(spec.Histogram.HardBounds.Max); okMax {
					notNullCond = fmt.Sprintf("(%s) AND (%s %s %s)", notNullCond, col, hMaxOp, strconv.FormatFloat(maxF, 'f', -1, 64))
				}
			}
			isRangeHist := schema.IsRangeFieldType(b.ESType) && spec.Histogram.Script == nil
			if isRangeHist {
				_, _, rawLoSQL, rawHiSQL := t.rangeFieldBoundsAndRawSQL(effHField, b, nil)
				var hardMin, hardMax, extMin, extMax *float64
				if spec.Histogram.HardBounds != nil {
					hardMin = resolveHistogramBoundFloatPtr(spec.Histogram.HardBounds.Min)
					hardMax = resolveHistogramBoundFloatPtr(spec.Histogram.HardBounds.Max)
				}
				if spec.Histogram.ExtendedBounds != nil {
					extMin = resolveHistogramBoundFloatPtr(spec.Histogram.ExtendedBounds.Min)
					extMax = resolveHistogramBoundFloatPtr(spec.Histogram.ExtendedBounds.Max)
				}
				effLoSQL, effHiSQL := rangeHistogramClampedBoundsSQL(rawLoSQL, rawHiSQL, hardMin, hardMax, extMin, extMax)
				fromClause, col = buildRangeBucketExplodeSQL("`base_matched`", effLoSQL, effHiSQL, offset, interval)
				hCountExpr = "COUNT(DISTINCT `_id`)"
				notNullCond = fmt.Sprintf("%s((%s) IS NOT NULL OR (%s) IS NOT NULL) AND (%s) <= (%s)", wherePrefix, rawLoSQL, rawHiSQL, effLoSQL, effHiSQL)
				if spec.Histogram.HardBounds != nil {
					if minF, okMin := resolveHistogramMissingFloat(spec.Histogram.HardBounds.Min); okMin {
						notNullCond = fmt.Sprintf("(%s) AND (%s >= %s)", notNullCond, col, strconv.FormatFloat(minF, 'f', -1, 64))
					}
					if maxF, okMax := resolveHistogramMissingFloat(spec.Histogram.HardBounds.Max); okMax {
						notNullCond = fmt.Sprintf("(%s) AND (%s <= %s)", notNullCond, col, strconv.FormatFloat(maxF, 'f', -1, 64))
					}
				}
			}
			histKeyB := b
			if spec.Histogram.Script != nil {
				histKeyB = schema.FieldBinding{ESType: "double", DorisType: schema.DorisDouble}
			}
			colDiv := ensureDoubleHistogramExprR64(col, histKeyB)
			bucketExpr := t.formatHistogramBucketKeySQLWithRawR65(colDiv, fullAggName, offset, interval, histKeyB)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s "+
					"WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY TRY_CAST(`_bucket_key` AS DOUBLE) ASC"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), bucketExpr, hCountExpr, fromClause, notNullCond, *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				subBucketExpr := bucketExpr
				subFromClause := fromClause
				subWhereCond := notNullCond
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield || b.ESType == "histogram" || isRangeHist {
					dedupIdx := *subIdx
					subFromClause = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, bucketExpr, dedupIdx, fromClause, notNullCond, dedupIdx, dedupIdx, dedupIdx)
					subBucketExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
					subWhereCond = "1=1"
				}
				t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, subBucketExpr,
					subFromClause, subWhereCond, subAggs)
			}

		case spec.EffectiveRange() != nil:
			rngSpec := spec.EffectiveRange()
			now := time.Now().UTC()
			effRField := rngSpec.Field
			if effRField == "" && rngSpec.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(rngSpec.Script); ok {
					effRField = docF
				}
			}
			b := t.Schema.ResolveEffectiveField(effRField, true)
			arrCol := b.EffectiveArrayColumn(true)
			isArray := b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield
			rangeOrder := make([]int, len(rngSpec.Ranges))
			for i := range rngSpec.Ranges {
				rangeOrder[i] = i
			}
			if spec.IPRange == nil && !rngSpec.Keyed {
				rangeOrder = t.sortedRangeAggIndicesAscR63(effRField, rngSpec, now)
			}
			for _, rIdx := range rangeOrder {
				rng := rngSpec.Ranges[rIdx]
				var rWhere string
				fromSource := "`base_matched`"
				countExpr := "COUNT(*)"
				isHistRange := false
				if spec.IPRange != nil {
					ipCol := t.sqlColumnRef(effRField, true, nil)
					if isArray {
						ipCol = "`_elem`"
					}
					hexCol := sqlCanonicalIPHexExpr(ipCol)
					var conds []string
					if !isArray {
						conds = append(conds, fmt.Sprintf("%s IS NOT NULL", ipCol))
					}
					if rng.Mask != "" {
						if startHex, endHex, okCIDR := parseCanonicalIPCIDRHexBounds(rng.Mask); okCIDR {
							conds = append(conds,
								fmt.Sprintf("%s >= %s", hexCol, quoteStr(startHex)),
								fmt.Sprintf("%s <= %s", hexCol, quoteStr(endHex)),
							)
						} else {
							conds = append(conds, "1=0")
						}
					} else {
						boundsValid := true
						for _, cand := range []any{rng.From, rng.To} {
							if cand == nil {
								continue
							}
							if _, ok := parseIPToUpperHex16(cand); !ok {
								boundsValid = false
								break
							}
						}
						if !boundsValid {
							conds = append(conds, "1=0")
						} else {
							if rng.From != nil {
								if h, ok := parseIPToUpperHex16(rng.From); ok {
									conds = append(conds, fmt.Sprintf("%s >= %s", hexCol, quoteStr(h)))
								}
							}
							if rng.To != nil {
								if h, ok := parseIPToUpperHex16(rng.To); ok {
									conds = append(conds, fmt.Sprintf("%s < %s", hexCol, quoteStr(h)))
								}
							}
						}
					}
					if isArray {
						fromSource = appendLateralViewToFromClause(fromSource, fmt.Sprintf("LATERAL VIEW EXPLODE(IFNULL(`%s`, CAST([] AS ARRAY<STRING>))) `_t` AS `_elem`", arrCol))
						countExpr = "COUNT(DISTINCT `_id`)"
						rWhere = strings.Join(append([]string{"`_elem` IS NOT NULL"}, conds...), " AND ")
					} else {
						rWhere = strings.Join(conds, " AND ")
					}
				} else if b.ESType == "histogram" {
					isHistRange = true
					hArrExpr := t.histogramArrayExpr(effRField, b, nil)
					hVal := "TRY_CAST(SPLIT_PART(`_helem`, ',', 1) AS DOUBLE)"
					if rngSpec.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, hVal, nil); ok {
							hVal = scriptExpr
						}
					}
					var fromLit, toLit string
					if rng.From != nil {
						fromLit = quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))
					}
					if rng.To != nil {
						toLit = quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))
					}
					fromSource, rWhere, countExpr = compileHistogramRangeBucketSQLR65("`base_matched`", hArrExpr, "`_ht`", "`_helem`", hVal, fromLit, toLit)
				} else if isArray {
					isLargeIntArr := b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray)
					elemExpr := "TRY_CAST(`_elem` AS DOUBLE)"
					if b.ESType == "unsigned_long" || isLargeIntArr {
						elemExpr = "TRY_CAST(`_elem` AS LARGEINT)"
					} else if b.ESType == "date_nanos" {
						elemExpr = "(TRY_CAST(`_elem` AS DOUBLE) / 1000000.0)"
					}
					if rngSpec.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, elemExpr, nil); ok {
							elemExpr = scriptExpr
						}
					}
					var elemConds []string
					if rng.From != nil {
						elemConds = append(elemConds, fmt.Sprintf("%s >= %s", elemExpr, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))))
					}
					if rng.To != nil {
						elemConds = append(elemConds, fmt.Sprintf("%s < %s", elemExpr, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))))
					}
					arrExpr := typedEmptyArrayIfNullR91(b, fmt.Sprintf("`%s`", arrCol))
					if rngSpec.Missing != nil {
						if mu, okU := t.resolveUnsignedLongRangeAggMissingExact(effRField, rngSpec); okU {
							missArrLit := typedRangeMissingArraySQLR91(b, false, strconv.FormatUint(mu, 10), true)
							arrExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, missArrLit, arrCol)
						} else if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
							missArrLit := typedRangeMissingArraySQLR91(b, false, strconv.FormatFloat(mf, 'f', -1, 64), false)
							arrExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, missArrLit, arrCol)
						}
					}
					fromSource = appendLateralViewToFromClause(fromSource, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) `_t` AS `_elem`", arrExpr))
					countExpr = "COUNT(DISTINCT `_id`)"
					rWhere = strings.Join(append([]string{"`_elem` IS NOT NULL"}, elemConds...), " AND ")
				} else {
					col := t.sqlNumericColumnRef(effRField, nil)
					if rngSpec.Missing != nil && effRField != "" {
						if mu, okU := t.resolveUnsignedLongRangeAggMissingExact(effRField, rngSpec); okU {
							col = fmt.Sprintf("COALESCE(%s, CAST(%s AS LARGEINT))", t.sqlColumnRef(effRField, true, nil), strconv.FormatUint(mu, 10))
						} else if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					if rngSpec.Script != nil {
						overrideExpr := ""
						if effRField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, overrideExpr, nil); ok {
							col = scriptExpr
						}
					}
					if rngSpec.Missing != nil && effRField == "" {
						if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					var conds []string
					conds = append(conds, fmt.Sprintf("%s IS NOT NULL", col))
					if rng.From != nil {
						conds = append(conds, fmt.Sprintf("%s >= %s", col, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))))
					}
					if rng.To != nil {
						conds = append(conds, fmt.Sprintf("%s < %s", col, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))))
					}
					rWhere = strings.Join(conds, " AND ")
				}
				if extraWhere != "" {
					rWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, rWhere)
				}
				bKey := rng.EffectiveKey()
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s",
					quoteStr(fullAggName), quoteStr(bKey), countExpr, fromSource, rWhere,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					subFrom := fromSource
					subWhere := rWhere
					if isHistRange || isArray {
						*subIdx++
						dedupIdx := *subIdx
						subFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, fromSource, rWhere, dedupIdx, dedupIdx, dedupIdx)
						subWhere = "1=1"
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, quoteStr(bKey), subFrom, subWhere, subAggs)
				}
			}

		case spec.TopHits != nil:
			size := spec.TopHits.EffectiveFetchLimit()
			if topHitsNeedsRuntimeSort(spec.TopHits.Sort) && size < 100 {
				size = 100
			}
			orderBy := t.compileTopHitsOrderBy(spec.TopHits.Sort)
			wClause := ""
			if extraWhere != "" {
				wClause = " WHERE " + extraWhere
			}
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, `_id` AS `_bucket_key`, CAST(1 AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched`%s "+
					"ORDER BY %s LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), wClause, orderBy, size, *subIdx,
			))

		case spec.TopMetrics != nil:
			size := spec.TopMetrics.EffectiveSize()
			if topHitsNeedsRuntimeSort(spec.TopMetrics.Sort) && size < 100 {
				size = 100
			}
			orderBy := t.compileTopHitsOrderBy(spec.TopMetrics.Sort)
			wClause := ""
			if extraWhere != "" {
				wClause = " WHERE " + extraWhere
			}
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, `_id` AS `_bucket_key`, CAST(1 AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched`%s "+
					"ORDER BY %s LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), wClause, orderBy, size, *subIdx,
			))

		case spec.Composite != nil && len(spec.Composite.Sources) > 0:
			size := t.capBucketSize(spec.Composite.Size)
			var colExprs []string
			var sortExprs []string
			var sortDescs []bool
			var sortNumerics []bool
			var sortMeta []compositeAfterSourceMetaR91
			var sortComparables []bool
			var notNullConds []string
			var srcNames []string
			hasHistogramSrc := false
			compFrom := "`base_matched`"
			compExplodeIdx := 0
			resolveCompSourceCol := func(field string, isNumeric bool, hasMissing bool) string {
				b := t.Schema.ResolveEffectiveField(field, true)
				if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
					arrCol := b.EffectiveArrayColumn(true)
					compExplodeIdx++
					tblAlias := fmt.Sprintf("`_comp_t_%d`", compExplodeIdx)
					elemAlias := fmt.Sprintf("`_comp_el_%d`", compExplodeIdx)
					if hasMissing {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, tblAlias, elemAlias))
					} else {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, tblAlias, elemAlias))
					}
					if isNumeric {
						return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", elemAlias)
					}
					return elemAlias
				}
				if isNumeric {
					return t.sqlNumericColumnRef(field, nil)
				}
				if t.isAutoPartitionDateField(b) {
					return t.autoPartitionEpochExprForBinding(field, b)
				}
				return t.sqlColumnRef(field, true, nil)
			}
			for _, srcMap := range spec.Composite.Sources {
				srcKeys := sortedMapKeys(srcMap)
				for _, sk := range srcKeys {
					srcSpec := srcMap[sk]
					switch {
					case srcSpec.Terms != nil:
						effField := srcSpec.Terms.Field
						if effField == "" && srcSpec.Terms.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.Terms.Script); ok {
								effField = docF
							}
						}
						b := t.Schema.ResolveEffectiveField(effField, true)
						effDT := effectiveDorisScalarType(b)
						isDesc := compositeSourceOrderIsDescR79(srcSpec.Terms.Order)
						isNumOrDate := effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt || effDT == schema.DorisDouble || effDT == schema.DorisDateTimeV2 || b.ESType == "date" || b.ESType == "date_nanos"
						isNonPushable := b.ESType == "ip" || b.ESType == "version" || b.ESType == "unsigned_long" || effDT == schema.DorisLargeInt || srcSpec.Terms.Script != nil || srcSpec.Terms.MissingOrder != "" || strings.TrimSpace(srcSpec.Terms.ValueType) != ""
						if isNonPushable || srcSpec.Terms.Missing != nil || srcSpec.Terms.MissingBucket {
							hasHistogramSrc = true
						}
						hasMiss := srcSpec.Terms.Missing != nil || srcSpec.Terms.MissingBucket
						col := resolveCompSourceCol(effField, false, hasMiss)
						if srcSpec.Terms.Script != nil {
							overrideExpr := ""
							if effField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compilePolymorphicScriptExpr(srcSpec.Terms.Script, effField, overrideExpr, nil); ok {
								col = scriptExpr
							}
						}
						expr := fmt.Sprintf("CAST(%s AS STRING)", col)
						if effDT == schema.DorisBoolean && srcSpec.Terms.Script == nil {
							hasHistogramSrc = true
							expr = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", col, col)
						} else if b.EffectiveLowercase(!strings.HasSuffix(effField, ".keyword")) && srcSpec.Terms.Script == nil && !strings.HasPrefix(expr, "LOWER(") {
							hasHistogramSrc = true
							expr = fmt.Sprintf("LOWER(%s)", expr)
						}
						sortExpr := expr
						if isNumOrDate && !isNonPushable {
							if effDT == schema.DorisBigInt || effDT == schema.DorisInt || effDT == schema.DorisDateTimeV2 || b.ESType == "date" || b.ESType == "date_nanos" {
								sortExpr = fmt.Sprintf("TRY_CAST(%s AS BIGINT)", expr)
							} else {
								sortExpr = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr)
							}
						}
						if srcSpec.Terms.Missing != nil {
							expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.Terms.Missing)))
						} else if srcSpec.Terms.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						effFmt := srcSpec.Terms.Format
						if effFmt == "" {
							effFmt = b.Format
						}
						colExprs = append(colExprs, expr)
						sortExprs = append(sortExprs, sortExpr)
						sortDescs = append(sortDescs, isDesc)
						sortNumerics = append(sortNumerics, isNumOrDate && !isNonPushable)
						sortComparables = append(sortComparables, !isNonPushable && !hasMiss)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{esType: b.ESType, format: effFmt})
						srcNames = append(srcNames, sk)
					case srcSpec.DateHistogram != nil:
						isDesc := compositeSourceOrderIsDescR79(srcSpec.DateHistogram.Order)
						hasMiss := srcSpec.DateHistogram.Missing != nil || srcSpec.DateHistogram.MissingBucket
						if srcSpec.DateHistogram.Script != nil || hasMiss || srcSpec.DateHistogram.MissingOrder != "" {
							hasHistogramSrc = true
						}
						effDHField := srcSpec.DateHistogram.Field
						if effDHField == "" && srcSpec.DateHistogram.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.DateHistogram.Script); ok {
								effDHField = docF
							}
						}
						dhB := t.Schema.ResolveEffectiveField(effDHField, true)
						col := resolveCompSourceCol(effDHField, true, hasMiss)
						if dhB.ESType == "date_nanos" && (dhB.Kind == schema.StoragePromotedArray || dhB.Kind == schema.StorageNestedSubfield) {
							col = fmt.Sprintf("(%s / 1000000.0)", col)
						}
						if srcSpec.DateHistogram.Script != nil {
							overrideExpr := ""
							if effDHField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compileMetricScriptExprWithOverride(srcSpec.DateHistogram.Script, effDHField, overrideExpr, nil); ok {
								col = scriptExpr
							}
						}
						if srcSpec.DateHistogram.Missing != nil {
							if missMs, ok := t.resolveDateHistogramMissingMs(dhB.ESType, srcSpec.DateHistogram.Missing); ok {
								col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
							}
						}
						expr := t.buildDateHistogramBucketKeySQL(srcSpec.DateHistogram, col)
						sortExpr := fmt.Sprintf("TRY_CAST(%s AS BIGINT)", expr)
						if srcSpec.DateHistogram.Missing != nil {
							if _, ok := t.resolveDateHistogramMissingMs(dhB.ESType, srcSpec.DateHistogram.Missing); !ok {
								expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.DateHistogram.Missing)))
							}
						} else if srcSpec.DateHistogram.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						effDHFmt := srcSpec.DateHistogram.Format
						if effDHFmt == "" {
							effDHFmt = dhB.Format
						}
						colExprs = append(colExprs, expr)
						sortExprs = append(sortExprs, sortExpr)
						sortDescs = append(sortDescs, isDesc)
						sortNumerics = append(sortNumerics, true)
						sortComparables = append(sortComparables, srcSpec.DateHistogram.Script == nil && !hasMiss)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{esType: "date", format: effDHFmt, timeZone: srcSpec.DateHistogram.TimeZone})
						srcNames = append(srcNames, sk)
					case srcSpec.Histogram != nil:
						isDesc := compositeSourceOrderIsDescR79(srcSpec.Histogram.Order)
						interval := srcSpec.Histogram.Interval
						if interval <= 0 {
							interval = 1.0
						}
						offset := srcSpec.Histogram.Offset
						hasMiss := srcSpec.Histogram.Missing != nil || srcSpec.Histogram.MissingBucket
						if srcSpec.Histogram.Script != nil || hasMiss || srcSpec.Histogram.MissingOrder != "" {
							hasHistogramSrc = true
						}
						effHField := srcSpec.Histogram.Field
						if effHField == "" && srcSpec.Histogram.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.Histogram.Script); ok {
								effHField = docF
							}
						}
						col := resolveCompSourceCol(effHField, true, hasMiss)
						if srcSpec.Histogram.Script != nil {
							overrideExpr := ""
							if effHField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compileMetricScriptExprWithOverride(srcSpec.Histogram.Script, effHField, overrideExpr, nil); ok {
								col = scriptExpr
							}
						}
						hB := t.Schema.ResolveEffectiveField(effHField, true)
						if srcSpec.Histogram.Script != nil {
							hB = schema.FieldBinding{ESType: "double", DorisType: schema.DorisDouble}
						}
						if srcSpec.Histogram.Missing != nil {
							if missVal, ok := resolveHistogramMissingFloat(srcSpec.Histogram.Missing); ok {
								col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
							}
						}
						colDiv := ensureDoubleHistogramExprR64(col, hB)
						expr := t.formatHistogramBucketKeySQLWithRawR65(colDiv, fullAggName+"."+sk, offset, interval, hB)
						sortExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr)
						if srcSpec.Histogram.Missing != nil {
							if _, ok := resolveHistogramMissingFloat(srcSpec.Histogram.Missing); !ok {
								expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.Histogram.Missing)))
							}
						} else if srcSpec.Histogram.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						colExprs = append(colExprs, expr)
						sortExprs = append(sortExprs, sortExpr)
						sortDescs = append(sortDescs, isDesc)
						sortNumerics = append(sortNumerics, true)
						sortComparables = append(sortComparables, srcSpec.Histogram.Script == nil && !hasMiss)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{})
						srcNames = append(srcNames, sk)
					case srcSpec.GeotileGrid != nil:
						hasHistogramSrc = true
						isDesc := compositeSourceOrderIsDescR79(srcSpec.GeotileGrid.Order)
						prec := 7
						if srcSpec.GeotileGrid.Precision != nil {
							prec = *srcSpec.GeotileGrid.Precision
						}
						latExpr, lonExpr, geoNotNull := t.resolveGeoPointLatLonSQL(srcSpec.GeotileGrid.Field, nil)
						expr := EncodeGeotileSQL(latExpr, lonExpr, prec)
						if srcSpec.GeotileGrid.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, geoNotNull)
						}
						colExprs = append(colExprs, expr)
						sortExprs = append(sortExprs, expr)
						sortDescs = append(sortDescs, isDesc)
						sortNumerics = append(sortNumerics, false)
						sortComparables = append(sortComparables, false)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{})
						srcNames = append(srcNames, sk)
					}
				}
			}
			if len(colExprs) > 0 {
				bucketKeyExpr := colExprs[0]
				if len(colExprs) > 1 {
					bucketKeyExpr = fmt.Sprintf("CONCAT_WS('\\x1f', %s)", strings.Join(colExprs, ", "))
				}
				wCond := "1=1"
				if len(notNullConds) > 0 {
					wCond = strings.Join(notNullConds, " AND ")
				}
				allCompComparable := true
				needsTypedOrDescOrder := false
				for i := range sortExprs {
					if !sortComparables[i] {
						allCompComparable = false
					}
					if sortDescs[i] || sortNumerics[i] {
						needsTypedOrDescOrder = true
					}
				}
				hasPartialNullAfter := false
				if len(spec.Composite.After) > 0 {
					for _, sn := range srcNames {
						if av, ok := spec.Composite.After[sn]; !ok || av == nil {
							hasHistogramSrc = true
							hasPartialNullAfter = true
							break
						}
					}
				}
				orderClause := "`_bucket_key` ASC"
				if needsTypedOrDescOrder {
					orderParts := make([]string, 0, len(sortExprs))
					for i, se := range sortExprs {
						dir := "ASC"
						if sortDescs[i] {
							dir = "DESC"
						}
						orderParts = append(orderParts, fmt.Sprintf("MIN(%s) %s", se, dir))
					}
					orderClause = strings.Join(orderParts, ", ")
				}
				if hasHistogramSrc || !allCompComparable {
					size = t.maxAggBuckets()
				} else if len(spec.Composite.After) > 0 && !hasPartialNullAfter {
					if !needsTypedOrDescOrder && len(srcNames) <= 1 {
						var afterParts []string
						for _, sn := range srcNames {
							afterParts = append(afterParts, formatCompositeAfterKeywordValR79(spec.Composite.After[sn]))
						}
						afterCursor := strings.Join(afterParts, "\x1f")
						wCond = fmt.Sprintf("(%s) AND (%s > %s)", wCond, bucketKeyExpr, quoteStr(afterCursor))
					} else if tuplePred, okTuple := buildCompositeTypedTupleAfterSQLR79(srcNames, sortExprs, sortNumerics, sortDescs, spec.Composite.After, sortMeta); okTuple {
						wCond = fmt.Sprintf("(%s) AND (%s)", wCond, tuplePred)
					} else {
						hasHistogramSrc = true
						size = t.maxAggBuckets()
					}
				}
				if extraWhere != "" {
					wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
				}
				compCountExpr := t.sqlDocCountSumExpr()
				if compExplodeIdx > 0 {
					compCountExpr = "COUNT(DISTINCT `_id`)"
				}
				*subIdx++
				compParentSQL := fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` ORDER BY %s LIMIT %d",
					quoteStr(fullAggName), bucketKeyExpr, compCountExpr, compFrom, wCond, orderClause, size,
				)
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
					compParentSQL, *subIdx,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					subBucketExpr := bucketKeyExpr
					subFromClause := compFrom
					subWhereCond := wCond
					if compExplodeIdx > 0 {
						dedupIdx := *subIdx
						subFromClause = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, bucketKeyExpr, dedupIdx, compFrom, wCond, dedupIdx, dedupIdx, dedupIdx)
						subBucketExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
						subWhereCond = "1=1"
					}
					if !t.Opts.MultiIndex && !specHasChildBucketPipelineAggR80(subAggs) {
						subWhereCond = appendTopTermsSemiJoinWhereR80(subWhereCond, subBucketExpr, compParentSQL, *subIdx)
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, subBucketExpr,
						subFromClause, subWhereCond, subAggs)
				}
			}

		case spec.WeightedAvg != nil:
			vCol := t.sqlNumericColumnRef(spec.WeightedAvg.Value.Field, nil)
			if spec.WeightedAvg.Value.Missing != nil && spec.WeightedAvg.Value.Field != "" {
				if mf, ok := resolveHistogramMissingFloat(spec.WeightedAvg.Value.Missing); ok {
					vCol = fmt.Sprintf("COALESCE(%s, %s)", vCol, strconv.FormatFloat(mf, 'f', -1, 64))
				}
			}
			if spec.WeightedAvg.Value.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(spec.WeightedAvg.Value.Script, spec.WeightedAvg.Value.Field, vCol, nil); ok {
					vCol = se
				}
			}
			wCol := t.sqlNumericColumnRef(spec.WeightedAvg.Weight.Field, nil)
			if spec.WeightedAvg.Weight.Missing != nil && spec.WeightedAvg.Weight.Field != "" {
				if mf, ok := resolveHistogramMissingFloat(spec.WeightedAvg.Weight.Missing); ok {
					wCol = fmt.Sprintf("COALESCE(%s, %s)", wCol, strconv.FormatFloat(mf, 'f', -1, 64))
				}
			}
			if spec.WeightedAvg.Weight.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(spec.WeightedAvg.Weight.Script, spec.WeightedAvg.Weight.Field, wCol, nil); ok {
					wCol = se
				}
			}
			wCond := fmt.Sprintf("%s IS NOT NULL AND %s IS NOT NULL", vCol, wCol)
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(SUM((%s) * (%s)) / NULLIF(SUM(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s HAVING COUNT(%s) > 0 AND SUM(%s) != 0",
				quoteStr(fullAggName), vCol, wCol, wCol, wCond, vCol, wCol,
			))

		case spec.MedianAbsoluteDeviation != nil:
			effField := spec.MedianAbsoluteDeviation.Field
			if effField == "" && spec.MedianAbsoluteDeviation.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.MedianAbsoluteDeviation.Script); ok {
					effField = docF
				}
			}
			col := t.sqlNumericColumnRef(effField, nil)
			if spec.MedianAbsoluteDeviation.Missing != nil && effField != "" {
				if mf, ok := resolveHistogramMissingFloat(spec.MedianAbsoluteDeviation.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
				}
			}
			if spec.MedianAbsoluteDeviation.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(spec.MedianAbsoluteDeviation.Script, effField, col, nil); ok {
					col = se
				}
			}
			wCond := fmt.Sprintf("%s IS NOT NULL", col)
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, 0.5000), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s HAVING COUNT(%s) > 0",
				quoteStr(fullAggName), col, wCond, col,
			))
			*branches = append(*branches, sqlCollectRawValuesBranch(fullAggName, col, "`base_matched`", wCond))

		case spec.RareTerms != nil:
			maxDocCount := 1
			if spec.RareTerms.MaxDocCount != nil && *spec.RareTerms.MaxDocCount >= 1 {
				maxDocCount = *spec.RareTerms.MaxDocCount
			}
			rtField, b := t.resolveFieldInNestedCtx(spec.RareTerms.Field, true, nil)
			*subIdx++
			if (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && b.EffectiveArrayColumn(true) != "" {
				arrCol := b.EffectiveArrayColumn(true)
				elemValExpr := "`_elem`"
				if rtField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						elemValExpr = "CASE WHEN `_elem` IS NULL THEN NULL WHEN LOWER(CAST(`_elem` AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END"
					} else if b.EffectiveLowercase(!strings.HasSuffix(rtField, ".keyword")) {
						elemValExpr = "LOWER(CAST(`_elem` AS STRING))"
					}
				}
				rtFrom := fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(`%s`) `_t` AS `_elem`", arrCol)
				bucketKeyExpr := fmt.Sprintf("CAST(%s AS STRING)", elemValExpr)
				wCond := "`_elem` IS NOT NULL"
				if spec.RareTerms.Missing != nil {
					missingLit := quoteStr(formatMissingScalar(spec.RareTerms.Missing))
					rtFrom = fmt.Sprintf("`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) `_t` AS `_elem`", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
					bucketKeyExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, missingLit)
					wCond = "1=1"
				}
				if extraWhere != "" {
					wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
				}
				rtParentSQL := fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` HAVING COUNT(DISTINCT `_id`) <= %d ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT %d",
					quoteStr(fullAggName), bucketKeyExpr, rtFrom, wCond, maxDocCount, t.maxAggBuckets(),
				)
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
					rtParentSQL, *subIdx,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					dedupIdx := *subIdx
					dedupFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, bucketKeyExpr, dedupIdx, rtFrom, wCond, dedupIdx, dedupIdx, dedupIdx)
					rtSubWhere := "1=1"
					if !t.Opts.MultiIndex && !specHasChildBucketPipelineAggR80(subAggs) {
						rtSubWhere = appendTopTermsSemiJoinWhereR80(rtSubWhere, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx), rtParentSQL, *subIdx)
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx), dedupFrom, rtSubWhere, subAggs)
				}
			} else {
				rawCol := t.sqlColumnRef(rtField, true, nil)
				if rtField != "" && t.isAutoPartitionDateField(b) {
					rawCol = t.autoPartitionEpochExprForBinding(rtField, b)
				}
				col := rawCol
				if rtField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						col = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", rawCol, rawCol)
					} else if b.EffectiveLowercase(!strings.HasSuffix(rtField, ".keyword")) {
						col = fmt.Sprintf("LOWER(CAST(%s AS STRING))", rawCol)
					}
				}
				bucketKeyExpr := fmt.Sprintf("CAST(%s AS STRING)", col)
				wCond := fmt.Sprintf("%s IS NOT NULL", rawCol)
				if spec.RareTerms.Missing != nil {
					bucketKeyExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(spec.RareTerms.Missing)))
					wCond = "1=1"
				}
				if extraWhere != "" {
					wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
				}
				rtScalarParentSQL := fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s "+
						"GROUP BY `_bucket_key` HAVING COUNT(*) <= %d ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT %d",
					quoteStr(fullAggName), bucketKeyExpr, wCond, maxDocCount, t.maxAggBuckets(),
				)
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
					rtScalarParentSQL, *subIdx,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					rtSubWhere := wCond
					if !t.Opts.MultiIndex && !specHasChildBucketPipelineAggR80(subAggs) {
						rtSubWhere = appendTopTermsSemiJoinWhereR80(rtSubWhere, bucketKeyExpr, rtScalarParentSQL, *subIdx)
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, bucketKeyExpr, "`base_matched`", rtSubWhere, subAggs)
				}
			}

		case spec.MultiTerms != nil && len(spec.MultiTerms.Terms) > 0:
			size := t.capBucketSize(spec.MultiTerms.Size)
			termExprs, notNulls, mtFrom, explodedAny := t.compileMultiTermsTermExprsR65(spec.MultiTerms.Terms, "`base_matched`", nil, 0)
			keyExpr := termExprs[0]
			if len(termExprs) > 1 {
				keyExpr = fmt.Sprintf("CONCAT_WS('|', %s)", strings.Join(termExprs, ", "))
			}
			wCond := "1=1"
			if len(notNulls) > 0 {
				wCond = strings.Join(notNulls, " AND ")
			}
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			mtCountExpr := t.sqlDocCountSumExpr()
			if explodedAny {
				mtCountExpr = "COUNT(DISTINCT `_id`)"
			}
			havingClause := ""
			if !t.Opts.MultiIndex && spec.MultiTerms.MinDocCount != nil && *spec.MultiTerms.MinDocCount > 1 {
				havingClause = fmt.Sprintf(" HAVING %s >= %d", mtCountExpr, *spec.MultiTerms.MinDocCount)
			}
			orderBySQL, needsPostSort := compileMultiTermsOrderByR65(spec.MultiTerms.Order)
			if t.multiTermsNeedsPostSortR91(spec.MultiTerms.Terms, nil) {
				needsPostSort = true
			}
			effSize := size
			if (needsPostSort || t.Opts.MultiIndex) && t.maxAggBuckets() > effSize {
				effSize = t.maxAggBuckets()
			}
			*subIdx++
			mtParentSQL := fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s "+
					"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d",
				quoteStr(fullAggName), keyExpr, mtCountExpr, mtFrom, wCond, havingClause, orderBySQL, effSize,
			)
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (%s) `_agg_sub_%d`",
				mtParentSQL, *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				if explodedAny {
					dedupIdx := *subIdx
					dedupFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, keyExpr, dedupIdx, mtFrom, wCond, dedupIdx, dedupIdx, dedupIdx)
					mtSubWhere := "1=1"
					if !t.Opts.MultiIndex && !specHasChildBucketPipelineAggR80(subAggs) {
						mtSubWhere = appendTopTermsSemiJoinWhereR80(mtSubWhere, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx), mtParentSQL, *subIdx)
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, fmt.Sprintf("`_rn_bkey_%d`", dedupIdx), dedupFrom, mtSubWhere, subAggs)
				} else {
					mtSubWhere := wCond
					if !t.Opts.MultiIndex && !specHasChildBucketPipelineAggR80(subAggs) {
						mtSubWhere = appendTopTermsSemiJoinWhereR80(mtSubWhere, keyExpr, mtParentSQL, *subIdx)
					}
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, keyExpr, "`base_matched`", mtSubWhere, subAggs)
				}
			}

		case spec.AutoDateHistogram != nil:
			effField := spec.AutoDateHistogram.Field
			if effField == "" && spec.AutoDateHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.AutoDateHistogram.Script); ok {
					effField = docF
				}
			}
			col := t.sqlNumericColumnRef(effField, nil)
			if spec.AutoDateHistogram.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(spec.AutoDateHistogram.Script, effField, col, nil); ok {
					col = se
				}
			}
			wCond := fmt.Sprintf("%s IS NOT NULL", col)
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			keyExpr := fmt.Sprintf("CAST(TRY_CAST(FLOOR(%s) AS BIGINT) AS STRING)", col)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY TRY_CAST(`_bucket_key` AS BIGINT) ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), keyExpr, wCond, t.maxAggBuckets(), *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, keyExpr, "`base_matched`", wCond, subAggs)
			}

		case spec.VariableWidthHistogram != nil:
			effField := spec.VariableWidthHistogram.Field
			if effField == "" && spec.VariableWidthHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(spec.VariableWidthHistogram.Script); ok {
					effField = docF
				}
			}
			col := t.sqlNumericColumnRef(effField, nil)
			if spec.VariableWidthHistogram.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(spec.VariableWidthHistogram.Script, effField, col, nil); ok {
					col = se
				}
			}
			wCond := fmt.Sprintf("%s IS NOT NULL", col)
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			keyExpr := fmt.Sprintf("CAST(%s AS STRING)", col)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY TRY_CAST(`_bucket_key` AS DOUBLE) ASC, `_bucket_key` ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), keyExpr, wCond, t.maxAggBuckets(), *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, keyExpr, "`base_matched`", wCond, subAggs)
			}

		case spec.AdjacencyMatrix != nil && len(spec.AdjacencyMatrix.Filters) > 0:
			sep := spec.AdjacencyMatrix.Separator
			if sep == "" {
				sep = "&"
			}
			fKeys := sortedMapKeys(spec.AdjacencyMatrix.Filters)
			condMap := make(map[string]string, len(fKeys))
			for _, fk := range fKeys {
				fq := spec.AdjacencyMatrix.Filters[fk]
				c := t.CompileQuery(&fq, false, nil)
				wCond := c.EffectiveSafeWhere()
				if extraWhere != "" {
					wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
				}
				condMap[fk] = wCond
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s",
					quoteStr(fullAggName), quoteStr(fk), wCond,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, quoteStr(fk), "`base_matched`", wCond, subAggs)
				}
			}
			for i := 0; i < len(fKeys); i++ {
				for j := i + 1; j < len(fKeys); j++ {
					pairKey := fKeys[i] + sep + fKeys[j]
					pairCond := fmt.Sprintf("(%s) AND (%s)", condMap[fKeys[i]], condMap[fKeys[j]])
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
							"FROM `base_matched` WHERE %s",
						quoteStr(fullAggName), quoteStr(pairKey), pairCond,
					))
					if subAggs := spec.SubAggs(); len(subAggs) > 0 {
						t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, quoteStr(pairKey), "`base_matched`", pairCond, subAggs)
					}
				}
			}

		case spec.GeoBounds != nil:
			gbField, b := t.resolveFieldInNestedCtx(spec.GeoBounds.Field, false, nil)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gbField, b)
			wCond := notNullCond
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			for _, op := range []struct{ key, expr string }{
				{"_gb_top", fmt.Sprintf("MAX(%s)", latExpr)},
				{"_gb_bottom", fmt.Sprintf("MIN(%s)", latExpr)},
				{"_gb_left", fmt.Sprintf("MIN(%s)", lonExpr)},
				{"_gb_right", fmt.Sprintf("MAX(%s)", lonExpr)},
			} {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(%s, 0) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s HAVING COUNT(%s) > 0",
					quoteStr(fullAggName+"."+op.key), op.expr, wCond, latExpr,
				))
			}

		case spec.GeoCentroid != nil:
			gcField, b := t.resolveFieldInNestedCtx(spec.GeoCentroid.Field, false, nil)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gcField, b)
			wCond := notNullCond
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			for _, op := range []struct{ key, expr string }{
				{"_gc_count", fmt.Sprintf("COUNT(%s)", latExpr)},
				{"_gc_lat", fmt.Sprintf("AVG(%s)", latExpr)},
				{"_gc_lon", fmt.Sprintf("AVG(%s)", lonExpr)},
			} {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(%s, 0) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s",
					quoteStr(fullAggName+"."+op.key), op.expr, wCond,
				))
			}

		case spec.GeoDistance != nil && len(spec.GeoDistance.Ranges) > 0:
			gdField, b := t.resolveFieldInNestedCtx(spec.GeoDistance.Field, false, nil)
			origLat, origLon, _ := esast.ParseGeoPoint(spec.GeoDistance.Origin)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gdField, b)
			distExpr := fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)",
				lonExpr, latExpr, strconv.FormatFloat(origLon, 'f', -1, 64), strconv.FormatFloat(origLat, 'f', -1, 64))
			unitMult := 1.0
			if mult, ok := esast.GeoDistanceUnitMultiplier(strings.TrimSpace(spec.GeoDistance.Unit)); ok && mult > 0 {
				unitMult = mult
			}
			for _, rng := range spec.GeoDistance.Ranges {
				conds := []string{notNullCond}
				if rng.From != nil {
					if fv, ok := parseFiniteFloatValue(rng.From); ok {
						conds = append(conds, fmt.Sprintf("%s >= %s", distExpr, strconv.FormatFloat(fv*unitMult, 'f', -1, 64)))
					}
				}
				if rng.To != nil {
					if fv, ok := parseFiniteFloatValue(rng.To); ok {
						conds = append(conds, fmt.Sprintf("%s < %s", distExpr, strconv.FormatFloat(fv*unitMult, 'f', -1, 64)))
					}
				}
				rWhere := strings.Join(conds, " AND ")
				if extraWhere != "" {
					rWhere = fmt.Sprintf("(%s) AND (%s)", extraWhere, rWhere)
				}
				bKey := rng.EffectiveKey()
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
						"FROM `base_matched` WHERE %s",
					quoteStr(fullAggName), quoteStr(bKey), rWhere,
				))
				if subAggs := spec.SubAggs(); len(subAggs) > 0 {
					t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, quoteStr(bKey), "`base_matched`", rWhere, subAggs)
				}
			}

		case spec.GeohashGrid != nil || spec.GeotileGrid != nil:
			ggSpec := spec.GeohashGrid
			if ggSpec == nil {
				ggSpec = spec.GeotileGrid
			}
			ggField, b := t.resolveFieldInNestedCtx(ggSpec.Field, false, nil)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(ggField, b)
			wCond := notNullCond
			if extraWhere != "" {
				wCond = fmt.Sprintf("(%s) AND (%s)", extraWhere, wCond)
			}
			keyExpr := fmt.Sprintf("CONCAT(CAST(FLOOR(%s) AS STRING), '/', CAST(FLOOR(%s) AS STRING))", latExpr, lonExpr)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM `base_matched` WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(fullAggName), keyExpr, wCond, t.maxAggBuckets(), *subIdx,
			))
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				t.appendGroupedBucketSubAggs(branches, subIdx, fullAggName, keyExpr, "`base_matched`", wCond, subAggs)
			}
		}
	}
}

func (t *Transpiler) maxAggBuckets() int {
	if t.Opts.MaxAggBuckets > 0 {
		return t.Opts.MaxAggBuckets
	}
	return DefaultMaxAggBuckets
}

func (t *Transpiler) capBucketSize(size int) int {
	if size <= 0 {
		return 10
	}
	maxBuckets := t.maxAggBuckets()
	if size > maxBuckets {
		return maxBuckets
	}
	return size
}

func (t *Transpiler) appendValueCountAggBranchWithMissingAndScript(branches *[]string, fullAggName, field, extraWhere string, missing any, script any) {
	effField := field
	if effField == "" && script != nil {
		if docF, ok := extractSimpleDocFieldFromScript(script); ok {
			effField = docF
		}
	}
	_, b := t.resolveFieldInNestedCtx(effField, true, nil)
	arrCol := b.EffectiveArrayColumn(true)
	wherePrefix := ""
	if extraWhere != "" {
		wherePrefix = fmt.Sprintf("(%s) AND ", extraWhere)
	}
	if b.ESType == "histogram" {
		hArrExpr := t.histogramArrayExpr(effField, b, nil)
		wClause := fmt.Sprintf(" WHERE %s`_helem` IS NOT NULL AND `_helem` != '' AND TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT) > 0", wherePrefix)
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM(TRY_CAST(SPLIT_PART(`_helem`, ',', 2) AS BIGINT)), 0) AS DOUBLE) AS `_doc_count` "+
				"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_ht` AS `_helem`%s",
			quoteStr(fullAggName), hArrExpr, wClause,
		))
		return
	}
	if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
		valExpr := "`_elem`"
		explodeExpr := fmt.Sprintf("`%s`", arrCol)
		wClause := fmt.Sprintf(" WHERE %s`_elem` IS NOT NULL", wherePrefix)
		if missing != nil {
			missLit := quoteStr(formatMissingScalar(missing))
			valExpr = fmt.Sprintf("COALESCE(`_elem`, %s)", missLit)
			explodeExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, nullSingletonArraySQL(b), arrCol)
			wClause = ""
			if extraWhere != "" {
				wClause = " WHERE " + extraWhere
			}
		}
		if script != nil {
			if scriptExpr, ok := t.compilePolymorphicScriptExpr(script, effField, valExpr, nil); ok {
				valExpr = scriptExpr
			}
		}
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
				"FROM `base_matched` LATERAL VIEW EXPLODE(%s) `_t` AS `_elem`%s",
			quoteStr(fullAggName), valExpr, explodeExpr, wClause,
		))
		return
	}
	col := t.sqlColumnRef(effField, true, nil)
	if effField != "" {
		_, vb := t.resolveFieldInNestedCtx(effField, true, nil)
		if t.isAutoPartitionDateField(vb) {
			col = t.autoPartitionEpochMillisSQLExpr(effField, vb)
		}
	}
	if missing != nil && effField != "" {
		col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(missing)))
	}
	if script != nil {
		overrideExpr := ""
		if effField != "" {
			overrideExpr = col
		}
		if scriptExpr, ok := t.compilePolymorphicScriptExpr(script, effField, overrideExpr, nil); ok {
			col = scriptExpr
		}
	}
	if missing != nil && effField == "" {
		col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(missing)))
	}
	wClause := ""
	if extraWhere != "" {
		wClause = " WHERE " + extraWhere
	}
	*branches = append(*branches, fmt.Sprintf(
		"SELECT %s AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
			"FROM `base_matched`%s",
		quoteStr(fullAggName), col, wClause,
	))
}

func (t *Transpiler) appendGroupedBucketSubAggs(
	branches *[]string,
	subIdx *int,
	parentAggName string,
	parentBucketExpr string,
	fromClause string,
	whereClause string,
	subAggs map[string]esast.AggSpec,
) {
	t.appendGroupedBucketSubAggsWithNested(branches, subIdx, parentAggName, parentBucketExpr, fromClause, whereClause, nil, subAggs)
}

func (t *Transpiler) appendGroupedBucketSubAggsWithNested(
	branches *[]string,
	subIdx *int,
	parentAggName string,
	parentBucketExpr string,
	fromClause string,
	whereClause string,
	nctx *nestedCtx,
	subAggs map[string]esast.AggSpec,
) {
	subNames := make([]string, 0, len(subAggs))
	for k := range subAggs {
		subNames = append(subNames, k)
	}
	sort.Strings(subNames)

	isExplodedNested := func(b schema.FieldBinding, field string) bool {
		effField := field
		if b.AliasTarget != "" {
			effField = b.AliasTarget
		}
		return nctx != nil && ((b.Kind == schema.StorageNestedSubfield && b.NestedPath == nctx.nestedPath) || strings.HasPrefix(effField, nctx.nestedPath+"."))
	}

	explodeDepth := strings.Count(fromClause, "LATERAL VIEW EXPLODE")
	subTableAlias := "`_sub_t`"
	subElemAlias := "`_sub_elem`"
	if strings.Contains(fromClause, "`_sub_elem`") {
		subTableAlias = fmt.Sprintf("`_sub_t_%d`", explodeDepth)
		subElemAlias = fmt.Sprintf("`_sub_elem_%d`", explodeDepth)
	}

	appendSubNumericMetric := func(subFull, fn, field string, missing any, script any) {
		effField := field
		if effField == "" && script != nil {
			if docF, ok := extractSimpleDocFieldFromScript(script); ok {
				effField = docF
			}
		}
		effField, b := t.resolveFieldInNestedCtx(effField, false, nctx)
		if b.ESType == "aggregate_metric_double" {
			t.appendSubAggregateMetricDoubleR63(branches, subFull, fn, effField, b, parentBucketExpr, fromClause, whereClause)
			return
		}
		if b.ESType == "histogram" {
			hArrExpr := t.histogramArrayExpr(effField, b, nctx)
			subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, subTableAlias, subElemAlias))
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s != '' AND TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", whereClause, subElemAlias, subElemAlias, subElemAlias)
			hVal := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
			hCnt := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", subElemAlias)
			var metricExpr, havingClause string
			switch fn {
			case "COUNT":
				metricExpr = fmt.Sprintf("COALESCE(SUM(%s), 0)", hCnt)
			case "MIN":
				metricExpr = fmt.Sprintf("COALESCE(MIN(%s), 0)", hVal)
				havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", hVal)
			case "MAX":
				metricExpr = fmt.Sprintf("COALESCE(MAX(%s), 0)", hVal)
				havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", hVal)
			case "SUM":
				metricExpr = fmt.Sprintf("COALESCE(SUM((%s) * (%s)), 0)", hVal, hCnt)
			case "AVG":
				metricExpr = fmt.Sprintf("COALESCE(SUM((%s) * (%s)) / NULLIF(SUM(%s), 0), 0)", hVal, hCnt, hCnt)
				havingClause = fmt.Sprintf(" HAVING SUM(%s) > 0", hCnt)
			default:
				metricExpr = fmt.Sprintf("COALESCE(%s(%s), 0)", fn, hVal)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`%s",
				quoteStr(subFull), parentBucketExpr, metricExpr, subFrom, subWhere, havingClause,
			))
			if fn == "AVG" && !strings.HasSuffix(subFull, "._stats_avg") {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(SUM(%s), 0) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING SUM(%s) > 0",
					quoteStr(subFull+"._avg_weight"), parentBucketExpr, hCnt, subFrom, subWhere, hCnt,
				))
			}
			return
		}
		arrCol := b.EffectiveArrayColumn(true)
		if isExplodedNested(b, effField) {
			subFrom := fromClause
			col := t.sqlNumericColumnRef(effField, nctx)
			rawCol := t.sqlColumnRef(effField, true, nctx)
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, rawCol)
			if b.IsMultiValued {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				mvRawCol := t.sqlColumnRef(effField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effField, false, nctx.nestedPath), mvRawCol)
				if missing != nil {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", mvRawCol, mvArr, mvArr, mvTbl, mvElem))
				} else {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
				subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvElem)
			}
			if missing != nil {
				if mf, ok := resolveHistogramMissingFloat(missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
					subWhere = whereClause
				}
			}
			if script != nil {
				if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, effField, col, nctx); ok {
					col = scriptExpr
				}
			}
			havingClause := ""
			if fn == "AVG" || fn == "MIN" || fn == "MAX" {
				havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", col)
			}
			aggCol := castScalarNumericAggColForDoris(fn, col, b)
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`%s",
				quoteStr(subFull), parentBucketExpr, fn, aggCol, subFrom, subWhere, havingClause,
			))
			if fn == "AVG" && !strings.HasSuffix(subFull, "._stats_avg") {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
					quoteStr(subFull+"._avg_weight"), parentBucketExpr, col, subFrom, subWhere, col,
				))
			}
			return
		}
		if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
			valExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
			subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
			if missing != nil {
				if mf, ok := resolveHistogramMissingFloat(missing); ok {
					valExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", subElemAlias, strconv.FormatFloat(mf, 'f', -1, 64))
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					subWhere = whereClause
				}
			}
			if script != nil {
				if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, effField, valExpr, nil); ok {
					valExpr = scriptExpr
				}
			}
			havingClause := ""
			if fn == "AVG" || fn == "MIN" || fn == "MAX" {
				havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", valExpr)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`%s",
				quoteStr(subFull), parentBucketExpr, fn, valExpr, subFrom, subWhere, havingClause,
			))
			if fn == "AVG" && !strings.HasSuffix(subFull, "._stats_avg") {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
					quoteStr(subFull+"._avg_weight"), parentBucketExpr, valExpr, subFrom, subWhere, valExpr,
				))
			}
			return
		}
		col := t.sqlNumericColumnRef(effField, nctx)
		if missing != nil && effField != "" {
			if mf, ok := resolveHistogramMissingFloat(missing); ok {
				col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
			}
		}
		if script != nil {
			overrideExpr := ""
			if effField != "" {
				overrideExpr = col
			}
			if scriptExpr, ok := t.compileMetricScriptExprWithOverride(script, effField, overrideExpr, nctx); ok {
				col = scriptExpr
			}
		}
		if missing != nil && effField == "" {
			if mf, ok := resolveHistogramMissingFloat(missing); ok {
				col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
			}
		}
		havingClause := ""
		if fn == "AVG" || fn == "MIN" || fn == "MAX" {
			havingClause = fmt.Sprintf(" HAVING COUNT(%s) > 0", col)
		}
		aggCol := castScalarNumericAggColForDoris(fn, col, b)
		*branches = append(*branches, fmt.Sprintf(
			"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
				"FROM %s WHERE %s GROUP BY `_bucket_key`%s",
			quoteStr(subFull), parentBucketExpr, fn, aggCol, fromClause, whereClause, havingClause,
		))
		if fn == "AVG" && !strings.HasSuffix(subFull, "._stats_avg") {
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
				quoteStr(subFull+"._avg_weight"), parentBucketExpr, col, fromClause, whereClause, col,
			))
		}
	}

	for _, subName := range subNames {
		subSpec := subAggs[subName]
		subFull := parentAggName + "." + subName
		switch {
		case t.appendRound62GroupedSubAggBranch(branches, subIdx, subFull, parentBucketExpr, fromClause, whereClause, subTableAlias, subElemAlias, nctx, subSpec):
		case subSpec.Avg != nil:
			appendSubNumericMetric(subFull, "AVG", subSpec.Avg.Field, subSpec.Avg.Missing, subSpec.Avg.Script)
		case subSpec.Sum != nil:
			appendSubNumericMetric(subFull, "SUM", subSpec.Sum.Field, subSpec.Sum.Missing, subSpec.Sum.Script)
		case subSpec.Min != nil:
			appendSubNumericMetric(subFull, "MIN", subSpec.Min.Field, subSpec.Min.Missing, subSpec.Min.Script)
		case subSpec.Max != nil:
			appendSubNumericMetric(subFull, "MAX", subSpec.Max.Field, subSpec.Max.Missing, subSpec.Max.Script)
		case subSpec.Rate != nil:
			if subSpec.Rate.Field == "" && subSpec.Rate.Script == nil {
				countExpr := "COUNT(`_id`)"
				if t.useDocCountFieldSQL() {
					countExpr = t.sqlDocCountSumExpr()
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, countExpr, fromClause, whereClause,
				))
			} else if strings.EqualFold(subSpec.Rate.Mode, "value_count") {
				effRateField := subSpec.Rate.Field
				if effRateField == "" && subSpec.Rate.Script != nil {
					if docF, ok := extractSimpleDocFieldFromScript(subSpec.Rate.Script); ok {
						effRateField = docF
					}
				}
				rateField, b := t.resolveFieldInNestedCtx(effRateField, true, nctx)
				arrCol := b.EffectiveArrayColumn(true)
				if b.ESType == "histogram" {
					appendSubNumericMetric(subFull, "COUNT", effRateField, nil, subSpec.Rate.Script)
				} else if !isExplodedNested(b, rateField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					valExpr := subElemAlias
					if subSpec.Rate.Script != nil {
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.Rate.Script, rateField, subElemAlias, nil); ok {
							valExpr = scriptExpr
						}
					}
					subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
					subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), parentBucketExpr, valExpr, subFrom, subWhere,
					))
				} else {
					subFrom := fromClause
					var col string
					if rateField != "" {
						col = t.sqlColumnRef(rateField, true, nctx)
						if _, rb := t.resolveFieldInNestedCtx(rateField, true, nctx); (nctx == nil || nctx.elemVar == "") && t.isAutoPartitionDateField(rb) {
							col = t.autoPartitionEpochMillisSQLExpr(rateField, rb)
						}
					}
					if isExplodedNested(b, rateField) && b.IsMultiValued {
						*subIdx++
						mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
						mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
						mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(rateField, true, nctx.nestedPath), col)
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
						col = mvElem
					}
					if subSpec.Rate.Script != nil {
						if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.Rate.Script, rateField, col, nctx); ok {
							col = scriptExpr
						}
					}
					if col == "" {
						col = t.sqlColumnRef(rateField, true, nctx)
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), parentBucketExpr, col, subFrom, whereClause,
					))
				}
			} else {
				appendSubNumericMetric(subFull, "SUM", subSpec.Rate.Field, nil, subSpec.Rate.Script)
			}
		case subSpec.EffectiveStats() != nil:
			statsSpec := subSpec.EffectiveStats()
			statOps := []struct{ key, fn string }{
				{"_stats_count", "COUNT"},
				{"_stats_min", "MIN"},
				{"_stats_max", "MAX"},
				{"_stats_avg", "AVG"},
				{"_stats_sum", "SUM"},
			}
			if subSpec.ExtendedStats != nil {
				statOps = append(statOps, struct{ key, fn string }{"_stats_std", "STDDEV_POP"})
			}
			for _, statOp := range statOps {
				appendSubNumericMetric(subFull+"."+statOp.key, statOp.fn, statsSpec.Field, statsSpec.Missing, statsSpec.Script)
			}
		case subSpec.Percentiles != nil:
			effPctField := subSpec.Percentiles.Field
			if effPctField == "" && subSpec.Percentiles.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.Percentiles.Script); ok {
					effPctField = docF
				}
			}
			effPctField, b := t.resolveFieldInNestedCtx(effPctField, false, nctx)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effPctField, b, nctx)
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, subTableAlias, subElemAlias))
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s != '' AND TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", whereClause, subElemAlias, subElemAlias, subElemAlias)
				hVal := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
				hCnt := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", subElemAlias)
				for _, pct := range subSpec.Percentiles.EffectivePercents() {
					q := pct / 100.0
					if q < 0 {
						q = 0
					} else if q > 1 {
						q = 1
					}
					pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
					if !strings.Contains(pctKey, ".") {
						pctKey += ".0"
					}
					*branches = append(*branches, sqlExactHistogramSubPercentileBranch(subFull+"."+pctKey, parentBucketExpr, hVal, hCnt, subFrom, subWhere, q))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			emittedSubPctRaw := false
			var mvPctFrom, mvPctElem, mvPctRawCol string
			isNestedMVPct := isExplodedNested(b, effPctField) && b.IsMultiValued
			if isNestedMVPct {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvPctElem = fmt.Sprintf("`_mvel_%d`", *subIdx)
				mvPctRawCol = t.sqlColumnRef(effPctField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effPctField, false, nctx.nestedPath), mvPctRawCol)
				if subSpec.Percentiles.Missing != nil {
					mvPctFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", mvPctRawCol, mvArr, mvArr, mvTbl, mvPctElem))
				} else {
					mvPctFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvPctElem))
				}
			}
			for _, pct := range subSpec.Percentiles.EffectivePercents() {
				q := pct / 100.0
				if q < 0 {
					q = 0
				} else if q > 1 {
					q = 1
				}
				pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
				if !strings.Contains(pctKey, ".") {
					pctKey += ".0"
				}
				if !isExplodedNested(b, effPctField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					valExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
					subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
					subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
					if subSpec.Percentiles.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Percentiles.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", subElemAlias, strconv.FormatFloat(mf, 'f', -1, 64))
							subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
							subWhere = whereClause
						}
					}
					if subSpec.Percentiles.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Percentiles.Script, effPctField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
						quoteStr(subFull+"."+pctKey), parentBucketExpr, valExpr, strconv.FormatFloat(q, 'f', -1, 64), subFrom, subWhere, valExpr,
					))
					if !emittedSubPctRaw {
						emittedSubPctRaw = true
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, valExpr, subFrom, subWhere))
					}
				} else {
					subFrom := fromClause
					col := t.sqlNumericColumnRef(effPctField, nctx)
					subWhere := whereClause
					if isNestedMVPct {
						subFrom = mvPctFrom
						col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvPctElem)
						subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvPctElem)
					} else if isExplodedNested(b, effPctField) {
						subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, t.sqlColumnRef(effPctField, true, nctx))
					}
					if subSpec.Percentiles.Missing != nil && effPctField != "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Percentiles.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					if subSpec.Percentiles.Script != nil {
						overrideExpr := ""
						if effPctField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Percentiles.Script, effPctField, overrideExpr, nctx); ok {
							col = scriptExpr
							if subSpec.Percentiles.Missing == nil {
								subWhere = whereClause
							}
						}
					}
					if subSpec.Percentiles.Missing != nil && effPctField == "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Percentiles.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
						quoteStr(subFull+"."+pctKey), parentBucketExpr, col, strconv.FormatFloat(q, 'f', -1, 64), subFrom, subWhere, col,
					))
					if !emittedSubPctRaw {
						emittedSubPctRaw = true
						rawWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", subWhere, col)
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, col, subFrom, rawWhere))
					}
				}
			}
		case subSpec.Boxplot != nil:
			effBpField := subSpec.Boxplot.Field
			if effBpField == "" && subSpec.Boxplot.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.Boxplot.Script); ok {
					effBpField = docF
				}
			}
			effBpField, b := t.resolveFieldInNestedCtx(effBpField, false, nctx)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effBpField, b, nctx)
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, subTableAlias, subElemAlias))
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s != '' AND TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", whereClause, subElemAlias, subElemAlias, subElemAlias)
				hVal := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
				hCnt := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", subElemAlias)
				for _, pct := range []float64{0.0, 25.0, 50.0, 75.0, 100.0} {
					q := pct / 100.0
					pctKey := fmt.Sprintf("%.1f", pct)
					*branches = append(*branches, sqlExactHistogramSubPercentileBranch(subFull+"."+pctKey, parentBucketExpr, hVal, hCnt, subFrom, subWhere, q))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			emittedSubBpRaw := false
			var mvBpFrom, mvBpElem, mvBpRawCol string
			isNestedMVBp := isExplodedNested(b, effBpField) && b.IsMultiValued
			if isNestedMVBp {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvBpElem = fmt.Sprintf("`_mvel_%d`", *subIdx)
				mvBpRawCol = t.sqlColumnRef(effBpField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effBpField, false, nctx.nestedPath), mvBpRawCol)
				if subSpec.Boxplot.Missing != nil {
					mvBpFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", mvBpRawCol, mvArr, mvArr, mvTbl, mvBpElem))
				} else {
					mvBpFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvBpElem))
				}
			}
			for _, pct := range []float64{0.0, 25.0, 50.0, 75.0, 100.0} {
				q := pct / 100.0
				pctKey := fmt.Sprintf("%.1f", pct)
				if !isExplodedNested(b, effBpField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					valExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
					subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
					subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
					if subSpec.Boxplot.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Boxplot.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", subElemAlias, strconv.FormatFloat(mf, 'f', -1, 64))
							subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
							subWhere = whereClause
						}
					}
					if subSpec.Boxplot.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Boxplot.Script, effBpField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
						quoteStr(subFull+"."+pctKey), parentBucketExpr, valExpr, strconv.FormatFloat(q, 'f', -1, 64), subFrom, subWhere, valExpr,
					))
					if !emittedSubBpRaw {
						emittedSubBpRaw = true
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, valExpr, subFrom, subWhere))
					}
				} else {
					subFrom := fromClause
					col := t.sqlNumericColumnRef(effBpField, nctx)
					subWhere := whereClause
					if isNestedMVBp {
						subFrom = mvBpFrom
						col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvBpElem)
						subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvBpElem)
					} else if isExplodedNested(b, effBpField) {
						subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, t.sqlColumnRef(effBpField, true, nctx))
					}
					if subSpec.Boxplot.Missing != nil && effBpField != "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Boxplot.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					if subSpec.Boxplot.Script != nil {
						overrideExpr := ""
						if effBpField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Boxplot.Script, effBpField, overrideExpr, nctx); ok {
							col = scriptExpr
							if subSpec.Boxplot.Missing == nil {
								subWhere = whereClause
							}
						}
					}
					if subSpec.Boxplot.Missing != nil && effBpField == "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.Boxplot.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, %s), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
						quoteStr(subFull+"."+pctKey), parentBucketExpr, col, strconv.FormatFloat(q, 'f', -1, 64), subFrom, subWhere, col,
					))
					if !emittedSubBpRaw {
						emittedSubBpRaw = true
						rawWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", subWhere, col)
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, col, subFrom, rawWhere))
					}
				}
			}
		case subSpec.PercentileRanks != nil:
			effPrField := subSpec.PercentileRanks.Field
			if effPrField == "" && subSpec.PercentileRanks.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.PercentileRanks.Script); ok {
					effPrField = docF
				}
			}
			effPrField, b := t.resolveFieldInNestedCtx(effPrField, false, nctx)
			if b.ESType == "histogram" {
				hArrExpr := t.histogramArrayExpr(effPrField, b, nctx)
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, subTableAlias, subElemAlias))
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s != '' AND TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", whereClause, subElemAlias, subElemAlias, subElemAlias)
				hVal := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
				hCnt := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)", subElemAlias)
				for _, v := range subSpec.PercentileRanks.Values {
					valKey := strconv.FormatFloat(v, 'f', -1, 64)
					if !strings.Contains(valKey, ".") {
						valKey += ".0"
					}
					valLit := strconv.FormatFloat(v, 'f', -1, 64)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN %s <= %s THEN %s ELSE 0.0 END) / NULLIF(SUM(%s), 0), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING SUM(%s) > 0",
						quoteStr(subFull+"."+valKey), parentBucketExpr, hVal, valLit, hCnt, hCnt, subFrom, subWhere, hCnt,
					))
				}
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			emittedSubPRRaw := false
			var mvPRFrom, mvPRElem, mvPRRawCol string
			isNestedMVPR := isExplodedNested(b, effPrField) && b.IsMultiValued
			if isNestedMVPR {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvPRElem = fmt.Sprintf("`_mvel_%d`", *subIdx)
				mvPRRawCol = t.sqlColumnRef(effPrField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effPrField, false, nctx.nestedPath), mvPRRawCol)
				if subSpec.PercentileRanks.Missing != nil {
					mvPRFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", mvPRRawCol, mvArr, mvArr, mvTbl, mvPRElem))
				} else {
					mvPRFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvPRElem))
				}
			}
			for _, v := range subSpec.PercentileRanks.Values {
				valKey := strconv.FormatFloat(v, 'f', -1, 64)
				if !strings.Contains(valKey, ".") {
					valKey += ".0"
				}
				valLit := strconv.FormatFloat(v, 'f', -1, 64)
				if !isExplodedNested(b, effPrField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					valExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
					subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
					subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
					if subSpec.PercentileRanks.Missing != nil {
						if mf, ok := resolveHistogramMissingFloat(subSpec.PercentileRanks.Missing); ok {
							valExpr = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", subElemAlias, strconv.FormatFloat(mf, 'f', -1, 64))
							subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
							subWhere = whereClause
						}
					}
					if subSpec.PercentileRanks.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.PercentileRanks.Script, effPrField, valExpr, nil); ok {
							valExpr = scriptExpr
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN %s <= %s THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull+"."+valKey), parentBucketExpr, valExpr, valLit, subFrom, subWhere,
					))
					if !emittedSubPRRaw {
						emittedSubPRRaw = true
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, valExpr, subFrom, subWhere))
					}
				} else {
					subFrom := fromClause
					col := t.sqlNumericColumnRef(effPrField, nctx)
					notNullRef := col
					if isNestedMVPR {
						subFrom = mvPRFrom
						col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvPRElem)
						notNullRef = mvPRElem
					} else if isExplodedNested(b, effPrField) {
						notNullRef = t.sqlColumnRef(effPrField, true, nctx)
					}
					subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, notNullRef)
					if subSpec.PercentileRanks.Missing != nil && effPrField != "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.PercentileRanks.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					if subSpec.PercentileRanks.Script != nil {
						overrideExpr := ""
						if effPrField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.PercentileRanks.Script, effPrField, overrideExpr, nctx); ok {
							col = scriptExpr
							if subSpec.PercentileRanks.Missing == nil {
								subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
							}
						}
					}
					if subSpec.PercentileRanks.Missing != nil && effPrField == "" {
						if mf, ok := resolveHistogramMissingFloat(subSpec.PercentileRanks.Missing); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
							subWhere = whereClause
						}
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(AVG(CASE WHEN %s <= %s THEN 100.0 ELSE 0.0 END), 0) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull+"."+valKey), parentBucketExpr, col, valLit, subFrom, subWhere,
					))
					if !emittedSubPRRaw {
						emittedSubPRRaw = true
						*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, col, subFrom, subWhere))
					}
				}
			}
		case subSpec.MedianAbsoluteDeviation != nil:
			effMADField := subSpec.MedianAbsoluteDeviation.Field
			if effMADField == "" && subSpec.MedianAbsoluteDeviation.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.MedianAbsoluteDeviation.Script); ok {
					effMADField = docF
				}
			}
			effMADField, madB := t.resolveFieldInNestedCtx(effMADField, false, nctx)
			subFrom := fromClause
			col := t.sqlNumericColumnRef(effMADField, nctx)
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
			if isExplodedNested(madB, effMADField) && madB.IsMultiValued {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				mvRawCol := t.sqlColumnRef(effMADField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effMADField, false, nctx.nestedPath), mvRawCol)
				if subSpec.MedianAbsoluteDeviation.Missing != nil {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", mvRawCol, mvArr, mvArr, mvTbl, mvElem))
				} else {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
				subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvElem)
			}
			if subSpec.MedianAbsoluteDeviation.Missing != nil && effMADField != "" {
				if mf, ok := resolveHistogramMissingFloat(subSpec.MedianAbsoluteDeviation.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
					subWhere = whereClause
				}
			}
			if subSpec.MedianAbsoluteDeviation.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(subSpec.MedianAbsoluteDeviation.Script, effMADField, col, nctx); ok {
					col = se
					if subSpec.MedianAbsoluteDeviation.Missing == nil {
						subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
					}
				}
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX(%s, 0.5000), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
				quoteStr(subFull), parentBucketExpr, col, subFrom, subWhere, col,
			))
			*branches = append(*branches, sqlCollectGroupedRawValuesBranch(subFull, parentBucketExpr, col, subFrom, subWhere))
		case subSpec.StringStats != nil:
			effSSField := subSpec.StringStats.Field
			if effSSField == "" && subSpec.StringStats.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.StringStats.Script); ok {
					effSSField = docF
				}
			}
			ssField, b := t.resolveFieldInNestedCtx(effSSField, true, nctx)
			arrCol := b.EffectiveArrayColumn(true)
			var lenExpr, subFrom, subWhere string
			if !isExplodedNested(b, ssField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				valExpr := fmt.Sprintf("CAST(%s AS STRING)", subElemAlias)
				subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
				if subSpec.StringStats.Missing != nil {
					valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", subElemAlias, quoteStr(formatMissingScalar(subSpec.StringStats.Missing)))
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					subWhere = whereClause
				}
				if subSpec.StringStats.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.StringStats.Script, ssField, valExpr, nil); ok {
						valExpr = fmt.Sprintf("CAST(%s AS STRING)", scriptExpr)
					}
				}
				lenExpr = fmt.Sprintf("CAST(CHAR_LENGTH(%s) AS DOUBLE)", valExpr)
			} else {
				subFrom = fromClause
				col := t.sqlColumnRef(ssField, true, nctx)
				subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
				if isExplodedNested(b, ssField) && b.IsMultiValued {
					*subIdx++
					mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
					mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(ssField, true, nctx.nestedPath), col)
					if subSpec.StringStats.Missing != nil {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", col, mvArr, mvArr, mvTbl, mvElem))
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
					col = mvElem
					subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvElem)
				}
				if subSpec.StringStats.Missing != nil && ssField != "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.StringStats.Missing)))
					subWhere = whereClause
				}
				if subSpec.StringStats.Script != nil {
					overrideExpr := ""
					if ssField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.StringStats.Script, ssField, overrideExpr, nctx); ok {
						col = scriptExpr
						if subSpec.StringStats.Missing == nil {
							subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
						}
					}
				}
				if subSpec.StringStats.Missing != nil && ssField == "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.StringStats.Missing)))
					subWhere = whereClause
				}
				lenExpr = fmt.Sprintf("CAST(CHAR_LENGTH(CAST(%s AS STRING)) AS DOUBLE)", col)
			}
			for _, op := range []struct{ key, fn string }{
				{"_stats_count", "COUNT"},
				{"_stats_min", "MIN"},
				{"_stats_max", "MAX"},
				{"_stats_avg", "AVG"},
			} {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s(%s), 0) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull+"."+op.key), parentBucketExpr, op.fn, lenExpr, subFrom, subWhere,
				))
			}
		case subSpec.EffectiveSampler() != nil:
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), parentBucketExpr, fromClause, whereClause,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, parentBucketExpr, fromClause, whereClause, nctx, nestedSubs)
			}
		case subSpec.ReverseNested != nil:
			rnPathRaw, _ := subSpec.ReverseNested["path"].(string)
			rnPath := strings.TrimSpace(rnPathRaw)
			if rnPath != "" && t.Schema != nil {
				rnCorrCol, ok := t.Schema.NestedRoots[rnPath]
				if !ok {
					rnCorrCol = "n__" + schema.SanitizeDorisIdentifier(rnPath)
				}
				rnFrom := fromClause
				rnBucketExpr := parentBucketExpr
				rnWhere := whereClause
				if fromClause != "`base_matched`" {
					*subIdx++
					rnIdx := *subIdx
					rnFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", rnIdx, parentBucketExpr, rnIdx, fromClause, whereClause, rnIdx, rnIdx, rnIdx)
					rnBucketExpr = fmt.Sprintf("`_rn_bkey_%d`", rnIdx)
					rnWhere = "1=1"
				}
				rnFromExploded := appendLateralViewToFromClause(rnFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) `_nt_rn` AS `_nel`", rnCorrCol))
				rnWhereExploded := "`_nel` IS NOT NULL"
				if rnWhere != "" && rnWhere != "1=1" {
					rnWhereExploded = fmt.Sprintf("(%s) AND `_nel` IS NOT NULL", rnWhere)
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), rnBucketExpr, rnFromExploded, rnWhereExploded,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, rnBucketExpr, rnFromExploded, rnWhereExploded, &nestedCtx{nestedPath: rnPath, elemVar: "`_nel`"}, nestedSubs)
				}
			} else {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, fromClause, whereClause,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					rnFrom := fromClause
					rnBucketExpr := parentBucketExpr
					rnWhere := whereClause
					if fromClause != "`base_matched`" {
						*subIdx++
						rnIdx := *subIdx
						rnFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", rnIdx, parentBucketExpr, rnIdx, fromClause, whereClause, rnIdx, rnIdx, rnIdx)
						rnBucketExpr = fmt.Sprintf("`_rn_bkey_%d`", rnIdx)
						rnWhere = "1=1"
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, rnBucketExpr, rnFrom, rnWhere, nil, nestedSubs)
				}
			}
		case subSpec.Filter != nil:
			cond := t.CompileQuery(subSpec.Filter, false, nctx)
			subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, cond.EffectiveSafeWhere())
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), parentBucketExpr, fromClause, subWhere,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, parentBucketExpr, fromClause, subWhere, nctx, nestedSubs)
			}
		case subSpec.Missing != nil:
			subWhere := "FALSE"
			if subSpec.Missing.Missing == nil {
				existsPred := t.compileExistsPredicate(subSpec.Missing.Field, nctx)
				subWhere = fmt.Sprintf("(%s) AND NOT (%s)", whereClause, existsPred)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), parentBucketExpr, fromClause, subWhere,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, parentBucketExpr, fromClause, subWhere, nctx, nestedSubs)
			}
		case subSpec.ValueCount != nil:
			effVCField := subSpec.ValueCount.Field
			if effVCField == "" && subSpec.ValueCount.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.ValueCount.Script); ok {
					effVCField = docF
				}
			}
			effVCField, b := t.resolveFieldInNestedCtx(effVCField, true, nctx)
			if b.ESType == "histogram" {
				appendSubNumericMetric(subFull, "COUNT", effVCField, subSpec.ValueCount.Missing, subSpec.ValueCount.Script)
				continue
			}
			arrCol := b.EffectiveArrayColumn(true)
			if !isExplodedNested(b, effVCField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				valExpr := subElemAlias
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
				if subSpec.ValueCount.Missing != nil {
					valExpr = fmt.Sprintf("COALESCE(%s, %s)", subElemAlias, quoteStr(formatMissingScalar(subSpec.ValueCount.Missing)))
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					subWhere = whereClause
				}
				if subSpec.ValueCount.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.ValueCount.Script, effVCField, valExpr, nil); ok {
						valExpr = scriptExpr
					}
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, valExpr, subFrom, subWhere,
				))
			} else {
				subFrom := fromClause
				col := t.sqlColumnRef(effVCField, true, nctx)
				if (nctx == nil || nctx.elemVar == "") && effVCField != "" && t.isAutoPartitionDateField(b) {
					col = t.autoPartitionEpochMillisSQLExpr(effVCField, b)
				}
				subWhere := whereClause
				if isExplodedNested(b, effVCField) && b.IsMultiValued {
					*subIdx++
					mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
					mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effVCField, true, nctx.nestedPath), col)
					if subSpec.ValueCount.Missing != nil {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", col, mvArr, mvArr, mvTbl, mvElem))
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
					col = mvElem
					subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvElem)
				} else if isExplodedNested(b, effVCField) {
					subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
				}
				if subSpec.ValueCount.Missing != nil && effVCField != "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.ValueCount.Missing)))
					subWhere = whereClause
				}
				if subSpec.ValueCount.Script != nil {
					overrideExpr := ""
					if effVCField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.ValueCount.Script, effVCField, overrideExpr, nctx); ok {
						col = scriptExpr
						if subSpec.ValueCount.Missing == nil {
							subWhere = whereClause
						}
					}
				}
				if subSpec.ValueCount.Missing != nil && effVCField == "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.ValueCount.Missing)))
					subWhere = whereClause
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, col, subFrom, subWhere,
				))
			}
		case subSpec.Cardinality != nil:
			effCardField := subSpec.Cardinality.Field
			if effCardField == "" && subSpec.Cardinality.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.Cardinality.Script); ok {
					effCardField = docF
				}
			}
			effCardField, b := t.resolveFieldInNestedCtx(effCardField, true, nctx)
			if !isExplodedNested(b, effCardField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				arrCol := b.EffectiveArrayColumn(true)
				valExpr := subElemAlias
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
				if subSpec.Cardinality.Missing != nil {
					valExpr = fmt.Sprintf("COALESCE(%s, %s)", subElemAlias, quoteStr(formatMissingScalar(subSpec.Cardinality.Missing)))
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					subWhere = whereClause
				}
				if subSpec.Cardinality.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.Cardinality.Script, effCardField, valExpr, nil); ok {
						valExpr = scriptExpr
					}
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(DISTINCT %s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, valExpr, subFrom, subWhere,
				))
			} else {
				subFrom := fromClause
				col := t.sqlColumnRef(effCardField, true, nctx)
				if (nctx == nil || nctx.elemVar == "") && effCardField != "" && t.isAutoPartitionDateField(b) {
					col = t.autoPartitionEpochMillisSQLExpr(effCardField, b)
				}
				subWhere := whereClause
				if isExplodedNested(b, effCardField) && b.IsMultiValued {
					*subIdx++
					mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
					mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effCardField, true, nctx.nestedPath), col)
					if subSpec.Cardinality.Missing != nil {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", col, mvArr, mvArr, mvTbl, mvElem))
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
					col = mvElem
					subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, mvElem)
				} else if isExplodedNested(b, effCardField) {
					subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
				}
				if subSpec.Cardinality.Missing != nil && effCardField != "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.Cardinality.Missing)))
					subWhere = whereClause
				}
				if subSpec.Cardinality.Script != nil {
					overrideExpr := ""
					if effCardField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subSpec.Cardinality.Script, effCardField, overrideExpr, nctx); ok {
						col = scriptExpr
						if subSpec.Cardinality.Missing == nil {
							subWhere = whereClause
						}
					}
				}
				if subSpec.Cardinality.Missing != nil && effCardField == "" {
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.Cardinality.Missing)))
					subWhere = whereClause
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(DISTINCT %s) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), parentBucketExpr, col, subFrom, subWhere,
				))
			}
		case subSpec.EffectiveTerms() != nil:
			subTerms := subSpec.EffectiveTerms()
			effSubField := subTerms.Field
			if effSubField == "" && subTerms.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subTerms.Script); ok {
					effSubField = docF
				}
			}
			effSubField, b := t.resolveFieldInNestedCtx(effSubField, true, nctx)
			effSubSize := t.capBucketSize(subTerms.Size)
			if subTerms.Order != nil || subTerms.Include != nil || subTerms.Exclude != nil {
				effSubSize = t.maxAggBuckets()
			}
			subLimit := t.capBucketSize(effSubSize * 100)
			*subIdx++
			if !isExplodedNested(b, effSubField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
				arrCol := b.EffectiveArrayColumn(true)
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				elemValExpr := subElemAlias
				if subTerms.Script == nil && effSubField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						elemValExpr = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", subElemAlias, subElemAlias)
					} else if b.EffectiveLowercase(!strings.HasSuffix(effSubField, ".keyword")) {
						elemValExpr = fmt.Sprintf("LOWER(CAST(%s AS STRING))", subElemAlias)
					}
				}
				valExpr := fmt.Sprintf("CAST(%s AS STRING)", elemValExpr)
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
				if subTerms.Missing != nil || subTerms.MissingBucket {
					missingLit := "'__ES_MISSING_BUCKET__'"
					if subTerms.Missing != nil {
						missingLit = quoteStr(formatMissingScalar(subTerms.Missing))
					}
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, missingLit)
					subWhere = whereClause
				}
				if subTerms.Script != nil {
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subTerms.Script, effSubField, valExpr, nil); ok {
						valExpr = fmt.Sprintf("CAST(%s AS STRING)", scriptExpr)
					}
				}
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, valExpr)
				childCountExpr := "COUNT(DISTINCT `_id`)"
				if nctx != nil {
					childCountExpr = "COUNT(*)"
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
						") `_agg_sub_%d`",
					quoteStr(subFull), childKeyExpr, childCountExpr, subFrom, subWhere, subLimit, *subIdx,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					nextKeyExpr := childKeyExpr
					nextFrom := subFrom
					nextWhere := subWhere
					if nctx == nil {
						dedupIdx := *subIdx
						nextFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, childKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
						nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
						nextWhere = "1=1"
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
				}
			} else {
				subFrom := fromClause
				col := t.sqlColumnRef(effSubField, true, nctx)
				isNestedMVTerms := isExplodedNested(b, effSubField) && b.IsMultiValued
				termsCountExpr := "COUNT(*)"
				if isNestedMVTerms {
					*subIdx++
					mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
					mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effSubField, true, nctx.nestedPath), col)
					if subTerms.Missing != nil || subTerms.MissingBucket {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", col, mvArr, mvArr, mvTbl, mvElem))
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
					col = mvElem
					termsCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
				}
				if (nctx == nil || nctx.elemVar == "") && effSubField != "" && t.isAutoPartitionDateField(b) {
					col = t.autoPartitionEpochExprForBinding(effSubField, b)
				} else if (nctx == nil || nctx.elemVar == "") && b.Kind == schema.StoragePromotedScalar && b.ESType == "unsigned_long" && effSubField != "" {
					col = t.sqlTypedColumnRef(effSubField, uint64(math.MaxUint64), true, nctx)
				}
				if subTerms.Script == nil && effSubField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						col = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", col, col)
					} else if b.EffectiveLowercase(!strings.HasSuffix(effSubField, ".keyword")) {
						col = fmt.Sprintf("LOWER(CAST(%s AS STRING))", col)
					}
				}
				if (subTerms.Missing != nil || subTerms.MissingBucket) && effSubField != "" {
					missingLit := "'__ES_MISSING_BUCKET__'"
					if subTerms.Missing != nil {
						missingLit = quoteStr(formatMissingScalar(subTerms.Missing))
					}
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, missingLit)
				}
				if subTerms.Script != nil {
					overrideExpr := ""
					if effSubField != "" {
						overrideExpr = col
					}
					if scriptExpr, ok := t.compilePolymorphicScriptExpr(subTerms.Script, effSubField, overrideExpr, nctx); ok {
						col = scriptExpr
					}
				}
				if (subTerms.Missing != nil || subTerms.MissingBucket) && effSubField == "" {
					missingLit := "'__ES_MISSING_BUCKET__'"
					if subTerms.Missing != nil {
						missingLit = quoteStr(formatMissingScalar(subTerms.Missing))
					}
					col = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, missingLit)
				}
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', CAST(%s AS STRING))", parentBucketExpr, col)
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
				if subTerms.Missing != nil || subTerms.MissingBucket {
					subWhere = whereClause
				}
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
						") `_agg_sub_%d`",
					quoteStr(subFull), childKeyExpr, termsCountExpr, subFrom, subWhere, subLimit, *subIdx,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					nextKeyExpr, nextFrom, nextWhere := childKeyExpr, subFrom, subWhere
					if isNestedMVTerms {
						nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, childKeyExpr, nctx)
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
				}
			}
		case subSpec.DateHistogram != nil:
			effDHField := subSpec.DateHistogram.Field
			if effDHField == "" && subSpec.DateHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.DateHistogram.Script); ok {
					effDHField = docF
				}
			}
			effDHField, b := t.resolveFieldInNestedCtx(effDHField, false, nctx)
			arrCol := b.EffectiveArrayColumn(true)
			subFrom := fromClause
			var col, notNullExpr string
			hasMissing := false
			isNestedMVDH := isExplodedNested(b, effDHField) && b.IsMultiValued
			if isNestedMVDH {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				rawCol := t.sqlColumnRef(effDHField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effDHField, false, nctx.nestedPath), rawCol)
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
				if b.ESType == "date_nanos" {
					col = fmt.Sprintf("(TRY_CAST(%s AS DOUBLE) / 1000000.0)", mvElem)
				}
				notNullExpr = mvElem
				if subSpec.DateHistogram.Missing != nil {
					if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, subSpec.DateHistogram.Missing); ok {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, mvTbl, mvElem))
						col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
						hasMissing = true
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
				} else {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
			} else if isExplodedNested(b, effDHField) {
				col = t.sqlNumericColumnRef(effDHField, nctx)
				notNullExpr = t.sqlColumnRef(effDHField, true, nctx)
			} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
				if b.ESType == "date_nanos" {
					col = fmt.Sprintf("(TRY_CAST(%s AS DOUBLE) / 1000000.0)", subElemAlias)
				}
				notNullExpr = subElemAlias
				subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				if subSpec.DateHistogram.Missing != nil {
					if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, subSpec.DateHistogram.Missing); ok {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
						col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
						hasMissing = true
					}
				}
			} else {
				col = t.sqlNumericColumnRef(effDHField, nctx)
				notNullExpr = col
			}
			if !hasMissing && subSpec.DateHistogram.Missing != nil && effDHField != "" {
				if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, subSpec.DateHistogram.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
					hasMissing = true
				}
			}
			if subSpec.DateHistogram.Script != nil {
				overrideExpr := ""
				if effDHField != "" {
					overrideExpr = col
				}
				var scriptNctx *nestedCtx
				if isExplodedNested(b, effDHField) || (b.Kind != schema.StoragePromotedArray && b.Kind != schema.StorageNestedSubfield) {
					scriptNctx = nctx
				}
				if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.DateHistogram.Script, effDHField, overrideExpr, scriptNctx); ok {
					col = scriptExpr
					if !hasMissing {
						notNullExpr = col
					}
				}
			}
			if !hasMissing && subSpec.DateHistogram.Missing != nil && effDHField == "" {
				if missMs, ok := t.resolveDateHistogramMissingMs(b.ESType, subSpec.DateHistogram.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
					hasMissing = true
				}
			}
			childBucketExpr := t.buildDateHistogramBucketKeySQL(subSpec.DateHistogram, col)
			compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, childBucketExpr)
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, notNullExpr)
			if hasMissing {
				subWhere = whereClause
			}
			if subSpec.DateHistogram.HardBounds != nil {
				subDHMaxOp := "<="
				if t.Opts.ES8Compat {
					subDHMaxOp = "<"
				}
				if minMs, okMin := t.resolveDateHistogramBoundMs(b, subSpec.DateHistogram.Format, subSpec.DateHistogram.HardBounds.Min); okMin {
					subWhere = fmt.Sprintf("(%s) AND (%s >= %d)", subWhere, col, minMs)
				}
				if maxMs, okMax := t.resolveDateHistogramBoundMs(b, subSpec.DateHistogram.Format, subSpec.DateHistogram.HardBounds.Max); okMax {
					subWhere = fmt.Sprintf("(%s) AND (%s %s %d)", subWhere, col, subDHMaxOp, maxMs)
				}
			}
			dhChildCountExpr := "COUNT(`_id`)"
			isDHArray := !isExplodedNested(b, effDHField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)
			if isNestedMVDH {
				dhChildCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
			} else if isDHArray && nctx == nil {
				dhChildCountExpr = "COUNT(DISTINCT `_id`)"
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), compKeyExpr, dhChildCountExpr, subFrom, subWhere,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				nextKeyExpr := compKeyExpr
				nextFrom := subFrom
				nextWhere := subWhere
				if isNestedMVDH {
					nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, compKeyExpr, nctx)
				} else if isDHArray && nctx == nil {
					*subIdx++
					dedupIdx := *subIdx
					nextFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, compKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
					nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
					nextWhere = "1=1"
				}
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
			}
		case subSpec.Histogram != nil:
			interval := subSpec.Histogram.Interval
			if interval <= 0 {
				interval = 1.0
			}
			offset := subSpec.Histogram.Offset
			effHField := subSpec.Histogram.Field
			if effHField == "" && subSpec.Histogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.Histogram.Script); ok {
					effHField = docF
				}
			}
			effHField, b := t.resolveFieldInNestedCtx(effHField, false, nctx)
			arrCol := b.EffectiveArrayColumn(true)
			subFrom := fromClause
			var col, notNullExpr string
			hasMissing := false
			isHistType := b.ESType == "histogram"
			isNestedMVH := !isHistType && isExplodedNested(b, effHField) && b.IsMultiValued
			if isHistType {
				hArrExpr := t.histogramArrayExpr(effHField, b, nctx)
				subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", hArrExpr, subTableAlias, subElemAlias))
				col = fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
				notNullExpr = subElemAlias
			} else if isNestedMVH {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				rawCol := t.sqlColumnRef(effHField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(effHField, false, nctx.nestedPath), rawCol)
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
				notNullExpr = mvElem
				if subSpec.Histogram.Missing != nil {
					if missVal, ok := resolveHistogramMissingFloat(subSpec.Histogram.Missing); ok {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, mvTbl, mvElem))
						col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
						hasMissing = true
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
				} else {
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
			} else if isExplodedNested(b, effHField) {
				col = t.sqlNumericColumnRef(effHField, nctx)
				notNullExpr = t.sqlColumnRef(effHField, true, nctx)
			} else if b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield {
				col = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", subElemAlias)
				notNullExpr = subElemAlias
				subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				if subSpec.Histogram.Missing != nil {
					if missVal, ok := resolveHistogramMissingFloat(subSpec.Histogram.Missing); ok {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
						col = fmt.Sprintf("COALESCE(TRY_CAST(%s AS DOUBLE), %s)", subElemAlias, strconv.FormatFloat(missVal, 'f', -1, 64))
						hasMissing = true
					}
				}
			} else {
				col = t.sqlNumericColumnRef(effHField, nctx)
				notNullExpr = col
			}
			if !hasMissing && subSpec.Histogram.Missing != nil && effHField != "" {
				if missVal, ok := resolveHistogramMissingFloat(subSpec.Histogram.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
					hasMissing = true
				}
			}
			if subSpec.Histogram.Script != nil {
				overrideExpr := ""
				if effHField != "" {
					overrideExpr = col
				}
				var scriptNctx *nestedCtx
				if isExplodedNested(b, effHField) || (b.Kind != schema.StoragePromotedArray && b.Kind != schema.StorageNestedSubfield) {
					scriptNctx = nctx
				}
				if scriptExpr, ok := t.compileMetricScriptExprWithOverride(subSpec.Histogram.Script, effHField, overrideExpr, scriptNctx); ok {
					col = scriptExpr
					if !hasMissing {
						notNullExpr = col
					}
				}
			}
			if !hasMissing && subSpec.Histogram.Missing != nil && effHField == "" {
				if missVal, ok := resolveHistogramMissingFloat(subSpec.Histogram.Missing); ok {
					col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
					hasMissing = true
				}
			}
			histKeyB := b
			if subSpec.Histogram.Script != nil {
				histKeyB = schema.FieldBinding{ESType: "double", DorisType: schema.DorisDouble}
			}
			colDiv := ensureDoubleHistogramExprR64(col, histKeyB)
			childBucketExpr := t.formatHistogramBucketKeySQLWithRawR65(colDiv, subFull, offset, interval, histKeyB)
			compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, childBucketExpr)
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, notNullExpr)
			if isHistType {
				subWhere = fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s != '' AND TRY_CAST(SPLIT_PART(%s, ',', 2) AS BIGINT) > 0", whereClause, subElemAlias, subElemAlias, subElemAlias)
			} else if hasMissing {
				subWhere = whereClause
			}
			if subSpec.Histogram.HardBounds != nil {
				subHMaxOp := "<="
				if t.Opts.ES8Compat {
					subHMaxOp = "<"
				}
				if minF, okMin := resolveHistogramMissingFloat(subSpec.Histogram.HardBounds.Min); okMin {
					subWhere = fmt.Sprintf("(%s) AND (%s >= %s)", subWhere, col, strconv.FormatFloat(minF, 'f', -1, 64))
				}
				if maxF, okMax := resolveHistogramMissingFloat(subSpec.Histogram.HardBounds.Max); okMax {
					subWhere = fmt.Sprintf("(%s) AND (%s %s %s)", subWhere, col, subHMaxOp, strconv.FormatFloat(maxF, 'f', -1, 64))
				}
			}
			hChildCountExpr := "COUNT(`_id`)"
			isHArray := !isExplodedNested(b, effHField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)
			if isHistType {
				hChildCountExpr = fmt.Sprintf("COALESCE(SUM(TRY_CAST(SPLIT_PART(%s, ',', 2) AS DOUBLE)), 0)", subElemAlias)
			} else if isNestedMVH {
				hChildCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
			} else if isHArray && nctx == nil {
				hChildCountExpr = "COUNT(DISTINCT `_id`)"
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), compKeyExpr, hChildCountExpr, subFrom, subWhere,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				nextKeyExpr := compKeyExpr
				nextFrom := subFrom
				nextWhere := subWhere
				if isNestedMVH {
					nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, compKeyExpr, nctx)
				} else if isHArray && nctx == nil {
					*subIdx++
					dedupIdx := *subIdx
					nextFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, compKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
					nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
					nextWhere = "1=1"
				}
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
			}
		case subSpec.EffectiveRange() != nil:
			rngSpec := subSpec.EffectiveRange()
			now := time.Now().UTC()
			effRField := rngSpec.Field
			if effRField == "" && rngSpec.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(rngSpec.Script); ok {
					effRField = docF
				}
			}
			effRField, b := t.resolveFieldInNestedCtx(effRField, true, nctx)
			arrCol := b.EffectiveArrayColumn(true)
			isArray := !isExplodedNested(b, effRField) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield)
			isNestedMultiVal := isExplodedNested(b, effRField) && b.IsMultiValued
			for _, rng := range rngSpec.Ranges {
				var rWhere string
				subFrom := fromClause
				subCountExpr := "COUNT(`_id`)"
				isHistRange := false
				if subSpec.IPRange != nil {
					ipCol := t.sqlColumnRef(effRField, true, nctx)
					var rTbl, rElem string
					if isArray || isNestedMultiVal {
						*subIdx++
						rTbl = fmt.Sprintf("`_rt_%d`", *subIdx)
						rElem = fmt.Sprintf("`_relem_%d`", *subIdx)
						ipCol = rElem
					}
					hexCol := sqlCanonicalIPHexExpr(ipCol)
					var conds []string
					if !isArray && !isNestedMultiVal {
						conds = append(conds, fmt.Sprintf("%s IS NOT NULL", ipCol))
					}
					if rng.Mask != "" {
						if startHex, endHex, okCIDR := parseCanonicalIPCIDRHexBounds(rng.Mask); okCIDR {
							conds = append(conds,
								fmt.Sprintf("%s >= %s", hexCol, quoteStr(startHex)),
								fmt.Sprintf("%s <= %s", hexCol, quoteStr(endHex)),
							)
						} else {
							conds = append(conds, "1=0")
						}
					} else {
						boundsValid := true
						for _, cand := range []any{rng.From, rng.To} {
							if cand == nil {
								continue
							}
							if _, ok := parseIPToUpperHex16(cand); !ok {
								boundsValid = false
								break
							}
						}
						if !boundsValid {
							conds = append(conds, "1=0")
						} else {
							if rng.From != nil {
								if h, ok := parseIPToUpperHex16(rng.From); ok {
									conds = append(conds, fmt.Sprintf("%s >= %s", hexCol, quoteStr(h)))
								}
							}
							if rng.To != nil {
								if h, ok := parseIPToUpperHex16(rng.To); ok {
									conds = append(conds, fmt.Sprintf("%s < %s", hexCol, quoteStr(h)))
								}
							}
						}
					}
					if isArray || isNestedMultiVal {
						var arrExpr string
						if isNestedMultiVal {
							rawCol := t.sqlColumnRef(effRField, true, nctx)
							relPath := t.nestedRelativeJSONPath(effRField, true, nctx.nestedPath)
							arrExpr = sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol)
						} else {
							arrExpr = fmt.Sprintf("IFNULL(`%s`, CAST([] AS ARRAY<STRING>))", arrCol)
						}
						subFrom = appendLateralViewToFromClause(subFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", arrExpr, rTbl, rElem))
						if nctx != nil && isNestedMultiVal && nctx.elemVar != "" {
							subCountExpr = fmt.Sprintf("COUNT(DISTINCT CONCAT(LENGTH(`_id`), ':', `_id`, ':', COALESCE(json_extract_string(%s, '$._nested_id'), '')))", nctx.elemVar)
						} else {
							subCountExpr = "COUNT(DISTINCT `_id`)"
						}
						rWhere = strings.Join(append([]string{fmt.Sprintf("%s IS NOT NULL", rElem)}, conds...), " AND ")
					} else {
						rWhere = strings.Join(conds, " AND ")
					}
				} else if b.ESType == "histogram" {
					isHistRange = true
					hArrExpr := t.histogramArrayExpr(effRField, b, nctx)
					hVal := fmt.Sprintf("TRY_CAST(SPLIT_PART(%s, ',', 1) AS DOUBLE)", subElemAlias)
					if rngSpec.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, hVal, nil); ok {
							hVal = scriptExpr
						}
					}
					var fromLit, toLit string
					if rng.From != nil {
						fromLit = quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))
					}
					if rng.To != nil {
						toLit = quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))
					}
					subFrom, rWhere, subCountExpr = compileHistogramRangeBucketSQLR65(fromClause, hArrExpr, subTableAlias, subElemAlias, hVal, fromLit, toLit)
				} else if isArray || isNestedMultiVal {
					*subIdx++
					rTbl := fmt.Sprintf("`_rt_%d`", *subIdx)
					rElem := fmt.Sprintf("`_relem_%d`", *subIdx)
					isLargeIntArr := !isNestedMultiVal && b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray)
					elemExpr := fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", rElem)
					if b.ESType == "unsigned_long" || isLargeIntArr {
						elemExpr = fmt.Sprintf("TRY_CAST(%s AS LARGEINT)", rElem)
					} else if b.ESType == "date_nanos" {
						elemExpr = fmt.Sprintf("(TRY_CAST(%s AS DOUBLE) / 1000000.0)", rElem)
					}
					if rngSpec.Script != nil {
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, elemExpr, nil); ok {
							elemExpr = scriptExpr
						}
					}
					var elemConds []string
					if rng.From != nil {
						elemConds = append(elemConds, fmt.Sprintf("%s >= %s", elemExpr, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))))
					}
					if rng.To != nil {
						elemConds = append(elemConds, fmt.Sprintf("%s < %s", elemExpr, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))))
					}
					var arrExpr string
					if isNestedMultiVal {
						rawCol := t.sqlColumnRef(effRField, true, nctx)
						relPath := t.nestedRelativeJSONPath(effRField, true, nctx.nestedPath)
						maybeArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, relPath, rawCol)
						arrExpr = maybeArr
						if rngSpec.Missing != nil {
							if mu, okU := t.resolveUnsignedLongRangeAggMissingExact(effRField, rngSpec); okU {
								missArrLit := typedRangeMissingArraySQLR91(b, true, strconv.FormatUint(mu, 10), true)
								arrExpr = fmt.Sprintf("CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN %s ELSE %s END", rawCol, maybeArr, missArrLit, maybeArr)
							} else if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
								missArrLit := typedRangeMissingArraySQLR91(b, true, strconv.FormatFloat(mf, 'f', -1, 64), false)
								arrExpr = fmt.Sprintf("CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN %s ELSE %s END", rawCol, maybeArr, missArrLit, maybeArr)
							}
						}
					} else {
						arrExpr = typedEmptyArrayIfNullR91(b, fmt.Sprintf("`%s`", arrCol))
						if rngSpec.Missing != nil {
							if mu, okU := t.resolveUnsignedLongRangeAggMissingExact(effRField, rngSpec); okU {
								missArrLit := typedRangeMissingArraySQLR91(b, false, strconv.FormatUint(mu, 10), true)
								arrExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, missArrLit, arrCol)
							} else if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
								missArrLit := typedRangeMissingArraySQLR91(b, false, strconv.FormatFloat(mf, 'f', -1, 64), false)
								arrExpr = fmt.Sprintf("CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END", arrCol, arrCol, missArrLit, arrCol)
							}
						}
					}
					subFrom = appendLateralViewToFromClause(subFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", arrExpr, rTbl, rElem))
					if nctx != nil && isNestedMultiVal && nctx.elemVar != "" {
						subCountExpr = fmt.Sprintf("COUNT(DISTINCT CONCAT(LENGTH(`_id`), ':', `_id`, ':', COALESCE(json_extract_string(%s, '$._nested_id'), '')))", nctx.elemVar)
					} else {
						subCountExpr = "COUNT(DISTINCT `_id`)"
					}
					rWhere = strings.Join(append([]string{fmt.Sprintf("%s IS NOT NULL", rElem)}, elemConds...), " AND ")
				} else {
					col := t.sqlNumericColumnRef(effRField, nctx)
					if rngSpec.Missing != nil && effRField != "" {
						if mu, okU := t.resolveUnsignedLongRangeAggMissingExact(effRField, rngSpec); okU {
							col = fmt.Sprintf("COALESCE(%s, CAST(%s AS LARGEINT))", t.sqlColumnRef(effRField, true, nctx), strconv.FormatUint(mu, 10))
						} else if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					if rngSpec.Script != nil {
						overrideExpr := ""
						if effRField != "" {
							overrideExpr = col
						}
						if scriptExpr, ok := t.compileMetricScriptExprWithOverride(rngSpec.Script, effRField, overrideExpr, nctx); ok {
							col = scriptExpr
						}
					}
					if rngSpec.Missing != nil && effRField == "" {
						if mf, ok := t.resolveRangeAggMissingFloat(effRField, rngSpec, now); ok {
							col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(mf, 'f', -1, 64))
						}
					}
					var conds []string
					conds = append(conds, fmt.Sprintf("%s IS NOT NULL", col))
					if rng.From != nil {
						conds = append(conds, fmt.Sprintf("%s >= %s", col, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.From, now))))
					}
					if rng.To != nil {
						conds = append(conds, fmt.Sprintf("%s < %s", col, quoteValue(t.coerceRangeAggBoundWithNow(effRField, rngSpec, rng.To, now))))
					}
					rWhere = strings.Join(conds, " AND ")
				}
				subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, rWhere)
				compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(rng.EffectiveKey()))
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), compKeyExpr, subCountExpr, subFrom, subWhere,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					nextKeyExpr := compKeyExpr
					nextFrom := subFrom
					nextWhere := subWhere
					if (isHistRange || isArray) && nctx == nil {
						*subIdx++
						dedupIdx := *subIdx
						nextFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, compKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
						nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
						nextWhere = "1=1"
					} else if isNestedMultiVal && nctx != nil && nctx.elemVar != "" {
						*subIdx++
						nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, compKeyExpr, nctx)
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
				}
			}
		case subSpec.Filters != nil:
			if subSpec.Filters.IsAnonymous {
				var allSafeConds []string
				for i, fq := range subSpec.Filters.AnonymousFilters {
					fCond := t.CompileQuery(&fq, false, nctx)
					fSafe := fCond.EffectiveSafeWhere()
					allSafeConds = append(allSafeConds, fmt.Sprintf("(%s)", fSafe))
					bKey := strconv.Itoa(i)
					compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(bKey))
					subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, fSafe)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), compKeyExpr, fromClause, subWhere,
					))
					if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, compKeyExpr, fromClause, subWhere, nctx, nestedSubs)
					}
				}
				if subSpec.Filters.OtherBucket {
					otherKey := subSpec.Filters.EffectiveOtherBucketKey()
					compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(otherKey))
					otherWhere := whereClause
					if len(allSafeConds) > 0 {
						otherWhere = fmt.Sprintf("(%s) AND (NOT COALESCE(%s, FALSE))", whereClause, strings.Join(allSafeConds, " OR "))
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), compKeyExpr, fromClause, otherWhere,
					))
					if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, compKeyExpr, fromClause, otherWhere, nctx, nestedSubs)
					}
				}
			} else {
				fKeys := make([]string, 0, len(subSpec.Filters.Filters))
				for fk := range subSpec.Filters.Filters {
					fKeys = append(fKeys, fk)
				}
				sort.Strings(fKeys)
				var allSafeConds []string
				for _, fk := range fKeys {
					fq := subSpec.Filters.Filters[fk]
					fCond := t.CompileQuery(&fq, false, nctx)
					fSafe := fCond.EffectiveSafeWhere()
					allSafeConds = append(allSafeConds, fmt.Sprintf("(%s)", fSafe))
					compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(fk))
					subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, fSafe)
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), compKeyExpr, fromClause, subWhere,
					))
					if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, compKeyExpr, fromClause, subWhere, nctx, nestedSubs)
					}
				}
				if subSpec.Filters.OtherBucket {
					otherKey := subSpec.Filters.EffectiveOtherBucketKey()
					compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(otherKey))
					otherWhere := whereClause
					if len(allSafeConds) > 0 {
						otherWhere = fmt.Sprintf("(%s) AND (NOT COALESCE(%s, FALSE))", whereClause, strings.Join(allSafeConds, " OR "))
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(`_id`) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), compKeyExpr, fromClause, otherWhere,
					))
					if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, compKeyExpr, fromClause, otherWhere, nctx, nestedSubs)
					}
				}
			}
		case subSpec.Nested != nil:
			var corrCol string
			var ok bool
			if t.Schema != nil {
				corrCol, ok = t.Schema.NestedRoots[subSpec.Nested.Path]
			}
			if !ok && schemaHasNestedObjectPathR65(t.Schema, subSpec.Nested.Path) {
				corrCol = "n__" + schema.SanitizeDorisIdentifier(subSpec.Nested.Path)
				ok = true
			}
			if !ok {
				if t.Schema != nil && (len(t.Schema.Fields) > 0 || len(t.Schema.NestedRoots) > 0 || t.Schema.DorisTable != "") {
					if schemaHasMappedNonNestedPathR66(t.Schema, subSpec.Nested.Path) {
						if t.searchErr == nil {
							t.searchErr = fmt.Errorf("[nested] failed to find nested object under path [%s]", subSpec.Nested.Path)
						}
						continue
					}
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(CAST(NULL AS STRING)) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), parentBucketExpr, fromClause, whereClause,
					))
					continue
				}
				corrCol = "n__" + schema.SanitizeDorisIdentifier(subSpec.Nested.Path)
			}
			ntAlias := "`_nt`"
			nelAlias := "`_nel`"
			if strings.Contains(fromClause, "`_nel`") {
				ntAlias = fmt.Sprintf("`_nt_%d`", explodeDepth)
				nelAlias = fmt.Sprintf("`_nel_%d`", explodeDepth)
			}
			subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", corrCol, ntAlias, nelAlias))
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, nelAlias)
			if nctx != nil && strings.HasPrefix(subSpec.Nested.Path, nctx.nestedPath+".") {
				subWhere = fmt.Sprintf("(%s) AND json_extract_string(%s, '$._parent_id') = json_extract_string(%s, '$._nested_id')", subWhere, nelAlias, nctx.elemVar)
			}
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(%s) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key`",
				quoteStr(subFull), parentBucketExpr, nelAlias, subFrom, subWhere,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(
					branches,
					subIdx,
					subFull,
					parentBucketExpr,
					subFrom,
					subWhere,
					&nestedCtx{nestedPath: subSpec.Nested.Path, elemVar: nelAlias, parent: nctx},
					nestedSubs,
				)
			}
		case subSpec.TopHits != nil:
			size := subSpec.TopHits.EffectiveFetchLimit()
			if topHitsNeedsRuntimeSort(subSpec.TopHits.Sort) && size < 100 {
				size = 100
			}
			orderBy := t.compileTopHitsOrderByWithNested(subSpec.TopHits.Sort, nctx)
			idKeyExpr := "`_id`"
			if nctx != nil && nctx.elemVar != "" {
				idKeyExpr = fmt.Sprintf("COALESCE(json_extract_string(%s, '$._nested_id'), CAST(`_id` AS STRING))", nctx.elemVar)
			}
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, CONCAT(%s, '\\x1f', %s) AS `_bucket_key`, "+
					"CAST(ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s"+
					") `_agg_sub_%d` WHERE `_doc_count` <= %d",
				quoteStr(subFull), parentBucketExpr, idKeyExpr, parentBucketExpr, orderBy, fromClause, whereClause, *subIdx, size,
			))
		case subSpec.TopMetrics != nil:
			size := subSpec.TopMetrics.EffectiveSize()
			if topHitsNeedsRuntimeSort(subSpec.TopMetrics.Sort) && size < 100 {
				size = 100
			}
			orderBy := t.compileTopHitsOrderByWithNested(subSpec.TopMetrics.Sort, nctx)
			idKeyExpr := "`_id`"
			if nctx != nil && nctx.elemVar != "" {
				idKeyExpr = fmt.Sprintf("COALESCE(json_extract_string(%s, '$._nested_id'), CAST(`_id` AS STRING))", nctx.elemVar)
			}
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, CONCAT(%s, '\\x1f', %s) AS `_bucket_key`, "+
					"CAST(ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s"+
					") `_agg_sub_%d` WHERE `_doc_count` <= %d",
				quoteStr(subFull), parentBucketExpr, idKeyExpr, parentBucketExpr, orderBy, fromClause, whereClause, *subIdx, size,
			))
		case subSpec.Composite != nil && len(subSpec.Composite.Sources) > 0:
			size := t.maxAggBuckets()
			var colExprs []string
			var srcNames []string
			var sortExprs []string
			var sortNumerics []bool
			var sortDescs []bool
			var sortMeta []compositeAfterSourceMetaR91
			hasHistogramSrc := false
			needsTypedOrDescOrder := false
			var notNullConds []string
			compFrom := fromClause
			compExplodeIdx := explodeDepth
			compNestedMVExploded := false
			resolveSubCompSourceCol := func(field string, isNumeric bool, hasMissing bool) string {
				field, b := t.resolveFieldInNestedCtx(field, true, nctx)
				if isExplodedNested(b, field) && b.IsMultiValued {
					compNestedMVExploded = true
					compExplodeIdx++
					*subIdx++
					tblAlias := fmt.Sprintf("`_mv_%d`", *subIdx)
					elemAlias := fmt.Sprintf("`_mvel_%d`", *subIdx)
					rawCol := t.sqlColumnRef(field, true, nctx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(field, true, nctx.nestedPath), rawCol)
					if hasMissing {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, tblAlias, elemAlias))
					} else {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, tblAlias, elemAlias))
					}
					if isNumeric {
						return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", elemAlias)
					}
					return elemAlias
				}
				if !isExplodedNested(b, field) && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) {
					arrCol := b.EffectiveArrayColumn(true)
					compExplodeIdx++
					tblAlias := fmt.Sprintf("`_scomp_t_%d`", compExplodeIdx)
					elemAlias := fmt.Sprintf("`_scomp_el_%d`", compExplodeIdx)
					if hasMissing {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, tblAlias, elemAlias))
					} else {
						compFrom = appendLateralViewToFromClause(compFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, tblAlias, elemAlias))
					}
					if isNumeric {
						return fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", elemAlias)
					}
					return elemAlias
				}
				if isNumeric {
					return t.sqlNumericColumnRef(field, nctx)
				}
				if t.isAutoPartitionDateField(b) {
					return t.autoPartitionEpochExprForBinding(field, b)
				}
				return t.sqlColumnRef(field, true, nctx)
			}
			for _, srcMap := range subSpec.Composite.Sources {
				srcKeys := sortedMapKeys(srcMap)
				for _, sk := range srcKeys {
					srcSpec := srcMap[sk]
					switch {
					case srcSpec.Terms != nil:
						effField := srcSpec.Terms.Field
						if effField == "" && srcSpec.Terms.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.Terms.Script); ok {
								effField = docF
							}
						}
						_, b := t.resolveFieldInNestedCtx(effField, true, nctx)
						effDT := effectiveDorisScalarType(b)
						isNonPushable := b.ESType == "ip" || b.ESType == "version" || b.ESType == "unsigned_long" || effDT == schema.DorisLargeInt || srcSpec.Terms.Script != nil || srcSpec.Terms.MissingOrder != "" || strings.TrimSpace(srcSpec.Terms.ValueType) != ""
						hasMiss := srcSpec.Terms.Missing != nil || srcSpec.Terms.MissingBucket
						if isNonPushable || hasMiss {
							hasHistogramSrc = true
						}
						col := resolveSubCompSourceCol(effField, false, hasMiss)
						if srcSpec.Terms.Script != nil {
							overrideExpr := ""
							if effField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compilePolymorphicScriptExpr(srcSpec.Terms.Script, effField, overrideExpr, nctx); ok {
								col = scriptExpr
							}
						}
						expr := fmt.Sprintf("CAST(%s AS STRING)", col)
						if effDT == schema.DorisBoolean && srcSpec.Terms.Script == nil {
							hasHistogramSrc = true
							expr = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", col, col)
						} else if b.EffectiveLowercase(!strings.HasSuffix(effField, ".keyword")) && srcSpec.Terms.Script == nil && !strings.HasPrefix(expr, "LOWER(") {
							hasHistogramSrc = true
							expr = fmt.Sprintf("LOWER(%s)", expr)
						}
						if srcSpec.Terms.Missing != nil {
							expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.Terms.Missing)))
						} else if srcSpec.Terms.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						effFmt := srcSpec.Terms.Format
						if effFmt == "" {
							effFmt = b.Format
						}
						colExprs = append(colExprs, expr)
						srcNames = append(srcNames, sk)
						isDesc := compositeSourceOrderIsDescR79(srcSpec.Terms.Order)
						isNum := (effDT == schema.DorisBigInt || effDT == schema.DorisLargeInt || effDT == schema.DorisInt || effDT == schema.DorisDouble || effDT == schema.DorisDateTimeV2 || b.ESType == "date" || b.ESType == "date_nanos") && srcSpec.Terms.Script == nil && !isNonPushable
						if isDesc || isNum {
							needsTypedOrDescOrder = true
						}
						if isNum {
							if effDT == schema.DorisBigInt || effDT == schema.DorisInt || effDT == schema.DorisDateTimeV2 || b.ESType == "date" || b.ESType == "date_nanos" {
								sortExprs = append(sortExprs, fmt.Sprintf("TRY_CAST(%s AS BIGINT)", expr))
							} else {
								sortExprs = append(sortExprs, fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr))
							}
						} else {
							sortExprs = append(sortExprs, expr)
						}
						sortNumerics = append(sortNumerics, isNum)
						sortDescs = append(sortDescs, isDesc)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{esType: b.ESType, format: effFmt})
					case srcSpec.DateHistogram != nil:
						hasMiss := srcSpec.DateHistogram.Missing != nil || srcSpec.DateHistogram.MissingBucket
						if srcSpec.DateHistogram.Script != nil || hasMiss || srcSpec.DateHistogram.MissingOrder != "" {
							hasHistogramSrc = true
						}
						effDHField := srcSpec.DateHistogram.Field
						if effDHField == "" && srcSpec.DateHistogram.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.DateHistogram.Script); ok {
								effDHField = docF
							}
						}
						_, dhB := t.resolveFieldInNestedCtx(effDHField, true, nctx)
						col := resolveSubCompSourceCol(effDHField, true, hasMiss)
						if dhB.ESType == "date_nanos" && ((isExplodedNested(dhB, effDHField) && dhB.IsMultiValued) || (!isExplodedNested(dhB, effDHField) && (dhB.Kind == schema.StoragePromotedArray || dhB.Kind == schema.StorageNestedSubfield))) {
							col = fmt.Sprintf("(%s / 1000000.0)", col)
						}
						if srcSpec.DateHistogram.Script != nil {
							overrideExpr := ""
							if effDHField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compileMetricScriptExprWithOverride(srcSpec.DateHistogram.Script, effDHField, overrideExpr, nctx); ok {
								col = scriptExpr
							}
						}
						if srcSpec.DateHistogram.Missing != nil {
							if missMs, ok := t.resolveDateHistogramMissingMs(dhB.ESType, srcSpec.DateHistogram.Missing); ok {
								col = fmt.Sprintf("COALESCE(%s, %d)", col, missMs)
							}
						}
						expr := t.buildDateHistogramBucketKeySQL(srcSpec.DateHistogram, col)
						if srcSpec.DateHistogram.Missing != nil {
							if _, ok := t.resolveDateHistogramMissingMs(dhB.ESType, srcSpec.DateHistogram.Missing); !ok {
								expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.DateHistogram.Missing)))
							}
						} else if srcSpec.DateHistogram.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						effDHFmt := srcSpec.DateHistogram.Format
						if effDHFmt == "" {
							effDHFmt = dhB.Format
						}
						colExprs = append(colExprs, expr)
						srcNames = append(srcNames, sk)
						isDesc := compositeSourceOrderIsDescR79(srcSpec.DateHistogram.Order)
						sortExprs = append(sortExprs, fmt.Sprintf("TRY_CAST(%s AS BIGINT)", expr))
						sortNumerics = append(sortNumerics, true)
						sortDescs = append(sortDescs, isDesc)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{esType: "date", format: effDHFmt, timeZone: srcSpec.DateHistogram.TimeZone})
						needsTypedOrDescOrder = true
					case srcSpec.Histogram != nil:
						interval := srcSpec.Histogram.Interval
						if interval <= 0 {
							interval = 1.0
						}
						offset := srcSpec.Histogram.Offset
						hasMiss := srcSpec.Histogram.Missing != nil || srcSpec.Histogram.MissingBucket
						effHField := srcSpec.Histogram.Field
						if effHField == "" && srcSpec.Histogram.Script != nil {
							if docF, ok := extractSimpleDocFieldFromScript(srcSpec.Histogram.Script); ok {
								effHField = docF
							}
						}
						col := resolveSubCompSourceCol(effHField, true, hasMiss)
						if srcSpec.Histogram.Script != nil {
							overrideExpr := ""
							if effHField != "" {
								overrideExpr = col
							}
							if scriptExpr, ok := t.compileMetricScriptExprWithOverride(srcSpec.Histogram.Script, effHField, overrideExpr, nctx); ok {
								col = scriptExpr
							}
						}
						hB := t.Schema.ResolveEffectiveField(effHField, true)
						if srcSpec.Histogram.Script != nil {
							hB = schema.FieldBinding{ESType: "double", DorisType: schema.DorisDouble}
						}
						if srcSpec.Histogram.Missing != nil {
							if missVal, ok := resolveHistogramMissingFloat(srcSpec.Histogram.Missing); ok {
								col = fmt.Sprintf("COALESCE(%s, %s)", col, strconv.FormatFloat(missVal, 'f', -1, 64))
							}
						}
						colDiv := ensureDoubleHistogramExprR64(col, hB)
						expr := t.formatHistogramBucketKeySQLWithRawR65(colDiv, subFull+"."+sk, offset, interval, hB)
						if srcSpec.Histogram.Missing != nil {
							if _, ok := resolveHistogramMissingFloat(srcSpec.Histogram.Missing); !ok {
								expr = fmt.Sprintf("COALESCE(%s, %s)", expr, quoteStr(formatMissingScalar(srcSpec.Histogram.Missing)))
							}
						} else if srcSpec.Histogram.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, fmt.Sprintf("%s IS NOT NULL", col))
						}
						colExprs = append(colExprs, expr)
						srcNames = append(srcNames, sk)
						hasHistogramSrc = true
						isDesc := compositeSourceOrderIsDescR79(srcSpec.Histogram.Order)
						needsTypedOrDescOrder = true
						sortExprs = append(sortExprs, fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", expr))
						sortNumerics = append(sortNumerics, true)
						sortDescs = append(sortDescs, isDesc)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{})
					case srcSpec.GeotileGrid != nil:
						hasHistogramSrc = true
						prec := 7
						if srcSpec.GeotileGrid.Precision != nil {
							prec = *srcSpec.GeotileGrid.Precision
						}
						latExpr, lonExpr, geoNotNull := t.resolveGeoPointLatLonSQL(srcSpec.GeotileGrid.Field, nctx)
						expr := EncodeGeotileSQL(latExpr, lonExpr, prec)
						if srcSpec.GeotileGrid.MissingBucket {
							expr = fmt.Sprintf("COALESCE(%s, '__ES_MISSING_BUCKET__')", expr)
						} else {
							notNullConds = append(notNullConds, geoNotNull)
						}
						colExprs = append(colExprs, expr)
						srcNames = append(srcNames, sk)
						isDesc := compositeSourceOrderIsDescR79(srcSpec.GeotileGrid.Order)
						if isDesc {
							needsTypedOrDescOrder = true
						}
						sortExprs = append(sortExprs, expr)
						sortNumerics = append(sortNumerics, false)
						sortDescs = append(sortDescs, isDesc)
						sortMeta = append(sortMeta, compositeAfterSourceMetaR91{})
					}
				}
			}
			if len(colExprs) > 0 {
				bucketKeyExpr := colExprs[0]
				if len(colExprs) > 1 {
					bucketKeyExpr = fmt.Sprintf("CONCAT_WS('\\x1f', %s)", strings.Join(colExprs, ", "))
				}
				compKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, bucketKeyExpr)
				subWhere := whereClause
				if len(notNullConds) > 0 {
					subWhere = fmt.Sprintf("(%s) AND (%s)", whereClause, strings.Join(notNullConds, " AND "))
				}
				orderClause := "`_bucket_key` ASC"
				if needsTypedOrDescOrder && len(sortExprs) > 0 {
					orderParts := make([]string, 0, len(sortExprs))
					for i, se := range sortExprs {
						dir := "ASC"
						if sortDescs[i] {
							dir = "DESC"
						}
						orderParts = append(orderParts, fmt.Sprintf("MIN(%s) %s", se, dir))
					}
					orderClause = strings.Join(orderParts, ", ")
				}
				hasPartialNullAfter := false
				if len(subSpec.Composite.After) > 0 {
					for _, sn := range srcNames {
						if av, ok := subSpec.Composite.After[sn]; !ok || av == nil {
							hasHistogramSrc = true
							hasPartialNullAfter = true
							break
						}
					}
				}
				if !hasHistogramSrc && !hasPartialNullAfter && len(subSpec.Composite.After) > 0 {
					if tuplePred, okTuple := buildCompositeTypedTupleAfterSQLR79(srcNames, sortExprs, sortNumerics, sortDescs, subSpec.Composite.After, sortMeta); okTuple {
						subWhere = fmt.Sprintf("(%s) AND (%s)", subWhere, tuplePred)
					} else {
						hasHistogramSrc = true
					}
				}
				compCountExpr := "COUNT(*)"
				if compNestedMVExploded {
					compCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
				} else if compExplodeIdx > explodeDepth && nctx == nil {
					compCountExpr = "COUNT(DISTINCT `_id`)"
				}
				*subIdx++
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` ORDER BY %s LIMIT %d"+
						") `_agg_sub_%d`",
					quoteStr(subFull), compKeyExpr, compCountExpr, compFrom, subWhere, orderClause, size, *subIdx,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					nextKeyExpr := compKeyExpr
					nextFrom := compFrom
					nextWhere := subWhere
					if compNestedMVExploded {
						nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, compFrom, subWhere, compKeyExpr, nctx)
					} else if compExplodeIdx > explodeDepth && nctx == nil {
						dedupIdx := *subIdx
						nextFrom = fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, compKeyExpr, dedupIdx, compFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
						nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
						nextWhere = "1=1"
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
				}
			}

		case subSpec.WeightedAvg != nil:
			waFrom := fromClause
			vField, vb := t.resolveFieldInNestedCtx(subSpec.WeightedAvg.Value.Field, false, nctx)
			vCol := t.sqlNumericColumnRef(vField, nctx)
			if isExplodedNested(vb, vField) && vb.IsMultiValued {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				rawCol := t.sqlColumnRef(vField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(vField, false, nctx.nestedPath), rawCol)
				if subSpec.WeightedAvg.Value.Missing != nil {
					waFrom = appendLateralViewToFromClause(waFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, mvTbl, mvElem))
				} else {
					waFrom = appendLateralViewToFromClause(waFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
				vCol = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
			}
			if subSpec.WeightedAvg.Value.Missing != nil && vField != "" {
				if mf, ok := resolveHistogramMissingFloat(subSpec.WeightedAvg.Value.Missing); ok {
					vCol = fmt.Sprintf("COALESCE(%s, %s)", vCol, strconv.FormatFloat(mf, 'f', -1, 64))
				}
			}
			if subSpec.WeightedAvg.Value.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(subSpec.WeightedAvg.Value.Script, vField, vCol, nctx); ok {
					vCol = se
				}
			}
			wField, wb := t.resolveFieldInNestedCtx(subSpec.WeightedAvg.Weight.Field, false, nctx)
			wCol := t.sqlNumericColumnRef(wField, nctx)
			if isExplodedNested(wb, wField) && wb.IsMultiValued {
				*subIdx++
				mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
				mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
				rawCol := t.sqlColumnRef(wField, false, nctx)
				mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(wField, false, nctx.nestedPath), rawCol)
				if subSpec.WeightedAvg.Weight.Missing != nil {
					waFrom = appendLateralViewToFromClause(waFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, mvTbl, mvElem))
				} else {
					waFrom = appendLateralViewToFromClause(waFrom, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
				}
				wCol = fmt.Sprintf("TRY_CAST(%s AS DOUBLE)", mvElem)
			}
			if subSpec.WeightedAvg.Weight.Missing != nil && wField != "" {
				if mf, ok := resolveHistogramMissingFloat(subSpec.WeightedAvg.Weight.Missing); ok {
					wCol = fmt.Sprintf("COALESCE(%s, %s)", wCol, strconv.FormatFloat(mf, 'f', -1, 64))
				}
			}
			if subSpec.WeightedAvg.Weight.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(subSpec.WeightedAvg.Weight.Script, wField, wCol, nctx); ok {
					wCol = se
				}
			}
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL AND %s IS NOT NULL", whereClause, vCol, wCol)
			*branches = append(*branches, fmt.Sprintf(
				"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(SUM((%s) * (%s)) / NULLIF(SUM(%s), 0) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0 AND SUM(%s) != 0",
				quoteStr(subFull), parentBucketExpr, vCol, wCol, wCol, waFrom, subWhere, vCol, wCol,
			))

		case subSpec.RareTerms != nil:
			maxDocCount := 1
			if subSpec.RareTerms.MaxDocCount != nil && *subSpec.RareTerms.MaxDocCount >= 1 {
				maxDocCount = *subSpec.RareTerms.MaxDocCount
			}
			rtField, b := t.resolveFieldInNestedCtx(subSpec.RareTerms.Field, true, nctx)
			*subIdx++
			if nctx == nil && (b.Kind == schema.StoragePromotedArray || b.Kind == schema.StorageNestedSubfield) && b.EffectiveArrayColumn(true) != "" {
				arrCol := b.EffectiveArrayColumn(true)
				subFrom := appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(`%s`) %s AS %s", arrCol, subTableAlias, subElemAlias))
				elemValExpr := subElemAlias
				if rtField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						elemValExpr = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", subElemAlias, subElemAlias)
					} else if b.EffectiveLowercase(!strings.HasSuffix(rtField, ".keyword")) {
						elemValExpr = fmt.Sprintf("LOWER(CAST(%s AS STRING))", subElemAlias)
					}
				}
				valExpr := fmt.Sprintf("CAST(%s AS STRING)", elemValExpr)
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, subElemAlias)
				if subSpec.RareTerms.Missing != nil {
					missingLit := quoteStr(formatMissingScalar(subSpec.RareTerms.Missing))
					subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN `%s` IS NULL OR array_size(`%s`) = 0 THEN %s ELSE `%s` END) %s AS %s", arrCol, arrCol, nullSingletonArraySQL(b), arrCol, subTableAlias, subElemAlias))
					valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", elemValExpr, missingLit)
					subWhere = whereClause
				}
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, valExpr)
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` HAVING COUNT(DISTINCT `_id`) <= %d ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT %d"+
						") `_agg_sub_%d`",
					quoteStr(subFull), childKeyExpr, subFrom, subWhere, maxDocCount, t.maxAggBuckets(), *subIdx,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					dedupIdx := *subIdx
					nextFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, childKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
					nextKeyExpr := fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, "1=1", nctx, nestedSubs)
				}
			} else {
				subFrom := fromClause
				rawCol := t.sqlColumnRef(rtField, true, nctx)
				isNestedMVRare := isExplodedNested(b, rtField) && b.IsMultiValued
				rtCountExpr := "COUNT(*)"
				if isNestedMVRare {
					*subIdx++
					mvTbl := fmt.Sprintf("`_mv_%d`", *subIdx)
					mvElem := fmt.Sprintf("`_mvel_%d`", *subIdx)
					mvArr := sqlNestedMaybeArrayExprR97(nctx.elemVar, t.nestedRelativeJSONPath(rtField, true, nctx.nestedPath), rawCol)
					if subSpec.RareTerms.Missing != nil {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(CASE WHEN %s IS NULL OR ARRAY_SIZE(%s) = 0 THEN CAST([NULL] AS ARRAY<STRING>) ELSE %s END) %s AS %s", rawCol, mvArr, mvArr, mvTbl, mvElem))
					} else {
						subFrom = appendLateralViewToFromClause(fromClause, fmt.Sprintf("LATERAL VIEW EXPLODE(%s) %s AS %s", mvArr, mvTbl, mvElem))
					}
					rawCol = mvElem
					rtCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
				} else if rtField != "" && t.isAutoPartitionDateField(b) {
					rawCol = t.autoPartitionEpochExprForBinding(rtField, b)
				}
				col := rawCol
				if rtField != "" {
					if effectiveDorisScalarType(b) == schema.DorisBoolean {
						col = fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL WHEN LOWER(CAST(%s AS STRING)) IN ('true', '1') THEN 'true' ELSE 'false' END", rawCol, rawCol)
					} else if b.EffectiveLowercase(!strings.HasSuffix(rtField, ".keyword")) {
						col = fmt.Sprintf("LOWER(CAST(%s AS STRING))", rawCol)
					}
				}
				subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, rawCol)
				valExpr := fmt.Sprintf("CAST(%s AS STRING)", col)
				if subSpec.RareTerms.Missing != nil {
					valExpr = fmt.Sprintf("COALESCE(CAST(%s AS STRING), %s)", col, quoteStr(formatMissingScalar(subSpec.RareTerms.Missing)))
					subWhere = whereClause
				}
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, valExpr)
				*branches = append(*branches, fmt.Sprintf(
					"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s "+
						"GROUP BY `_bucket_key` HAVING %s <= %d ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT %d"+
						") `_agg_sub_%d`",
					quoteStr(subFull), childKeyExpr, rtCountExpr, subFrom, subWhere, rtCountExpr, maxDocCount, t.maxAggBuckets(), *subIdx,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					nextKeyExpr, nextFrom, nextWhere := childKeyExpr, subFrom, subWhere
					if isNestedMVRare {
						nextFrom, nextKeyExpr, nextWhere = wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, childKeyExpr, nctx)
					}
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
				}
			}

		case subSpec.MultiTerms != nil && len(subSpec.MultiTerms.Terms) > 0:
			termExprs, notNulls, subFrom, explodedAny := t.compileMultiTermsTermExprsR65(subSpec.MultiTerms.Terms, fromClause, nctx, explodeDepth)
			keyExpr := termExprs[0]
			if len(termExprs) > 1 {
				keyExpr = fmt.Sprintf("CONCAT_WS('|', %s)", strings.Join(termExprs, ", "))
			}
			childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, keyExpr)
			subWhere := whereClause
			if len(notNulls) > 0 {
				subWhere = fmt.Sprintf("(%s) AND (%s)", whereClause, strings.Join(notNulls, " AND "))
			}
			mtCountExpr := t.sqlDocCountSumExpr()
			if explodedAny {
				if nctx != nil && nctx.elemVar != "" {
					mtCountExpr = nestedObjDocCountExprR97(nctx.elemVar)
				} else {
					mtCountExpr = "COUNT(DISTINCT `_id`)"
				}
			}
			havingClause := ""
			if !t.Opts.MultiIndex && subSpec.MultiTerms.MinDocCount != nil && *subSpec.MultiTerms.MinDocCount > 1 {
				havingClause = fmt.Sprintf(" HAVING %s >= %d", mtCountExpr, *subSpec.MultiTerms.MinDocCount)
			}
			orderBySQL, _ := compileMultiTermsOrderByR65(subSpec.MultiTerms.Order)
			effSize := t.maxAggBuckets()
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(%s AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s "+
					"GROUP BY `_bucket_key`%s ORDER BY %s LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(subFull), childKeyExpr, mtCountExpr, subFrom, subWhere, havingClause, orderBySQL, effSize, *subIdx,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				if explodedAny {
					if nctx != nil && nctx.elemVar != "" {
						nextFrom, nextKeyExpr, nextWhere := wrapNestedScopeFromR97(*subIdx, subFrom, subWhere, childKeyExpr, nctx)
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, nextWhere, nctx, nestedSubs)
					} else {
						dedupIdx := *subIdx
						nextFrom := fmt.Sprintf("`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d` FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`", dedupIdx, childKeyExpr, dedupIdx, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx)
						nextKeyExpr := fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, nextKeyExpr, nextFrom, "1=1", nctx, nestedSubs)
					}
				} else {
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, subFrom, subWhere, nctx, nestedSubs)
				}
			}

		case subSpec.AutoDateHistogram != nil:
			effField := subSpec.AutoDateHistogram.Field
			if effField == "" && subSpec.AutoDateHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.AutoDateHistogram.Script); ok {
					effField = docF
				}
			}
			effField, _ = t.resolveFieldInNestedCtx(effField, false, nctx)
			col := t.sqlNumericColumnRef(effField, nctx)
			if subSpec.AutoDateHistogram.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(subSpec.AutoDateHistogram.Script, effField, col, nctx); ok {
					col = se
				}
			}
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
			childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', CAST(TRY_CAST(FLOOR(%s / 3600000) * 3600000 AS BIGINT) AS STRING))", parentBucketExpr, col)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY `_bucket_key` ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(subFull), childKeyExpr, fromClause, subWhere, t.maxAggBuckets(), *subIdx,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, subWhere, nctx, nestedSubs)
			}

		case subSpec.VariableWidthHistogram != nil:
			effField := subSpec.VariableWidthHistogram.Field
			if effField == "" && subSpec.VariableWidthHistogram.Script != nil {
				if docF, ok := extractSimpleDocFieldFromScript(subSpec.VariableWidthHistogram.Script); ok {
					effField = docF
				}
			}
			effField, _ = t.resolveFieldInNestedCtx(effField, false, nctx)
			col := t.sqlNumericColumnRef(effField, nctx)
			if subSpec.VariableWidthHistogram.Script != nil {
				if se, ok := t.compileMetricScriptExprWithOverride(subSpec.VariableWidthHistogram.Script, effField, col, nctx); ok {
					col = se
				}
			}
			subWhere := fmt.Sprintf("(%s) AND %s IS NOT NULL", whereClause, col)
			childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', CAST(%s AS STRING))", parentBucketExpr, col)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY `_bucket_key` ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(subFull), childKeyExpr, fromClause, subWhere, t.maxAggBuckets(), *subIdx,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, subWhere, nctx, nestedSubs)
			}

		case subSpec.AdjacencyMatrix != nil && len(subSpec.AdjacencyMatrix.Filters) > 0:
			sep := subSpec.AdjacencyMatrix.Separator
			if sep == "" {
				sep = "&"
			}
			fKeys := sortedMapKeys(subSpec.AdjacencyMatrix.Filters)
			condMap := make(map[string]string, len(fKeys))
			for _, fk := range fKeys {
				fq := subSpec.AdjacencyMatrix.Filters[fk]
				c := t.CompileQuery(&fq, false, nctx)
				subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, c.EffectiveSafeWhere())
				condMap[fk] = subWhere
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(fk))
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), childKeyExpr, fromClause, subWhere,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, subWhere, nctx, nestedSubs)
				}
			}
			for i := 0; i < len(fKeys); i++ {
				for j := i + 1; j < len(fKeys); j++ {
					pairKey := fKeys[i] + sep + fKeys[j]
					pairCond := fmt.Sprintf("(%s) AND (%s)", condMap[fKeys[i]], condMap[fKeys[j]])
					childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(pairKey))
					*branches = append(*branches, fmt.Sprintf(
						"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
							"FROM %s WHERE %s GROUP BY `_bucket_key`",
						quoteStr(subFull), childKeyExpr, fromClause, pairCond,
					))
					if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
						t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, pairCond, nctx, nestedSubs)
					}
				}
			}

		case subSpec.GeoBounds != nil:
			gbField, b := t.resolveFieldInNestedCtx(subSpec.GeoBounds.Field, false, nctx)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gbField, b)
			subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, notNullCond)
			for _, op := range []struct{ key, expr string }{
				{"_gb_top", fmt.Sprintf("MAX(%s)", latExpr)},
				{"_gb_bottom", fmt.Sprintf("MIN(%s)", latExpr)},
				{"_gb_left", fmt.Sprintf("MIN(%s)", lonExpr)},
				{"_gb_right", fmt.Sprintf("MAX(%s)", lonExpr)},
			} {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s, 0) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key` HAVING COUNT(%s) > 0",
					quoteStr(subFull+"."+op.key), parentBucketExpr, op.expr, fromClause, subWhere, latExpr,
				))
			}

		case subSpec.GeoCentroid != nil:
			gcField, b := t.resolveFieldInNestedCtx(subSpec.GeoCentroid.Field, false, nctx)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gcField, b)
			subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, notNullCond)
			for _, op := range []struct{ key, expr string }{
				{"_gc_count", fmt.Sprintf("COUNT(%s)", latExpr)},
				{"_gc_lat", fmt.Sprintf("AVG(%s)", latExpr)},
				{"_gc_lon", fmt.Sprintf("AVG(%s)", lonExpr)},
			} {
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COALESCE(%s, 0) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull+"."+op.key), parentBucketExpr, op.expr, fromClause, subWhere,
				))
			}

		case subSpec.GeoDistance != nil && len(subSpec.GeoDistance.Ranges) > 0:
			gdField, b := t.resolveFieldInNestedCtx(subSpec.GeoDistance.Field, false, nctx)
			origLat, origLon, _ := esast.ParseGeoPoint(subSpec.GeoDistance.Origin)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(gdField, b)
			distExpr := fmt.Sprintf("ST_Distance_Sphere(%s, %s, %s, %s)",
				lonExpr, latExpr, strconv.FormatFloat(origLon, 'f', -1, 64), strconv.FormatFloat(origLat, 'f', -1, 64))
			unitMult := 1.0
			if mult, ok := esast.GeoDistanceUnitMultiplier(strings.TrimSpace(subSpec.GeoDistance.Unit)); ok && mult > 0 {
				unitMult = mult
			}
			for _, rng := range subSpec.GeoDistance.Ranges {
				conds := []string{whereClause, notNullCond}
				if rng.From != nil {
					if fv, ok := parseFiniteFloatValue(rng.From); ok {
						conds = append(conds, fmt.Sprintf("%s >= %s", distExpr, strconv.FormatFloat(fv*unitMult, 'f', -1, 64)))
					}
				}
				if rng.To != nil {
					if fv, ok := parseFiniteFloatValue(rng.To); ok {
						conds = append(conds, fmt.Sprintf("%s < %s", distExpr, strconv.FormatFloat(fv*unitMult, 'f', -1, 64)))
					}
				}
				subWhere := "(" + strings.Join(conds, ") AND (") + ")"
				bKey := rng.EffectiveKey()
				childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', %s)", parentBucketExpr, quoteStr(bKey))
				*branches = append(*branches, fmt.Sprintf(
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
						"FROM %s WHERE %s GROUP BY `_bucket_key`",
					quoteStr(subFull), childKeyExpr, fromClause, subWhere,
				))
				if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
					t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, subWhere, nctx, nestedSubs)
				}
			}

		case subSpec.GeohashGrid != nil || subSpec.GeotileGrid != nil:
			ggSpec := subSpec.GeohashGrid
			if ggSpec == nil {
				ggSpec = subSpec.GeotileGrid
			}
			ggField, b := t.resolveFieldInNestedCtx(ggSpec.Field, false, nctx)
			latExpr, lonExpr, notNullCond := t.extractGeoPointExprs(ggField, b)
			subWhere := fmt.Sprintf("(%s) AND (%s)", whereClause, notNullCond)
			childKeyExpr := fmt.Sprintf("CONCAT(%s, '\\x1f', CAST(FLOOR(%s) AS STRING), '/', CAST(FLOOR(%s) AS STRING))", parentBucketExpr, latExpr, lonExpr)
			*subIdx++
			*branches = append(*branches, fmt.Sprintf(
				"SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM ("+
					"SELECT %s AS `_agg_name`, %s AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` "+
					"FROM %s WHERE %s "+
					"GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT %d"+
					") `_agg_sub_%d`",
				quoteStr(subFull), childKeyExpr, fromClause, subWhere, t.maxAggBuckets(), *subIdx,
			))
			if nestedSubs := subSpec.SubAggs(); len(nestedSubs) > 0 {
				t.appendGroupedBucketSubAggsWithNested(branches, subIdx, subFull, childKeyExpr, fromClause, subWhere, nctx, nestedSubs)
			}
		}
	}
}

func resolveSimpleTermsOrderR90(termsSpec *esast.TermsAggSpec, b schema.FieldBinding) (string, bool) {
	isNumericKey := false
	switch strings.ToLower(strings.TrimSpace(b.ESType)) {
	case "byte", "short", "integer", "long", "unsigned_long", "float", "half_float", "scaled_float", "double", "date", "date_nanos":
		isNumericKey = true
	}
	keyOrderForDir := func(dir string) string {
		if !isNumericKey {
			return "`_bucket_key` " + dir
		}
		switch strings.ToLower(strings.TrimSpace(b.ESType)) {
		case "unsigned_long":
			return "TRY_CAST(`_bucket_key` AS LARGEINT) " + dir + " NULLS LAST, `_bucket_key` " + dir
		case "byte", "short", "integer", "long", "date", "date_nanos":
			return "TRY_CAST(`_bucket_key` AS BIGINT) " + dir + " NULLS LAST, `_bucket_key` " + dir
		default:
			return "TRY_CAST(`_bucket_key` AS DOUBLE) " + dir + " NULLS LAST, `_bucket_key` " + dir
		}
	}
	defaultOrder := "`_doc_count` DESC, " + keyOrderForDir("ASC")
	if termsSpec == nil || termsSpec.Order == nil {
		return defaultOrder, true
	}
	var pairs []map[string]any
	switch ov := termsSpec.Order.(type) {
	case map[string]any:
		if len(ov) != 1 {
			return defaultOrder, false
		}
		pairs = []map[string]any{ov}
	case []map[string]any:
		for _, m := range ov {
			if len(m) != 1 {
				return defaultOrder, false
			}
			pairs = append(pairs, m)
		}
	case []any:
		for _, el := range ov {
			if m, okM := el.(map[string]any); okM && len(m) == 1 {
				pairs = append(pairs, m)
			} else {
				return defaultOrder, false
			}
		}
	default:
		return defaultOrder, false
	}
	if len(pairs) == 0 {
		return defaultOrder, false
	}
	var parts []string
	hasKey := false
	for _, m := range pairs {
		for k, v := range m {
			dirStr, okDir := v.(string)
			if !okDir {
				return defaultOrder, false
			}
			dir := "ASC"
			if strings.EqualFold(strings.TrimSpace(dirStr), "desc") {
				dir = "DESC"
			} else if !strings.EqualFold(strings.TrimSpace(dirStr), "asc") {
				return defaultOrder, false
			}
			switch k {
			case "_count":
				parts = append(parts, "`_doc_count` "+dir)
			case "_key", "_term":
				hasKey = true
				parts = append(parts, keyOrderForDir(dir))
			default:
				return defaultOrder, false
			}
		}
	}
	if len(parts) == 0 {
		return defaultOrder, false
	}
	if !hasKey {
		parts = append(parts, keyOrderForDir("ASC"))
	}
	return strings.Join(parts, ", "), true
}

func extractSimpleTermsFilterValuesR79(tie *esast.TermsIncludeExclude, b schema.FieldBinding, fieldPath string) ([]string, bool) {
	if tie == nil || len(tie.Values) == 0 {
		return nil, false
	}
	switch strings.ToLower(strings.TrimSpace(b.ESType)) {
	case "", "keyword", "text", "wildcard", "constant_keyword", "match_only_text", "search_as_you_type":
	default:
		return nil, false
	}
	lowercase := fieldPath != "" && b.EffectiveLowercase(!strings.HasSuffix(fieldPath, ".keyword"))
	seen := make(map[string]bool, len(tie.Values))
	vals := make([]string, 0, len(tie.Values))
	for _, raw := range tie.Values {
		if raw == nil {
			continue
		}
		s := formatCompositeAfterKeywordValR79(raw)
		if lowercase {
			s = strings.ToLower(s)
		}
		if !seen[s] {
			seen[s] = true
			vals = append(vals, quoteStr(s))
		}
	}
	return vals, len(vals) > 0
}

func (t *Transpiler) effectiveTermsMinDocCountSQLR80(termsSpec *esast.TermsAggSpec) int {
	if termsSpec == nil {
		return 1
	}
	if t != nil && t.Opts.MultiIndex {
		if termsSpec.ShardMinDocCount != nil && *termsSpec.ShardMinDocCount > 1 {
			return *termsSpec.ShardMinDocCount
		}
		return 1
	}
	if termsSpec.MinDocCount != nil && *termsSpec.MinDocCount > 1 {
		return *termsSpec.MinDocCount
	}
	return 1
}

func specHasChildBucketPipelineAggR80(subAggs map[string]esast.AggSpec) bool {
	for _, sp := range subAggs {
		if sp.BucketSelector != nil || sp.BucketSort != nil {
			return true
		}
	}
	return false
}

func buildChunkedInPredicateR80(expr string, vals []string, negate bool) string {
	const chunk = 4096
	if len(vals) == 0 {
		if negate {
			return "TRUE"
		}
		return "FALSE"
	}
	var parts []string
	for i := 0; i < len(vals); i += chunk {
		end := min(i+chunk, len(vals))
		if negate {
			parts = append(parts, fmt.Sprintf("%s NOT IN (%s)", expr, strings.Join(vals[i:end], ", ")))
		} else {
			parts = append(parts, fmt.Sprintf("%s IN (%s)", expr, strings.Join(vals[i:end], ", ")))
		}
	}
	if len(parts) == 1 {
		return parts[0]
	}
	if negate {
		return "(" + strings.Join(parts, " AND ") + ")"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

func appendTopTermsSemiJoinWhereR80(baseWhere, bucketExpr, parentInnerSQL string, idx int) string {
	semi := fmt.Sprintf("(%s IN (SELECT `_bucket_key` FROM (%s) `_top_terms_%d`))", bucketExpr, parentInnerSQL, idx)
	if baseWhere == "" || baseWhere == "TRUE" || baseWhere == "1=1" {
		return semi
	}
	return fmt.Sprintf("(%s) AND %s", baseWhere, semi)
}

func buildTermsHavingSQLWithMinDocR80(
	minDoc int,
	countExpr string,
	hasInc bool, incVals []string,
	hasExc bool, excVals []string,
) string {
	var conds []string
	if minDoc > 1 {
		conds = append(conds, fmt.Sprintf("CAST(%s AS DOUBLE) >= %d", countExpr, minDoc))
	}
	if hasInc && len(incVals) > 0 {
		conds = append(conds, buildChunkedInPredicateR80("`_bucket_key`", incVals, false))
	}
	if hasExc && len(excVals) > 0 {
		conds = append(conds, buildChunkedInPredicateR80("`_bucket_key`", excVals, true))
	}
	if len(conds) == 0 {
		return ""
	}
	return " HAVING " + strings.Join(conds, " AND ")
}

func compositeSourceOrderIsDescR79(order any) bool {
	switch ov := order.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(ov), "desc")
	case map[string]any:
		for _, v := range ov {
			if s, ok := v.(string); ok {
				return strings.EqualFold(strings.TrimSpace(s), "desc")
			}
		}
	}
	return false
}

func formatCompositeAfterKeywordValR79(av any) string {
	if nv, ok := av.(json.Number); ok {
		return nv.String()
	}
	if fv, ok := av.(float64); ok && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) {
		if fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
			return strconv.FormatInt(int64(fv), 10)
		}
		if fv >= 9223372036854775808.0 && fv < 18446744073709551616.0 {
			return strconv.FormatUint(uint64(fv), 10)
		}
		return strconv.FormatFloat(fv, 'f', -1, 64)
	}
	return fmt.Sprintf("%v", av)
}

type compositeAfterSourceMetaR91 struct {
	esType   string
	format   string
	timeZone string
}

func isCompositeAfterUTCOrEmptyTZR91(tz string) bool {
	trimmed := strings.TrimSpace(tz)
	if trimmed == "" || strings.EqualFold(trimmed, "Z") || strings.EqualFold(trimmed, "UTC") {
		return true
	}
	if _, offMs, _, err := esast.ParseESTimeZone(trimmed); err == nil {
		return offMs == 0
	}
	return false
}

func sqlNestedMaybeArrayExprR97(elemVar, relJSONPath, rawCol string) string {
	if strings.TrimSpace(elemVar) == "" {
		return fmt.Sprintf("IFNULL(TRY_CAST(%s AS ARRAY<STRING>), CAST([] AS ARRAY<STRING>))", rawCol)
	}
	escPath := EscapeDorisSQLString(relJSONPath)
	return fmt.Sprintf(
		"CASE WHEN %s IS NULL THEN CAST([] AS ARRAY<STRING>) WHEN LOWER(JSON_TYPE(TRY_CAST(%s AS JSON), '%s')) = 'array' THEN IFNULL(TRY_CAST(%s AS ARRAY<STRING>), CAST([] AS ARRAY<STRING>)) ELSE ARRAY(%s) END",
		rawCol, elemVar, escPath, rawCol, rawCol,
	)
}

func sqlNestedMaybeArraySizeExprR97(elemVar, relJSONPath, rawCol string) string {
	if strings.TrimSpace(elemVar) == "" {
		return fmt.Sprintf("COALESCE(ARRAY_SIZE(TRY_CAST(%s AS ARRAY<STRING>)), 0)", rawCol)
	}
	escPath := EscapeDorisSQLString(relJSONPath)
	return fmt.Sprintf(
		"CASE WHEN %s IS NULL THEN 0 WHEN LOWER(JSON_TYPE(TRY_CAST(%s AS JSON), '%s')) = 'array' THEN COALESCE(ARRAY_SIZE(TRY_CAST(%s AS ARRAY<STRING>)), 0) ELSE 1 END",
		rawCol, elemVar, escPath, rawCol,
	)
}

func nestedObjDocCountExprR97(elemVar string) string {
	if strings.TrimSpace(elemVar) == "" {
		return "COUNT(DISTINCT `_id`)"
	}
	return fmt.Sprintf("COUNT(DISTINCT CONCAT(LENGTH(`_id`), ':', `_id`, ':', COALESCE(json_extract_string(%s, '$._nested_id'), '')))", elemVar)
}

func wrapNestedScopeFromR97(dedupIdx int, subFrom, subWhere, compKeyExpr string, nctx *nestedCtx) (nextFrom, nextKeyExpr, nextWhere string) {
	var elemCols []string
	var scopeElemCols []string
	seen := make(map[string]bool)
	for cur := nctx; cur != nil; cur = cur.parent {
		ev := strings.TrimSpace(cur.elemVar)
		if ev == "" {
			continue
		}
		col := "`" + strings.Trim(ev, "`") + "`"
		if !seen[col] {
			seen[col] = true
			elemCols = append(elemCols, col)
			scopeElemCols = append(scopeElemCols, fmt.Sprintf("`_rn_dedup_%d`.%s", dedupIdx, col))
		}
	}
	selectExtra := ""
	scopeExtra := ""
	if len(elemCols) > 0 {
		selectExtra = ", " + strings.Join(elemCols, ", ")
		scopeExtra = ", " + strings.Join(scopeElemCols, ", ")
	}
	nextFrom = fmt.Sprintf(
		"(SELECT `base_matched`.*, `_rn_dedup_%d`.`_rn_bkey_%d`%s FROM `base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_rn_id_%d`, %s AS `_rn_bkey_%d`%s FROM %s WHERE %s) `_rn_dedup_%d` ON `base_matched`.`_id` = `_rn_dedup_%d`.`_rn_id_%d`) `_rn_scope_%d`",
		dedupIdx, dedupIdx, scopeExtra, dedupIdx, compKeyExpr, dedupIdx, selectExtra, subFrom, subWhere, dedupIdx, dedupIdx, dedupIdx, dedupIdx,
	)
	nextKeyExpr = fmt.Sprintf("`_rn_bkey_%d`", dedupIdx)
	nextWhere = "1=1"
	return nextFrom, nextKeyExpr, nextWhere
}

func typedEmptyArrayIfNullR91(b schema.FieldBinding, arrExpr string) string {
	if b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
		return fmt.Sprintf("IFNULL(%s, CAST([] AS ARRAY<LARGEINT>))", arrExpr)
	}
	if b.DorisType == schema.DorisFloatArray {
		return fmt.Sprintf("IFNULL(%s, CAST([] AS ARRAY<FLOAT>))", arrExpr)
	}
	return fmt.Sprintf("IFNULL(%s, CAST([] AS ARRAY<STRING>))", arrExpr)
}

func typedRangeMissingArraySQLR91(b schema.FieldBinding, isNestedMultiVal bool, valStr string, isUnsignedExact bool) string {
	if !isNestedMultiVal && b.Kind == schema.StoragePromotedArray && (b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray) {
		if isUnsignedExact {
			return fmt.Sprintf("CAST(ARRAY(CAST(%s AS LARGEINT)) AS ARRAY<LARGEINT>)", valStr)
		}
		return fmt.Sprintf("CAST(ARRAY(TRY_CAST(%s AS LARGEINT)) AS ARRAY<LARGEINT>)", valStr)
	}
	if !isNestedMultiVal && b.DorisType == schema.DorisFloatArray {
		return fmt.Sprintf("CAST(ARRAY(CAST(%s AS FLOAT)) AS ARRAY<FLOAT>)", valStr)
	}
	if strings.Contains(valStr, "\x1f") || strings.Contains(valStr, `\x1f`) || strings.Contains(valStr, `\x1F`) {
		return fmt.Sprintf("CAST(ARRAY(%s) AS ARRAY<STRING>)", quoteStr(valStr))
	}
	return fmt.Sprintf("CAST([%s] AS ARRAY<STRING>)", quoteStr(valStr))
}

func (t *Transpiler) multiTermsNeedsPostSortR91(mtTerms []esast.MultiTermTermSpec, nctx *nestedCtx) bool {
	if len(mtTerms) > 1 {
		return true
	}
	for _, mt := range mtTerms {
		vt := strings.ToLower(strings.TrimSpace(mt.ValueType))
		if vt != "" && vt != "string" && vt != "keyword" && vt != "text" && vt != "boolean" {
			return true
		}
		_, b := t.resolveFieldInNestedCtx(mt.Field, true, nctx)
		switch strings.ToLower(strings.TrimSpace(b.ESType)) {
		case "byte", "short", "integer", "long", "unsigned_long",
			"float", "half_float", "scaled_float", "double",
			"date", "date_nanos", "ip", "version":
			return true
		}
		switch effectiveDorisScalarType(b) {
		case schema.DorisInt, schema.DorisBigInt, schema.DorisLargeInt, schema.DorisDouble:
			return true
		}
	}
	return false
}

func formatCompositeAfterNumericLiteralR79(av any, metas ...compositeAfterSourceMetaR91) (string, bool) {
	var meta compositeAfterSourceMetaR91
	if len(metas) > 0 {
		meta = metas[0]
	}
	switch tv := av.(type) {
	case json.Number:
		if f, err := tv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return tv.String(), true
		}
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
			return strconv.FormatFloat(tv, 'f', -1, 64), true
		}
	case int:
		return strconv.Itoa(tv), true
	case int64:
		return strconv.FormatInt(tv, 10), true
	case uint64:
		return strconv.FormatUint(tv, 10), true
	case string:
		trimmed := strings.TrimSpace(tv)
		if i, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			return strconv.FormatInt(i, 10), true
		}
		if u, err := strconv.ParseUint(trimmed, 10, 64); err == nil {
			return strconv.FormatUint(u, 10), true
		}
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return strconv.FormatFloat(f, 'f', -1, 64), true
		}
		if !isCompositeAfterUTCOrEmptyTZR91(meta.timeZone) {
			return "", false
		}
		if strings.EqualFold(meta.esType, "date_nanos") {
			if ns, ok := schema.ParseESDateWithFormatToEpochNanos(trimmed, meta.format, time.Now().UTC()); ok {
				return strconv.FormatInt(ns, 10), true
			}
			return "", false
		}
		if ms, ok := schema.ParseESDateWithFormatToEpochMillis(trimmed, meta.format, time.Now().UTC()); ok {
			return strconv.FormatInt(ms, 10), true
		}
	}
	return "", false
}

func buildCompositeTypedTupleAfterSQLR79(
	srcNames []string,
	sortExprs []string,
	sortNumerics []bool,
	sortDescs []bool,
	after map[string]any,
	sortMetas ...[]compositeAfterSourceMetaR91,
) (string, bool) {
	if len(srcNames) == 0 || len(srcNames) != len(sortExprs) {
		return "", false
	}
	var metas []compositeAfterSourceMetaR91
	if len(sortMetas) > 0 {
		metas = sortMetas[0]
	}
	lits := make([]string, len(srcNames))
	for i, sn := range srcNames {
		av, ok := after[sn]
		if !ok || av == nil {
			return "", false
		}
		if sortNumerics[i] {
			var meta compositeAfterSourceMetaR91
			if i < len(metas) {
				meta = metas[i]
			}
			lit, ok := formatCompositeAfterNumericLiteralR79(av, meta)
			if !ok {
				return "", false
			}
			lits[i] = lit
		} else {
			lits[i] = quoteStr(formatCompositeAfterKeywordValR79(av))
		}
	}
	var orBranches []string
	for i := range srcNames {
		op := ">"
		if sortDescs[i] {
			op = "<"
		}
		var andParts []string
		for j := 0; j < i; j++ {
			andParts = append(andParts, fmt.Sprintf("(%s = %s)", sortExprs[j], lits[j]))
		}
		andParts = append(andParts, fmt.Sprintf("(%s %s %s)", sortExprs[i], op, lits[i]))
		if len(andParts) == 1 {
			orBranches = append(orBranches, andParts[0])
		} else {
			orBranches = append(orBranches, "("+strings.Join(andParts, " AND ")+")")
		}
	}
	if len(orBranches) == 1 {
		return orBranches[0], true
	}
	return "(" + strings.Join(orBranches, " OR ") + ")", true
}
