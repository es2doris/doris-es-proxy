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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func (s *Server) handlePutDoc(w http.ResponseWriter, r *http.Request) {
	if pSt, pET, pER := ValidateExplicitPipelineParamRound62(r); pSt != 0 {
		writeESError(w, pSt, pET, pER)
		return
	}
	syncRefresh, immediateForced, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	reqDS, hasReqDS, reqDSErr := parseStrictQueryBoolParamRound59(r, "require_data_stream")
	if reqDSErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", reqDSErr.Error())
		return
	}
	rawReqIndex := resolveESIndexDateMathR62Search(r.PathValue("index"))
	requireAlias := isTruthyBoolQueryParam(r, "require_alias")
	docID := r.PathValue("id")
	origExplicitDocID := docID
	if st, et, er := validateDocIDByteLimitR61CRUD(docID); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	isCreate, isExplicitIndexOp, validPutOp := validatePutDocRound59(w, r, docID)
	if !validPutOp {
		return
	}
	ifSeqNo, ifPrimaryTerm, reqVer, verType, occParseErr := parseOCCParamsFromRequest(r)
	if occParseErr != "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", occParseErr)
		return
	}
	if dSt, dET, dER := s.validateDirectBackingIndexWriteR62Search(rawReqIndex, isCreate, ifSeqNo != nil && ifPrimaryTerm != nil); dSt != 0 {
		writeESError(w, dSt, dET, dER)
		return
	}
	if isCreate && (verType == "external" || verType == "external_gt" || verType == "external_gte") {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			"Validation Failed: 1: create operations only support internal versioning. use index instead;")
		return
	}
	rawDoc, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	_ = s.syncCatalogIfStale(r.Context())

	writeFailureStoreRedirectPutResp := func(fsBacking, fsID string, fsSeq int64) {
		_, numRep, _ := s.getIndexShardAndReplicaCounts(fsBacking)
		respPayload := map[string]any{
			"_index":         fsBacking,
			"_id":            fsID,
			"_version":       1,
			"result":         "created",
			"forced_refresh": immediateForced,
			"_shards":        map[string]any{"total": 1 + numRep, "successful": 1, "failed": 0},
			"_seq_no":        fsSeq,
			"_primary_term":  1,
		}
		s.applyDocTypeFieldRound60(respPayload, r, "")
		writeJSONWithRequest(w, r, http.StatusCreated, respPayload)
	}

	hadStreamBeforeReq := s.isDataStream(rawReqIndex)
	isCreateForTarget := isCreate || (docID == "" && !isExplicitIndexOp)
	reqPipe := r.URL.Query().Get("pipeline")
	explicitReqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	initPipeRouting := explicitReqRouting
	if initPipeRouting == "" {
		initPipeRouting = s.resolveEffectiveIndexRouting(rawReqIndex, "")
	}

	if hasReqDS && reqDS {
		if _, rSt, rET, rER := s.validateRequireDataStreamParamR62Search(r.Context(), rawReqIndex, s.isES8Mode(r)); rSt != 0 {
			writeESError(w, rSt, rET, rER)
			return
		}
	}

	// If no require_alias is pending, pre-validate/auto-create rawReqIndex so default_pipeline from template is ready.
	if !requireAlias {
		if st, et, er := s.prepareAutoCreateTargetR62Search(r.Context(), r, rawReqIndex, isCreateForTarget); st != 0 {
			writeESError(w, st, et, er)
			return
		}
		if initPipeRouting == "" {
			initPipeRouting = s.resolveEffectiveIndexRouting(rawReqIndex, "")
		}
	}

	docType := explicitLegacyDocTypeFromRequest(r)
	ingRes, ingSt, ingET, ingER := s.applyWritePipelinesFullWithPrincipalR70(
		rawReqIndex, docType, docID, reqPipe, "", initPipeRouting, json.RawMessage(rawDoc), false, securityPrincipalFromRequestR67(r),
	)
	if ingSt != 0 {
		if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
			r.Context(), rawReqIndex, origExplicitDocID, rawDoc, ingET, ingER, ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), !hadStreamBeforeReq,
		); okFS {
			writeFailureStoreRedirectPutResp(fsBacking, fsID, fsSeq)
			return
		}
		if strings.Contains(ingER, "cannot execute stored script") {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", ingER)
			return
		}
		writeESError(w, ingSt, ingET, ingER)
		return
	}
	docPayload := ingRes.Doc
	effRawIndex := ingRes.TargetIndex
	if effRawIndex == "" {
		effRawIndex = rawReqIndex
	}
	if effRawIndex != rawReqIndex {
		writePrivs := []string{"write", "index", "manage"}
		if isCreateForTarget {
			writePrivs = []string{"create_doc", "create", "index", "write", "manage"}
		}
		if !s.checkItemRBACR68(r, effRawIndex, writePrivs) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for target [%s]", effRawIndex))
			return
		}
	}
	if ingRes.DocID != "" {
		if ingRes.DocID != docID {
			origExplicitDocID = ingRes.DocID
		}
		docID = ingRes.DocID
		if st, et, er := validateDocIDByteLimitR61CRUD(docID); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}
	if ingRes.HasVersion {
		v := ingRes.Version
		reqVer = &v
	}
	if ingRes.VersionType != "" {
		verType = ingRes.VersionType
	}
	if ingRes.HasIfSeqNo {
		sn := ingRes.IfSeqNo
		ifSeqNo = &sn
	}
	if ingRes.HasIfPrimaryTerm {
		pt := ingRes.IfPrimaryTerm
		ifPrimaryTerm = &pt
	}

	if ingRes.Dropped {
		dropIdx := ingRes.ResolvedWriteIdx
		if dropIdx == "" {
			dropIdx = s.resolveIndexName(effRawIndex)
		}
		if docID == "" {
			docID = esast.NextAutoID()
		}
		_, numReplicas, _ := s.getIndexShardAndReplicaCounts(dropIdx)
		dropResp := map[string]any{
			"_index":         dropIdx,
			"_id":            docID,
			"_version":       -1,
			"result":         "noop",
			"forced_refresh": false,
			"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
			"_seq_no":        -1,
			"_primary_term":  1,
		}
		s.applyDocTypeFieldRound60(dropResp, r, "")
		writeJSONWithRequest(w, r, http.StatusOK, dropResp)
		return
	}

	if requireAlias {
		if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), effRawIndex); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}
	if hasReqDS && reqDS && effRawIndex != rawReqIndex {
		if _, rSt, rET, rER := s.validateRequireDataStreamParamR62Search(r.Context(), effRawIndex, s.isES8Mode(r)); rSt != 0 {
			writeESError(w, rSt, rET, rER)
			return
		}
	}
	if st, et, er := validateBuiltinStackDataStreamTypeR68(effRawIndex, docPayload); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	if st, et, er := s.prepareAutoCreateTargetR62Search(r.Context(), r, effRawIndex, isCreateForTarget); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	indexName, aliasFilter, writeErr := s.resolveWriteIndexWithFilter(effRawIndex)
	if writeErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
		return
	}
	if effRawIndex != rawReqIndex && indexName != "" && indexName != effRawIndex {
		writePrivs := []string{"write", "index", "manage"}
		if isCreateForTarget {
			writePrivs = []string{"create_doc", "create", "index", "write", "manage"}
		}
		if !s.checkItemRBACR68(r, indexName, writePrivs) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", indexName))
			return
		}
	}
	if s.isIndexClosed(indexName) {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", indexName))
		return
	}
	if blocked, reason := s.isIndexWriteBlocked(indexName); blocked {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	targetIsDS := s.isDataStream(effRawIndex)
	if targetIsDS {
		if !isCreate && (origExplicitDocID != "" || isExplicitIndexOp) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
			return
		}
		isCreate = true
	}
	legDocType, legSt, legET, legER := s.validateTypedDocWriteR61CRUD(r, indexName, "")
	if legSt != 0 {
		writeESError(w, legSt, legET, legER)
		return
	}

	pipeRouting := ingRes.Routing
	effRouting := s.resolveEffectiveWriteRouting(effRawIndex, indexName, "", pipeRouting)

	roSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	if s.principalLacksMappingUpdatePrivR69(r, effRawIndex, indexName) && s.docIntroducesUnmappedFieldsR69(indexName, docPayload) {
		writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:admin/mapping/auto_put] is unauthorized for index [%s]", indexName))
		return
	}
	if targetIsDS {
		tsMs, tsSt, tsET, tsER, tsCaused := validateDataStreamWriteTimestampR62Search(docPayload, roSchema)
		if tsSt != 0 {
			if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
				r.Context(), effRawIndex, origExplicitDocID, docPayload, tsET, tsER, ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), false,
			); okFS {
				writeFailureStoreRedirectPutResp(fsBacking, fsID, fsSeq)
				return
			}
			writeESErrorWithCausedByR62Search(w, tsSt, tsET, tsER, tsCaused)
			return
		}
		s.recordMaxDataStreamTimestampR62Search(effRawIndex, tsMs)
	}
	if len(ingRes.DynamicTemplates) > 0 {
		baseSc := roSchema
		if baseSc == nil {
			baseSc = s.ensureIndexSchema(r.Context(), indexName)
		}
		updatedSc, dtSt, dtET, dtER := s.applyBulkActionDynamicTemplatesR62Search(r.Context(), indexName, docID, baseSc, ingRes.DynamicTemplates, docPayload)
		if dtSt != 0 {
			writeESError(w, dtSt, dtET, dtER)
			return
		}
		if updatedSc != nil {
			roSchema = updatedSc
		}
	}
	if indexHasSemanticTextFieldsR69(roSchema) {
		var semSt int
		var semET, semER string
		var nextSemSc *schema.IndexSchema
		docPayload, nextSemSc, semSt, semET, semER = s.processSemanticTextForDocR69(r.Context(), r, indexName, roSchema, docPayload)
		if semSt != 0 {
			writeESError(w, semSt, semET, semER)
			return
		}
		if nextSemSc != nil {
			roSchema = nextSemSc
		}
	}
	var idxSchema *schema.IndexSchema
	isTSDBWrite := roSchema != nil && roSchema.IndexMode == "time_series"
	autoGeneratedNoOCC := false
	if isTSDBWrite {
		var mErr error
		idxSchema, mErr = s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), r, indexName, []json.RawMessage{docPayload})
		if mErr != nil {
			if targetIsDS {
				if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
					r.Context(), effRawIndex, origExplicitDocID, docPayload, vectorOrShredErrorTypeR62Search(mErr), mErr.Error(), ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), false,
				); okFS {
					writeFailureStoreRedirectPutResp(fsBacking, fsID, fsSeq)
					return
				}
			}
			writeESError(w, http.StatusBadRequest, vectorOrShredErrorTypeR62Search(mErr), trimSchemaErrorPrefixR62Search(mErr))
			return
		}
		tsRoutingCheck := explicitReqRouting
		if tsRoutingCheck == "" && pipeRouting != initPipeRouting {
			tsRoutingCheck = pipeRouting
		}
		tsDocID, tsRoutingHash, tsSt, tsET, tsER := s.prepareTSDBDocWriteR61CRUD(idxSchema, indexName, origExplicitDocID, tsRoutingCheck, docPayload)
		if tsSt != 0 {
			writeESError(w, tsSt, tsET, tsER)
			return
		}
		docID = tsDocID
		effRouting = tsRoutingHash
		roSchema = idxSchema
		if s.isDataStream(effRawIndex) || (origExplicitDocID == "" && !isExplicitIndexOp) {
			isCreate = true
		}
	} else {
		if docID == "" {
			docID = esast.NextAutoID()
			if !isCreate && ifSeqNo == nil && ifPrimaryTerm == nil && reqVer == nil {
				autoGeneratedNoOCC = true
			}
		}
		if s.isRoutingRequired(roSchema) && effRouting == "" {
			writeESError(w, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, indexName, docID))
			return
		}
	}

	var curVer int64
	var curSeqNo int64
	var existingHit *HitRow
	wasExisting := false
	if !autoGeneratedNoOCC {
		_ = s.coalescer.FlushTableIfDocPending(r.Context(), roSchema.DorisTable, docID)
		existing, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), roSchema), roSchema.DorisDB, roSchema.DorisTable, docID)
		if err != nil && !isDorisMissingTableErrorR72(err) {
			writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
			return
		}
		if err == nil && found {
			if isCreate {
				ev := int64(1)
				if existing != nil && existing.Version > 0 {
					ev = existing.Version
				}
				writeESError(w, http.StatusConflict, "version_conflict_engine_exception", s.formatTSDBVersionConflictReasonR63(roSchema, indexName, docID, docPayload, ev))
				return
			}
			if aliasFilter != nil && existing != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, existing.EffectiveSource(), aliasFilter) {
				writeESError(w, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", docID))
				return
			}
			wasExisting = true
			existingHit = existing
			if existing != nil {
				curVer = existing.Version
				curSeqNo = s.getDocSeqNo(indexName, docID, existing.Version)
			}
		} else if existing != nil {
			existingHit = existing
		}
	}
	occFound := wasExisting
	if !occFound && strings.HasPrefix(verType, "external") {
		if extTomb, hasTomb := s.getDocExternalTombstone(indexName, docID); hasTomb {
			occFound = true
			curVer = extTomb
			curSeqNo = s.getDocSeqNo(indexName, docID, extTomb)
		} else if existingHit != nil && existingHit.Version > 0 && existingHit.Version < 1_000_000_000_000 {
			occFound = true
			curVer = existingHit.Version
			curSeqNo = s.getDocSeqNo(indexName, docID, existingHit.Version)
		}
	}
	assignedVer, hasAssignedVer, occStatus, occType, occReason := validateOCCWithSeqNo(docID, occFound, curVer, curSeqNo, ifSeqNo, ifPrimaryTerm, reqVer, verType)
	if occType != "" {
		writeESError(w, occStatus, occType, occReason)
		return
	}
	if aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, docPayload, aliasFilter) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("document [%s] does not match alias filter for write alias [%s]", docID, r.PathValue("index")))
		return
	}
	if writeDLSFilter := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{indexName}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"})[indexName]; writeDLSFilter != nil {
		if wasExisting && !isCreate && (existingHit == nil || !s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.EffectiveSource(), writeDLSFilter)) {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/index] is unauthorized for document [%s]", docID))
			return
		}
		if !s.docMatchesAliasFilter(r.Context(), indexName, docID, docPayload, writeDLSFilter) {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/index] is unauthorized for document [%s]", docID))
			return
		}
	}

	if idxSchema == nil {
		var mErr error
		idxSchema, mErr = s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), r, indexName, []json.RawMessage{docPayload})
		if mErr != nil {
			if targetIsDS {
				if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
					r.Context(), effRawIndex, origExplicitDocID, docPayload, vectorOrShredErrorTypeR62Search(mErr), mErr.Error(), ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), false,
				); okFS {
					writeFailureStoreRedirectPutResp(fsBacking, fsID, fsSeq)
					return
				}
			}
			writeESError(w, http.StatusBadRequest, vectorOrShredErrorTypeR62Search(mErr), trimSchemaErrorPrefixR62Search(mErr))
			return
		}
		if idxSchema != nil && idxSchema.IndexMode == "time_series" {
			isTSDBWrite = true
			tsRoutingCheck := explicitReqRouting
			if tsRoutingCheck == "" && pipeRouting != initPipeRouting {
				tsRoutingCheck = pipeRouting
			}
			tsDocID, tsRoutingHash, tsSt, tsET, tsER := s.prepareTSDBDocWriteR61CRUD(idxSchema, indexName, origExplicitDocID, tsRoutingCheck, docPayload)
			if tsSt != 0 {
				writeESError(w, tsSt, tsET, tsER)
				return
			}
			docID = tsDocID
			effRouting = tsRoutingHash
			if s.isDataStream(effRawIndex) || (origExplicitDocID == "" && !isExplicitIndexOp) {
				isCreate = true
			}
			existing, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, docID)
			if err != nil && !isDorisMissingTableErrorR72(err) {
				writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
				return
			}
			if err == nil && found {
				if isCreate {
					ev := int64(1)
					if existing != nil && existing.Version > 0 {
						ev = existing.Version
					}
					writeESError(w, http.StatusConflict, "version_conflict_engine_exception", s.formatTSDBVersionConflictReasonR63(idxSchema, indexName, docID, docPayload, ev))
					return
				}
				wasExisting = true
				existingHit = existing
				if existing != nil {
					curVer = existing.Version
				}
			}
		}
	}

	needsPhysDel := needsPhysicalDeleteBeforeOverwriteR70(idxSchema)
	var pendPhysDel, pendPhysDelBestEffort bool
	var nextVer int64
	if hasAssignedVer {
		nextVer = assignedVer
		if wasExisting && needsPhysDel {
			pendPhysDel = true
		} else if !wasExisting && (existingHit != nil || s.wasDocDeletedRound60(indexName, docID)) {
			pendPhysDelBestEffort = true
		}
	} else if wasExisting {
		if isTSDBWrite {
			pendPhysDelBestEffort = true
		} else if needsPhysDel {
			pendPhysDel = true
		}
		if curVer < 0 {
			nextVer = 1
		} else {
			nextVer = curVer + 1
		}
	} else {
		tombVer := int64(0)
		if isTSDBWrite {
			tombVer = s.getDocTombstoneVersionR63(indexName, docID)
		}
		if tombVer > 0 {
			pendPhysDelBestEffort = true
			nextVer = tombVer + 1
		} else if existingHit != nil || s.wasDocDeletedRound60(indexName, docID) {
			pendPhysDelBestEffort = true
			if _, hasPhysBackend := s.backend.(DorisPhysicalDeleteBackend); hasPhysBackend || existingHit == nil {
				nextVer = 1
			} else if existingHit.Version > 0 {
				nextVer = existingHit.Version + 1
			} else {
				nextVer = 1
			}
		} else {
			nextVer = 1
		}
	}

	docShard := s.shardForDocRoutingRound60(indexName, docID, effRouting)
	s.recordPreMutationUnrefreshedState(indexName, docShard, docID, wasExisting, existingHit, syncRefresh)

	idxSchema = s.persistLegacyTypeCopyOnWriteR62Search(r.Context(), indexName, idxSchema, legDocType)
	shredded, updatedSchema, err := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(r.Context(), indexName, idxSchema, docID, nextVer, false, docPayload, effRouting)
	idxSchema = updatedSchema
	if err != nil {
		if targetIsDS {
			if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
				r.Context(), effRawIndex, origExplicitDocID, docPayload, vectorOrShredErrorTypeR62Search(err), err.Error(), ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), false,
			); okFS {
				writeFailureStoreRedirectPutResp(fsBacking, fsID, fsSeq)
				return
			}
		}
		writeESError(w, http.StatusBadRequest, vectorOrShredErrorTypeForReqR62Search(err, s.isES8Mode(r)), enrichMapperFieldErrorWithDocIDAndPreviewR63(trimSchemaErrorPrefixR62Search(err), docID, docPayload))
		return
	}

	var (
		postPruneDup   bool
		postPruneTS    time.Time
		postPruneTSStr string
	)
	if pendPhysDel {
		if s.canUseWriteBeforePruneR81(idxSchema) {
			postPruneTS, postPruneTSStr = s.nextBackfillCutoffForIDsR84(r.Context(), idxSchema, []string{docID})
			shredded = stampIndexedAtOnShreddedRowR79(shredded, postPruneTSStr)
			postPruneDup = true
		} else if _, pErr := s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID}); pErr != nil {
			s.queryCache.InvalidateIndices(indexName)
			writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
			return
		}
	} else if pendPhysDelBestEffort {
		_, _ = s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID})
	}

	if err := s.streamLoadWithDocIDs(r.Context(), idxSchema.DorisTable, append(shredded, '\n'), []string{docID}, syncRefresh || postPruneDup); err != nil {
		s.queryCache.InvalidateIndices(indexName)
		writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
		return
	}
	if postPruneDup {
		if pErr := s.pruneBackfilledRowsBeforeR79(r.Context(), idxSchema, []string{docID}, postPruneTS); pErr != nil {
			s.queryCache.InvalidateIndices(indexName)
			writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
			return
		}
	}
	seqNo := s.allocIndexSeqNo(r.Context(), indexName)
	s.setDocRouting(indexName, docID, effRouting)
	s.recordDocWriteMetaRound60(indexName, docID, nextVer, seqNo)
	if wasExisting && existingHit != nil {
		s.recordUnmergedOverwrittenSourceR66(indexName, existingHit.EffectiveSource())
	}
	s.clearTSDBTombstoneVersionR63(indexName, docID)
	if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
		st.indexTotal.Add(1)
		if immediateForced {
			st.refreshTotal.Add(1)
		}
	}
	if !s.isES8Mode(r) {
		recordIndexDocTypeStatsRound61(s, indexName, legDocType, false)
	}

	status := http.StatusCreated
	result := "created"
	if wasExisting {
		status = http.StatusOK
		result = "updated"
	}
	_, numReplicas, _ := s.getIndexShardAndReplicaCounts(indexName)
	respPayload := map[string]any{
		"_index":         indexName,
		"_id":            docID,
		"_version":       nextVer,
		"result":         result,
		"forced_refresh": immediateForced,
		"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
		"_seq_no":        seqNo,
		"_primary_term":  1,
	}
	s.applyDocTypeFieldRound60(respPayload, r, "")
	if !isTSDBWrite && effRouting != "" {
		respPayload["_routing"] = effRouting
	}
	writeJSONWithRequest(w, r, status, respPayload)
}

func (s *Server) handleHeadDoc(w http.ResponseWriter, r *http.Request) {
	ensureESCompatHeaders(w, r)
	rawReqIndex := r.PathValue("index")
	indexName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawReqIndex)
	if readErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.ensureConcreteIndexExists(w, r, rawReqIndex, indexName) {
		return
	}
	if !s.checkItemRBACR68(r, indexName, []string{"read", "manage", "all"}) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/get] is unauthorized for index [%s]", indexName))
		return
	}
	if s.isIndexClosed(indexName) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if blocked, _ := s.isIndexReadBlocked(indexName); blocked {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	docID := r.PathValue("id")
	if status, _, _ := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, false, 0); status != 0 {
		w.WriteHeader(status)
		return
	}
	idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	if tsSt, _, _ := validateTSDBReadDocParamsR63(idxSchema, indexName, docID, reqRouting); tsSt != 0 {
		w.WriteHeader(tsSt)
		return
	}
	effRouting := s.resolveEffectiveReadRouting(rawReqIndex, indexName, reqRouting)
	if s.isRoutingRequired(idxSchema) && effRouting == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	realtime, rtSt, _, _ := s.resolveRealtimeAndRefreshOnGetR61CRUD(r, indexName, docID, effRouting, nil)
	if rtSt != 0 {
		w.WriteHeader(rtSt)
		return
	}
	_ = s.coalescer.FlushTableIfDocPending(r.Context(), idxSchema.DorisTable, docID)

	hit, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, docID)
	if err == nil {
		hit, found = s.applyUnrefreshedSnapshotToReadDocR61CRUD(indexName, docID, hit, found, realtime)
	}
	headDLSFilter := combineQueryWithAliasFilter(aliasFilter, s.applyDynamicDLSFiltersR67(r, []string{indexName}, nil)[indexName])
	if err != nil || !found || !docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, "") || !s.docMatchesRequestRouting(indexName, docID, effRouting) || (hit != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, hit.EffectiveSource(), headDLSFilter)) {
		if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
			st.getTotal.Add(1)
			st.getMissingTotal.Add(1)
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if status, _, _ := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, true, hit.Version); status != 0 {
		w.WriteHeader(status)
		return
	}
	if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
		st.getTotal.Add(1)
		st.getExistsTotal.Add(1)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetSource(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method == http.MethodHead {
		ensureESCompatHeaders(w, r)
	}
	rawReqIndex := r.PathValue("index")
	indexName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawReqIndex)
	if readErr != nil {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", readErr.Error())
		return
	}
	if !s.ensureConcreteIndexExists(w, r, rawReqIndex, indexName) {
		return
	}
	if !s.checkItemRBACR68(r, indexName, []string{"read", "manage", "all"}) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/get] is unauthorized for index [%s]", indexName))
		return
	}
	if s.isIndexClosed(indexName) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", indexName))
		return
	}
	if blocked, reason := s.isIndexReadBlocked(indexName); blocked {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	docID := r.PathValue("id")
	if status, errType, errReason := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, false, 0); status != 0 {
		if r.Method == http.MethodHead {
			w.WriteHeader(status)
			return
		}
		writeESError(w, status, errType, errReason)
		return
	}
	idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	if tsSt, tsET, tsER := validateTSDBReadDocParamsR63(idxSchema, indexName, docID, reqRouting); tsSt != 0 {
		if r.Method == http.MethodHead {
			w.WriteHeader(tsSt)
			return
		}
		writeESError(w, tsSt, tsET, tsER)
		return
	}
	effRouting := s.resolveEffectiveReadRouting(rawReqIndex, indexName, reqRouting)
	if s.isRoutingRequired(idxSchema) && effRouting == "" {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeESError(w, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, indexName, docID))
		return
	}
	realtime, rtSt, rtET, rtER := s.resolveRealtimeAndRefreshOnGetR61CRUD(r, indexName, docID, effRouting, nil)
	if rtSt != 0 {
		if r.Method == http.MethodHead {
			w.WriteHeader(rtSt)
			return
		}
		writeESError(w, rtSt, rtET, rtER)
		return
	}
	_ = s.coalescer.FlushTableIfDocPending(r.Context(), idxSchema.DorisTable, docID)

	hit, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, docID)
	if err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
		return
	}
	hit, found = s.applyUnrefreshedSnapshotToReadDocR61CRUD(indexName, docID, hit, found, realtime)
	if found && hit != nil {
		if dlsMap := s.applyDynamicDLSFiltersR67(r, []string{indexName}, nil); dlsMap[indexName] != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, hit.EffectiveSource(), dlsMap[indexName]) {
			found = false
		}
	}
	if found && (!docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, "") || !s.docMatchesRequestRouting(indexName, docID, effRouting) || (hit != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, hit.EffectiveSource(), aliasFilter))) {
		found = false
	}
	if !found {
		if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
			st.getTotal.Add(1)
			st.getMissingTotal.Add(1)
		}
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "document missing")
		return
	}
	if isIndexSourceDisabledRound59(idxSchema) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "document missing")
		return
	}
	if status, errType, errReason := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, true, hit.Version); status != 0 {
		if r.Method == http.MethodHead {
			w.WriteHeader(status)
			return
		}
		writeESError(w, status, errType, errReason)
		return
	}
	if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
		st.getTotal.Add(1)
		st.getExistsTotal.Add(1)
	}
	if r.Method == http.MethodHead {
		filteredSrc, _ := filterDocumentSourceRound59(hit.Source, idxSchema, extractURLSourceFilter(r))
		filteredSrc = s.applyFLSToRawDocBytesR68(r, indexName, filteredSrc)
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Length", strconv.Itoa(len(filteredSrc)))
		w.WriteHeader(http.StatusOK)
		return
	}
	urlSF := extractURLSourceFilter(r)
	if urlSF != nil && urlSF.Disabled {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "unable to fetch _source when _source is disabled")
		return
	}
	filteredSrc, _ := filterDocumentSourceRound59(hit.Source, idxSchema, urlSF)
	filteredSrc = s.applyFLSToRawDocBytesR68(r, indexName, filteredSrc)
	if opts, ok := extractESResponseFormatOptions(w); ok && (opts.pretty || len(opts.filterPaths) > 0) {
		dec := json.NewDecoder(bytes.NewReader(filteredSrc))
		dec.UseNumber()
		var doc any
		if err := dec.Decode(&doc); err == nil {
			writeJSON(w, http.StatusOK, doc)
			return
		}
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/vnd.elasticsearch+json") {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- Content-Type is application/json with X-Content-Type-Options: nosniff
	_, _ = w.Write(filteredSrc)
}

func (s *Server) handleGetDoc(w http.ResponseWriter, r *http.Request) {
	rawReqIndex := r.PathValue("index")
	if rawReqIndex == ".security" || rawReqIndex == ".security-7" {
		const secSysWarning = "this request accesses system indices: [.security-7], but in a future major version, direct access to system indices will be prevented by default"
		callerP := securityPrincipalFromRequestR67(r)
		if callerP == nil {
			if s.hasAuthConfiguredR68() {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:data/read/get] is unauthorized for index [.security-7]")
				return
			}
		} else {
			s.mu.RLock()
			allowedSec := s.principalHasClusterPrivLockedR67(callerP, "manage_security", "read_security", "all")
			s.mu.RUnlock()
			if !allowedSec || !s.checkItemRBACR68(r, ".security-7", []string{"read", "manage", "all"}) {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				writeESError(w, http.StatusForbidden, "security_exception", "action [indices:data/read/get] is unauthorized for index [.security-7]")
				return
			}
		}
		emitESDeprecationWarningRound61(w, s, r, secSysWarning)
		docID := r.PathValue("id")
		if strings.HasPrefix(docID, "user-") {
			uName := strings.TrimPrefix(docID, "user-")
			s.mu.RLock()
			uObj := s.securityUsers[uName]
			if uObj != nil {
				pwHash, _ := uObj["__password_pbkdf2"].(string)
				if pwHash == "" {
					pwHash, _ = uObj["__password_sha256"].(string)
				}
				src := cloneSanitizedSecurityUserR66(uObj)
				if pwHash != "" {
					src["password"] = pwHash
				}
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"_index":        ".security-7",
					"_id":           docID,
					"_version":      int64(1),
					"_seq_no":       int64(0),
					"_primary_term": int64(1),
					"found":         true,
					"_source":       src,
				})
				return
			}
			s.mu.RUnlock()
		}
	}
	indexName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawReqIndex)
	if readErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", readErr.Error())
		return
	}
	if !s.ensureConcreteIndexExists(w, r, rawReqIndex, indexName) {
		return
	}
	if !s.checkItemRBACR68(r, indexName, []string{"read", "manage", "all"}) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/read/get] is unauthorized for index [%s]", indexName))
		return
	}
	if s.isIndexClosed(indexName) {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", indexName))
		return
	}
	if blocked, reason := s.isIndexReadBlocked(indexName); blocked {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	docID := r.PathValue("id")
	if status, errType, errReason := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, false, 0); status != 0 {
		writeESError(w, status, errType, errReason)
		return
	}
	idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	if tsSt, tsET, tsER := validateTSDBReadDocParamsR63(idxSchema, indexName, docID, reqRouting); tsSt != 0 {
		writeESError(w, tsSt, tsET, tsER)
		return
	}
	effRouting := s.resolveEffectiveReadRouting(rawReqIndex, indexName, reqRouting)
	if s.isRoutingRequired(idxSchema) && effRouting == "" {
		writeESError(w, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, indexName, docID))
		return
	}
	realtime, rtSt, rtET, rtER := s.resolveRealtimeAndRefreshOnGetR61CRUD(r, indexName, docID, effRouting, nil)
	if rtSt != 0 {
		writeESError(w, rtSt, rtET, rtER)
		return
	}
	_ = s.coalescer.FlushTableIfDocPending(r.Context(), idxSchema.DorisTable, docID)

	hit, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, docID)
	if err != nil {
		writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
		return
	}
	hit, found = s.applyUnrefreshedSnapshotToReadDocR61CRUD(indexName, docID, hit, found, realtime)
	if found && hit != nil {
		if dlsMap := s.applyDynamicDLSFiltersR67(r, []string{indexName}, nil); dlsMap[indexName] != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, hit.EffectiveSource(), dlsMap[indexName]) {
			found = false
		}
	}
	if found && (!docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, "") || !s.docMatchesRequestRouting(indexName, docID, effRouting) || (hit != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, hit.EffectiveSource(), aliasFilter))) {
		found = false
	}
	if !found {
		if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
			st.getTotal.Add(1)
			st.getMissingTotal.Add(1)
		}
		notFoundResp := map[string]any{
			"_index": indexName,
			"_id":    docID,
			"found":  false,
		}
		s.applyDocTypeFieldRound60(notFoundResp, r, "")
		writeJSON(w, http.StatusNotFound, notFoundResp)
		return
	}
	if status, errType, errReason := validateReadDocVersionParams(r.URL.Query().Get("version"), r.URL.Query().Get("version_type"), docID, true, hit.Version); status != 0 {
		writeESError(w, status, errType, errReason)
		return
	}
	urlSF := extractURLSourceFilter(r)
	if isIndexSourceDisabledRound59(idxSchema) && urlSF != nil && !urlSF.Disabled {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("unable to fetch fields from _source field: _source is disabled in the mappings for index [%s]", indexName))
		return
	}
	if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
		st.getTotal.Add(1)
		st.getExistsTotal.Add(1)
	}
	urlStoredFields := esast.StoredFieldsSlice(strings.Join(r.URL.Query()["stored_fields"], ","))
	hasExplicitStored := r.URL.Query().Has("stored_fields")
	hasExplicitSrc := hasExplicitURLSourceParamR61CRUD(r)
	resp := map[string]any{
		"_index":        indexName,
		"_id":           hit.ID,
		"_version":      hit.Version,
		"_seq_no":       s.getDocSeqNo(indexName, hit.ID, hit.Version),
		"_primary_term": 1,
		"found":         true,
	}
	s.applyDocTypeFieldRound60(resp, r, "")
	if idxSchema == nil || idxSchema.IndexMode != "time_series" {
		if rt := s.getDocRouting(indexName, hit.ID); rt != "" {
			resp["_routing"] = rt
			hit.Routing = rt
		} else if reqRt := strings.TrimSpace(r.URL.Query().Get("routing")); reqRt != "" {
			resp["_routing"] = reqRt
			hit.Routing = reqRt
		}
	}
	populateGetStoredFieldsAndSourceR61CRUD(s, indexName, *hit, idxSchema, urlSF, hasExplicitSrc, hasExplicitStored, urlStoredFields, resp)
	s.applyDynamicFLSOnHitMapR68(r, []string{indexName}, resp)
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func mergeMGetSourceFilter(base *esast.SourceFilter, incRaw, excRaw any) *esast.SourceFilter {
	inc := esast.StoredFieldsSlice(incRaw)
	exc := esast.StoredFieldsSlice(excRaw)
	if len(inc) == 0 && len(exc) == 0 {
		return base
	}
	var out esast.SourceFilter
	if base != nil {
		out = *base
	}
	out.Disabled = false
	out.Fetch = true
	out.Includes = append(append([]string(nil), out.Includes...), inc...)
	out.Excludes = append(append([]string(nil), out.Excludes...), exc...)
	return &out
}

func (s *Server) handleMGet(w http.ResponseWriter, r *http.Request) {
	rawDefaultIndex := r.PathValue("index")
	if rawDefaultIndex != "" {
		if _, _, err := s.resolveReadDocIndexWithFilter(rawDefaultIndex); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
	}
	urlSF := extractURLSourceFilter(r)
	urlStoredFields := esast.StoredFieldsSlice(strings.Join(r.URL.Query()["stored_fields"], ","))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	bodyRealtime, hasTopBodySrc, hasTopBodyStored, docExpSrc, docExpStored, mgetSt, mgetET, mgetER := validateMGetRawBodyR61CRUD(s, r, bodyBytes)
	if mgetSt != 0 {
		writeESError(w, mgetSt, mgetET, mgetER)
		return
	}
	mgetRealtime, rtSt, rtET, rtER := s.resolveRealtimeAndRefreshOnGetR61CRUD(r, "", "", "", bodyRealtime)
	if rtSt != 0 {
		writeESError(w, rtSt, rtET, rtER)
		return
	}
	forceSynth, _, fsParamErr := parseStrictQueryBoolParamRound59(r, "force_synthetic_source")
	if fsParamErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fsParamErr.Error())
		return
	}
	normBody, normSt, normET, normER := normalizeMGetBodyRound60(bodyBytes)
	if normSt != 0 {
		writeESError(w, normSt, normET, normER)
		return
	}
	bodyBytes = normBody
	type mgetDocSpec struct {
		Index           string              `json:"_index"`
		Type            string              `json:"_type,omitempty"`
		ID              string              `json:"_id"`
		Realtime        *bool               `json:"realtime,omitempty"`
		Routing         string              `json:"routing,omitempty"`
		MetaRouting     string              `json:"_routing,omitempty"`
		Version         *int64              `json:"version,omitempty"`
		MetaVersion     *int64              `json:"_version,omitempty"`
		VersionType     string              `json:"version_type,omitempty"`
		MetaVersionType string              `json:"_version_type,omitempty"`
		Source          *esast.SourceFilter `json:"_source,omitempty"`
		SourceIncludes  any                 `json:"_source_includes,omitempty"`
		SourceExcludes  any                 `json:"_source_excludes,omitempty"`
		StoredFields    any                 `json:"stored_fields,omitempty"`
	}
	var body struct {
		IDs            []string            `json:"ids"`
		Docs           []mgetDocSpec       `json:"docs"`
		Source         *esast.SourceFilter `json:"_source,omitempty"`
		SourceIncludes any                 `json:"_source_includes,omitempty"`
		SourceExcludes any                 `json:"_source_excludes,omitempty"`
		StoredFields   any                 `json:"stored_fields,omitempty"`
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
			return
		}
	}
	defaultSF := body.Source
	if defaultSF == nil {
		defaultSF = urlSF
	} else if !defaultSF.Disabled && len(defaultSF.Includes) == 0 && len(defaultSF.Excludes) == 0 && urlSF != nil && !urlSF.Disabled {
		cp := *defaultSF
		cp.Includes = urlSF.Includes
		cp.Excludes = urlSF.Excludes
		defaultSF = &cp
	}
	defaultSF = mergeMGetSourceFilter(defaultSF, body.SourceIncludes, body.SourceExcludes)
	defaultStoredFields := esast.StoredFieldsSlice(body.StoredFields)
	if len(defaultStoredFields) == 0 {
		defaultStoredFields = urlStoredFields
	}
	for _, id := range body.IDs {
		body.Docs = append(body.Docs, mgetDocSpec{Index: rawDefaultIndex, ID: id})
	}
	for _, spec := range body.Docs {
		rawIdx := strings.TrimSpace(rawDefaultIndex)
		if strings.TrimSpace(spec.Index) != "" {
			rawIdx = strings.TrimSpace(spec.Index)
		}
		if rawIdx == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
			return
		}
		if strings.TrimSpace(spec.ID) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
	}

	idsByIndex := make(map[string][]string)
	for _, spec := range body.Docs {
		rawIdx := rawDefaultIndex
		if spec.Index != "" {
			rawIdx = spec.Index
		}
		idxName, _, readErr := s.resolveReadDocIndexWithFilter(rawIdx)
		if readErr != nil {
			continue
		}
		if !s.checkItemRBACR68(r, idxName, []string{"read", "manage", "all"}) {
			continue
		}
		idsByIndex[idxName] = append(idsByIndex[idxName], spec.ID)
	}

	refreshBeforeMGet := isTruthyBoolQueryParam(r, "refresh")
	prefetched := make(map[string]map[string]HitRow, len(idsByIndex))
	prefetchErr := make(map[string]error)
	for idxName, ids := range idsByIndex {
		if refreshBeforeMGet {
			s.refreshAllIndexShardsRound60(idxName)
			if st := s.getOrCreateIndexLiveStats(idxName); st != nil {
				st.refreshTotal.Add(1)
			}
		}
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), idxName)
		_ = s.coalescer.FlushTableIfAnyDocPending(r.Context(), idxSchema.DorisTable, ids)
		m, err := s.backend.GetDocsByIDs(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, ids)
		if err != nil {
			if !isDorisMissingTableErrorR72(err) {
				prefetchErr[idxName] = err
			}
		} else {
			prefetched[idxName] = m
		}
	}

	urlRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	docsOut := make([]map[string]any, 0, len(body.Docs))
	for docIdx, spec := range body.Docs {
		rawIdx := rawDefaultIndex
		if spec.Index != "" {
			rawIdx = spec.Index
		}
		idxName, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(rawIdx)
		if readErr != nil {
			errItem := map[string]any{
				"_index": rawIdx,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "illegal_argument_exception", "reason": readErr.Error()},
					},
					"type":   "illegal_argument_exception",
					"reason": readErr.Error(),
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			if !s.isES8Mode(r) && spec.Type == "" && explicitLegacyDocTypeFromRequest(r) == "" {
				errItem["_type"] = nil
			}
			docsOut = append(docsOut, errItem)
			continue
		}
		if !s.checkItemRBACR68(r, idxName, []string{"read", "manage", "all"}) {
			secReason := fmt.Sprintf("action [indices:data/read/mget] is unauthorized for index [%s]", idxName)
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "security_exception", "reason": secReason, "index": idxName},
					},
					"type":   "security_exception",
					"reason": secReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		s.mu.RLock()
		knownIdx, indexKnown := s.indices[idxName]
		s.mu.RUnlock()
		if !indexKnown && (s.hasAuthoritativeIndexCatalog() || len(prefetched[idxName]) == 0) {
			errReason := "no such index [" + idxName + "]"
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "index_not_found_exception", "reason": errReason, "index": idxName},
					},
					"type":   "index_not_found_exception",
					"reason": errReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			if !s.isES8Mode(r) && spec.Type == "" && explicitLegacyDocTypeFromRequest(r) == "" {
				errItem["_type"] = nil
			}
			docsOut = append(docsOut, errItem)
			continue
		}
		if s.isIndexClosed(idxName) {
			errReason := fmt.Sprintf("closed [%s]", idxName)
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "index_closed_exception", "reason": errReason, "index": idxName},
					},
					"type":   "index_closed_exception",
					"reason": errReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		if blocked, blockReason := s.isIndexReadBlocked(idxName); blocked {
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "cluster_block_exception", "reason": blockReason, "index": idxName},
					},
					"type":   "cluster_block_exception",
					"reason": blockReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		if qErr := prefetchErr[idxName]; qErr != nil {
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "doris_query_exception", "reason": qErr.Error(), "index": idxName},
					},
					"type":   "doris_query_exception",
					"reason": qErr.Error(),
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		specRouting := strings.TrimSpace(spec.Routing)
		if specRouting == "" {
			specRouting = strings.TrimSpace(spec.MetaRouting)
		}
		if specRouting == "" {
			specRouting = urlRouting
		}
		effRouting := s.resolveEffectiveReadRouting(rawIdx, idxName, specRouting)
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), idxName)
		if s.isRoutingRequired(idxSchema) && effRouting == "" {
			errReason := formatRoutingMissingReasonR61CRUD(s, r, idxName, spec.ID)
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "routing_missing_exception", "reason": errReason, "index": idxName},
					},
					"type":   "routing_missing_exception",
					"reason": errReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		rawHit, found := prefetched[idxName][spec.ID]
		effDocRT := mgetRealtime
		if spec.Realtime != nil && !r.URL.Query().Has("realtime") {
			effDocRT = *spec.Realtime
		}
		var hitPtr *HitRow
		if found {
			hitPtr = &rawHit
		}
		hitPtr, found = s.applyUnrefreshedSnapshotToReadDocR61CRUD(idxName, spec.ID, hitPtr, found, effDocRT)
		var hit HitRow
		if hitPtr != nil {
			hit = *hitPtr
		}
		itemReq := r
		if r != nil {
			rawItemTarget := strings.TrimSpace(rawIdx)
			if rawItemTarget == "" {
				rawItemTarget = idxName
			}
			itemReq = r.WithContext(withRequestedTargetCtxR71(r.Context(), rawItemTarget))
		}
		if found {
			if dlsMap := s.applyDynamicDLSFiltersR67(itemReq, []string{idxName}, nil); dlsMap[idxName] != nil && !s.docMatchesAliasFilter(r.Context(), idxName, spec.ID, hit.EffectiveSource(), dlsMap[idxName]) {
				found = false
			}
		}
		if found && (!docMatchesLegacyReadTypeR61CRUD(s, r, idxSchema, spec.Type) || !s.docMatchesRequestRouting(idxName, spec.ID, effRouting) || !s.docMatchesAliasFilter(r.Context(), idxName, spec.ID, hit.EffectiveSource(), aliasFilter)) {
			found = false
		}
		rawSpecVer := r.URL.Query().Get("version")
		if spec.Version != nil {
			rawSpecVer = strconv.FormatInt(*spec.Version, 10)
		} else if spec.MetaVersion != nil {
			rawSpecVer = strconv.FormatInt(*spec.MetaVersion, 10)
		}
		rawSpecVT := r.URL.Query().Get("version_type")
		if spec.VersionType != "" {
			rawSpecVT = spec.VersionType
		} else if spec.MetaVersionType != "" {
			rawSpecVT = spec.MetaVersionType
		}
		if vStatus, vErrType, vErrReason := validateReadDocVersionParams(rawSpecVer, rawSpecVT, spec.ID, found, hit.Version); vStatus != 0 {
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": vErrType, "reason": vErrReason, "index": idxName},
					},
					"type":   vErrType,
					"reason": vErrReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		if !found {
			if st := s.getOrCreateIndexLiveStats(idxName); st != nil {
				st.getTotal.Add(1)
				st.getMissingTotal.Add(1)
			}
			nfItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"found":  false,
			}
			s.applyDocTypeFieldRound60(nfItem, r, spec.Type)
			if !s.isES8Mode(r) && spec.Type == "" && explicitLegacyDocTypeFromRequest(r) == "" {
				if knownIdx == nil || (knownIdx.LegacyTypeName == "" && len(knownIdx.Fields) == 0) {
					nfItem["_type"] = nil
				}
			}
			docsOut = append(docsOut, nfItem)
			continue
		}
		if forceSynth {
			if fsErrReason, okFS := validateMGetForceSyntheticSourceR62Search(idxSchema, true); !okFS {
				errItem := map[string]any{
					"_index": idxName,
					"_id":    spec.ID,
					"error": map[string]any{
						"root_cause": []map[string]any{
							{"type": "illegal_argument_exception", "reason": fsErrReason, "index": idxName},
						},
						"type":   "illegal_argument_exception",
						"reason": fsErrReason,
						"index":  idxName,
					},
				}
				s.applyDocTypeFieldRound60(errItem, r, spec.Type)
				docsOut = append(docsOut, errItem)
				continue
			}
			if idxSchema != nil && !idxSchema.SyntheticSource {
				cpSc := *idxSchema
				cpSc.SyntheticSource = true
				idxSchema = &cpSc
			}
		}
		docItem := map[string]any{
			"_index":        idxName,
			"_id":           hit.ID,
			"_version":      hit.Version,
			"_seq_no":       s.getDocSeqNo(idxName, hit.ID, hit.Version),
			"_primary_term": 1,
			"found":         true,
		}
		s.applyDocTypeFieldRound60(docItem, r, spec.Type)
		if rt := s.getDocRouting(idxName, hit.ID); rt != "" {
			docItem["_routing"] = rt
			hit.Routing = rt
		} else if spec.Routing != "" {
			docItem["_routing"] = spec.Routing
			hit.Routing = spec.Routing
		} else if spec.MetaRouting != "" {
			docItem["_routing"] = spec.MetaRouting
			hit.Routing = spec.MetaRouting
		}
		effSF := spec.Source
		if effSF == nil {
			effSF = defaultSF
		} else if !effSF.Disabled && len(effSF.Includes) == 0 && len(effSF.Excludes) == 0 && defaultSF != nil && !defaultSF.Disabled {
			cp := *effSF
			cp.Includes = defaultSF.Includes
			cp.Excludes = defaultSF.Excludes
			effSF = &cp
		}
		effSF = mergeMGetSourceFilter(effSF, spec.SourceIncludes, spec.SourceExcludes)
		effStored := esast.StoredFieldsSlice(spec.StoredFields)
		if len(effStored) == 0 {
			effStored = defaultStoredFields
		}
		if isIndexSourceDisabledRound59(idxSchema) && effSF != nil && !effSF.Disabled {
			errReason := fmt.Sprintf("unable to fetch fields from _source field: _source is disabled in the mappings for index [%s]", idxName)
			errItem := map[string]any{
				"_index": idxName,
				"_id":    spec.ID,
				"error": map[string]any{
					"root_cause": []map[string]any{
						{"type": "illegal_argument_exception", "reason": errReason, "index": idxName},
					},
					"type":   "illegal_argument_exception",
					"reason": errReason,
					"index":  idxName,
				},
			}
			s.applyDocTypeFieldRound60(errItem, r, spec.Type)
			docsOut = append(docsOut, errItem)
			continue
		}
		if st := s.getOrCreateIndexLiveStats(idxName); st != nil {
			st.getTotal.Add(1)
			st.getExistsTotal.Add(1)
		}
		hasExplicitSrc := hasExplicitURLSourceParamR61CRUD(r) || hasTopBodySrc || docExpSrc[docIdx]
		if docExpStored[docIdx] && !docExpSrc[docIdx] {
			hasExplicitSrc = false
		}
		hasExplicitStored := r.URL.Query().Has("stored_fields") || hasTopBodyStored || docExpStored[docIdx]
		populateGetStoredFieldsAndSourceR61CRUD(s, idxName, hit, idxSchema, effSF, hasExplicitSrc, hasExplicitStored, effStored, docItem)
		s.applyDynamicFLSOnHitMapR68(itemReq, []string{idxName}, docItem)
		docsOut = append(docsOut, docItem)
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"docs": docsOut})
}

func (s *Server) handleDeleteDoc(w http.ResponseWriter, r *http.Request) {
	syncRefresh, immediateForced, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	rawReqIndex := r.PathValue("index")
	if isTruthyBoolQueryParam(r, "require_alias") {
		if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), rawReqIndex); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}
	if s.isDataStream(rawReqIndex) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
		return
	}
	indexName, aliasFilter, writeErr := s.resolveWriteIndexWithFilter(rawReqIndex)
	if writeErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
		return
	}
	if !s.ensureConcreteIndexExists(w, r, rawReqIndex, indexName) {
		return
	}
	if !s.checkItemRBACR68(r, indexName, []string{"delete", "write", "manage"}) {
		writeESError(w, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/write/delete] is unauthorized on index [%s]", indexName))
		return
	}
	if !s.isES8Mode(r) {
		if _, tSt, tET, tER := s.validateTypedDocWriteR61CRUD(r, indexName, ""); tSt != 0 {
			writeESError(w, tSt, tET, tER)
			return
		}
	}
	if s.isIndexClosed(indexName) {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", indexName))
		return
	}
	if blocked, reason := s.isIndexWriteBlocked(indexName); blocked {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	ifSeqNo, ifPrimaryTerm, reqVer, verType, occParseErr := parseOCCParamsFromRequest(r)
	if occParseErr != "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", occParseErr)
		return
	}
	docID := r.PathValue("id")
	if st, et, er := validateDocIDByteLimitR61CRUD(docID); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	effRouting := s.resolveEffectiveWriteRouting(rawReqIndex, indexName, reqRouting, "")
	roSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	if tsSt, tsET, tsER := validateTSDBReadDocParamsR63(roSchema, indexName, docID, reqRouting); tsSt != 0 {
		writeESError(w, tsSt, tsET, tsER)
		return
	}
	if s.isRoutingRequired(roSchema) && effRouting == "" {
		writeESError(w, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, indexName, docID))
		return
	}

	var existingHit *HitRow
	var found bool
	if s.indexExistsRound59(r.Context(), indexName) {
		_ = s.coalescer.FlushTableIfDocPending(r.Context(), roSchema.DorisTable, docID)
		var err error
		existingHit, found, err = s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), roSchema), roSchema.DorisDB, roSchema.DorisTable, docID)
		if err != nil {
			writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
			return
		}
	}
	delDLSFilter := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{indexName}, nil, []string{"delete", "write", "manage", "all", "read"})[indexName]
	docFound := found && existingHit != nil &&
		s.docMatchesRequestRouting(indexName, docID, effRouting) &&
		(aliasFilter == nil || s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.EffectiveSource(), aliasFilter)) &&
		(delDLSFilter == nil || s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.EffectiveSource(), delDLSFilter))
	var curVer int64
	var curSeqNo int64
	occFound := docFound
	if docFound {
		curVer = existingHit.Version
		curSeqNo = s.getDocSeqNo(indexName, docID, existingHit.Version)
	} else if strings.HasPrefix(verType, "external") {
		if extTomb, hasTomb := s.getDocExternalTombstone(indexName, docID); hasTomb {
			occFound = true
			curVer = extTomb
			curSeqNo = s.getDocSeqNo(indexName, docID, extTomb)
		} else if existingHit != nil && existingHit.Version > 0 && existingHit.Version < 1_000_000_000_000 &&
			(delDLSFilter == nil || s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.EffectiveSource(), delDLSFilter)) {
			occFound = true
			curVer = existingHit.Version
			curSeqNo = s.getDocSeqNo(indexName, docID, existingHit.Version)
		}
	}
	assignedVer, hasAssignedVer, occStatus, occType, occReason := validateOCCWithSeqNo(docID, occFound, curVer, curSeqNo, ifSeqNo, ifPrimaryTerm, reqVer, verType)
	if occType != "" {
		writeESError(w, occStatus, occType, occReason)
		return
	}
	_, numReplicas, _ := s.getIndexShardAndReplicaCounts(indexName)
	if !docFound {
		seqNo := s.allocIndexSeqNo(r.Context(), indexName)
		notFoundVer := int64(1)
		if hasAssignedVer {
			notFoundVer = assignedVer
			s.recordDocDeleteMetaRound60(indexName, docID, assignedVer, seqNo, true)
		}
		notFoundResp := map[string]any{
			"_index":         indexName,
			"_id":            docID,
			"_version":       notFoundVer,
			"result":         "not_found",
			"forced_refresh": false,
			"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
			"_seq_no":        seqNo,
			"_primary_term":  1,
		}
		s.applyDocTypeFieldRound60(notFoundResp, r, "")
		if effRouting != "" {
			notFoundResp["_routing"] = effRouting
		}
		writeJSON(w, http.StatusNotFound, notFoundResp)
		return
	}

	idxSchema := s.ensureIndexSchema(r.Context(), indexName)
	nextVer := existingHit.Version + 1
	if existingHit.Version < 0 {
		nextVer = 1
	}
	if hasAssignedVer {
		nextVer = assignedVer
	}
	docShard := s.shardForDocRoutingRound60(indexName, docID, s.getDocRouting(indexName, docID))
	s.recordPreMutationUnrefreshedState(indexName, docShard, docID, true, existingHit, syncRefresh)

	usedPhysical, pErr := s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID})
	if pErr != nil {
		writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", pErr.Error())
		return
	}
	if !usedPhysical {
		tombstone, err := schema.ShredDocument(idxSchema, docID, nextVer, true, nil)
		if err != nil {
			writeESError(w, http.StatusInternalServerError, "internal_exception", err.Error())
			return
		}
		if err := s.streamLoad(r.Context(), idxSchema.DorisTable, append(tombstone, '\n'), syncRefresh); err != nil {
			writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
			return
		}
	}
	seqNo := s.allocIndexSeqNo(r.Context(), indexName)
	s.setDocRouting(indexName, docID, "")
	s.recordDocDeleteMetaRound60(indexName, docID, nextVer, seqNo, strings.HasPrefix(verType, "external"))
	if existingHit != nil {
		s.recordUnmergedOverwrittenSourceR66(indexName, existingHit.EffectiveSource())
	}
	s.recordTSDBTombstoneVersionR63(indexName, docID, nextVer)
	s.queryCache.InvalidateIndices(indexName)
	s.invalidateBM25ForIndexR67(indexName)
	if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
		st.deleteTotal.Add(1)
		if immediateForced {
			st.refreshTotal.Add(1)
		}
	}
	if !s.isES8Mode(r) {
		delDocType, _, _, _ := s.validateTypedDocWriteR61CRUD(r, indexName, "")
		recordIndexDocTypeStatsRound61(s, indexName, delDocType, true)
	}
	delResp := map[string]any{
		"_index":         indexName,
		"_id":            docID,
		"_version":       nextVer,
		"result":         "deleted",
		"forced_refresh": immediateForced,
		"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
		"_seq_no":        seqNo,
		"_primary_term":  1,
	}
	s.applyDocTypeFieldRound60(delResp, r, "")
	if effRouting != "" {
		delResp["_routing"] = effRouting
	}
	writeJSON(w, http.StatusOK, delResp)
}

func updateScriptErrorType(err error) string {
	if err != nil {
		msg := err.Error()
		if strings.HasPrefix(msg, "illegal_argument_exception:") || (strings.Contains(msg, "Operation [") && strings.Contains(msg, "is not supported")) {
			return "illegal_argument_exception"
		}
		if strings.HasPrefix(msg, "routing_missing_exception:") {
			return "routing_missing_exception"
		}
	}
	return "script_exception"
}

func (s *Server) handleUpdateDoc(w http.ResponseWriter, r *http.Request) {
	if pSt, pET, pER := ValidateExplicitPipelineParamRound62(r); pSt != 0 {
		writeESError(w, pSt, pET, pER)
		return
	}
	syncRefresh, immediateForced, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	rawReqIndex := r.PathValue("index")
	if isTruthyBoolQueryParam(r, "require_alias") {
		if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), rawReqIndex); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}
	if s.isDataStream(rawReqIndex) {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
		return
	}
	indexName, aliasFilter, writeErr := s.resolveWriteIndexWithFilter(rawReqIndex)
	if writeErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
		return
	}
	if s.isIndexClosed(indexName) {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", indexName))
		return
	}
	if blocked, reason := s.isIndexWriteBlocked(indexName); blocked {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	ifSeqNo, ifPrimaryTerm, reqVer, verType, occParseErr := parseOCCParamsFromRequest(r)
	if occParseErr != "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", occParseErr)
		return
	}
	if strings.HasPrefix(verType, "external") {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
			fmt.Sprintf("Validation Failed: 1: version types [external, external_gt, external_gte] are not supported by update, got [%s];", verType))
		return
	}
	docID := r.PathValue("id")
	if st, et, er := validateDocIDByteLimitR61CRUD(docID); st != 0 {
		writeESError(w, st, et, er)
		return
	}
	reqRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	if st, et, er := validateUpdateBodyFieldsR61CRUD(bodyBytes); st != 0 {
		writeESError(w, st, et, er)
		return
	}

	var updReq painless.UpdateRequest
	updFieldSpecs, validUpd := validateAndParseUpdateDocRound59(w, r, bodyBytes, &updReq)
	if !validUpd {
		return
	}
	if missingID := s.findMissingStoredScriptInRawBody(bodyBytes); missingID != "" {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
		return
	}
	s.resolvePainlessScriptSpecFromRaw(&updReq.Script, bodyBytes)
	if updReq.Doc == nil && (updReq.Script == nil || strings.TrimSpace(updReq.Script.Source) == "") {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: script or doc is missing;")
		return
	}
	if updReq.Script != nil && (updReq.Script.Lang == "" || strings.EqualFold(strings.TrimSpace(updReq.Script.Lang), "painless")) && strings.TrimSpace(updReq.Script.Source) != "" {
		if err := painless.CompileValidate(updReq.Script.Source); err != nil {
			writePainlessScriptErrorRound60(w, http.StatusBadRequest, err)
			return
		}
	}
	var updBodyMeta struct {
		Source         *esast.SourceFilter `json:"_source,omitempty"`
		SourceIncludes any                 `json:"_source_includes,omitempty"`
		SourceExcludes any                 `json:"_source_excludes,omitempty"`
	}
	_ = json.Unmarshal(bodyBytes, &updBodyMeta)
	effUpdateSF := updBodyMeta.Source
	if effUpdateSF == nil {
		effUpdateSF = extractURLSourceFilter(r)
	}
	effUpdateSF = mergeMGetSourceFilter(effUpdateSF, updBodyMeta.SourceIncludes, updBodyMeta.SourceExcludes)

	hasUpsert := (updReq.DocAsUpsert && updReq.Doc != nil) || updReq.Upsert != nil || updReq.ScriptedUpsert
	if hasUpsert {
		if st, et, er := s.prepareAutoCreateTargetR62Search(r.Context(), r, rawReqIndex, false); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	} else if !s.indexExistsRound59(r.Context(), indexName) {
		writeESError(w, http.StatusNotFound, "index_not_found_exception",
			fmt.Sprintf("no such index [%s]", rawReqIndex))
		return
	}

	roSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	if roSchema != nil && roSchema.IndexMode == "time_series" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("update is not supported because the destination index [%s] is in time series mode", indexName))
		return
	}
	if updReq.Script != nil && indexHasSemanticTextFieldsR69(roSchema) {
		st, et, er := checkUpdateScriptRejectSemanticTextR69(roSchema, false)
		writeESError(w, st, et, er)
		return
	}
	initEffRouting := s.resolveEffectiveWriteRouting(rawReqIndex, indexName, reqRouting, "")
	if s.isRoutingRequired(roSchema) && initEffRouting == "" && (updReq.Script == nil || !strings.Contains(updReq.Script.Source, "_routing")) {
		writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[_doc]/[%s]", indexName, docID))
		return
	}
	var existingHit *HitRow
	var found bool
	if s.indexExistsRound59(r.Context(), indexName) {
		_ = s.coalescer.FlushTableIfDocPending(r.Context(), roSchema.DorisTable, docID)
		var err error
		existingHit, found, err = s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), roSchema), roSchema.DorisDB, roSchema.DorisTable, docID)
		if err != nil {
			writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
			return
		}
	}
	if found && !s.docMatchesRequestRouting(indexName, docID, initEffRouting) {
		found = false
	}
	if found && aliasFilter != nil && (existingHit == nil || !s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.Source, aliasFilter)) {
		if hasUpsert {
			writeESError(w, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", docID))
			return
		}
		writeESError(w, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", docID))
		return
	}
	if updDLSFilter := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{indexName}, nil, []string{"write", "index", "manage", "all", "read"})[indexName]; found && updDLSFilter != nil && (existingHit == nil || !s.docMatchesAliasFilter(r.Context(), indexName, docID, existingHit.Source, updDLSFilter)) {
		if hasUpsert {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/update] is unauthorized for document [%s]", docID))
			return
		}
		writeESError(w, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", docID))
		return
	}
	if !found && !hasUpsert {
		writeESError(w, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", docID))
		return
	}
	if isIndexSourceDisabledRound59(roSchema) {
		writeESError(w, http.StatusBadRequest, "document_source_missing_exception", fmt.Sprintf("_source is disabled for [%s]", indexName))
		return
	}
	var curVer int64
	var curSeqNo int64
	if found && existingHit != nil {
		curVer = existingHit.Version
		curSeqNo = s.getDocSeqNo(indexName, docID, existingHit.Version)
	}
	assignedVer, hasAssignedVer, occStatus, occType, occReason := validateOCCWithSeqNo(docID, found, curVer, curSeqNo, ifSeqNo, ifPrimaryTerm, reqVer, verType)
	if occType != "" {
		writeESError(w, occStatus, occType, occReason)
		return
	}

	var baseSource json.RawMessage
	if found {
		baseSource = existingHit.Source
	}
	updReq.MetaID = docID
	updReq.MetaIndex = indexName
	updReq.MetaRouting = initEffRouting
	if updReq.MetaRouting == "" && found && !s.isRoutingRequired(roSchema) {
		updReq.MetaRouting = s.getDocRouting(indexName, docID)
	}
	if found && existingHit != nil {
		updReq.MetaVersion = existingHit.Version
	} else {
		updReq.MetaVersion = 1
	}
	if updReq.Script != nil && len(s.effectiveFLSRulesForTargetsR73(r, []string{indexName}, rawReqIndex)) > 0 {
		writeESError(w, http.StatusForbidden, "security_exception", "scripted updates are unauthorized when field-level security is active on ["+indexName+"]")
		return
	}
	if found && updReq.Script != nil {
		updReq.DisallowUpdateCreateOp = true
	}
	var rawSemUpdDocR69 map[string]any
	if updReq.Doc != nil && indexHasSemanticTextFieldsR69(roSchema) {
		rawSemUpdDocR69 = updReq.Doc
		updReq.Doc = expandDottedKeysInMapR69(updReq.Doc)
	}
	mutatedSource, opResult, err := applyUpdateDocWithFieldsAPIR61CRUD(baseSource, &updReq, found, s.isRoutingRequired(roSchema), false, s.isES8Mode(r))
	if err != nil {
		if errors.Is(err, painless.ErrSelfReferencingIterable) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", strings.TrimPrefix(err.Error(), "illegal_argument_exception: "))
			return
		}
		errMsg := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(err.Error(), "script_exception: "), "illegal_argument_exception: "), "routing_missing_exception: ")
		writeESError(w, http.StatusBadRequest, updateScriptErrorType(err), errMsg)
		return
	}
	if !found && opResult == "deleted" {
		opResult = "noop"
		mutatedSource = nil
	}
	if opResult != "deleted" && len(mutatedSource) > 0 && indexHasSemanticTextFieldsR69(roSchema) {
		updDocMap := rawSemUpdDocR69
		if updDocMap == nil && !found && len(updReq.Upsert) > 0 {
			updDocMap = updReq.Upsert
		}
		var nextSemSc *schema.IndexSchema
		var semRecomp bool
		var semSt int
		var semET, semER string
		mutatedSource, nextSemSc, semRecomp, semSt, semET, semER = s.processSemanticTextForUpdateR69(r.Context(), r, indexName, roSchema, updDocMap, mutatedSource)
		if semSt != 0 {
			writeESError(w, semSt, semET, semER)
			return
		}
		if nextSemSc != nil {
			roSchema = nextSemSc
		}
		if semRecomp && opResult == "noop" {
			if found {
				opResult = "updated"
			} else {
				opResult = "created"
			}
		}
	}

	var nextVersion int64
	if opResult != "deleted" && opResult != "noop" && len(mutatedSource) > 0 {
		if postUpdDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{indexName}, nil, []string{"write", "index", "create_doc", "manage", "all", "read"})[indexName]; postUpdDLS != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, mutatedSource, postUpdDLS) {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/update] is unauthorized for document [%s]", docID))
			return
		}
	}
	var opSeqNo int64
	var pipeRouting string
	scriptRouting := strings.TrimSpace(updReq.MetaRouting)
	effRouting := s.resolveEffectiveWriteRouting(rawReqIndex, indexName, scriptRouting, "")
	var prePiped bool
	var prePipedDoc json.RawMessage
	var preNextIndex, preNextDocID string
	var preDropped bool
	if opResult == "noop" && len(mutatedSource) > 0 {
		pipeInputIdx := rawReqIndex
		if pipeInputIdx == "" {
			pipeInputIdx = indexName
		}
		reqPipe := r.URL.Query().Get("pipeline")
		if s.resolveEffectivePipeline(pipeInputIdx, reqPipe, "") != "" || s.resolveFinalPipeline(pipeInputIdx) != "" {
			var pipeErr error
			prePipedDoc, preNextIndex, preNextDocID, pipeRouting, preDropped, _, _, pipeErr = s.applyEffectiveAndFinalPipelinesWithPrincipalR70(pipeInputIdx, "", docID, reqPipe, "", scriptRouting, mutatedSource, securityPrincipalFromRequestR67(r))
			if pipeErr != nil {
				writeESError(w, http.StatusBadRequest, ingestErrorType(pipeErr), pipeErr.Error())
				return
			}
			prePiped = true
			if preDropped ||
				(preNextIndex != "" && preNextIndex != pipeInputIdx && preNextIndex != indexName) ||
				(preNextDocID != "" && preNextDocID != docID) ||
				(pipeRouting != scriptRouting) ||
				!jsonStructurallyEqual(mutatedSource, prePipedDoc) {
				if found {
					opResult = "updated"
				} else {
					opResult = "created"
				}
			}
		}
	}
	if opResult != "noop" {
		isDelete := opResult == "deleted"
		origIndex := indexName
		origDocID := docID
		effRawIndex := rawReqIndex
		hadPipeRouting := false
		var destExisting *HitRow
		var destWasExisting bool
		if !isDelete && len(mutatedSource) > 0 {
			hadPipeRouting = true
			pipeInputIdx := rawReqIndex
			if pipeInputIdx == "" {
				pipeInputIdx = indexName
			}
			var pipedDoc json.RawMessage
			var nextIndex, nextDocID string
			var dropped bool
			if prePiped {
				pipedDoc, nextIndex, nextDocID, dropped = prePipedDoc, preNextIndex, preNextDocID, preDropped
			} else {
				var pipeErr error
				pipedDoc, nextIndex, nextDocID, pipeRouting, dropped, _, _, pipeErr = s.applyEffectiveAndFinalPipelinesWithPrincipalR70(pipeInputIdx, "", docID, r.URL.Query().Get("pipeline"), "", scriptRouting, mutatedSource, securityPrincipalFromRequestR67(r))
				if pipeErr != nil {
					writeESError(w, http.StatusBadRequest, ingestErrorType(pipeErr), pipeErr.Error())
					return
				}
			}
			if dropped {
				dropVer := int64(1)
				dropSeq := int64(0)
				if found && existingHit != nil && existingHit.Version > 0 {
					dropVer = existingHit.Version
					dropSeq = s.getDocSeqNo(indexName, docID, existingHit.Version)
				}
				_, numReplicas, _ := s.getIndexShardAndReplicaCounts(indexName)
				dropResp := map[string]any{
					"_index":         indexName,
					"_id":            docID,
					"_version":       dropVer,
					"result":         "noop",
					"forced_refresh": false,
					"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
					"_seq_no":        dropSeq,
					"_primary_term":  1,
				}
				s.applyDocTypeFieldRound60(dropResp, r, "")
				var dropSrc json.RawMessage
				if found && existingHit != nil {
					dropSrc = existingHit.Source
				}
				if getObj := s.buildUpdateGetResultRound59(withHTTPRequestCtxR69(r.Context(), r), indexName, docID, effRouting, dropVer, dropSrc, found && len(dropSrc) > 0, effUpdateSF, updFieldSpecs); getObj != nil {
					dropResp["get"] = getObj
				}
				writeJSON(w, http.StatusOK, dropResp)
				return
			}
			if nextDocID != "" {
				docID = nextDocID
			}
			if nextIndex != "" && nextIndex != pipeInputIdx {
				resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(nextIndex)
				if rErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
					return
				}
				if resolvedIdx != origIndex && !s.checkItemRBACR68(r, resolvedIdx, []string{"write", "index", "create_doc", "manage"}) {
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/write/update] is unauthorized for index [%s]", resolvedIdx))
					return
				}
				indexName = resolvedIdx
				aliasFilter = resolvedFilter
				effRawIndex = nextIndex
			}
			if docID != origDocID || indexName != origIndex {
				destSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
				_ = s.coalescer.FlushTableIfDocPending(r.Context(), destSchema.DorisTable, docID)
				if destHit, destFound, dErr := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), destSchema), destSchema.DorisDB, destSchema.DorisTable, docID); dErr == nil && destHit != nil {
					if destFound && aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, destHit.Source, aliasFilter) {
						writeESError(w, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", docID))
						return
					}
					destExisting = destHit
					destWasExisting = destFound
				}
			}
			mutatedSource = pipedDoc
		}
		if hadPipeRouting {
			effRouting = s.resolveEffectiveWriteRouting(effRawIndex, indexName, "", pipeRouting)
		} else {
			effRouting = s.resolveEffectiveWriteRouting(effRawIndex, indexName, scriptRouting, "")
		}
		if !isDelete && aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), indexName, docID, mutatedSource, aliasFilter) {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("updated document [%s] does not match alias filter for [%s]", docID, r.PathValue("index")))
			return
		}
		var sampleDocs []json.RawMessage
		if !isDelete && len(mutatedSource) > 0 {
			sampleDocs = []json.RawMessage{mutatedSource}
		}
		idxSchema, mErr := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), r, indexName, sampleDocs)
		if mErr != nil {
			writeESError(w, http.StatusBadRequest, mappingOrShredErrorTypeRound59(mErr), mErr.Error())
			return
		}
		if s.isRoutingRequired(idxSchema) && effRouting == "" {
			writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[_doc]/[%s]", indexName, docID))
			return
		}
		if effRouting == "" && found && updReq.Script == nil && !hadPipeRouting {
			effRouting = s.getDocRouting(origIndex, origDocID)
		}

		rerouted := docID != origDocID || indexName != origIndex
		if hasAssignedVer {
			nextVersion = assignedVer
		} else if rerouted {
			if destWasExisting && destExisting != nil {
				nextVersion = destExisting.Version + 1
			} else {
				if s.wasDocDeletedRound60(indexName, docID) {
					_, _ = s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID})
				}
				nextVersion = 1
			}
		} else if found && existingHit != nil {
			if existingHit.Version < 0 {
				nextVersion = 1
			} else {
				nextVersion = existingHit.Version + 1
			}
		} else if existingHit != nil || s.wasDocDeletedRound60(indexName, docID) {
			if usedPhys, _ := s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID}); usedPhys || existingHit == nil {
				nextVersion = 1
			} else if existingHit.Version > 0 {
				nextVersion = existingHit.Version + 1
			} else {
				nextVersion = 1
			}
		} else {
			nextVersion = 1
		}

		docShard := s.shardForDocRoutingRound60(indexName, docID, effRouting)
		if rerouted {
			s.recordPreMutationUnrefreshedState(indexName, docShard, docID, destWasExisting, destExisting, syncRefresh)
		} else {
			s.recordPreMutationUnrefreshedState(indexName, docShard, docID, found, existingHit, syncRefresh)
		}

		if isDelete {
			usedPhys, pErr := s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID})
			if pErr != nil {
				writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", pErr.Error())
				return
			}
			if !usedPhys {
				shredded, err := schema.ShredDocument(idxSchema, docID, nextVersion, true, nil)
				if err != nil {
					writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
					return
				}
				if err := s.streamLoad(r.Context(), idxSchema.DorisTable, append(shredded, '\n'), syncRefresh); err != nil {
					s.queryCache.InvalidateIndices(origIndex, indexName)
					writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
					return
				}
			}
			opSeqNo = s.allocIndexSeqNo(r.Context(), indexName)
			s.setDocRouting(indexName, docID, "")
			s.recordDocDeleteMetaRound60(indexName, docID, nextVersion, opSeqNo, false)
			if existingHit != nil {
				s.recordUnmergedOverwrittenSourceR66(origIndex, existingHit.EffectiveSource())
			}
			if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
				st.deleteTotal.Add(1)
				if immediateForced {
					st.refreshTotal.Add(1)
				}
			}
		} else {
			pendPhysDel := needsPhysicalDeleteBeforeOverwriteR70(idxSchema) && ((rerouted && destWasExisting) || (!rerouted && found))
			shredded, updatedSchema, err := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(r.Context(), indexName, idxSchema, docID, nextVersion, false, mutatedSource, effRouting)
			idxSchema = updatedSchema
			if err != nil {
				writeESError(w, http.StatusBadRequest, vectorOrShredErrorTypeR62Search(err), trimSchemaErrorPrefixR62Search(err))
				return
			}
			var (
				postPruneDup   bool
				postPruneTS    time.Time
				postPruneTSStr string
			)
			if pendPhysDel {
				if s.canUseWriteBeforePruneR81(idxSchema) {
					postPruneTS, postPruneTSStr = s.nextBackfillCutoffForIDsR84(r.Context(), idxSchema, []string{docID})
					shredded = stampIndexedAtOnShreddedRowR79(shredded, postPruneTSStr)
					postPruneDup = true
				} else if _, pErr := s.physicalDeleteDocs(r.Context(), idxSchema, []string{docID}); pErr != nil {
					s.queryCache.InvalidateIndices(origIndex, indexName)
					writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
					return
				}
			}
			if err := s.streamLoadWithDocIDs(r.Context(), idxSchema.DorisTable, append(shredded, '\n'), []string{docID}, syncRefresh || postPruneDup); err != nil {
				s.queryCache.InvalidateIndices(origIndex, indexName)
				writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
				return
			}
			if postPruneDup {
				if pErr := s.pruneBackfilledRowsBeforeR79(r.Context(), idxSchema, []string{docID}, postPruneTS); pErr != nil {
					s.queryCache.InvalidateIndices(origIndex, indexName)
					writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
					return
				}
			}
			if found && rerouted {
				origSchema := s.ensureIndexSchema(r.Context(), origIndex)
				origShard := s.shardForDocRoutingRound60(origIndex, origDocID, s.getDocRouting(origIndex, origDocID))
				s.recordPreMutationUnrefreshedState(origIndex, origShard, origDocID, true, existingHit, syncRefresh)
				origTombVer := existingHit.Version + 1
				origSeq := s.allocIndexSeqNo(r.Context(), origIndex)
				usedOrigPhys, origPErr := s.physicalDeleteDocs(r.Context(), origSchema, []string{origDocID})
				if origPErr != nil {
					s.queryCache.InvalidateIndices(origIndex, indexName)
					writeESError(w, http.StatusInternalServerError, "doris_delete_exception", origPErr.Error())
					return
				}
				if !usedOrigPhys {
					if tombShredded, tErr := schema.ShredDocument(origSchema, origDocID, origTombVer, true, nil); tErr == nil {
						if err := s.streamLoad(r.Context(), origSchema.DorisTable, append(tombShredded, '\n'), syncRefresh); err != nil {
							s.queryCache.InvalidateIndices(origIndex, indexName)
							writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
							return
						}
					}
				}
				s.setDocRouting(origIndex, origDocID, "")
				s.recordDocDeleteMetaRound60(origIndex, origDocID, origTombVer, origSeq, false)
			}
			opSeqNo = s.allocIndexSeqNo(r.Context(), indexName)
			s.setDocRouting(indexName, docID, effRouting)
			s.recordDocWriteMetaRound60(indexName, docID, nextVersion, opSeqNo)
			if rerouted {
				if found && existingHit != nil {
					s.recordUnmergedOverwrittenSourceR66(origIndex, existingHit.EffectiveSource())
				}
				if destWasExisting && destExisting != nil {
					s.recordUnmergedOverwrittenSourceR66(indexName, destExisting.EffectiveSource())
				}
			} else if found && existingHit != nil {
				s.recordUnmergedOverwrittenSourceR66(indexName, existingHit.EffectiveSource())
			}
			if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
				st.indexTotal.Add(1)
				if immediateForced {
					st.refreshTotal.Add(1)
				}
			}
		}
		s.queryCache.InvalidateIndices(origIndex, indexName)
	} else {
		if s.isRoutingRequired(roSchema) && effRouting == "" {
			writeESError(w, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, indexName, docID))
			return
		}
		if effRouting == "" && found {
			effRouting = s.getDocRouting(indexName, docID)
		}
		if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
			st.noopUpdateTotal.Add(1)
		}
	}

	status := http.StatusOK
	if opResult == "created" {
		status = http.StatusCreated
	}
	reportedVer := nextVersion
	reportedSeq := opSeqNo
	if opResult == "noop" {
		if found && existingHit != nil && existingHit.Version > 0 {
			reportedVer = existingHit.Version
			reportedSeq = s.getDocSeqNo(indexName, docID, existingHit.Version)
		} else {
			reportedVer = 1
			reportedSeq = 0
		}
	}
	_, numReplicas, _ := s.getIndexShardAndReplicaCounts(indexName)
	respPayload := map[string]any{
		"_index":         indexName,
		"_id":            docID,
		"_version":       reportedVer,
		"result":         opResult,
		"forced_refresh": immediateForced && opResult != "noop",
		"_shards":        map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0},
		"_seq_no":        reportedSeq,
		"_primary_term":  1,
	}
	s.applyDocTypeFieldRound60(respPayload, r, "")
	if effRouting != "" {
		respPayload["_routing"] = effRouting
	}
	if opResult != "deleted" {
		hasDoc := (found || opResult == "created" || opResult == "updated") && len(mutatedSource) > 0
		if hasDoc || (!found && opResult == "noop") {
			if getObj := s.buildUpdateGetResultRound59(withHTTPRequestCtxR69(r.Context(), r), indexName, docID, effRouting, reportedVer, mutatedSource, hasDoc, effUpdateSF, updFieldSpecs); getObj != nil {
				s.applyDocTypeFieldRound60(getObj, r, "")
				if found || opResult == "created" || opResult == "updated" {
					getObj["_seq_no"] = reportedSeq
				}
				respPayload["get"] = getObj
			}
		}
	}
	writeJSON(w, status, respPayload)
}

type sliceSpec struct {
	Field string `json:"field,omitempty"`
	ID    *int   `json:"id,omitempty"`
	Max   *int   `json:"max,omitempty"`
}

func parseAndValidateSliceParams(r *http.Request, bodySlices any, bodySlice *sliceSpec) (int, int, bool, int, string, string) {
	if slicesQuery := strings.TrimSpace(r.URL.Query().Get("slices")); slicesQuery != "" {
		if !strings.EqualFold(slicesQuery, "auto") {
			n, err := strconv.Atoi(slicesQuery)
			if err != nil || n <= 0 {
				return 0, 0, false, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("[slices] must be a positive integer or the string \"auto\" but was [%s]", slicesQuery)
			}
		}
	} else if bodySlices != nil {
		switch v := bodySlices.(type) {
		case string:
			s := strings.TrimSpace(v)
			if !strings.EqualFold(s, "auto") {
				n, err := strconv.Atoi(s)
				if err != nil || n <= 0 {
					return 0, 0, false, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("[slices] must be a positive integer or the string \"auto\" but was [%s]", s)
				}
			}
		default:
			fv, ok := toFloat64(v)
			if !ok || fv <= 0 || fv != math.Trunc(fv) {
				return 0, 0, false, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("[slices] must be a positive integer or the string \"auto\" but was [%v]", v)
			}
		}
	}
	if bodySlice != nil {
		if bodySlice.ID == nil || bodySlice.Max == nil {
			return 0, 0, false, http.StatusBadRequest, "action_request_validation_exception",
				"Validation Failed: 1: slice id and max are required;"
		}
		id := *bodySlice.ID
		maxVal := *bodySlice.Max
		if id < 0 || maxVal <= 1 || id >= maxVal {
			return 0, 0, false, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("invalid slice: id [%d] must be >= 0 and < max [%d] (with max > 1)", id, maxVal)
		}
		return id, maxVal, true, 0, "", ""
	}
	return 0, 0, false, 0, "", ""
}

func docMatchesSlice(docID string, sliceField string, docSource json.RawMessage, sliceID, sliceMax int) bool {
	return docMatchesScrollSliceR62Search(nil, "", docID, "", sliceField, docSource, sliceID, sliceMax)
}

func (s *Server) handleUpdateByQuery(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	start := time.Now()
	origBodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	syncRefresh, _, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	reqsPerSec, slicesCount, isAutoSlices, waitForCompletion, pfSt, pfET, pfER := s.validateByQueryPreflightWithWarningsRound61(w, r, origBodyBytes, false)
	if pfSt != 0 {
		writeESError(w, pfSt, pfET, pfER)
		return
	}

	var body struct {
		MaxDocs           *int                 `json:"max_docs,omitempty"`
		Size              *int                 `json:"size,omitempty"`
		Conflicts         string               `json:"conflicts,omitempty"`
		RequestsPerSecond any                  `json:"requests_per_second,omitempty"`
		Slices            any                  `json:"slices,omitempty"`
		Slice             *sliceSpec           `json:"slice,omitempty"`
		Pipeline          string               `json:"pipeline,omitempty"`
		Query             *esast.Query         `json:"query,omitempty"`
		Script            *painless.ScriptSpec `json:"script,omitempty"`
	}
	bodyBytes := s.rewriteSearchBodyQueryRules(origBodyBytes)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
			return
		}
	}
	sliceID, sliceMax, hasSlice, sliceErrStatus, sliceErrType, sliceErrReason := parseAndValidateSliceParams(r, body.Slices, body.Slice)
	if sliceErrStatus != 0 {
		writeESError(w, sliceErrStatus, sliceErrType, sliceErrReason)
		return
	}
	var sliceField string
	if body.Slice != nil {
		sliceField = body.Slice.Field
	}
	if body.Query == nil && r.URL.Query().Get("q") != "" {
		tmpReq := esast.SearchRequest{}
		if err := applyAndValidateURISearchParamsRound58(r, &tmpReq); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body.Query = tmpReq.Query
	}
	effConflicts := strings.TrimSpace(r.URL.Query().Get("conflicts"))
	if effConflicts == "" {
		effConflicts = strings.TrimSpace(body.Conflicts)
	}
	if effConflicts != "" && !strings.EqualFold(effConflicts, "abort") && !strings.EqualFold(effConflicts, "proceed") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Invalid conflicts value [%s], must be [abort] or [proceed]", effConflicts))
		return
	}

	rawIndex := r.PathValue("index")
	lookupIndex := rawIndex
	if lookupIndex == "" {
		lookupIndex = "*"
	}
	ew := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("expand_wildcards")))
	if (ew == "none" || ew == "closed") && (strings.ContainsAny(lookupIndex, "*?") || lookupIndex == "_all") {
		allowNoIndices := !r.URL.Query().Has("allow_no_indices") || isTruthyBoolQueryParam(r, "allow_no_indices")
		if !allowNoIndices {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
			return
		}
	}
	if closedIdx := s.findClosedTargetIndex(r, lookupIndex); closedIdx != "" {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
		return
	}
	var targets []string
	var aliasFilters map[string]*esast.Query
	if s.hasAuthoritativeIndexCatalog() {
		var resolvedOK bool
		targets, aliasFilters, resolvedOK = s.resolveValidatedReadTargets(w, r, lookupIndex)
		if !resolvedOK {
			return
		}
	} else {
		targets, aliasFilters = s.resolveTargetIndicesWithFilters(lookupIndex)
		if len(targets) == 0 && strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("allow_no_indices")), "false") {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
			return
		}
		if len(targets) == 0 && !hasExclusionOrWildcard(lookupIndex) {
			targets = []string{s.resolveIndexName(lookupIndex)}
		}
	}
	var okAuthUBQ bool
	targets, okAuthUBQ = s.filterAuthorizedTargetsForRequestR68(w, r, lookupIndex, targets, []string{"write", "index", "manage"})
	if !okAuthUBQ {
		return
	}
	aliasFilters = s.applyDynamicDLSFiltersWithPrivsR72(r, targets, aliasFilters, []string{"write", "index", "manage", "all", "read"})
	ubqFLSRules := s.effectiveFLSRulesForTargetsR73(r, targets, lookupIndex)
	if body.Script != nil && len(ubqFLSRules) > 0 {
		writeESError(w, http.StatusForbidden, "security_exception", "scripted _update_by_query is unauthorized when field-level security is active")
		return
	}
	for _, idx := range targets {
		if s.isIndexClosed(idx) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", idx))
			return
		}
	}
	if _, reason := s.findReadBlockedTargetIndex(r, lookupIndex); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	if _, reason := s.findWriteBlockedTargetIndex(targets); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, targets)
	if isAutoSlices {
		slicesCount = s.resolveAutoSlicesForIndicesRound61(targets)
	}
	if st, errBody := s.checkByQueryWaitForActiveShardsRound61(r, targets, start, reqsPerSec, slicesCount); st != 0 {
		writeJSONWithRequest(w, r, st, errBody)
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if missingID := s.findMissingStoredScriptInRawBody(bodyBytes); missingID != "" {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
			return
		}
		if body.Query != nil {
			if missingID := s.validateStoredScriptsInQuery(body.Query); missingID != "" {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
				return
			}
		}
		s.resolvePainlessScriptSpecFromRaw(&body.Script, bodyBytes)
		if body.Script != nil && (body.Script.Lang == "" || strings.EqualFold(strings.TrimSpace(body.Script.Lang), "painless")) && strings.TrimSpace(body.Script.Source) != "" {
			if err := painless.CompileValidate(body.Script.Source); err != nil {
				writePainlessScriptErrorRound60(w, http.StatusBadRequest, err)
				return
			}
		}
		if body.Query != nil {
			if err := validateQueryScriptsCompileRound60(body.Query); err != nil {
				writeESError(w, http.StatusBadRequest, "search_phase_execution_exception", err.Error())
				return
			}
		}
	}

	descIdx := rawIndex
	if descIdx == "" {
		descIdx = "_all"
	}
	if !waitForCompletion {
		s.launchAsyncTaskRound60(w, r, origBodyBytes, "indices:data/write/update/byquery", fmt.Sprintf("update-by-query [%s]", descIdx), reqsPerSec, s.handleUpdateByQuery)
		return
	}

	maxDocs := 0
	if body.MaxDocs != nil && *body.MaxDocs > 0 {
		maxDocs = *body.MaxDocs
	} else if body.Size != nil && *body.Size > 0 {
		maxDocs = *body.Size
	}
	if qMax := r.URL.Query().Get("max_docs"); qMax != "" {
		if parsed, err := strconv.Atoi(qMax); err == nil && parsed > 0 {
			maxDocs = parsed
		}
	} else if qSize := r.URL.Query().Get("size"); qSize != "" {
		if parsed, err := strconv.Atoi(qSize); err == nil && parsed > 0 {
			maxDocs = parsed
		}
	}
	if maxDocs > 0 && slicesCount > 1 && maxDocs < slicesCount {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[max_docs] should be >= [slices]")
		return
	}

	r, _, finishSyncTask := s.withSyncByQueryTaskRound61(r, "indices:data/write/update/byquery", fmt.Sprintf("update-by-query [%s]", descIdx), reqsPerSec, slicesCount)
	snapVersions := s.snapshotIndexDocVersionsRound61(targets)
	liveSnapVersions := s.snapshotLiveIndexDocVersionsRound61(targets)

	totalMatched := 0
	totalUpdated := 0
	totalDeleted := 0
	totalNoops := 0
	versionConflicts := 0
	batches := 0
	conflictsProceed := strings.EqualFold(effConflicts, "proceed")
	_, hasPhysDel := s.backend.(DorisPhysicalDeleteBackend)
	touchedIndices := make(map[string]bool)

	if body.Query != nil {
		s.resolveStoredScriptsInQuery(body.Query)
		if hasTermsLookupInQuery(body.Query) {
			s.resolveTermsLookupsInQuery(withHTTPRequestCtxR69(r.Context(), r), body.Query)
		}
		if hasSpecialLookupInQuery(body.Query) {
			if rq, err := s.preResolveSpecialQueriesInQuery(withHTTPRequestCtxR69(r.Context(), r), targets, body.Query); err == nil {
				body.Query = rq
			}
		}
	}
	aliasFilters = s.resolveTermsLookupsInAliasFilters(withHTTPRequestCtxR69(r.Context(), r), aliasFilters)

	if hasSlice && sliceField != "" && sliceField != "_id" {
		for _, idxName := range targets {
			if flsRules := s.effectiveFLSRulesForTargetsR73(r, []string{idxName}, idxName); len(flsRules) > 0 {
				if rule, hasRule := flsRules[idxName]; hasRule && !flsRuleAllowsFieldR74(sliceField, rule) {
					finishSyncTask(nil)
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/write/update/byquery] slice field [%s] is denied by field level security", sliceField))
					return
				}
			}
		}
	}

	buildUBQResp := func(failures []any) map[string]any {
		tookMs := time.Since(start).Milliseconds()
		if tookMs <= 0 {
			tookMs = 1
		}
		if failures == nil {
			failures = []any{}
		}
		out := map[string]any{
			"took":                   tookMs,
			"timed_out":              false,
			"total":                  totalMatched,
			"updated":                totalUpdated,
			"deleted":                totalDeleted,
			"batches":                batches,
			"version_conflicts":      versionConflicts,
			"noops":                  totalNoops,
			"retries":                map[string]any{"bulk": 0, "search": 0},
			"throttled_millis":       0,
			"requests_per_second":    reqsPerSec,
			"throttled_until_millis": 0,
			"failures":               failures,
		}
		if slicesCount > 1 {
			out["slices"] = buildByQuerySlicesBreakdown(slicesCount, totalMatched, totalUpdated, 0, totalDeleted, versionConflicts, totalNoops, batches, reqsPerSec)
		}
		return out
	}

	scrollHitsInCurBatch := 0
	for _, indexName := range targets {
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
		_ = s.coalescer.FlushTable(r.Context(), idxSchema.DorisTable)
		tr := transpiler.NewTranspiler(idxSchema, s.effectiveTranspileOptsForIndexR62Search(r, indexName, idxSchema, nil))
		var searchAfter []any
		effQuery := combineQueryWithAliasFilter(body.Query, aliasFilters[indexName])
		if len(ubqFLSRules) > 0 && effQuery != nil {
			effQuery = redactSearchRequestForFLSR74(&esast.SearchRequest{Query: effQuery}, indexName, ubqFLSRules, []string{indexName}).Query
		}
		hasRuntimeQueryScript := queryHasRuntimeScript(effQuery)
		urlRouting := strings.TrimSpace(r.URL.Query().Get("routing"))
		effSearchRouting := s.resolveEffectiveReadRouting(rawIndex, indexName, urlRouting)
		idxBatches := 0

		batchLimit := 1000
		if qScrollSize := r.URL.Query().Get("scroll_size"); qScrollSize != "" {
			if parsed, err := strconv.Atoi(qScrollSize); err == nil && parsed > 0 {
				batchLimit = parsed
			}
		}

		for {
			fetchSize := batchLimit
			if !hasRuntimeQueryScript && !hasSlice && effSearchRouting == "" && maxDocs > 0 && totalMatched+fetchSize > maxDocs {
				fetchSize = maxDocs - totalMatched
			}
			if fetchSize <= 0 || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
			plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
				Query:          effQuery,
				Size:           &fetchSize,
				TrackTotalHits: false,
				Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
				SearchAfter:    searchAfter,
			})
			if err != nil {
				finishSyncTask(nil)
				s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, err)
				return
			}

			hits, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
			if err != nil {
				s.mu.RLock()
				_, indexKnown := s.indices[indexName]
				s.mu.RUnlock()
				if !indexKnown {
					break
				}
				finishSyncTask(nil)
				writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
				return
			}
			if len(hits) == 0 {
				if idxBatches == 0 && hasRuntimeQueryScript {
					if rtErr := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), indexName, idxSchema, tr, aliasFilters[indexName], effQuery); rtErr != nil {
						finishSyncTask(nil)
						s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, rtErr)
						return
					}
				}
				break
			}
			idxBatches++
			if batches == 0 || idxBatches > 1 || scrollHitsInCurBatch+len(hits) > batchLimit {
				batches++
				scrollHitsInCurBatch = len(hits)
			} else {
				scrollHitsInCurBatch += len(hits)
			}
			if err := applyTaskThrottleAndProgressRound60(r.Context(), len(hits), reqsPerSec); err != nil {
				finishSyncTask(nil)
				writeESError(w, http.StatusInternalServerError, "task_cancelled_exception", err.Error())
				return
			}

			type pendingUpdate struct {
				id                string
				oldID             string
				oldIndex          string
				targetIndex       string
				targetAliasFilter *esast.Query
				version           int64
				isDel             bool
				source            json.RawMessage
				routing           string
				origHit           HitRow
			}
			var pending []pendingUpdate
			sampleDocsByIdx := make(map[string][]json.RawMessage)
			candIDsByIdx := make(map[string][]string)
			for _, h := range hits {
				if maxDocs > 0 && totalMatched >= maxDocs {
					break
				}
				if hasSlice && !docMatchesSlice(h.ID, sliceField, h.Source, sliceID, sliceMax) {
					continue
				}
				if effSearchRouting != "" && !s.docMatchesRequestRouting(indexName, h.ID, effSearchRouting) {
					continue
				}
				if hasRuntimeQueryScript {
					var rawMap map[string]any
					dec := json.NewDecoder(bytes.NewReader(h.Source))
					dec.UseNumber()
					_ = dec.Decode(&rawMap)
					if rawMap == nil {
						rawMap = make(map[string]any)
					}
					rawMap["__meta_id"] = h.ID
					rawMap["__meta_index"] = indexName
					rawMap["__meta_version"] = h.Version
					if rtErr := checkRuntimeQueryScriptsOnDocRound60(idxSchema, rawMap, effQuery, h.Score); rtErr != nil {
						finishSyncTask(nil)
						s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, rtErr)
						return
					}
					if !evalQueryScriptFilterOnDocWithScore(idxSchema, rawMap, effQuery, h.Score) {
						continue
					}
				}
				skipUnref, conflicted, conflictReason := s.checkByQueryConflictSafeR61CRUD(indexName, h.ID, snapVersions, liveSnapVersions)
				if skipUnref {
					continue
				}
				if st, et, er := s.checkSourceStoredCheckRound61(r, indexName, h.ID, idxSchema); st != 0 {
					finishSyncTask(nil)
					writeESError(w, st, et, er)
					return
				}
				totalMatched++
				if conflicted {
					versionConflicts++
					if conflictsProceed {
						continue
					}
					failItem := s.buildByQueryConflictFailureItemRound61(r, indexName, h.ID, conflictReason)
					cResp := buildUBQResp([]any{failItem})
					finishSyncTask(cResp)
					s.writeByQueryConflictResponseRound61(w, r, cResp)
					return
				}
				docInitRouting := s.getDocRouting(indexName, h.ID)
				if docInitRouting == "" && !strings.Contains(urlRouting, ",") {
					docInitRouting = urlRouting
				}
				h.Routing = docInitRouting
				ubqMetaVer := int64(-1)
				if isTruthyBoolQueryParam(r, "version") {
					ubqMetaVer = h.Version
				}
				updItem := &painless.UpdateRequest{
					Script:      body.Script,
					MetaID:      h.ID,
					MetaIndex:   indexName,
					MetaRouting: docInitRouting,
					MetaVersion: ubqMetaVer,
				}
				mutated, opRes, err := applyUpdateDocWithFieldsAPIR61CRUD(h.Source, updItem, true, s.isRoutingRequired(idxSchema), true, s.isES8Mode(r))
				if err != nil {
					finishSyncTask(nil)
					if errors.Is(err, painless.ErrSelfReferencingIterable) {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", strings.TrimPrefix(err.Error(), "illegal_argument_exception: "))
						return
					}
					errMsg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), "illegal_argument_exception: "), "routing_missing_exception: ")
					writeESError(w, http.StatusBadRequest, updateScriptErrorType(err), errMsg)
					return
				}
				if opRes == "created" {
					if conflictsProceed {
						versionConflicts++
						continue
					}
					failItem := s.buildByQueryConflictFailureItemRound61(r, indexName, h.ID, fmt.Sprintf("[%s]: version conflict, document already exists", h.ID))
					cResp := buildUBQResp([]any{failItem})
					finishSyncTask(cResp)
					s.writeByQueryConflictResponseRound61(w, r, cResp)
					return
				}
				isDel := opRes == "deleted"
				if !isDel && len(mutated) > 0 && indexHasSemanticTextFieldsR69(idxSchema) {
					var nextSemSc *schema.IndexSchema
					var semSt int
					var semET, semER string
					var semMutated json.RawMessage
					semMutated, nextSemSc, semSt, semET, semER = s.processSemanticTextForDocR69(r.Context(), r, indexName, idxSchema, mutated)
					if semSt != 0 {
						failItem := map[string]any{
							"index":  indexName,
							"id":     h.ID,
							"status": semSt,
							"cause": map[string]any{
								"type":   semET,
								"reason": semER,
							},
						}
						bResp := buildUBQResp([]any{failItem})
						finishSyncTask(bResp)
						writeJSONWithRequest(w, r, semSt, bResp)
						return
					}
					if nextSemSc != nil {
						idxSchema = nextSemSc
					}
					if len(semMutated) > 0 {
						if opRes == "noop" && !jsonStructurallyEqual(mutated, semMutated) {
							opRes = "updated"
						}
						mutated = semMutated
					}
				}
				if !isDel && len(mutated) > 0 {
					if immErr := checkTSDBImmutabilityOnUBQR61CRUD(idxSchema, h.Source, mutated); immErr != nil {
						failItem := map[string]any{
							"index":  indexName,
							"id":     h.ID,
							"status": http.StatusBadRequest,
							"cause":  buildTSDBImmutabilityUBQFailureCauseR63(s, idxSchema, indexName, h.ID, mutated),
						}
						bResp := buildUBQResp([]any{failItem})
						finishSyncTask(bResp)
						writeJSONWithRequest(w, r, http.StatusBadRequest, bResp)
						return
					}
				}
				targetDocID := h.ID
				if updItem.MetaID != "" {
					targetDocID = updItem.MetaID
				}
				targetIdx := indexName
				effRawIdx := rawIndex
				targetAliasFilter := aliasFilters[indexName]
				if updItem.MetaIndex != "" && updItem.MetaIndex != indexName {
					resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(updItem.MetaIndex)
					if rErr != nil {
						finishSyncTask(nil)
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
						return
					}
					if resolvedIdx != indexName {
						neededPrivs := []string{"write", "index", "create_doc", "manage"}
						neededAction := "indices:data/write/bulk[s]"
						if isDel {
							neededPrivs = []string{"delete", "write", "manage"}
							neededAction = "indices:data/write/delete"
						}
						if !s.checkItemRBACR68(r, resolvedIdx, neededPrivs) {
							finishSyncTask(nil)
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [%s] is unauthorized for index [%s]", neededAction, resolvedIdx))
							return
						}
						if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{resolvedIdx}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
							if dlsF := destDLS[resolvedIdx]; dlsF != nil {
								resolvedFilter = combineQueryWithAliasFilter(resolvedFilter, dlsF)
							}
						}
					}
					targetIdx = resolvedIdx
					targetAliasFilter = resolvedFilter
					effRawIdx = updItem.MetaIndex
				}
				initRouting := strings.TrimSpace(updItem.MetaRouting)
				pipeRouting := initRouting
				hadPipe := false
				if !isDel && len(mutated) > 0 {
					pipeInputIdx := indexName
					if len(targets) == 1 && rawIndex != "" && !hasExclusionOrWildcard(rawIndex) {
						pipeInputIdx = rawIndex
					}
					reqPipe := r.URL.Query().Get("pipeline")
					if opRes != "noop" || s.resolveEffectivePipeline(pipeInputIdx, reqPipe, body.Pipeline) != "" || s.resolveFinalPipeline(pipeInputIdx) != "" {
						piped, nextIdx, nextID, nextRouting, dropped, _, _, pipeErr := s.applyEffectiveAndFinalPipelinesWithPrincipalR70(pipeInputIdx, "", h.ID, reqPipe, body.Pipeline, initRouting, mutated, securityPrincipalFromRequestR67(r))
						if pipeErr != nil {
							writeESError(w, http.StatusBadRequest, ingestErrorType(pipeErr), pipeErr.Error())
							return
						}
						if dropped {
							totalNoops++
							if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
								st.noopUpdateTotal.Add(1)
							}
							continue
						}
						hadPipe = true
						if opRes == "noop" &&
							((nextIdx != "" && nextIdx != pipeInputIdx && nextIdx != indexName) ||
								(nextID != "" && nextID != h.ID) ||
								(nextRouting != initRouting) ||
								!jsonStructurallyEqual(mutated, piped)) {
							opRes = "updated"
						}
						if nextID != "" {
							targetDocID = nextID
						}
						pipeRouting = nextRouting
						if nextIdx != "" && nextIdx != pipeInputIdx {
							resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(nextIdx)
							if rErr != nil {
								writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
								return
							}
							if resolvedIdx != indexName && !s.checkItemRBACR68(r, resolvedIdx, []string{"write", "index", "create_doc", "manage"}) {
								writeESError(w, http.StatusForbidden, "security_exception",
									fmt.Sprintf("action [indices:data/write/bulk[s]] is unauthorized for index [%s]", resolvedIdx))
								return
							}
							if resolvedIdx != indexName {
								if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{resolvedIdx}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
									if dlsF := destDLS[resolvedIdx]; dlsF != nil {
										resolvedFilter = combineQueryWithAliasFilter(resolvedFilter, dlsF)
									}
								}
							}
							targetIdx = resolvedIdx
							targetAliasFilter = resolvedFilter
							effRawIdx = nextIdx
						}
						mutated = piped
					}
				}
				if opRes == "noop" {
					totalNoops++
					if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
						st.noopUpdateTotal.Add(1)
					}
					continue
				}
				effRouting := s.resolveEffectiveWriteRouting(effRawIdx, targetIdx, "", pipeRouting)
				if effRouting == "" && !isDel && body.Script == nil && !hadPipe {
					effRouting = s.getDocRouting(indexName, h.ID)
				}
				if !isDel && targetAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIdx, targetDocID, mutated, targetAliasFilter) {
					if conflictsProceed {
						versionConflicts++
						continue
					}
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
						fmt.Sprintf("updated document [%s] does not match alias filter for [%s]", targetDocID, r.PathValue("index")))
					return
				}
				if !isDel && len(mutated) > 0 {
					sampleDocsByIdx[targetIdx] = append(sampleDocsByIdx[targetIdx], mutated)
				}
				oldID := ""
				oldIndex := ""
				if !isDel && (targetDocID != h.ID || targetIdx != indexName) {
					oldID = h.ID
					oldIndex = indexName
					candIDsByIdx[targetIdx] = append(candIDsByIdx[targetIdx], targetDocID)
				} else if isDel && (targetDocID != h.ID || targetIdx != indexName) {
					candIDsByIdx[targetIdx] = append(candIDsByIdx[targetIdx], targetDocID)
				}
				pending = append(pending, pendingUpdate{
					id:                targetDocID,
					oldID:             oldID,
					oldIndex:          oldIndex,
					targetIndex:       targetIdx,
					targetAliasFilter: targetAliasFilter,
					version:           h.Version,
					isDel:             isDel,
					source:            mutated,
					routing:           effRouting,
					origHit:           h,
				})
			}

			if len(pending) > 0 {
				idxSchema = s.ensureIndexSchema(r.Context(), indexName)
				schemasByIdx := map[string]*schema.IndexSchema{indexName: idxSchema}
				for tIdx, sDocs := range sampleDocsByIdx {
					sch, mErr := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), r, tIdx, sDocs)
					if mErr != nil {
						finishSyncTask(nil)
						writeESError(w, http.StatusBadRequest, mappingOrShredErrorTypeRound59(mErr), mErr.Error())
						return
					}
					schemasByIdx[tIdx] = sch
					if tIdx == indexName {
						idxSchema = sch
					}
				}
				existingByIdx := make(map[string]map[string]HitRow, len(candIDsByIdx))
				for tIdx, ids := range candIDsByIdx {
					if len(ids) == 0 {
						continue
					}
					sch := s.getOrCompileReadOnlySchema(r.Context(), tIdx)
					_ = s.coalescer.FlushTableIfAnyDocPending(r.Context(), sch.DorisTable, ids)
					ex, gErr := s.backend.GetDocsByIDs(s.pointLookupCtxR79(r.Context(), sch), sch.DorisDB, sch.DorisTable, ids)
					if gErr != nil && !isDorisMissingTableErrorR72(gErr) {
						finishSyncTask(nil)
						writeESError(w, http.StatusInternalServerError, "doris_query_exception", gErr.Error())
						return
					}
					existingByIdx[tIdx] = ex
				}

				batchBufByTable := make(map[string]*bytes.Buffer)
				var tableOrder []string
				getTableBuf := func(table string) *bytes.Buffer {
					buf, ok := batchBufByTable[table]
					if !ok {
						buf = &bytes.Buffer{}
						batchBufByTable[table] = buf
						tableOrder = append(tableOrder, table)
					}
					return buf
				}
				type ubqBufferedRowR89 struct {
					id             string
					line           []byte
					needsPostPrune bool
				}
				physDelByIdx := make(map[string][]string)
				bufferedByIdx := make(map[string][]ubqBufferedRowR89)
				var bufferedIdxOrder []string
				postPruneByIdx := make(map[string][]string)
				postPruneCutoffsByIdx := make(map[string]time.Time)
				writtenInBatch := make(map[string]bool, len(pending))
				lastVerInBatch := make(map[string]int64, len(pending))
				for _, pu := range pending {
					destExisted := pu.oldID == ""
					var destPrevHit *HitRow
					minVer := pu.version + 1
					if pu.oldID != "" {
						minVer = 1
					}
					targetKey := pu.targetIndex + "\x00" + pu.id
					if prevBatchVer, okBV := lastVerInBatch[targetKey]; okBV {
						destExisted = writtenInBatch[targetKey]
						if destExisted && prevBatchVer+1 > minVer {
							minVer = prevBatchVer + 1
						}
					} else if pu.oldID != "" || (pu.isDel && (pu.id != pu.origHit.ID || pu.targetIndex != pu.origHit.Index)) {
						if exMap := existingByIdx[pu.targetIndex]; exMap != nil {
							if exDoc, exists := exMap[pu.id]; exists {
								if pu.targetAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), pu.targetIndex, pu.id, exDoc.Source, pu.targetAliasFilter) {
									if conflictsProceed {
										versionConflicts++
										continue
									}
									writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
										fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", pu.id))
									return
								}
								destExisted = true
								cp := exDoc
								destPrevHit = &cp
								minVer = exDoc.Version + 1
							}
						}
					} else {
						cp := pu.origHit
						destPrevHit = &cp
					}
					if minVer <= 0 {
						minVer = 1
					}
					if pu.oldID != "" {
						oldKey := pu.oldIndex + "\x00" + pu.oldID
						if !writtenInBatch[oldKey] {
							oldSch := schemasByIdx[pu.oldIndex]
							if oldSch == nil {
								oldSch = idxSchema
							}
							tombVer := pu.version + 1
							if tombVer <= 0 {
								tombVer = 1
							}
							oldShard := s.shardForDocRoutingRound60(pu.oldIndex, pu.oldID, pu.origHit.Routing)
							origCopy := pu.origHit
							s.recordPreMutationUnrefreshedState(pu.oldIndex, oldShard, pu.oldID, true, &origCopy, syncRefresh)
							if hasPhysDel {
								physDelByIdx[pu.oldIndex] = append(physDelByIdx[pu.oldIndex], pu.oldID)
							} else {
								tombShredded, err := schema.ShredDocument(oldSch, pu.oldID, tombVer, true, nil)
								if err != nil {
									writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
									return
								}
								tBuf := getTableBuf(oldSch.DorisTable)
								tBuf.Write(tombShredded)
								tBuf.WriteByte('\n')
							}
							tombSeq := s.allocIndexSeqNo(r.Context(), pu.oldIndex)
							s.setDocRouting(pu.oldIndex, pu.oldID, "")
							s.recordDocDeleteMetaRound60(pu.oldIndex, pu.oldID, tombVer, tombSeq, false)
							if st := s.getOrCreateIndexLiveStats(pu.oldIndex); st != nil {
								st.deleteTotal.Add(1)
							}
							touchedIndices[pu.oldIndex] = true
							delete(lastVerInBatch, oldKey)
							if exMap := existingByIdx[pu.oldIndex]; exMap != nil {
								delete(exMap, pu.oldID)
							}
						}
					}
					tSch := schemasByIdx[pu.targetIndex]
					if tSch == nil {
						tSch = s.ensureIndexSchema(r.Context(), pu.targetIndex)
						schemasByIdx[pu.targetIndex] = tSch
					}
					if !pu.isDel && pu.routing == "" && s.isRoutingRequired(tSch) {
						writeESError(w, http.StatusBadRequest, "routing_missing_exception",
							fmt.Sprintf("routing is required for [%s]/[%s]", pu.targetIndex, pu.id))
						return
					}
					nextVer := minVer
					targetShard := s.shardForDocRoutingRound60(pu.targetIndex, pu.id, pu.routing)
					s.recordPreMutationUnrefreshedState(pu.targetIndex, targetShard, pu.id, destExisted, destPrevHit, syncRefresh)
					touchedIndices[pu.targetIndex] = true
					seqNo := s.allocIndexSeqNo(r.Context(), pu.targetIndex)
					if pu.isDel {
						if hasPhysDel {
							physDelByIdx[pu.targetIndex] = append(physDelByIdx[pu.targetIndex], pu.id)
						} else {
							shredded, err := schema.ShredDocument(tSch, pu.id, nextVer, true, nil)
							if err != nil {
								writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
								return
							}
							buf := getTableBuf(tSch.DorisTable)
							buf.Write(shredded)
							buf.WriteByte('\n')
						}
						writtenInBatch[targetKey] = false
						delete(lastVerInBatch, targetKey)
						s.setDocRouting(pu.targetIndex, pu.id, "")
						s.recordDocDeleteMetaRound60(pu.targetIndex, pu.id, nextVer, seqNo, false)
						if st := s.getOrCreateIndexLiveStats(pu.targetIndex); st != nil {
							st.deleteTotal.Add(1)
						}
						if exMap := existingByIdx[pu.targetIndex]; exMap != nil {
							delete(exMap, pu.id)
						}
						totalDeleted++
					} else {
						useWriteBeforePrune := destExisted && needsPhysicalDeleteBeforeOverwriteR70(tSch) && s.canUseWriteBeforePruneR81(tSch)
						if destExisted && needsPhysicalDeleteBeforeOverwriteR70(tSch) && !useWriteBeforePrune {
							physDelByIdx[pu.targetIndex] = append(physDelByIdx[pu.targetIndex], pu.id)
						}
						shredded, updSch, err := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(r.Context(), pu.targetIndex, tSch, pu.id, nextVer, false, pu.source, pu.routing)
						if err != nil {
							finishSyncTask(nil)
							writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
							return
						}
						if updSch != nil {
							tSch = updSch
							schemasByIdx[pu.targetIndex] = updSch
						}
						if useWriteBeforePrune {
							postPruneByIdx[pu.targetIndex] = append(postPruneByIdx[pu.targetIndex], pu.id)
						}
						if _, seenIdx := bufferedByIdx[pu.targetIndex]; !seenIdx {
							bufferedIdxOrder = append(bufferedIdxOrder, pu.targetIndex)
						}
						bufferedByIdx[pu.targetIndex] = append(bufferedByIdx[pu.targetIndex], ubqBufferedRowR89{
							id:             pu.id,
							line:           shredded,
							needsPostPrune: useWriteBeforePrune,
						})
						lastVerInBatch[targetKey] = nextVer
						writtenInBatch[targetKey] = true
						s.setDocRouting(pu.targetIndex, pu.id, pu.routing)
						s.recordDocWriteMetaRound60(pu.targetIndex, pu.id, nextVer, seqNo)
						if st := s.getOrCreateIndexLiveStats(pu.targetIndex); st != nil {
							st.indexTotal.Add(1)
						}
						if existingByIdx[pu.targetIndex] == nil {
							existingByIdx[pu.targetIndex] = make(map[string]HitRow)
						}
						existingByIdx[pu.targetIndex][pu.id] = HitRow{ID: pu.id, Version: nextVer, SeqNo: seqNo, HasSeqNo: true, Source: pu.source, Routing: pu.routing}
						totalUpdated++
					}
				}

				for _, bIdx := range bufferedIdxOrder {
					bSch := schemasByIdx[bIdx]
					if bSch == nil {
						bSch = s.ensureIndexSchema(r.Context(), bIdx)
						schemasByIdx[bIdx] = bSch
					}
					var stampStr string
					if ppIDs := postPruneByIdx[bIdx]; len(ppIDs) > 0 {
						seenPP := make(map[string]struct{}, len(ppIDs))
						uniqPP := make([]string, 0, len(ppIDs))
						for _, id := range ppIDs {
							if _, dup := seenPP[id]; !dup {
								seenPP[id] = struct{}{}
								uniqPP = append(uniqPP, id)
							}
						}
						cutoffTS, cs := s.nextBackfillCutoffForIDsR84(r.Context(), bSch, uniqPP)
						postPruneCutoffsByIdx[bIdx] = cutoffTS
						postPruneByIdx[bIdx] = uniqPP
						stampStr = cs
					}
					buf := getTableBuf(bSch.DorisTable)
					for _, br := range bufferedByIdx[bIdx] {
						line := br.line
						if br.needsPostPrune && stampStr != "" {
							line = stampIndexedAtOnShreddedRowR79(line, stampStr)
						}
						buf.Write(line)
						buf.WriteByte('\n')
					}
				}
				for _, delIdx := range func() []string {
					keys := make([]string, 0, len(physDelByIdx))
					for k := range physDelByIdx {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					return keys
				}() {
					delIDs := physDelByIdx[delIdx]
					if len(delIDs) == 0 {
						continue
					}
					dSch := schemasByIdx[delIdx]
					if dSch == nil {
						dSch = s.ensureIndexSchema(r.Context(), delIdx)
					}
					seenDelID := make(map[string]struct{}, len(delIDs))
					uniqDelIDs := make([]string, 0, len(delIDs))
					for _, id := range delIDs {
						if _, dup := seenDelID[id]; !dup {
							seenDelID[id] = struct{}{}
							uniqDelIDs = append(uniqDelIDs, id)
						}
					}
					if len(uniqDelIDs) > 0 {
						if _, err := s.physicalDeleteDocs(r.Context(), dSch, uniqDelIDs); err != nil {
							finishSyncTask(nil)
							writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
							return
						}
					}
				}
				for _, tbl := range tableOrder {
					buf := batchBufByTable[tbl]
					if buf != nil && buf.Len() > 0 {
						if err := s.streamLoad(r.Context(), tbl, buf.Bytes(), true); err != nil {
							finishSyncTask(nil)
							writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
							return
						}
					}
				}
				for ppIdx, ppIDs := range postPruneByIdx {
					if len(ppIDs) == 0 {
						continue
					}
					ppSch := schemasByIdx[ppIdx]
					if ppSch == nil {
						ppSch = s.ensureIndexSchema(r.Context(), ppIdx)
					}
					seenPP := make(map[string]struct{}, len(ppIDs))
					uniqPP := make([]string, 0, len(ppIDs))
					for _, id := range ppIDs {
						if _, dup := seenPP[id]; !dup {
							seenPP[id] = struct{}{}
							uniqPP = append(uniqPP, id)
						}
					}
					if err := s.pruneBackfilledRowsBeforeR79(r.Context(), ppSch, uniqPP, postPruneCutoffsByIdx[ppIdx]); err != nil {
						finishSyncTask(nil)
						writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
						return
					}
				}
			}
			if entry := taskFromContextRound60(r.Context()); entry != nil {
				entry.mu.Lock()
				entry.total = totalMatched
				entry.updated = totalUpdated
				entry.deleted = totalDeleted
				entry.batches = batches
				entry.versionConflicts = versionConflicts
				entry.noops = totalNoops
				reqsPerSec = entry.requestsPerSec
				entry.mu.Unlock()
			}
			searchAfter = []any{hits[len(hits)-1].ID}
			if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
		}
	}

	if syncRefresh {
		for idx := range touchedIndices {
			s.refreshAllIndexShardsRound60(idx)
		}
	}
	ubqTouchedList := make([]string, 0, len(touchedIndices))
	for idx := range touchedIndices {
		s.invalidateBM25ForIndexR67(idx)
		ubqTouchedList = append(ubqTouchedList, idx)
	}
	s.queryCache.InvalidateIndices(ubqTouchedList...)
	s.clearShardRequestCacheEntriesR63(ubqTouchedList)

	resp := buildUBQResp(nil)
	finishSyncTask(resp)
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func (s *Server) handleDeleteByQuery(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	start := time.Now()
	origBodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	syncRefresh, _, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	reqsPerSec, slicesCount, isAutoSlices, waitForCompletion, pfSt, pfET, pfER := s.validateByQueryPreflightWithWarningsRound61(w, r, origBodyBytes, true)
	if pfSt != 0 {
		writeESError(w, pfSt, pfET, pfER)
		return
	}

	var body struct {
		MaxDocs           *int         `json:"max_docs,omitempty"`
		Size              *int         `json:"size,omitempty"`
		Conflicts         string       `json:"conflicts,omitempty"`
		RequestsPerSecond any          `json:"requests_per_second,omitempty"`
		Slices            any          `json:"slices,omitempty"`
		Slice             *sliceSpec   `json:"slice,omitempty"`
		Query             *esast.Query `json:"query,omitempty"`
	}
	bodyBytes := s.rewriteSearchBodyQueryRules(origBodyBytes)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", err.Error())
			return
		}
	}
	sliceID, sliceMax, hasSlice, sliceErrStatus, sliceErrType, sliceErrReason := parseAndValidateSliceParams(r, body.Slices, body.Slice)
	if sliceErrStatus != 0 {
		writeESError(w, sliceErrStatus, sliceErrType, sliceErrReason)
		return
	}
	var sliceField string
	if body.Slice != nil {
		sliceField = body.Slice.Field
	}
	if body.Query == nil && r.URL.Query().Get("q") != "" {
		tmpReq := esast.SearchRequest{}
		if err := applyAndValidateURISearchParamsRound58(r, &tmpReq); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
		body.Query = tmpReq.Query
	}
	effConflicts := strings.TrimSpace(r.URL.Query().Get("conflicts"))
	if effConflicts == "" {
		effConflicts = strings.TrimSpace(body.Conflicts)
	}
	if effConflicts != "" && !strings.EqualFold(effConflicts, "abort") && !strings.EqualFold(effConflicts, "proceed") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Invalid conflicts value [%s], must be [abort] or [proceed]", effConflicts))
		return
	}

	rawIndex := r.PathValue("index")
	lookupIndex := rawIndex
	if lookupIndex == "" {
		lookupIndex = "*"
	}
	ew := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("expand_wildcards")))
	if (ew == "none" || ew == "closed") && (strings.ContainsAny(lookupIndex, "*?") || lookupIndex == "_all") {
		allowNoIndices := !r.URL.Query().Has("allow_no_indices") || isTruthyBoolQueryParam(r, "allow_no_indices")
		if !allowNoIndices {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
			return
		}
	}
	if closedIdx := s.findClosedTargetIndex(r, lookupIndex); closedIdx != "" {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
		return
	}
	var targets []string
	var aliasFilters map[string]*esast.Query
	if s.hasAuthoritativeIndexCatalog() {
		var resolvedOK bool
		targets, aliasFilters, resolvedOK = s.resolveValidatedReadTargets(w, r, lookupIndex)
		if !resolvedOK {
			return
		}
	} else {
		targets, aliasFilters = s.resolveTargetIndicesWithFilters(lookupIndex)
		if len(targets) == 0 && strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("allow_no_indices")), "false") {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
			return
		}
		if len(targets) == 0 && !hasExclusionOrWildcard(lookupIndex) {
			targets = []string{s.resolveIndexName(lookupIndex)}
		}
	}
	var okAuthDBQ bool
	targets, okAuthDBQ = s.filterAuthorizedTargetsForRequestR68(w, r, lookupIndex, targets, []string{"delete", "write", "manage"})
	if !okAuthDBQ {
		return
	}
	aliasFilters = s.applyDynamicDLSFiltersWithPrivsR72(r, targets, aliasFilters, []string{"delete", "write", "manage", "all", "read"})
	dbqFLSRules := s.effectiveFLSRulesForTargetsR73(r, targets, lookupIndex)
	for _, idx := range targets {
		if s.isIndexClosed(idx) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", idx))
			return
		}
	}
	if _, reason := s.findReadBlockedTargetIndex(r, lookupIndex); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	if _, reason := s.findWriteBlockedTargetIndex(targets); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, targets)
	if isAutoSlices {
		slicesCount = s.resolveAutoSlicesForIndicesRound61(targets)
	}
	if st, errBody := s.checkByQueryWaitForActiveShardsRound61(r, targets, start, reqsPerSec, slicesCount); st != 0 {
		writeJSONWithRequest(w, r, st, errBody)
		return
	}
	if body.Query != nil {
		if missingID := s.validateStoredScriptsInQuery(body.Query); missingID != "" {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
			return
		}
		if err := validateQueryScriptsCompileRound60(body.Query); err != nil {
			writeESError(w, http.StatusBadRequest, "search_phase_execution_exception", err.Error())
			return
		}
	}

	descIdx := rawIndex
	if descIdx == "" {
		descIdx = "_all"
	}
	if !waitForCompletion {
		s.launchAsyncTaskRound60(w, r, origBodyBytes, "indices:data/write/delete/byquery", fmt.Sprintf("delete-by-query [%s]", descIdx), reqsPerSec, s.handleDeleteByQuery)
		return
	}

	maxDocs := 0
	if body.MaxDocs != nil && *body.MaxDocs > 0 {
		maxDocs = *body.MaxDocs
	} else if body.Size != nil && *body.Size > 0 {
		maxDocs = *body.Size
	}
	if qMax := r.URL.Query().Get("max_docs"); qMax != "" {
		if parsed, err := strconv.Atoi(qMax); err == nil && parsed > 0 {
			maxDocs = parsed
		}
	} else if qSize := r.URL.Query().Get("size"); qSize != "" {
		if parsed, err := strconv.Atoi(qSize); err == nil && parsed > 0 {
			maxDocs = parsed
		}
	}
	if maxDocs > 0 && slicesCount > 1 && maxDocs < slicesCount {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[max_docs] should be >= [slices]")
		return
	}

	r, _, finishSyncTask := s.withSyncByQueryTaskRound61(r, "indices:data/write/delete/byquery", fmt.Sprintf("delete-by-query [%s]", descIdx), reqsPerSec, slicesCount)
	snapVersions := s.snapshotIndexDocVersionsRound61(targets)
	liveSnapVersions := s.snapshotLiveIndexDocVersionsRound61(targets)

	totalMatched := 0
	totalDeleted := 0
	versionConflicts := 0
	conflictsProceed := strings.EqualFold(effConflicts, "proceed")
	batches := 0
	_, hasPhysDel := s.backend.(DorisPhysicalDeleteBackend)
	touchedIndices := make(map[string]bool)

	if body.Query != nil {
		s.resolveStoredScriptsInQuery(body.Query)
		if hasTermsLookupInQuery(body.Query) {
			s.resolveTermsLookupsInQuery(withHTTPRequestCtxR69(r.Context(), r), body.Query)
		}
		if hasSpecialLookupInQuery(body.Query) {
			if rq, err := s.preResolveSpecialQueriesInQuery(withHTTPRequestCtxR69(r.Context(), r), targets, body.Query); err == nil {
				body.Query = rq
			}
		}
	}
	aliasFilters = s.resolveTermsLookupsInAliasFilters(withHTTPRequestCtxR69(r.Context(), r), aliasFilters)

	if hasSlice && sliceField != "" && sliceField != "_id" {
		for _, idxName := range targets {
			if rule, hasRule := dbqFLSRules[idxName]; hasRule && !flsRuleAllowsFieldR74(sliceField, rule) {
				finishSyncTask(nil)
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [indices:data/write/delete/byquery] slice field [%s] is denied by field level security", sliceField))
				return
			}
		}
	}

	buildDBQResp := func(failures []any) map[string]any {
		tookMs := time.Since(start).Milliseconds()
		if tookMs <= 0 {
			tookMs = 1
		}
		if failures == nil {
			failures = []any{}
		}
		out := map[string]any{
			"took":                   tookMs,
			"timed_out":              false,
			"total":                  totalMatched,
			"deleted":                totalDeleted,
			"batches":                batches,
			"version_conflicts":      versionConflicts,
			"noops":                  0,
			"retries":                map[string]any{"bulk": 0, "search": 0},
			"throttled_millis":       0,
			"requests_per_second":    reqsPerSec,
			"throttled_until_millis": 0,
			"failures":               failures,
		}
		if slicesCount > 1 {
			out["slices"] = buildByQuerySlicesBreakdown(slicesCount, totalMatched, 0, 0, totalDeleted, versionConflicts, 0, batches, reqsPerSec)
		}
		return out
	}

	scrollHitsInCurBatch := 0
	for _, indexName := range targets {
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
		_ = s.coalescer.FlushTable(r.Context(), idxSchema.DorisTable)
		tr := transpiler.NewTranspiler(idxSchema, s.effectiveTranspileOptsForIndexR62Search(r, indexName, idxSchema, nil))
		var searchAfter []any
		effQuery := combineQueryWithAliasFilter(body.Query, aliasFilters[indexName])
		if len(dbqFLSRules) > 0 && effQuery != nil {
			effQuery = redactSearchRequestForFLSR74(&esast.SearchRequest{Query: effQuery}, indexName, dbqFLSRules, []string{indexName}).Query
		}
		hasRuntimeQueryScript := queryHasRuntimeScript(effQuery)
		effSearchRouting := s.resolveEffectiveReadRouting(rawIndex, indexName, strings.TrimSpace(r.URL.Query().Get("routing")))
		idxBatches := 0

		batchLimit := 1000
		if qScrollSize := r.URL.Query().Get("scroll_size"); qScrollSize != "" {
			if parsed, err := strconv.Atoi(qScrollSize); err == nil && parsed > 0 {
				batchLimit = parsed
			}
		}

		for {
			fetchSize := batchLimit
			if !hasRuntimeQueryScript && !hasSlice && effSearchRouting == "" && maxDocs > 0 && totalMatched+fetchSize > maxDocs {
				fetchSize = maxDocs - totalMatched
			}
			if fetchSize <= 0 || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
			plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
				Query:          effQuery,
				Size:           &fetchSize,
				TrackTotalHits: false,
				Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
				SearchAfter:    searchAfter,
			})
			if err != nil {
				finishSyncTask(nil)
				s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, err)
				return
			}

			hits, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
			if err != nil {
				s.mu.RLock()
				_, indexKnown := s.indices[indexName]
				s.mu.RUnlock()
				if !indexKnown {
					break
				}
				finishSyncTask(nil)
				writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
				return
			}
			if len(hits) == 0 {
				if idxBatches == 0 && hasRuntimeQueryScript {
					if rtErr := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), indexName, idxSchema, tr, aliasFilters[indexName], effQuery); rtErr != nil {
						finishSyncTask(nil)
						s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, rtErr)
						return
					}
				}
				break
			}
			idxBatches++
			if batches == 0 || idxBatches > 1 || scrollHitsInCurBatch+len(hits) > batchLimit {
				batches++
				scrollHitsInCurBatch = len(hits)
			} else {
				scrollHitsInCurBatch += len(hits)
			}
			if err := applyTaskThrottleAndProgressRound60(r.Context(), len(hits), reqsPerSec); err != nil {
				finishSyncTask(nil)
				writeESError(w, http.StatusInternalServerError, "task_cancelled_exception", err.Error())
				return
			}

			var batchBuf bytes.Buffer
			var physDelIDs []string
			schemaEnsured := false
			abortedOnConflict := false
			var conflictFailItem map[string]any
			for _, h := range hits {
				if maxDocs > 0 && totalMatched >= maxDocs {
					break
				}
				if hasSlice && !docMatchesSlice(h.ID, sliceField, h.Source, sliceID, sliceMax) {
					continue
				}
				if effSearchRouting != "" && !s.docMatchesRequestRouting(indexName, h.ID, effSearchRouting) {
					continue
				}
				if hasRuntimeQueryScript {
					var rawMap map[string]any
					dec := json.NewDecoder(bytes.NewReader(h.Source))
					dec.UseNumber()
					_ = dec.Decode(&rawMap)
					if rawMap == nil {
						rawMap = make(map[string]any)
					}
					rawMap["__meta_id"] = h.ID
					rawMap["__meta_index"] = indexName
					rawMap["__meta_version"] = h.Version
					if rtErr := checkRuntimeQueryScriptsOnDocRound60(idxSchema, rawMap, effQuery, h.Score); rtErr != nil {
						finishSyncTask(nil)
						s.writeByQuerySearchPhaseFailureRound61(w, r, indexName, rtErr)
						return
					}
					if !evalQueryScriptFilterOnDocWithScore(idxSchema, rawMap, effQuery, h.Score) {
						continue
					}
				}
				skipUnref, conflicted, conflictReason := s.checkByQueryConflictSafeR61CRUD(indexName, h.ID, snapVersions, liveSnapVersions)
				if skipUnref {
					continue
				}
				totalMatched++
				if conflicted {
					versionConflicts++
					if conflictsProceed {
						continue
					}
					abortedOnConflict = true
					conflictFailItem = s.buildByQueryConflictFailureItemRound61(r, indexName, h.ID, conflictReason)
					break
				}
				if !schemaEnsured {
					idxSchema = s.ensureIndexSchema(r.Context(), indexName)
					schemaEnsured = true
				}
				docRt := s.getDocRouting(indexName, h.ID)
				h.Routing = docRt
				shard := s.shardForDocRoutingRound60(indexName, h.ID, docRt)
				hCopy := h
				s.recordPreMutationUnrefreshedState(indexName, shard, h.ID, true, &hCopy, syncRefresh)
				touchedIndices[indexName] = true
				nextVer := h.Version + 1
				if nextVer <= 0 {
					nextVer = 1
				}
				if hasPhysDel {
					physDelIDs = append(physDelIDs, h.ID)
				} else {
					tombstone, err := schema.ShredDocument(idxSchema, h.ID, nextVer, true, nil)
					if err != nil {
						continue
					}
					batchBuf.Write(tombstone)
					batchBuf.WriteByte('\n')
				}
				seqNo := s.allocIndexSeqNo(r.Context(), indexName)
				s.setDocRouting(indexName, h.ID, "")
				s.recordDocDeleteMetaRound60(indexName, h.ID, nextVer, seqNo, false)
				if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
					st.deleteTotal.Add(1)
				}
				totalDeleted++
			}
			if len(physDelIDs) > 0 {
				if _, err := s.physicalDeleteDocs(r.Context(), idxSchema, physDelIDs); err != nil {
					finishSyncTask(nil)
					writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
					return
				}
			}
			if batchBuf.Len() > 0 {
				if err := s.streamLoad(r.Context(), idxSchema.DorisTable, batchBuf.Bytes(), true); err != nil {
					finishSyncTask(nil)
					writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
					return
				}
			}
			if entry := taskFromContextRound60(r.Context()); entry != nil {
				entry.mu.Lock()
				entry.total = totalMatched
				entry.deleted = totalDeleted
				entry.batches = batches
				entry.versionConflicts = versionConflicts
				reqsPerSec = entry.requestsPerSec
				entry.mu.Unlock()
			}
			if abortedOnConflict {
				cResp := buildDBQResp([]any{conflictFailItem})
				finishSyncTask(cResp)
				s.writeByQueryConflictResponseRound61(w, r, cResp)
				return
			}
			searchAfter = []any{hits[len(hits)-1].ID}
			if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
		}
	}

	if syncRefresh {
		for idx := range touchedIndices {
			s.refreshAllIndexShardsRound60(idx)
		}
	}
	ubqTouchedList := make([]string, 0, len(touchedIndices))
	for idx := range touchedIndices {
		s.invalidateBM25ForIndexR67(idx)
		ubqTouchedList = append(ubqTouchedList, idx)
	}
	s.queryCache.InvalidateIndices(ubqTouchedList...)
	s.clearShardRequestCacheEntriesR63(ubqTouchedList)

	resp := buildDBQResp(nil)
	finishSyncTask(resp)
	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func bulkItemPrivsR68(action string) []string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "delete":
		return []string{"delete", "write", "manage", "all"}
	case "create":
		return []string{"create", "create_doc", "write", "index", "manage", "all"}
	case "update":
		return []string{"write", "index", "manage", "all"}
	default:
		return []string{"write", "index", "create_doc", "manage", "all"}
	}
}

func extractSearchSortFieldNamesR68(req *esast.SearchRequest) []string {
	if req == nil || len(req.Sort) == 0 {
		return nil
	}
	out := make([]string, 0, len(req.Sort))
	for _, sp := range req.Sort {
		if f := strings.TrimSpace(sp.Entry.Field); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) handleBulk(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if pSt, pET, pER := ValidateExplicitPipelineParamRound62(r); pSt != 0 {
		writeESError(w, pSt, pET, pER)
		return
	}
	syncRefresh, immediateForced, refreshErr := parseAndValidateRefreshParamRound60(r)
	if refreshErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", refreshErr.Error())
		return
	}
	urlReqDS, hasURLReqDS, urlReqDSErr := parseStrictQueryBoolParamRound59(r, "require_data_stream")
	if urlReqDSErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", urlReqDSErr.Error())
		return
	}
	rawDefaultIndex := resolveESIndexDateMathR62Search(r.PathValue("index"))
	ops, extBulkMetas, metaInfos, ok := s.parseBulkRequestPayloadR74(w, r, rawDefaultIndex)
	if !ok {
		return
	}
	if len(ops) == 0 && rawDefaultIndex != "" {
		if _, err := s.resolveWriteIndex(rawDefaultIndex); err != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
			return
		}
	}
	for _, op := range ops {
		if op.Index == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
			return
		}
	}

	defaultPipeline := r.URL.Query().Get("pipeline")
	urlRouting := r.URL.Query().Get("routing")
	urlRequireAlias := isTruthyBoolQueryParam(r, "require_alias")
	listExecutedPipelines := isTruthyBoolQueryParam(r, "list_executed_pipelines")
	var ingestDur time.Duration
	hasAnyIngestPipeline := false
	executedPipelinesByOp := make([][]string, len(ops))

	droppedOps := make([]bool, len(ops))
	pipeErrs := make([]string, len(ops))
	opErrStatus := make([]int, len(ops))
	opErrType := make([]string, len(ops))
	opErrReason := make([]string, len(ops))
	deniedWriteIdxBatch := make(map[string]string)
	origOpIndices := make([]string, len(ops))
	pipeRoutings := make([]string, len(ops))
	pipedOps := make([]bool, len(ops))
	hadExplicitID := make([]bool, len(ops))
	fsRedirectedOps := make([]bool, len(ops))
	fsRedirectIndex := make([]string, len(ops))
	fsRedirectID := make([]string, len(ops))
	fsRedirectSeq := make([]int64, len(ops))
	idsToFetchByIndex := make(map[string][]string)
	batchSampleDocsByIndex := make(map[string][]json.RawMessage)
	type bulkWriteMetaR98 struct {
		targetIndex string
		aliasFilter *esast.Query
		writeErr    error
		isClosed    bool
		isBlocked   bool
		blockReason string
	}
	bulkRBACCache := make(map[[3]string]bool)
	bulkWriteMetaCache := make(map[string]bulkWriteMetaR98)
	resolveBulkWriteMeta := func(rawIdx string) bulkWriteMetaR98 {
		if m, ok := bulkWriteMetaCache[rawIdx]; ok {
			return m
		}
		tIdx, af, wErr := s.resolveWriteIndexWithFilter(rawIdx)
		m := bulkWriteMetaR98{targetIndex: tIdx, aliasFilter: af, writeErr: wErr}
		if wErr == nil {
			m.isClosed = s.isIndexClosed(tIdx)
			if !m.isClosed {
				m.isBlocked, m.blockReason = s.isIndexWriteBlocked(tIdx)
			}
		}
		bulkWriteMetaCache[rawIdx] = m
		return m
	}
	_ = s.syncCatalogIfStale(r.Context())
	for idx := range ops {
		op := &ops[idx]
		op.Index = resolveESIndexDateMathR62Search(op.Index)
		origOpIndices[idx] = op.Index
		if idx < len(metaInfos) && metaInfos[idx].autoGeneratedID {
			op.AutoGeneratedID = true
		}
		hadExplicitID[idx] = !op.AutoGeneratedID && op.ID != ""
		if idx < len(metaInfos) && (metaInfos[idx].missingID || metaInfos[idx].explicitEmptyID) {
			continue
		}
		if op.ParseErr != "" {
			continue
		}
		origOpIndex := op.Index
		effOpReqDS := hasURLReqDS && urlReqDS
		if idx < len(extBulkMetas) {
			if extBulkMetas[idx].badRequireDSRaw != "" {
				opErrStatus[idx] = http.StatusBadRequest
				opErrType[idx] = "illegal_argument_exception"
				opErrReason[idx] = fmt.Sprintf("Failed to parse value [%s] as only [true] or [false] are allowed.", extBulkMetas[idx].badRequireDSRaw)
				continue
			}
			if extBulkMetas[idx].hasRequireDataStream {
				effOpReqDS = extBulkMetas[idx].requireDataStream
			}
		}
		if origOpIndex != "" {
			wMeta := resolveBulkWriteMeta(origOpIndex)
			resolvedWriteIdx := wMeta.targetIndex
			rbacKey1 := [3]string{origOpIndex, resolvedWriteIdx, op.Action}
			allowedOrig, okC1 := bulkRBACCache[rbacKey1]
			if !okC1 {
				privs := bulkItemPrivsR68(op.Action)
				allowedOrig = s.checkItemRBACR68(r, origOpIndex, privs) || (resolvedWriteIdx != "" && resolvedWriteIdx != origOpIndex && s.checkItemRBACR68(r, resolvedWriteIdx, privs))
				bulkRBACCache[rbacKey1] = allowedOrig
			}
			if !allowedOrig {
				reason := fmt.Sprintf("action [indices:data/write/bulk] is unauthorized for index [%s]", origOpIndex)
				opErrStatus[idx] = http.StatusForbidden
				opErrType[idx] = "security_exception"
				opErrReason[idx] = reason
				if resolvedWriteIdx != "" && resolvedWriteIdx != origOpIndex {
					deniedWriteIdxBatch[resolvedWriteIdx] = reason
				}
				continue
			}
			if op.Action == "index" && !s.checkItemRBACR68(r, origOpIndex, []string{"write", "index", "manage", "all"}) {
				if resolvedWriteIdx == "" || !s.checkItemRBACR68(r, resolvedWriteIdx, []string{"write", "index", "manage", "all"}) {
					explicitOpTypeBulk := ""
					if idx < len(extBulkMetas) {
						explicitOpTypeBulk = extBulkMetas[idx].explicitOpType
					}
					var checkSc *schema.IndexSchema
					if resolvedWriteIdx != "" {
						checkSc = s.getOrCompileReadOnlySchema(r.Context(), resolvedWriteIdx)
					}
					if (!op.AutoGeneratedID && op.ID != "") || explicitOpTypeBulk == "index" || (checkSc != nil && checkSc.IndexMode == "time_series") {
						callerUser := ""
						if sp := securityPrincipalFromRequestR67(r); sp != nil {
							callerUser = sp.username
						}
						opErrStatus[idx] = http.StatusForbidden
						opErrType[idx] = "security_exception"
						opErrReason[idx] = fmt.Sprintf("action [indices:data/write/bulk[s]:index] is unauthorized for user [%s] on index [%s]", callerUser, origOpIndex)
						continue
					}
				}
			}
		}
		isBulkCreateForTarget := op.Action == "create" || (op.Action == "index" && op.AutoGeneratedID && (idx >= len(extBulkMetas) || extBulkMetas[idx].explicitOpType != "index"))
		if dSt, dET, dER := s.validateDirectBackingIndexWriteR62Search(origOpIndex, op.Action == "create", op.IfSeqNo != nil && op.IfPrimaryTerm != nil); dSt != 0 && (op.Action == "index" || op.Action == "create") {
			opErrStatus[idx] = dSt
			opErrType[idx] = dET
			opErrReason[idx] = dER
			continue
		}
		hadStreamBeforeOp := s.isDataStream(origOpIndex)
		if effOpReqDS && (op.Action == "index" || op.Action == "create") {
			if _, rSt, rET, rER := s.validateRequireDataStreamParamR62Search(r.Context(), origOpIndex, s.isES8Mode(r)); rSt != 0 {
				opErrStatus[idx] = rSt
				opErrType[idx] = rET
				opErrReason[idx] = rER
				continue
			}
		}
		reqAlias := urlRequireAlias
		if op.RequireAlias != nil {
			reqAlias = *op.RequireAlias
		}
		if !reqAlias && (op.Action == "index" || op.Action == "create") {
			if st, et, er := s.prepareAutoCreateTargetR62Search(r.Context(), r, origOpIndex, isBulkCreateForTarget); st != 0 {
				opErrStatus[idx] = st
				opErrType[idx] = et
				opErrReason[idx] = er
				continue
			}
			delete(bulkWriteMetaCache, origOpIndex)
		}
		if (op.Action == "index" || op.Action == "create") && len(op.Source) > 0 {
			if !reqAlias {
				if pm := resolveBulkWriteMeta(origOpIndex); pm.writeErr == nil && (pm.isClosed || pm.isBlocked) {
					continue
				}
			}
			initOpRouting := op.Routing
			if initOpRouting == "" {
				initOpRouting = urlRouting
			}
			if initOpRouting == "" {
				initOpRouting = s.resolveEffectiveIndexRouting(origOpIndex, "")
			}
			pipeInputID := op.ID
			if op.AutoGeneratedID {
				pipeInputID = ""
			}
			opType := explicitLegacyDocTypeFromRequest(r)
			if idx < len(metaInfos) && strings.TrimSpace(metaInfos[idx].docType) != "" {
				opType = strings.TrimSpace(metaInfos[idx].docType)
			}
			pStart := time.Now()
			ingRes, ingSt, ingET, ingER := s.applyWritePipelinesFullWithPrincipalR70(
				origOpIndex, opType, pipeInputID, op.Pipeline, defaultPipeline, initOpRouting, op.Source, false, securityPrincipalFromRequestR67(r),
			)
			if len(ingRes.ExecutedPipelines) > 0 || ingSt != 0 {
				ingestDur += time.Since(pStart)
				hasAnyIngestPipeline = true
			}
			executedPipelinesByOp[idx] = ingRes.ExecutedPipelines
			if ingSt != 0 {
				if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
					r.Context(), origOpIndex, pipeInputID, op.Source, ingET, ingER, ingRes.ExecutedPipelines, syncRefresh, s.isES8Mode(r), !hadStreamBeforeOp,
				); okFS {
					fsRedirectedOps[idx] = true
					fsRedirectIndex[idx] = fsBacking
					fsRedirectID[idx] = fsID
					fsRedirectSeq[idx] = fsSeq
					continue
				}
				opErrStatus[idx] = ingSt
				opErrType[idx] = ingET
				opErrReason[idx] = ingER
				continue
			}
			if ingRes.HasVersion {
				v := ingRes.Version
				op.Version = &v
			}
			if ingRes.VersionType != "" {
				op.VersionType = ingRes.VersionType
			}
			if ingRes.HasIfSeqNo {
				sn := ingRes.IfSeqNo
				op.IfSeqNo = &sn
			}
			if ingRes.HasIfPrimaryTerm {
				pt := ingRes.IfPrimaryTerm
				op.IfPrimaryTerm = &pt
			}
			if ingRes.TargetIndex != "" {
				op.Index = resolveESIndexDateMathR62Search(ingRes.TargetIndex)
			}
			if ingRes.Dropped {
				droppedOps[idx] = true
				if resolvedDrop, _, dErr := s.resolveWriteIndexWithFilter(op.Index); dErr == nil && op.ID != "" {
					idsToFetchByIndex[resolvedDrop] = append(idsToFetchByIndex[resolvedDrop], op.ID)
				}
				continue
			}
			if ingRes.DocID != "" {
				if ingRes.DocID != pipeInputID {
					hadExplicitID[idx] = true
				}
				op.ID = ingRes.DocID
				op.AutoGeneratedID = false
			}
			pipedOps[idx] = true
			pipeRoutings[idx] = ingRes.Routing
			op.Source = ingRes.Doc
			if len(ingRes.DynamicTemplates) > 0 {
				for len(extBulkMetas) <= idx {
					extBulkMetas = append(extBulkMetas, bulkItemPreMetaR62Search{})
				}
				mergedDT := make(map[string]string, len(extBulkMetas[idx].dynamicTemplates)+len(ingRes.DynamicTemplates))
				for fk, tv := range ingRes.DynamicTemplates {
					mergedDT[fk] = tv
				}
				for fk, tv := range extBulkMetas[idx].dynamicTemplates {
					mergedDT[fk] = tv
				}
				extBulkMetas[idx].dynamicTemplates = mergedDT
			}
			if reqAlias {
				if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), op.Index); st != 0 {
					opErrStatus[idx] = st
					opErrType[idx] = et
					opErrReason[idx] = er
					continue
				}
			}
			if st, et, er := validateBuiltinStackDataStreamTypeR68(op.Index, op.Source); st != 0 {
				opErrStatus[idx] = st
				opErrType[idx] = et
				opErrReason[idx] = er
				continue
			}
			isEffCreateForTarget := op.Action == "create" || (op.Action == "index" && !hadExplicitID[idx] && (idx >= len(extBulkMetas) || extBulkMetas[idx].explicitOpType != "index"))
			if st, et, er := s.prepareAutoCreateTargetR62Search(r.Context(), r, op.Index, isEffCreateForTarget); st != 0 {
				opErrStatus[idx] = st
				opErrType[idx] = et
				opErrReason[idx] = er
				continue
			}
			delete(bulkWriteMetaCache, op.Index)
			wMetaAfter := resolveBulkWriteMeta(op.Index)
			idxName, writeErr := wMetaAfter.targetIndex, wMetaAfter.writeErr
			if writeErr != nil {
				opErrStatus[idx] = http.StatusBadRequest
				opErrType[idx] = "illegal_argument_exception"
				opErrReason[idx] = writeErr.Error()
				continue
			}
			if op.Index != origOpIndex {
				delete(bulkWriteMetaCache, op.Index)
				rerouteRBACKey := [3]string{op.Index, idxName, "reroute:" + op.Action}
				rerouteOK, okRR := bulkRBACCache[rerouteRBACKey]
				if !okRR {
					neededReroutePrivs := []string{"write", "index", "manage"}
					if op.Action == "create" {
						neededReroutePrivs = []string{"create", "create_doc", "index", "write", "manage"}
					}
					rerouteOK = s.checkItemRBACR68(r, idxName, neededReroutePrivs)
					bulkRBACCache[rerouteRBACKey] = rerouteOK
				}
				if !rerouteOK {
					opErrStatus[idx] = http.StatusForbidden
					opErrType[idx] = "security_exception"
					opErrReason[idx] = fmt.Sprintf("action [indices:data/write/bulk[s]] is unauthorized for index [%s]", idxName)
					continue
				}
			}
			if opErrStatus[idx] == 0 && len(op.Source) > 0 && s.principalLacksMappingUpdatePrivR69(r, origOpIndex, idxName) && s.docIntroducesUnmappedFieldsR69(idxName, op.Source) {
				opErrStatus[idx] = http.StatusForbidden
				opErrType[idx] = "security_exception"
				opErrReason[idx] = fmt.Sprintf("action [indices:admin/mapping/auto_put] is unauthorized for index [%s]", idxName)
				continue
			}
			if opErrStatus[idx] == 0 && len(op.Source) > 0 {
				hasDT := idx < len(extBulkMetas) && len(extBulkMetas[idx].dynamicTemplates) > 0
				if !hasDT {
					s.mu.RLock()
					_, idxExists := s.indices[idxName]
					s.mu.RUnlock()
					if idxExists {
						batchSampleDocsByIndex[idxName] = append(batchSampleDocsByIndex[idxName], op.Source)
					}
				}
			}
			hasOCC := op.Version != nil || op.IfSeqNo != nil || op.IfPrimaryTerm != nil
			if opErrStatus[idx] == 0 && !s.isIndexClosed(idxName) && op.ID != "" && s.shouldPrefetchBulkOpExistingDocR69(r.Context(), idxName, op.Action, op.AutoGeneratedID, hasOCC) {
				idsToFetchByIndex[idxName] = append(idsToFetchByIndex[idxName], op.ID)
			}
			continue
		}
		if reqAlias {
			if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), origOpIndex); st != 0 {
				opErrStatus[idx] = st
				opErrType[idx] = et
				opErrReason[idx] = er
				continue
			}
		}
		idxName, _, writeErr := s.resolveWriteIndexWithFilter(op.Index)
		if writeErr != nil {
			opErrStatus[idx] = http.StatusBadRequest
			opErrType[idx] = "illegal_argument_exception"
			opErrReason[idx] = writeErr.Error()
			continue
		}
		if s.isIndexClosed(idxName) {
			continue
		}
		if blocked, _ := s.isIndexWriteBlocked(idxName); blocked {
			continue
		}
		hasOCC := op.Version != nil || op.IfSeqNo != nil || op.IfPrimaryTerm != nil
		if opErrStatus[idx] == 0 && (op.Action == "update" || op.Action == "create" || op.Action == "index" || op.Action == "delete") && op.ID != "" && s.shouldPrefetchBulkOpExistingDocR69(r.Context(), idxName, op.Action, op.AutoGeneratedID, hasOCC) {
			idsToFetchByIndex[idxName] = append(idsToFetchByIndex[idxName], op.ID)
		}
	}
	for idxName, rawIDs := range idsToFetchByIndex {
		if len(rawIDs) > 1 {
			seen := make(map[string]struct{}, len(rawIDs))
			deduped := make([]string, 0, len(rawIDs))
			for _, id := range rawIDs {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					deduped = append(deduped, id)
				}
			}
			idsToFetchByIndex[idxName] = deduped
		}
	}
	preEvolvedBatchSchemas := make(map[string]*schema.IndexSchema, len(batchSampleDocsByIndex))
	if len(batchSampleDocsByIndex) > 0 {
		bIdxNames := make([]string, 0, len(batchSampleDocsByIndex))
		for bIdx := range batchSampleDocsByIndex {
			bIdxNames = append(bIdxNames, bIdx)
		}
		sort.Strings(bIdxNames)
		reqES8 := s.isES8Mode(r)
		for _, bIdx := range bIdxNames {
			bDocs := batchSampleDocsByIndex[bIdx]
			if len(bDocs) == 0 {
				continue
			}
			s.mu.RLock()
			bCur := s.indices[bIdx]
			s.mu.RUnlock()
			if bCur == nil || indexHasSemanticTextFieldsR69(bCur) {
				continue
			}
			if evolved, evErr := s.validateAndEvolveExistingIndexR61CRUD(r.Context(), reqES8, bIdx, bCur, bDocs); evErr == nil && evolved != nil {
				preEvolvedBatchSchemas[bIdx] = evolved
			}
		}
	}
	if len(deniedWriteIdxBatch) > 0 {
		for idx, op := range ops {
			if opErrStatus[idx] != 0 || op.ParseErr != "" || op.Index == "" {
				continue
			}
			if rIdx, _, rErr := s.resolveWriteIndexWithFilter(op.Index); rErr == nil {
				if reason, denied := deniedWriteIdxBatch[rIdx]; denied {
					opErrStatus[idx] = http.StatusForbidden
					opErrType[idx] = "security_exception"
					opErrReason[idx] = reason
				}
			}
		}
	}
	existingByIndex := make(map[string]map[string]HitRow, len(idsToFetchByIndex))
	initialExistingByIndex := make(map[string]map[string]HitRow, len(idsToFetchByIndex))
	extTombstoneByIndex := make(map[string]map[string]int64, len(idsToFetchByIndex))
	fetchErrByIndex := make(map[string]error)
	for idxName, ids := range idsToFetchByIndex {
		idxSchema := s.getOrCompileReadOnlySchema(r.Context(), idxName)
		_ = s.coalescer.FlushTableIfAnyDocPending(r.Context(), idxSchema.DorisTable, ids)
		tombMap := make(map[string]int64)
		for _, id := range ids {
			if extVer, hasExt := s.getDocExternalTombstone(idxName, id); hasExt {
				tombMap[id] = extVer
			}
		}
		extTombstoneByIndex[idxName] = tombMap
		if m, err := s.backend.GetDocsByIDs(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, ids); err != nil {
			if !isDorisMissingTableErrorR72(err) {
				fetchErrByIndex[idxName] = err
			}
		} else {
			initCopy := make(map[string]HitRow, len(m))
			for id, hr := range m {
				if rt := s.getDocRouting(idxName, id); rt != "" {
					hr.Routing = rt
				}
				hr.SeqNo = s.getDocSeqNo(idxName, id, hr.Version)
				hr.HasSeqNo = true
				m[id] = hr
				initCopy[id] = hr
			}
			existingByIndex[idxName] = m
			initialExistingByIndex[idxName] = initCopy
		}
	}

	checkedTSDBIDs := make(map[string]map[string]bool)
	tsdbIDsByIdx := make(map[string][]string)
	tsdbSchemaByIdx := make(map[string]*schema.IndexSchema)
	for opIdx, op := range ops {
		if opErrStatus[opIdx] != 0 || op.ParseErr != "" || op.Index == "" || (op.Action != "index" && op.Action != "create") {
			continue
		}
		tIdx, _, wErr := s.resolveWriteIndexWithFilter(op.Index)
		if wErr != nil || tIdx == "" || s.isIndexClosed(tIdx) {
			continue
		}
		sc := preEvolvedBatchSchemas[tIdx]
		if sc == nil {
			sc = s.getOrCompileReadOnlySchema(r.Context(), tIdx)
		}
		if sc == nil || sc.IndexMode != "time_series" {
			continue
		}
		explicitOpID := ""
		if hadExplicitID[opIdx] {
			explicitOpID = op.ID
		}
		opRouting := strings.TrimSpace(op.Routing)
		if opRouting == "" {
			opRouting = strings.TrimSpace(r.URL.Query().Get("routing"))
		}
		tsID, _, tsSt, _, _ := s.prepareTSDBDocWriteR61CRUD(sc, tIdx, explicitOpID, opRouting, op.Source)
		if tsSt != 0 || tsID == "" {
			continue
		}
		if _, cached := existingByIndex[tIdx][tsID]; cached {
			continue
		}
		if checkedTSDBIDs[tIdx] == nil {
			checkedTSDBIDs[tIdx] = make(map[string]bool)
		}
		if checkedTSDBIDs[tIdx][tsID] {
			continue
		}
		checkedTSDBIDs[tIdx][tsID] = true
		tsdbIDsByIdx[tIdx] = append(tsdbIDsByIdx[tIdx], tsID)
		tsdbSchemaByIdx[tIdx] = sc
	}
	for tIdx, tsIDs := range tsdbIDsByIdx {
		sc := tsdbSchemaByIdx[tIdx]
		if sc == nil || len(tsIDs) == 0 {
			continue
		}
		_ = s.coalescer.FlushTableIfAnyDocPending(r.Context(), sc.DorisTable, tsIDs)
		if m, err := s.backend.GetDocsByIDs(s.pointLookupCtxR79(r.Context(), sc), sc.DorisDB, sc.DorisTable, tsIDs); err == nil {
			if len(m) > 0 {
				if existingByIndex[tIdx] == nil {
					existingByIndex[tIdx] = make(map[string]HitRow, len(m))
				}
				if initialExistingByIndex[tIdx] == nil {
					initialExistingByIndex[tIdx] = make(map[string]HitRow, len(m))
				}
				for id, hr := range m {
					if rt := s.getDocRouting(tIdx, id); rt != "" {
						hr.Routing = rt
					}
					hr.SeqNo = s.getDocSeqNo(tIdx, id, hr.Version)
					hr.HasSeqNo = true
					existingByIndex[tIdx][id] = hr
					initialExistingByIndex[tIdx][id] = hr
				}
			}
		} else if !isDorisMissingTableErrorR72(err) {
			delete(checkedTSDBIDs, tIdx)
		}
	}

	type pendingBulkRow struct {
		id             string
		ver            int64
		deleted        bool
		routing        string
		source         json.RawMessage
		preShredded    []byte
		schemaCompiled *schema.IndexSchema
	}
	type pendingDocMetaOp struct {
		indexName      string
		docID          string
		ver            int64
		seqNo          int64
		deleted        bool
		isExternal     bool
		overwrittenSrc []byte
	}
	schemaByTable := make(map[string]*schema.IndexSchema)
	finalRowByTableAndID := make(map[string]map[string]pendingBulkRow)
	rowOrderByTable := make(map[string][]string)
	physDeleteByTable := make(map[string]map[string]bool)
	var pendingMetaOps []pendingDocMetaOp
	itemIndicesByTable := make(map[string][]int)
	itemIndicesByTableAndID := make(map[string]map[string][]int)
	failedBulkDocsByTable := make(map[string]map[string]bool)
	failedBulkTables := make(map[string]bool)
	recordTableRow := func(sc *schema.IndexSchema, row pendingBulkRow, needsPhysDel bool) {
		tbl := sc.DorisTable
		schemaByTable[tbl] = sc
		if finalRowByTableAndID[tbl] == nil {
			finalRowByTableAndID[tbl] = make(map[string]pendingBulkRow)
		}
		if _, seen := finalRowByTableAndID[tbl][row.id]; !seen {
			rowOrderByTable[tbl] = append(rowOrderByTable[tbl], row.id)
		}
		finalRowByTableAndID[tbl][row.id] = row
		if needsPhysDel || row.deleted {
			if physDeleteByTable[tbl] == nil {
				physDeleteByTable[tbl] = make(map[string]bool)
			}
			physDeleteByTable[tbl][row.id] = true
		}
	}

	pendingRouting := make(map[string]map[string]string)
	setPendingRouting := func(idxName, docID, rVal string) {
		if idxName == "" || docID == "" {
			return
		}
		if pendingRouting[idxName] == nil {
			pendingRouting[idxName] = make(map[string]string)
		}
		pendingRouting[idxName][docID] = rVal
	}
	getPendingOrStoredRouting := func(idxName, docID string) string {
		if m, ok := pendingRouting[idxName]; ok {
			if rVal, has := m[docID]; has {
				return rVal
			}
		}
		return s.getDocRouting(idxName, docID)
	}
	docMatchesBulkRouting := func(idxName, docID, reqRt string) bool {
		if strings.TrimSpace(reqRt) == "" && s.isTimeSeriesIndexR63(idxName) {
			return true
		}
		numShards, _, _ := s.getIndexShardAndReplicaCounts(idxName)
		storedRt := getPendingOrStoredRouting(idxName, docID)
		if numShards > 1 {
			docShard := s.shardForDocRoutingRound60(idxName, docID, storedRt)
			reqTrim := strings.TrimSpace(reqRt)
			if reqTrim == "" {
				return s.shardForDocRoutingRound60(idxName, docID, "") == docShard
			}
			for _, part := range strings.Split(reqTrim, ",") {
				if s.shardForDocRoutingRound60(idxName, docID, strings.TrimSpace(part)) == docShard {
					return true
				}
			}
			return false
		}
		reqRt = strings.TrimSpace(reqRt)
		if reqRt == "" {
			return true
		}
		if storedRt == "" {
			storedRt = docID
		}
		for _, part := range strings.Split(reqRt, ",") {
			if strings.TrimSpace(part) == storedRt {
				return true
			}
		}
		return false
	}
	deletedInBatch := make(map[string]bool, len(ops))
	reroutedToInBatch := make(map[string]bool, len(ops))
	refreshedIndicesInBatch := make(map[string]bool)
	for opIdx := range ops {
		if fsRedirectedOps[opIdx] && syncRefresh && fsRedirectIndex[opIdx] != "" {
			refreshedIndicesInBatch[fsRedirectIndex[opIdx]] = true
		}
	}
	batchSamplesByIdx := make(map[string][]json.RawMessage)
	batchDocTypeByIdx := make(map[string]string)
	batchDocTypeConflict := make(map[string]bool)
	reqDefaultDocType := ""
	if !s.isES8Mode(r) {
		if v, ok := r.Context().Value(legacyDocTypeCtxKey{}).(string); ok && strings.TrimSpace(v) != "" {
			reqDefaultDocType = strings.TrimSpace(v)
		}
	}
	for opIdx, op := range ops {
		if opErrStatus[opIdx] != 0 || op.ParseErr != "" || pipeErrs[opIdx] != "" || droppedOps[opIdx] || fsRedirectedOps[opIdx] {
			continue
		}
		if (op.Action == "index" || op.Action == "create") && len(op.Source) > 0 && (opIdx >= len(extBulkMetas) || len(extBulkMetas[opIdx].dynamicTemplates) == 0) {
			if tIdx, _, wErr := s.resolveWriteIndexWithFilter(op.Index); wErr == nil && !s.isIndexClosed(tIdx) {
				if blocked, _ := s.isIndexWriteBlocked(tIdx); !blocked {
					batchSamplesByIdx[tIdx] = append(batchSamplesByIdx[tIdx], op.Source)
					opDT := ""
					if opIdx < len(metaInfos) {
						opDT = strings.TrimSpace(metaInfos[opIdx].docType)
					}
					if opDT == "" {
						opDT = reqDefaultDocType
					}
					if prevDT, seenDT := batchDocTypeByIdx[tIdx]; seenDT {
						if prevDT != opDT && (prevDT != "" || opDT != "_doc") && (prevDT != "_doc" || opDT != "") {
							batchDocTypeConflict[tIdx] = true
						}
					} else {
						batchDocTypeByIdx[tIdx] = opDT
					}
				}
			}
		}
	}
	for tIdx, bSamples := range batchSamplesByIdx {
		if preEvolvedBatchSchemas[tIdx] != nil {
			continue
		}
		if len(bSamples) > 1 && !batchDocTypeConflict[tIdx] {
			if roSem := s.getOrCompileReadOnlySchema(r.Context(), tIdx); indexHasSemanticTextFieldsR69(roSem) {
				continue
			}
			rBatch := r
			if dt := batchDocTypeByIdx[tIdx]; dt != "" {
				rBatch = withLegacyDocType(r, dt)
			}
			if evolved, evErr := s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), rBatch, tIdx, bSamples); evErr == nil && evolved != nil {
				preEvolvedBatchSchemas[tIdx] = evolved
			}
		}
	}
	var items []map[string]any
	hasErrors := false
	pendingSeqPersist := make(map[string]int64)
	bulkSeqCursorByIndex := make(map[string]int64)
	bulkSeqRemainingByIndex := make(map[string]int64)
	bulkOpCountByIndex := make(map[string]int64, len(ops))
	for _, preOp := range ops {
		if preOp.Index != "" {
			bulkOpCountByIndex[preOp.Index]++
		}
	}
	var pendingUnrefreshedOps []unrefreshedDocBatchEntryR96
	bulkDLSCache := make(map[[3]string]*esast.Query)

	for opIdx, op := range ops {
		docType := ""
		if opIdx < len(metaInfos) {
			docType = metaInfos[opIdx].docType
		}
		if docType == "" && !s.isES8Mode(r) {
			if v, ok := r.Context().Value(legacyDocTypeCtxKey{}).(string); ok && strings.TrimSpace(v) != "" {
				docType = strings.TrimSpace(v)
			}
		}
		appendBulkErrItem := func(idxStr string, idVal any, status int, eType, eReason string) {
			hasErrors = true
			errObj := map[string]any{
				"type":   eType,
				"reason": eReason,
			}
			if (eType == "mapper_parsing_exception" || eType == "document_parsing_exception") && strings.Contains(eReason, "cannot be stored in nanosecond resolution") {
				if idx := strings.Index(eReason, "date["); idx >= 0 {
					errObj["caused_by"] = map[string]any{
						"type":   "illegal_argument_exception",
						"reason": eReason[idx:],
					}
				}
			}
			itemMap := map[string]any{
				"_index": idxStr,
				"_id":    idVal,
				"status": status,
				"error":  errObj,
			}
			s.applyDocTypeFieldRound60(itemMap, r, docType)
			formatBulkFailedItemWithPipelinesRound61(itemMap, listExecutedPipelines, executedPipelinesByOp[opIdx])
			items = append(items, map[string]any{op.Action: itemMap})
		}
		appendBulkSuccessItem := func(itemMap map[string]any, isDelete bool) {
			s.applyDocTypeFieldRound60(itemMap, r, docType)
			if listExecutedPipelines && !isDelete {
				execList := executedPipelinesByOp[opIdx]
				if execList == nil {
					execList = []string{}
				}
				itemMap["executed_pipelines"] = execList
			}
			items = append(items, map[string]any{op.Action: itemMap})
		}

		origOpIdx := origOpIndices[opIdx]
		if origOpIdx == "" {
			origOpIdx = op.Index
		}
		if fsRedirectedOps[opIdx] {
			_, fsRep, _ := s.getIndexShardAndReplicaCounts(fsRedirectIndex[opIdx])
			fsItem := map[string]any{
				"_index":         fsRedirectIndex[opIdx],
				"_id":            fsRedirectID[opIdx],
				"_version":       1,
				"result":         "created",
				"forced_refresh": immediateForced,
				"_shards":        map[string]any{"total": 1 + fsRep, "successful": 1, "failed": 0},
				"_seq_no":        fsRedirectSeq[opIdx],
				"_primary_term":  1,
				"status":         http.StatusCreated,
			}
			appendBulkSuccessItem(fsItem, false)
			continue
		}
		if opIdx < len(metaInfos) {
			if metaInfos[opIdx].missingID {
				appendBulkErrItem(origOpIdx, nil, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
				continue
			}
			if metaInfos[opIdx].explicitEmptyID {
				appendBulkErrItem(origOpIdx, "", http.StatusBadRequest, "illegal_argument_exception", "if _id is specified it must not be empty")
				continue
			}
		}
		reqAlias := urlRequireAlias
		if op.RequireAlias != nil {
			reqAlias = *op.RequireAlias
		}
		if opErrStatus[opIdx] != 0 {
			errIdx := op.Index
			if errIdx == "" {
				errIdx = origOpIdx
			}
			var errID any = op.ID
			if op.AutoGeneratedID {
				errID = nil
			}
			appendBulkErrItem(errIdx, errID, opErrStatus[opIdx], opErrType[opIdx], opErrReason[opIdx])
			continue
		}
		if reqAlias {
			if st, et, er := s.validateRequireAliasForWriteRound60(r.Context(), op.Index); st != 0 {
				appendBulkErrItem(op.Index, op.ID, st, et, er)
				continue
			}
		}
		if !op.AutoGeneratedID && op.ID != "" {
			if st, et, er := validateDocIDByteLimitR61CRUD(op.ID); st != 0 {
				appendBulkErrItem(op.Index, op.ID, st, et, er)
				continue
			}
		}
		vtLower := strings.ToLower(strings.TrimSpace(op.VersionType))
		if op.Action == "create" && strings.HasPrefix(vtLower, "external") {
			appendBulkErrItem(op.Index, op.ID, http.StatusBadRequest, "action_request_validation_exception",
				"Validation Failed: 1: create operations only support internal versioning. use index instead;")
			continue
		}
		wMetaLoop2 := resolveBulkWriteMeta(op.Index)
		targetIndex, opAliasFilter, writeErr := wMetaLoop2.targetIndex, wMetaLoop2.aliasFilter, wMetaLoop2.writeErr
		if writeErr != nil {
			targetIndex = op.Index
		} else {
			if wMetaLoop2.isClosed {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", targetIndex))
				continue
			}
			if wMetaLoop2.isBlocked {
				appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "cluster_block_exception", wMetaLoop2.blockReason)
				continue
			}
		}
		rbacKey := [3]string{op.Index, targetIndex, op.Action}
		rbacOK, rbacCached := bulkRBACCache[rbacKey]
		if !rbacCached {
			privs := bulkItemPrivsR68(op.Action)
			rbacOK = s.checkItemRBACR68(r, op.Index, privs) || (targetIndex != op.Index && s.checkItemRBACR68(r, targetIndex, privs))
			bulkRBACCache[rbacKey] = rbacOK
		}
		if !rbacOK {
			appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/bulk] is unauthorized for index [%s]", targetIndex))
			continue
		}
		if fErr := fetchErrByIndex[targetIndex]; fErr != nil {
			appendBulkErrItem(targetIndex, op.ID, http.StatusInternalServerError, "doris_query_exception", fErr.Error())
			continue
		}
		_, numReplicas, _ := s.getIndexShardAndReplicaCounts(targetIndex)
		shardsMeta := map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0}

		reqRouting := op.Routing
		if reqRouting == "" {
			reqRouting = urlRouting
		}
		var effRouting string
		if pipedOps[opIdx] {
			effRawOpIdx := origOpIdx
			if op.Index != "" {
				effRawOpIdx = op.Index
			}
			effRouting = s.resolveEffectiveWriteRouting(effRawOpIdx, targetIndex, "", pipeRoutings[opIdx])
		} else {
			effRouting = s.resolveEffectiveWriteRouting(origOpIdx, targetIndex, reqRouting, pipeRoutings[opIdx])
		}
		if pipeErrs[opIdx] != "" {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, ingestErrorType(errors.New(pipeErrs[opIdx])), pipeErrs[opIdx])
			continue
		}
		if op.ParseErr != "" {
			errType := "mapper_parsing_exception"
			if writeErr != nil {
				errType = "illegal_argument_exception"
			}
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, errType, op.ParseErr)
			continue
		}
		if writeErr != nil {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
			continue
		}

		if droppedOps[opIdx] {
			dropItem := map[string]any{
				"_index":         targetIndex,
				"_id":            op.ID,
				"_version":       -1,
				"result":         "noop",
				"forced_refresh": false,
				"_shards":        shardsMeta,
				"_seq_no":        -1,
				"_primary_term":  1,
				"status":         http.StatusOK,
			}
			if effRouting != "" {
				dropItem["_routing"] = effRouting
			}
			appendBulkSuccessItem(dropItem, false)
			continue
		}

		roSchema := s.getOrCompileReadOnlySchema(r.Context(), targetIndex)
		targetIsDS := s.isDataStream(op.Index)
		if targetIsDS && (op.Action == "index" || op.Action == "create") {
			isExplicitIdxAction := op.Action == "index" && (hadExplicitID[opIdx] || (opIdx < len(extBulkMetas) && extBulkMetas[opIdx].explicitOpType == "index"))
			if isExplicitIdxAction {
				appendBulkErrItem(op.Index, op.ID, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
				continue
			}
			tsMs, tsSt, tsET, tsER, tsCaused := validateDataStreamWriteTimestampR62Search(op.Source, roSchema)
			if tsSt != 0 {
				var explicitIDForFS string
				if hadExplicitID[opIdx] {
					explicitIDForFS = op.ID
				}
				if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
					r.Context(), op.Index, explicitIDForFS, op.Source, tsET, tsER, executedPipelinesByOp[opIdx], syncRefresh, s.isES8Mode(r), false,
				); okFS {
					_, fsRep, _ := s.getIndexShardAndReplicaCounts(fsBacking)
					if syncRefresh {
						refreshedIndicesInBatch[fsBacking] = true
					}
					appendBulkSuccessItem(map[string]any{
						"_index":         fsBacking,
						"_id":            fsID,
						"_version":       1,
						"result":         "created",
						"forced_refresh": immediateForced,
						"_shards":        map[string]any{"total": 1 + fsRep, "successful": 1, "failed": 0},
						"_seq_no":        fsSeq,
						"_primary_term":  1,
						"status":         http.StatusCreated,
					}, false)
					continue
				}
				errObj := map[string]any{"type": tsET, "reason": tsER}
				if tsCaused != nil {
					errObj["caused_by"] = tsCaused
				}
				hasErrors = true
				var errID any = op.ID
				if op.AutoGeneratedID {
					errID = nil
				}
				itemMap := map[string]any{
					"_index": targetIndex,
					"_id":    errID,
					"status": tsSt,
					"error":  errObj,
				}
				s.applyDocTypeFieldRound60(itemMap, r, docType)
				formatBulkFailedItemWithPipelinesRound61(itemMap, listExecutedPipelines, executedPipelinesByOp[opIdx])
				items = append(items, map[string]any{op.Action: itemMap})
				continue
			}
			s.recordMaxDataStreamTimestampR62Search(op.Index, tsMs)
		} else if targetIsDS && (op.Action == "update" || op.Action == "delete") {
			appendBulkErrItem(op.Index, op.ID, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
			continue
		}
		effBulkDocType := "_doc"
		if !s.isES8Mode(r) {
			var tSt int
			var tET, tER string
			effBulkDocType, tSt, tET, tER = s.validateTypedDocWriteR61CRUD(r, targetIndex, docType)
			if tSt != 0 && op.Action != "delete" {
				appendBulkErrItem(targetIndex, op.ID, tSt, tET, tER)
				continue
			}
		}
		if op.Action == "update" && roSchema != nil && roSchema.IndexMode == "time_series" {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("update is not supported because the destination index [%s] is in time series mode", targetIndex))
			continue
		}
		if op.Action == "delete" && roSchema != nil && roSchema.IndexMode == "time_series" {
			if tsSt, tsET, tsER := validateTSDBReadDocParamsR63(roSchema, targetIndex, op.ID, reqRouting); tsSt != 0 {
				appendBulkErrItem(targetIndex, op.ID, tsSt, tsET, tsER)
				continue
			}
			if vErr := schema.ValidateTSDBDocID(op.ID, targetIndex); vErr != nil {
				et, er := splitSchemaErrorPrefixR61CRUD(vErr, "illegal_argument_exception")
				appendBulkErrItem(targetIndex, op.ID, http.StatusNotFound, et, er)
				continue
			}
		}
		var preEvolvedSchema *schema.IndexSchema
		isTSDBBulkOp := false
		if (op.Action == "index" || op.Action == "create") && roSchema != nil && roSchema.IndexMode == "time_series" {
			isTSDBBulkOp = true
			if cachedSchema, hasCached := preEvolvedBatchSchemas[targetIndex]; hasCached && cachedSchema != nil {
				preEvolvedSchema = cachedSchema
			} else {
				var mErr error
				rOp := r
				if docType != "" {
					rOp = withLegacyDocType(r, docType)
				}
				preEvolvedSchema, mErr = s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), rOp, targetIndex, []json.RawMessage{op.Source})
				if mErr != nil {
					appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, mappingOrShredErrorTypeRound59(mErr), mErr.Error())
					continue
				}
			}
			explicitOpID := ""
			if hadExplicitID[opIdx] {
				explicitOpID = op.ID
			}
			tsID, tsRHash, tsSt, tsET, tsER := s.prepareTSDBDocWriteR61CRUD(preEvolvedSchema, targetIndex, explicitOpID, reqRouting, op.Source)
			if tsSt != 0 {
				var errID any = op.ID
				if !hadExplicitID[opIdx] {
					errID = nil
				}
				appendBulkErrItem(targetIndex, errID, tsSt, tsET, tsER)
				continue
			}
			op.ID = tsID
			op.AutoGeneratedID = false
			effRouting = tsRHash
			roSchema = preEvolvedSchema
			if _, cached := existingByIndex[targetIndex][op.ID]; !cached && !checkedTSDBIDs[targetIndex][op.ID] {
				if dbHit, dbFound, dbErr := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), preEvolvedSchema), preEvolvedSchema.DorisDB, preEvolvedSchema.DorisTable, op.ID); dbErr == nil && dbFound && dbHit != nil {
					if existingByIndex[targetIndex] == nil {
						existingByIndex[targetIndex] = make(map[string]HitRow)
					}
					if initialExistingByIndex[targetIndex] == nil {
						initialExistingByIndex[targetIndex] = make(map[string]HitRow)
					}
					if rt := s.getDocRouting(targetIndex, op.ID); rt != "" {
						dbHit.Routing = rt
					}
					dbHit.SeqNo = s.getDocSeqNo(targetIndex, op.ID, dbHit.Version)
					dbHit.HasSeqNo = true
					existingByIndex[targetIndex][op.ID] = *dbHit
					initialExistingByIndex[targetIndex][op.ID] = *dbHit
				}
			}
		}

		var cachedUpdReq painless.UpdateRequest
		var cachedUpdErr error
		var cachedUpdParsed bool
		parseCachedUpd := func() (*painless.UpdateRequest, error) {
			if !cachedUpdParsed {
				cachedUpdParsed = true
				cachedUpdErr = json.Unmarshal(op.Source, &cachedUpdReq)
			}
			return &cachedUpdReq, cachedUpdErr
		}
		canDeferUpdateRouting := false
		if op.Action == "update" && len(op.Source) > 0 {
			if updCheck, uErr := parseCachedUpd(); uErr == nil && updCheck.Script != nil && strings.Contains(updCheck.Script.Source, "_routing") {
				canDeferUpdateRouting = true
			}
		}
		if s.isRoutingRequired(roSchema) && effRouting == "" && !canDeferUpdateRouting {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, targetIndex, op.ID))
			continue
		}

		if op.Action == "create" || (isTSDBBulkOp && targetIsDS) {
			if exHit, exists := existingByIndex[targetIndex][op.ID]; exists {
				appendBulkErrItem(targetIndex, op.ID, http.StatusConflict, "version_conflict_engine_exception",
					s.formatTSDBVersionConflictReasonR63(roSchema, targetIndex, op.ID, op.Source, exHit.Version))
				continue
			}
		}

		existingBeforeOp, wasExistingBeforeOp := existingByIndex[targetIndex][op.ID]
		if (op.Action == "delete" || op.Action == "update") && wasExistingBeforeOp && !docMatchesBulkRouting(targetIndex, op.ID, effRouting) {
			wasExistingBeforeOp = false
		}
		// On update without upsert, check document existence (404) BEFORE OCC (409).
		if op.Action == "update" && len(op.Source) > 0 && !wasExistingBeforeOp {
			if updPre, uErr := parseCachedUpd(); uErr == nil {
				docAsUpsert := updPre.DocAsUpsert
				if op.DocAsUpsert != nil && !docAsUpsert {
					docAsUpsert = *op.DocAsUpsert
				}
				if (!docAsUpsert || updPre.Doc == nil) && updPre.Upsert == nil && !updPre.ScriptedUpsert &&
					(updPre.Doc != nil || (updPre.Script != nil && strings.TrimSpace(updPre.Script.Source) != "")) {
					appendBulkErrItem(targetIndex, op.ID, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", op.ID))
					continue
				}
			}
		}
		opReq := r
		if op.Index != "" {
			opReq = r.WithContext(withRequestedTargetCtxR71(r.Context(), op.Index))
		}
		dlsKey := [3]string{op.Index, targetIndex, op.Action}
		opDLSFilter, dlsCached := bulkDLSCache[dlsKey]
		if !dlsCached {
			switch op.Action {
			case "delete":
				opDLSFilter = s.applyDynamicDLSFiltersWithPrivsR72(opReq, []string{targetIndex}, nil, []string{"delete", "write", "manage", "all", "read"})[targetIndex]
			case "update":
				opDLSFilter = s.applyDynamicDLSFiltersWithPrivsR72(opReq, []string{targetIndex}, nil, []string{"write", "index", "create_doc", "manage", "all", "read"})[targetIndex]
			case "index", "create":
				opDLSFilter = s.applyDynamicDLSFiltersWithPrivsR72(opReq, []string{targetIndex}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"})[targetIndex]
			}
			bulkDLSCache[dlsKey] = opDLSFilter
		}
		docFoundForOCC := wasExistingBeforeOp &&
			(opAliasFilter == nil || s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingBeforeOp.Source, opAliasFilter)) &&
			(opDLSFilter == nil || s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingBeforeOp.Source, opDLSFilter))
		var curVerForOCC int64
		var curSeqForOCC int64
		if docFoundForOCC {
			curVerForOCC = existingBeforeOp.Version
			curSeqForOCC = existingBeforeOp.SeqNo
		} else if !wasExistingBeforeOp && strings.HasPrefix(vtLower, "external") {
			if extVer, hasExt := extTombstoneByIndex[targetIndex][op.ID]; hasExt {
				docFoundForOCC = true
				curVerForOCC = extVer
			}
		}
		if op.Action == "update" && strings.HasPrefix(vtLower, "external") {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "action_request_validation_exception",
				fmt.Sprintf("Validation Failed: 1: version types [external, external_gt, external_gte] are not supported by update, got [%s];", op.VersionType))
			continue
		}
		assignedVer, hasAssignedVer, occStatus, occType, occReason := validateOCCWithSeqNo(op.ID, docFoundForOCC, curVerForOCC, curSeqForOCC, op.IfSeqNo, op.IfPrimaryTerm, op.Version, op.VersionType)
		if occType != "" {
			appendBulkErrItem(targetIndex, op.ID, occStatus, occType, occReason)
			continue
		}

		if (op.Action == "index" || op.Action == "create") && opAliasFilter != nil {
			if op.Action == "index" {
				if existingHit, exists := existingByIndex[targetIndex][op.ID]; exists && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opAliasFilter) {
					appendBulkErrItem(targetIndex, op.ID, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", op.ID))
					continue
				}
			}
			if !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, op.Source, opAliasFilter) {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("document [%s] does not match alias filter for write alias [%s]", op.ID, op.Index))
				continue
			}
		}
		if (op.Action == "index" || op.Action == "create") && opDLSFilter != nil {
			if op.Action == "index" {
				if existingHit, exists := existingByIndex[targetIndex][op.ID]; exists && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opDLSFilter) {
					appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/bulk] is unauthorized for document [%s]", op.ID))
					continue
				}
			}
			if !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, op.Source, opDLSFilter) {
				appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/bulk] is unauthorized for document [%s]", op.ID))
				continue
			}
		}

		deleted := op.Action == "delete"
		if deleted {
			existingHit, found := existingByIndex[targetIndex][op.ID]
			if reroutedToInBatch[targetIndex+"\x00"+op.ID] {
				if initHit, initOK := initialExistingByIndex[targetIndex][op.ID]; initOK {
					existingHit = initHit
					found = true
				}
			}
			if found && !docMatchesBulkRouting(targetIndex, op.ID, effRouting) {
				found = false
			}
			if !found ||
				(opAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opAliasFilter)) ||
				(opDLSFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opDLSFilter)) {
				nfVer := int64(1)
				nfSeq := int64(0)
				if hasAssignedVer {
					nfVer = assignedVer
					nfSeq = s.allocIndexSeqNo(r.Context(), targetIndex)
					if extTombstoneByIndex[targetIndex] == nil {
						extTombstoneByIndex[targetIndex] = make(map[string]int64)
					}
					extTombstoneByIndex[targetIndex][op.ID] = assignedVer
					pendingMetaOps = append(pendingMetaOps, pendingDocMetaOp{
						indexName:  targetIndex,
						docID:      op.ID,
						ver:        assignedVer,
						seqNo:      nfSeq,
						deleted:    true,
						isExternal: true,
					})
				}
				nfItem := map[string]any{
					"_index":         targetIndex,
					"_id":            op.ID,
					"_version":       nfVer,
					"result":         "not_found",
					"forced_refresh": false,
					"_shards":        shardsMeta,
					"_seq_no":        nfSeq,
					"_primary_term":  1,
					"status":         http.StatusNotFound,
				}
				if effRouting != "" {
					nfItem["_routing"] = effRouting
				}
				appendBulkSuccessItem(nfItem, true)
				continue
			}
			existingBeforeOp = existingHit
			wasExistingBeforeOp = true
		}
		sourceToShred := op.Source
		updateResult := ""
		var bulkUpdateSF *esast.SourceFilter

		if op.Action == "update" {
			if uSt, uET, uER := validateUpdateBodyFieldsR61CRUD(op.Source); uSt != 0 {
				appendBulkErrItem(targetIndex, op.ID, uSt, uET, uER)
				continue
			}
			if isIndexSourceDisabledRound59(roSchema) {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "document_source_missing_exception", fmt.Sprintf("_source is disabled for [%s]", targetIndex))
				continue
			}
			if indexHasSemanticTextFieldsR69(roSchema) {
				var rawUpdMap map[string]any
				if json.Unmarshal(op.Source, &rawUpdMap) == nil && rawUpdMap != nil {
					if _, hasScript := rawUpdMap["script"]; hasScript {
						st, et, er := checkUpdateScriptRejectSemanticTextR69(roSchema, true)
						appendBulkErrItem(targetIndex, op.ID, st, et, er)
						continue
					}
				}
			}
			updPtr, err := parseCachedUpd()
			if err != nil {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "mapper_parsing_exception", err.Error())
				continue
			}
			upd := *updPtr
			if op.DocAsUpsert != nil && !upd.DocAsUpsert {
				upd.DocAsUpsert = *op.DocAsUpsert
			}
			if op.DetectNoop != nil && upd.DetectNoop == nil {
				upd.DetectNoop = op.DetectNoop
			}
			s.resolvePainlessScriptSpecFromRaw(&upd.Script, op.Source)
			if upd.Doc == nil && (upd.Script == nil || strings.TrimSpace(upd.Script.Source) == "") {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: script or doc is missing;")
				continue
			}
			var updMeta struct {
				Source         *esast.SourceFilter `json:"_source,omitempty"`
				SourceIncludes any                 `json:"_source_includes,omitempty"`
				SourceExcludes any                 `json:"_source_excludes,omitempty"`
			}
			_ = json.Unmarshal(op.Source, &updMeta)
			bulkUpdateSF = updMeta.Source
			if bulkUpdateSF == nil {
				bulkUpdateSF = op.SourceFilter
			}
			if bulkUpdateSF == nil {
				bulkUpdateSF = extractURLSourceFilter(r)
			}
			bulkUpdateSF = mergeMGetSourceFilter(bulkUpdateSF, op.SourceIncludes, op.SourceExcludes)
			bulkUpdateSF = mergeMGetSourceFilter(bulkUpdateSF, updMeta.SourceIncludes, updMeta.SourceExcludes)
			existingHit, found := existingByIndex[targetIndex][op.ID]
			if reroutedToInBatch[targetIndex+"\x00"+op.ID] {
				if initHit, initOK := initialExistingByIndex[targetIndex][op.ID]; initOK {
					existingHit = initHit
					found = true
				}
			}
			if found && !docMatchesBulkRouting(targetIndex, op.ID, effRouting) {
				found = false
			}
			if found && opAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opAliasFilter) {
				if upd.DocAsUpsert || upd.Upsert != nil || upd.ScriptedUpsert {
					appendBulkErrItem(targetIndex, op.ID, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", op.ID))
					continue
				}
				appendBulkErrItem(targetIndex, op.ID, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", op.ID))
				continue
			}
			if found && opDLSFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, existingHit.Source, opDLSFilter) {
				if upd.DocAsUpsert || upd.Upsert != nil || upd.ScriptedUpsert {
					appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/update] is unauthorized for document [%s]", op.ID))
					continue
				}
				appendBulkErrItem(targetIndex, op.ID, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", op.ID))
				continue
			}
			if !found && (!upd.DocAsUpsert || upd.Doc == nil) && upd.Upsert == nil && !upd.ScriptedUpsert {
				appendBulkErrItem(targetIndex, op.ID, http.StatusNotFound, "document_missing_exception", fmt.Sprintf("[%s]: document missing", op.ID))
				continue
			}
			if effRouting == "" && found {
				effRouting = getPendingOrStoredRouting(targetIndex, op.ID)
			}
			if upd.Script != nil && len(s.effectiveFLSRulesForTargetsR73(r, []string{targetIndex}, targetIndex)) > 0 {
				appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", "scripted bulk updates are unauthorized when field-level security is active on ["+targetIndex+"]")
				continue
			}
			var baseSrc json.RawMessage
			upd.MetaID = op.ID
			upd.MetaIndex = targetIndex
			upd.MetaRouting = effRouting
			if found {
				baseSrc = existingHit.Source
				upd.MetaVersion = existingHit.Version
			} else {
				upd.MetaVersion = 1
			}
			var rawBulkSemUpdDocR69 map[string]any
			if upd.Doc != nil && indexHasSemanticTextFieldsR69(roSchema) {
				if ctSt, ctET, ctER := validateBulkUpdateCopyToCompletenessR69(roSchema, upd.Doc); ctSt != 0 {
					appendBulkErrItem(targetIndex, op.ID, ctSt, ctET, ctER)
					continue
				}
				rawBulkSemUpdDocR69 = upd.Doc
				upd.Doc = expandDottedKeysInMapR69(upd.Doc)
			}
			if found && upd.Script != nil {
				upd.DisallowUpdateCreateOp = true
			}
			merged, opRes, err := applyUpdateDocWithFieldsAPIR61CRUD(baseSrc, &upd, found, s.isRoutingRequired(roSchema), false, s.isES8Mode(r))
			if err != nil {
				errMsg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), "illegal_argument_exception: "), "routing_missing_exception: ")
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, updateScriptErrorType(err), errMsg)
				continue
			}
			effRouting = strings.TrimSpace(upd.MetaRouting)
			if s.isRoutingRequired(roSchema) && effRouting == "" {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "routing_missing_exception", formatRoutingMissingReasonR61CRUD(s, r, targetIndex, op.ID))
				continue
			}
			if !found && opRes == "deleted" {
				opRes = "noop"
				merged = nil
			}
			if opRes != "deleted" && len(merged) > 0 && indexHasSemanticTextFieldsR69(roSchema) {
				updDocMap := rawBulkSemUpdDocR69
				if updDocMap == nil && !found && len(upd.Upsert) > 0 {
					updDocMap = upd.Upsert
				}
				var nextSemSc *schema.IndexSchema
				var semRecomp bool
				var semSt int
				var semET, semER string
				merged, nextSemSc, semRecomp, semSt, semET, semER = s.processSemanticTextForUpdateR69(r.Context(), r, targetIndex, roSchema, updDocMap, merged)
				if semSt != 0 {
					appendBulkErrItem(targetIndex, op.ID, semSt, semET, semER)
					continue
				}
				if nextSemSc != nil {
					roSchema = nextSemSc
				}
				if semRecomp && opRes == "noop" {
					if found {
						opRes = "updated"
					} else {
						opRes = "created"
					}
				}
			}
			var prePiped bool
			var prePipedDoc json.RawMessage
			var preNextIdx, preNextID, preUpdPipeRouting string
			var preDropped bool
			if opRes == "noop" && len(merged) > 0 {
				pipeInputIdx := op.Index
				if pipeInputIdx == "" {
					pipeInputIdx = targetIndex
				}
				if s.resolveEffectivePipeline(pipeInputIdx, op.Pipeline, defaultPipeline) != "" || s.resolveFinalPipeline(pipeInputIdx) != "" {
					pStart := time.Now()
					effUpdPipe := op.Pipeline
					if effUpdPipe == "" {
						effUpdPipe = defaultPipeline
					}
					upIngRes, upSt, upET, upER := s.applyBulkUpsertIngestRound61(pipeInputIdx, op.ID, effUpdPipe, effRouting, merged, reqAlias)
					ingestDur += time.Since(pStart)
					hasAnyIngestPipeline = true
					executedPipelinesByOp[opIdx] = upIngRes.ExecutedPipelines
					if upSt != 0 {
						appendBulkErrItem(targetIndex, op.ID, upSt, upET, upER)
						continue
					}
					prePipedDoc, preNextIdx, preNextID, preUpdPipeRouting, preDropped = upIngRes.Doc, upIngRes.TargetIndex, upIngRes.DocID, upIngRes.Routing, upIngRes.Dropped
					prePiped = true
					if preDropped ||
						(preNextIdx != "" && preNextIdx != pipeInputIdx && preNextIdx != targetIndex) ||
						(preNextID != "" && preNextID != op.ID) ||
						(preUpdPipeRouting != effRouting) ||
						!jsonStructurallyEqual(merged, prePipedDoc) {
						if found {
							opRes = "updated"
						} else {
							opRes = "created"
						}
					}
				}
			}
			noopVer := existingHit.Version
			if opRes != "deleted" && opRes != "noop" && len(merged) > 0 && opDLSFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, merged, opDLSFilter) {
				appendBulkErrItem(targetIndex, op.ID, http.StatusForbidden, "security_exception", fmt.Sprintf("action [indices:data/write/update] is unauthorized for document [%s]", op.ID))
				continue
			}
			if noopVer <= 0 {
				noopVer = 1
			}
			noopSeq := existingHit.SeqNo
			if !found {
				noopSeq = -1
			}
			if opRes == "noop" {
				if st := s.getOrCreateIndexLiveStats(targetIndex); st != nil {
					st.noopUpdateTotal.Add(1)
				}
				noopEntry := map[string]any{
					"_index":         targetIndex,
					"_id":            op.ID,
					"_version":       noopVer,
					"result":         "noop",
					"forced_refresh": false,
					"_shards":        shardsMeta,
					"_seq_no":        noopSeq,
					"_primary_term":  1,
					"status":         http.StatusOK,
				}
				if effRouting != "" {
					noopEntry["_routing"] = effRouting
				}
				if bulkUpdateSF != nil && !bulkUpdateSF.Disabled {
					if found && len(merged) > 0 {
						noopGet := map[string]any{"found": true}
						redactedMerged := s.applyFLSToRawDocBytesR68(opReq, targetIndex, merged)
						if filteredSrc, ok := filterDocumentSourceRound59(redactedMerged, roSchema, bulkUpdateSF); ok {
							noopGet["_source"] = filteredSrc
						}
						noopEntry["get"] = noopGet
					} else {
						noopEntry["get"] = map[string]any{
							"found": false,
						}
					}
				}
				appendBulkSuccessItem(noopEntry, false)
				continue
			}
			updateResult = opRes
			origTargetIndex := targetIndex
			origOpID := op.ID
			wasExistingBeforeOp = found
			existingBeforeOp = existingHit
			if opRes == "deleted" {
				deleted = true
				sourceToShred = merged
			} else {
				if len(merged) > 0 {
					pipeInputIdx := op.Index
					if pipeInputIdx == "" || targetIndex != origTargetIndex {
						pipeInputIdx = targetIndex
					}
					var piped json.RawMessage
					var nextIdx, nextID, updPipeRouting string
					var dropped bool
					if prePiped {
						piped, nextIdx, nextID, updPipeRouting, dropped = prePipedDoc, preNextIdx, preNextID, preUpdPipeRouting, preDropped
					} else {
						pStart := time.Now()
						effUpdPipe := op.Pipeline
						if effUpdPipe == "" {
							effUpdPipe = defaultPipeline
						}
						upIngRes, upSt, upET, upER := s.applyBulkUpsertIngestRound61(pipeInputIdx, op.ID, effUpdPipe, effRouting, merged, reqAlias)
						if len(upIngRes.ExecutedPipelines) > 0 || upSt != 0 {
							ingestDur += time.Since(pStart)
							hasAnyIngestPipeline = true
						}
						executedPipelinesByOp[opIdx] = upIngRes.ExecutedPipelines
						if upSt != 0 {
							appendBulkErrItem(targetIndex, op.ID, upSt, upET, upER)
							continue
						}
						piped, nextIdx, nextID, updPipeRouting, dropped = upIngRes.Doc, upIngRes.TargetIndex, upIngRes.DocID, upIngRes.Routing, upIngRes.Dropped
					}
					if dropped {
						dropVer := noopVer
						if !found {
							dropVer = BulkUpsertDropVersionRound62()
						}
						dropEntry := map[string]any{
							"_index":         targetIndex,
							"_id":            op.ID,
							"_version":       dropVer,
							"result":         "noop",
							"forced_refresh": false,
							"_shards":        shardsMeta,
							"_seq_no":        noopSeq,
							"_primary_term":  1,
							"status":         http.StatusOK,
						}
						if effRouting != "" {
							dropEntry["_routing"] = effRouting
						}
						if bulkUpdateSF != nil && !bulkUpdateSF.Disabled {
							if found && len(existingHit.Source) > 0 {
								dropGet := map[string]any{"found": true}
								redactedDrop := s.applyFLSToRawDocBytesR68(opReq, targetIndex, existingHit.Source)
								if filteredSrc, ok := filterDocumentSourceRound59(redactedDrop, roSchema, bulkUpdateSF); ok {
									dropGet["_source"] = filteredSrc
								}
								dropEntry["get"] = dropGet
							} else {
								dropEntry["get"] = map[string]any{
									"found": false,
								}
							}
						}
						appendBulkSuccessItem(dropEntry, false)
						continue
					}
					if nextID != "" {
						op.ID = nextID
					}
					effRawUpdIdx := origOpIdx
					if nextIdx != "" && nextIdx != pipeInputIdx {
						resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(nextIdx)
						if rErr != nil {
							appendBulkErrItem(nextIdx, op.ID, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
							continue
						}
						targetIndex = resolvedIdx
						opAliasFilter = resolvedFilter
						effRawUpdIdx = nextIdx
						_, numReplicas, _ = s.getIndexShardAndReplicaCounts(targetIndex)
						shardsMeta = map[string]any{"total": 1 + numReplicas, "successful": 1, "failed": 0}
					}
					effRouting = s.resolveEffectiveWriteRouting(effRawUpdIdx, targetIndex, "", updPipeRouting)
					if op.ID != origOpID || targetIndex != origTargetIndex {
						var destSrc json.RawMessage
						hasDest := false
						roDestSchema := s.getOrCompileReadOnlySchema(r.Context(), targetIndex)
						if destExisting, destOK := existingByIndex[targetIndex][op.ID]; destOK {
							hasDest = true
							destSrc = destExisting.Source
							existingBeforeOp = destExisting
							wasExistingBeforeOp = true
						} else if destHit, destFound, dErr := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), roDestSchema), roDestSchema.DorisDB, roDestSchema.DorisTable, op.ID); dErr == nil && destFound && destHit != nil {
							hasDest = true
							destSrc = destHit.Source
							existingBeforeOp = *destHit
							wasExistingBeforeOp = true
						} else {
							wasExistingBeforeOp = false
						}
						if hasDest && opAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, destSrc, opAliasFilter) {
							appendBulkErrItem(targetIndex, op.ID, http.StatusConflict, "version_conflict_engine_exception", fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", op.ID))
							continue
						}
					}
					merged = piped
				}
				sourceToShred = merged
				if opAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), targetIndex, op.ID, merged, opAliasFilter) {
					appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("updated document [%s] does not match alias filter for [%s]", op.ID, op.Index))
					continue
				}
				if found && (op.ID != origOpID || targetIndex != origTargetIndex) {
					reroutedToInBatch[targetIndex+"\x00"+op.ID] = true
					_, existedInitially := initialExistingByIndex[origTargetIndex][origOpID]
					if !reroutedToInBatch[origTargetIndex+"\x00"+origOpID] || !existedInitially {
						delete(reroutedToInBatch, origTargetIndex+"\x00"+origOpID)
						origSchema := s.ensureIndexSchema(r.Context(), origTargetIndex)
						tombVer := existingHit.Version + 1
						if tombVer <= 1 {
							tombVer = 2
						}
						tombSeq := s.allocIndexSeqNo(r.Context(), origTargetIndex)
						recordTableRow(origSchema, pendingBulkRow{
							id:      origOpID,
							ver:     tombVer,
							deleted: true,
						}, true)
						pendingMetaOps = append(pendingMetaOps, pendingDocMetaOp{
							indexName: origTargetIndex,
							docID:     origOpID,
							ver:       tombVer,
							seqNo:     tombSeq,
							deleted:   true,
						})
						setPendingRouting(origTargetIndex, origOpID, "")
						delete(existingByIndex[origTargetIndex], origOpID)
						deletedInBatch[origTargetIndex+"\x00"+origOpID] = true
					}
				}
			}
		}

		if !deleted && len(sourceToShred) > 0 && opIdx < len(extBulkMetas) && len(extBulkMetas[opIdx].dynamicTemplates) > 0 {
			baseSc := roSchema
			if baseSc == nil {
				baseSc = s.ensureIndexSchema(r.Context(), targetIndex)
			}
			_, dtSt, dtET, dtER := s.applyBulkActionDynamicTemplatesR62Search(r.Context(), targetIndex, op.ID, baseSc, extBulkMetas[opIdx].dynamicTemplates, sourceToShred)
			if dtSt != 0 {
				appendBulkErrItem(targetIndex, op.ID, dtSt, dtET, dtER)
				continue
			}
		}
		if !deleted && len(sourceToShred) > 0 && op.Action != "update" && indexHasSemanticTextFieldsR69(roSchema) {
			var semSt int
			var semET, semER string
			sourceToShred, _, semSt, semET, semER = s.processSemanticTextForDocR69(r.Context(), r, targetIndex, roSchema, sourceToShred)
			if semSt != 0 {
				var errID any = op.ID
				if !hadExplicitID[opIdx] {
					errID = nil
				}
				appendBulkErrItem(targetIndex, errID, semSt, semET, semER)
				continue
			}
		}
		var idxSchema *schema.IndexSchema
		if preEvolvedSchema != nil {
			idxSchema = preEvolvedSchema
		} else if !deleted && len(sourceToShred) > 0 && (op.Action == "index" || op.Action == "create") &&
			(docType == "" || (!batchDocTypeConflict[targetIndex] && docType == batchDocTypeByIdx[targetIndex])) &&
			!indexHasSemanticTextFieldsR69(roSchema) &&
			(opIdx >= len(extBulkMetas) || len(extBulkMetas[opIdx].dynamicTemplates) == 0) &&
			preEvolvedBatchSchemas[targetIndex] != nil {
			idxSchema = preEvolvedBatchSchemas[targetIndex]
		} else if !deleted && len(sourceToShred) > 0 {
			var mErr error
			rOp := r
			if docType != "" {
				rOp = withLegacyDocType(r, docType)
			}
			idxSchema, mErr = s.ensureWritableIndexSchemaWithDocsErrR61CRUD(r.Context(), rOp, targetIndex, []json.RawMessage{sourceToShred})
			if mErr != nil {
				appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, mappingOrShredErrorTypeRound59(mErr), mErr.Error())
				continue
			}
			if idxSchema != nil && idxSchema.IndexMode == "time_series" && (op.Action == "index" || op.Action == "create") {
				isTSDBBulkOp = true
				explicitOpID := ""
				if hadExplicitID[opIdx] {
					explicitOpID = op.ID
				}
				tsID, tsRHash, tsSt, tsET, tsER := s.prepareTSDBDocWriteR61CRUD(idxSchema, targetIndex, explicitOpID, reqRouting, sourceToShred)
				if tsSt != 0 {
					var errID any = op.ID
					if !hadExplicitID[opIdx] {
						errID = nil
					}
					appendBulkErrItem(targetIndex, errID, tsSt, tsET, tsER)
					continue
				}
				op.ID = tsID
				op.AutoGeneratedID = false
				effRouting = tsRHash
				if _, cached := existingByIndex[targetIndex][op.ID]; !cached && !checkedTSDBIDs[targetIndex][op.ID] {
					if dbHit, dbFound, dbErr := s.backend.GetDocByID(s.pointLookupCtxR79(r.Context(), idxSchema), idxSchema.DorisDB, idxSchema.DorisTable, op.ID); dbErr == nil && dbFound && dbHit != nil {
						if existingByIndex[targetIndex] == nil {
							existingByIndex[targetIndex] = make(map[string]HitRow)
						}
						if initialExistingByIndex[targetIndex] == nil {
							initialExistingByIndex[targetIndex] = make(map[string]HitRow)
						}
						if rt := s.getDocRouting(targetIndex, op.ID); rt != "" {
							dbHit.Routing = rt
						}
						dbHit.SeqNo = s.getDocSeqNo(targetIndex, op.ID, dbHit.Version)
						dbHit.HasSeqNo = true
						existingByIndex[targetIndex][op.ID] = *dbHit
						initialExistingByIndex[targetIndex][op.ID] = *dbHit
						wasExistingBeforeOp = true
						existingBeforeOp = *dbHit
					}
				}
				if wasExistingBeforeOp && (op.Action == "create" || targetIsDS) {
					appendBulkErrItem(targetIndex, op.ID, http.StatusConflict, "version_conflict_engine_exception",
						s.formatTSDBVersionConflictReasonR63(idxSchema, targetIndex, op.ID, sourceToShred, existingBeforeOp.Version))
					continue
				}
			}
		} else {
			idxSchema = s.ensureIndexSchema(r.Context(), targetIndex)
		}
		if effRouting == "" && s.isRoutingRequired(idxSchema) {
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]", origOpIdx, op.ID))
			continue
		}

		var nextVer int64
		if hasAssignedVer {
			nextVer = assignedVer
		} else if deleted {
			if existingBeforeOp.Version > 0 {
				nextVer = existingBeforeOp.Version + 1
			} else {
				nextVer = 2
			}
		} else if wasExistingBeforeOp {
			if existingBeforeOp.Version > 0 {
				nextVer = existingBeforeOp.Version + 1
			} else {
				nextVer = 2
			}
		} else {
			nextVer = 1
			if isTSDBBulkOp {
				if tombVer := s.getDocTombstoneVersionR63(targetIndex, op.ID); tombVer > 0 {
					nextVer = tombVer + 1
				}
			}
		}

		if !deleted {
			idxSchema = s.persistLegacyTypeCopyOnWriteR62Search(r.Context(), targetIndex, idxSchema, effBulkDocType)
		}
		// Validate ShredDocument early & persist any AutoDims lock (`F26` Copy-on-Write).
		shreddedFirst, updatedBulkSchema, shredErr := s.shredDocumentCopyOnWriteAutoDimsWithRoutingR71(r.Context(), targetIndex, idxSchema, op.ID, nextVer, deleted, sourceToShred, effRouting)
		idxSchema = updatedBulkSchema
		if shredErr != nil {
			if targetIsDS && !deleted {
				var explicitIDForFS string
				if hadExplicitID[opIdx] {
					explicitIDForFS = op.ID
				}
				if fsBacking, fsID, fsSeq, okFS := s.recordFailureStoreDocumentR62Search(
					r.Context(), op.Index, explicitIDForFS, sourceToShred, vectorOrShredErrorTypeR62Search(shredErr), shredErr.Error(), executedPipelinesByOp[opIdx], syncRefresh, s.isES8Mode(r), false,
				); okFS {
					_, fsRep, _ := s.getIndexShardAndReplicaCounts(fsBacking)
					if syncRefresh {
						refreshedIndicesInBatch[fsBacking] = true
					}
					appendBulkSuccessItem(map[string]any{
						"_index":         fsBacking,
						"_id":            fsID,
						"_version":       1,
						"result":         "created",
						"forced_refresh": immediateForced,
						"_shards":        map[string]any{"total": 1 + fsRep, "successful": 1, "failed": 0},
						"_seq_no":        fsSeq,
						"_primary_term":  1,
						"status":         http.StatusCreated,
					}, false)
					continue
				}
			}
			appendBulkErrItem(targetIndex, op.ID, http.StatusBadRequest, vectorOrShredErrorTypeForReqR62Search(shredErr, s.isES8Mode(r)), enrichMapperFieldErrorWithDocIDAndPreviewR63(trimSchemaErrorPrefixR62Search(shredErr), op.ID, sourceToShred))
			continue
		}
		if !s.isES8Mode(r) {
			recordIndexDocTypeStatsRound61(s, targetIndex, effBulkDocType, deleted)
		}

		var opSeqNo, nextSeqPersist int64
		if rem := bulkSeqRemainingByIndex[targetIndex]; rem > 0 {
			opSeqNo = bulkSeqCursorByIndex[targetIndex]
			bulkSeqCursorByIndex[targetIndex] = opSeqNo + 1
			bulkSeqRemainingByIndex[targetIndex] = rem - 1
			nextSeqPersist = opSeqNo + 1
		} else {
			reserve := bulkOpCountByIndex[targetIndex]
			if reserve <= 0 {
				reserve = 1
			}
			// Also cover alias-resolved ops where op.Index != targetIndex.
			startSeq, totalNext := s.allocIndexSeqNoBatchR96(targetIndex, reserve)
			opSeqNo = startSeq
			bulkSeqCursorByIndex[targetIndex] = startSeq + 1
			bulkSeqRemainingByIndex[targetIndex] = reserve - 1
			nextSeqPersist = totalNext
		}
		pendingSeqPersist[targetIndex] = nextSeqPersist
		initHit, wasInitialLive := initialExistingByIndex[targetIndex][op.ID]
		rtForShard := effRouting
		if deleted && rtForShard == "" {
			rtForShard = initHit.Routing
		}
		docShard := s.shardForDocRoutingRound60(targetIndex, op.ID, rtForShard)
		pendingUnrefreshedOps = append(pendingUnrefreshedOps, unrefreshedDocBatchEntryR96{
			indexName:     targetIndex,
			shard:         docShard,
			docID:         op.ID,
			existedBefore: wasInitialLive,
			prevHit:       initHit,
			refreshedNow:  syncRefresh,
		})
		if syncRefresh {
			refreshedIndicesInBatch[targetIndex] = true
		}

		isDupKeyBulkOp := needsPhysicalDeleteBeforeOverwriteR70(idxSchema)
		needsPhysDel := deleted || deletedInBatch[targetIndex+"\x00"+op.ID] || s.wasDocDeletedRound60(targetIndex, op.ID) || ((isTSDBBulkOp || isDupKeyBulkOp) && wasExistingBeforeOp)
		var cachedShred []byte
		if !deleted && len(shreddedFirst) > 0 {
			cachedShred = shreddedFirst
		}
		recordTableRow(idxSchema, pendingBulkRow{
			id:             op.ID,
			ver:            nextVer,
			deleted:        deleted,
			routing:        effRouting,
			source:         sourceToShred,
			preShredded:    cachedShred,
			schemaCompiled: idxSchema,
		}, needsPhysDel)

		var ovSrc []byte
		if wasExistingBeforeOp {
			ovSrc = append([]byte(nil), existingBeforeOp.EffectiveSource()...)
		}
		pendingMetaOps = append(pendingMetaOps, pendingDocMetaOp{
			indexName:      targetIndex,
			docID:          op.ID,
			ver:            nextVer,
			seqNo:          opSeqNo,
			deleted:        deleted,
			isExternal:     strings.HasPrefix(vtLower, "external"),
			overwrittenSrc: ovSrc,
		})

		if existingByIndex[targetIndex] == nil {
			existingByIndex[targetIndex] = make(map[string]HitRow)
		}
		if st := s.getOrCreateIndexLiveStats(targetIndex); st != nil {
			if deleted {
				st.deleteTotal.Add(1)
			} else {
				st.indexTotal.Add(1)
			}
		}
		if deleted {
			deletedInBatch[targetIndex+"\x00"+op.ID] = true
			setPendingRouting(targetIndex, op.ID, "")
			delete(existingByIndex[targetIndex], op.ID)
			if strings.HasPrefix(vtLower, "external") {
				if extTombstoneByIndex[targetIndex] == nil {
					extTombstoneByIndex[targetIndex] = make(map[string]int64)
				}
				extTombstoneByIndex[targetIndex][op.ID] = nextVer
			} else if extTombstoneByIndex[targetIndex] != nil {
				delete(extTombstoneByIndex[targetIndex], op.ID)
			}
		} else {
			setPendingRouting(targetIndex, op.ID, effRouting)
			existingByIndex[targetIndex][op.ID] = HitRow{
				ID:       op.ID,
				Version:  nextVer,
				SeqNo:    opSeqNo,
				HasSeqNo: true,
				Source:   sourceToShred,
				Routing:  effRouting,
			}
			if extTombstoneByIndex[targetIndex] != nil {
				delete(extTombstoneByIndex[targetIndex], op.ID)
			}
		}

		status := http.StatusCreated
		result := "created"
		reportedVer := nextVer
		if deleted {
			status = http.StatusOK
			result = "deleted"
		} else if op.Action == "update" {
			if updateResult == "created" {
				status = http.StatusCreated
				result = "created"
			} else {
				status = http.StatusOK
				result = "updated"
			}
		} else if op.Action == "index" && wasExistingBeforeOp {
			status = http.StatusOK
			result = "updated"
		}
		itemMap := map[string]any{
			"_index":         targetIndex,
			"_id":            op.ID,
			"_version":       reportedVer,
			"result":         result,
			"forced_refresh": immediateForced,
			"_shards":        shardsMeta,
			"_seq_no":        opSeqNo,
			"_primary_term":  1,
			"status":         status,
		}
		if !isTSDBBulkOp && effRouting != "" {
			itemMap["_routing"] = effRouting
		}
		if op.Action == "update" && bulkUpdateSF != nil && !bulkUpdateSF.Disabled && !deleted && len(sourceToShred) > 0 {
			updGet := map[string]any{"found": true}
			redactedUpd := s.applyFLSToRawDocBytesR68(opReq, targetIndex, sourceToShred)
			if filteredSrc, ok := filterDocumentSourceRound59(redactedUpd, idxSchema, bulkUpdateSF); ok {
				updGet["_source"] = filteredSrc
			}
			itemMap["get"] = updGet
		}
		committedItemIdx := len(items)
		appendBulkSuccessItem(itemMap, deleted)
		if idxSchema != nil && idxSchema.DorisTable != "" {
			tblKey := idxSchema.DorisTable
			itemIndicesByTable[tblKey] = append(itemIndicesByTable[tblKey], committedItemIdx)
			if itemIndicesByTableAndID[tblKey] == nil {
				itemIndicesByTableAndID[tblKey] = make(map[string][]int)
			}
			itemIndicesByTableAndID[tblKey][op.ID] = append(itemIndicesByTableAndID[tblKey][op.ID], committedItemIdx)
		}
	}

	markBulkItemsFailed := func(indices []int, status int, eType, eReason string) {
		if len(indices) == 0 {
			return
		}
		hasErrors = true
		errObj := map[string]any{
			"type":   eType,
			"reason": eReason,
		}
		for _, itemIdx := range indices {
			if itemIdx < 0 || itemIdx >= len(items) {
				continue
			}
			for _, entry := range items[itemIdx] {
				em, ok := entry.(map[string]any)
				if !ok || em == nil {
					continue
				}
				delete(em, "result")
				delete(em, "_version")
				delete(em, "_seq_no")
				delete(em, "_primary_term")
				delete(em, "forced_refresh")
				delete(em, "_shards")
				delete(em, "get")
				delete(em, "executed_pipelines")
				em["status"] = status
				em["error"] = errObj
			}
		}
	}

	if len(pendingUnrefreshedOps) > 0 {
		s.recordPreMutationUnrefreshedBatchR96(pendingUnrefreshedOps)
	}
	bulkTouchedIdxSet := make(map[string]struct{}, len(schemaByTable)+len(pendingSeqPersist))
	tableByIndex := make(map[string]string, len(schemaByTable))
	for _, sc := range schemaByTable {
		if sc != nil && sc.IndexName != "" {
			bulkTouchedIdxSet[sc.IndexName] = struct{}{}
			tableByIndex[sc.IndexName] = sc.DorisTable
		}
	}
	for idxName := range pendingSeqPersist {
		if idxName != "" {
			bulkTouchedIdxSet[idxName] = struct{}{}
		}
	}
	bulkTouchedIndices := make([]string, 0, len(bulkTouchedIdxSet))
	for idxName := range bulkTouchedIdxSet {
		bulkTouchedIndices = append(bulkTouchedIndices, idxName)
	}
	multiTableBulk := len(finalRowByTableAndID) > 1
	for dorisTable, rowMap := range finalRowByTableAndID {
		tblSchema := schemaByTable[dorisTable]
		// Always load latest schema in case later ops in the batch widened columns on the same table.
		if tblSchema != nil && tblSchema.IndexName != "" {
			s.mu.RLock()
			if latest := s.indices[tblSchema.IndexName]; latest != nil && latest.DorisTable == dorisTable {
				tblSchema = latest
			}
			s.mu.RUnlock()
		}
		type preparedBulkTableRow struct {
			id      string
			deleted bool
			line    []byte
		}
		preparedRows := make([]preparedBulkTableRow, 0, len(rowOrderByTable[dorisTable]))
		failedShredIDs := make(map[string]bool)
		var (
			wave3NeedsTokens bool
			wave3TokCfg      *analysis.IndexAnalysisConfig
			wave3TokOpts     analysis.Options
		)
		if tblSchema != nil {
			wave3NeedsTokens, wave3TokCfg, wave3TokOpts = s.resolveWave3TokenConfigR92(tblSchema.IndexName, tblSchema)
		}
		for _, id := range rowOrderByTable[dorisTable] {
			row := rowMap[id]
			var (
				shredded []byte
				sErr     error
			)
			if !row.deleted && len(row.preShredded) > 0 && row.schemaCompiled == tblSchema {
				shredded = row.preShredded
			} else {
				shredded, sErr = shredDocumentWithActiveSchemaAndRoutingR71(tblSchema, row.id, row.ver, row.deleted, row.source, row.routing)
				if sErr == nil && !row.deleted && tblSchema != nil {
					shredded = s.postProcessShreddedRowWave3WithCfgR97(tblSchema, row.source, row.routing, shredded, wave3NeedsTokens, wave3TokCfg, wave3TokOpts)
				}
			}
			if sErr != nil {
				failedShredIDs[id] = true
				if failedBulkDocsByTable[dorisTable] == nil {
					failedBulkDocsByTable[dorisTable] = make(map[string]bool)
				}
				failedBulkDocsByTable[dorisTable][id] = true
				markBulkItemsFailed(
					itemIndicesByTableAndID[dorisTable][id],
					http.StatusBadRequest,
					vectorOrShredErrorTypeForReqR62Search(sErr, s.isES8Mode(r)),
					trimSchemaErrorPrefixR62Search(sErr),
				)
				continue
			}
			preparedRows = append(preparedRows, preparedBulkTableRow{
				id:      row.id,
				deleted: row.deleted,
				line:    shredded,
			})
		}
		physHandled := false
		var (
			postPruneIDs   []string
			postPruneSet   map[string]bool
			postPruneTS    time.Time
			postPruneTSStr string
		)
		if delSet := physDeleteByTable[dorisTable]; len(delSet) > 0 && tblSchema != nil {
			delIDs := make([]string, 0, len(delSet))
			useWriteBeforePrune := s.canUseWriteBeforePruneR81(tblSchema)
			for id := range delSet {
				if failedShredIDs[id] {
					continue
				}
				if row, exists := rowMap[id]; useWriteBeforePrune && exists && !row.deleted {
					if postPruneSet == nil {
						postPruneSet = make(map[string]bool, len(delSet))
					}
					postPruneSet[id] = true
					postPruneIDs = append(postPruneIDs, id)
					continue
				}
				delIDs = append(delIDs, id)
			}
			sort.Strings(delIDs)
			sort.Strings(postPruneIDs)
			if len(postPruneIDs) > 0 {
				postPruneTS, postPruneTSStr = s.nextBackfillCutoffForIDsR84(r.Context(), tblSchema, postPruneIDs)
			}
			if len(delIDs) > 0 {
				var pErr error
				physHandled, pErr = s.physicalDeleteDocs(r.Context(), tblSchema, delIDs)
				if pErr != nil {
					s.queryCache.InvalidateIndices(bulkTouchedIndices...)
					s.clearShardRequestCacheEntriesR63(bulkTouchedIndices)
					if !multiTableBulk {
						writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
						return
					}
					failedBulkTables[dorisTable] = true
					markBulkItemsFailed(itemIndicesByTable[dorisTable], http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
					continue
				}
			}
		}
		if len(postPruneIDs) > 0 && postPruneTSStr != "" {
			for i := range preparedRows {
				if !preparedRows[i].deleted && postPruneSet[preparedRows[i].id] {
					preparedRows[i].line = stampIndexedAtOnShreddedRowR79(preparedRows[i].line, postPruneTSStr)
				}
			}
		}
		totalBufBytes := 0
		for _, pr := range preparedRows {
			if pr.deleted && physHandled {
				continue
			}
			totalBufBytes += len(pr.line) + 1
		}
		var buf bytes.Buffer
		if totalBufBytes > 0 {
			buf.Grow(totalBufBytes)
		}
		preparedDocIDs := make([]string, 0, len(preparedRows))
		for _, pr := range preparedRows {
			if pr.deleted && physHandled {
				continue
			}
			buf.Write(pr.line)
			buf.WriteByte('\n')
			if pr.id != "" {
				preparedDocIDs = append(preparedDocIDs, pr.id)
			}
		}
		if buf.Len() > 0 {
			if err := s.streamLoadWithDocIDs(r.Context(), dorisTable, buf.Bytes(), preparedDocIDs, syncRefresh || len(postPruneIDs) > 0); err != nil {
				s.queryCache.InvalidateIndices(bulkTouchedIndices...)
				s.clearShardRequestCacheEntriesR63(bulkTouchedIndices)
				if !multiTableBulk {
					writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
					return
				}
				failedBulkTables[dorisTable] = true
				markBulkItemsFailed(itemIndicesByTable[dorisTable], http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
				continue
			}
			if len(postPruneIDs) > 0 {
				if pErr := s.pruneBackfilledRowsBeforeR79(r.Context(), tblSchema, postPruneIDs, postPruneTS); pErr != nil {
					s.queryCache.InvalidateIndices(bulkTouchedIndices...)
					s.clearShardRequestCacheEntriesR63(bulkTouchedIndices)
					if !multiTableBulk {
						writeESError(w, http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
						return
					}
					failedBulkTables[dorisTable] = true
					markBulkItemsFailed(itemIndicesByTable[dorisTable], http.StatusInternalServerError, "doris_delete_exception", pErr.Error())
					continue
				}
			}
		}
	}
	isBulkDocFailed := func(idxName, docID string) bool {
		tbl := tableByIndex[idxName]
		if tbl == "" {
			return false
		}
		if failedBulkTables[tbl] {
			return true
		}
		if docMap := failedBulkDocsByTable[tbl]; docMap != nil && docMap[docID] {
			return true
		}
		return false
	}
	filteredPendingRouting := make(map[string]map[string]string, len(pendingRouting))
	for idxName, docMap := range pendingRouting {
		for docID, rVal := range docMap {
			if isBulkDocFailed(idxName, docID) {
				continue
			}
			if filteredPendingRouting[idxName] == nil {
				filteredPendingRouting[idxName] = make(map[string]string, len(docMap))
			}
			filteredPendingRouting[idxName][docID] = rVal
		}
	}
	filteredMetaOps := make([]pendingDocMetaOp, 0, len(pendingMetaOps))
	for _, mo := range pendingMetaOps {
		if !isBulkDocFailed(mo.indexName, mo.docID) {
			filteredMetaOps = append(filteredMetaOps, mo)
		}
	}
	if len(filteredPendingRouting) > 0 || len(filteredMetaOps) > 0 {
		batchEntries := make([]bulkMetaBatchEntryR71, 0, len(filteredMetaOps))
		for _, mo := range filteredMetaOps {
			batchEntries = append(batchEntries, bulkMetaBatchEntryR71{
				indexName:  mo.indexName,
				docID:      mo.docID,
				ver:        mo.ver,
				seqNo:      mo.seqNo,
				deleted:    mo.deleted,
				isExternal: mo.isExternal,
			})
		}
		s.applyBulkMetaBatchR71(filteredPendingRouting, batchEntries)
		tsdbOps := make([]tsdbTombstoneBatchOpR96, 0)
		isTSDBByIdx := make(map[string]bool, len(schemaByTable))
		for _, sc := range schemaByTable {
			if sc != nil && sc.IndexName != "" && sc.IndexMode == "time_series" {
				isTSDBByIdx[sc.IndexName] = true
			}
		}
		var overwrittenBatch []unmergedOverwrittenItemR97
		for _, mo := range filteredMetaOps {
			if isTSDBByIdx[mo.indexName] {
				tsdbOps = append(tsdbOps, tsdbTombstoneBatchOpR96{
					indexName: mo.indexName,
					docID:     mo.docID,
					ver:       mo.ver,
					deleted:   mo.deleted,
				})
			}
			if mo.overwrittenSrc != nil {
				overwrittenBatch = append(overwrittenBatch, unmergedOverwrittenItemR97{
					indexName: mo.indexName,
					rawSrc:    mo.overwrittenSrc,
				})
			}
		}
		if len(overwrittenBatch) > 0 {
			s.recordUnmergedOverwrittenSourcesBatchR97(overwrittenBatch)
		}
		if len(tsdbOps) > 0 {
			s.applyTSDBTombstoneBatchR96(tsdbOps)
		}
	}
	for idxName, nextSeq := range pendingSeqPersist {
		if tbl := tableByIndex[idxName]; tbl != "" && failedBulkTables[tbl] {
			continue
		}
		s.persistIndexSeqState(r.Context(), idxName, nextSeq)
	}
	for idxName := range refreshedIndicesInBatch {
		if st := s.getOrCreateIndexLiveStats(idxName); st != nil {
			st.refreshTotal.Add(1)
		}
	}
	s.queryCache.InvalidateIndices(bulkTouchedIndices...)
	s.clearShardRequestCacheEntriesR63(bulkTouchedIndices)

	tookMs := time.Since(start).Milliseconds()
	if tookMs <= 0 {
		tookMs = 1
	}
	bulkResp := map[string]any{
		"took":   tookMs,
		"errors": hasErrors,
		"items":  items,
	}
	if hasAnyIngestPipeline {
		bulkResp["ingest_took"] = ingestDur.Milliseconds()
	}
	writeJSONWithRequest(w, r, http.StatusOK, bulkResp)
}

func (s *Server) parseBulkRequestPayloadR74(
	w http.ResponseWriter,
	r *http.Request,
	rawDefaultIndex string,
) ([]esast.BulkOperation, []bulkItemPreMetaR62Search, []bulkActionMetaInfoRound60, bool) {
	var rawBulkBytes []byte
	if r.Body != nil {
		var rErr error
		rawBulkBytes, rErr = io.ReadAll(r.Body)
		if rErr != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(rErr, &maxBytesErr) {
				writeESError(w, http.StatusRequestEntityTooLarge, "circuit_breaking_exception", "bulk request body exceeded max allowed size: "+rErr.Error())
				return nil, nil, nil, false
			}
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", rErr.Error())
			return nil, nil, nil, false
		}
	}
	rawBulkBytes, extBulkMetas := extractAndStripBulkExtendedMetaR62Search(rawBulkBytes)
	if depSt, depET, depER := s.validateBulkDeprecatedParamsR61CRUD(r, rawBulkBytes); depSt != 0 {
		writeESError(w, depSt, depET, depER)
		return nil, nil, nil, false
	}
	normBulkBytes, metaInfos, bStatus, bErrType, bErrReason := preprocessBulkNDJSONRound60(rawBulkBytes)
	if bStatus != 0 {
		writeESError(w, bStatus, bErrType, bErrReason)
		return nil, nil, nil, false
	}
	ops, err := esast.ParseBulkNDJSON(bytes.NewReader(normBulkBytes), rawDefaultIndex)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeESError(w, http.StatusRequestEntityTooLarge, "circuit_breaking_exception", "bulk request body exceeded max allowed size: "+err.Error())
			return nil, nil, nil, false
		}
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", err.Error())
		return nil, nil, nil, false
	}
	return ops, extBulkMetas, metaInfos, true
}
