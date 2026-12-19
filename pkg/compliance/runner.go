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

package compliance

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	proxyTargetVersion     = "7.10.2"
	DefaultFixtureAuthUser = "x_pack_rest_user"
	DefaultFixtureAuthPass = "x-pack-test-password"
)

var supportedRunnerFeatures = map[string]bool{
	"headers":                true,
	"warnings":               true,
	"warning_headers":        true,
	"warnings_regex":         true,
	"allowed_warnings":       true,
	"allowed_warnings_regex": true,
	"contains":               true,
	"not_contains":           true,
	"transform_and_set":      true,
	"arbitrary_key":          true,
	"regex":                  true,
	"regex_flags":            true,
	"gt":                     true,
	"gte":                    true,
	"lt":                     true,
	"lte":                    true,
	"is_after":               true,
	"close_to":               true,
	"length":                 true,
	"is_true":                true,
	"is_false":               true,
	"is_unset":               true,
	"is_empty":               true,
	"exists":                 true,
	"not_exists":             true,
	"yaml":                   true,
	"catch_param":            true,
	"catch_unauthorized":     true,
	"stash_in_key":           true,
	"stash_in_path":          true,
	"node_selector":          true,
	"wait_for_events":        true,
	"default_shards":         true,
	"painless":               true,
	"mustache":               true,
	"clean_text":             true,
	"capabilities":           true,
	"spi_on_classpath_jdk9":  true,
	"fips_140":               true,
}

var defaultSupportedClusterFeatures = map[string]bool{
	"mapper.boolean_simpler_mapping":                           true,
	"mapper.keyword_normalizer_synthetic_source":               true,
	"mapper.source.synthetic":                                  true,
	"mapper.source.synthetic_source_fallback":                  true,
	"mapper.subobjects":                                        true,
	"mapper.track_ignored_source":                              true,
	"scripting.emit_api":                                       true,
	"ingest.processors.script_fields":                          true,
	"mapper.vectors.bit_vectors":                               true,
	"mapper.vectors.int4_quantization":                         true,
	"rrf_retriever_supported":                                  true,
	"text_similarity_reranker_retriever_supported":             true,
	"mapper.annotated_text.synthetic_source":                   true,
	"search.vectors.k_param_supported":                         true,
	"unified_highlighter_matched_fields":                       true,
	"script.hamming":                                           true,
	"geoip.downloader.database.configuration":                  true,
	"esql.agg_values":                                          true,
	"esql.metrics_counter_fields":                              true,
	"mapper.pass_through_priority":                             true,
	"mapper.index_sorting_on_nested":                           true,
	"mapper.keyword_dimension_ignore_above":                    true,
	"mapper.source.synthetic_source_stored_fields_advance_fix": true,
	"stats.include_disk_thresholds":                            true,
	"mapper.range.null_values_off_by_one_fix":                  true,
	"esql.mv_ordering_sorted_ascending":                        true,
	"semantic_text.in_object_field_fix":                        true,
	"semantic_text.delete_fix":                                 true,
	"semantic_text.zero_size_fix":                              true,
	"_internal.get_desired_balance":                            true,
	"_internal.delete_desired_balance":                         true,
	"_internal.update_desired_nodes":                           true,
	"_internal.get_desired_nodes":                              true,
	"_internal.delete_desired_nodes":                           true,
	"_internal.prevalidate_node_removal":                       true,
}

var es8OnlyClusterFeatures = map[string]bool{
	"mapper.vectors.bit_vectors":                               true,
	"mapper.vectors.int4_quantization":                         true,
	"rrf_retriever_supported":                                  true,
	"text_similarity_reranker_retriever_supported":             true,
	"mapper.annotated_text.synthetic_source":                   true,
	"search.vectors.k_param_supported":                         true,
	"unified_highlighter_matched_fields":                       true,
	"script.hamming":                                           true,
	"geoip.downloader.database.configuration":                  true,
	"esql.agg_values":                                          true,
	"esql.metrics_counter_fields":                              true,
	"mapper.pass_through_priority":                             true,
	"mapper.index_sorting_on_nested":                           true,
	"mapper.keyword_dimension_ignore_above":                    true,
	"mapper.source.synthetic_source_stored_fields_advance_fix": true,
	"stats.include_disk_thresholds":                            true,
	"mapper.range.null_values_off_by_one_fix":                  true,
	"esql.mv_ordering_sorted_ascending":                        true,
	"semantic_text.in_object_field_fix":                        true,
	"semantic_text.delete_fix":                                 true,
	"semantic_text.zero_size_fix":                              true,
	"_internal.get_desired_balance":                            true,
	"_internal.delete_desired_balance":                         true,
	"_internal.update_desired_nodes":                           true,
	"_internal.get_desired_nodes":                              true,
	"_internal.delete_desired_nodes":                           true,
	"_internal.prevalidate_node_removal":                       true,
}

// DefaultSupportedTestRunnerFeatures returns a copy of the default test-runner feature set.
func DefaultSupportedTestRunnerFeatures() map[string]bool {
	out := make(map[string]bool, len(supportedRunnerFeatures))
	for k, v := range supportedRunnerFeatures {
		out[k] = v
	}
	return out
}

// DefaultSupportedClusterFeatures returns a copy of the default supported cluster capabilities.
func DefaultSupportedClusterFeatures() map[string]bool {
	out := make(map[string]bool, len(defaultSupportedClusterFeatures))
	for k, v := range defaultSupportedClusterFeatures {
		out[k] = v
	}
	return out
}

// DefaultSupportedClusterFeaturesForVersion returns default supported cluster capabilities gated for targetVersion.
func DefaultSupportedClusterFeaturesForVersion(targetVersion string) map[string]bool {
	ver := strings.TrimSpace(targetVersion)
	if ver == "" {
		ver = resolveRunnerTargetVersion("")
	}
	isES8OrLater := compareSemver(ver, "8.0.0") >= 0
	out := make(map[string]bool, len(defaultSupportedClusterFeatures))
	for k, v := range defaultSupportedClusterFeatures {
		if !v {
			continue
		}
		if es8OnlyClusterFeatures[k] && !isES8OrLater {
			continue
		}
		out[k] = true
	}
	return out
}

type errSkipSection struct {
	reason string
}

func (e *errSkipSection) Error() string {
	return "skip: " + e.reason
}

// FileReport summarizes compliance execution for a single rest-api-spec YAML file.
type FileReport struct {
	File        string
	SectionsRun int
	StepsRun    int
}

// SuiteReport summarizes compliance execution across all rest-api-spec YAML files.
type SuiteReport struct {
	FilesRun    int
	SectionsRun int
	StepsRun    int
	FileReports []FileReport
}

// RunOptions configures target version and default fixture credentials for RunSuiteFSWithOptions / RunSpecFileWithOptions.
type RunOptions struct {
	TargetVersion     string
	DefaultAuthUser   string
	DefaultAuthPass   string
	DefaultAuthHeader string
}

func resolveAuthHeader(explicit, user, pass string) string {
	if h := strings.TrimSpace(explicit); h != "" {
		return h
	}
	return basicAuthHeaderValue(user, pass)
}

func (o RunOptions) resolvedAuthHeader() string {
	return resolveAuthHeader(o.DefaultAuthHeader, o.DefaultAuthUser, o.DefaultAuthPass)
}

func basicAuthHeaderValue(user, pass string) string {
	if user == "" && pass == "" {
		return ""
	}
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// RunEmbeddedSuite executes all embedded specs/*.yml files against baseURL.
func RunEmbeddedSuite(t *testing.T, baseURL string) {
	t.Helper()
	report := RunSuiteFSWithOptions(t, EmbeddedSpecsFS, baseURL, RunOptions{
		DefaultAuthUser: DefaultFixtureAuthUser,
		DefaultAuthPass: DefaultFixtureAuthPass,
	})
	if report.FilesRun == 0 {
		t.Fatalf("no embedded rest-api-spec YAML files were executed")
	}
}

// RunSuiteFS discovers and runs all *.yml files in fsys (both root and specs/*.yml) against baseURL.
func RunSuiteFS(t *testing.T, fsys fs.FS, baseURL string) SuiteReport {
	t.Helper()
	return RunSuiteFSWithOptions(t, fsys, baseURL, RunOptions{})
}

// RunSuiteFSWithVersion discovers and runs all *.yml files in fsys against baseURL using explicitTargetVersion
// (falling back to CONFORMANCE_TARGET_ES_VERSION or proxyTargetVersion when explicitTargetVersion is empty).
func RunSuiteFSWithVersion(t *testing.T, fsys fs.FS, baseURL, explicitTargetVersion string) SuiteReport {
	t.Helper()
	return RunSuiteFSWithOptions(t, fsys, baseURL, RunOptions{TargetVersion: explicitTargetVersion})
}

// RunSuiteFSWithOptions discovers and runs all *.yml files in fsys against baseURL using opts.
func RunSuiteFSWithOptions(t *testing.T, fsys fs.FS, baseURL string, opts RunOptions) SuiteReport {
	t.Helper()
	var files []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("failed walking compliance spec filesystem: %v", err)
	}
	sort.Strings(files)

	client := &http.Client{Timeout: 30 * time.Second}
	resolvedTarget := resolveRunnerTargetVersion(opts.TargetVersion)
	authHeader := opts.resolvedAuthHeader()
	var report SuiteReport

	for _, file := range files {
		rawBytes, readErr := fs.ReadFile(fsys, file)
		if readErr != nil {
			t.Fatalf("failed reading spec file %s: %v", file, readErr)
		}
		specDoc, parseErr := ParseSpecFile(string(rawBytes))
		if parseErr != nil {
			t.Fatalf("failed parsing spec file %s: %v", file, parseErr)
		}

		fileRep := runSpecDocumentWithAuth(t, client, baseURL, path.Base(file), specDoc, &report, resolvedTarget, authHeader)
		report.FilesRun++
		report.FileReports = append(report.FileReports, fileRep)
	}

	return report
}

// RunSpecFile parses and executes a single rest-api-spec YAML file against baseURL.
func RunSpecFile(t *testing.T, name, content, baseURL string) FileReport {
	t.Helper()
	return RunSpecFileWithOptions(t, name, content, baseURL, RunOptions{})
}

// RunSpecFileWithVersion parses and executes a single rest-api-spec YAML file against baseURL
// using explicitTargetVersion (falling back to CONFORMANCE_TARGET_ES_VERSION or proxyTargetVersion when empty).
func RunSpecFileWithVersion(t *testing.T, name, content, baseURL, explicitTargetVersion string) FileReport {
	t.Helper()
	return RunSpecFileWithOptions(t, name, content, baseURL, RunOptions{TargetVersion: explicitTargetVersion})
}

// RunSpecFileWithOptions parses and executes a single rest-api-spec YAML file against baseURL using opts.
func RunSpecFileWithOptions(t *testing.T, name, content, baseURL string, opts RunOptions) FileReport {
	t.Helper()
	specDoc, err := ParseSpecFile(content)
	if err != nil {
		t.Fatalf("failed parsing spec file %s: %v", name, err)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resolvedTarget := resolveRunnerTargetVersion(opts.TargetVersion)
	var dummy SuiteReport
	return runSpecDocumentWithAuth(t, client, baseURL, name, specDoc, &dummy, resolvedTarget, opts.resolvedAuthHeader())
}

func resolveRunnerTargetVersion(explicitTargetVersion string) string {
	if v := strings.TrimSpace(explicitTargetVersion); v != "" {
		return v
	}
	if envVer := strings.TrimSpace(os.Getenv("CONFORMANCE_TARGET_ES_VERSION")); envVer != "" {
		return envVer
	}
	return proxyTargetVersion
}

func runSpecDocument(t *testing.T, client *http.Client, baseURL, fileName string, specDoc *SpecDocument, report *SuiteReport) FileReport {
	t.Helper()
	return runSpecDocumentWithVersion(t, client, baseURL, fileName, specDoc, report, resolveRunnerTargetVersion(""))
}

func runSpecDocumentWithVersion(t *testing.T, client *http.Client, baseURL, fileName string, specDoc *SpecDocument, report *SuiteReport, targetVersion string) FileReport {
	t.Helper()
	return runSpecDocumentWithAuth(t, client, baseURL, fileName, specDoc, report, targetVersion, "")
}

func runSpecDocumentWithAuth(t *testing.T, client *http.Client, baseURL, fileName string, specDoc *SpecDocument, report *SuiteReport, targetVersion, defaultAuthHeader string) FileReport {
	t.Helper()
	fileRep := FileReport{File: fileName}
	trimmedBase := strings.TrimRight(baseURL, "/")
	if strings.TrimSpace(targetVersion) == "" {
		targetVersion = resolveRunnerTargetVersion("")
	}
	t.Run(fileName, func(t *testing.T) {
		probeCtx := newRunnerContext(client, trimmedBase)
		probeCtx.targetVersion = targetVersion
		probeCtx.supportedClusterFeatures = DefaultSupportedClusterFeaturesForVersion(targetVersion)
		probeCtx.setDefaultAuthHeader(defaultAuthHeader)
		if reason, skip := probeCtx.evalSkipSpec(specDoc.Skip, false); skip {
			t.Skipf("file skipped: %s", reason)
		}
		if reason, skip := probeCtx.evalSkipSpec(specDoc.Requires, true); skip {
			t.Skipf("file skipped: %s", reason)
		}

		for _, step := range specDoc.Setup {
			if step.Op == "skip" || step.Op == "requires" {
				fileRep.StepsRun++
				report.StepsRun++
				if err := probeCtx.execStep(step, false); err != nil {
					var skipErr *errSkipSection
					if errors.As(err, &skipErr) {
						t.Skipf("setup skipped: %s", skipErr.reason)
					}
					t.Fatalf("[setup %s] %v", step.Op, err)
				}
			}
		}

		for _, sec := range specDoc.Sections {
			sec := sec
			fileRep.SectionsRun++
			report.SectionsRun++
			t.Run(sec.Name, func(t *testing.T) {
				ctx := newRunnerContext(client, trimmedBase)
				ctx.targetVersion = targetVersion
				ctx.supportedClusterFeatures = DefaultSupportedClusterFeaturesForVersion(targetVersion)
				ctx.setDefaultAuthHeader(defaultAuthHeader)
				defer ctx.cleanupAll()

				for i, step := range specDoc.Setup {
					fileRep.StepsRun++
					report.StepsRun++
					if err := ctx.execStep(step, false); err != nil {
						var skipErr *errSkipSection
						if errors.As(err, &skipErr) {
							t.Skipf("setup skipped: %s", skipErr.reason)
						}
						t.Fatalf("[setup step %d (%s)] %v", i+1, step.Op, err)
					}
				}

				var testErr error
				var skipErr *errSkipSection
				for i, step := range sec.Steps {
					fileRep.StepsRun++
					report.StepsRun++
					if err := ctx.execStep(step, false); err != nil {
						if errors.As(err, &skipErr) {
							break
						}
						testErr = fmt.Errorf("[step %d (%s)] %w", i+1, step.Op, err)
						break
					}
				}

				for i, step := range specDoc.Teardown {
					fileRep.StepsRun++
					report.StepsRun++
					if err := ctx.execStep(step, true); err != nil && testErr == nil && skipErr == nil {
						var tdSkip *errSkipSection
						if !errors.As(err, &tdSkip) {
							testErr = fmt.Errorf("[teardown step %d (%s)] %w", i+1, step.Op, err)
						}
					}
				}

				if skipErr != nil {
					t.Skipf("skipped: %s", skipErr.reason)
				}
				if testErr != nil {
					t.Fatal(testErr)
				}
			})
		}
	})
	return fileRep
}

type responseBodyKind uint8

const (
	bodyKindUnset responseBodyKind = iota
	bodyKindNone
	bodyKindEmptyText
	bodyKindJSONNull
	bodyKindParsed
)

type runnerContext struct {
	client                       *http.Client
	baseURL                      string
	targetVersion                string
	defaultAuthHeader            string
	supportedClusterFeatures     map[string]bool
	supportedTestRunnerFeatures  map[string]bool
	stash                        map[string]any
	lastStatus                   int
	lastMethod                   string
	lastBodyRaw                  string
	lastResponse                 any
	lastBodyKind                 responseBodyKind
	lastHeaders                  map[string]any
	lastWarnings                 []string
	createdIndices               map[string]bool
	createdDataStreams           map[string]bool
	createdTemplates             map[string]bool
	createdLegacyTmpls           map[string]bool
	createdCompTmpls             map[string]bool
	createdPipelines             map[string]bool
	createdILMPolicies           map[string]bool
	createdSLMPolicies           map[string]bool
	createdEnrichPols            map[string]bool
	createdWatches               map[string]bool
	createdTransforms            map[string]bool
	createdAutoscalingPolicies   map[string]bool
	createdSynonymSets           map[string]bool
	createdQueryRulesets         map[string]bool
	createdRollupJobs            map[string]bool
	createdAutoFollowPatterns    map[string]bool
	createdLogstashPipelines     map[string]bool
	createdSecurityUsers         map[string]bool
	createdSecurityRoles         map[string]bool
	createdSecurityPrivileges    map[string]map[string]bool
	createdServiceTokens         map[string]bool
	createdShutdownNodes         map[string]bool
	createdInferenceEndpoints    map[string]bool
	createdConnectors            map[string]bool
	createdConnectorSyncJobs     map[string]bool
	createdSearchApps            map[string]bool
	createdAnalyticsColls        map[string]bool
	createdAsyncSearches         map[string]bool
	createdMLJobs                map[string]bool
	createdMLDatafeeds           map[string]bool
	createdMLDataFrameAnalytics  map[string]bool
	createdMLTrainedModels       map[string]bool
	createdMLModelDeployments    map[string]bool
	createdMLModelAliases        map[string]string // alias -> model_id
	createdMLCalendars           map[string]bool
	createdMLFilters             map[string]bool
	createdGeoIPDatabases        map[string]bool
	createdAPIKeys               map[string]bool
	updatedSecuritySettings      bool
	updatedWatcherSettings       bool
	updatedClusterPersistentKeys map[string]bool
	updatedClusterTransientKeys  map[string]bool
	createdSecurityRoleMappings  map[string]bool
	createdVotingExclusions      bool
	createdScripts               map[string]struct{}
	createdRepositories          map[string]struct{}
	createdSnapshots             map[string]map[string]bool // repo -> snapshot -> true
	createdSLMPolicyRepos        map[string]string          // policy_id -> repo
	createdAliases               map[string]string          // alias -> index
	createdFleetSecrets          map[string]bool
	createdESQLAsyncQueries      map[string]bool
	createdSQLCursors            map[string]bool
	createdSQLAsyncIDs           map[string]bool
	createdEQLSearches           map[string]bool
	createdPITs                  map[string]bool
	createdScrolls               map[string]bool
	createdCCRFollowers          map[string]bool
	startedBackgroundTasks       bool
}

func newRunnerContext(client *http.Client, baseURL string) *runnerContext {
	targetVer := proxyTargetVersion
	if envVer := strings.TrimSpace(os.Getenv("CONFORMANCE_TARGET_ES_VERSION")); envVer != "" {
		targetVer = envVer
	}
	return &runnerContext{
		client:                       client,
		baseURL:                      baseURL,
		targetVersion:                targetVer,
		supportedClusterFeatures:     DefaultSupportedClusterFeaturesForVersion(targetVer),
		supportedTestRunnerFeatures:  DefaultSupportedTestRunnerFeatures(),
		stash:                        make(map[string]any),
		lastHeaders:                  make(map[string]any),
		createdIndices:               make(map[string]bool),
		createdDataStreams:           make(map[string]bool),
		createdTemplates:             make(map[string]bool),
		createdLegacyTmpls:           make(map[string]bool),
		createdCompTmpls:             make(map[string]bool),
		createdPipelines:             make(map[string]bool),
		createdILMPolicies:           make(map[string]bool),
		createdSLMPolicies:           make(map[string]bool),
		createdEnrichPols:            make(map[string]bool),
		createdWatches:               make(map[string]bool),
		createdTransforms:            make(map[string]bool),
		createdAutoscalingPolicies:   make(map[string]bool),
		createdSynonymSets:           make(map[string]bool),
		createdQueryRulesets:         make(map[string]bool),
		createdRollupJobs:            make(map[string]bool),
		createdAutoFollowPatterns:    make(map[string]bool),
		createdLogstashPipelines:     make(map[string]bool),
		createdSecurityUsers:         make(map[string]bool),
		createdSecurityRoles:         make(map[string]bool),
		createdSecurityPrivileges:    make(map[string]map[string]bool),
		createdServiceTokens:         make(map[string]bool),
		createdShutdownNodes:         make(map[string]bool),
		createdInferenceEndpoints:    make(map[string]bool),
		createdConnectors:            make(map[string]bool),
		createdConnectorSyncJobs:     make(map[string]bool),
		createdSearchApps:            make(map[string]bool),
		createdAnalyticsColls:        make(map[string]bool),
		createdAsyncSearches:         make(map[string]bool),
		createdMLJobs:                make(map[string]bool),
		createdMLDatafeeds:           make(map[string]bool),
		createdMLDataFrameAnalytics:  make(map[string]bool),
		createdMLTrainedModels:       make(map[string]bool),
		createdMLModelDeployments:    make(map[string]bool),
		createdMLModelAliases:        make(map[string]string),
		createdMLCalendars:           make(map[string]bool),
		createdMLFilters:             make(map[string]bool),
		createdGeoIPDatabases:        make(map[string]bool),
		createdAPIKeys:               make(map[string]bool),
		updatedClusterPersistentKeys: make(map[string]bool),
		updatedClusterTransientKeys:  make(map[string]bool),
		createdSecurityRoleMappings:  make(map[string]bool),
		createdScripts:               make(map[string]struct{}),
		createdRepositories:          make(map[string]struct{}),
		createdSnapshots:             make(map[string]map[string]bool),
		createdSLMPolicyRepos:        make(map[string]string),
		createdAliases:               make(map[string]string),
		createdFleetSecrets:          make(map[string]bool),
		createdESQLAsyncQueries:      make(map[string]bool),
		createdSQLCursors:            make(map[string]bool),
		createdSQLAsyncIDs:           make(map[string]bool),
		createdEQLSearches:           make(map[string]bool),
		createdPITs:                  make(map[string]bool),
		createdScrolls:               make(map[string]bool),
		createdCCRFollowers:          make(map[string]bool),
	}
}

func (c *runnerContext) cleanupAll() {
	// 0. Cancel and drain any background async tasks (e.g. wait_for_completion=false reindex / update_by_query / delete_by_query)
	if c.startedBackgroundTasks {
		c.startedBackgroundTasks = false
		_, _, _ = c.rawHTTP(http.MethodPost, "/_tasks/_cancel", nil, nil, nil)
		_, _, _ = c.rawHTTP(http.MethodGet, "/_tasks", url.Values{
			"actions":             []string{"*byquery*,*reindex*"},
			"wait_for_completion": []string{"true"},
			"timeout":             []string{"2s"},
		}, nil, nil)
	}

	// 1. Stop & delete ML jobs/datafeeds/analytics/models, transforms, rollups, sync jobs & connectors, watches, async searches, SLM policies
	for dfID := range c.createdMLDatafeeds {
		if dfID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_ml/datafeeds/"+url.PathEscape(dfID)+"/_stop", nil, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/datafeeds/"+url.PathEscape(dfID), url.Values{"force": []string{"true"}}, nil, nil)
		}
	}
	for jobID := range c.createdMLJobs {
		if jobID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_ml/anomaly_detectors/"+url.PathEscape(jobID)+"/_close", nil, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/anomaly_detectors/"+url.PathEscape(jobID), url.Values{"force": []string{"true"}}, nil, nil)
		}
	}
	for dfaID := range c.createdMLDataFrameAnalytics {
		if dfaID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_ml/data_frame/analytics/"+url.PathEscape(dfaID)+"/_stop", url.Values{"force": []string{"true"}}, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/data_frame/analytics/"+url.PathEscape(dfaID), url.Values{"force": []string{"true"}}, nil, nil)
		}
	}
	for modelID := range c.createdMLModelDeployments {
		if modelID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_ml/trained_models/"+url.PathEscape(modelID)+"/deployment/_stop", url.Values{"force": []string{"true"}}, nil, nil)
		}
	}
	for alias, modelID := range c.createdMLModelAliases {
		if alias != "" && modelID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/trained_models/"+url.PathEscape(modelID)+"/model_aliases/"+url.PathEscape(alias), nil, nil, nil)
		}
	}
	for modelID := range c.createdMLTrainedModels {
		if modelID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/trained_models/"+url.PathEscape(modelID), nil, nil, nil)
		}
	}
	for calID := range c.createdMLCalendars {
		if calID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/calendars/"+url.PathEscape(calID), nil, nil, nil)
		}
	}
	for filterID := range c.createdMLFilters {
		if filterID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ml/filters/"+url.PathEscape(filterID), nil, nil, nil)
		}
	}
	for transformID := range c.createdTransforms {
		if transformID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_transform/"+url.PathEscape(transformID)+"/_stop", url.Values{"force": []string{"true"}}, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_transform/"+url.PathEscape(transformID), url.Values{"force": []string{"true"}}, nil, nil)
		}
	}
	for jobID := range c.createdRollupJobs {
		if jobID != "" {
			_, _, _ = c.rawHTTP(http.MethodPost, "/_rollup/job/"+url.PathEscape(jobID)+"/_stop", nil, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_rollup/job/"+url.PathEscape(jobID), nil, nil, nil)
		}
	}
	for jobID := range c.createdConnectorSyncJobs {
		if jobID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_connector/_sync_job/"+url.PathEscape(jobID), nil, nil, nil)
		}
	}
	for connID := range c.createdConnectors {
		if connID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_connector/"+url.PathEscape(connID), nil, nil, nil)
		}
	}
	for infID := range c.createdInferenceEndpoints {
		if infID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_inference/"+url.PathEscape(infID), nil, nil, nil)
		}
	}
	for watchID := range c.createdWatches {
		if watchID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_watcher/watch/"+url.PathEscape(watchID), nil, nil, nil)
		}
	}
	for asyncID := range c.createdAsyncSearches {
		if asyncID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_async_search/"+escapeIDSeg(asyncID), nil, nil, nil)
		}
		delete(c.createdAsyncSearches, asyncID)
	}
	for queryID := range c.createdESQLAsyncQueries {
		if queryID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_query/async/"+escapeIDSeg(queryID), nil, nil, nil)
		}
		delete(c.createdESQLAsyncQueries, queryID)
	}
	for sqlID := range c.createdSQLAsyncIDs {
		if sqlID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_sql/async/"+escapeIDSeg(sqlID), nil, nil, nil)
		}
		delete(c.createdSQLAsyncIDs, sqlID)
	}
	if len(c.createdSQLCursors) > 0 {
		cursors := make([]string, 0, len(c.createdSQLCursors))
		for cur := range c.createdSQLCursors {
			if cur != "" {
				cursors = append(cursors, cur)
			}
			delete(c.createdSQLCursors, cur)
		}
		sort.Strings(cursors)
		for _, cur := range cursors {
			bodyBytes, _ := json.Marshal(map[string]any{"cursor": cur})
			_, _, _ = c.rawHTTP(http.MethodPost, "/_sql/close", nil, bodyBytes, nil)
		}
	}
	for eqlID := range c.createdEQLSearches {
		if eqlID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_eql/search/"+escapeIDSeg(eqlID), nil, nil, nil)
		}
		delete(c.createdEQLSearches, eqlID)
	}
	if len(c.createdPITs) > 0 {
		pits := make([]string, 0, len(c.createdPITs))
		for pitID := range c.createdPITs {
			if pitID != "" {
				pits = append(pits, pitID)
			}
			delete(c.createdPITs, pitID)
		}
		sort.Strings(pits)
		for _, pitID := range pits {
			bodyBytes, _ := json.Marshal(map[string]any{"id": pitID})
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_pit", nil, bodyBytes, nil)
		}
	}
	if len(c.createdScrolls) > 0 {
		scrolls := make([]string, 0, len(c.createdScrolls))
		for scrollID := range c.createdScrolls {
			if scrollID != "" {
				scrolls = append(scrolls, scrollID)
			}
			delete(c.createdScrolls, scrollID)
		}
		sort.Strings(scrolls)
		for _, scrollID := range scrolls {
			bodyBytes, _ := json.Marshal(map[string]any{"scroll_id": scrollID})
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_search/scroll", nil, bodyBytes, nil)
		}
	}
	for pol := range c.createdSLMPolicies {
		if pol != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_slm/policy/"+url.PathEscape(pol), nil, nil, nil)
		}
	}

	// 2. Pause & unfollow CCR auto-follow patterns and follower indices before deleting indices
	for patName := range c.createdAutoFollowPatterns {
		if patName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ccr/auto_follow/"+url.PathEscape(patName), nil, nil, nil)
		}
	}
	for idx := range c.createdCCRFollowers {
		if idx != "" && !strings.HasPrefix(idx, "_") {
			_, _, _ = c.rawHTTP(http.MethodPost, "/"+url.PathEscape(idx)+"/_ccr/pause_follow", nil, nil, nil)
			_, _, _ = c.rawHTTP(http.MethodPost, "/"+url.PathEscape(idx)+"/_ccr/unfollow", nil, nil, nil)
		}
	}

	// 3. Delete enrich policies before source/enrich indices
	for pol := range c.createdEnrichPols {
		if pol != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_enrich/policy/"+url.PathEscape(pol), nil, nil, nil)
		}
	}

	// 4. Delete aliases, data streams, and indices, then synonym sets and query rulesets that indices may reference
	for alias, idx := range c.createdAliases {
		if idx != "" && alias != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/"+url.PathEscape(idx)+"/_alias/"+url.PathEscape(alias), nil, nil, nil)
		}
		if alias != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_all/_alias/"+url.PathEscape(alias), nil, nil, nil)
		}
	}
	for ds := range c.createdDataStreams {
		if ds != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_data_stream/"+url.PathEscape(ds), nil, nil, nil)
		}
	}
	unblockBody := []byte(`{"index.blocks.read_only":null,"index.blocks.read_only_allow_delete":null,"index.blocks.metadata":null,"index.blocks.write":null,"index.blocks.read":null}`)
	for idx := range c.createdIndices {
		if idx != "" && !strings.HasPrefix(idx, "_") {
			_, _, _ = c.rawHTTP(http.MethodPut, "/"+url.PathEscape(idx)+"/_settings", nil, unblockBody, nil)
			_, _, _ = c.rawHTTP(http.MethodDelete, "/"+url.PathEscape(idx), nil, nil, nil)
		}
	}
	for synID := range c.createdSynonymSets {
		if synID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_synonyms/"+url.PathEscape(synID), nil, nil, nil)
		}
	}
	for rulesetID := range c.createdQueryRulesets {
		if rulesetID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_query_rules/"+url.PathEscape(rulesetID), nil, nil, nil)
		}
	}

	// 5. Delete tracked snapshots before deleting snapshot repositories
	for repo, snaps := range c.createdSnapshots {
		if repo == "" {
			continue
		}
		for snap := range snaps {
			if snap != "" {
				_, _, _ = c.rawHTTP(http.MethodDelete, "/_snapshot/"+url.PathEscape(repo)+"/"+url.PathEscape(snap), nil, nil, nil)
			}
		}
	}
	for repo := range c.createdRepositories {
		if repo != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_snapshot/"+url.PathEscape(repo), nil, nil, nil)
		}
	}

	// 6. Delete scripts, pipelines, GeoIP DBs, templates, ILM/autoscaling, Logstash, apps/analytics, Fleet secrets, security, and reset settings
	for scriptID := range c.createdScripts {
		if scriptID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_scripts/"+url.PathEscape(scriptID), nil, nil, nil)
		}
	}
	for pipe := range c.createdPipelines {
		if pipe != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ingest/pipeline/"+url.PathEscape(pipe), nil, nil, nil)
		}
	}
	for dbID := range c.createdGeoIPDatabases {
		if dbID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ingest/geoip/database/"+url.PathEscape(dbID), nil, nil, nil)
		}
	}
	for tmpl := range c.createdTemplates {
		if tmpl != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_index_template/"+url.PathEscape(tmpl), nil, nil, nil)
		}
	}
	for tmpl := range c.createdLegacyTmpls {
		if tmpl != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_template/"+url.PathEscape(tmpl), nil, nil, nil)
		}
	}
	for comp := range c.createdCompTmpls {
		if comp != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_component_template/"+url.PathEscape(comp), nil, nil, nil)
		}
	}
	for pol := range c.createdILMPolicies {
		if pol != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_ilm/policy/"+url.PathEscape(pol), nil, nil, nil)
		}
	}
	for polName := range c.createdAutoscalingPolicies {
		if polName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_autoscaling/policy/"+url.PathEscape(polName), nil, nil, nil)
		}
	}
	for pipeID := range c.createdLogstashPipelines {
		if pipeID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_logstash/pipeline/"+url.PathEscape(pipeID), nil, nil, nil)
		}
	}
	for appName := range c.createdSearchApps {
		if appName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_application/search_application/"+url.PathEscape(appName), nil, nil, nil)
		}
	}
	for collName := range c.createdAnalyticsColls {
		if collName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_application/analytics/"+url.PathEscape(collName), nil, nil, nil)
		}
	}
	for secretID := range c.createdFleetSecrets {
		if secretID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_fleet/secrets/"+url.PathEscape(secretID), nil, nil, nil)
		}
	}
	for nodeID := range c.createdShutdownNodes {
		if nodeID != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_nodes/"+url.PathEscape(nodeID)+"/shutdown", nil, nil, nil)
		}
	}
	if c.createdVotingExclusions {
		_, _, _ = c.rawHTTP(http.MethodDelete, "/_cluster/voting_config_exclusions", nil, nil, nil)
	}
	for username := range c.createdSecurityUsers {
		if username != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/user/"+url.PathEscape(username), nil, nil, nil)
		}
	}
	for rmName := range c.createdSecurityRoleMappings {
		if rmName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/role_mapping/"+url.PathEscape(rmName), nil, nil, nil)
		}
	}
	for roleName := range c.createdSecurityRoles {
		if roleName != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/role/"+url.PathEscape(roleName), nil, nil, nil)
		}
	}
	for app, privs := range c.createdSecurityPrivileges {
		for privName := range privs {
			if app != "" && privName != "" {
				_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/privilege/"+url.PathEscape(app)+"/"+url.PathEscape(privName), nil, nil, nil)
			}
		}
	}
	for tokPath := range c.createdServiceTokens {
		if tokPath != "" {
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/service/"+tokPath, nil, nil, nil)
		}
	}
	if len(c.createdAPIKeys) > 0 {
		ids := make([]string, 0, len(c.createdAPIKeys))
		for id := range c.createdAPIKeys {
			if id != "" {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			bodyBytes, _ := json.Marshal(map[string]any{"ids": ids})
			_, _, _ = c.rawHTTP(http.MethodDelete, "/_security/api_key", nil, bodyBytes, nil)
		}
	}
	if c.updatedSecuritySettings {
		_, _, _ = c.rawHTTP(http.MethodPut, "/_security/settings", nil, []byte(`{}`), nil)
	}
	if c.updatedWatcherSettings {
		_, _, _ = c.rawHTTP(http.MethodPut, "/_watcher/settings", nil, []byte(`{}`), nil)
	}
	if len(c.updatedClusterPersistentKeys) > 0 || len(c.updatedClusterTransientKeys) > 0 {
		resetPayload := make(map[string]any)
		if len(c.updatedClusterPersistentKeys) > 0 {
			pMap := make(map[string]any, len(c.updatedClusterPersistentKeys))
			for k := range c.updatedClusterPersistentKeys {
				pMap[k] = nil
			}
			resetPayload["persistent"] = pMap
		}
		if len(c.updatedClusterTransientKeys) > 0 {
			tMap := make(map[string]any, len(c.updatedClusterTransientKeys))
			for k := range c.updatedClusterTransientKeys {
				tMap[k] = nil
			}
			resetPayload["transient"] = tMap
		}
		bodyBytes, _ := json.Marshal(resetPayload)
		_, _, _ = c.rawHTTP(http.MethodPut, "/_cluster/settings", nil, bodyBytes, nil)
	}
}

func (c *runnerContext) execStep(step SpecStep, isTeardown bool) error {
	switch step.Op {
	case "skip":
		return c.execSkip(step.Value)
	case "requires":
		return c.execRequires(step.Value)
	case "do":
		return c.execDo(step.Value, isTeardown)
	case "set":
		return c.execSet(step.Value)
	case "transform_and_set":
		return c.execTransformAndSet(step.Value)
	case "match":
		return c.execMatch(step.Value)
	case "contains":
		return c.execContains(step.Value)
	case "not_contains":
		return c.execNotContains(step.Value)
	case "is_true":
		return c.execIsTrue(step.Value)
	case "is_false":
		return c.execIsFalse(step.Value)
	case "is_unset":
		return c.execIsUnset(step.Value)
	case "exists":
		return c.execExists(step.Value)
	case "not_exists":
		return c.execNotExists(step.Value)
	case "is_empty":
		return c.execIsEmpty(step.Value)
	case "length":
		return c.execLength(step.Value)
	case "close_to":
		return c.execCloseTo(step.Value)
	case "gt":
		return c.execCompare("gt", step.Value)
	case "gte":
		return c.execCompare("gte", step.Value)
	case "lt":
		return c.execCompare("lt", step.Value)
	case "lte":
		return c.execCompare("lte", step.Value)
	case "is_after":
		return c.execIsAfter(step.Value)
	case "wait_for_events":
		return nil
	default:
		return fmt.Errorf("unsupported spec step operation %q", step.Op)
	}
}

func (c *runnerContext) execDo(rawVal any, isTeardown bool) error {
	om, ok := rawVal.(*OrderedMap)
	if !ok {
		return fmt.Errorf("do step requires a mapping, got %T", rawVal)
	}

	var catchSpec string
	var headers map[string]string
	var ignoreStatuses map[int]bool
	var expectedWarnings []string
	var expectedWarningsRegex []string
	var allowedWarnings []string
	var allowedWarningsRegex []string
	hasWarningDirective := false
	var actionName string
	var actionParams any

	for _, f := range om.Fields {
		switch f.Key {
		case "catch":
			catchSpec = fmt.Sprintf("%v", c.expandStash(f.Value))
		case "headers":
			if headers == nil {
				headers = make(map[string]string)
			}
			if hm, ok := ToNative(c.expandStash(f.Value)).(map[string]any); ok {
				for hk, hv := range hm {
					headers[hk] = fmt.Sprintf("%v", hv)
				}
			}
		case "ignore":
			ignoreStatuses = parseIgnoreStatuses(c.expandStash(f.Value))
		case "warnings", "warning_headers":
			hasWarningDirective = true
			expectedWarnings = append(expectedWarnings, extractStringSlice(c.expandStash(f.Value))...)
		case "warnings_regex":
			hasWarningDirective = true
			expectedWarningsRegex = append(expectedWarningsRegex, extractStringSlice(c.expandStash(f.Value))...)
		case "allowed_warnings":
			hasWarningDirective = true
			allowedWarnings = append(allowedWarnings, extractStringSlice(c.expandStash(f.Value))...)
		case "allowed_warnings_regex":
			hasWarningDirective = true
			allowedWarningsRegex = append(allowedWarningsRegex, extractStringSlice(c.expandStash(f.Value))...)
		case "node_selector":
			// Node selector metadata directive from upstream rest-api-spec
		default:
			actionName = f.Key
			actionParams = f.Value
		}
	}

	if actionName == "" {
		return fmt.Errorf("do step is missing API action name")
	}
	if strings.HasPrefix(actionName, "_internal.") && !c.hasClusterFeature(actionName) && !c.hasClusterFeature("_internal") {
		return &errSkipSection{reason: fmt.Sprintf("unsupported internal plugin action %s", actionName)}
	}

	expandedParams := ToNative(c.expandStash(actionParams))
	paramMap, _ := expandedParams.(map[string]any)
	if paramMap == nil {
		paramMap = make(map[string]any)
	}
	if rawIgnore, ok := paramMap["ignore"]; ok {
		for code := range parseIgnoreStatuses(rawIgnore) {
			if ignoreStatuses == nil {
				ignoreStatuses = make(map[int]bool)
			}
			ignoreStatuses[code] = true
		}
		delete(paramMap, "ignore")
	}
	if rawHeaders, ok := paramMap["headers"]; ok {
		switch hm := ToNative(rawHeaders).(type) {
		case map[string]any:
			if headers == nil {
				headers = make(map[string]string)
			}
			for hk, hv := range hm {
				headers[hk] = fmt.Sprintf("%v", hv)
			}
			delete(paramMap, "headers")
		case map[string]string:
			if headers == nil {
				headers = make(map[string]string)
			}
			for hk, hv := range hm {
				headers[hk] = hv
			}
			delete(paramMap, "headers")
		}
	}
	delete(paramMap, "node_selector")

	reqSpec, err := c.buildActionRequest(actionName, paramMap)
	if err != nil {
		if catchSpec == "param" || catchSpec == "bad_request" {
			return nil
		}
		if re, isRegex, compErr := compileComplianceRegex(catchSpec); isRegex {
			if compErr == nil && re.MatchString(err.Error()) {
				return nil
			}
		}
		return err
	}

	status, bodyStr, err := c.rawHTTPWithContentType(reqSpec.method, reqSpec.path, reqSpec.query, reqSpec.body, headers, reqSpec.isNDJSON)
	if err != nil {
		return fmt.Errorf("HTTP request %s %s failed: %w", reqSpec.method, reqSpec.path, err)
	}

	c.lastStatus = status
	c.lastMethod = reqSpec.method
	c.lastBodyRaw = bodyStr
	contentType, _ := c.lastHeaders["content-type"].(string)
	if reqSpec.method == http.MethodHead {
		c.lastResponse = nil
		c.lastBodyKind = bodyKindNone
	} else {
		parsed, kind := parseResponsePayloadWithContentType(bodyStr, contentType)
		if kind == bodyKindEmptyText {
			if status >= 200 && status < 300 && status != http.StatusNoContent {
				c.lastResponse = ""
				c.lastBodyKind = bodyKindEmptyText
			} else {
				c.lastResponse = nil
				c.lastBodyKind = bodyKindNone
			}
		} else {
			c.lastResponse = parsed
			c.lastBodyKind = kind
		}
	}

	// Record resources created during this section only on 2xx responses
	if status >= 200 && status < 300 {
		c.trackCreatedResources(actionName, paramMap, c.lastResponse)
	}

	if err := validateResponseWarnings(
		actionName,
		reqSpec.method,
		hasWarningDirective,
		c.lastWarnings,
		expectedWarnings,
		expectedWarningsRegex,
		allowedWarnings,
		allowedWarningsRegex,
	); err != nil {
		return err
	}

	if isTeardown && catchSpec == "" && (status == http.StatusNotFound || status == http.StatusBadRequest) {
		return nil
	}
	if ignoreStatuses != nil && ignoreStatuses[status] {
		return nil
	}

	if catchSpec != "" {
		return c.verifyCatch(catchSpec, actionName, status, bodyStr, c.lastResponse)
	}

	if reqSpec.method == http.MethodHead {
		// HEAD requests legitimately return 200 or 404 and are checked by subsequent is_true / is_false: ''
		if status == http.StatusOK || status == http.StatusNotFound {
			return nil
		}
	}

	if status >= 400 {
		return fmt.Errorf("action %s (%s %s) returned unexpected HTTP %d: %s", actionName, reqSpec.method, reqSpec.path, status, bodyStr)
	}
	return nil
}

func extractStringSlice(v any) []string {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case string:
		return []string{val}
	case []string:
		return val
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if item != nil {
				out = append(out, fmt.Sprintf("%v", item))
			}
		}
		return out
	default:
		return []string{fmt.Sprintf("%v", val)}
	}
}

func parseIgnoreStatuses(v any) map[int]bool {
	out := make(map[int]bool)
	switch val := v.(type) {
	case int:
		out[val] = true
	case int64:
		out[int(val)] = true
	case float64:
		out[int(val)] = true
	case json.Number:
		if iv, err := val.Int64(); err == nil {
			out[int(iv)] = true
		} else if fv, err := val.Float64(); err == nil {
			out[int(fv)] = true
		}
	case string:
		for _, part := range strings.Split(val, ",") {
			if code, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
				out[code] = true
			}
		}
	case []any:
		for _, item := range val {
			for k := range parseIgnoreStatuses(item) {
				out[k] = true
			}
		}
	}
	return out
}

func (c *runnerContext) verifyCatch(catchSpec, actionName string, status int, bodyStr string, parsed any) error {
	catchSpec = c.expandStashString(catchSpec)
	switch catchSpec {
	case "request":
		if status < 400 {
			return fmt.Errorf("action %s expected catch: request (HTTP >= 400), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "missing":
		if status != http.StatusNotFound {
			return fmt.Errorf("action %s expected catch: missing (HTTP 404), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "bad_request", "param":
		if status != http.StatusBadRequest {
			return fmt.Errorf("action %s expected catch: %s (HTTP 400), got HTTP %d: %s", actionName, catchSpec, status, bodyStr)
		}
		return nil
	case "conflict":
		if status != http.StatusConflict {
			return fmt.Errorf("action %s expected catch: conflict (HTTP 409), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "forbidden":
		if status != http.StatusForbidden {
			return fmt.Errorf("action %s expected catch: forbidden (HTTP 403), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "unauthorized":
		if status != http.StatusUnauthorized {
			return fmt.Errorf("action %s expected catch: unauthorized (HTTP 401), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "request_timeout":
		if status != http.StatusRequestTimeout {
			return fmt.Errorf("action %s expected catch: request_timeout (HTTP 408), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "unavailable":
		if status != http.StatusServiceUnavailable {
			return fmt.Errorf("action %s expected catch: unavailable (HTTP 503), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "gateway_timeout":
		if status != http.StatusGatewayTimeout {
			return fmt.Errorf("action %s expected catch: gateway_timeout (HTTP 504), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "method_not_allowed":
		if status != http.StatusMethodNotAllowed {
			return fmt.Errorf("action %s expected catch: method_not_allowed (HTTP 405), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "not_acceptable":
		if status != http.StatusNotAcceptable {
			return fmt.Errorf("action %s expected catch: not_acceptable (HTTP 406), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "request_entity_too_large", "payload_too_large":
		if status != http.StatusRequestEntityTooLarge {
			return fmt.Errorf("action %s expected catch: %s (HTTP 413), got HTTP %d: %s", actionName, catchSpec, status, bodyStr)
		}
		return nil
	case "unsupported_media_type":
		if status != http.StatusUnsupportedMediaType {
			return fmt.Errorf("action %s expected catch: unsupported_media_type (HTTP 415), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "unprocessable_entity":
		if status != http.StatusUnprocessableEntity {
			return fmt.Errorf("action %s expected catch: unprocessable_entity (HTTP 422), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "too_many_requests":
		if status != http.StatusTooManyRequests {
			return fmt.Errorf("action %s expected catch: too_many_requests (HTTP 429), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	case "not_implemented":
		if status != http.StatusNotImplemented {
			return fmt.Errorf("action %s expected catch: not_implemented (HTTP 501), got HTTP %d: %s", actionName, status, bodyStr)
		}
		return nil
	}

	if code, err := strconv.Atoi(catchSpec); err == nil && code >= 100 && code < 600 {
		if status != code {
			return fmt.Errorf("action %s expected catch: %d, got HTTP %d: %s", actionName, code, status, bodyStr)
		}
		return nil
	}

	if re, isRegex, err := compileComplianceRegex(catchSpec); isRegex {
		if status < 400 {
			return fmt.Errorf("action %s expected error matching %s (HTTP >= 400), got HTTP %d: %s", actionName, catchSpec, status, bodyStr)
		}
		if err != nil {
			return fmt.Errorf("invalid catch regex %q: %w", catchSpec, err)
		}
		errText := extractErrorText(parsed, bodyStr)
		if !re.MatchString(errText) && !re.MatchString(bodyStr) && !re.MatchString(strconv.Itoa(status)) {
			return fmt.Errorf("action %s error %q did not match catch regex %s", actionName, errText, catchSpec)
		}
		return nil
	}

	return fmt.Errorf("unsupported catch specification %q", catchSpec)
}

func collectStructuredErrorStrings(errMap map[string]any, parts *[]string) {
	if errMap == nil {
		return
	}
	t, _ := errMap["type"].(string)
	r, _ := errMap["reason"].(string)
	switch {
	case t != "" && r != "":
		*parts = append(*parts, t+": "+r, fmt.Sprintf("type=%s, reason=%s", t, r))
	case t != "":
		*parts = append(*parts, t, "type="+t)
	case r != "":
		*parts = append(*parts, r, "reason="+r)
	}
	if rcSlice, ok := errMap["root_cause"].([]any); ok {
		for _, item := range rcSlice {
			if rcMap, ok := item.(map[string]any); ok {
				collectStructuredErrorStrings(rcMap, parts)
			}
		}
	}
	if cbMap, ok := errMap["caused_by"].(map[string]any); ok {
		collectStructuredErrorStrings(cbMap, parts)
	}
	if fsSlice, ok := errMap["failed_shards"].([]any); ok {
		for _, item := range fsSlice {
			if fsMap, ok := item.(map[string]any); ok {
				if reasonMap, ok := fsMap["reason"].(map[string]any); ok {
					collectStructuredErrorStrings(reasonMap, parts)
				}
			}
		}
	}
}

func extractErrorText(parsed any, raw string) string {
	if m, ok := parsed.(map[string]any); ok {
		switch errVal := m["error"].(type) {
		case string:
			return errVal
		case map[string]any:
			var parts []string
			collectStructuredErrorStrings(errVal, &parts)
			if len(parts) > 0 {
				return strings.Join(parts, "; ")
			}
		}
	}
	return raw
}

var reRFC7234Warning = regexp.MustCompile(`^299\s+\S+\s+"((?:\\.|[^"\\])*)"`)

func extractWarningMessageRFC7234(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if m := reRFC7234Warning.FindStringSubmatch(trimmed); len(m) == 2 {
		inner := m[1]
		var sb strings.Builder
		sb.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				sb.WriteByte(inner[i])
				continue
			}
			sb.WriteByte(inner[i])
		}
		return sb.String()
	}
	return trimmed
}

func stripOptionalRegexSlashes(pattern string) string {
	if len(pattern) >= 2 && strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		return pattern[1 : len(pattern)-1]
	}
	return pattern
}

func validateResponseWarnings(
	actionName string,
	httpMethod string,
	hasWarningDirective bool,
	actualWarnings []string,
	expectedWarnings []string,
	expectedWarningsRegex []string,
	allowedWarnings []string,
	allowedWarningsRegex []string,
) error {
	decoded := make([]string, len(actualWarnings))
	for i, raw := range actualWarnings {
		decoded[i] = extractWarningMessageRFC7234(raw)
	}

	covered := make([]bool, len(actualWarnings))
	usedExpected := make([]bool, len(actualWarnings))
	for _, expWarn := range expectedWarnings {
		matchedIdx := -1
		// Pass 1: exact match preferring uncovered warnings
		for _, preferUncovered := range []bool{true, false} {
			for i, dec := range decoded {
				if usedExpected[i] || (preferUncovered && covered[i]) {
					continue
				}
				if dec == expWarn || strings.TrimSpace(actualWarnings[i]) == expWarn {
					matchedIdx = i
					break
				}
			}
			if matchedIdx >= 0 {
				break
			}
		}
		// Pass 2: substring match preferring uncovered warnings
		if matchedIdx < 0 {
			for _, preferUncovered := range []bool{true, false} {
				for i, dec := range decoded {
					if usedExpected[i] || (preferUncovered && covered[i]) {
						continue
					}
					if strings.Contains(dec, expWarn) || strings.Contains(actualWarnings[i], expWarn) {
						matchedIdx = i
						break
					}
				}
				if matchedIdx >= 0 {
					break
				}
			}
		}
		if matchedIdx < 0 {
			return fmt.Errorf("action %s expected warning %q, got %v", actionName, expWarn, actualWarnings)
		}
		usedExpected[matchedIdx] = true
		covered[matchedIdx] = true
	}

	usedExpectedRegex := make([]bool, len(actualWarnings))
	for _, expRegex := range expectedWarningsRegex {
		re, isRegex, compErr := compileComplianceRegex(expRegex)
		if !isRegex {
			re, compErr = regexp.Compile("(?s)" + stripOptionalRegexSlashes(expRegex))
		}
		if compErr != nil {
			return fmt.Errorf("action %s invalid warnings_regex %q: %w", actionName, expRegex, compErr)
		}
		matchedIdx := -1
		for _, preferUncovered := range []bool{true, false} {
			for i, dec := range decoded {
				if usedExpectedRegex[i] || (preferUncovered && covered[i]) {
					continue
				}
				if re.MatchString(dec) || re.MatchString(actualWarnings[i]) {
					matchedIdx = i
					break
				}
			}
			if matchedIdx >= 0 {
				break
			}
		}
		if matchedIdx < 0 {
			return fmt.Errorf("action %s expected warning matching %q, got %v", actionName, expRegex, actualWarnings)
		}
		usedExpectedRegex[matchedIdx] = true
		covered[matchedIdx] = true
	}

	compiledAllowedRegex := make([]*regexp.Regexp, 0, len(allowedWarningsRegex))
	for _, allowRegex := range allowedWarningsRegex {
		re, isRegex, compErr := compileComplianceRegex(allowRegex)
		if !isRegex {
			re, compErr = regexp.Compile("(?s)" + stripOptionalRegexSlashes(allowRegex))
		}
		if compErr != nil {
			return fmt.Errorf("action %s invalid allowed_warnings_regex %q: %w", actionName, allowRegex, compErr)
		}
		compiledAllowedRegex = append(compiledAllowedRegex, re)
	}

	for i, dec := range decoded {
		if covered[i] {
			continue
		}
		for _, aw := range allowedWarnings {
			if dec == aw || strings.TrimSpace(actualWarnings[i]) == aw || strings.Contains(dec, aw) || strings.Contains(actualWarnings[i], aw) {
				covered[i] = true
				break
			}
		}
		if covered[i] {
			continue
		}
		for _, re := range compiledAllowedRegex {
			if re.MatchString(dec) || re.MatchString(actualWarnings[i]) {
				covered[i] = true
				break
			}
		}
	}

	if httpMethod == http.MethodHead && !hasWarningDirective {
		return nil
	}

	var unexpected []string
	for i, raw := range actualWarnings {
		if !covered[i] {
			unexpected = append(unexpected, raw)
		}
	}
	if len(unexpected) > 0 {
		return fmt.Errorf("action %s returned unexpected warning header(s): %v", actionName, unexpected)
	}
	return nil
}

func collectFlatSettingKeys(prefix string, m map[string]any, dst map[string]bool) {
	for k, v := range m {
		if k == "" || v == nil {
			continue
		}
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		if subMap, ok := ToNative(v).(map[string]any); ok {
			collectFlatSettingKeys(fullKey, subMap, dst)
			continue
		}
		dst[fullKey] = true
	}
}

func (c *runnerContext) trackCreatedResources(action string, params map[string]any, resp any) {
	idx := paramString(params, "index")
	switch action {
	case "indices.create", "index", "create", "indices.put_mapping", "indices.put_settings", "indices.add_block":
		if idx != "" {
			for _, part := range strings.Split(idx, ",") {
				p := strings.TrimSpace(part)
				if p != "" && !strings.ContainsAny(p, "*?") {
					c.createdIndices[p] = true
				}
			}
		}
		if action == "indices.create" {
			if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
				if aliasesMap, ok := bodyMap["aliases"].(map[string]any); ok {
					for aliasName := range aliasesMap {
						if aliasName != "" {
							c.createdAliases[aliasName] = idx
						}
					}
				}
			}
		}
	case "indices.update_aliases":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if actions, ok := bodyMap["actions"].([]any); ok {
				for _, actItem := range actions {
					actMap, ok := actItem.(map[string]any)
					if !ok {
						continue
					}
					addMap, ok := actMap["add"].(map[string]any)
					if !ok {
						continue
					}
					targetIdx := paramString(addMap, "index")
					if targetIdx == "" {
						targetIdx = paramString(addMap, "indices")
					}
					if al := paramString(addMap, "alias"); al != "" {
						for _, part := range strings.Split(al, ",") {
							if p := strings.TrimSpace(part); p != "" {
								c.createdAliases[p] = targetIdx
							}
						}
					}
					for _, al := range extractStringSlice(addMap["aliases"]) {
						for _, part := range strings.Split(al, ",") {
							if p := strings.TrimSpace(part); p != "" {
								c.createdAliases[p] = targetIdx
							}
						}
					}
				}
			}
		}
	case "bulk":
		if idx != "" {
			c.createdIndices[idx] = true
		}
		trackBulkMetaMap := func(m map[string]any) {
			for _, opName := range []string{"index", "create", "update", "delete"} {
				if meta, ok := ToNative(m[opName]).(map[string]any); ok {
					if bIdx := paramString(meta, "_index"); bIdx != "" {
						c.createdIndices[bIdx] = true
					}
				}
			}
		}
		trackBulkNDJSONString := func(s string) {
			for _, line := range strings.Split(s, "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "{") {
					continue
				}
				var m map[string]any
				if err := json.Unmarshal([]byte(line), &m); err == nil {
					trackBulkMetaMap(m)
				}
			}
		}
		switch bodyVal := ToNative(params["body"]).(type) {
		case []any:
			for _, item := range bodyVal {
				switch elem := ToNative(item).(type) {
				case map[string]any:
					trackBulkMetaMap(elem)
				case string:
					trackBulkNDJSONString(elem)
				}
			}
		case string:
			trackBulkNDJSONString(bodyVal)
		}
	case "reindex":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if dest, ok := ToNative(bodyMap["dest"]).(map[string]any); ok {
				if dIdx := paramString(dest, "index"); dIdx != "" {
					c.createdIndices[dIdx] = true
				}
			}
		}
	case "indices.rollover":
		if newIdx := paramString(params, "new_index"); newIdx != "" {
			c.createdIndices[newIdx] = true
		}
		if rm, ok := resp.(map[string]any); ok {
			if newIdx, ok := rm["new_index"].(string); ok && newIdx != "" {
				c.createdIndices[newIdx] = true
			}
		}
	case "indices.clone", "indices.shrink", "indices.split":
		if target := paramString(params, "target"); target != "" {
			c.createdIndices[target] = true
		}
		if idx != "" {
			c.createdIndices[idx] = true
		}
	case "indices.create_data_stream", "data_stream.create_data_stream", "indices.migrate_to_data_stream", "indices.promote_data_stream", "data_stream.promote_data_stream":
		if name := paramString(params, "name"); name != "" {
			c.createdDataStreams[name] = true
		}
	case "indices.modify_data_stream", "data_stream.modify_data_stream":
		if name := paramString(params, "name"); name != "" {
			c.createdDataStreams[name] = true
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if actions, ok := bodyMap["actions"].([]any); ok {
				for _, actItem := range actions {
					actMap, ok := ToNative(actItem).(map[string]any)
					if !ok {
						continue
					}
					for _, opKey := range []string{"add_backing_index", "remove_backing_index"} {
						if subMap, ok := ToNative(actMap[opKey]).(map[string]any); ok {
							if ds := paramString(subMap, "data_stream"); ds != "" {
								c.createdDataStreams[ds] = true
							}
							if bIdx := paramString(subMap, "index"); bIdx != "" {
								c.createdIndices[bIdx] = true
							}
						}
					}
				}
			}
		}
	case "indices.put_alias":
		name := paramString(params, "name")
		if name == "" {
			name = paramString(params, "alias")
		}
		if idx != "" && name != "" {
			c.createdIndices[idx] = true
			c.createdAliases[name] = idx
		}
	case "indices.put_index_template":
		if name := paramString(params, "name"); name != "" {
			c.createdTemplates[name] = true
		}
	case "indices.put_template", "indices.put_template_with_param":
		if name := paramString(params, "name"); name != "" {
			c.createdLegacyTmpls[name] = true
		}
	case "cluster.put_component_template":
		if name := paramString(params, "name"); name != "" {
			c.createdCompTmpls[name] = true
		}
	case "ingest.put_pipeline":
		if id := paramString(params, "id"); id != "" {
			c.createdPipelines[id] = true
		} else if name := paramString(params, "name"); name != "" {
			c.createdPipelines[name] = true
		}
	case "ilm.put_lifecycle":
		if pol := paramString(params, "policy"); pol != "" {
			c.createdILMPolicies[pol] = true
		} else if polID := paramString(params, "policy_id"); polID != "" {
			c.createdILMPolicies[polID] = true
		} else if name := paramString(params, "name"); name != "" {
			c.createdILMPolicies[name] = true
		}
	case "slm.put_lifecycle":
		pol := firstNonEmptyParam(params, "policy_id", "policy", "id", "name")
		if pol != "" {
			c.createdSLMPolicies[pol] = true
			if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
				if repo := paramString(bodyMap, "repository"); repo != "" {
					c.createdSLMPolicyRepos[pol] = repo
				}
			}
		}
	case "slm.execute_lifecycle":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if snap := paramString(rm, "snapshot_name"); snap != "" {
				pol := firstNonEmptyParam(params, "policy_id", "policy", "id", "name")
				if repo := c.createdSLMPolicyRepos[pol]; repo != "" {
					if c.createdSnapshots[repo] == nil {
						c.createdSnapshots[repo] = make(map[string]bool)
					}
					c.createdSnapshots[repo][snap] = true
				} else {
					for r := range c.createdRepositories {
						if c.createdSnapshots[r] == nil {
							c.createdSnapshots[r] = make(map[string]bool)
						}
						c.createdSnapshots[r][snap] = true
					}
				}
			}
		}
	case "enrich.put_policy":
		if name := paramString(params, "name"); name != "" {
			c.createdEnrichPols[name] = true
		}
	case "watcher.put_watch":
		if id := paramString(params, "id"); id != "" {
			c.createdWatches[id] = true
		} else if id := paramString(params, "watch_id"); id != "" {
			c.createdWatches[id] = true
		}
	case "transform.put_transform":
		if id := paramString(params, "transform_id"); id != "" {
			c.createdTransforms[id] = true
		} else if id := paramString(params, "id"); id != "" {
			c.createdTransforms[id] = true
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if destMap, ok := bodyMap["dest"].(map[string]any); ok {
				if dIdx := paramString(destMap, "index"); dIdx != "" {
					c.createdIndices[dIdx] = true
				}
			}
		}
	case "autoscaling.put_autoscaling_policy":
		if name := paramString(params, "name"); name != "" {
			c.createdAutoscalingPolicies[name] = true
		}
	case "synonyms.put_synonym", "synonyms.put_synonym_rule":
		if id := firstNonEmptyParam(params, "set_id", "synonyms_set", "id"); id != "" {
			c.createdSynonymSets[id] = true
		}
	case "query_rules.put_ruleset", "query_rules.put_rule":
		if id := firstNonEmptyParam(params, "ruleset_id", "id"); id != "" {
			c.createdQueryRulesets[id] = true
		}
	case "rollup.put_job":
		if id := firstNonEmptyParam(params, "id", "job_id"); id != "" {
			c.createdRollupJobs[id] = true
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if rIdx := paramString(bodyMap, "rollup_index"); rIdx != "" {
				c.createdIndices[rIdx] = true
			}
		}
	case "ccr.put_auto_follow_pattern":
		if name := paramString(params, "name"); name != "" {
			c.createdAutoFollowPatterns[name] = true
		}
	case "ccr.follow":
		if idx != "" {
			c.createdCCRFollowers[idx] = true
			c.createdIndices[idx] = true
		}
	case "searchable_snapshots.mount":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if ren := paramString(bodyMap, "renamed_index"); ren != "" {
				c.createdIndices[ren] = true
			} else if bIdx := paramString(bodyMap, "index"); bIdx != "" {
				c.createdIndices[bIdx] = true
			}
		}
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if snapMap, ok := ToNative(rm["snapshot"]).(map[string]any); ok {
				for _, rIdx := range extractStringSlice(snapMap["indices"]) {
					if rIdx != "" && !strings.ContainsAny(rIdx, "*?,") {
						c.createdIndices[rIdx] = true
					}
				}
			}
		}
	case "snapshot.create":
		repo := paramString(params, "repository")
		snap := paramString(params, "snapshot")
		if repo != "" && snap != "" {
			if c.createdSnapshots[repo] == nil {
				c.createdSnapshots[repo] = make(map[string]bool)
			}
			c.createdSnapshots[repo][snap] = true
		}
	case "snapshot.clone":
		repo := paramString(params, "repository")
		targetSnap := firstNonEmptyParam(params, "target_snapshot", "target")
		if repo != "" && targetSnap != "" {
			if c.createdSnapshots[repo] == nil {
				c.createdSnapshots[repo] = make(map[string]bool)
			}
			c.createdSnapshots[repo][targetSnap] = true
		}
	case "snapshot.restore":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if snapMap, ok := ToNative(rm["snapshot"]).(map[string]any); ok {
				for _, rIdx := range extractStringSlice(snapMap["indices"]) {
					if rIdx != "" && !strings.ContainsAny(rIdx, "*?,") {
						c.createdIndices[rIdx] = true
					}
				}
			}
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			var reRename *regexp.Regexp
			renameRepl := paramString(bodyMap, "rename_replacement")
			if pat := paramString(bodyMap, "rename_pattern"); pat != "" && renameRepl != "" {
				reRename, _ = regexp.Compile(pat)
			}
			for _, rawIdx := range extractStringSlice(bodyMap["indices"]) {
				for _, part := range strings.Split(rawIdx, ",") {
					cand := strings.TrimSpace(part)
					if cand == "" || strings.ContainsAny(cand, "*?") {
						continue
					}
					if reRename != nil {
						cand = reRename.ReplaceAllString(cand, renameRepl)
					}
					if cand != "" && !strings.ContainsAny(cand, "*?") {
						c.createdIndices[cand] = true
					}
				}
			}
		}
	case "logstash.put_pipeline":
		if id := paramString(params, "id"); id != "" {
			c.createdLogstashPipelines[id] = true
		}
	case "security.put_user":
		if u := firstNonEmptyParam(params, "username", "name", "id"); u != "" {
			c.createdSecurityUsers[u] = true
		}
	case "security.put_role":
		if r := firstNonEmptyParam(params, "name", "id"); r != "" {
			c.createdSecurityRoles[r] = true
		}
	case "security.bulk_put_role":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if rolesMap, ok := ToNative(bodyMap["roles"]).(map[string]any); ok {
				for rName := range rolesMap {
					c.createdSecurityRoles[rName] = true
				}
			}
		}
	case "security.put_privileges":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			for app, privsRaw := range bodyMap {
				privsMap, ok := ToNative(privsRaw).(map[string]any)
				if !ok {
					continue
				}
				if c.createdSecurityPrivileges[app] == nil {
					c.createdSecurityPrivileges[app] = make(map[string]bool)
				}
				for privName := range privsMap {
					c.createdSecurityPrivileges[app][privName] = true
				}
			}
		}
	case "security.create_service_token":
		ns := paramString(params, "namespace")
		svc := paramString(params, "service")
		tok := firstNonEmptyParam(params, "token_name", "name")
		if tok == "" {
			if rm, ok := resp.(map[string]any); ok {
				if tv, ok := rm["token"].(map[string]any); ok {
					tok = paramString(tv, "name")
				}
			}
		}
		if ns != "" && svc != "" && tok != "" {
			c.createdServiceTokens[url.PathEscape(ns)+"/"+url.PathEscape(svc)+"/credential/token/"+url.PathEscape(tok)] = true
		}
	case "shutdown.put_node":
		if nodeID := paramString(params, "node_id"); nodeID != "" {
			c.createdShutdownNodes[nodeID] = true
		}
	case "inference.put", "inference.put_model":
		if infID := firstNonEmptyParam(params, "inference_id", "id"); infID != "" {
			c.createdInferenceEndpoints[infID] = true
		}
	case "connector.put":
		if connID := firstNonEmptyParam(params, "connector_id", "id"); connID != "" {
			c.createdConnectors[connID] = true
		} else if rm, ok := ToNative(resp).(map[string]any); ok {
			if connID := firstNonEmptyParam(rm, "id", "connector_id"); connID != "" {
				c.createdConnectors[connID] = true
			}
		}
	case "connector.post":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if connID := firstNonEmptyParam(rm, "id", "connector_id"); connID != "" {
				c.createdConnectors[connID] = true
			}
		}
	case "connector.sync_job_post":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if jobID := firstNonEmptyParam(rm, "id", "connector_sync_job_id"); jobID != "" {
				c.createdConnectorSyncJobs[jobID] = true
			}
		}
	case "search_application.put":
		if name := firstNonEmptyParam(params, "name", "id"); name != "" {
			c.createdSearchApps[name] = true
		}
	case "behavioral_analytics.put_collection", "search_application.put_behavioral_analytics":
		if coll := firstNonEmptyParam(params, "collection_name", "name"); coll != "" {
			c.createdAnalyticsColls[coll] = true
		}
	case "fleet.post_secret":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if id := paramString(rm, "id"); id != "" {
				c.createdFleetSecrets[id] = true
			}
		}
	case "async_search.submit":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if id := paramString(rm, "id"); id != "" {
				c.createdAsyncSearches[id] = true
			}
		}
	case "async_search.delete":
		if id := paramString(params, "id"); id != "" {
			delete(c.createdAsyncSearches, id)
		}
	case "esql.async_query":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if id := paramString(rm, "id"); id != "" {
				c.createdESQLAsyncQueries[id] = true
			}
		}
	case "esql.async_query_delete":
		if id := paramString(params, "id"); id != "" {
			delete(c.createdESQLAsyncQueries, id)
		}
	case "sql.query":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if cursor := paramString(rm, "cursor"); cursor != "" {
				c.createdSQLCursors[cursor] = true
			}
			if id := paramString(rm, "id"); id != "" {
				c.createdSQLAsyncIDs[id] = true
			}
		}
	case "sql.clear_cursor", "sql.close":
		if cur := paramString(params, "cursor"); cur != "" {
			delete(c.createdSQLCursors, cur)
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if cur := paramString(bodyMap, "cursor"); cur != "" {
				delete(c.createdSQLCursors, cur)
			}
		}
	case "sql.delete_async":
		if id := paramString(params, "id"); id != "" {
			delete(c.createdSQLAsyncIDs, id)
		}
	case "eql.search":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if id := paramString(rm, "id"); id != "" {
				c.createdEQLSearches[id] = true
			}
		}
	case "open_point_in_time":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if id := paramString(rm, "id"); id != "" {
				c.createdPITs[id] = true
			}
		}
	case "close_point_in_time":
		removePIT := func(id string) {
			if id == "_all" {
				clear(c.createdPITs)
			} else if id != "" {
				delete(c.createdPITs, id)
			}
		}
		removePIT(paramString(params, "id"))
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			removePIT(paramString(bodyMap, "id"))
		}
	case "search", "scroll":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if sid := paramString(rm, "_scroll_id"); sid != "" {
				c.createdScrolls[sid] = true
			}
		}
	case "clear_scroll":
		removeScrollIDs := func(raw any) {
			for _, item := range extractStringSlice(ToNative(raw)) {
				for _, part := range strings.Split(item, ",") {
					sid := strings.TrimSpace(part)
					if sid == "_all" {
						clear(c.createdScrolls)
					} else if sid != "" {
						delete(c.createdScrolls, sid)
					}
				}
			}
		}
		removeScrollIDs(params["scroll_id"])
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			removeScrollIDs(bodyMap["scroll_id"])
		}
	case "ml.put_job":
		if id := firstNonEmptyParam(params, "job_id", "id"); id != "" {
			c.createdMLJobs[id] = true
		}
	case "ml.put_datafeed":
		if id := firstNonEmptyParam(params, "datafeed_id", "id"); id != "" {
			c.createdMLDatafeeds[id] = true
		}
	case "ml.put_trained_model":
		if id := firstNonEmptyParam(params, "model_id", "id"); id != "" {
			c.createdMLTrainedModels[id] = true
		}
	case "ml.put_data_frame_analytics":
		if id := paramString(params, "id"); id != "" {
			c.createdMLDataFrameAnalytics[id] = true
		}
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if destMap, ok := ToNative(bodyMap["dest"]).(map[string]any); ok {
				if destIdx := paramString(destMap, "index"); destIdx != "" {
					c.createdIndices[destIdx] = true
				}
			}
		}
	case "ml.start_trained_model_deployment":
		if modelID := firstNonEmptyParam(params, "model_id", "id"); modelID != "" {
			c.createdMLModelDeployments[modelID] = true
		}
	case "ml.put_trained_model_alias":
		modelID := firstNonEmptyParam(params, "model_id", "id")
		alias := firstNonEmptyParam(params, "model_alias", "alias")
		if alias != "" && modelID != "" {
			c.createdMLModelAliases[alias] = modelID
		}
	case "indices.downsample":
		if target := firstNonEmptyParam(params, "target_index", "target"); target != "" {
			c.createdIndices[target] = true
		}
		if idx != "" && !strings.ContainsAny(idx, "*?,") {
			c.createdIndices[idx] = true
		}
	case "ingest.put_geoip_database":
		if id := paramString(params, "id"); id != "" {
			c.createdGeoIPDatabases[id] = true
		}
	case "security.create_api_key", "security.grant_api_key", "security.create_cross_cluster_api_key":
		if rm, ok := ToNative(resp).(map[string]any); ok {
			if _, hasErr := rm["error"]; !hasErr {
				if id := paramString(rm, "id"); id != "" {
					c.createdAPIKeys[id] = true
				}
			}
		}
	case "security.update_settings":
		c.updatedSecuritySettings = true
	case "watcher.update_settings":
		c.updatedWatcherSettings = true
	case "cluster.put_settings":
		if bodyMap, ok := ToNative(params["body"]).(map[string]any); ok {
			if pMap, ok := ToNative(bodyMap["persistent"]).(map[string]any); ok {
				collectFlatSettingKeys("", pMap, c.updatedClusterPersistentKeys)
			}
			if tMap, ok := ToNative(bodyMap["transient"]).(map[string]any); ok {
				collectFlatSettingKeys("", tMap, c.updatedClusterTransientKeys)
			}
		}
	case "ml.put_calendar":
		if id := firstNonEmptyParam(params, "calendar_id", "id"); id != "" {
			c.createdMLCalendars[id] = true
		}
	case "ml.put_filter":
		if id := firstNonEmptyParam(params, "filter_id", "id"); id != "" {
			c.createdMLFilters[id] = true
		}
	case "security.put_role_mapping":
		if name := firstNonEmptyParam(params, "name", "id"); name != "" {
			c.createdSecurityRoleMappings[name] = true
		}
	case "cluster.post_voting_config_exclusions", "cluster.post_voting_config_exclusions_with_node_name_part":
		c.createdVotingExclusions = true
	case "put_script":
		if id := paramString(params, "id"); id != "" {
			c.createdScripts[id] = struct{}{}
		}
	case "snapshot.create_repository", "snapshot.put_repository":
		if repo := paramString(params, "repository"); repo != "" {
			c.createdRepositories[repo] = struct{}{}
		}
	}
}

type httpRequestSpec struct {
	method   string
	path     string
	query    url.Values
	body     []byte
	isNDJSON bool
}

func (c *runnerContext) buildActionRequest(action string, params map[string]any) (*httpRequestSpec, error) {
	// Clone params so we can pop path/body params and leave query params
	remaining := make(map[string]any, len(params))
	for k, v := range params {
		remaining[k] = v
	}

	popString := func(keys ...string) string {
		for _, k := range keys {
			if v, exists := remaining[k]; exists {
				delete(remaining, k)
				if v == nil {
					return ""
				}
				return joinParamValue(v)
			}
		}
		return ""
	}

	popPath := func(keys ...string) string {
		for _, k := range keys {
			if v, exists := remaining[k]; exists {
				delete(remaining, k)
				return joinParamPath(v)
			}
		}
		return ""
	}

	rawBody, hasBody := remaining["body"]
	delete(remaining, "body")

	var method string
	var reqPath string
	isNDJSON := false

	switch action {
	case "info":
		method = http.MethodGet
		reqPath = "/"

	case "cluster.health":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cluster/health/" + idx
		} else {
			reqPath = "/_cluster/health"
		}

	case "cluster.state":
		method = http.MethodGet
		metric := popString("metric")
		idx := popPath("index")
		switch {
		case metric != "" && idx != "":
			reqPath = "/_cluster/state/" + metric + "/" + idx
		case metric != "":
			reqPath = "/_cluster/state/" + metric
		case idx != "":
			reqPath = "/_cluster/state/_all/" + idx
		default:
			reqPath = "/_cluster/state"
		}

	case "cluster.stats":
		method = http.MethodGet
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_cluster/stats/nodes/" + nodeID
		} else {
			reqPath = "/_cluster/stats"
		}

	case "cluster.get_settings":
		method = http.MethodGet
		reqPath = "/_cluster/settings"

	case "cluster.put_settings":
		method = http.MethodPut
		reqPath = "/_cluster/settings"

	case "nodes.info":
		method = http.MethodGet
		nodeID := popString("node_id")
		metric := popString("metric")
		switch {
		case nodeID != "" && metric != "":
			reqPath = "/_nodes/" + nodeID + "/" + metric
		case nodeID != "":
			reqPath = "/_nodes/" + nodeID
		case metric != "":
			reqPath = "/_nodes/_all/" + metric
		default:
			reqPath = "/_nodes"
		}

	case "nodes.stats":
		method = http.MethodGet
		nodeID := popString("node_id")
		metric := popString("metric")
		indexMetric := popString("index_metric")
		if indexMetric != "" && metric == "" {
			metric = "_all"
		}
		switch {
		case nodeID != "" && metric != "" && indexMetric != "":
			reqPath = "/_nodes/" + nodeID + "/stats/" + metric + "/" + indexMetric
		case nodeID != "" && metric != "":
			reqPath = "/_nodes/" + nodeID + "/stats/" + metric
		case nodeID != "":
			reqPath = "/_nodes/" + nodeID + "/stats"
		case metric != "" && indexMetric != "":
			reqPath = "/_nodes/stats/" + metric + "/" + indexMetric
		case metric != "":
			reqPath = "/_nodes/stats/" + metric
		default:
			reqPath = "/_nodes/stats"
		}

	case "indices.create":
		method = http.MethodPut
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.create requires index parameter")
		}
		reqPath = "/" + idx

	case "indices.delete":
		method = http.MethodDelete
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.delete requires index parameter")
		}
		reqPath = "/" + idx

	case "indices.exists":
		method = http.MethodHead
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.exists requires index parameter")
		}
		reqPath = "/" + idx

	case "indices.get":
		method = http.MethodGet
		idx := popPath("index")
		feature := popString("feature")
		if idx == "" {
			return nil, fmt.Errorf("indices.get requires index parameter")
		}
		if feature != "" {
			reqPath = "/" + idx + "/" + feature
		} else {
			reqPath = "/" + idx
		}

	case "indices.get_mapping":
		method = http.MethodGet
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/_mapping/" + escapeCommaIDSegs(docType)
		case idx != "":
			reqPath = "/" + idx + "/_mapping"
		case docType != "":
			reqPath = "/_mapping/" + escapeCommaIDSegs(docType)
		default:
			reqPath = "/_mapping"
		}

	case "indices.put_mapping":
		method = http.MethodPut
		_, hasExplicitIndex := remaining["index"]
		idx := popPath("index")
		docType := popString("type")
		if idx == "" && !hasBody && !hasExplicitIndex {
			return nil, fmt.Errorf("indices.put_mapping requires index parameter")
		}
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/_mapping/" + escapeIDSeg(docType)
		case idx != "":
			reqPath = "/" + idx + "/_mapping"
		case docType != "":
			reqPath = "/_mapping/" + escapeIDSeg(docType)
		default:
			reqPath = "/_mapping"
		}

	case "indices.get_field_mapping":
		method = http.MethodGet
		idx := popPath("index")
		docType := popString("type")
		fields := popString("fields", "field")
		if fields == "" {
			return nil, fmt.Errorf("indices.get_field_mapping requires fields parameter")
		}
		fields = escapeCommaIDSegs(fields)
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/_mapping/" + escapeCommaIDSegs(docType) + "/field/" + fields
		case idx != "":
			reqPath = "/" + idx + "/_mapping/field/" + fields
		case docType != "":
			reqPath = "/_mapping/" + escapeCommaIDSegs(docType) + "/field/" + fields
		default:
			reqPath = "/_mapping/field/" + fields
		}

	case "indices.get_settings":
		method = http.MethodGet
		idx := popPath("index")
		name := popString("name")
		if name == "" {
			name = paramString(params, "prefix")
		}
		delete(remaining, "prefix")
		name = escapeCommaIDSegs(name)
		switch {
		case idx != "" && name != "":
			reqPath = "/" + idx + "/_settings/" + name
		case idx != "":
			reqPath = "/" + idx + "/_settings"
		case name != "":
			reqPath = "/_all/_settings/" + name
		default:
			reqPath = "/_settings"
		}

	case "indices.put_settings":
		method = http.MethodPut
		idx := popPath("index")
		if idx != "" {
			reqPath = "/" + idx + "/_settings"
		} else {
			reqPath = "/_settings"
		}

	case "indices.put_alias":
		method = http.MethodPut
		idx := popPath("index")
		name := popPath("name", "alias")
		if idx == "" || name == "" {
			return nil, fmt.Errorf("indices.put_alias requires index and name parameters")
		}
		reqPath = "/" + idx + "/_alias/" + name

	case "indices.get_alias":
		method = http.MethodGet
		idx := popPath("index")
		name := popPath("name", "alias")
		switch {
		case idx != "" && name != "":
			reqPath = "/" + idx + "/_alias/" + name
		case idx != "":
			reqPath = "/" + idx + "/_alias"
		case name != "":
			reqPath = "/_alias/" + name
		default:
			reqPath = "/_alias"
		}

	case "indices.delete_alias":
		method = http.MethodDelete
		idx := popPath("index")
		name := popPath("name", "alias")
		if idx == "" || name == "" {
			return nil, fmt.Errorf("indices.delete_alias requires index and name parameters")
		}
		reqPath = "/" + idx + "/_alias/" + name

	case "indices.exists_alias":
		method = http.MethodHead
		idx := popPath("index")
		name := popPath("name", "alias")
		switch {
		case idx != "" && name != "":
			reqPath = "/" + idx + "/_alias/" + name
		case idx != "":
			reqPath = "/" + idx + "/_alias"
		case name != "":
			reqPath = "/_alias/" + name
		default:
			reqPath = "/_alias"
		}

	case "indices.update_aliases":
		method = http.MethodPost
		reqPath = "/_aliases"

	case "indices.refresh":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_refresh"
		} else {
			reqPath = "/_refresh"
		}

	case "indices.flush":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_flush"
		} else {
			reqPath = "/_flush"
		}

	case "indices.forcemerge":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_forcemerge"
		} else {
			reqPath = "/_forcemerge"
		}

	case "indices.stats":
		method = http.MethodGet
		idx := popPath("index")
		metric := popString("metric")
		switch {
		case idx != "" && metric != "":
			reqPath = "/" + idx + "/_stats/" + metric
		case idx != "":
			reqPath = "/" + idx + "/_stats"
		case metric != "":
			reqPath = "/_stats/" + metric
		default:
			reqPath = "/_stats"
		}

	case "indices.validate_query":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_validate/query"
		} else {
			reqPath = "/_validate/query"
		}

	case "indices.analyze":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_analyze"
		} else {
			reqPath = "/_analyze"
		}
		if !hasBody {
			bodyObj := make(map[string]any)
			for _, k := range []string{"text", "analyzer", "tokenizer", "filter", "char_filter", "field"} {
				if v, ok := remaining[k]; ok {
					bodyObj[k] = v
					delete(remaining, k)
				}
			}
			if len(bodyObj) > 0 {
				rawBody = bodyObj
				hasBody = true
			}
		}

	case "indices.rollover":
		method = http.MethodPost
		alias := popPath("alias")
		newIdx := popPath("new_index")
		if alias == "" {
			return nil, fmt.Errorf("indices.rollover requires alias parameter")
		}
		if newIdx != "" {
			reqPath = "/" + alias + "/_rollover/" + newIdx
		} else {
			reqPath = "/" + alias + "/_rollover"
		}

	case "indices.put_index_template":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.put_index_template requires name parameter")
		}
		reqPath = "/_index_template/" + escapeIDSeg(name)

	case "indices.get_index_template":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_index_template/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_index_template"
		}

	case "indices.delete_index_template":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.delete_index_template requires name parameter")
		}
		reqPath = "/_index_template/" + escapeCommaIDSegs(name)

	case "indices.exists_index_template":
		method = http.MethodHead
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.exists_index_template requires name parameter")
		}
		reqPath = "/_index_template/" + escapeIDSeg(name)

	case "cluster.put_component_template":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("cluster.put_component_template requires name parameter")
		}
		reqPath = "/_component_template/" + escapeIDSeg(name)

	case "cluster.get_component_template":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_component_template/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_component_template"
		}

	case "cluster.delete_component_template":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("cluster.delete_component_template requires name parameter")
		}
		reqPath = "/_component_template/" + escapeCommaIDSegs(name)

	case "cluster.exists_component_template":
		method = http.MethodHead
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("cluster.exists_component_template requires name parameter")
		}
		reqPath = "/_component_template/" + escapeIDSeg(name)

	case "index":
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" {
			return nil, fmt.Errorf("index requires index parameter")
		}
		if docType == "" {
			docType = "_doc"
		}
		if id != "" {
			method = http.MethodPut
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id)
		} else {
			method = http.MethodPost
			reqPath = "/" + idx + "/" + escapeIDSeg(docType)
		}

	case "create":
		method = http.MethodPut
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("create requires index and id parameters")
		}
		if docType != "" {
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_create"
		} else {
			reqPath = "/" + idx + "/_create/" + escapeIDSeg(id)
		}

	case "get":
		method = http.MethodGet
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("get requires index and id parameters")
		}
		if docType == "" {
			docType = "_doc"
		}
		reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id)

	case "get_source":
		method = http.MethodGet
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("get_source requires index and id parameters")
		}
		if docType != "" {
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_source"
		} else {
			reqPath = "/" + idx + "/_source/" + escapeIDSeg(id)
		}

	case "exists":
		method = http.MethodHead
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("exists requires index and id parameters")
		}
		if docType == "" {
			docType = "_doc"
		}
		reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id)

	case "exists_source":
		method = http.MethodHead
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("exists_source requires index and id parameters")
		}
		if docType != "" {
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_source"
		} else {
			reqPath = "/" + idx + "/_source/" + escapeIDSeg(id)
		}

	case "delete":
		method = http.MethodDelete
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("delete requires index and id parameters")
		}
		if docType == "" {
			docType = "_doc"
		}
		reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id)

	case "update":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("update requires index and id parameters")
		}
		if docType != "" {
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_update"
		} else {
			reqPath = "/" + idx + "/_update/" + escapeIDSeg(id)
		}

	case "mget":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/_mget"
		case idx != "":
			reqPath = "/" + idx + "/_mget"
		case docType != "":
			reqPath = "/_all/" + escapeIDSeg(docType) + "/_mget"
		default:
			reqPath = "/_mget"
		}

	case "bulk":
		method = http.MethodPost
		isNDJSON = true
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/_bulk"
		case idx != "":
			reqPath = "/" + idx + "/_bulk"
		case docType != "":
			reqPath = "/_all/" + escapeIDSeg(docType) + "/_bulk"
		default:
			reqPath = "/_bulk"
		}

	case "search":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeCommaIDSegs(docType) + "/_search"
		case idx != "":
			reqPath = "/" + idx + "/_search"
		case docType != "":
			reqPath = "/_all/" + escapeCommaIDSegs(docType) + "/_search"
		default:
			reqPath = "/_search"
		}

	case "msearch":
		method = http.MethodPost
		isNDJSON = true
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeCommaIDSegs(docType) + "/_msearch"
		case idx != "":
			reqPath = "/" + idx + "/_msearch"
		case docType != "":
			reqPath = "/_all/" + escapeCommaIDSegs(docType) + "/_msearch"
		default:
			reqPath = "/_msearch"
		}

	case "mpercolate":
		method = http.MethodPost
		isNDJSON = true
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_mpercolate"
		} else {
			reqPath = "/_mpercolate"
		}

	case "count":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeCommaIDSegs(docType) + "/_count"
		case idx != "":
			reqPath = "/" + idx + "/_count"
		case docType != "":
			reqPath = "/_all/" + escapeCommaIDSegs(docType) + "/_count"
		default:
			reqPath = "/_count"
		}

	case "explain":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		id := popString("id")
		if idx == "" || id == "" {
			return nil, fmt.Errorf("explain requires index and id parameters")
		}
		if docType != "" {
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_explain"
		} else {
			reqPath = "/" + idx + "/_explain/" + escapeIDSeg(id)
		}

	case "field_caps":
		if hasBody {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_field_caps"
		} else {
			reqPath = "/_field_caps"
		}

	case "terms_enum":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("terms_enum requires index parameter")
		}
		reqPath = "/" + idx + "/_terms_enum"

	case "scroll":
		method = http.MethodPost
		reqPath = "/_search/scroll"
		if !hasBody {
			bodyObj := make(map[string]any)
			if sid := popString("scroll_id"); sid != "" {
				bodyObj["scroll_id"] = sid
			}
			if sc := popString("scroll"); sc != "" {
				bodyObj["scroll"] = sc
			}
			if len(bodyObj) > 0 {
				rawBody = bodyObj
				hasBody = true
			}
		}

	case "clear_scroll":
		method = http.MethodDelete
		reqPath = "/_search/scroll"
		if rawSID, exists := remaining["scroll_id"]; exists {
			delete(remaining, "scroll_id")
			switch sidVal := ToNative(rawSID).(type) {
			case string:
				if sidVal == "_all" {
					reqPath = "/_search/scroll/_all"
					rawBody = nil
					hasBody = false
				} else if !hasBody && sidVal != "" {
					rawBody = map[string]any{"scroll_id": sidVal}
					hasBody = true
				}
			case []string:
				if len(sidVal) == 1 && sidVal[0] == "_all" {
					reqPath = "/_search/scroll/_all"
					rawBody = nil
					hasBody = false
				} else if !hasBody && len(sidVal) > 0 {
					rawBody = map[string]any{"scroll_id": sidVal}
					hasBody = true
				}
			case []any:
				if len(sidVal) == 1 && fmt.Sprintf("%v", sidVal[0]) == "_all" {
					reqPath = "/_search/scroll/_all"
					rawBody = nil
					hasBody = false
				} else if !hasBody && len(sidVal) > 0 {
					rawBody = map[string]any{"scroll_id": sidVal}
					hasBody = true
				}
			default:
				if sidStr := joinParamValue(sidVal); sidStr == "_all" {
					reqPath = "/_search/scroll/_all"
					rawBody = nil
					hasBody = false
				} else if !hasBody && sidStr != "" {
					rawBody = map[string]any{"scroll_id": sidStr}
					hasBody = true
				}
			}
		}

	case "open_point_in_time":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("open_point_in_time requires index parameter")
		}
		reqPath = "/" + idx + "/_pit"

	case "close_point_in_time":
		method = http.MethodDelete
		reqPath = "/_pit"
		if !hasBody {
			if id := popString("id"); id != "" {
				rawBody = map[string]any{"id": id}
				hasBody = true
			}
		}

	case "update_by_query":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("update_by_query requires index parameter")
		}
		reqPath = "/" + idx + "/_update_by_query"

	case "delete_by_query":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("delete_by_query requires index parameter")
		}
		reqPath = "/" + idx + "/_delete_by_query"

	case "reindex":
		method = http.MethodPost
		reqPath = "/_reindex"

	case "reindex_rethrottle":
		method = http.MethodPost
		taskID := popString("task_id")
		if taskID == "" {
			return nil, fmt.Errorf("reindex_rethrottle requires task_id parameter")
		}
		reqPath = "/_reindex/" + taskID + "/_rethrottle"

	case "update_by_query_rethrottle", "indices.update_by_query_rethrottle":
		method = http.MethodPost
		taskID := popString("task_id")
		if taskID == "" {
			return nil, fmt.Errorf("%s requires task_id parameter", action)
		}
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_update_by_query/" + taskID + "/_rethrottle"
		} else {
			reqPath = "/_update_by_query/" + taskID + "/_rethrottle"
		}

	case "delete_by_query_rethrottle", "indices.delete_by_query_rethrottle":
		method = http.MethodPost
		taskID := popString("task_id")
		if taskID == "" {
			return nil, fmt.Errorf("%s requires task_id parameter", action)
		}
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_delete_by_query/" + taskID + "/_rethrottle"
		} else {
			reqPath = "/_delete_by_query/" + taskID + "/_rethrottle"
		}

	case "ingest.put_pipeline":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ingest.put_pipeline requires id parameter")
		}
		reqPath = "/_ingest/pipeline/" + escapeIDSeg(id)

	case "ingest.get_pipeline":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_ingest/pipeline/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_ingest/pipeline"
		}

	case "ingest.delete_pipeline":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ingest.delete_pipeline requires id parameter")
		}
		reqPath = "/_ingest/pipeline/" + escapeIDSeg(id)

	case "ingest.simulate":
		method = http.MethodPost
		if id := popString("id"); id != "" {
			reqPath = "/_ingest/pipeline/" + escapeIDSeg(id) + "/_simulate"
		} else {
			reqPath = "/_ingest/pipeline/_simulate"
		}

	case "simulate.ingest":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_ingest/_simulate"
		} else {
			reqPath = "/_ingest/_simulate"
		}

	case "cat.indices":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cat/indices/" + idx
		} else {
			reqPath = "/_cat/indices"
		}

	case "cat.aliases":
		method = http.MethodGet
		if name := popPath("name", "alias"); name != "" {
			reqPath = "/_cat/aliases/" + name
		} else {
			reqPath = "/_cat/aliases"
		}

	case "cat.count":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cat/count/" + idx
		} else {
			reqPath = "/_cat/count"
		}

	case "cat.health":
		method = http.MethodGet
		reqPath = "/_cat/health"

	case "cat.nodes":
		method = http.MethodGet
		reqPath = "/_cat/nodes"

	case "cat.shards":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cat/shards/" + idx
		} else {
			reqPath = "/_cat/shards"
		}

	case "ping":
		method = http.MethodHead
		reqPath = "/"

	case "indices.resolve_index":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_resolve/index/" + name
		} else {
			reqPath = "/_resolve/index"
		}

	case "indices.create_data_stream", "data_stream.create_data_stream":
		method = http.MethodPut
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/" + name

	case "indices.get_data_stream", "data_stream.get_data_stream":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_data_stream/" + name
		} else {
			reqPath = "/_data_stream"
		}

	case "indices.delete_data_stream", "data_stream.delete_data_stream":
		method = http.MethodDelete
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/" + name

	case "indices.data_stream_stats", "indices.data_streams_stats", "data_stream.data_stream_stats":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_data_stream/" + name + "/_stats"
		} else {
			reqPath = "/_data_stream/_stats"
		}

	case "indices.migrate_to_data_stream", "data_stream.migrate_to_data_stream":
		method = http.MethodPost
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/_migrate/" + name

	case "indices.modify_data_stream", "data_stream.modify_data_stream":
		method = http.MethodPost
		reqPath = "/_data_stream/_modify"

	case "indices.promote_data_stream", "data_stream.promote_data_stream":
		method = http.MethodPost
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/_promote/" + name

	case "indices.put_template", "indices.put_template_with_param":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_template/" + escapeIDSeg(name)

	case "indices.get_template":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_template/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_template"
		}

	case "indices.delete_template":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.delete_template requires name parameter")
		}
		reqPath = "/_template/" + escapeCommaIDSegs(name)

	case "indices.exists_template":
		method = http.MethodHead
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.exists_template requires name parameter")
		}
		reqPath = "/_template/" + escapeIDSeg(name)

	case "indices.clone":
		method = http.MethodPost
		idx := popPath("index")
		target := popPath("target")
		if idx == "" || target == "" {
			return nil, fmt.Errorf("indices.clone requires index and target parameters")
		}
		reqPath = "/" + idx + "/_clone/" + target

	case "indices.shrink":
		method = http.MethodPost
		idx := popPath("index")
		target := popPath("target")
		if idx == "" || target == "" {
			return nil, fmt.Errorf("indices.shrink requires index and target parameters")
		}
		reqPath = "/" + idx + "/_shrink/" + target

	case "indices.split":
		method = http.MethodPost
		idx := popPath("index")
		target := popPath("target")
		if idx == "" || target == "" {
			return nil, fmt.Errorf("indices.split requires index and target parameters")
		}
		reqPath = "/" + idx + "/_split/" + target

	case "search_shards":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_search_shards"
		} else {
			reqPath = "/_search_shards"
		}

	case "ilm.put_lifecycle":
		method = http.MethodPut
		pol := popString("policy", "policy_id", "name")
		if pol == "" {
			return nil, fmt.Errorf("ilm.put_lifecycle requires policy parameter")
		}
		reqPath = "/_ilm/policy/" + escapeIDSeg(pol)

	case "ilm.get_lifecycle":
		method = http.MethodGet
		if pol := popString("policy", "policy_id", "name"); pol != "" {
			reqPath = "/_ilm/policy/" + escapeCommaIDSegs(pol)
		} else {
			reqPath = "/_ilm/policy"
		}

	case "ilm.delete_lifecycle":
		method = http.MethodDelete
		pol := popString("policy", "policy_id", "name")
		if pol == "" {
			return nil, fmt.Errorf("ilm.delete_lifecycle requires policy parameter")
		}
		reqPath = "/_ilm/policy/" + escapeIDSeg(pol)

	case "ilm.explain_lifecycle":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_ilm/explain"
		} else {
			reqPath = "/_ilm/explain"
		}

	case "ilm.get_status":
		method = http.MethodGet
		reqPath = "/_ilm/status"

	case "ilm.start":
		method = http.MethodPost
		reqPath = "/_ilm/start"

	case "ilm.stop":
		method = http.MethodPost
		reqPath = "/_ilm/stop"

	case "ilm.move_to_step":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ilm.move_to_step requires index parameter")
		}
		reqPath = "/_ilm/move/" + idx

	case "ilm.remove_policy":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ilm.remove_policy requires index parameter")
		}
		reqPath = "/" + idx + "/_ilm/remove"

	case "ilm.retry":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ilm.retry requires index parameter")
		}
		reqPath = "/" + idx + "/_ilm/retry"

	case "enrich.put_policy":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("enrich.put_policy requires name parameter")
		}
		reqPath = "/_enrich/policy/" + escapeIDSeg(name)

	case "enrich.get_policy":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_enrich/policy/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_enrich/policy"
		}

	case "enrich.delete_policy":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("enrich.delete_policy requires name parameter")
		}
		reqPath = "/_enrich/policy/" + escapeCommaIDSegs(name)

	case "enrich.execute_policy":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("enrich.execute_policy requires name parameter")
		}
		reqPath = "/_enrich/policy/" + escapeIDSeg(name) + "/_execute"

	case "enrich.stats":
		method = http.MethodGet
		reqPath = "/_enrich/_stats"

	case "ingest.exists_pipeline":
		method = http.MethodHead
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ingest.exists_pipeline requires id parameter")
		}
		reqPath = "/_ingest/pipeline/" + escapeIDSeg(id)

	case "put_script":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("put_script requires id parameter")
		}
		if ctxName := popString("context"); ctxName != "" {
			reqPath = "/_scripts/" + escapeIDSeg(id) + "/" + escapeIDSeg(ctxName)
		} else {
			reqPath = "/_scripts/" + escapeIDSeg(id)
		}

	case "get_script":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("get_script requires id parameter")
		}
		reqPath = "/_scripts/" + escapeIDSeg(id)

	case "delete_script":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("delete_script requires id parameter")
		}
		reqPath = "/_scripts/" + escapeIDSeg(id)

	case "exists_script":
		method = http.MethodHead
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("exists_script requires id parameter")
		}
		reqPath = "/_scripts/" + escapeIDSeg(id)

	case "get_script_context":
		method = http.MethodGet
		reqPath = "/_scripts/_context"

	case "get_script_languages":
		method = http.MethodGet
		reqPath = "/_scripts/_languages"

	case "execute_painless_execute", "scripts_painless_execute":
		method = http.MethodPost
		reqPath = "/_scripts/painless/_execute"
		if !hasBody {
			bodyObj := make(map[string]any)
			for _, k := range []string{"script", "context", "context_setup"} {
				if v, ok := remaining[k]; ok {
					bodyObj[k] = v
					delete(remaining, k)
				}
			}
			if len(bodyObj) > 0 {
				rawBody = bodyObj
				hasBody = true
			}
		}

	case "search_template":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_search/template"
		} else {
			reqPath = "/_search/template"
		}

	case "render_search_template":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if id := popString("id"); id != "" {
			reqPath = "/_render/template/" + escapeIDSeg(id)
		} else {
			reqPath = "/_render/template"
		}

	case "msearch_template":
		method = http.MethodPost
		isNDJSON = true
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_msearch/template"
		} else {
			reqPath = "/_msearch/template"
		}

	case "termvectors", "indices.get_termvectors":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		idx := popPath("index")
		docType := popString("type")
		if idx == "" {
			return nil, fmt.Errorf("%s requires index parameter", action)
		}
		id := popString("id")
		switch {
		case docType != "" && id != "":
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/" + escapeIDSeg(id) + "/_termvectors"
		case docType != "":
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/_termvectors"
		case id != "":
			reqPath = "/" + idx + "/_termvectors/" + escapeIDSeg(id)
		default:
			reqPath = "/" + idx + "/_termvectors"
		}

	case "mtermvectors":
		method = http.MethodPost
		idx := popPath("index")
		docType := popString("type")
		switch {
		case idx != "" && docType != "":
			reqPath = "/" + idx + "/" + escapeIDSeg(docType) + "/_mtermvectors"
		case idx != "":
			reqPath = "/" + idx + "/_mtermvectors"
		case docType != "":
			reqPath = "/_all/" + escapeIDSeg(docType) + "/_mtermvectors"
		default:
			reqPath = "/_mtermvectors"
		}

	case "rank_eval":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_rank_eval"
		} else {
			reqPath = "/_rank_eval"
		}

	case "search_mvt":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		idx := popPath("index")
		field := popString("field")
		zoom := popString("zoom")
		x := popString("x")
		y := popString("y")
		if idx == "" || field == "" || zoom == "" || x == "" || y == "" {
			return nil, fmt.Errorf("search_mvt requires index, field, zoom, x, and y parameters")
		}
		reqPath = "/" + idx + "/_mvt/" + escapeIDSeg(field) + "/" + zoom + "/" + x + "/" + y

	case "cat.allocation":
		method = http.MethodGet
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_cat/allocation/" + nodeID
		} else {
			reqPath = "/_cat/allocation"
		}

	case "cat.fielddata":
		method = http.MethodGet
		if fields := popString("fields"); fields != "" {
			reqPath = "/_cat/fielddata/" + fields
		} else {
			reqPath = "/_cat/fielddata"
		}

	case "cat.master":
		method = http.MethodGet
		reqPath = "/_cat/master"

	case "cat.nodeattrs":
		method = http.MethodGet
		reqPath = "/_cat/nodeattrs"

	case "cat.pending_tasks":
		method = http.MethodGet
		reqPath = "/_cat/pending_tasks"

	case "cat.plugins":
		method = http.MethodGet
		reqPath = "/_cat/plugins"

	case "cat.recovery":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cat/recovery/" + idx
		} else {
			reqPath = "/_cat/recovery"
		}

	case "cat.repositories":
		method = http.MethodGet
		reqPath = "/_cat/repositories"

	case "cat.segments":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/_cat/segments/" + idx
		} else {
			reqPath = "/_cat/segments"
		}

	case "cat.tasks":
		method = http.MethodGet
		reqPath = "/_cat/tasks"

	case "cat.thread_pool":
		method = http.MethodGet
		if patterns := popString("thread_pool_patterns"); patterns != "" {
			reqPath = "/_cat/thread_pool/" + patterns
		} else {
			reqPath = "/_cat/thread_pool"
		}

	case "cat.templates":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_cat/templates/" + name
		} else {
			reqPath = "/_cat/templates"
		}

	case "indices.recovery":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_recovery"
		} else {
			reqPath = "/_recovery"
		}

	case "indices.segments":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_segments"
		} else {
			reqPath = "/_segments"
		}

	case "indices.shard_stores":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_shard_stores"
		} else {
			reqPath = "/_shard_stores"
		}

	case "indices.clear_cache":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_cache/clear"
		} else {
			reqPath = "/_cache/clear"
		}

	case "indices.open":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.open requires index parameter")
		}
		reqPath = "/" + idx + "/_open"

	case "indices.close":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.close requires index parameter")
		}
		reqPath = "/" + idx + "/_close"

	case "indices.flush_synced":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_flush/synced"
		} else {
			reqPath = "/_flush/synced"
		}

	case "indices.freeze":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.freeze requires index parameter")
		}
		reqPath = "/" + idx + "/_freeze"

	case "indices.unfreeze":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.unfreeze requires index parameter")
		}
		reqPath = "/" + idx + "/_unfreeze"

	case "tasks.list":
		method = http.MethodGet
		reqPath = "/_tasks"

	case "tasks.get":
		method = http.MethodGet
		taskID := popString("task_id")
		if taskID == "" {
			return nil, fmt.Errorf("tasks.get requires task_id parameter")
		}
		reqPath = "/_tasks/" + taskID

	case "tasks.cancel":
		method = http.MethodPost
		if taskID := popString("task_id"); taskID != "" {
			reqPath = "/_tasks/" + taskID + "/_cancel"
		} else {
			reqPath = "/_tasks/_cancel"
		}

	case "cluster.allocation_explain":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		reqPath = "/_cluster/allocation/explain"

	case "cluster.pending_tasks":
		method = http.MethodGet
		reqPath = "/_cluster/pending_tasks"

	case "cluster.reroute":
		method = http.MethodPost
		reqPath = "/_cluster/reroute"

	case "nodes.usage":
		method = http.MethodGet
		nodeID := popString("node_id")
		metric := popString("metric")
		switch {
		case nodeID != "" && metric != "":
			reqPath = "/_nodes/" + nodeID + "/usage/" + metric
		case nodeID != "":
			reqPath = "/_nodes/" + nodeID + "/usage"
		case metric != "":
			reqPath = "/_nodes/usage/" + metric
		default:
			reqPath = "/_nodes/usage"
		}

	case "nodes.hot_threads":
		method = http.MethodGet
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_nodes/" + nodeID + "/hot_threads"
		} else {
			reqPath = "/_nodes/hot_threads"
		}

	case "knn_search":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_knn_search"
		} else {
			reqPath = "/_knn_search"
		}

	case "cat.data_streams":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_cat/data_streams/" + name
		} else {
			reqPath = "/_cat/data_streams"
		}

	case "snapshot.create_repository", "snapshot.put_repository":
		method = http.MethodPut
		repo := popString("repository")
		if repo == "" {
			return nil, fmt.Errorf("%s requires repository parameter", action)
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo)

	case "snapshot.get_repository":
		method = http.MethodGet
		if repo := popString("repository"); repo != "" {
			reqPath = "/_snapshot/" + escapeCommaIDSegs(repo)
		} else {
			reqPath = "/_snapshot"
		}

	case "snapshot.delete_repository":
		method = http.MethodDelete
		repo := popString("repository")
		if repo == "" {
			return nil, fmt.Errorf("snapshot.delete_repository requires repository parameter")
		}
		reqPath = "/_snapshot/" + escapeCommaIDSegs(repo)

	case "snapshot.verify_repository":
		method = http.MethodPost
		repo := popString("repository")
		if repo == "" {
			return nil, fmt.Errorf("snapshot.verify_repository requires repository parameter")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/_verify"

	case "snapshot.repository_analyze":
		method = http.MethodPost
		repo := popString("repository")
		if repo == "" {
			return nil, fmt.Errorf("snapshot.repository_analyze requires repository parameter")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/_analyze"

	case "snapshot.create":
		method = http.MethodPut
		repo := popString("repository")
		snap := popString("snapshot")
		if repo == "" || snap == "" {
			return nil, fmt.Errorf("snapshot.create requires repository and snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/" + escapeIDSeg(snap)

	case "snapshot.get":
		method = http.MethodGet
		repo := popString("repository")
		snap := popString("snapshot")
		if repo == "" || snap == "" {
			return nil, fmt.Errorf("snapshot.get requires repository and snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeCommaIDSegs(repo) + "/" + escapeCommaIDSegs(snap)

	case "snapshot.delete":
		method = http.MethodDelete
		repo := popString("repository")
		snap := popString("snapshot")
		if repo == "" || snap == "" {
			return nil, fmt.Errorf("snapshot.delete requires repository and snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/" + escapeCommaIDSegs(snap)

	case "snapshot.status":
		method = http.MethodGet
		repo := popString("repository")
		snap := popString("snapshot")
		switch {
		case repo != "" && snap != "":
			reqPath = "/_snapshot/" + escapeCommaIDSegs(repo) + "/" + escapeCommaIDSegs(snap) + "/_status"
		case repo != "":
			reqPath = "/_snapshot/" + escapeCommaIDSegs(repo) + "/_status"
		default:
			reqPath = "/_snapshot/_status"
		}

	case "snapshot.restore":
		method = http.MethodPost
		repo := popString("repository")
		snap := popString("snapshot")
		if repo == "" || snap == "" {
			return nil, fmt.Errorf("snapshot.restore requires repository and snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/" + escapeIDSeg(snap) + "/_restore"

	case "cat.snapshots":
		method = http.MethodGet
		if repo := popString("repository"); repo != "" {
			reqPath = "/_cat/snapshots/" + escapeCommaIDSegs(repo)
		} else {
			reqPath = "/_cat/snapshots"
		}

	case "cluster.remote_info":
		method = http.MethodGet
		reqPath = "/_remote/info"

	case "nodes.reload_secure_settings":
		method = http.MethodPost
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_nodes/" + nodeID + "/reload_secure_settings"
		} else {
			reqPath = "/_nodes/reload_secure_settings"
		}

	case "indices.simulate_template":
		method = http.MethodPost
		if name := popString("name"); name != "" {
			reqPath = "/_index_template/_simulate/" + escapeIDSeg(name)
		} else {
			reqPath = "/_index_template/_simulate"
		}

	case "indices.simulate_index_template":
		method = http.MethodPost
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("indices.simulate_index_template requires name parameter")
		}
		reqPath = "/_index_template/_simulate_index/" + escapeIDSeg(name)

	case "indices.add_block":
		method = http.MethodPut
		idx := popPath("index")
		block := popString("block")
		if idx == "" || block == "" {
			return nil, fmt.Errorf("indices.add_block requires index and block parameters")
		}
		reqPath = "/" + idx + "/_block/" + escapeIDSeg(block)

	case "indices.downgrade":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("indices.downgrade requires index parameter")
		}
		reqPath = "/" + idx + "/_downgrade"

	case "slm.put_lifecycle":
		method = http.MethodPut
		pol := popString("policy_id", "policy", "id", "name")
		if pol == "" {
			return nil, fmt.Errorf("slm.put_lifecycle requires policy_id parameter")
		}
		reqPath = "/_slm/policy/" + escapeIDSeg(pol)

	case "slm.get_lifecycle":
		method = http.MethodGet
		if pol := popString("policy_id", "policy", "id", "name"); pol != "" {
			reqPath = "/_slm/policy/" + escapeCommaIDSegs(pol)
		} else {
			reqPath = "/_slm/policy"
		}

	case "slm.delete_lifecycle":
		method = http.MethodDelete
		pol := popString("policy_id", "policy", "id", "name")
		if pol == "" {
			return nil, fmt.Errorf("slm.delete_lifecycle requires policy_id parameter")
		}
		reqPath = "/_slm/policy/" + escapeIDSeg(pol)

	case "slm.execute_lifecycle":
		method = http.MethodPost
		pol := popString("policy_id", "policy", "id", "name")
		if pol == "" {
			return nil, fmt.Errorf("slm.execute_lifecycle requires policy_id parameter")
		}
		reqPath = "/_slm/policy/" + escapeIDSeg(pol) + "/_execute"

	case "slm.execute_retention":
		method = http.MethodPost
		reqPath = "/_slm/_execute_retention"

	case "slm.get_stats":
		method = http.MethodGet
		reqPath = "/_slm/stats"

	case "slm.get_status":
		method = http.MethodGet
		reqPath = "/_slm/status"

	case "slm.start":
		method = http.MethodPost
		reqPath = "/_slm/start"

	case "slm.stop":
		method = http.MethodPost
		reqPath = "/_slm/stop"

	case "ingest.processor_grok":
		method = http.MethodGet
		reqPath = "/_ingest/processor/grok"

	case "ingest.geo_ip_stats":
		method = http.MethodGet
		reqPath = "/_ingest/geoip/stats"

	case "watcher.put_watch":
		method = http.MethodPut
		id := popString("id", "watch_id")
		if id == "" {
			return nil, fmt.Errorf("watcher.put_watch requires id parameter")
		}
		reqPath = "/_watcher/watch/" + escapeIDSeg(id)

	case "watcher.get_watch":
		method = http.MethodGet
		id := popString("id", "watch_id")
		if id == "" {
			return nil, fmt.Errorf("watcher.get_watch requires id parameter")
		}
		reqPath = "/_watcher/watch/" + escapeIDSeg(id)

	case "watcher.delete_watch":
		method = http.MethodDelete
		id := popString("id", "watch_id")
		if id == "" {
			return nil, fmt.Errorf("watcher.delete_watch requires id parameter")
		}
		reqPath = "/_watcher/watch/" + escapeIDSeg(id)

	case "watcher.execute_watch":
		method = http.MethodPost
		if id := popString("id", "watch_id"); id != "" {
			reqPath = "/_watcher/watch/" + escapeIDSeg(id) + "/_execute"
		} else {
			reqPath = "/_watcher/watch/_execute"
		}

	case "watcher.ack_watch":
		method = http.MethodPut
		watchID := popString("watch_id", "id")
		actionID := popString("action_id")
		if watchID == "" {
			return nil, fmt.Errorf("watcher.ack_watch requires watch_id parameter")
		}
		if actionID != "" {
			reqPath = "/_watcher/watch/" + escapeIDSeg(watchID) + "/_ack/" + escapeCommaIDSegs(actionID)
		} else {
			reqPath = "/_watcher/watch/" + escapeIDSeg(watchID) + "/_ack"
		}

	case "watcher.activate_watch":
		method = http.MethodPut
		watchID := popString("watch_id", "id")
		if watchID == "" {
			return nil, fmt.Errorf("watcher.activate_watch requires watch_id parameter")
		}
		reqPath = "/_watcher/watch/" + escapeIDSeg(watchID) + "/_activate"

	case "watcher.deactivate_watch":
		method = http.MethodPut
		watchID := popString("watch_id", "id")
		if watchID == "" {
			return nil, fmt.Errorf("watcher.deactivate_watch requires watch_id parameter")
		}
		reqPath = "/_watcher/watch/" + escapeIDSeg(watchID) + "/_deactivate"

	case "watcher.stats":
		method = http.MethodGet
		if metric := popString("metric"); metric != "" {
			reqPath = "/_watcher/stats/" + escapeCommaIDSegs(metric)
		} else {
			reqPath = "/_watcher/stats"
		}

	case "watcher.start":
		method = http.MethodPost
		reqPath = "/_watcher/_start"

	case "watcher.stop":
		method = http.MethodPost
		reqPath = "/_watcher/_stop"

	case "transform.put_transform":
		method = http.MethodPut
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.put_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id)

	case "transform.get_transform":
		method = http.MethodGet
		if id := popString("transform_id", "id"); id != "" {
			reqPath = "/_transform/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_transform"
		}

	case "transform.delete_transform":
		method = http.MethodDelete
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.delete_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id)

	case "transform.start_transform":
		method = http.MethodPost
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.start_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id) + "/_start"

	case "transform.stop_transform":
		method = http.MethodPost
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.stop_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeCommaIDSegs(id) + "/_stop"

	case "transform.get_transform_stats":
		method = http.MethodGet
		if id := popString("transform_id", "id"); id != "" {
			reqPath = "/_transform/" + escapeCommaIDSegs(id) + "/_stats"
		} else {
			reqPath = "/_transform/_stats"
		}

	case "transform.preview_transform":
		method = http.MethodPost
		id := firstNonEmptyParam(params, "transform_id", "id")
		delete(remaining, "transform_id")
		delete(remaining, "id")
		if id != "" {
			reqPath = "/_transform/" + escapeIDSeg(id) + "/_preview"
		} else {
			reqPath = "/_transform/_preview"
		}

	case "dangling_indices.list_dangling_indices":
		method = http.MethodGet
		reqPath = "/_dangling"

	case "dangling_indices.import_dangling_index":
		method = http.MethodPost
		uuid := popString("index_uuid")
		if uuid == "" {
			return nil, fmt.Errorf("dangling_indices.import_dangling_index requires index_uuid parameter")
		}
		reqPath = "/_dangling/" + escapeIDSeg(uuid)

	case "dangling_indices.delete_dangling_index":
		method = http.MethodDelete
		uuid := popString("index_uuid")
		if uuid == "" {
			return nil, fmt.Errorf("dangling_indices.delete_dangling_index requires index_uuid parameter")
		}
		reqPath = "/_dangling/" + escapeIDSeg(uuid)

	case "autoscaling.put_autoscaling_policy":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("autoscaling.put_autoscaling_policy requires name parameter")
		}
		reqPath = "/_autoscaling/policy/" + escapeIDSeg(name)

	case "autoscaling.get_autoscaling_policy":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_autoscaling/policy/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_autoscaling/policy"
		}

	case "autoscaling.delete_autoscaling_policy":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("autoscaling.delete_autoscaling_policy requires name parameter")
		}
		reqPath = "/_autoscaling/policy/" + escapeIDSeg(name)

	case "autoscaling.get_autoscaling_capacity":
		method = http.MethodGet
		reqPath = "/_autoscaling/capacity"

	case "transform.update_transform":
		method = http.MethodPost
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.update_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id) + "/_update"

	case "synonyms.put_synonym":
		method = http.MethodPut
		id := popString("id", "synonyms_set", "set_id")
		if id == "" {
			return nil, fmt.Errorf("synonyms.put_synonym requires id parameter")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(id)

	case "synonyms.get_synonym":
		method = http.MethodGet
		id := popString("id", "synonyms_set", "set_id")
		if id == "" {
			return nil, fmt.Errorf("synonyms.get_synonym requires id parameter")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(id)

	case "synonyms.get_synonyms_sets":
		method = http.MethodGet
		reqPath = "/_synonyms"

	case "synonyms.delete_synonym":
		method = http.MethodDelete
		id := popString("id", "synonyms_set", "set_id")
		if id == "" {
			return nil, fmt.Errorf("synonyms.delete_synonym requires id parameter")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(id)

	case "synonyms.put_synonym_rule":
		method = http.MethodPut
		setID := popString("set_id", "synonyms_set", "id")
		ruleID := popString("rule_id")
		if setID == "" || ruleID == "" {
			return nil, fmt.Errorf("synonyms.put_synonym_rule requires set_id and rule_id parameters")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(setID) + "/" + escapeIDSeg(ruleID)

	case "synonyms.get_synonym_rule":
		method = http.MethodGet
		setID := popString("set_id", "synonyms_set", "id")
		ruleID := popString("rule_id")
		if setID == "" || ruleID == "" {
			return nil, fmt.Errorf("synonyms.get_synonym_rule requires set_id and rule_id parameters")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(setID) + "/" + escapeIDSeg(ruleID)

	case "synonyms.delete_synonym_rule":
		method = http.MethodDelete
		setID := popString("set_id", "synonyms_set", "id")
		ruleID := popString("rule_id")
		if setID == "" || ruleID == "" {
			return nil, fmt.Errorf("synonyms.delete_synonym_rule requires set_id and rule_id parameters")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(setID) + "/" + escapeIDSeg(ruleID)

	case "synonyms.reload_synonym":
		method = http.MethodPost
		id := popString("id", "synonyms_set", "set_id")
		if id == "" {
			return nil, fmt.Errorf("synonyms.reload_synonym requires id parameter")
		}
		reqPath = "/_synonyms/" + escapeIDSeg(id) + "/_reload"

	case "query_rules.put_ruleset":
		method = http.MethodPut
		rulesetID := popString("ruleset_id", "id")
		if rulesetID == "" {
			return nil, fmt.Errorf("query_rules.put_ruleset requires ruleset_id parameter")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID)

	case "query_rules.get_ruleset":
		method = http.MethodGet
		rulesetID := popString("ruleset_id", "id")
		if rulesetID == "" {
			return nil, fmt.Errorf("query_rules.get_ruleset requires ruleset_id parameter")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID)

	case "query_rules.list_rulesets":
		method = http.MethodGet
		reqPath = "/_query_rules"

	case "query_rules.delete_ruleset":
		method = http.MethodDelete
		rulesetID := popString("ruleset_id", "id")
		if rulesetID == "" {
			return nil, fmt.Errorf("query_rules.delete_ruleset requires ruleset_id parameter")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID)

	case "query_rules.put_rule":
		method = http.MethodPut
		rulesetID := popString("ruleset_id", "id")
		ruleID := popString("rule_id")
		if rulesetID == "" || ruleID == "" {
			return nil, fmt.Errorf("query_rules.put_rule requires ruleset_id and rule_id parameters")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID) + "/_rule/" + escapeIDSeg(ruleID)

	case "query_rules.get_rule":
		method = http.MethodGet
		rulesetID := popString("ruleset_id", "id")
		ruleID := popString("rule_id")
		if rulesetID == "" || ruleID == "" {
			return nil, fmt.Errorf("query_rules.get_rule requires ruleset_id and rule_id parameters")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID) + "/_rule/" + escapeIDSeg(ruleID)

	case "query_rules.delete_rule":
		method = http.MethodDelete
		rulesetID := popString("ruleset_id", "id")
		ruleID := popString("rule_id")
		if rulesetID == "" || ruleID == "" {
			return nil, fmt.Errorf("query_rules.delete_rule requires ruleset_id and rule_id parameters")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID) + "/_rule/" + escapeIDSeg(ruleID)

	case "query_rules.test":
		method = http.MethodPost
		rulesetID := popString("ruleset_id", "id")
		if rulesetID == "" {
			return nil, fmt.Errorf("query_rules.test requires ruleset_id parameter")
		}
		reqPath = "/_query_rules/" + escapeIDSeg(rulesetID) + "/_test"

	case "features.get_features":
		method = http.MethodGet
		reqPath = "/_features"

	case "features.reset_features":
		method = http.MethodPost
		reqPath = "/_features/_reset"

	case "cluster.post_voting_config_exclusions":
		method = http.MethodPost
		reqPath = "/_cluster/voting_config_exclusions"

	case "cluster.post_voting_config_exclusions_with_node_name_part":
		method = http.MethodPost
		nodeName := popString("node_name")
		if nodeName == "" {
			return nil, fmt.Errorf("cluster.post_voting_config_exclusions_with_node_name_part requires node_name parameter")
		}
		reqPath = "/_cluster/voting_config_exclusions/" + escapeIDSeg(nodeName)

	case "cluster.delete_voting_config_exclusions":
		method = http.MethodDelete
		reqPath = "/_cluster/voting_config_exclusions"

	case "migration.deprecations":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_migration/deprecations"
		} else {
			reqPath = "/_migration/deprecations"
		}

	case "migration.get_feature_upgrade_status":
		method = http.MethodGet
		reqPath = "/_migration/system_features"

	case "migration.post_feature_upgrade":
		method = http.MethodPost
		reqPath = "/_migration/system_features"

	case "shutdown.put_node":
		method = http.MethodPut
		nodeID := popString("node_id")
		if nodeID == "" {
			return nil, fmt.Errorf("shutdown.put_node requires node_id parameter")
		}
		reqPath = "/_nodes/" + escapeIDSeg(nodeID) + "/shutdown"

	case "shutdown.get_node":
		method = http.MethodGet
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_nodes/" + escapeCommaIDSegs(nodeID) + "/shutdown"
		} else {
			reqPath = "/_nodes/shutdown"
		}

	case "shutdown.delete_node":
		method = http.MethodDelete
		nodeID := popString("node_id")
		if nodeID == "" {
			return nil, fmt.Errorf("shutdown.delete_node requires node_id parameter")
		}
		reqPath = "/_nodes/" + escapeIDSeg(nodeID) + "/shutdown"

	case "rollup.put_job":
		method = http.MethodPut
		id := popString("id", "job_id")
		if id == "" {
			return nil, fmt.Errorf("rollup.put_job requires id parameter")
		}
		reqPath = "/_rollup/job/" + escapeIDSeg(id)

	case "rollup.get_jobs":
		method = http.MethodGet
		if id := popString("id", "job_id"); id != "" {
			reqPath = "/_rollup/job/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_rollup/job"
		}

	case "rollup.delete_job":
		method = http.MethodDelete
		id := popString("id", "job_id")
		if id == "" {
			return nil, fmt.Errorf("rollup.delete_job requires id parameter")
		}
		reqPath = "/_rollup/job/" + escapeIDSeg(id)

	case "rollup.start_job":
		method = http.MethodPost
		id := popString("id", "job_id")
		if id == "" {
			return nil, fmt.Errorf("rollup.start_job requires id parameter")
		}
		reqPath = "/_rollup/job/" + escapeIDSeg(id) + "/_start"

	case "rollup.stop_job":
		method = http.MethodPost
		id := popString("id", "job_id")
		if id == "" {
			return nil, fmt.Errorf("rollup.stop_job requires id parameter")
		}
		reqPath = "/_rollup/job/" + escapeIDSeg(id) + "/_stop"

	case "rollup.get_rollup_caps":
		method = http.MethodGet
		if id := popPath("id", "index"); id != "" {
			reqPath = "/_rollup/data/" + id
		} else {
			reqPath = "/_rollup/data/_all"
		}

	case "rollup.get_rollup_index_caps":
		method = http.MethodGet
		idx := popPath("index", "id")
		if idx == "" {
			return nil, fmt.Errorf("rollup.get_rollup_index_caps requires index parameter")
		}
		reqPath = "/" + idx + "/_rollup/data"

	case "rollup.rollup_search":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("rollup.rollup_search requires index parameter")
		}
		reqPath = "/" + idx + "/_rollup_search"

	case "ccr.put_auto_follow_pattern":
		method = http.MethodPut
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("ccr.put_auto_follow_pattern requires name parameter")
		}
		reqPath = "/_ccr/auto_follow/" + escapeIDSeg(name)

	case "ccr.get_auto_follow_pattern":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_ccr/auto_follow/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_ccr/auto_follow"
		}

	case "ccr.delete_auto_follow_pattern":
		method = http.MethodDelete
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("ccr.delete_auto_follow_pattern requires name parameter")
		}
		reqPath = "/_ccr/auto_follow/" + escapeIDSeg(name)

	case "ccr.pause_auto_follow_pattern":
		method = http.MethodPost
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("ccr.pause_auto_follow_pattern requires name parameter")
		}
		reqPath = "/_ccr/auto_follow/" + escapeIDSeg(name) + "/_pause"

	case "ccr.resume_auto_follow_pattern":
		method = http.MethodPost
		name := popString("name")
		if name == "" {
			return nil, fmt.Errorf("ccr.resume_auto_follow_pattern requires name parameter")
		}
		reqPath = "/_ccr/auto_follow/" + escapeIDSeg(name) + "/_resume"

	case "ccr.follow":
		method = http.MethodPut
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.follow requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/follow"

	case "ccr.follow_info":
		method = http.MethodGet
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.follow_info requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/info"

	case "ccr.follow_stats":
		method = http.MethodGet
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.follow_stats requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/stats"

	case "ccr.pause_follow":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.pause_follow requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/pause_follow"

	case "ccr.resume_follow":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.resume_follow requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/resume_follow"

	case "ccr.unfollow":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.unfollow requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/unfollow"

	case "ccr.forget_follower":
		method = http.MethodPost
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("ccr.forget_follower requires index parameter")
		}
		reqPath = "/" + idx + "/_ccr/forget_follower"

	case "ccr.stats":
		method = http.MethodGet
		reqPath = "/_ccr/stats"

	case "searchable_snapshots.mount":
		method = http.MethodPost
		repo := popString("repository")
		snap := popString("snapshot")
		if repo == "" || snap == "" {
			return nil, fmt.Errorf("searchable_snapshots.mount requires repository and snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/" + escapeIDSeg(snap) + "/_mount"

	case "searchable_snapshots.stats":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_searchable_snapshots/stats"
		} else {
			reqPath = "/_searchable_snapshots/stats"
		}

	case "searchable_snapshots.cache_stats":
		method = http.MethodGet
		reqPath = "/_searchable_snapshots/cache/stats"

	case "searchable_snapshots.clear_cache":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_searchable_snapshots/cache/clear"
		} else {
			reqPath = "/_searchable_snapshots/cache/clear"
		}

	case "security.authenticate":
		method = http.MethodGet
		reqPath = "/_security/_authenticate"

	case "security.put_user":
		method = http.MethodPut
		username := popString("username", "name", "id")
		if username == "" {
			return nil, fmt.Errorf("security.put_user requires username parameter")
		}
		reqPath = "/_security/user/" + escapeIDSeg(username)

	case "security.get_user":
		method = http.MethodGet
		if username := popString("username", "name", "id"); username != "" {
			reqPath = "/_security/user/" + escapeCommaIDSegs(username)
		} else {
			reqPath = "/_security/user"
		}

	case "security.delete_user":
		method = http.MethodDelete
		username := popString("username", "name", "id")
		if username == "" {
			return nil, fmt.Errorf("security.delete_user requires username parameter")
		}
		reqPath = "/_security/user/" + escapeIDSeg(username)

	case "security.enable_user":
		method = http.MethodPut
		username := popString("username", "name", "id")
		if username == "" {
			return nil, fmt.Errorf("security.enable_user requires username parameter")
		}
		reqPath = "/_security/user/" + escapeIDSeg(username) + "/_enable"

	case "security.disable_user":
		method = http.MethodPut
		username := popString("username", "name", "id")
		if username == "" {
			return nil, fmt.Errorf("security.disable_user requires username parameter")
		}
		reqPath = "/_security/user/" + escapeIDSeg(username) + "/_disable"

	case "security.change_password":
		method = http.MethodPost
		if username := popString("username", "name", "id"); username != "" {
			reqPath = "/_security/user/" + escapeIDSeg(username) + "/_password"
		} else {
			reqPath = "/_security/user/_password"
		}

	case "security.has_privileges":
		method = http.MethodPost
		if username := popString("username", "name", "id"); username != "" {
			reqPath = "/_security/user/" + escapeIDSeg(username) + "/_has_privileges"
		} else {
			reqPath = "/_security/user/_has_privileges"
		}

	case "security.put_role":
		method = http.MethodPut
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("security.put_role requires name parameter")
		}
		reqPath = "/_security/role/" + escapeIDSeg(name)

	case "security.get_role":
		method = http.MethodGet
		if name := popString("name", "id"); name != "" {
			reqPath = "/_security/role/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_security/role"
		}

	case "security.delete_role":
		method = http.MethodDelete
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("security.delete_role requires name parameter")
		}
		reqPath = "/_security/role/" + escapeIDSeg(name)

	case "security.clear_cached_roles":
		method = http.MethodPost
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("security.clear_cached_roles requires name parameter")
		}
		reqPath = "/_security/role/" + escapeCommaIDSegs(name) + "/_clear_cache"

	case "security.create_api_key":
		method = http.MethodPost
		reqPath = "/_security/api_key"

	case "security.get_api_key":
		method = http.MethodGet
		reqPath = "/_security/api_key"

	case "security.invalidate_api_key":
		method = http.MethodDelete
		reqPath = "/_security/api_key"

	case "security.put_api_key":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("security.put_api_key requires id parameter")
		}
		reqPath = "/_security/api_key/" + escapeIDSeg(id)

	case "security.update_api_key":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("security.update_api_key requires id parameter")
		}
		reqPath = "/_security/api_key/" + escapeIDSeg(id)

	case "security.bulk_put_role":
		method = http.MethodPost
		reqPath = "/_security/role"

	case "security.bulk_delete_role":
		method = http.MethodDelete
		reqPath = "/_security/role"

	case "security.bulk_update_api_keys":
		method = http.MethodPost
		reqPath = "/_security/api_key/_bulk_update"

	case "security.query_user":
		method = http.MethodPost
		reqPath = "/_security/_query/user"

	case "security.query_role":
		method = http.MethodPost
		reqPath = "/_security/_query/role"

	case "security.get_user_privileges":
		method = http.MethodGet
		reqPath = "/_security/user/_privileges"

	case "security.clear_cached_privileges":
		method = http.MethodPost
		app := popString("application")
		if app == "" {
			return nil, fmt.Errorf("security.clear_cached_privileges requires application parameter")
		}
		reqPath = "/_security/privilege/" + escapeCommaIDSegs(app) + "/_clear_cache"

	case "security.clear_cached_service_tokens":
		method = http.MethodPost
		ns := popString("namespace")
		svc := popString("service")
		tokenName := popString("token_name", "name")
		if ns == "" || svc == "" || tokenName == "" {
			return nil, fmt.Errorf("security.clear_cached_service_tokens requires namespace, service, and token_name parameters")
		}
		reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential/token/" + escapeCommaIDSegs(tokenName) + "/_clear_cache"

	case "security.oidc_prepare_authentication":
		method = http.MethodPost
		reqPath = "/_security/oidc/prepare"

	case "security.oidc_authenticate":
		method = http.MethodPost
		reqPath = "/_security/oidc/authenticate"

	case "security.oidc_logout":
		method = http.MethodPost
		reqPath = "/_security/oidc/logout"

	case "security.saml_prepare_authentication":
		method = http.MethodPost
		reqPath = "/_security/saml/prepare"

	case "security.saml_authenticate":
		method = http.MethodPost
		reqPath = "/_security/saml/authenticate"

	case "security.saml_logout":
		method = http.MethodPost
		reqPath = "/_security/saml/logout"

	case "security.saml_invalidate":
		method = http.MethodPost
		reqPath = "/_security/saml/invalidate"

	case "security.saml_complete_logout":
		method = http.MethodPost
		reqPath = "/_security/saml/complete_logout"

	case "security.saml_service_provider_metadata":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		reqPath = "/_security/saml/metadata"

	case "security.delegate_pki":
		method = http.MethodPost
		reqPath = "/_security/delegate_pki"

	case "security.get_certificates":
		method = http.MethodGet
		reqPath = "/_security/ssl/certificates"

	case "security.grant_api_key":
		method = http.MethodPost
		reqPath = "/_security/api_key/_grant"

	case "security.query_api_keys":
		method = http.MethodPost
		reqPath = "/_security/_query/api_key"

	case "security.clear_api_key_cache":
		method = http.MethodPost
		reqPath = "/_security/_clear_api_key_cache"

	case "security.get_builtin_privileges":
		method = http.MethodGet
		reqPath = "/_security/privilege/_builtin"

	case "security.put_privileges":
		method = http.MethodPut
		reqPath = "/_security/privilege"

	case "security.get_privileges":
		method = http.MethodGet
		app := popString("application")
		name := popString("name")
		switch {
		case app != "" && name != "":
			reqPath = "/_security/privilege/" + escapeCommaIDSegs(app) + "/" + escapeCommaIDSegs(name)
		case app != "":
			reqPath = "/_security/privilege/" + escapeCommaIDSegs(app)
		default:
			reqPath = "/_security/privilege"
		}

	case "security.delete_privileges":
		method = http.MethodDelete
		app := popString("application")
		name := popString("name")
		if app == "" || name == "" {
			return nil, fmt.Errorf("security.delete_privileges requires application and name parameters")
		}
		reqPath = "/_security/privilege/" + escapeIDSeg(app) + "/" + escapeCommaIDSegs(name)

	case "security.create_service_token":
		method = http.MethodPost
		ns := popString("namespace")
		svc := popString("service")
		tokenName := popString("token_name", "name")
		if ns == "" || svc == "" {
			return nil, fmt.Errorf("security.create_service_token requires namespace and service parameters")
		}
		if tokenName != "" {
			reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential/token/" + escapeIDSeg(tokenName)
		} else {
			reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential/token"
		}

	case "security.delete_service_token":
		method = http.MethodDelete
		ns := popString("namespace")
		svc := popString("service")
		tokenName := popString("token_name", "name")
		if ns == "" || svc == "" || tokenName == "" {
			return nil, fmt.Errorf("security.delete_service_token requires namespace, service, and token_name parameters")
		}
		reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential/token/" + escapeIDSeg(tokenName)

	case "security.list_service_tokens":
		method = http.MethodGet
		ns := popString("namespace")
		svc := popString("service")
		if ns == "" || svc == "" {
			return nil, fmt.Errorf("security.list_service_tokens requires namespace and service parameters")
		}
		reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential/token"

	case "security.get_service_accounts":
		method = http.MethodGet
		ns := popString("namespace")
		svc := popString("service")
		switch {
		case ns != "" && svc != "":
			reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc)
		case ns != "":
			reqPath = "/_security/service/" + escapeIDSeg(ns)
		default:
			reqPath = "/_security/service"
		}

	case "security.get_service_credentials":
		method = http.MethodGet
		ns := popString("namespace")
		svc := popString("service")
		if ns == "" || svc == "" {
			return nil, fmt.Errorf("security.get_service_credentials requires namespace and service parameters")
		}
		reqPath = "/_security/service/" + escapeIDSeg(ns) + "/" + escapeIDSeg(svc) + "/credential"

	case "security.get_token":
		method = http.MethodPost
		reqPath = "/_security/oauth2/token"

	case "security.invalidate_token":
		method = http.MethodDelete
		reqPath = "/_security/oauth2/token"

	case "logstash.put_pipeline":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("logstash.put_pipeline requires id parameter")
		}
		reqPath = "/_logstash/pipeline/" + escapeIDSeg(id)

	case "logstash.get_pipeline":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_logstash/pipeline/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_logstash/pipeline"
		}

	case "logstash.delete_pipeline":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("logstash.delete_pipeline requires id parameter")
		}
		reqPath = "/_logstash/pipeline/" + escapeCommaIDSegs(id)

	case "logstash.exists_pipeline":
		method = http.MethodHead
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("logstash.exists_pipeline requires id parameter")
		}
		reqPath = "/_logstash/pipeline/" + escapeIDSeg(id)

	case "inference.put", "inference.put_model":
		method = http.MethodPut
		taskType := popString("task_type")
		infID := popString("inference_id", "id")
		if infID == "" {
			return nil, fmt.Errorf("%s requires inference_id parameter", action)
		}
		if taskType != "" {
			reqPath = "/_inference/" + escapeIDSeg(taskType) + "/" + escapeIDSeg(infID)
		} else {
			reqPath = "/_inference/" + escapeIDSeg(infID)
		}

	case "inference.get", "inference.get_model":
		method = http.MethodGet
		taskType := popString("task_type")
		infID := popString("inference_id", "id")
		switch {
		case taskType != "" && infID != "":
			reqPath = "/_inference/" + escapeIDSeg(taskType) + "/" + escapeIDSeg(infID)
		case infID != "":
			reqPath = "/_inference/" + escapeIDSeg(infID)
		case taskType != "":
			reqPath = "/_inference/" + escapeIDSeg(taskType)
		default:
			reqPath = "/_inference"
		}

	case "inference.delete", "inference.delete_model":
		method = http.MethodDelete
		taskType := popString("task_type")
		infID := popString("inference_id", "id")
		if infID == "" {
			return nil, fmt.Errorf("%s requires inference_id parameter", action)
		}
		if taskType != "" {
			reqPath = "/_inference/" + escapeIDSeg(taskType) + "/" + escapeIDSeg(infID)
		} else {
			reqPath = "/_inference/" + escapeIDSeg(infID)
		}

	case "inference.inference", "inference.post":
		method = http.MethodPost
		taskType := popString("task_type")
		infID := popString("inference_id", "id")
		if infID == "" {
			return nil, fmt.Errorf("%s requires inference_id parameter", action)
		}
		if taskType != "" {
			reqPath = "/_inference/" + escapeIDSeg(taskType) + "/" + escapeIDSeg(infID)
		} else {
			reqPath = "/_inference/" + escapeIDSeg(infID)
		}

	case "inference.stream":
		method = http.MethodPost
		taskType := popString("task_type")
		infID := popString("inference_id", "model_id", "id")
		if infID == "" {
			return nil, fmt.Errorf("inference.stream requires inference_id parameter")
		}
		if taskType != "" {
			reqPath = "/_inference/" + escapeIDSeg(taskType) + "/" + escapeIDSeg(infID) + "/_stream"
		} else {
			reqPath = "/_inference/" + escapeIDSeg(infID) + "/_stream"
		}

	case "inference.text_embedding", "inference.sparse_embedding", "inference.completion",
		"inference.rerank", "inference.chat_completion", "inference.chunking":
		method = http.MethodPost
		infID := popString("inference_id", "model_id", "id")
		if infID == "" {
			return nil, fmt.Errorf("%s requires inference_id parameter", action)
		}
		taskType := strings.TrimPrefix(action, "inference.")
		reqPath = "/_inference/" + taskType + "/" + escapeIDSeg(infID)

	case "connector.put":
		connID := popString("connector_id", "id")
		if connID == "" {
			method = http.MethodPost
			reqPath = "/_connector"
		} else {
			method = http.MethodPut
			reqPath = "/_connector/" + escapeIDSeg(connID)
		}

	case "connector.secret_post":
		method = http.MethodPost
		reqPath = "/_connector/_secret"

	case "connector.secret_put":
		method = http.MethodPut
		secID := popString("secret_id", "id")
		if secID == "" {
			return nil, fmt.Errorf("connector.secret_put requires id parameter")
		}
		reqPath = "/_connector/_secret/" + escapeIDSeg(secID)

	case "connector.secret_get":
		method = http.MethodGet
		secID := popString("secret_id", "id")
		if secID == "" {
			return nil, fmt.Errorf("connector.secret_get requires id parameter")
		}
		reqPath = "/_connector/_secret/" + escapeIDSeg(secID)

	case "connector.secret_delete":
		method = http.MethodDelete
		secID := popString("secret_id", "id")
		if secID == "" {
			return nil, fmt.Errorf("connector.secret_delete requires id parameter")
		}
		reqPath = "/_connector/_secret/" + escapeIDSeg(secID)

	case "connector.update_features":
		method = http.MethodPut
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("connector.update_features requires connector_id parameter")
		}
		reqPath = "/_connector/" + escapeIDSeg(connID) + "/_features"

	case "connector.update_filtering_validation":
		method = http.MethodPut
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("connector.update_filtering_validation requires connector_id parameter")
		}
		reqPath = "/_connector/" + escapeIDSeg(connID) + "/_filtering/_validation"

	case "connector.post":
		method = http.MethodPost
		reqPath = "/_connector"

	case "connector.get":
		method = http.MethodGet
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("connector.get requires connector_id parameter")
		}
		reqPath = "/_connector/" + escapeIDSeg(connID)

	case "connector.list":
		method = http.MethodGet
		reqPath = "/_connector"

	case "connector.delete":
		method = http.MethodDelete
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("connector.delete requires connector_id parameter")
		}
		reqPath = "/_connector/" + escapeIDSeg(connID)

	case "connector.update_name", "connector.update_native", "connector.update_service_type",
		"connector.update_status", "connector.update_error", "connector.update_filtering",
		"connector.update_configuration", "connector.update_pipeline", "connector.last_sync",
		"connector.update_index_name", "connector.update_scheduling",
		"connector.update_custom_scheduling", "connector.update_api_key_id":
		method = http.MethodPut
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("%s requires connector_id parameter", action)
		}
		suffixMap := map[string]string{
			"connector.update_name":              "/_name",
			"connector.update_native":            "/_native",
			"connector.update_service_type":      "/_service_type",
			"connector.update_status":            "/_status",
			"connector.update_error":             "/_error",
			"connector.update_filtering":         "/_filtering",
			"connector.update_configuration":     "/_configuration",
			"connector.update_pipeline":          "/_pipeline",
			"connector.last_sync":                "/_last_sync",
			"connector.update_index_name":        "/_index_name",
			"connector.update_scheduling":        "/_scheduling",
			"connector.update_custom_scheduling": "/_custom_scheduling",
			"connector.update_api_key_id":        "/_api_key_id",
		}
		reqPath = "/_connector/" + escapeIDSeg(connID) + suffixMap[action]

	case "connector.update_active_filtering":
		method = http.MethodPost
		connID := popString("connector_id", "id")
		state := popString("filtering_validation_state", "state")
		if connID == "" {
			return nil, fmt.Errorf("connector.update_active_filtering requires connector_id parameter")
		}
		if state == "" {
			state = "active"
		}
		reqPath = "/_connector/" + escapeIDSeg(connID) + "/_filtering/" + escapeIDSeg(state)

	case "connector.sync_job_claim":
		method = http.MethodPost
		jobID := popString("connector_sync_job_id", "id")
		if jobID != "" {
			reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID) + "/_claim"
		} else {
			reqPath = "/_connector/_sync_job/_claim"
		}

	case "connector.sync_job_post":
		method = http.MethodPost
		reqPath = "/_connector/_sync_job"

	case "connector.sync_job_get":
		method = http.MethodGet
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_get requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID)

	case "connector.sync_job_list":
		method = http.MethodGet
		reqPath = "/_connector/_sync_job"

	case "connector.sync_job_delete":
		method = http.MethodDelete
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_delete requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID)

	case "connector.sync_job_cancel":
		method = http.MethodPost
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_cancel requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID) + "/_cancel"

	case "connector.check_in":
		method = http.MethodPut
		connID := popString("connector_id", "id")
		if connID == "" {
			return nil, fmt.Errorf("connector.check_in requires connector_id parameter")
		}
		reqPath = "/_connector/" + escapeIDSeg(connID) + "/_check_in"

	case "connector.sync_job_check_in":
		method = http.MethodPost
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_check_in requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID) + "/_check_in"

	case "connector.sync_job_error":
		method = http.MethodPut
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_error requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID) + "/_error"

	case "connector.sync_job_update_stats":
		method = http.MethodPut
		jobID := popString("connector_sync_job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("connector.sync_job_update_stats requires connector_sync_job_id parameter")
		}
		reqPath = "/_connector/_sync_job/" + escapeIDSeg(jobID) + "/_stats"

	case "search_application.put":
		method = http.MethodPut
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("search_application.put requires name parameter")
		}
		reqPath = "/_application/search_application/" + escapeIDSeg(name)

	case "search_application.get":
		method = http.MethodGet
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("search_application.get requires name parameter")
		}
		reqPath = "/_application/search_application/" + escapeIDSeg(name)

	case "search_application.delete":
		method = http.MethodDelete
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("search_application.delete requires name parameter")
		}
		reqPath = "/_application/search_application/" + escapeIDSeg(name)

	case "search_application.list":
		method = http.MethodGet
		reqPath = "/_application/search_application"

	case "search_application.search":
		method = http.MethodPost
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("search_application.search requires name parameter")
		}
		reqPath = "/_application/search_application/" + escapeIDSeg(name) + "/_search"

	case "search_application.render_query":
		method = http.MethodPost
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("search_application.render_query requires name parameter")
		}
		reqPath = "/_application/search_application/" + escapeIDSeg(name) + "/_render_query"

	case "behavioral_analytics.put_collection", "search_application.put_behavioral_analytics":
		method = http.MethodPut
		coll := popString("collection_name", "name")
		if coll == "" {
			return nil, fmt.Errorf("%s requires collection_name parameter", action)
		}
		reqPath = "/_application/analytics/" + escapeIDSeg(coll)

	case "behavioral_analytics.get_collections", "search_application.get_behavioral_analytics":
		method = http.MethodGet
		if coll := popString("collection_name", "name"); coll != "" {
			reqPath = "/_application/analytics/" + escapeCommaIDSegs(coll)
		} else {
			reqPath = "/_application/analytics"
		}

	case "behavioral_analytics.delete_collection", "search_application.delete_behavioral_analytics":
		method = http.MethodDelete
		coll := popString("collection_name", "name")
		if coll == "" {
			return nil, fmt.Errorf("%s requires collection_name parameter", action)
		}
		reqPath = "/_application/analytics/" + escapeIDSeg(coll)

	case "behavioral_analytics.post_event", "search_application.post_behavioral_analytics_event":
		method = http.MethodPost
		coll := popString("collection_name", "name")
		evType := popString("event_type", "type")
		if coll == "" || evType == "" {
			return nil, fmt.Errorf("%s requires collection_name and event_type parameters", action)
		}
		reqPath = "/_application/analytics/" + escapeIDSeg(coll) + "/event/" + escapeIDSeg(evType)

	case "text_structure.find_structure":
		method = http.MethodPost
		reqPath = "/_text_structure/find_structure"

	case "text_structure.find_field_structure":
		method = http.MethodPost
		reqPath = "/_text_structure/find_field_structure"

	case "text_structure.find_message_structure":
		method = http.MethodPost
		reqPath = "/_text_structure/find_message_structure"

	case "text_structure.test_grok_pattern":
		method = http.MethodPost
		reqPath = "/_text_structure/test_grok_pattern"

	case "profiling.status":
		method = http.MethodGet
		reqPath = "/_profiling/status"

	case "profiling.flamegraph":
		method = http.MethodPost
		reqPath = "/_profiling/flamegraph"

	case "profiling.stacktraces":
		method = http.MethodPost
		reqPath = "/_profiling/stacktraces"

	case "profiling.topn_functions":
		method = http.MethodPost
		reqPath = "/_profiling/topn_functions"

	case "async_search.submit":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_async_search"
		} else {
			reqPath = "/_async_search"
		}

	case "async_search.get":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("async_search.get requires id parameter")
		}
		reqPath = "/_async_search/" + escapeIDSeg(id)

	case "async_search.status":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("async_search.status requires id parameter")
		}
		reqPath = "/_async_search/status/" + escapeIDSeg(id)

	case "async_search.delete":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("async_search.delete requires id parameter")
		}
		reqPath = "/_async_search/" + escapeIDSeg(id)

	case "esql.query":
		method = http.MethodPost
		reqPath = "/_query"

	case "esql.async_query":
		method = http.MethodPost
		reqPath = "/_query/async"

	case "esql.async_query_get":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("esql.async_query_get requires id parameter")
		}
		reqPath = "/_query/async/" + escapeIDSeg(id)

	case "esql.async_query_stop":
		method = http.MethodPost
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("esql.async_query_stop requires id parameter")
		}
		reqPath = "/_query/async/" + escapeIDSeg(id) + "/_stop"

	case "esql.async_query_delete":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("esql.async_query_delete requires id parameter")
		}
		reqPath = "/_query/async/" + escapeIDSeg(id)

	case "watcher.query_watches":
		method = http.MethodPost
		reqPath = "/_watcher/_query/watches"

	case "watcher.get_settings":
		method = http.MethodGet
		reqPath = "/_watcher/settings"

	case "watcher.update_settings":
		method = http.MethodPut
		reqPath = "/_watcher/settings"

	case "cat.transforms":
		method = http.MethodGet
		if id := popString("transform_id", "id"); id != "" {
			reqPath = "/_cat/transforms/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_cat/transforms"
		}

	case "license.get":
		method = http.MethodGet
		reqPath = "/_license"

	case "license.put":
		method = http.MethodPut
		reqPath = "/_license"

	case "license.post":
		method = http.MethodPost
		reqPath = "/_license"

	case "license.delete":
		method = http.MethodDelete
		reqPath = "/_license"

	case "monitoring.bulk":
		method = http.MethodPost
		isNDJSON = true
		if typ := popString("type"); typ != "" {
			reqPath = "/_monitoring/" + escapeIDSeg(typ) + "/bulk"
		} else {
			reqPath = "/_monitoring/bulk"
		}

	case "xpack-monitoring.bulk":
		method = http.MethodPost
		isNDJSON = true
		if typ := popString("type"); typ != "" {
			reqPath = "/_xpack/monitoring/" + escapeIDSeg(typ) + "/_bulk"
		} else {
			reqPath = "/_xpack/monitoring/_bulk"
		}

	case "license.post_start_basic":
		method = http.MethodPost
		reqPath = "/_license/start_basic"

	case "license.get_basic_status":
		method = http.MethodGet
		reqPath = "/_license/basic_status"

	case "license.post_start_trial":
		method = http.MethodPost
		reqPath = "/_license/start_trial"

	case "license.get_trial_status":
		method = http.MethodGet
		reqPath = "/_license/trial_status"

	case "license.get_feature_usage":
		method = http.MethodGet
		reqPath = "/_license/feature_usage"

	case "xpack.info":
		method = http.MethodGet
		reqPath = "/_xpack"

	case "xpack.usage":
		method = http.MethodGet
		reqPath = "/_xpack/usage"

	case "ssl.certificates":
		method = http.MethodGet
		reqPath = "/_ssl/certificates"

	case "health_report":
		method = http.MethodGet
		if indicator := popString("indicator", "feature"); indicator != "" {
			reqPath = "/_health_report/" + escapeCommaIDSegs(indicator)
		} else {
			reqPath = "/_health_report"
		}

	case "sql.query":
		method = http.MethodPost
		reqPath = "/_sql"

	case "sql.translate":
		method = http.MethodPost
		reqPath = "/_sql/translate"

	case "sql.clear_cursor", "sql.close":
		method = http.MethodPost
		reqPath = "/_sql/close"
		if !hasBody {
			if cursor := popString("cursor"); cursor != "" {
				rawBody = map[string]any{"cursor": cursor}
				hasBody = true
			}
		}

	case "sql.get_async":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("sql.get_async requires id parameter")
		}
		reqPath = "/_sql/async/" + escapeIDSeg(id)

	case "sql.get_async_status":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("sql.get_async_status requires id parameter")
		}
		reqPath = "/_sql/async/status/" + escapeIDSeg(id)

	case "sql.delete_async":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("sql.delete_async requires id parameter")
		}
		reqPath = "/_sql/async/" + escapeIDSeg(id)

	case "eql.search":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_eql/search"
		} else {
			reqPath = "/_eql/search"
		}

	case "eql.get":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("eql.get requires id parameter")
		}
		reqPath = "/_eql/search/" + escapeIDSeg(id)

	case "eql.get_status":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("eql.get_status requires id parameter")
		}
		reqPath = "/_eql/search/status/" + escapeIDSeg(id)

	case "eql.delete":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("eql.delete requires id parameter")
		}
		reqPath = "/_eql/search/" + escapeIDSeg(id)

	case "fleet.msearch":
		method = http.MethodPost
		isNDJSON = true
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_fleet/msearch"
		} else {
			reqPath = "/_fleet/msearch"
		}

	case "fleet.search":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_fleet/search"
		} else {
			reqPath = "/_fleet/search"
		}

	case "fleet.global_checkpoints":
		method = http.MethodGet
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("fleet.global_checkpoints requires index parameter")
		}
		reqPath = "/" + idx + "/_fleet/global_checkpoints"

	case "fleet.post_secret":
		method = http.MethodPost
		reqPath = "/_fleet/secrets"

	case "fleet.get_secret":
		method = http.MethodGet
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("fleet.get_secret requires id parameter")
		}
		reqPath = "/_fleet/secrets/" + escapeIDSeg(id)

	case "fleet.delete_secret":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("fleet.delete_secret requires id parameter")
		}
		reqPath = "/_fleet/secrets/" + escapeIDSeg(id)

	case "graph.explore":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_graph/explore"
		} else {
			reqPath = "/_graph/explore"
		}

	case "ml.info":
		method = http.MethodGet
		reqPath = "/_ml/info"

	case "ml.get_memory_stats":
		method = http.MethodGet
		reqPath = "/_ml/memory_stats"

	case "ml.set_upgrade_mode":
		method = http.MethodPost
		reqPath = "/_ml/set_upgrade_mode"

	case "ml.put_job":
		method = http.MethodPut
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.put_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID)

	case "ml.get_jobs":
		method = http.MethodGet
		if jobID := popString("job_id", "id"); jobID != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeCommaIDSegs(jobID)
		} else {
			reqPath = "/_ml/anomaly_detectors"
		}

	case "ml.get_job_stats":
		method = http.MethodGet
		if jobID := popString("job_id", "id"); jobID != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeCommaIDSegs(jobID) + "/_stats"
		} else {
			reqPath = "/_ml/anomaly_detectors/_stats"
		}

	case "ml.update_job":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.update_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_update"

	case "ml.delete_job":
		method = http.MethodDelete
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.delete_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID)

	case "ml.open_job":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.open_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_open"

	case "ml.close_job":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.close_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeCommaIDSegs(jobID) + "/_close"

	case "ml.put_datafeed":
		method = http.MethodPut
		dfID := popString("datafeed_id", "id")
		if dfID == "" {
			return nil, fmt.Errorf("ml.put_datafeed requires datafeed_id parameter")
		}
		reqPath = "/_ml/datafeeds/" + escapeIDSeg(dfID)

	case "ml.get_datafeeds":
		method = http.MethodGet
		if dfID := popString("datafeed_id", "id"); dfID != "" {
			reqPath = "/_ml/datafeeds/" + escapeCommaIDSegs(dfID)
		} else {
			reqPath = "/_ml/datafeeds"
		}

	case "ml.get_datafeed_stats":
		method = http.MethodGet
		if dfID := popString("datafeed_id", "id"); dfID != "" {
			reqPath = "/_ml/datafeeds/" + escapeCommaIDSegs(dfID) + "/_stats"
		} else {
			reqPath = "/_ml/datafeeds/_stats"
		}

	case "ml.update_datafeed":
		method = http.MethodPost
		dfID := popString("datafeed_id", "id")
		if dfID == "" {
			return nil, fmt.Errorf("ml.update_datafeed requires datafeed_id parameter")
		}
		reqPath = "/_ml/datafeeds/" + escapeIDSeg(dfID) + "/_update"

	case "ml.delete_datafeed":
		method = http.MethodDelete
		dfID := popString("datafeed_id", "id")
		if dfID == "" {
			return nil, fmt.Errorf("ml.delete_datafeed requires datafeed_id parameter")
		}
		reqPath = "/_ml/datafeeds/" + escapeIDSeg(dfID)

	case "ml.start_datafeed":
		method = http.MethodPost
		dfID := popString("datafeed_id", "id")
		if dfID == "" {
			return nil, fmt.Errorf("ml.start_datafeed requires datafeed_id parameter")
		}
		reqPath = "/_ml/datafeeds/" + escapeIDSeg(dfID) + "/_start"

	case "ml.stop_datafeed":
		method = http.MethodPost
		dfID := popString("datafeed_id", "id")
		if dfID == "" {
			return nil, fmt.Errorf("ml.stop_datafeed requires datafeed_id parameter")
		}
		reqPath = "/_ml/datafeeds/" + escapeCommaIDSegs(dfID) + "/_stop"

	case "ml.preview_datafeed":
		dfID := popString("datafeed_id", "id")
		if (hasBody && rawBody != nil) || dfID == "" {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if dfID != "" {
			reqPath = "/_ml/datafeeds/" + escapeIDSeg(dfID) + "/_preview"
		} else {
			reqPath = "/_ml/datafeeds/_preview"
		}

	case "ml.put_trained_model":
		method = http.MethodPut
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.put_trained_model requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID)

	case "ml.get_trained_models":
		method = http.MethodGet
		if modelID := popString("model_id", "id"); modelID != "" {
			reqPath = "/_ml/trained_models/" + escapeCommaIDSegs(modelID)
		} else {
			reqPath = "/_ml/trained_models"
		}

	case "ml.get_trained_models_stats":
		method = http.MethodGet
		if modelID := popString("model_id", "id"); modelID != "" {
			reqPath = "/_ml/trained_models/" + escapeCommaIDSegs(modelID) + "/_stats"
		} else {
			reqPath = "/_ml/trained_models/_stats"
		}

	case "ml.delete_trained_model":
		method = http.MethodDelete
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.delete_trained_model requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID)

	case "ml.put_calendar":
		method = http.MethodPut
		calID := popString("calendar_id", "id")
		if calID == "" {
			return nil, fmt.Errorf("ml.put_calendar requires calendar_id parameter")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID)

	case "ml.get_calendars":
		method = http.MethodGet
		if calID := popString("calendar_id", "id"); calID != "" {
			reqPath = "/_ml/calendars/" + escapeCommaIDSegs(calID)
		} else {
			reqPath = "/_ml/calendars"
		}

	case "ml.delete_calendar":
		method = http.MethodDelete
		calID := popString("calendar_id", "id")
		if calID == "" {
			return nil, fmt.Errorf("ml.delete_calendar requires calendar_id parameter")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID)

	case "ml.put_calendar_job":
		method = http.MethodPut
		calID := popString("calendar_id")
		jobID := popString("job_id")
		if calID == "" || jobID == "" {
			return nil, fmt.Errorf("ml.put_calendar_job requires calendar_id and job_id parameters")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID) + "/jobs/" + escapeCommaIDSegs(jobID)

	case "ml.delete_calendar_job":
		method = http.MethodDelete
		calID := popString("calendar_id")
		jobID := popString("job_id")
		if calID == "" || jobID == "" {
			return nil, fmt.Errorf("ml.delete_calendar_job requires calendar_id and job_id parameters")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID) + "/jobs/" + escapeCommaIDSegs(jobID)

	case "ml.put_calendar_event", "ml.post_calendar_events":
		method = http.MethodPost
		calID := popString("calendar_id", "id")
		if calID == "" {
			return nil, fmt.Errorf("%s requires calendar_id parameter", action)
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID) + "/events"

	case "ml.get_calendar_events":
		method = http.MethodGet
		calID := popString("calendar_id", "id")
		if calID == "" {
			return nil, fmt.Errorf("ml.get_calendar_events requires calendar_id parameter")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID) + "/events"

	case "ml.delete_calendar_event":
		method = http.MethodDelete
		calID := popString("calendar_id")
		eventID := popString("event_id")
		if calID == "" || eventID == "" {
			return nil, fmt.Errorf("ml.delete_calendar_event requires calendar_id and event_id parameters")
		}
		reqPath = "/_ml/calendars/" + escapeIDSeg(calID) + "/events/" + escapeIDSeg(eventID)

	case "ml.put_filter":
		method = http.MethodPut
		filterID := popString("filter_id", "id")
		if filterID == "" {
			return nil, fmt.Errorf("ml.put_filter requires filter_id parameter")
		}
		reqPath = "/_ml/filters/" + escapeIDSeg(filterID)

	case "ml.get_filters":
		method = http.MethodGet
		if filterID := popString("filter_id", "id"); filterID != "" {
			reqPath = "/_ml/filters/" + escapeCommaIDSegs(filterID)
		} else {
			reqPath = "/_ml/filters"
		}

	case "ml.update_filter":
		method = http.MethodPost
		filterID := popString("filter_id", "id")
		if filterID == "" {
			return nil, fmt.Errorf("ml.update_filter requires filter_id parameter")
		}
		reqPath = "/_ml/filters/" + escapeIDSeg(filterID) + "/_update"

	case "ml.delete_filter":
		method = http.MethodDelete
		filterID := popString("filter_id", "id")
		if filterID == "" {
			return nil, fmt.Errorf("ml.delete_filter requires filter_id parameter")
		}
		reqPath = "/_ml/filters/" + escapeIDSeg(filterID)

	case "security.put_role_mapping":
		method = http.MethodPut
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("security.put_role_mapping requires name parameter")
		}
		reqPath = "/_security/role_mapping/" + escapeIDSeg(name)

	case "security.get_role_mapping":
		method = http.MethodGet
		if name := popString("name", "id"); name != "" {
			reqPath = "/_security/role_mapping/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_security/role_mapping"
		}

	case "security.delete_role_mapping":
		method = http.MethodDelete
		name := popString("name", "id")
		if name == "" {
			return nil, fmt.Errorf("security.delete_role_mapping requires name parameter")
		}
		reqPath = "/_security/role_mapping/" + escapeIDSeg(name)

	case "security.enroll_kibana":
		method = http.MethodPost
		reqPath = "/_security/enroll/kibana"

	case "security.enroll_node":
		method = http.MethodPost
		reqPath = "/_security/enroll/node"

	case "security.clear_cached_realms":
		method = http.MethodPost
		realms := popString("realms", "realm")
		if realms == "" {
			return nil, fmt.Errorf("security.clear_cached_realms requires realms parameter")
		}
		reqPath = "/_security/realm/" + escapeCommaIDSegs(realms) + "/_clear_cache"

	case "indices.reload_search_analyzers":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_reload_search_analyzers"
		} else {
			reqPath = "/_reload_search_analyzers"
		}

	case "indices.disk_usage":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_disk_usage"
		} else {
			reqPath = "/_disk_usage"
		}

	case "indices.field_usage_stats":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_field_usage_stats"
		} else {
			reqPath = "/_field_usage_stats"
		}

	case "snapshot.clone":
		method = http.MethodPut
		repo := popString("repository")
		snap := popString("snapshot")
		targetSnap := popString("target_snapshot", "target")
		if repo == "" || snap == "" || targetSnap == "" {
			return nil, fmt.Errorf("snapshot.clone requires repository, snapshot, and target_snapshot parameters")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/" + escapeIDSeg(snap) + "/_clone/" + escapeIDSeg(targetSnap)

	case "snapshot.cleanup_repository":
		method = http.MethodPost
		repo := popString("repository")
		if repo == "" {
			return nil, fmt.Errorf("snapshot.cleanup_repository requires repository parameter")
		}
		reqPath = "/_snapshot/" + escapeIDSeg(repo) + "/_cleanup"

	case "cat.component_templates":
		method = http.MethodGet
		if name := popString("name"); name != "" {
			reqPath = "/_cat/component_templates/" + escapeCommaIDSegs(name)
		} else {
			reqPath = "/_cat/component_templates"
		}

	case "cat.ml_anomaly_detectors", "cat.ml_jobs", "cat.anomaly_detectors":
		method = http.MethodGet
		if jobID := popString("job_id", "id"); jobID != "" {
			reqPath = "/_cat/ml_anomaly_detectors/" + escapeCommaIDSegs(jobID)
		} else {
			reqPath = "/_cat/ml_anomaly_detectors"
		}

	case "cat.ml_datafeeds", "cat.datafeeds":
		method = http.MethodGet
		if dfID := popString("datafeed_id", "id"); dfID != "" {
			reqPath = "/_cat/ml_datafeeds/" + escapeCommaIDSegs(dfID)
		} else {
			reqPath = "/_cat/ml_datafeeds"
		}

	case "cat.ml_trained_models", "cat.trained_models":
		method = http.MethodGet
		if modelID := popString("model_id", "id"); modelID != "" {
			reqPath = "/_cat/ml_trained_models/" + escapeCommaIDSegs(modelID)
		} else {
			reqPath = "/_cat/ml_trained_models"
		}

	case "cat.ml_data_frame_analytics", "cat.data_frame_analytics":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_cat/ml_data_frame_analytics/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_cat/ml_data_frame_analytics"
		}

	case "cluster.info":
		method = http.MethodGet
		if target := popPath("target", "targets"); target != "" {
			reqPath = "/_info/" + target
		} else {
			reqPath = "/_info"
		}

	case "nodes.get_repositories_metering_info":
		method = http.MethodGet
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_nodes/" + nodeID + "/repositories_metering"
		} else {
			reqPath = "/_nodes/repositories_metering"
		}

	case "nodes.clear_repositories_metering_archive":
		method = http.MethodDelete
		maxVer := popString("max_archive_version")
		if maxVer == "" {
			return nil, fmt.Errorf("nodes.clear_repositories_metering_archive requires max_archive_version parameter")
		}
		if nodeID := popString("node_id"); nodeID != "" {
			reqPath = "/_nodes/" + nodeID + "/clear_repositories_metering_archive/" + maxVer
		} else {
			reqPath = "/_nodes/clear_repositories_metering_archive/" + maxVer
		}

	case "indices.put_data_lifecycle", "data_stream.put_data_lifecycle":
		method = http.MethodPut
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/" + name + "/_lifecycle"

	case "indices.get_data_lifecycle", "data_stream.get_data_lifecycle":
		method = http.MethodGet
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/" + name + "/_lifecycle"

	case "indices.delete_data_lifecycle", "data_stream.delete_data_lifecycle":
		method = http.MethodDelete
		name := popPath("name")
		if name == "" {
			return nil, fmt.Errorf("%s requires name parameter", action)
		}
		reqPath = "/_data_stream/" + name + "/_lifecycle"

	case "indices.explain_data_lifecycle", "data_stream.explain_data_lifecycle":
		method = http.MethodGet
		idx := popPath("index")
		if idx == "" {
			return nil, fmt.Errorf("%s requires index parameter", action)
		}
		reqPath = "/" + idx + "/_lifecycle/explain"

	case "indices.downsample":
		method = http.MethodPost
		idx := popPath("index")
		targetIdx := popPath("target_index", "target")
		if idx == "" || targetIdx == "" {
			return nil, fmt.Errorf("indices.downsample requires index and target_index parameters")
		}
		reqPath = "/" + idx + "/_downsample/" + targetIdx

	case "ml.put_data_frame_analytics":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ml.put_data_frame_analytics requires id parameter")
		}
		reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id)

	case "ml.get_data_frame_analytics":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_ml/data_frame/analytics/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_ml/data_frame/analytics"
		}

	case "ml.get_data_frame_analytics_stats":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_ml/data_frame/analytics/" + escapeCommaIDSegs(id) + "/_stats"
		} else {
			reqPath = "/_ml/data_frame/analytics/_stats"
		}

	case "ml.update_data_frame_analytics":
		method = http.MethodPost
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ml.update_data_frame_analytics requires id parameter")
		}
		reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id) + "/_update"

	case "ml.delete_data_frame_analytics":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ml.delete_data_frame_analytics requires id parameter")
		}
		reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id)

	case "ml.start_data_frame_analytics":
		method = http.MethodPost
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ml.start_data_frame_analytics requires id parameter")
		}
		reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id) + "/_start"

	case "ml.stop_data_frame_analytics":
		method = http.MethodPost
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ml.stop_data_frame_analytics requires id parameter")
		}
		reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id) + "/_stop"

	case "ml.preview_data_frame_analytics":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if id := popString("id"); id != "" {
			reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id) + "/_preview"
		} else {
			reqPath = "/_ml/data_frame/analytics/_preview"
		}

	case "ml.explain_data_frame_analytics":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if id := popString("id"); id != "" {
			reqPath = "/_ml/data_frame/analytics/" + escapeIDSeg(id) + "/_explain"
		} else {
			reqPath = "/_ml/data_frame/analytics/_explain"
		}

	case "ml.evaluate_data_frame":
		method = http.MethodPost
		reqPath = "/_ml/data_frame/_evaluate"

	case "ml.start_trained_model_deployment":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.start_trained_model_deployment requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/deployment/_start"

	case "ml.stop_trained_model_deployment":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.stop_trained_model_deployment requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/deployment/_stop"

	case "ml.update_trained_model_deployment":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.update_trained_model_deployment requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/deployment/_update"

	case "ml.infer_trained_model":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.infer_trained_model requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/_infer"

	case "ml.infer_trained_model_deployment":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.infer_trained_model_deployment requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/deployment/_infer"

	case "ml.put_trained_model_alias":
		method = http.MethodPut
		modelID := popString("model_id", "id")
		modelAlias := popString("model_alias", "alias")
		if modelID == "" || modelAlias == "" {
			return nil, fmt.Errorf("ml.put_trained_model_alias requires model_id and model_alias parameters")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/model_aliases/" + escapeIDSeg(modelAlias)

	case "ml.delete_trained_model_alias":
		method = http.MethodDelete
		modelID := popString("model_id", "id")
		modelAlias := popString("model_alias", "alias")
		if modelID == "" || modelAlias == "" {
			return nil, fmt.Errorf("ml.delete_trained_model_alias requires model_id and model_alias parameters")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/model_aliases/" + escapeIDSeg(modelAlias)

	case "ml.put_trained_model_definition_part":
		method = http.MethodPut
		modelID := popString("model_id", "id")
		part := popString("part")
		if modelID == "" || part == "" {
			return nil, fmt.Errorf("ml.put_trained_model_definition_part requires model_id and part parameters")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/definition/" + escapeIDSeg(part)

	case "ml.put_trained_model_vocabulary":
		method = http.MethodPut
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.put_trained_model_vocabulary requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/vocabulary"

	case "ml.get_trained_model_vocabulary":
		method = http.MethodGet
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.get_trained_model_vocabulary requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/vocabulary"

	case "ml.clear_trained_model_deployment_cache":
		method = http.MethodPost
		modelID := popString("model_id", "id")
		if modelID == "" {
			return nil, fmt.Errorf("ml.clear_trained_model_deployment_cache requires model_id parameter")
		}
		reqPath = "/_ml/trained_models/" + escapeIDSeg(modelID) + "/deployment/_cache/_clear"

	case "ml.find_file_structure":
		method = http.MethodPost
		reqPath = "/_ml/find_file_structure"

	case "ml.flush_job":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.flush_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_flush"

	case "ml.post_data":
		method = http.MethodPost
		isNDJSON = true
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.post_data requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_data"

	case "ml.reset_job":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.reset_job requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_reset"

	case "ml.forecast":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.forecast requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_forecast"

	case "ml.delete_forecast":
		method = http.MethodDelete
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.delete_forecast requires job_id parameter")
		}
		if forecastID := popString("forecast_id"); forecastID != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_forecast/" + escapeCommaIDSegs(forecastID)
		} else {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_forecast"
		}

	case "ml.delete_expired_data":
		jobID := popString("job_id", "id")
		switch jobID {
		case "", "_all":
			if hasBody && rawBody != nil {
				method = http.MethodPost
			} else {
				method = http.MethodDelete
			}
			reqPath = "/_ml/_delete_expired_data"
		default:
			method = http.MethodPost
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/_delete_expired_data"
		}

	case "ml.validate":
		method = http.MethodPost
		reqPath = "/_ml/anomaly_detectors/_validate"

	case "ml.validate_detector":
		method = http.MethodPost
		reqPath = "/_ml/anomaly_detectors/_validate/detector"

	case "ml.estimate_model_memory":
		method = http.MethodPost
		reqPath = "/_ml/anomaly_detectors/_estimate_model_memory"

	case "ml.get_buckets":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_buckets requires job_id parameter")
		}
		if ts := popString("timestamp"); ts != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/buckets/" + escapeIDSeg(ts)
		} else {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/buckets"
		}

	case "ml.get_overall_buckets":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_overall_buckets requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeCommaIDSegs(jobID) + "/results/overall_buckets"

	case "ml.get_records":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_records requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/records"

	case "ml.get_categories":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_categories requires job_id parameter")
		}
		if catID := popString("category_id"); catID != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/categories/" + escapeIDSeg(catID)
		} else {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/categories"
		}

	case "ml.get_influencers":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_influencers requires job_id parameter")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/results/influencers"

	case "ml.get_model_snapshots":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		jobID := popString("job_id", "id")
		if jobID == "" {
			return nil, fmt.Errorf("ml.get_model_snapshots requires job_id parameter")
		}
		if snapID := popString("snapshot_id"); snapID != "" {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID)
		} else {
			reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots"
		}

	case "ml.update_model_snapshot":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		snapID := popString("snapshot_id")
		if jobID == "" || snapID == "" {
			return nil, fmt.Errorf("ml.update_model_snapshot requires job_id and snapshot_id parameters")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID) + "/_update"

	case "ml.delete_model_snapshot":
		method = http.MethodDelete
		jobID := popString("job_id", "id")
		snapID := popString("snapshot_id")
		if jobID == "" || snapID == "" {
			return nil, fmt.Errorf("ml.delete_model_snapshot requires job_id and snapshot_id parameters")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID)

	case "ml.revert_model_snapshot":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		snapID := popString("snapshot_id")
		if jobID == "" || snapID == "" {
			return nil, fmt.Errorf("ml.revert_model_snapshot requires job_id and snapshot_id parameters")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID) + "/_revert"

	case "ml.upgrade_job_snapshot":
		method = http.MethodPost
		jobID := popString("job_id", "id")
		snapID := popString("snapshot_id")
		if jobID == "" || snapID == "" {
			return nil, fmt.Errorf("ml.upgrade_job_snapshot requires job_id and snapshot_id parameters")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID) + "/_upgrade"

	case "ml.get_model_snapshot_upgrade_stats":
		method = http.MethodGet
		jobID := popString("job_id", "id")
		snapID := popString("snapshot_id")
		if jobID == "" || snapID == "" {
			return nil, fmt.Errorf("ml.get_model_snapshot_upgrade_stats requires job_id and snapshot_id parameters")
		}
		reqPath = "/_ml/anomaly_detectors/" + escapeIDSeg(jobID) + "/model_snapshots/" + escapeIDSeg(snapID) + "/_upgrade/_stats"

	case "security.activate_profile", "security.activate_user_profile":
		method = http.MethodPost
		reqPath = "/_security/profile/_activate"

	case "security.get_profile", "security.get_user_profile":
		method = http.MethodGet
		uid := popString("uid")
		if uid == "" {
			return nil, fmt.Errorf("%s requires uid parameter", action)
		}
		reqPath = "/_security/profile/" + escapeCommaIDSegs(uid)

	case "security.update_profile_data", "security.update_user_profile_data":
		method = http.MethodPost
		uid := popString("uid")
		if uid == "" {
			return nil, fmt.Errorf("%s requires uid parameter", action)
		}
		reqPath = "/_security/profile/" + escapeIDSeg(uid) + "/_data"

	case "security.enable_profile", "security.enable_user_profile":
		method = http.MethodPut
		uid := popString("uid")
		if uid == "" {
			return nil, fmt.Errorf("%s requires uid parameter", action)
		}
		reqPath = "/_security/profile/" + escapeIDSeg(uid) + "/_enable"

	case "security.disable_profile", "security.disable_user_profile":
		method = http.MethodPut
		uid := popString("uid")
		if uid == "" {
			return nil, fmt.Errorf("%s requires uid parameter", action)
		}
		reqPath = "/_security/profile/" + escapeIDSeg(uid) + "/_disable"

	case "security.suggest_profiles", "security.suggest_user_profiles":
		method = http.MethodPost
		reqPath = "/_security/_suggest_profiles"

	case "security.has_privileges_profile", "security.has_privileges_user_profile":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		if uid := popString("uid"); uid != "" {
			reqPath = "/_security/profile/" + escapeIDSeg(uid) + "/_has_privileges"
		} else {
			reqPath = "/_security/profile/_has_privileges"
		}

	case "security.get_settings":
		method = http.MethodGet
		reqPath = "/_security/settings"

	case "security.update_settings":
		method = http.MethodPut
		reqPath = "/_security/settings"

	case "security.create_cross_cluster_api_key":
		method = http.MethodPost
		reqPath = "/_security/cross_cluster/api_key"

	case "security.update_cross_cluster_api_key":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("security.update_cross_cluster_api_key requires id parameter")
		}
		reqPath = "/_security/cross_cluster/api_key/" + escapeIDSeg(id)

	case "transform.reset_transform":
		method = http.MethodPost
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.reset_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id) + "/_reset"

	case "transform.upgrade_transforms":
		method = http.MethodPost
		reqPath = "/_transform/_upgrade"

	case "transform.schedule_now_transform":
		method = http.MethodPost
		id := popString("transform_id", "id")
		if id == "" {
			return nil, fmt.Errorf("transform.schedule_now_transform requires transform_id parameter")
		}
		reqPath = "/_transform/" + escapeIDSeg(id) + "/_schedule_now"

	case "ingest.put_geoip_database":
		method = http.MethodPut
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ingest.put_geoip_database requires id parameter")
		}
		reqPath = "/_ingest/geoip/database/" + escapeIDSeg(id)

	case "ingest.get_geoip_database":
		method = http.MethodGet
		if id := popString("id"); id != "" {
			reqPath = "/_ingest/geoip/database/" + escapeCommaIDSegs(id)
		} else {
			reqPath = "/_ingest/geoip/database"
		}

	case "ingest.delete_geoip_database":
		method = http.MethodDelete
		id := popString("id")
		if id == "" {
			return nil, fmt.Errorf("ingest.delete_geoip_database requires id parameter")
		}
		reqPath = "/_ingest/geoip/database/" + escapeIDSeg(id)

	case "ilm.migrate_to_data_tiers":
		method = http.MethodPost
		reqPath = "/_ilm/migrate_to_data_tiers"

	case "cluster.resolve_cluster", "indices.resolve_cluster":
		method = http.MethodGet
		if name := popPath("name"); name != "" {
			reqPath = "/_resolve/cluster/" + name
		} else {
			reqPath = "/_resolve/cluster"
		}

	case "cat.help":
		method = http.MethodGet
		reqPath = "/_cat"
		if _, ok := remaining["help"]; !ok {
			remaining["help"] = ""
		}

	case "capabilities":
		if hasBody && rawBody != nil {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
		reqPath = "/_capabilities"

	case "indices.upgrade":
		method = http.MethodPost
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_upgrade"
		} else {
			reqPath = "/_upgrade"
		}

	case "indices.get_upgrade":
		method = http.MethodGet
		if idx := popPath("index"); idx != "" {
			reqPath = "/" + idx + "/_upgrade"
		} else {
			reqPath = "/_upgrade"
		}

	case "scripts_painless_context":
		method = http.MethodGet
		reqPath = "/_scripts/painless/_context"

	case "_internal.update_desired_nodes":
		method = http.MethodPut
		historyID := popString("history_id")
		ver := popString("version")
		for k := range remaining {
			switch k {
			case "dry_run", "timeout", "master_timeout", "cluster_manager_timeout", "error_trace", "filter_path", "human", "pretty":
			default:
				return nil, fmt.Errorf("unknown parameter [%s] for action [%s]", k, action)
			}
		}
		if historyID != "" && ver != "" {
			reqPath = "/_internal/desired_nodes/" + escapeIDSeg(historyID) + "/" + escapeIDSeg(ver)
		} else {
			reqPath = "/_internal/desired_nodes"
		}

	case "_internal.get_desired_nodes":
		method = http.MethodGet
		reqPath = "/_internal/desired_nodes/_latest"

	case "_internal.delete_desired_nodes":
		method = http.MethodDelete
		reqPath = "/_internal/desired_nodes"

	case "_internal.get_desired_balance":
		method = http.MethodGet
		reqPath = "/_internal/desired_balance"

	case "_internal.delete_desired_balance":
		method = http.MethodDelete
		reqPath = "/_internal/desired_balance"

	case "_internal.prevalidate_node_removal":
		method = http.MethodPost
		reqPath = "/_internal/prevalidate_node_removal"

	default:
		if strings.HasPrefix(action, "_internal.") {
			if hasBody && rawBody != nil {
				method = http.MethodPost
			} else {
				method = http.MethodGet
			}
			reqPath = "/_internal/" + strings.TrimPrefix(action, "_internal.")
		} else {
			return nil, fmt.Errorf("unsupported rest-api-spec action %q", action)
		}
	}

	query := url.Values{}
	for k, v := range remaining {
		if v == nil {
			continue
		}
		query.Set(k, joinParamValue(v))
	}

	var bodyBytes []byte
	if hasBody && rawBody != nil {
		var err error
		if isNDJSON {
			bodyBytes, err = serializeNDJSON(rawBody)
		} else {
			switch b := rawBody.(type) {
			case string:
				bodyBytes = []byte(b)
			case []any:
				bodyBytes, err = serializeNDJSON(b)
			default:
				bodyBytes, err = json.Marshal(b)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("failed serializing body for %s: %w", action, err)
		}
	}

	return &httpRequestSpec{
		method:   method,
		path:     reqPath,
		query:    query,
		body:     bodyBytes,
		isNDJSON: isNDJSON,
	}, nil
}

func serializeNDJSON(rawBody any) ([]byte, error) {
	switch b := rawBody.(type) {
	case string:
		if b == "" {
			return []byte{}, nil
		}
		if !strings.HasSuffix(b, "\n") {
			b += "\n"
		}
		return []byte(b), nil
	case []any:
		var buf bytes.Buffer
		for _, item := range b {
			switch elem := item.(type) {
			case string:
				if strings.ContainsAny(elem, "\r\n") {
					var compacted bytes.Buffer
					if json.Compact(&compacted, []byte(strings.TrimSpace(elem))) == nil {
						buf.Write(compacted.Bytes())
						buf.WriteByte('\n')
						continue
					}
				}
				line := strings.TrimRight(elem, "\r\n")
				buf.WriteString(line)
				buf.WriteByte('\n')
			default:
				lineBytes, err := json.Marshal(elem)
				if err != nil {
					return nil, err
				}
				buf.Write(lineBytes)
				buf.WriteByte('\n')
			}
		}
		return buf.Bytes(), nil
	default:
		lineBytes, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		return append(lineBytes, '\n'), nil
	}
}

func joinParamValue(v any) string {
	switch val := v.(type) {
	case nil:
		return ""
	case string:
		return val
	case []string:
		return strings.Join(val, ",")
	case []any:
		parts := make([]string, 0, len(val))
		for _, item := range val {
			parts = append(parts, fmt.Sprintf("%v", item))
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprintf("%v", val)
	}
}

func isDateMathSafeByte(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~' || b == '*'
}

func encodeDateMathSpan(span string) string {
	var sb strings.Builder
	sb.Grow(len(span) * 2)
	for i := 0; i < len(span); i++ {
		b := span[i]
		if isDateMathSafeByte(b) {
			sb.WriteByte(b)
		} else {
			_, _ = fmt.Fprintf(&sb, "%%%02X", b)
		}
	}
	return sb.String()
}

func joinParamPath(v any) string {
	raw := joinParamValue(v)
	if !strings.Contains(raw, "<") {
		return raw
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != '<' {
			sb.WriteByte(raw[i])
			i++
			continue
		}
		braceDepth := 0
		end := -1
		for j := i + 1; j < len(raw); j++ {
			switch raw[j] {
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
			case '>':
				if braceDepth == 0 {
					end = j
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			sb.WriteByte(raw[i])
			i++
			continue
		}
		sb.WriteString(encodeDateMathSpan(raw[i : end+1]))
		i = end + 1
	}
	return sb.String()
}

func paramString(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return joinParamValue(v)
	}
	return ""
}

func firstNonEmptyParam(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := paramString(m, k); s != "" {
			return s
		}
	}
	return ""
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func sanitizeRawReqPath(reqPath string) string {
	if reqPath == "" {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(reqPath))
	for i := 0; i < len(reqPath); i++ {
		b := reqPath[i]
		if b == '%' {
			if i+2 < len(reqPath) && isHexByte(reqPath[i+1]) && isHexByte(reqPath[i+2]) {
				sb.WriteByte('%')
				sb.WriteByte(reqPath[i+1])
				sb.WriteByte(reqPath[i+2])
				i += 2
				continue
			}
			sb.WriteString("%25")
			continue
		}
		if b <= 0x20 || b >= 0x7f || b == '#' || b == '?' || b == '"' || b == '<' || b == '>' || b == '\\' || b == '^' || b == '`' || b == '{' || b == '|' || b == '}' || b == '[' || b == ']' {
			_, _ = fmt.Fprintf(&sb, "%%%02X", b)
			continue
		}
		sb.WriteByte(b)
	}
	return sb.String()
}

func escapeIDSeg(raw string) string {
	if raw == "" {
		return ""
	}
	escaped := url.PathEscape(raw)
	escaped = strings.ReplaceAll(escaped, "%2A", "*")
	escaped = strings.ReplaceAll(escaped, "#", "%23")
	escaped = strings.ReplaceAll(escaped, "?", "%3F")
	return escaped
}

func escapeCommaIDSegs(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, ",") {
		return escapeIDSeg(raw)
	}
	parts := strings.Split(raw, ",")
	for i, part := range parts {
		parts[i] = escapeIDSeg(part)
	}
	return strings.Join(parts, ",")
}

func (c *runnerContext) setBasicAuth(user, pass string) {
	if c == nil {
		return
	}
	c.defaultAuthHeader = basicAuthHeaderValue(user, pass)
}

func (c *runnerContext) setDefaultAuthHeader(hdr string) {
	if c == nil {
		return
	}
	c.defaultAuthHeader = strings.TrimSpace(hdr)
}

func (c *runnerContext) rawHTTP(method, reqPath string, query url.Values, body []byte, headers map[string]string) (int, string, error) {
	return c.rawHTTPWithContentType(method, reqPath, query, body, headers, false)
}

func (c *runnerContext) rawHTTPWithContentType(method, reqPath string, query url.Values, body []byte, headers map[string]string, isNDJSON bool) (int, string, error) {
	if query != nil {
		if wfc := strings.ToLower(strings.TrimSpace(query.Get("wait_for_completion"))); wfc == "false" || wfc == "0" {
			c.startedBackgroundTasks = true
		}
	}
	if strings.Contains(reqPath, "wait_for_completion=false") || strings.Contains(reqPath, "wait_for_completion=0") {
		c.startedBackgroundTasks = true
	}
	fullURL := c.baseURL + sanitizeRawReqPath(reqPath)
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return 0, "", err
	}
	if isNDJSON {
		req.Header.Set("Content-Type", "application/x-ndjson")
	} else if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	hasAuthHeader := false
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "Authorization") {
			hasAuthHeader = true
		}
		req.Header.Set(k, v)
	}
	if !hasAuthHeader && c.defaultAuthHeader != "" {
		req.Header.Set("Authorization", c.defaultAuthHeader)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	c.lastHeaders = make(map[string]any, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) == 1 {
			c.lastHeaders[strings.ToLower(k)] = vals[0]
		} else if len(vals) > 1 {
			c.lastHeaders[strings.ToLower(k)] = strings.Join(vals, ", ")
		}
	}
	c.lastWarnings = append([]string(nil), resp.Header.Values("Warning")...)
	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(respBytes), nil
}

func parseResponsePayload(bodyStr string) any {
	parsed, _ := parseResponsePayloadWithContentType(bodyStr, "")
	return parsed
}

func parseResponsePayloadWithContentType(bodyStr, contentType string) (any, responseBodyKind) {
	trimmed := strings.TrimSpace(bodyStr)
	if trimmed == "" {
		return nil, bodyKindEmptyText
	}
	ctLower := strings.ToLower(contentType)
	isYAML := strings.Contains(ctLower, "yaml") ||
		trimmed == "---" ||
		strings.HasPrefix(trimmed, "---\n") ||
		strings.HasPrefix(trimmed, "---\r\n") ||
		strings.HasPrefix(trimmed, "--- ")
	if isYAML {
		if docs, err := ParseYAMLDocuments(bodyStr); err == nil {
			if len(docs) == 0 {
				return nil, bodyKindJSONNull
			}
			native := ToNative(docs[0])
			if native == nil {
				return nil, bodyKindJSONNull
			}
			return native, bodyKindParsed
		}
	}
	if trimmed == "null" && !strings.Contains(ctLower, "text/plain") {
		return nil, bodyKindJSONNull
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil {
			return normalizeJSONNumbers(parsed), bodyKindParsed
		}
	}
	return bodyStr, bodyKindParsed
}

func normalizeJSONNumbers(v any) any {
	switch val := v.(type) {
	case json.Number:
		if iv, err := val.Int64(); err == nil {
			return iv
		}
		if uv, err := strconv.ParseUint(val.String(), 10, 64); err == nil {
			return uv
		}
		if fv, err := val.Float64(); err == nil {
			return fv
		}
		return val.String()
	case map[string]any:
		for k, elem := range val {
			val[k] = normalizeJSONNumbers(elem)
		}
		return val
	case []any:
		for i, elem := range val {
			val[i] = normalizeJSONNumbers(elem)
		}
		return val
	default:
		return v
	}
}

func (c *runnerContext) expandStash(v any) any {
	switch val := v.(type) {
	case *OrderedMap:
		if val == nil {
			return nil
		}
		out := NewOrderedMap()
		for _, f := range val.Fields {
			expKey := c.expandStashString(f.Key)
			out.Set(expKey, c.expandStash(f.Value))
		}
		return out
	case OrderedMap:
		out := NewOrderedMap()
		for _, f := range val.Fields {
			expKey := c.expandStashString(f.Key)
			out.Set(expKey, c.expandStash(f.Value))
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			expKey := c.expandStashString(k)
			out[expKey] = c.expandStash(elem)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = c.expandStash(elem)
		}
		return out
	case string:
		if val != "" && reStashVar.FindString(val) == val {
			if sv, ok := c.lookupStashVar(normalizeStashKey(val)); ok {
				return sv
			}
		}
		if val != "" && val == strings.TrimSpace(val) {
			if sv, ok := c.lookupStashPathValue(val); ok {
				return sv
			}
		}
		return c.expandStashString(val)
	default:
		return v
	}
}

var reStashVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_.\-]*)\}|\$([A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*)`)

func normalizeStashKey(s string) string {
	trimmed := strings.TrimSpace(s)
	if inner, ok := strings.CutPrefix(trimmed, "${"); ok {
		if key, ok2 := strings.CutSuffix(inner, "}"); ok2 && key != "" {
			return key
		}
	}
	return strings.TrimPrefix(trimmed, "$")
}

func (c *runnerContext) lookupStashVar(key string) (any, bool) {
	if key == "" {
		return nil, false
	}
	if sv, ok := c.stash[key]; ok {
		return sv, true
	}
	if key == "remote_cluster" && c != nil && strings.TrimSpace(c.baseURL) != "" {
		if u, err := url.Parse(strings.TrimRight(strings.TrimSpace(c.baseURL), "/")); err == nil && u.Hostname() != "" {
			if u.Port() == "" {
				u.Host = u.Hostname() + ":9200"
			}
			return u.String(), true
		}
		return "http://conformance.local:9200", true
	}
	if strings.Contains(key, ".") {
		segs := splitEscapedPath(key)
		if len(segs) >= 2 {
			if root, ok := c.stash[segs[0]]; ok {
				return lookupSegments(root, segs[1:])
			}
		}
	}
	return nil, false
}

func (c *runnerContext) resolveStashMatch(match string) (any, string, bool) {
	key := normalizeStashKey(match)
	if sv, ok := c.lookupStashVar(key); ok {
		return sv, "", true
	}
	if !strings.HasPrefix(match, "${") {
		if strings.Contains(key, ".") {
			cur := key
			for {
				dotIdx := strings.LastIndexByte(cur, '.')
				if dotIdx <= 0 {
					break
				}
				prefix := cur[:dotIdx]
				suffix := key[dotIdx:]
				if sv, ok := c.lookupStashVar(prefix); ok {
					return sv, suffix, true
				}
				cur = prefix
			}
		}
		if strings.Contains(key, "-") {
			cur := key
			for {
				dashIdx := strings.LastIndexByte(cur, '-')
				if dashIdx <= 0 {
					break
				}
				prefix := cur[:dashIdx]
				suffix := key[dashIdx:]
				if sv, ok := c.lookupStashVar(prefix); ok {
					return sv, suffix, true
				}
				cur = prefix
			}
		}
	}
	return nil, "", false
}

func (c *runnerContext) expandStashString(s string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	return reStashVar.ReplaceAllStringFunc(s, func(match string) string {
		if sv, suffix, ok := c.resolveStashMatch(match); ok {
			return fmt.Sprintf("%v", sv) + suffix
		}
		if sv, ok := c.lookupStashPathValue(match); ok && sv != nil {
			switch sv.(type) {
			case map[string]any, []any, *OrderedMap, OrderedMap:
				return match
			default:
				return fmt.Sprintf("%v", sv)
			}
		}
		return match
	})
}

func (c *runnerContext) expandStashPath(s string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	return reStashVar.ReplaceAllStringFunc(s, func(match string) string {
		if sv, suffix, ok := c.resolveStashMatch(match); ok {
			switch sv.(type) {
			case []any, map[string]any:
				return match
			}
			strVal := fmt.Sprintf("%v", sv)
			return strings.ReplaceAll(strVal, ".", `\.`) + suffix
		}
		return match
	})
}

func (c *runnerContext) effectiveTargetVersion() string {
	if c != nil && c.targetVersion != "" {
		return c.targetVersion
	}
	return proxyTargetVersion
}

func (c *runnerContext) hasTestRunnerFeature(feat string) bool {
	if c != nil && c.supportedTestRunnerFeatures != nil {
		return c.supportedTestRunnerFeatures[feat]
	}
	return supportedRunnerFeatures[feat]
}

func (c *runnerContext) hasClusterFeature(feat string) bool {
	if c != nil && c.supportedClusterFeatures != nil {
		return c.supportedClusterFeatures[feat]
	}
	if !defaultSupportedClusterFeatures[feat] {
		return false
	}
	if es8OnlyClusterFeatures[feat] && compareSemver(c.effectiveTargetVersion(), "8.0.0") < 0 {
		return false
	}
	return true
}

func (c *runnerContext) evalClusterFeature(feat string) bool {
	feat = strings.TrimSpace(feat)
	if feat == "" {
		return true
	}
	targetVer := c.effectiveTargetVersion()
	if ver, ok := strings.CutPrefix(feat, "gte_v"); ok {
		return compareSemver(targetVer, ver) >= 0
	}
	if ver, ok := strings.CutPrefix(feat, "lte_v"); ok {
		return compareSemver(targetVer, ver) <= 0
	}
	if ver, ok := strings.CutPrefix(feat, "gt_v"); ok {
		return compareSemver(targetVer, ver) > 0
	}
	if ver, ok := strings.CutPrefix(feat, "lt_v"); ok {
		return compareSemver(targetVer, ver) < 0
	}
	return c.hasClusterFeature(feat)
}

func (c *runnerContext) probeServerCapability(capReq CapabilityRequirement) bool {
	if c == nil || c.client == nil || c.baseURL == "" {
		return false
	}
	q := url.Values{}
	if capReq.Method != "" {
		q.Set("method", capReq.Method)
	}
	if capReq.Path != "" {
		q.Set("path", capReq.Path)
	}
	if len(capReq.Parameters) > 0 {
		q.Set("parameters", strings.Join(capReq.Parameters, ","))
	}
	if len(capReq.Capabilities) > 0 {
		q.Set("capabilities", strings.Join(capReq.Capabilities, ","))
	}
	fullURL := strings.TrimRight(c.baseURL, "/") + "/_capabilities"
	if enc := q.Encode(); enc != "" {
		fullURL += "?" + enc
	}
	req, err := http.NewRequest(http.MethodGet, fullURL, nil)
	if err != nil {
		return false
	}
	if c.defaultAuthHeader != "" {
		req.Header.Set("Authorization", c.defaultAuthHeader)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return false
	}
	var payload struct {
		Supported bool `json:"supported"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return false
	}
	return payload.Supported
}

func (c *runnerContext) hasActiveKnownIssue(ki KnownIssue) bool {
	if len(ki.ClusterFeatures) == 0 && ki.FixedBy == "" {
		return false
	}
	for _, cf := range ki.ClusterFeatures {
		if !c.evalClusterFeature(cf) {
			return false
		}
	}
	if ki.FixedBy != "" && c.evalClusterFeature(ki.FixedBy) {
		return false
	}
	return true
}

func (c *runnerContext) evalSkipSpec(skip *SkipSpec, isRequires bool) (string, bool) {
	if skip == nil {
		return "", false
	}
	reasonOr := func(fallback string) string {
		if skip.Reason != "" {
			return skip.Reason
		}
		return fallback
	}
	if !isRequires {
		if strings.TrimSpace(skip.AwaitsFix) != "" {
			return reasonOr("awaits_fix: " + strings.TrimSpace(skip.AwaitsFix)), true
		}
		for _, ki := range skip.KnownIssues {
			if c.hasActiveKnownIssue(ki) {
				return reasonOr("known_issues"), true
			}
		}
	}
	for _, feat := range skip.Features {
		if !c.hasTestRunnerFeature(feat) {
			return reasonOr(fmt.Sprintf("unsupported feature %s", feat)), true
		}
	}
	for _, feat := range skip.TestRunnerFeatures {
		if !c.hasTestRunnerFeature(feat) {
			return reasonOr(fmt.Sprintf("unsupported test_runner_feature %s", feat)), true
		}
	}
	targetVer := c.effectiveTargetVersion()
	if isRequires {
		for _, cf := range skip.ClusterFeatures {
			if !c.evalClusterFeature(cf) {
				return reasonOr(fmt.Sprintf("unsupported cluster_feature %s", cf)), true
			}
		}
		if skip.Version != "" && !versionInRange(targetVer, skip.Version) {
			return reasonOr(fmt.Sprintf("version %s not in required range %s", targetVer, skip.Version)), true
		}
		for _, capReq := range skip.Capabilities {
			if !c.probeServerCapability(capReq) {
				return reasonOr(fmt.Sprintf("unsupported server capability %s %s", capReq.Method, capReq.Path)), true
			}
		}
		return "", false
	}

	if len(skip.ClusterFeatures) > 0 {
		allMatch := true
		for _, cf := range skip.ClusterFeatures {
			if !c.evalClusterFeature(cf) {
				allMatch = false
				break
			}
		}
		if allMatch {
			return reasonOr(fmt.Sprintf("cluster_features matched skip %v", skip.ClusterFeatures)), true
		}
	}
	if len(skip.Capabilities) > 0 {
		allSupported := true
		for _, capReq := range skip.Capabilities {
			if !c.probeServerCapability(capReq) {
				allSupported = false
				break
			}
		}
		if allSupported {
			return reasonOr("server capabilities matched skip"), true
		}
	}
	if skip.Version != "" && versionInRange(targetVer, skip.Version) {
		return reasonOr(fmt.Sprintf("version %s in skip range %s", targetVer, skip.Version)), true
	}
	return "", false
}

func (c *runnerContext) parseRuntimeSkipSpec(op string, rawVal any) (*SkipSpec, error) {
	pairs, err := extractFieldPairs(op, rawVal)
	if err != nil {
		return nil, err
	}
	out := &SkipSpec{}
	for _, p := range pairs {
		switch p.Key {
		case "version":
			if p.Value != nil {
				out.Version = strings.TrimSpace(fmt.Sprintf("%v", c.expandStash(p.Value)))
			}
		case "reason":
			if p.Value != nil {
				out.Reason = strings.TrimSpace(fmt.Sprintf("%v", c.expandStash(p.Value)))
			}
		case "features":
			for _, f := range extractStringSlice(c.expandStash(p.Value)) {
				for _, part := range strings.Split(f, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						out.Features = append(out.Features, trimmed)
					}
				}
			}
		case "test_runner_features":
			for _, f := range extractStringSlice(c.expandStash(p.Value)) {
				for _, part := range strings.Split(f, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						out.TestRunnerFeatures = append(out.TestRunnerFeatures, trimmed)
					}
				}
			}
		case "cluster_features":
			for _, f := range extractStringSlice(c.expandStash(p.Value)) {
				for _, part := range strings.Split(f, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						out.ClusterFeatures = append(out.ClusterFeatures, trimmed)
					}
				}
			}
		case "capabilities":
			out.Capabilities = append(out.Capabilities, parseCapabilityRequirements(c.expandStash(p.Value))...)
		case "known_issues":
			out.KnownIssues = append(out.KnownIssues, parseKnownIssues(c.expandStash(p.Value))...)
		case "awaits_fix":
			if v := c.expandStash(p.Value); v != nil {
				out.AwaitsFix = strings.TrimSpace(fmt.Sprintf("%v", v))
			}
		}
	}
	return out, nil
}

func (c *runnerContext) execSkip(rawVal any) error {
	spec, err := c.parseRuntimeSkipSpec("skip", rawVal)
	if err != nil {
		return err
	}
	if r, skipped := c.evalSkipSpec(spec, false); skipped {
		return &errSkipSection{reason: r}
	}
	return nil
}

func (c *runnerContext) execRequires(rawVal any) error {
	spec, err := c.parseRuntimeSkipSpec("requires", rawVal)
	if err != nil {
		return err
	}
	if r, skipped := c.evalSkipSpec(spec, true); skipped {
		return &errSkipSection{reason: r}
	}
	return nil
}

func versionInRange(target, versionRange string) bool {
	for _, part := range strings.Split(versionRange, ",") {
		if singleVersionInRange(target, part) {
			return true
		}
	}
	return false
}

func singleVersionInRange(target, versionRange string) bool {
	vr := strings.TrimSpace(versionRange)
	if vr == "" {
		return false
	}
	if strings.EqualFold(vr, "all") {
		return true
	}
	if !strings.Contains(vr, "-") {
		return compareSemver(target, vr) == 0
	}
	parts := strings.SplitN(vr, "-", 2)
	if len(parts) < 2 {
		return false
	}
	minVer := strings.TrimSpace(parts[0])
	maxVer := strings.TrimSpace(parts[1])
	if minVer != "" && compareSemver(target, minVer) < 0 {
		return false
	}
	if maxVer != "" && compareSemver(target, maxVer) > 0 {
		return false
	}
	return true
}

func compareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseSemverParts(v string) [3]int {
	var out [3]int
	v = strings.TrimSpace(v)
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	segs := strings.Split(v, ".")
	for i := 0; i < 3 && i < len(segs); i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(segs[i])); err == nil {
			out[i] = n
		}
	}
	return out
}

func hasUnescapedArbitraryKeySuffix(fieldPath string) bool {
	if !strings.HasSuffix(fieldPath, "._arbitrary_key_") {
		return false
	}
	dotIdx := len(fieldPath) - len("._arbitrary_key_")
	return dotIdx == 0 || fieldPath[dotIdx-1] != '\\'
}

func (c *runnerContext) execSet(rawVal any) error {
	pairs, err := extractFieldPairs("set", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		stashVar := normalizeStashKey(fmt.Sprintf("%v", p.Value))
		if fieldPath == "_arbitrary_key_" || hasUnescapedArbitraryKeySuffix(fieldPath) {
			var cands []any
			if fieldPath == "_arbitrary_key_" {
				if c.lastResponse != nil {
					cands = []any{c.lastResponse}
				}
			} else {
				parentPath := strings.TrimSuffix(fieldPath, "._arbitrary_key_")
				cands = c.lookupAllResponsePaths(parentPath)
			}
			if len(cands) == 0 {
				return fmt.Errorf("set: response path %q not found in %s", fieldPath, c.lastBodyRaw)
			}
			var chosenKey string
			foundNonEmptyMap := false
			for _, cand := range cands {
				pm, ok := cand.(map[string]any)
				if !ok || len(pm) == 0 {
					continue
				}
				keys := make([]string, 0, len(pm))
				for k := range pm {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				chosenKey = keys[0]
				foundNonEmptyMap = true
				break
			}
			if !foundNonEmptyMap {
				return fmt.Errorf("set: response path %q requires a non-empty object in %s", fieldPath, c.lastBodyRaw)
			}
			c.stash[stashVar] = chosenKey
			continue
		}
		val, found := c.lookupResponsePath(fieldPath)
		if !found {
			return fmt.Errorf("set: response path %q not found in %s", fieldPath, c.lastBodyRaw)
		}
		c.stash[stashVar] = val
	}
	return nil
}

var reTransformExpr = regexp.MustCompile(`^#?([A-Za-z0-9_]+)\((.+)\)$`)

func splitTransformArgs(raw string) []string {
	var args []string
	var sb strings.Builder
	var quote byte
	parenDepth := 0
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(raw) {
				sb.WriteByte(ch)
				i++
				sb.WriteByte(raw[i])
				continue
			}
			if ch == quote {
				quote = 0
			}
			sb.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			sb.WriteByte(ch)
			continue
		}
		if ch == '(' {
			parenDepth++
			sb.WriteByte(ch)
			continue
		}
		if ch == ')' && parenDepth > 0 {
			parenDepth--
			sb.WriteByte(ch)
			continue
		}
		if ch == ',' && parenDepth == 0 {
			args = append(args, strings.TrimSpace(sb.String()))
			sb.Reset()
			continue
		}
		sb.WriteByte(ch)
	}
	if sb.Len() > 0 || len(args) > 0 {
		args = append(args, strings.TrimSpace(sb.String()))
	}
	return args
}

func unquoteTransformLiteral(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && ((trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"') || (trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'')) {
		inner := trimmed[1 : len(trimmed)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\'`, `'`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return inner, true
	}
	return trimmed, false
}

func (c *runnerContext) resolveTransformValue(rawArg string) (any, bool) {
	trimmed := strings.TrimSpace(rawArg)
	if lit, isQuoted := unquoteTransformLiteral(trimmed); isQuoted {
		return c.expandStashString(lit), true
	}
	if reTransformExpr.MatchString(trimmed) {
		val, err := c.evalTransformExpr(trimmed)
		if err == nil && val != nil {
			return val, true
		}
		return nil, false
	}
	fieldPath := c.expandStashPath(trimmed)
	if val, found := c.lookupResponsePath(fieldPath); found && val != nil {
		return val, true
	}
	if strings.HasPrefix(trimmed, "$") {
		if val, found := c.lookupStashVar(normalizeStashKey(trimmed)); found && val != nil {
			return val, true
		}
		if val, found := c.lookupStashPathValue(trimmed); found && val != nil {
			return val, true
		}
	}
	return nil, false
}

func (c *runnerContext) evalTransformExpr(exprStr string) (any, error) {
	m := reTransformExpr.FindStringSubmatch(strings.TrimSpace(exprStr))
	if len(m) != 3 {
		return nil, fmt.Errorf("transform_and_set: invalid transform expression %q", exprStr)
	}
	fnName := m[1]
	rawPath := strings.TrimSpace(m[2])

	switch fnName {
	case "base64EncodeCredentials":
		args := splitTransformArgs(rawPath)
		if len(args) < 2 {
			return nil, fmt.Errorf("transform_and_set: base64EncodeCredentials requires 2 arguments (id, key)")
		}
		v0, ok0 := c.resolveTransformValue(args[0])
		if !ok0 {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", args[0], c.lastBodyRaw)
		}
		v1, ok1 := c.resolveTransformValue(args[1])
		if !ok1 {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", args[1], c.lastBodyRaw)
		}
		return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%v:%v", v0, v1))), nil

	case "concat":
		args := splitTransformArgs(rawPath)
		if len(args) == 0 {
			return nil, fmt.Errorf("transform_and_set: concat requires at least 1 argument")
		}
		var sb strings.Builder
		resolvedAny := false
		for _, arg := range args {
			if val, ok := c.resolveTransformValue(arg); ok {
				resolvedAny = true
				_, _ = fmt.Fprintf(&sb, "%v", val)
			} else if len(args) > 1 {
				sb.WriteString(c.expandStashString(arg))
			}
		}
		if !resolvedAny {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", rawPath, c.lastBodyRaw)
		}
		return sb.String(), nil

	case "split":
		args := splitTransformArgs(rawPath)
		if len(args) == 0 {
			return nil, fmt.Errorf("transform_and_set: split requires at least 1 argument")
		}
		val, ok := c.resolveTransformValue(args[0])
		if !ok {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", args[0], c.lastBodyRaw)
		}
		sep := ","
		if len(args) >= 2 {
			lit, _ := unquoteTransformLiteral(args[1])
			sep = c.expandStashString(lit)
		}
		parts := strings.Split(fmt.Sprintf("%v", val), sep)
		out := make([]any, len(parts))
		for i, part := range parts {
			out[i] = part
		}
		return out, nil

	case "join":
		args := splitTransformArgs(rawPath)
		if len(args) == 0 {
			return nil, fmt.Errorf("transform_and_set: join requires at least 1 argument")
		}
		val, ok := c.resolveTransformValue(args[0])
		if !ok {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", args[0], c.lastBodyRaw)
		}
		sep := ","
		if len(args) >= 2 {
			lit, _ := unquoteTransformLiteral(args[1])
			sep = c.expandStashString(lit)
		}
		var strParts []string
		switch tv := ToNative(val).(type) {
		case []any:
			strParts = make([]string, len(tv))
			for i, elem := range tv {
				strParts[i] = fmt.Sprintf("%v", elem)
			}
		case []string:
			strParts = tv
		default:
			return nil, fmt.Errorf("transform_and_set: join expected slice, got %T (%v)", val, val)
		}
		return strings.Join(strParts, sep), nil

	case "replace":
		args := splitTransformArgs(rawPath)
		if len(args) < 3 {
			return nil, fmt.Errorf("transform_and_set: replace requires 3 arguments (source, old, new)")
		}
		val, ok := c.resolveTransformValue(args[0])
		if !ok {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", args[0], c.lastBodyRaw)
		}
		oldLit, _ := unquoteTransformLiteral(args[1])
		newLit, _ := unquoteTransformLiteral(args[2])
		oldStr := c.expandStashString(oldLit)
		newStr := c.expandStashString(newLit)
		return strings.ReplaceAll(fmt.Sprintf("%v", val), oldStr, newStr), nil

	default:
		var val any
		var found bool
		if reTransformExpr.MatchString(rawPath) {
			nestedVal, nestedErr := c.evalTransformExpr(rawPath)
			if nestedErr != nil {
				return nil, nestedErr
			}
			val = nestedVal
			found = nestedVal != nil
		} else if lit, isQuoted := unquoteTransformLiteral(rawPath); isQuoted {
			val = c.expandStashString(lit)
			found = true
		} else {
			fieldPath := c.expandStashPath(rawPath)
			val, found = c.lookupResponsePath(fieldPath)
			if !found && strings.HasPrefix(rawPath, "$") {
				val, found = c.lookupStashVar(normalizeStashKey(rawPath))
				if !found {
					val, found = c.lookupStashPathValue(rawPath)
				}
			}
			if !found || val == nil {
				return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", fieldPath, c.lastBodyRaw)
			}
		}
		if !found || val == nil {
			return nil, fmt.Errorf("transform_and_set: response path %q not found in %s", rawPath, c.lastBodyRaw)
		}

		strVal, ok := val.(string)
		if !ok {
			strVal = fmt.Sprintf("%v", val)
		}
		switch fnName {
		case "base64Encode":
			return base64.StdEncoding.EncodeToString([]byte(strVal)), nil
		case "base64Decode":
			decoded, decErr := decodeBase64String(strVal)
			if decErr != nil {
				return nil, fmt.Errorf("transform_and_set: base64Decode failed: %w", decErr)
			}
			return decoded, nil
		case "base64UrlEncode":
			return base64.RawURLEncoding.EncodeToString([]byte(strVal)), nil
		case "base64UrlDecode":
			decodedBytes, decErr := base64.RawURLEncoding.DecodeString(strVal)
			if decErr != nil {
				decodedBytes, decErr = base64.URLEncoding.DecodeString(strVal)
			}
			if decErr != nil {
				return nil, fmt.Errorf("transform_and_set: base64UrlDecode failed: %w", decErr)
			}
			return string(decodedBytes), nil
		case "sha256":
			return fmt.Sprintf("%x", sha256.Sum256([]byte(strVal))), nil
		case "length", "size":
			switch tv := val.(type) {
			case []any:
				return len(tv), nil
			case map[string]any:
				return len(tv), nil
			case string:
				return len(tv), nil
			default:
				return len(strVal), nil
			}
		case "lower":
			return strings.ToLower(strVal), nil
		case "upper":
			return strings.ToUpper(strVal), nil
		case "trim":
			return strings.TrimSpace(strVal), nil
		case "toString":
			return strVal, nil
		case "toInt":
			iv, intOk := toInt(val)
			if !intOk {
				return nil, fmt.Errorf("transform_and_set: toInt failed on %v", val)
			}
			return iv, nil
		default:
			return nil, fmt.Errorf("transform_and_set: unsupported transform function %q", fnName)
		}
	}
}

func (c *runnerContext) execTransformAndSet(rawVal any) error {
	pairs, err := extractFieldPairs("transform_and_set", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		keyStr := strings.TrimSpace(p.Key)
		valStr := strings.TrimSpace(fmt.Sprintf("%v", p.Value))

		var varName, exprStr string
		if reTransformExpr.MatchString(valStr) && !reTransformExpr.MatchString(keyStr) {
			varName = keyStr
			exprStr = valStr
		} else if reTransformExpr.MatchString(keyStr) {
			exprStr = keyStr
			varName = valStr
		} else {
			return fmt.Errorf("transform_and_set: invalid transform expression in %q: %q", keyStr, valStr)
		}

		transformed, evalErr := c.evalTransformExpr(exprStr)
		if evalErr != nil {
			return evalErr
		}

		varName = normalizeStashKey(varName)
		c.stash[varName] = transformed
	}
	return nil
}

func decodeBase64String(s string) (string, error) {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return string(b), nil
		}
	}
	return "", fmt.Errorf("invalid base64 input %q", s)
}

func (c *runnerContext) currentBodyRoot() (any, bool) {
	if c == nil {
		return nil, false
	}
	switch c.lastBodyKind {
	case bodyKindNone:
		return nil, false
	case bodyKindEmptyText:
		return "", true
	case bodyKindJSONNull:
		return nil, true
	default:
		return c.lastResponse, c.lastResponse != nil
	}
}

func (c *runnerContext) lookupStashPathValue(rawKey string) (any, bool) {
	trimmed := strings.TrimSpace(rawKey)
	if !strings.HasPrefix(trimmed, "$") ||
		trimmed == "$headers" || strings.HasPrefix(trimmed, "$headers.") {
		return nil, false
	}
	if trimmed == "$body" || trimmed == "${body}" {
		if sv, ok := c.stash["body"]; ok {
			return sv, true
		}
		return c.currentBodyRoot()
	}
	if afterBody, ok := strings.CutPrefix(trimmed, "$body."); ok {
		segs := splitEscapedPath(afterBody)
		resolved := make([]string, len(segs))
		for i, seg := range segs {
			resolved[i] = c.expandStashString(seg)
		}
		if sv, hasBodyStash := c.stash["body"]; hasBodyStash {
			if v, found := lookupSegments(sv, resolved); found {
				return v, true
			}
		}
		bodyRoot, hasBody := c.currentBodyRoot()
		if !hasBody {
			return nil, false
		}
		return lookupSegments(bodyRoot, resolved)
	}
	if inner, ok := strings.CutPrefix(trimmed, "${body."); ok {
		if afterBody, ok2 := strings.CutSuffix(inner, "}"); ok2 && afterBody != "" {
			segs := splitEscapedPath(afterBody)
			resolved := make([]string, len(segs))
			for i, seg := range segs {
				resolved[i] = c.expandStashString(seg)
			}
			if sv, hasBodyStash := c.stash["body"]; hasBodyStash {
				if v, found := lookupSegments(sv, resolved); found {
					return v, true
				}
			}
			bodyRoot, hasBody := c.currentBodyRoot()
			if !hasBody {
				return nil, false
			}
			return lookupSegments(bodyRoot, resolved)
		}
	}
	segs := splitEscapedPath(trimmed)
	if len(segs) == 0 || !strings.HasPrefix(segs[0], "$") {
		return nil, false
	}
	sv, ok := c.lookupStashVar(normalizeStashKey(segs[0]))
	if !ok {
		return nil, false
	}
	if len(segs) == 1 {
		return sv, true
	}
	rest := make([]string, len(segs)-1)
	for i := 1; i < len(segs); i++ {
		rest[i-1] = c.expandStashString(segs[i])
	}
	return lookupSegments(sv, rest)
}

func checkSingleContains(fieldPath string, actual, expected any) error {
	switch actVal := actual.(type) {
	case []any:
		for _, elem := range actVal {
			if containsElementMatch(elem, expected) {
				return nil
			}
		}
		actJSON, _ := json.Marshal(actual)
		expJSON, _ := json.Marshal(expected)
		return fmt.Errorf("contains %q failed: no element in %s matched %s", fieldPath, string(actJSON), string(expJSON))
	case string:
		if !strings.Contains(actVal, fmt.Sprintf("%v", expected)) && matchValues("", actVal, expected) != nil {
			return fmt.Errorf("contains %q failed: string %q does not contain %v", fieldPath, actVal, expected)
		}
		return nil
	case map[string]any:
		if expStr, isStr := expected.(string); isStr {
			if _, exists := actVal[expStr]; exists {
				return nil
			}
			if re, isRegex, err := compileMatchRegex(expStr); isRegex && err == nil {
				for k := range actVal {
					if re.MatchString(k) {
						return nil
					}
				}
			}
			actJSON, _ := json.Marshal(actual)
			return fmt.Errorf("contains %q failed: map %s does not contain key %q", fieldPath, string(actJSON), expStr)
		}
		if !containsElementMatch(actVal, expected) {
			actJSON, _ := json.Marshal(actual)
			expJSON, _ := json.Marshal(expected)
			return fmt.Errorf("contains %q failed: map %s did not match %s", fieldPath, string(actJSON), string(expJSON))
		}
		return nil
	default:
		return fmt.Errorf("contains %q: expected slice, string, or map in response, got %T (%v)", fieldPath, actual, actual)
	}
}

func (c *runnerContext) execContains(rawVal any) error {
	pairs, err := extractFieldPairs("contains", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expected := ToNative(c.expandStash(p.Value))
		if strings.Contains(fieldPath, "_arbitrary_key_") {
			cands := c.lookupAllResponsePaths(fieldPath)
			if len(cands) == 0 {
				return fmt.Errorf("contains: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
			}
			var lastErr error
			matchedAny := false
			for _, cand := range cands {
				if cErr := checkSingleContains(fieldPath, cand, expected); cErr == nil {
					matchedAny = true
					break
				} else {
					lastErr = cErr
				}
			}
			if !matchedAny {
				return lastErr
			}
			continue
		}
		actual, found := c.lookupResponsePath(fieldPath)
		if !found {
			if sv, sOk := c.lookupStashPathValue(p.Key); sOk {
				actual = sv
				found = true
			}
		}
		if !found {
			return fmt.Errorf("contains: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		if err := checkSingleContains(fieldPath, actual, expected); err != nil {
			return err
		}
	}
	return nil
}

func checkSingleNotContains(fieldPath string, actual, expected any) error {
	switch actVal := actual.(type) {
	case []any:
		for _, elem := range actVal {
			if containsElementMatch(elem, expected) {
				actJSON, _ := json.Marshal(actual)
				expJSON, _ := json.Marshal(expected)
				return fmt.Errorf("not_contains %q failed: element in %s matched %s", fieldPath, string(actJSON), string(expJSON))
			}
		}
		return nil
	case string:
		if strings.Contains(actVal, fmt.Sprintf("%v", expected)) || matchValues("", actVal, expected) == nil {
			return fmt.Errorf("not_contains %q failed: string %q contains %v", fieldPath, actVal, expected)
		}
		return nil
	case map[string]any:
		if expStr, isStr := expected.(string); isStr {
			if _, exists := actVal[expStr]; exists {
				actJSON, _ := json.Marshal(actual)
				return fmt.Errorf("not_contains %q failed: map %s contains key %q", fieldPath, string(actJSON), expStr)
			}
			if re, isRegex, err := compileMatchRegex(expStr); isRegex && err == nil {
				for k := range actVal {
					if re.MatchString(k) {
						actJSON, _ := json.Marshal(actual)
						return fmt.Errorf("not_contains %q failed: map %s key %q matched %s", fieldPath, string(actJSON), k, expStr)
					}
				}
			}
			return nil
		}
		if containsElementMatch(actVal, expected) {
			actJSON, _ := json.Marshal(actual)
			expJSON, _ := json.Marshal(expected)
			return fmt.Errorf("not_contains %q failed: map %s matched %s", fieldPath, string(actJSON), string(expJSON))
		}
		return nil
	default:
		return fmt.Errorf("not_contains %q: expected slice, string, or map in response, got %T (%v)", fieldPath, actual, actual)
	}
}

func (c *runnerContext) execNotContains(rawVal any) error {
	pairs, err := extractFieldPairs("not_contains", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expected := ToNative(c.expandStash(p.Value))
		if strings.Contains(fieldPath, "_arbitrary_key_") {
			cands := c.lookupAllResponsePaths(fieldPath)
			if len(cands) == 0 {
				return fmt.Errorf("not_contains: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
			}
			for _, cand := range cands {
				if err := checkSingleNotContains(fieldPath, cand, expected); err != nil {
					return err
				}
			}
			continue
		}
		actual, found := c.lookupResponsePath(fieldPath)
		if !found {
			if sv, sOk := c.lookupStashPathValue(p.Key); sOk {
				actual = sv
				found = true
			}
		}
		if !found {
			return fmt.Errorf("not_contains: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		if err := checkSingleNotContains(fieldPath, actual, expected); err != nil {
			return err
		}
	}
	return nil
}

func containsElementMatch(elem, expected any) bool {
	switch expVal := expected.(type) {
	case map[string]any:
		actMap, ok := elem.(map[string]any)
		if !ok {
			return false
		}
		if arbExp, hasArb := expVal["_arbitrary_key_"]; hasArb {
			if len(actMap) == 0 {
				return false
			}
			for k, v := range expVal {
				if k == "_arbitrary_key_" {
					continue
				}
				actVal, exists := actMap[k]
				if !exists || !containsElementMatch(actVal, v) {
					return false
				}
			}
			for ak, av := range actMap {
				if _, isExplicit := expVal[ak]; isExplicit {
					continue
				}
				if containsElementMatch(av, arbExp) {
					return true
				}
			}
			return false
		}
		for k, v := range expVal {
			actVal, exists := actMap[k]
			if !exists || !containsElementMatch(actVal, v) {
				return false
			}
		}
		return true
	case []any:
		elemSlice, ok := elem.([]any)
		if !ok || len(elemSlice) != len(expVal) {
			return false
		}
		for i := range expVal {
			if !containsElementMatch(elemSlice[i], expVal[i]) {
				return false
			}
		}
		return true
	default:
		return matchValues("", elem, expected) == nil
	}
}

func (c *runnerContext) execMatch(rawVal any) error {
	pairs, err := extractFieldPairs("match", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expected := ToNative(c.expandStash(p.Value))
		actual, found := c.lookupResponsePath(fieldPath)
		if !found && expected != nil {
			if sv, sOk := c.lookupStashPathValue(p.Key); sOk {
				actual = sv
				found = true
			}
		}
		if !found && expected == nil && c.lastResponse != nil {
			actual = nil
			found = true
		}
		if !found {
			return fmt.Errorf("match: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		if (fieldPath == "$body" || fieldPath == "") && c.lastBodyRaw != "" {
			if _, expIsStr := expected.(string); expIsStr {
				if _, actIsStr := actual.(string); !actIsStr && actual != nil {
					actual = c.lastBodyRaw
				}
			}
		}
		if err := matchValues(fieldPath, actual, expected); err != nil {
			if strings.Contains(fieldPath, "_arbitrary_key_") {
				matchedAny := false
				for _, cand := range c.lookupAllResponsePaths(fieldPath) {
					if matchValues(fieldPath, cand, expected) == nil {
						matchedAny = true
						break
					}
				}
				if matchedAny {
					continue
				}
			}
			return err
		}
	}
	return nil
}

// stripESCommentsMode implements Java Pattern.COMMENTS ((?x)) free-spacing and
// '#'-to-end-of-line comment stripping outside [...] character classes and \Q...\E quotes.
func stripESCommentsMode(pattern string) string {
	var sb strings.Builder
	sb.Grow(len(pattern))
	inCharClass := false
	charClassStart := -1

	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if inCharClass {
			if ch == '\\' && i+1 < len(pattern) {
				sb.WriteByte(ch)
				i++
				sb.WriteByte(pattern[i])
				continue
			}
			if ch == '[' && i+1 < len(pattern) && (pattern[i+1] == ':' || pattern[i+1] == '=' || pattern[i+1] == '.') {
				delim := pattern[i+1]
				sb.WriteByte('[')
				sb.WriteByte(delim)
				i += 2
				for i < len(pattern) {
					if pattern[i] == delim && i+1 < len(pattern) && pattern[i+1] == ']' {
						sb.WriteByte(delim)
						sb.WriteByte(']')
						i++
						break
					}
					sb.WriteByte(pattern[i])
					i++
				}
				continue
			}
			if ch == ']' {
				isInitialLiteral := (i == charClassStart+1) || (i == charClassStart+2 && pattern[charClassStart+1] == '^')
				if !isInitialLiteral {
					inCharClass = false
				}
				sb.WriteByte(']')
				continue
			}
			sb.WriteByte(ch)
			continue
		}

		if ch == '\\' {
			if i+1 >= len(pattern) {
				sb.WriteByte('\\')
				break
			}
			next := pattern[i+1]
			if next == 'Q' {
				sb.WriteString(`\Q`)
				i += 2
				for i < len(pattern) {
					if pattern[i] == '\\' && i+1 < len(pattern) && pattern[i+1] == 'E' {
						sb.WriteString(`\E`)
						i++
						break
					}
					sb.WriteByte(pattern[i])
					i++
				}
				continue
			}
			i++
			switch next {
			case ' ', '#', '\t', '\r', '\n':
				sb.WriteByte(next)
			default:
				sb.WriteByte('\\')
				sb.WriteByte(next)
			}
			continue
		}

		if ch == '[' {
			inCharClass = true
			charClassStart = i
			sb.WriteByte('[')
			continue
		}

		if ch == '#' {
			for i+1 < len(pattern) && pattern[i+1] != '\n' {
				i++
			}
			continue
		}

		switch ch {
		case ' ', '\t', '\r', '\n', '\f', '\v':
			continue
		default:
			sb.WriteByte(ch)
		}
	}
	return sb.String()
}

func isInlineRegexFlagByte(b byte) bool {
	switch b {
	case 'i', 'm', 's', 'x', 'U', '-':
		return true
	default:
		return false
	}
}

func extractInlineCommentsFlag(pattern string) (string, bool) {
	if !strings.Contains(pattern, "(?") {
		return pattern, false
	}
	var sb strings.Builder
	sb.Grow(len(pattern))
	inCharClass := false
	charClassStart := -1
	enabledX := false

	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			sb.WriteByte(ch)
			i++
			sb.WriteByte(pattern[i])
			continue
		}
		if inCharClass {
			if ch == ']' {
				isInitialLiteral := (i == charClassStart+1) || (i == charClassStart+2 && pattern[charClassStart+1] == '^')
				if !isInitialLiteral {
					inCharClass = false
				}
			}
			sb.WriteByte(ch)
			continue
		}
		if ch == '[' {
			inCharClass = true
			charClassStart = i
			sb.WriteByte('[')
			continue
		}
		if ch == '(' && i+2 < len(pattern) && pattern[i+1] == '?' {
			j := i + 2
			for j < len(pattern) && isInlineRegexFlagByte(pattern[j]) {
				j++
			}
			if j > i+2 && j < len(pattern) && (pattern[j] == ')' || pattern[j] == ':') {
				rawFlags := pattern[i+2 : j]
				if strings.ContainsRune(rawFlags, 'x') {
					negIdx := strings.IndexByte(rawFlags, '-')
					xIdx := strings.IndexByte(rawFlags, 'x')
					if negIdx < 0 || xIdx < negIdx {
						enabledX = true
					}
					cleanedFlags := strings.ReplaceAll(rawFlags, "x", "")
					cleanedFlags = strings.TrimSuffix(cleanedFlags, "-")
					if cleanedFlags == "-" {
						cleanedFlags = ""
					}
					if pattern[j] == ')' {
						if cleanedFlags != "" {
							sb.WriteString("(?")
							sb.WriteString(cleanedFlags)
							sb.WriteByte(')')
						}
					} else {
						sb.WriteString("(?")
						sb.WriteString(cleanedFlags)
						sb.WriteByte(':')
					}
					i = j
					continue
				}
			}
		}
		sb.WriteByte(ch)
	}
	return sb.String(), enabledX
}

func applyInlineMultilineFlags(cur bool, rawFlags string) bool {
	neg := false
	for i := 0; i < len(rawFlags); i++ {
		switch rawFlags[i] {
		case '-':
			neg = true
		case 'm':
			cur = !neg
		}
	}
	return cur
}

// rewriteJavaEndAnchorForRE2 rewrites unescaped '$' anchors outside [...] character classes
// and \Q...\E literal quotes when multiline mode is inactive so RE2 matches Java Pattern's
// end-of-input behavior (matching before an optional trailing \r?\n at \z).
func rewriteJavaEndAnchorForRE2(pattern string, initialMultiline bool) string {
	if !strings.ContainsRune(pattern, '$') {
		return pattern
	}
	var sb strings.Builder
	sb.Grow(len(pattern) + 16)
	inCharClass := false
	charClassStart := -1
	multilineStack := []bool{initialMultiline}

	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if inCharClass {
			if ch == '\\' && i+1 < len(pattern) {
				sb.WriteByte(ch)
				i++
				sb.WriteByte(pattern[i])
				continue
			}
			if ch == '[' && i+1 < len(pattern) && (pattern[i+1] == ':' || pattern[i+1] == '=' || pattern[i+1] == '.') {
				delim := pattern[i+1]
				sb.WriteByte('[')
				sb.WriteByte(delim)
				i += 2
				for i < len(pattern) {
					if pattern[i] == delim && i+1 < len(pattern) && pattern[i+1] == ']' {
						sb.WriteByte(delim)
						sb.WriteByte(']')
						i++
						break
					}
					sb.WriteByte(pattern[i])
					i++
				}
				continue
			}
			if ch == ']' {
				isInitialLiteral := (i == charClassStart+1) || (i == charClassStart+2 && pattern[charClassStart+1] == '^')
				if !isInitialLiteral {
					inCharClass = false
				}
				sb.WriteByte(']')
				continue
			}
			sb.WriteByte(ch)
			continue
		}

		if ch == '\\' {
			if i+1 >= len(pattern) {
				sb.WriteByte('\\')
				break
			}
			if pattern[i+1] == 'Q' {
				sb.WriteString(`\Q`)
				i += 2
				for i < len(pattern) {
					if pattern[i] == '\\' && i+1 < len(pattern) && pattern[i+1] == 'E' {
						sb.WriteString(`\E`)
						i++
						break
					}
					sb.WriteByte(pattern[i])
					i++
				}
				continue
			}
			sb.WriteByte('\\')
			i++
			sb.WriteByte(pattern[i])
			continue
		}

		if ch == '[' {
			inCharClass = true
			charClassStart = i
			sb.WriteByte('[')
			continue
		}

		if ch == '(' {
			if i+2 < len(pattern) && pattern[i+1] == '?' {
				j := i + 2
				for j < len(pattern) && isInlineRegexFlagByte(pattern[j]) {
					j++
				}
				if j > i+2 && j < len(pattern) && (pattern[j] == ')' || pattern[j] == ':') {
					curM := multilineStack[len(multilineStack)-1]
					nextM := applyInlineMultilineFlags(curM, pattern[i+2:j])
					if pattern[j] == ')' {
						multilineStack[len(multilineStack)-1] = nextM
					} else {
						multilineStack = append(multilineStack, nextM)
					}
					sb.WriteString(pattern[i : j+1])
					i = j
					continue
				}
			}
			multilineStack = append(multilineStack, multilineStack[len(multilineStack)-1])
			sb.WriteByte('(')
			continue
		}

		if ch == ')' {
			if len(multilineStack) > 1 {
				multilineStack = multilineStack[:len(multilineStack)-1]
			}
			sb.WriteByte(')')
			continue
		}

		if ch == '$' {
			if !multilineStack[len(multilineStack)-1] {
				sb.WriteString(`(?:(?:\r?\n)?\z)`)
			} else {
				sb.WriteByte('$')
			}
			continue
		}

		sb.WriteByte(ch)
	}
	return sb.String()
}

func compileRegexWithMode(spec string, defaultComments bool) (*regexp.Regexp, bool, error) {
	trimmed := strings.TrimSpace(spec)
	if len(trimmed) < 2 || trimmed[0] != '/' {
		return nil, false, nil
	}
	// Only accept surrounding whitespace when the raw spec itself starts with '/'
	// or is a multiline block scalar starting with '/'.
	if spec[0] != '/' && !strings.Contains(spec, "\n") {
		return nil, false, nil
	}
	spec = trimmed
	lastSlash := strings.LastIndexByte(spec, '/')
	if lastSlash <= 0 {
		return nil, false, nil
	}
	backslashes := 0
	for i := lastSlash - 1; i >= 1 && spec[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 == 1 {
		return nil, false, nil
	}
	rawFlags := spec[lastSlash+1:]
	hasI := false
	hasM := false
	hasX := false
	for i := 0; i < len(rawFlags); i++ {
		switch rawFlags[i] {
		case 'i':
			hasI = true
		case 'm':
			hasM = true
		case 's':
			// DOTALL is enabled by default in rest-api-spec regexes.
		case 'x':
			hasX = true
		default:
			return nil, false, nil
		}
	}
	pattern := spec[1:lastSlash]
	cleanedPattern, hadInlineX := extractInlineCommentsFlag(pattern)
	pattern = cleanedPattern
	if defaultComments || hasX || hadInlineX {
		pattern = stripESCommentsMode(pattern)
	}
	pattern = rewriteJavaEndAnchorForRE2(pattern, hasM)
	var flagBuf strings.Builder
	flagBuf.WriteString("(?s")
	if hasI {
		flagBuf.WriteByte('i')
	}
	if hasM {
		flagBuf.WriteByte('m')
	}
	flagBuf.WriteByte(')')
	re, err := regexp.Compile(flagBuf.String() + pattern)
	if err != nil {
		return nil, true, err
	}
	return re, true, nil
}

// compileComplianceRegex compiles a rest-api-spec regex with Pattern.DOTALL only
// (matching CatchYamlTestSection.java and warnings_regex), unless /.../x or (?x) is specified.
func compileComplianceRegex(spec string) (*regexp.Regexp, bool, error) {
	return compileRegexWithMode(spec, false)
}

// compileMatchRegex compiles a rest-api-spec match regex with Pattern.COMMENTS | Pattern.DOTALL
// (matching MatchYamlTestSection.java).
func compileMatchRegex(spec string) (*regexp.Regexp, bool, error) {
	return compileRegexWithMode(spec, true)
}

func matchValues(fieldPath string, actual, expected any) error {
	if expStr, ok := expected.(string); ok {
		if re, isRegex, err := compileMatchRegex(expStr); isRegex {
			if err != nil {
				return fmt.Errorf("match %q: invalid regex %q: %w", fieldPath, expStr, err)
			}
			if actual == nil {
				return fmt.Errorf("match %q: value is null, expected regex %s", fieldPath, expStr)
			}
			actStr := fmt.Sprintf("%v", actual)
			if !re.MatchString(actStr) {
				return fmt.Errorf("match %q: value %q did not match regex %s", fieldPath, actStr, expStr)
			}
			return nil
		}
	}

	if valuesEqual(actual, expected) {
		return nil
	}
	if actStr, aOk := actual.(string); aOk {
		if expStr, eOk := expected.(string); eOk {
			if cleanTextString(actStr) == cleanTextString(expStr) {
				return nil
			}
		}
	}
	actJSON, _ := json.Marshal(actual)
	expJSON, _ := json.Marshal(expected)
	return fmt.Errorf("match %q failed: got %s, expected %s", fieldPath, string(actJSON), string(expJSON))
}

func cleanTextString(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(strings.Trim(s, "\n"), "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

type exactInt struct {
	neg bool
	mag uint64
}

func int64ToExactInt(v int64) exactInt {
	if v >= 0 {
		return exactInt{mag: uint64(v)}
	}
	if v == math.MinInt64 {
		return exactInt{neg: true, mag: uint64(1) << 63}
	}
	pos := -v
	if pos >= 0 {
		return exactInt{neg: true, mag: uint64(pos)}
	}
	return exactInt{}
}

func parseExactIntString(s string) (exactInt, bool) {
	if s == "" || strings.ContainsRune(s, '_') || strings.ContainsAny(s, ".eE") {
		return exactInt{}, false
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return int64ToExactInt(iv), true
	}
	if s[0] != '-' {
		unsignedCand := strings.TrimPrefix(s, "+")
		if unsignedCand != "" {
			if uv, err := strconv.ParseUint(unsignedCand, 10, 64); err == nil {
				return exactInt{mag: uv}, true
			}
		}
	}
	return exactInt{}, false
}

func toExactInt(v any, allowString bool) (exactInt, bool) {
	switch val := v.(type) {
	case int:
		return int64ToExactInt(int64(val)), true
	case int64:
		return int64ToExactInt(val), true
	case uint:
		return exactInt{mag: uint64(val)}, true
	case uint64:
		return exactInt{mag: val}, true
	case json.Number:
		return parseExactIntString(val.String())
	case string:
		if !allowString {
			return exactInt{}, false
		}
		return parseExactIntString(strings.TrimSpace(val))
	default:
		return exactInt{}, false
	}
}

func compareExactInt(a, b exactInt) int {
	if a.mag == 0 && b.mag == 0 {
		return 0
	}
	if a.neg != b.neg {
		if a.neg {
			return -1
		}
		return 1
	}
	if a.mag == b.mag {
		return 0
	}
	if a.neg {
		if a.mag > b.mag {
			return -1
		}
		return 1
	}
	if a.mag < b.mag {
		return -1
	}
	return 1
}

func exactIntToRat(v exactInt) *big.Rat {
	bi := new(big.Int).SetUint64(v.mag)
	if v.neg {
		bi.Neg(bi)
	}
	return new(big.Rat).SetInt(bi)
}

func toNumericFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case uint:
		return float64(val), true
	case uint64:
		return float64(val), true
	case float32:
		return float64(val), true
	case float64:
		return val, true
	case json.Number:
		f, err := val.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func valuesEqual(a, b any) bool {
	a = ToNative(a)
	b = ToNative(b)
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if bs, ok := b.(string); ok {
		if re, isRegex, err := compileMatchRegex(bs); isRegex {
			if err != nil {
				return false
			}
			return re.MatchString(fmt.Sprintf("%v", a))
		}
	}
	if as, ok := a.(string); ok {
		bs, bOk := b.(string)
		return bOk && as == bs
	}
	if _, ok := b.(string); ok {
		return false
	}
	if ai, aIntOk := toExactInt(a, false); aIntOk {
		if bi, bIntOk := toExactInt(b, false); bIntOk {
			return compareExactInt(ai, bi) == 0
		}
	}
	if af, aOk := toNumericFloat64(a); aOk {
		if bf, bOk := toNumericFloat64(b); bOk {
			if math.IsNaN(af) || math.IsNaN(bf) {
				return false
			}
			if math.IsInf(af, 0) || math.IsInf(bf, 0) {
				return af == bf
			}
			return math.Abs(af-bf) <= 1e-6
		}
		return false
	}
	if _, bOk := toNumericFloat64(b); bOk {
		return false
	}
	switch av := a.(type) {
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			return false
		}
		if arbExp, hasArb := bv["_arbitrary_key_"]; hasArb {
			if len(av) == 0 {
				return false
			}
			for k, bElem := range bv {
				if k == "_arbitrary_key_" {
					continue
				}
				aElem, exists := av[k]
				if !exists || !valuesEqual(aElem, bElem) {
					return false
				}
			}
			for ak, aElem := range av {
				if _, isExplicit := bv[ak]; isExplicit {
					continue
				}
				if valuesEqual(aElem, arbExp) {
					return true
				}
			}
			return false
		}
		if len(av) != len(bv) {
			return false
		}
		for k, aElem := range av {
			bElem, exists := bv[k]
			if !exists || !valuesEqual(aElem, bElem) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !valuesEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	default:
		return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
	}
}

func (c *runnerContext) execIsTrue(rawVal any) error {
	rawStr := ""
	if rawVal != nil {
		rawStr = strings.TrimSpace(fmt.Sprintf("%v", rawVal))
	}
	if strings.HasPrefix(rawStr, "$") && rawStr != "$body" && !strings.HasPrefix(rawStr, "$body.") {
		if sv, foundStash := c.lookupStashPathValue(rawStr); foundStash {
			if isTruthy(sv) {
				return nil
			}
			return fmt.Errorf("is_true %q failed: stashed value=%v", rawStr, sv)
		}
	}
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(rawStr)
	}
	if fieldPath == "" || fieldPath == "$body" {
		if c.lastMethod == http.MethodHead {
			if c.lastStatus == http.StatusOK {
				return nil
			}
			return fmt.Errorf("is_true %q: expected HEAD HTTP 200, got %d", fieldPath, c.lastStatus)
		}
		if isTruthy(c.lastResponse) {
			return nil
		}
		return fmt.Errorf("is_true %q: response is not truthy: %s", fieldPath, c.lastBodyRaw)
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		for _, cand := range c.lookupAllResponsePaths(fieldPath) {
			if isTruthy(cand) {
				return nil
			}
		}
		return fmt.Errorf("is_true %q failed: no truthy candidate in response: %s", fieldPath, c.lastBodyRaw)
	}
	val, found := c.lookupResponsePath(fieldPath)
	if !found || !isTruthy(val) {
		return fmt.Errorf("is_true %q failed: found=%v, val=%v (response: %s)", fieldPath, found, val, c.lastBodyRaw)
	}
	return nil
}

func (c *runnerContext) execIsFalse(rawVal any) error {
	rawStr := ""
	if rawVal != nil {
		rawStr = strings.TrimSpace(fmt.Sprintf("%v", rawVal))
	}
	if strings.HasPrefix(rawStr, "$") && rawStr != "$body" && !strings.HasPrefix(rawStr, "$body.") {
		if sv, foundStash := c.lookupStashPathValue(rawStr); foundStash {
			if !isTruthy(sv) {
				return nil
			}
			return fmt.Errorf("is_false %q failed: got truthy stashed value %v", rawStr, sv)
		}
	}
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(rawStr)
	}
	if fieldPath == "" || fieldPath == "$body" {
		if c.lastMethod == http.MethodHead {
			if c.lastStatus == http.StatusNotFound {
				return nil
			}
			return fmt.Errorf("is_false %q: expected HEAD HTTP 404, got %d", fieldPath, c.lastStatus)
		}
		if !isTruthy(c.lastResponse) {
			return nil
		}
		return fmt.Errorf("is_false %q: response is truthy: %s", fieldPath, c.lastBodyRaw)
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		for _, cand := range c.lookupAllResponsePaths(fieldPath) {
			if isTruthy(cand) {
				return fmt.Errorf("is_false %q failed: got truthy value %v (response: %s)", fieldPath, cand, c.lastBodyRaw)
			}
		}
		return nil
	}
	val, found := c.lookupResponsePath(fieldPath)
	if found && isTruthy(val) {
		return fmt.Errorf("is_false %q failed: got truthy value %v (response: %s)", fieldPath, val, c.lastBodyRaw)
	}
	return nil
}

func (c *runnerContext) execIsUnset(rawVal any) error {
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(fmt.Sprintf("%v", rawVal))
	}
	if fieldPath == "" || fieldPath == "$body" {
		if c.lastMethod == http.MethodHead ||
			c.lastBodyKind == bodyKindNone ||
			(c.lastBodyKind == bodyKindUnset && c.lastStatus != 0 && c.lastResponse == nil && c.lastBodyRaw == "") {
			if c.lastStatus == http.StatusNotFound {
				return nil
			}
			return fmt.Errorf("is_unset %q: expected HTTP 404, got %d", fieldPath, c.lastStatus)
		}
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		for _, cand := range c.lookupAllResponsePaths(fieldPath) {
			if cand != nil {
				return fmt.Errorf("is_unset %q failed: got non-null value %v (response: %s)", fieldPath, cand, c.lastBodyRaw)
			}
		}
		return nil
	}
	val, exists := c.lookupResponsePath(fieldPath)
	if exists && val != nil {
		return fmt.Errorf("is_unset %q failed: got non-null value %v (response: %s)", fieldPath, val, c.lastBodyRaw)
	}
	return nil
}

func (c *runnerContext) execExists(rawVal any) error {
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(fmt.Sprintf("%v", rawVal))
	}
	if fieldPath == "" || fieldPath == "$body" {
		if c.lastMethod == http.MethodHead {
			if c.lastStatus == http.StatusOK {
				return nil
			}
			return fmt.Errorf("exists %q: expected HEAD HTTP 200, got %d", fieldPath, c.lastStatus)
		}
		if c.lastBodyKind == bodyKindNone ||
			c.lastBodyKind == bodyKindJSONNull ||
			(c.lastBodyKind == bodyKindUnset && c.lastResponse == nil) {
			return fmt.Errorf("exists %q: response body is unset or null (HTTP %d)", fieldPath, c.lastStatus)
		}
		return nil
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		for _, cand := range c.lookupAllResponsePaths(fieldPath) {
			if cand != nil {
				return nil
			}
		}
		return fmt.Errorf("exists %q failed: path unset or null in response: %s", fieldPath, c.lastBodyRaw)
	}
	val, exists := c.lookupResponsePath(fieldPath)
	if !exists || val == nil {
		return fmt.Errorf("exists %q failed: exists=%v, val=%v (response: %s)", fieldPath, exists, val, c.lastBodyRaw)
	}
	return nil
}

func (c *runnerContext) execNotExists(rawVal any) error {
	if seq, ok := rawVal.([]any); ok {
		for _, item := range seq {
			if err := c.execNotExists(item); err != nil {
				return err
			}
		}
		return nil
	}
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(fmt.Sprintf("%v", rawVal))
	}
	if fieldPath == "" || fieldPath == "$body" {
		if c.lastMethod == http.MethodHead {
			if c.lastStatus == http.StatusNotFound {
				return nil
			}
			return fmt.Errorf("not_exists %q: expected HEAD HTTP 404, got %d", fieldPath, c.lastStatus)
		}
		if c.lastBodyKind == bodyKindNone ||
			(c.lastBodyKind == bodyKindUnset && c.lastResponse == nil) {
			return nil
		}
		return fmt.Errorf("not_exists %q: response body exists (HTTP %d): %s", fieldPath, c.lastStatus, c.lastBodyRaw)
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		if cands := c.lookupAllResponsePaths(fieldPath); len(cands) > 0 {
			return fmt.Errorf("not_exists %q failed: path exists with value %v (response: %s)", fieldPath, cands[0], c.lastBodyRaw)
		}
		return nil
	}
	val, exists := c.lookupResponsePath(fieldPath)
	if exists {
		return fmt.Errorf("not_exists %q failed: path exists with value %v (response: %s)", fieldPath, val, c.lastBodyRaw)
	}
	return nil
}

func checkSingleCloseTo(fieldPath string, actual any, expFloat, errFloat float64) error {
	actFloat, ok := toFloat64(actual)
	if !ok {
		return fmt.Errorf("close_to %q: actual value %v (%T) is not a finite number", fieldPath, actual, actual)
	}
	if math.Abs(actFloat-expFloat) > errFloat {
		return fmt.Errorf("close_to %q failed: actual %v is not within %v of %v", fieldPath, actFloat, errFloat, expFloat)
	}
	return nil
}

func (c *runnerContext) evalCloseToField(fieldPath string, expRaw, errRaw any) error {
	expFloat, ok := toFloat64(c.expandStash(expRaw))
	if !ok {
		return fmt.Errorf("close_to %q: invalid expected value %v", fieldPath, expRaw)
	}
	errFloat, ok := toFloat64(c.expandStash(errRaw))
	if !ok || errFloat < 0 {
		return fmt.Errorf("close_to %q: invalid error tolerance %v", fieldPath, errRaw)
	}
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		cands := c.lookupAllResponsePaths(fieldPath)
		if len(cands) == 0 {
			return fmt.Errorf("close_to: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		var lastErr error
		for _, cand := range cands {
			if err := checkSingleCloseTo(fieldPath, cand, expFloat, errFloat); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
		return lastErr
	}
	actual, found := c.lookupResponsePath(fieldPath)
	if !found {
		return fmt.Errorf("close_to: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
	}
	return checkSingleCloseTo(fieldPath, actual, expFloat, errFloat)
}

func (c *runnerContext) execCloseTo(rawVal any) error {
	pairs, err := extractFieldPairs("close_to", rawVal)
	if err != nil {
		return err
	}
	var fieldVal, valueVal, errorVal any
	hasField := false
	hasValue := false
	hasError := false
	for _, p := range pairs {
		switch p.Key {
		case "field":
			fieldVal = p.Value
			hasField = true
		case "value":
			valueVal = p.Value
			hasValue = true
		case "error":
			errorVal = p.Value
			hasError = true
		}
	}
	if hasField && hasValue && hasError {
		if _, isMap := ToNative(valueVal).(map[string]any); !isMap {
			fieldPath := c.expandStashPath(fmt.Sprintf("%v", fieldVal))
			return c.evalCloseToField(fieldPath, valueVal, errorVal)
		}
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		subPairs, subErr := extractFieldPairs("close_to", p.Value)
		if subErr != nil {
			return fmt.Errorf("close_to %q: %w", fieldPath, subErr)
		}
		var subVal, subTolerance any
		hasSubVal := false
		hasSubTol := false
		for _, sp := range subPairs {
			switch sp.Key {
			case "value":
				subVal = sp.Value
				hasSubVal = true
			case "error":
				subTolerance = sp.Value
				hasSubTol = true
			}
		}
		if !hasSubVal || !hasSubTol {
			return fmt.Errorf("close_to %q requires both value and error fields", fieldPath)
		}
		if err := c.evalCloseToField(fieldPath, subVal, subTolerance); err != nil {
			return err
		}
	}
	return nil
}

func (c *runnerContext) checkPathIsEmpty(fieldPath string) error {
	if strings.Contains(fieldPath, "_arbitrary_key_") {
		for _, cand := range c.lookupAllResponsePaths(fieldPath) {
			if !isEmptyValue(cand) {
				return fmt.Errorf("is_empty %q failed: got non-empty value %v (response: %s)", fieldPath, cand, c.lastBodyRaw)
			}
		}
		return nil
	}
	val, found := c.lookupResponsePath(fieldPath)
	if found && !isEmptyValue(val) {
		return fmt.Errorf("is_empty %q failed: got non-empty value %v (response: %s)", fieldPath, val, c.lastBodyRaw)
	}
	return nil
}

func (c *runnerContext) execIsEmpty(rawVal any) error {
	switch rawVal.(type) {
	case *OrderedMap, OrderedMap, map[string]any:
		pairs, err := extractFieldPairs("is_empty", rawVal)
		if err != nil {
			return err
		}
		for _, p := range pairs {
			fieldPath := c.expandStashPath(p.Key)
			if err := c.checkPathIsEmpty(fieldPath); err != nil {
				return err
			}
		}
		return nil
	}
	fieldPath := ""
	if rawVal != nil {
		fieldPath = c.expandStashPath(fmt.Sprintf("%v", rawVal))
	}
	if fieldPath == "" {
		if isEmptyValue(c.lastResponse) {
			return nil
		}
		return fmt.Errorf("is_empty '': response is not empty: %s", c.lastBodyRaw)
	}
	return c.checkPathIsEmpty(fieldPath)
}

func isEmptyValue(v any) bool {
	if v == nil {
		return true
	}
	switch val := v.(type) {
	case string:
		return val == ""
	case []any:
		return len(val) == 0
	case map[string]any:
		return len(val) == 0
	case *OrderedMap:
		return val == nil || len(val.Fields) == 0
	case OrderedMap:
		return len(val.Fields) == 0
	default:
		return false
	}
}

// isTruthy matches Elasticsearch's IsTrueYamlTestSection.java:
// returns false ONLY for nil, bool(false), numeric 0, and empty string "".
// Non-nil maps (even {}), non-nil slices (even []), and non-empty strings (including "false" and "0") return true.
func isTruthy(v any) bool {
	if v == nil {
		return false
	}
	switch val := v.(type) {
	case bool:
		return val
	case int:
		return val != 0
	case int8:
		return val != 0
	case int16:
		return val != 0
	case int32:
		return val != 0
	case int64:
		return val != 0
	case uint:
		return val != 0
	case uint8:
		return val != 0
	case uint16:
		return val != 0
	case uint32:
		return val != 0
	case uint64:
		return val != 0
	case float32:
		return val != 0 && !math.IsNaN(float64(val))
	case float64:
		return val != 0 && !math.IsNaN(val)
	case json.Number:
		if iv, err := val.Int64(); err == nil {
			return iv != 0
		}
		if uv, err := strconv.ParseUint(val.String(), 10, 64); err == nil {
			return uv != 0
		}
		if fv, err := val.Float64(); err == nil {
			return fv != 0 && !math.IsNaN(fv)
		}
		return val.String() != ""
	case string:
		return val != ""
	case []any:
		return true
	case map[string]any:
		return true
	case *OrderedMap:
		return val != nil
	case OrderedMap:
		return true
	default:
		return true
	}
}

func checkSingleLength(fieldPath string, val any, expLen int) error {
	var actLen int
	switch tv := val.(type) {
	case string:
		actLen = utf8.RuneCountInString(tv)
	case []any:
		actLen = len(tv)
	case map[string]any:
		actLen = len(tv)
	default:
		return fmt.Errorf("length %q: unsupported value type %T (%v)", fieldPath, val, val)
	}
	if actLen != expLen {
		return fmt.Errorf("length %q failed: got %d, expected %d (value: %v)", fieldPath, actLen, expLen, val)
	}
	return nil
}

func (c *runnerContext) execLength(rawVal any) error {
	pairs, err := extractFieldPairs("length", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expLen, ok := toInt(c.expandStash(p.Value))
		if !ok {
			return fmt.Errorf("length %q: expected integer length, got %v", fieldPath, p.Value)
		}

		if strings.Contains(fieldPath, "_arbitrary_key_") {
			cands := c.lookupAllResponsePaths(fieldPath)
			if len(cands) == 0 {
				return fmt.Errorf("length: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
			}
			var lastErr error
			matchedAny := false
			for _, cand := range cands {
				if lErr := checkSingleLength(fieldPath, cand, expLen); lErr == nil {
					matchedAny = true
					break
				} else {
					lastErr = lErr
				}
			}
			if !matchedAny {
				return lastErr
			}
			continue
		}

		val, found := c.lookupResponsePath(fieldPath)
		if !found {
			if sv, sOk := c.lookupStashPathValue(p.Key); sOk {
				val = sv
				found = true
			}
		}
		if !found {
			return fmt.Errorf("length: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		if err := checkSingleLength(fieldPath, val, expLen); err != nil {
			return err
		}
	}
	return nil
}

var reSemverLike = regexp.MustCompile(`^v?\d+(\.\d+)+([+-].*)?$`)

func parseCompareTimestamp(s string) (time.Time, bool) {
	trimmed := strings.TrimSpace(s)
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05.000-07:00",
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05Z0700",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func compareStringValues(a, b string) int {
	if ta, aOk := parseCompareTimestamp(a); aOk {
		if tb, bOk := parseCompareTimestamp(b); bOk {
			return ta.Compare(tb)
		}
	}
	ta := strings.TrimPrefix(strings.TrimSpace(a), "v")
	tb := strings.TrimPrefix(strings.TrimSpace(b), "v")
	if reSemverLike.MatchString(ta) && reSemverLike.MatchString(tb) {
		cmp := compareSemver(ta, tb)
		if cmp != 0 {
			return cmp
		}
	}
	return strings.Compare(a, b)
}

func compareAsNumbers(a, b any) (int, bool) {
	aInt, aIntOk := toExactInt(a, true)
	bInt, bIntOk := toExactInt(b, true)
	if aIntOk && bIntOk {
		return compareExactInt(aInt, bInt), true
	}
	if aIntOk {
		bf, bFloatOk := toFloat64(b)
		if !bFloatOk || math.IsNaN(bf) {
			return 0, false
		}
		if math.IsInf(bf, 1) {
			return -1, true
		}
		if math.IsInf(bf, -1) {
			return 1, true
		}
		rb := new(big.Rat).SetFloat64(bf)
		if rb == nil {
			return 0, false
		}
		return exactIntToRat(aInt).Cmp(rb), true
	}
	if bIntOk {
		af, aFloatOk := toFloat64(a)
		if !aFloatOk || math.IsNaN(af) {
			return 0, false
		}
		if math.IsInf(af, 1) {
			return 1, true
		}
		if math.IsInf(af, -1) {
			return -1, true
		}
		ra := new(big.Rat).SetFloat64(af)
		if ra == nil {
			return 0, false
		}
		return ra.Cmp(exactIntToRat(bInt)), true
	}
	af, aOk := toFloat64(a)
	bf, bOk := toFloat64(b)
	if !aOk || !bOk || math.IsNaN(af) || math.IsNaN(bf) {
		return 0, false
	}
	switch {
	case af < bf:
		return -1, true
	case af > bf:
		return 1, true
	default:
		return 0, true
	}
}

func checkSingleCompare(op, fieldPath string, val, expectedVal, rawExpected any) error {
	var pass bool
	if cmp, ok := compareAsNumbers(val, expectedVal); ok {
		switch op {
		case "gt":
			pass = cmp > 0
		case "gte":
			pass = cmp >= 0
		case "lt":
			pass = cmp < 0
		case "lte":
			pass = cmp <= 0
		}
		if !pass {
			return fmt.Errorf("%s %q failed: actual %v is not %s %v", op, fieldPath, val, op, expectedVal)
		}
		return nil
	}

	actStr, aStrOk := val.(string)
	expStr, eStrOk := expectedVal.(string)
	if !aStrOk || !eStrOk {
		if _, tNumOk := toFloat64(expectedVal); !tNumOk {
			return fmt.Errorf("%s %q: threshold %v is not comparable with %v", op, fieldPath, rawExpected, val)
		}
		return fmt.Errorf("%s %q: actual value %v (%T) is not a number", op, fieldPath, val, val)
	}

	cmp := compareStringValues(actStr, expStr)
	switch op {
	case "gt":
		pass = cmp > 0
	case "gte":
		pass = cmp >= 0
	case "lt":
		pass = cmp < 0
	case "lte":
		pass = cmp <= 0
	}
	if !pass {
		return fmt.Errorf("%s %q failed: actual %q is not %s %q", op, fieldPath, actStr, op, expStr)
	}
	return nil
}

func (c *runnerContext) execCompare(op string, rawVal any) error {
	pairs, err := extractFieldPairs(op, rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expectedVal := c.expandStash(p.Value)
		if strings.Contains(fieldPath, "_arbitrary_key_") {
			cands := c.lookupAllResponsePaths(fieldPath)
			if len(cands) == 0 {
				return fmt.Errorf("%s: path %q not found in response: %s", op, fieldPath, c.lastBodyRaw)
			}
			var lastErr error
			matchedAny := false
			for _, cand := range cands {
				if cErr := checkSingleCompare(op, fieldPath, cand, expectedVal, p.Value); cErr == nil {
					matchedAny = true
					break
				} else {
					lastErr = cErr
				}
			}
			if !matchedAny {
				return lastErr
			}
			continue
		}

		val, found := c.lookupResponsePath(fieldPath)
		if !found {
			return fmt.Errorf("%s: path %q not found in response: %s", op, fieldPath, c.lastBodyRaw)
		}
		if err := checkSingleCompare(op, fieldPath, val, expectedVal, p.Value); err != nil {
			return err
		}
	}
	return nil
}

func parseComplianceTimestampR69(v any) (time.Time, bool) {
	if v == nil {
		return time.Time{}, false
	}
	if num, ok := toFloat64(v); ok && !math.IsNaN(num) && !math.IsInf(num, 0) {
		sec := int64(num / 1000.0)
		nsec := int64(math.Round((num - float64(sec)*1000.0) * float64(time.Millisecond)))
		return time.Unix(sec, nsec).UTC(), true
	}
	raw, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05.999999999Z0700",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func checkSingleIsAfterR69(fieldPath string, actualVal, expectedVal, rawExpected any) error {
	actualTime, okAct := parseComplianceTimestampR69(actualVal)
	if !okAct {
		return fmt.Errorf("is_after %q: actual value %v (%T) is not a recognized timestamp", fieldPath, actualVal, actualVal)
	}
	expectedTime, okExp := parseComplianceTimestampR69(expectedVal)
	if !okExp {
		return fmt.Errorf("is_after %q: threshold %v (%T) is not a recognized timestamp", fieldPath, rawExpected, expectedVal)
	}
	if !actualTime.After(expectedTime) {
		return fmt.Errorf("is_after %q failed: actual %s is not after %s", fieldPath, actualTime.Format(time.RFC3339Nano), expectedTime.Format(time.RFC3339Nano))
	}
	return nil
}

func (c *runnerContext) execIsAfter(rawVal any) error {
	pairs, err := extractFieldPairs("is_after", rawVal)
	if err != nil {
		return err
	}
	for _, p := range pairs {
		fieldPath := c.expandStashPath(p.Key)
		expectedVal := c.expandStash(p.Value)
		if strings.Contains(fieldPath, "_arbitrary_key_") {
			cands := c.lookupAllResponsePaths(fieldPath)
			if len(cands) == 0 {
				return fmt.Errorf("is_after: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
			}
			var lastErr error
			matchedAny := false
			for _, cand := range cands {
				if cErr := checkSingleIsAfterR69(fieldPath, cand, expectedVal, p.Value); cErr == nil {
					matchedAny = true
					break
				} else {
					lastErr = cErr
				}
			}
			if !matchedAny {
				return lastErr
			}
			continue
		}
		val, found := c.lookupResponsePath(fieldPath)
		if !found {
			return fmt.Errorf("is_after: path %q not found in response: %s", fieldPath, c.lastBodyRaw)
		}
		if err := checkSingleIsAfterR69(fieldPath, val, expectedVal, p.Value); err != nil {
			return err
		}
	}
	return nil
}

func toInt(v any) (int, bool) {
	switch val := v.(type) {
	case int:
		return val, true
	case int64:
		if val < int64(math.MinInt) || val > int64(math.MaxInt) {
			return 0, false
		}
		return int(val), true
	case uint:
		if val > uint(math.MaxInt) {
			return 0, false
		}
		return int(val), true
	case uint64:
		if val > uint64(math.MaxInt) {
			return 0, false
		}
		return int(val), true
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) || val < float64(math.MinInt) || val > float64(math.MaxInt) {
			return 0, false
		}
		return int(val), true
	case json.Number:
		if iv, err := val.Int64(); err == nil {
			if iv < int64(math.MinInt) || iv > int64(math.MaxInt) {
				return 0, false
			}
			return int(iv), true
		}
		if uv, err := strconv.ParseUint(val.String(), 10, 64); err == nil {
			if uv > uint64(math.MaxInt) {
				return 0, false
			}
			return int(uv), true
		}
		if fv, err := val.Float64(); err == nil {
			if math.IsNaN(fv) || math.IsInf(fv, 0) || fv < float64(math.MinInt) || fv > float64(math.MaxInt) {
				return 0, false
			}
			return int(fv), true
		}
		return 0, false
	case string:
		trimmed := strings.TrimSpace(val)
		if strings.ContainsRune(trimmed, '_') || isBareInfOrNaN(trimmed) {
			return 0, false
		}
		if iv, err := strconv.Atoi(trimmed); err == nil {
			return iv, true
		}
		if fv, err := strconv.ParseFloat(trimmed, 64); err == nil {
			if math.IsNaN(fv) || math.IsInf(fv, 0) || fv < float64(math.MinInt) || fv > float64(math.MaxInt) {
				return 0, false
			}
			return int(fv), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func toFloat64(v any) (float64, bool) {
	switch val := v.(type) {
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case uint:
		return float64(val), true
	case uint64:
		return float64(val), true
	case float32:
		return float64(val), true
	case float64:
		return val, !math.IsNaN(val)
	case json.Number:
		f, err := val.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		trimmed := strings.TrimSpace(val)
		if trimmed == "" || strings.ContainsRune(trimmed, '_') || isBareInfOrNaN(trimmed) {
			return 0, false
		}
		f, err := strconv.ParseFloat(trimmed, 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	default:
		return 0, false
	}
}

func extractFieldPairs(op string, raw any) ([]YAMLField, error) {
	switch val := raw.(type) {
	case *OrderedMap:
		if val == nil {
			return nil, fmt.Errorf("%s requires a non-empty mapping", op)
		}
		return val.Fields, nil
	case OrderedMap:
		return val.Fields, nil
	case map[string]any:
		var fields []YAMLField
		for k, v := range val {
			fields = append(fields, YAMLField{Key: k, Value: v})
		}
		return fields, nil
	default:
		return nil, fmt.Errorf("%s requires a mapping, got %T", op, raw)
	}
}

func (c *runnerContext) resolveResponseRootAndSegments(rawPath string) (any, []string, bool) {
	if rawPath == "" || rawPath == "$body" {
		switch c.lastBodyKind {
		case bodyKindNone:
			return nil, nil, false
		case bodyKindEmptyText:
			return "", nil, true
		case bodyKindJSONNull:
			return nil, nil, true
		case bodyKindParsed, bodyKindUnset:
			return c.lastResponse, nil, c.lastResponse != nil
		}
	}
	rawPath = strings.TrimPrefix(rawPath, "$body.")
	if rawPath == "$headers" {
		return c.lastHeaders, nil, c.lastHeaders != nil
	}
	if strings.HasPrefix(rawPath, "$headers.") {
		hdrKey := strings.ToLower(strings.TrimPrefix(rawPath, "$headers."))
		val, ok := c.lastHeaders[hdrKey]
		return val, nil, ok
	}
	if strings.HasPrefix(rawPath, "headers.") {
		hasBodyHeaders := false
		if bodyMap, ok := c.lastResponse.(map[string]any); ok {
			_, hasBodyHeaders = bodyMap["headers"]
		}
		if !hasBodyHeaders {
			hdrKey := strings.ToLower(strings.TrimPrefix(rawPath, "headers."))
			val, ok := c.lastHeaders[hdrKey]
			return val, nil, ok
		}
	}
	segments := splitEscapedPath(rawPath)
	cur := c.lastResponse
	if len(segments) > 1 && segments[0] == "" {
		hasEmptyLiteralKey := false
		if bodyMap, ok := c.lastResponse.(map[string]any); ok {
			_, hasEmptyLiteralKey = bodyMap[""]
		}
		if !hasEmptyLiteralKey {
			segments = segments[1:]
		}
	}
	if len(segments) > 0 && strings.HasPrefix(segments[0], "$") {
		hasLiteralKey := false
		if bodyMap, ok := c.lastResponse.(map[string]any); ok {
			_, hasLiteralKey = bodyMap[segments[0]]
		}
		if !hasLiteralKey {
			if sv, ok := c.lookupStashVar(normalizeStashKey(segments[0])); ok {
				cur = sv
				segments = segments[1:]
			}
		}
	}
	return cur, segments, true
}

func compactNonEmptyPathSegments(segments []string) ([]string, bool) {
	hasEmpty := false
	for _, seg := range segments {
		if seg == "" {
			hasEmpty = true
			break
		}
	}
	if !hasEmpty {
		return segments, false
	}
	compacted := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg != "" {
			compacted = append(compacted, seg)
		}
	}
	return compacted, true
}

func (c *runnerContext) lookupResponsePath(rawPath string) (any, bool) {
	root, segments, ok := c.resolveResponseRootAndSegments(rawPath)
	if !ok {
		return nil, false
	}
	if len(segments) == 0 {
		return root, true
	}
	if val, found := lookupSegments(root, segments); found {
		return val, true
	}
	if compacted, changed := compactNonEmptyPathSegments(segments); changed && len(compacted) > 0 {
		return lookupSegments(root, compacted)
	}
	return nil, false
}

func (c *runnerContext) lookupAllResponsePaths(rawPath string) []any {
	root, segments, ok := c.resolveResponseRootAndSegments(rawPath)
	if !ok {
		return nil
	}
	if len(segments) == 0 {
		if root == nil {
			return nil
		}
		return []any{root}
	}
	if vals := lookupAllSegments(root, segments); len(vals) > 0 {
		return vals
	}
	if compacted, changed := compactNonEmptyPathSegments(segments); changed && len(compacted) > 0 {
		return lookupAllSegments(root, compacted)
	}
	return nil
}

func lookupSegments(cur any, segments []string) (any, bool) {
	if len(segments) == 0 {
		return cur, true
	}
	if cur == nil {
		return nil, false
	}
	seg := segments[0]
	rest := segments[1:]
	switch node := cur.(type) {
	case map[string]any:
		if seg == "_arbitrary_key_" {
			if len(node) == 0 {
				return nil, false
			}
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			if len(keys) == 0 {
				return nil, false
			}
			if len(rest) == 0 {
				return node[keys[0]], true
			}
			for _, k := range keys {
				if val, ok := lookupSegments(node[k], rest); ok {
					return val, true
				}
			}
			return nil, false
		}
		next, exists := node[seg]
		if !exists {
			if strings.Contains(seg, ".") {
				subCur, subFound := lookupDottedFallback(node, seg)
				if subFound {
					return lookupSegments(subCur, rest)
				}
			}
			return nil, false
		}
		return lookupSegments(next, rest)
	case []any:
		idx, err := strconv.Atoi(seg)
		if err == nil && idx < 0 {
			idx = len(node) + idx
		}
		if err != nil || idx < 0 || idx >= len(node) {
			return nil, false
		}
		return lookupSegments(node[idx], rest)
	default:
		return nil, false
	}
}

func lookupAllSegments(cur any, segments []string) []any {
	if len(segments) == 0 {
		return []any{cur}
	}
	if cur == nil {
		return nil
	}
	seg := segments[0]
	rest := segments[1:]
	switch node := cur.(type) {
	case map[string]any:
		if seg == "_arbitrary_key_" {
			if len(node) == 0 {
				return nil
			}
			keys := make([]string, 0, len(node))
			for k := range node {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var out []any
			for _, k := range keys {
				out = append(out, lookupAllSegments(node[k], rest)...)
			}
			return out
		}
		next, exists := node[seg]
		if !exists {
			if strings.Contains(seg, ".") {
				if subCur, subFound := lookupDottedFallback(node, seg); subFound {
					return lookupAllSegments(subCur, rest)
				}
			}
			return nil
		}
		return lookupAllSegments(next, rest)
	case []any:
		idx, err := strconv.Atoi(seg)
		if err == nil && idx < 0 {
			idx = len(node) + idx
		}
		if err != nil || idx < 0 || idx >= len(node) {
			return nil
		}
		return lookupAllSegments(node[idx], rest)
	default:
		return nil
	}
}

func lookupDottedFallback(node map[string]any, seg string) (any, bool) {
	subCur := any(node)
	for _, subSeg := range strings.Split(seg, ".") {
		switch sn := subCur.(type) {
		case map[string]any:
			sv, ok := sn[subSeg]
			if !ok {
				return nil, false
			}
			subCur = sv
		case []any:
			idx, err := strconv.Atoi(subSeg)
			if err == nil && idx < 0 {
				idx = len(sn) + idx
			}
			if err != nil || idx < 0 || idx >= len(sn) {
				return nil, false
			}
			subCur = sn[idx]
		default:
			return nil, false
		}
	}
	return subCur, true
}

func splitEscapedPath(rawPath string) []string {
	var segments []string
	var sb strings.Builder
	braceDepth := 0
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] == '\\' {
			j := i
			for j < len(rawPath) && rawPath[j] == '\\' {
				j++
			}
			if j < len(rawPath) && rawPath[j] == '.' {
				sb.WriteByte('.')
				i = j
				continue
			}
			sb.WriteString(rawPath[i:j])
			i = j - 1
			continue
		}
		if rawPath[i] == '$' && i+1 < len(rawPath) && rawPath[i+1] == '{' {
			braceDepth++
			sb.WriteByte('$')
			sb.WriteByte('{')
			i++
			continue
		}
		if rawPath[i] == '}' && braceDepth > 0 {
			braceDepth--
			sb.WriteByte('}')
			continue
		}
		if rawPath[i] == '.' && braceDepth == 0 {
			segments = append(segments, sb.String())
			sb.Reset()
			continue
		}
		sb.WriteByte(rawPath[i])
	}
	segments = append(segments, sb.String())
	return segments
}
