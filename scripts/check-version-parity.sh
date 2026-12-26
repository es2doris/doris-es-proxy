#!/usr/bin/env bash
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

set -euo pipefail

EXPECTED_TAG="${1:-}"
MAIN_VER=$(sed -n 's/^var version = "\(.*\)"/\1/p' cmd/doris-es-proxy/main.go | head -n1)
if [ -z "$EXPECTED_TAG" ]; then
  EXPECTED_TAG="$MAIN_VER"
fi
TAG_VER="${EXPECTED_TAG#v}"

DOCKER_VERS=$(sed -n 's/^ARG VERSION=\(.*\)/\1/p' Dockerfile | sort -u)
DOCKER_VER_COUNT=$(printf '%s\n' "${DOCKER_VERS}" | grep -c . || true)
[ "${DOCKER_VER_COUNT}" -eq 1 ] || { echo "Expected single ARG VERSION in Dockerfile, got: ${DOCKER_VERS}"; exit 1; }
DOCKER_VER=$(printf '%s\n' "${DOCKER_VERS}" | head -n1)

CHART_VER=$(sed -n 's/^version:[[:space:]]*//p' deploy/helm/doris-es-proxy/Chart.yaml | head -n1 | tr -d '"'\''')
CHART_APP_VER=$(sed -n 's/^appVersion:[[:space:]]*//p' deploy/helm/doris-es-proxy/Chart.yaml | head -n1 | tr -d '"'\''')
VALUES_TAG=$(sed -n '/^image:/,/^[^[:space:]]/{s/^[[:space:]]*tag:[[:space:]]*//p;}' deploy/helm/doris-es-proxy/values.yaml | head -n1 | tr -d '"'\''')
K8S_TAG=$(sed -n 's/^[[:space:]]*image:[[:space:]]*.*:\([^[:space:]]*\)/\1/p' deploy/kubernetes/doris-es-proxy.yaml | head -n1 | tr -d '"'\''')

echo "expected=${EXPECTED_TAG} main=${MAIN_VER} Dockerfile=${DOCKER_VER} Chart.version=${CHART_VER} Chart.appVersion=${CHART_APP_VER} values.tag=${VALUES_TAG} k8s=${K8S_TAG}"

[ "${MAIN_VER}" = "${EXPECTED_TAG}" ] || { echo "main.go version mismatch: ${MAIN_VER} != ${EXPECTED_TAG}"; exit 1; }
[ "${DOCKER_VER}" = "${EXPECTED_TAG}" ] || { echo "Dockerfile ARG VERSION mismatch: ${DOCKER_VER} != ${EXPECTED_TAG}"; exit 1; }
[ "${CHART_VER}" = "${TAG_VER}" ] || { echo "Chart.yaml version mismatch: ${CHART_VER} != ${TAG_VER}"; exit 1; }
[ "${CHART_APP_VER}" = "${EXPECTED_TAG}" ] || { echo "Chart.yaml appVersion mismatch: ${CHART_APP_VER} != ${EXPECTED_TAG}"; exit 1; }
[ "${K8S_TAG}" = "${EXPECTED_TAG}" ] || { echo "doris-es-proxy.yaml image tag mismatch: ${K8S_TAG} != ${EXPECTED_TAG}"; exit 1; }
if [ -n "${VALUES_TAG}" ] && [ "${VALUES_TAG}" != "${EXPECTED_TAG}" ]; then
  echo "values.yaml image.tag mismatch: ${VALUES_TAG} != ${EXPECTED_TAG}"
  exit 1
fi
if [ -f docs/dsip-doris-es-proxy.md ]; then
  if ! grep -qF "${EXPECTED_TAG}" docs/dsip-doris-es-proxy.md && ! grep -qF "${TAG_VER}" docs/dsip-doris-es-proxy.md; then
    echo "docs/dsip-doris-es-proxy.md missing version ${EXPECTED_TAG}"
    exit 1
  fi
fi
if [ -f cmd/doris-es-proxy/main_test.go ]; then
  if ! grep -qF "${EXPECTED_TAG}" cmd/doris-es-proxy/main_test.go; then
    echo "cmd/doris-es-proxy/main_test.go missing version ${EXPECTED_TAG}"
    exit 1
  fi
fi
if [ -f CHANGELOG.md ]; then
  if ! grep -qF "## [${TAG_VER}]" CHANGELOG.md; then
    echo "CHANGELOG.md missing section ## [${TAG_VER}]"
    exit 1
  fi
fi
