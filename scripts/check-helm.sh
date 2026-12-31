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

CHART_DIR="${1:-deploy/helm/doris-es-proxy}"

helm lint --strict "${CHART_DIR}"
helm template test "${CHART_DIR}" >/dev/null

CLOUD_OUT="$(helm template test-cloud "${CHART_DIR}" --set doris.cloudMode=true --set doris.vectorANN=auto --set doris.tableKeyModel=duplicate --set bm25.mode=exact-corpus-scan --set auth.basicAuthUser=elastic --set auth.basicAuthPass=changeme --set networkPolicy.enabled=true --set serviceAccount.create=true --set autoscaling.enabled=false --set podDisruptionBudget.maxUnavailable=1)"
printf '%s\n' "${CLOUD_OUT}" | grep -q -- '--doris-cloud=true'
printf '%s\n' "${CLOUD_OUT}" | grep -q -- 'BASIC_AUTH_USER'
printf '%s\n' "${CLOUD_OUT}" | grep -q -- 'kind: NetworkPolicy'
printf '%s\n' "${CLOUD_OUT}" | grep -q -- 'kind: ServiceAccount'
printf '%s\n' "${CLOUD_OUT}" | grep -q -- 'maxUnavailable: 1'
if printf '%s\n' "${CLOUD_OUT}" | grep -q -- 'kind: HorizontalPodAutoscaler'; then
  echo "Unexpected HorizontalPodAutoscaler when autoscaling.enabled=false"
  exit 1
fi

APIKEY_OUT="$(helm template test-apikey "${CHART_DIR}" --set auth.apiKey=test-key-ci --set serviceMonitor.enabled=true)"
printf '%s\n' "${APIKEY_OUT}" | grep -q -- 'kind: ServiceMonitor'
printf '%s\n' "${APIKEY_OUT}" | grep -q -- 'API_KEY'

BASIC_SECRET_OUT="$(helm template test-basic-secret "${CHART_DIR}" --set auth.existingSecret=basic-auth --set auth.existingSecretAuthType=basic)"
printf '%s\n' "${BASIC_SECRET_OUT}" | grep -q -- 'BASIC_AUTH_USER'
if printf '%s\n' "${BASIC_SECRET_OUT}" | grep -q -- 'name: API_KEY'; then
  echo "Unexpected API_KEY env when auth.existingSecretAuthType=basic"
  exit 1
fi

APIKEY_SECRET_OUT="$(helm template test-apikey-secret "${CHART_DIR}" --set auth.existingSecret=apikey-auth --set auth.existingSecretAuthType=apikey --set serviceMonitor.enabled=true --set auth.existingSecretBasicAuthUserKey=u)"
printf '%s\n' "${APIKEY_SECRET_OUT}" | grep -q -- 'name: API_KEY'
if printf '%s\n' "${APIKEY_SECRET_OUT}" | grep -q -- 'name: BASIC_AUTH_USER'; then
  echo "Unexpected BASIC_AUTH_USER env when auth.existingSecretAuthType=apikey"
  exit 1
fi
if printf '%s\n' "${APIKEY_SECRET_OUT}" | grep -q -- 'basicAuth:'; then
  echo "Unexpected ServiceMonitor basicAuth when auth.existingSecretAuthType=apikey"
  exit 1
fi

BOTH_SECRET_OUT="$(helm template test-both-secret "${CHART_DIR}" --set auth.existingSecret=both-auth --set auth.existingSecretAuthType=both --set serviceMonitor.enabled=true)"
printf '%s\n' "${BOTH_SECRET_OUT}" | grep -q -- 'name: BASIC_AUTH_USER'
printf '%s\n' "${BOTH_SECRET_OUT}" | grep -q -- 'name: API_KEY'

if helm template test-doris-conflict "${CHART_DIR}" --set doris.existingSecret=custom-doris --set doris.password=conflict >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject doris.existingSecret combined with inline doris.password"
  exit 1
fi

OS_OUT="$(helm template test-opensearch "${CHART_DIR}" --set doris.esDistribution=opensearch --set doris.beScheme=https --set doris.autoPartitionInterval=day --set tls.enabled=true --set tls.existingSecret=proxy-tls --set serviceMonitor.enabled=true --set auth.existingSecret=custom-auth --set auth.existingSecretAuthType=basic --set doris.existingSecret=custom-doris --set doris.storeRowColumn=false)"
printf '%s\n' "${OS_OUT}" | grep -q -- 'kind: ServiceMonitor'
printf '%s\n' "${OS_OUT}" | grep -q -- 'scheme: https'
printf '%s\n' "${OS_OUT}" | grep -q -- '--es-distribution=opensearch'
printf '%s\n' "${OS_OUT}" | grep -q -- '--doris-store-row-column=false'
printf '%s\n' "${OS_OUT}" | grep -q -- '--insecure'

NP_EXTRA_OUT="$(helm template test-np "${CHART_DIR}" --set networkPolicy.enabled=true --set 'networkPolicy.extraIngress[0].ports[0].port=9090' --set 'networkPolicy.extraEgress[0].ports[0].port=4317')"
printf '%s\n' "${NP_EXTRA_OUT}" | grep -q -- 'port: 9090'
printf '%s\n' "${NP_EXTRA_OUT}" | grep -q -- 'port: 4317'

if helm template test-conflict "${CHART_DIR}" --set auth.existingSecret=custom-auth --set auth.apiKey=conflict >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject auth.existingSecret combined with inline auth.apiKey"
  exit 1
fi

INLINE_KEY_OVERRIDE_OUT="$(helm template test-inline-key-override "${CHART_DIR}" --set auth.apiKey=test-key-ci --set auth.existingSecretApiKeyKey=custom-api-key --set serviceMonitor.enabled=true)"
printf '%s\n' "${INLINE_KEY_OVERRIDE_OUT}" | grep -q -- 'key: "API_KEY"'
if printf '%s\n' "${INLINE_KEY_OVERRIDE_OUT}" | grep -q -- 'key: "custom-api-key"'; then
  echo "ERROR: inline auth must ignore auth.existingSecretApiKeyKey when auth.existingSecret is empty"
  exit 1
fi

if helm template test-bad-dur "${CHART_DIR}" --set doris.readTimeout=notaduration >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject invalid duration doris.readTimeout"
  exit 1
fi

if helm template test-zero-shutdown "${CHART_DIR}" --set shutdownTimeout=0s >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject non-positive shutdownTimeout=0s"
  exit 1
fi

if helm template test-ambig-sm "${CHART_DIR}" --set serviceMonitor.enabled=true --set auth.existingSecret=my-sec >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject ambiguous serviceMonitor auth.existingSecret without type/keys"
  exit 1
fi

MEM_HPA_OUT="$(helm template test-mem-hpa "${CHART_DIR}" --set autoscaling.enabled=true --set autoscaling.targetCPUUtilizationPercentage=null --set autoscaling.targetMemoryUtilizationPercentage=75)"
printf '%s\n' "${MEM_HPA_OUT}" | grep -q -- 'name: memory'
if printf '%s\n' "${MEM_HPA_OUT}" | grep -q -- 'name: cpu'; then
  echo "ERROR: expected memory-only HPA to omit cpu metric"
  exit 1
fi

NP_MULTI_EP_OUT="$(helm template test-np-multi-ep "${CHART_DIR}" --set networkPolicy.enabled=true --set 'doris.httpEndpoint=https://fe1:8443\,https://fe2')"
printf '%s\n' "${NP_MULTI_EP_OUT}" | grep -q -- 'port: 8443'
printf '%s\n' "${NP_MULTI_EP_OUT}" | grep -q -- 'port: 443'

if helm template test-bad-hpa "${CHART_DIR}" --set autoscaling.enabled=true --set autoscaling.minReplicas=4 --set autoscaling.maxReplicas=2 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject autoscaling.maxReplicas < minReplicas"
  exit 1
fi

for bad_shadow in "https://legacy-es:99999" "http://2001:db8::1" "http://legacy-es:0100" "ftp://legacy-es:9200"; do
  if helm template test-bad-shadow "${CHART_DIR}" --set networkPolicy.enabled=true --set-string "shadow.esURL=${bad_shadow}" >/dev/null 2>&1; then
    echo "ERROR: expected helm template to reject invalid shadow.esURL=${bad_shadow}"
    exit 1
  fi
done

SHADOW_IPV6_OUT="$(helm template test-shadow-ipv6 "${CHART_DIR}" --set networkPolicy.enabled=true --set-string 'shadow.esURL=https://[2001:db8::1]')"
printf '%s\n' "${SHADOW_IPV6_OUT}" | grep -q -- 'port: 443'

if helm template test-empty-fehost "${CHART_DIR}" --set-string doris.feHost="" >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject empty doris.feHost when httpEndpoint/dsn unset"
  exit 1
fi

LONG_NAME="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
LONG_OUT="$(helm template test-long "${CHART_DIR}" --set-string "fullnameOverride=${LONG_NAME}" --set tls.enabled=true --set tls.certFile=/etc/doris-es-proxy/tls/tls.crt --set tls.keyFile=/etc/doris-es-proxy/tls/tls.key)"
TEST_CONN_NAME="$(printf '%s\n' "${LONG_OUT}" | awk '/-test-connection"/{print $2; exit}' | tr -d '"')"
TLS_SEC_NAME="$(printf '%s\n' "${LONG_OUT}" | awk '/secretName:.*-tls"/{print $2; exit}' | tr -d '"')"
if [ -z "${TEST_CONN_NAME}" ] || [ "${#TEST_CONN_NAME}" -gt 63 ]; then
  echo "ERROR: test-connection pod name invalid or >63 chars: ${TEST_CONN_NAME} (${#TEST_CONN_NAME})"
  exit 1
fi
if [ -z "${TLS_SEC_NAME}" ] || [ "${#TLS_SEC_NAME}" -gt 63 ]; then
  echo "ERROR: default tls secretName invalid or >63 chars: ${TLS_SEC_NAME} (${#TLS_SEC_NAME})"
  exit 1
fi

if helm template test-bad-tls "${CHART_DIR}" --set tls.enabled=true --set tls.certFile="" --set tls.keyFile=/etc/tls/key.pem >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject tls.enabled=true with empty tls.certFile"
  exit 1
fi

NP_IPV6_OUT="$(helm template test-np-ipv6 "${CHART_DIR}" --set networkPolicy.enabled=true --set 'doris.httpEndpoint=https://[2001:db8::1]\,http://fe-be:8040\,http://fe-sql:9030')"
printf '%s\n' "${NP_IPV6_OUT}" | grep -q -- 'port: 443'
if printf '%s\n' "${NP_IPV6_OUT}" | grep -q -- 'port: 0$'; then
  echo "ERROR: expected IPv6 httpEndpoint without explicit port not to emit port: 0"
  exit 1
fi
test "$(printf '%s\n' "${NP_IPV6_OUT}" | grep -c -- 'port: 8040$')" -eq 1
test "$(printf '%s\n' "${NP_IPV6_OUT}" | grep -c -- 'port: 9030$')" -eq 1

CSI_TLS_OUT="$(helm template test-csi-tls "${CHART_DIR}" --set tls.enabled=true --set tls.certFile=/etc/doris-es-proxy/tls-csi/tls.crt --set tls.keyFile=/etc/doris-es-proxy/tls-csi/tls.key)"
if printf '%s\n' "${CSI_TLS_OUT}" | grep -q -- 'name: tls-certs'; then
  echo "ERROR: expected custom /etc/doris-es-proxy/tls-csi path not to mount default tls-certs Secret"
  exit 1
fi

EMPTY_DUR_OUT="$(helm template test-empty-dur "${CHART_DIR}" --set catalogSync.interval="" --set doris.connMaxLifetime="")"
if printf '%s\n' "${EMPTY_DUR_OUT}" | grep -qE -- '--(catalog-sync-interval|doris-conn-max-lifetime)='; then
  echo "ERROR: expected empty catalogSync.interval / doris.connMaxLifetime flags to be omitted"
  exit 1
fi

if helm template test-bad-ep-range "${CHART_DIR}" --set networkPolicy.enabled=true --set doris.httpEndpoint=http://fe1:99999 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject out-of-range doris.httpEndpoint port 99999"
  exit 1
fi

if helm template test-bad-ep-empty "${CHART_DIR}" --set networkPolicy.enabled=true --set doris.httpEndpoint=http://fe1: >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject empty port in doris.httpEndpoint"
  exit 1
fi

if helm template test-bad-pdb "${CHART_DIR}" --set podDisruptionBudget.enabled=true --set podDisruptionBudget.minAvailable=null --set podDisruptionBudget.maxUnavailable=null >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject PDB with both minAvailable and maxUnavailable null"
  exit 1
fi

QUOTED_KEY_OUT="$(helm template test-quoted-key "${CHART_DIR}" --set auth.existingSecret=my-sec --set auth.existingSecretAuthType=apikey --set-string auth.existingSecretApiKeyKey=true)"
printf '%s\n' "${QUOTED_KEY_OUT}" | grep -q -- 'key: "true"'

if helm template test-half-basic "${CHART_DIR}" --set auth.basicAuthUser=elastic >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject auth.basicAuthUser without auth.basicAuthPass"
  exit 1
fi

if helm template test-empty-hpa "${CHART_DIR}" --set autoscaling.enabled=true --set autoscaling.targetCPUUtilizationPercentage=null --set autoscaling.targetMemoryUtilizationPercentage=null >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject HPA with both CPU and memory metrics null"
  exit 1
fi

for bad_ep in ',,,' 'http://:8030' 'http://2001:db8::1' 'ftp://fe1:8030'; do
  if helm template test-bad-ep "${CHART_DIR}" --set networkPolicy.enabled=true --set "doris.httpEndpoint=${bad_ep}" >/dev/null 2>&1; then
    echo "ERROR: expected helm template to reject invalid doris.httpEndpoint=${bad_ep}"
    exit 1
  fi
done

PDB_PCT_OUT="$(helm template test-pdb-pct "${CHART_DIR}" --set podDisruptionBudget.enabled=true --set podDisruptionBudget.minAvailable=50%)"
printf '%s\n' "${PDB_PCT_OUT}" | grep -q -- 'minAvailable: "50%"'

TLS_QUOTED_OUT="$(helm template test-tls-quoted "${CHART_DIR}" --set tls.enabled=true --set-string tls.existingSecret=true)"
printf '%s\n' "${TLS_QUOTED_OUT}" | grep -q -- 'secretName: "true"'

if helm template test-octal-port "${CHART_DIR}" --set networkPolicy.enabled=true --set doris.httpEndpoint=http://fe1:0100 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject leading-zero port http://fe1:0100"
  exit 1
fi

QUOTED_NAMES_OUT="$(helm template test-quoted-names "${CHART_DIR}" --set-string fullnameOverride=true --set-string nameOverride=1234)"
printf '%s\n' "${QUOTED_NAMES_OUT}" | grep -q -- 'name: "true"'
printf '%s\n' "${QUOTED_NAMES_OUT}" | grep -q -- 'app.kubernetes.io/name: "1234"'

IPV6_FE_OUT="$(helm template test-ipv6-fe "${CHART_DIR}" --set doris.feHost=2001:db8::1)"
printf '%s\n' "${IPV6_FE_OUT}" | grep -q -- 'http://\[2001:db8::1\]:8030'
printf '%s\n' "${IPV6_FE_OUT}" | grep -q -- 'tcp(\[2001:db8::1\]:9030)'

SHADOW_NP_OUT="$(helm template test-shadow-np "${CHART_DIR}" --set networkPolicy.enabled=true --set shadow.esURL=https://legacy-es:9243)"
printf '%s\n' "${SHADOW_NP_OUT}" | grep -q -- 'port: 9243'

TRIM_FE_OUT="$(helm template test-trim-fe "${CHART_DIR}" --set 'doris.feHost=  fe.internal  ')"
printf '%s\n' "${TRIM_FE_OUT}" | grep -q -- 'tcp(fe.internal:9030)'

if helm template test-bad-ep-nonp "${CHART_DIR}" --set networkPolicy.enabled=false --set doris.httpEndpoint=ftp://fe1:8030 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject invalid doris.httpEndpoint even when networkPolicy.enabled=false"
  exit 1
fi

if helm template test-bad-shadow-nonp "${CHART_DIR}" --set networkPolicy.enabled=false --set shadow.esURL=http://legacy:99999 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject invalid shadow.esURL even when networkPolicy.enabled=false"
  exit 1
fi

# Round 97 assertions: PDB deadlock guards and trimmed doris.dsn fallback.
if helm template test-pdb-single-replica "${CHART_DIR}" --set autoscaling.enabled=false --set replicaCount=1 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject single-replica PDB with default minAvailable=1"
  exit 1
fi

helm template test-pdb-single-disabled "${CHART_DIR}" --set autoscaling.enabled=false --set replicaCount=1 --set podDisruptionBudget.enabled=false >/dev/null

PDB_SINGLE_MAXU_OUT="$(helm template test-pdb-single-maxu "${CHART_DIR}" --set autoscaling.enabled=false --set replicaCount=1 --set podDisruptionBudget.maxUnavailable=1)"
printf '%s\n' "${PDB_SINGLE_MAXU_OUT}" | grep -q -- 'maxUnavailable: 1'

if helm template test-pdb-min-100pct "${CHART_DIR}" --set podDisruptionBudget.minAvailable=100% >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject podDisruptionBudget.minAvailable=\"100%\""
  exit 1
fi

if helm template test-pdb-maxu-zero "${CHART_DIR}" --set podDisruptionBudget.maxUnavailable=0 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject podDisruptionBudget.maxUnavailable=0"
  exit 1
fi

if helm template test-pdb-maxu-0pct "${CHART_DIR}" --set podDisruptionBudget.maxUnavailable=0% >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject podDisruptionBudget.maxUnavailable=\"0%\""
  exit 1
fi

TRIM_DSN_OUT="$(helm template test-trim-dsn "${CHART_DIR}" --set-string 'doris.dsn=   ')"
printf '%s\n' "${TRIM_DSN_OUT}" | grep -q -- 'tcp(doris-fe:9030)'

# Round 98 assertions: DSN port parsing/validation, bulkCoalesceBytes guard, trimmed TLS paths, and PDB ceiling math.
DSN_CUSTOM_PORT_OUT="$(helm template test-dsn-custom-port "${CHART_DIR}" --set networkPolicy.enabled=true --set-string 'doris.dsn=root:pw@tcp(fe.internal:19030)/es_compat')"
printf '%s\n' "${DSN_CUSTOM_PORT_OUT}" | grep -q -- 'port: 19030$'

DSN_IPV6_OUT="$(helm template test-dsn-ipv6 "${CHART_DIR}" --set networkPolicy.enabled=true --set-string 'doris.dsn=root:@tcp([2001:db8::1]:19030)/es_compat')"
printf '%s\n' "${DSN_IPV6_OUT}" | grep -q -- 'port: 19030$'

DSN_IMPLICIT_3306_OUT="$(helm template test-dsn-implicit-3306 "${CHART_DIR}" --set networkPolicy.enabled=true --set-string 'doris.dsn=root:@tcp(fe.internal)/es_compat')"
printf '%s\n' "${DSN_IMPLICIT_3306_OUT}" | grep -q -- 'port: 3306$'

DSN_UNIX_OUT="$(helm template test-dsn-unix "${CHART_DIR}" --set networkPolicy.enabled=true --set-string 'doris.dsn=root:@unix(/var/run/mysqld/mysqld.sock)/es_compat')"
if printf '%s\n' "${DSN_UNIX_OUT}" | grep -q -- 'port: 9030$'; then
  echo "ERROR: expected unix(...) doris.dsn to omit MySQL TCP port 9030 from NetworkPolicy"
  exit 1
fi

for bad_dsn in 'root:@tcp(fe.internal:99999)/db' 'root:@tcp(fe.internal:0100)/db' 'root:@tcp(2001:db8::1)/db' 'root:@tcp(fe.internal:)/db' 'root:@tcp(:9030)/db'; do
  if helm template test-bad-dsn "${CHART_DIR}" --set networkPolicy.enabled=false --set-string "doris.dsn=${bad_dsn}" >/dev/null 2>&1; then
    echo "ERROR: expected helm template to reject invalid doris.dsn=${bad_dsn} even when networkPolicy.enabled=false"
    exit 1
  fi
done

if helm template test-pdb-50pct-one "${CHART_DIR}" --set autoscaling.enabled=false --set replicaCount=1 --set podDisruptionBudget.minAvailable=50% >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject podDisruptionBudget.minAvailable=\"50%\" on 1 replica"
  exit 1
fi

if helm template test-pdb-60pct-two "${CHART_DIR}" --set autoscaling.enabled=false --set replicaCount=2 --set podDisruptionBudget.minAvailable=60% >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject podDisruptionBudget.minAvailable=\"60%\" on 2 replicas"
  exit 1
fi

if helm template test-bulk-coalesce-zero-bytes "${CHART_DIR}" --set doris.bulkCoalesceMs=50 --set doris.bulkCoalesceBytes=0 >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject doris.bulkCoalesceMs=50 with doris.bulkCoalesceBytes=0"
  exit 1
fi

if helm template test-tls-ws-cert "${CHART_DIR}" --set tls.enabled=true --set-string 'tls.certFile=   ' --set-string 'tls.keyFile=/etc/tls/key.pem' >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject whitespace-only tls.certFile"
  exit 1
fi

if helm template test-tls-ws-key "${CHART_DIR}" --set tls.enabled=true --set-string 'tls.certFile=/etc/tls/cert.pem' --set-string 'tls.keyFile=   ' >/dev/null 2>&1; then
  echo "ERROR: expected helm template to reject whitespace-only tls.keyFile"
  exit 1
fi
