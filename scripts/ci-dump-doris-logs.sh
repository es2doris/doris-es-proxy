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

CONTAINER_NAME="${1:-doris-fe-be}"
LOG_FILE="${2:-/tmp/doris-es-proxy.log}"
SCORECARD_JSON="${3:-}"

docker logs "${CONTAINER_NAME}" --tail 200 || true
docker exec "${CONTAINER_NAME}" sh -c 'mysql -h 127.0.0.1 -P 9030 -u root -e "SHOW BACKENDS\G"' || mysql -h 127.0.0.1 -P 9030 -u root -e "SHOW BACKENDS\G" || true
docker exec "${CONTAINER_NAME}" sh -c 'for f in /opt/apache-doris/be/log/be.out /opt/apache-doris/be/log/be.WARNING; do [ -f "$f" ] && echo "=== $f ===" && tail -n 120 "$f"; done' || true
(sudo -n dmesg -T || dmesg -T) 2>/dev/null | grep -iE 'oom|killed|segfault' | tail -n 20 || true
if [ -n "${LOG_FILE}" ] && [ -f "${LOG_FILE}" ]; then
  echo "=== ${LOG_FILE} ==="
  tail -n 200 "${LOG_FILE}"
fi
if [ -n "${SCORECARD_JSON}" ] && [ -f "${SCORECARD_JSON}" ]; then
  echo "=== ${SCORECARD_JSON} ==="
  head -n 200 "${SCORECARD_JSON}"
fi
