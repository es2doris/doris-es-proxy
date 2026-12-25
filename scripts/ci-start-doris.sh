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

IMAGE="${1:-apache/doris:all-in-one-4.1.3}"
CONTAINER_NAME="${2:-doris-fe-be}"

run_mysql() {
  if command -v mysql >/dev/null 2>&1; then
    mysql -h 127.0.0.1 -P 9030 -u root "$@"
  else
    docker exec "${CONTAINER_NAME}" mysql -h 127.0.0.1 -P 9030 -u root "$@"
  fi
}

if [ -r /proc/sys/vm/max_map_count ] && [ "$(cat /proc/sys/vm/max_map_count)" -lt 2000000 ]; then
  sudo sysctl -w vm.max_map_count=2000000
fi
docker run -d --name "${CONTAINER_NAME}" --network host "${IMAGE}"
echo "Waiting for Apache Doris FE & BE to become ready..."
READY=0
for _ in $(seq 1 90); do
  if [ "$(docker inspect -f '{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null || echo false)" != "true" ]; then
    echo "${CONTAINER_NAME} container exited unexpectedly"
    docker logs "${CONTAINER_NAME}" --tail 100 || true
    exit 1
  fi
  OUT=$(run_mysql -e "SHOW BACKENDS\G" 2>/dev/null || true)
  if echo "${OUT}" | grep -Eq 'Alive:[[:space:]]*(true|1)' && ! echo "${OUT}" | grep -q "TotalCapacity: 0.000"; then
    echo "Apache Doris FE+BE is alive and BE storage capacity is reported!"
    READY=1
    break
  fi
  sleep 3
done
if [ "${READY}" -ne 1 ]; then
  echo "Apache Doris FE+BE failed to become ready within 270s"
  docker logs "${CONTAINER_NAME}" --tail 100 || true
  run_mysql -e "SHOW BACKENDS\G" || true
  exit 1
fi
run_mysql -e "SHOW BACKENDS\G"
./bin/doris-es-proxy doctor
