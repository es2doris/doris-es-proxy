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

{
  description = "doris-es-proxy - Elasticsearch & OpenSearch HTTP REST / Query DSL wire-compatible proxy backed by Apache Doris";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            go
            gh
            git
            gnumake
            gopls
            golangci-lint
            govulncheck
            gosec
            gitleaks
            actionlint
            editorconfig-checker
            pre-commit
            lefthook
            kubernetes-helm
            shellcheck
            jq
          ];

          shellHook = ''
            export GOWORK=off
            echo "doris-es-proxy dev shell"
            echo "  go: $(go version)"
            lefthook install >/dev/null 2>&1 || true
          '';
        };
      });
}
