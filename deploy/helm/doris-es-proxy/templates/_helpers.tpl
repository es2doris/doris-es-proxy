{{- /*
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
*/ -}}

{{- define "doris-es-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "doris-es-proxy.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "doris-es-proxy.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" | quote }}
{{ include "doris-es-proxy.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | default .Chart.Version | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "doris-es-proxy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "doris-es-proxy.name" . | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "doris-es-proxy.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "doris-es-proxy.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- /*
Validate a single http:// or https:// URL and emit its numeric TCP port.
Usage: include "doris-es-proxy.validateHTTPURLPort" (dict "label" "shadow.esURL" "url" $raw)
*/ -}}
{{- define "doris-es-proxy.validateHTTPURLPort" -}}
{{- $label := .label -}}
{{- $raw := trim (.url | default "") -}}
{{- $parsed := urlParse $raw -}}
{{- $scheme := lower ($parsed.scheme | default "") -}}
{{- if or (and (ne $scheme "http") (ne $scheme "https")) (empty $parsed.host) (hasPrefix ":" $parsed.host) (hasPrefix "[]:" $parsed.host) (eq $parsed.host "[]") -}}
{{- fail (printf "%s %q must include http:// or https:// scheme and non-empty host" $label $raw) -}}
{{- end -}}
{{- if and (not (hasPrefix "[" $parsed.host)) (gt (len (splitList ":" $parsed.host)) 2) -}}
{{- fail (printf "%s %q contains unbracketed IPv6 literal" $label $raw) -}}
{{- end -}}
{{- if hasSuffix ":" $parsed.host -}}
{{- fail (printf "%s %q has empty port after ':'" $label $raw) -}}
{{- end -}}
{{- $portStr := "" -}}
{{- if and (contains ":" $parsed.host) (not (hasSuffix "]" $parsed.host)) -}}
{{- $portStr = last (splitList ":" $parsed.host) -}}
{{- else if eq $scheme "https" -}}
{{- $portStr = "443" -}}
{{- else -}}
{{- $portStr = "80" -}}
{{- end -}}
{{- $portNum := int $portStr -}}
{{- if or (not (regexMatch "^[1-9][0-9]*$" $portStr)) (lt $portNum 1) (gt $portNum 65535) -}}
{{- fail (printf "%s %q has invalid port %q (expected 1..65535)" $label $raw $portStr) -}}
{{- end -}}
{{- printf "%d" $portNum -}}
{{- end -}}
