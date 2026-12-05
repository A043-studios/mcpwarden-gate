{{/*
Expand the name of the chart.
*/}}
{{- define "mcpwarden.name" -}}
{{- .Chart.Name }}
{{- end }}

{{/*
Create a default fully qualified app name.
Truncated at 63 chars because some Kubernetes name fields are limited to this (DNS naming spec).
*/}}
{{- define "mcpwarden.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to all resources.
*/}}
{{- define "mcpwarden.labels" -}}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
app.kubernetes.io/name: {{ include "mcpwarden.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels (stable subset used by Services and Deployments).
*/}}
{{- define "mcpwarden.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mcpwarden.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Image tag helper: use .tag if set, otherwise fall back to Chart.AppVersion.
Usage: {{ include "mcpwarden.imageTag" .Values.gate.image }}
*/}}
{{- define "mcpwarden.imageTag" -}}
{{- .tag | default "" }}
{{- end }}
