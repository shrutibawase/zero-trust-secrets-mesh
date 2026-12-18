{{- define "secrets-mesh.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secrets-mesh.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "secrets-mesh.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "secrets-mesh.labels" -}}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
app.kubernetes.io/name: {{ include "secrets-mesh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{- define "secrets-mesh.selectorLabels" -}}
app.kubernetes.io/name: {{ include "secrets-mesh.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}
