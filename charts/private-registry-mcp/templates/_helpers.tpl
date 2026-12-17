{{- define "private-registry-mcp.fullname" -}}
{{- $name := printf "%s-private-registry-mcp" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- if not (regexMatch "^[a-z]([-a-z0-9]*[a-z0-9])?$" $name) -}}
{{- fail (printf "release name %q produces an invalid Kubernetes Service name %q; release names must start with a lowercase letter and contain only lowercase alphanumeric characters or '-'" .Release.Name $name) -}}
{{- end -}}
{{- $name -}}
{{- end -}}

{{- define "private-registry-mcp.labels" -}}
app.kubernetes.io/name: private-registry-mcp
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
{{- end -}}
