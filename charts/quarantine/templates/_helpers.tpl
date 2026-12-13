{{- define "quarantine.serviceAccount" -}}
system:serviceaccount:{{ .Release.Namespace }}:uds-quarantine
{{- end }}
{{- define "quarantine.origin" -}}
https://{{ .Values.admin.host }}.admin.{{ .Values.admin.domain }}
{{- end }}
