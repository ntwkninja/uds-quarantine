{{- define "killswitch.serviceAccount" -}}
system:serviceaccount:{{ .Release.Namespace }}:uds-killswitch
{{- end }}
{{- define "killswitch.origin" -}}
https://{{ .Values.admin.host }}.admin.{{ .Values.admin.domain }}
{{- end }}
