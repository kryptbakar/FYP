{{/* NFR-SEC-06: the internal CA bundle, mounted read-only where TLS connections start. */}}
{{/* The root filesystem is read-only; Python's tempfile and the API's first-boot password file
     need a writable /tmp. Memory-backed, so nothing there reaches the node's disk. */}}
{{- define "soc.tmpVolume" -}}
- name: tmp
  emptyDir: { medium: Memory, sizeLimit: {{ .size }} }
{{- end -}}
{{- define "soc.tmpMount" -}}
- { name: tmp, mountPath: /tmp }
{{- end -}}

{{- /* The telemetry store's password, for pods that open TimescaleDB with TIMESCALE_*. */ -}}
{{- define "soc.timescalePassword" -}}
- name: TIMESCALE_PASSWORD
  valueFrom: { secretKeyRef: { name: soc-db, key: password } }
{{- end -}}

{{- define "soc.caVolume" -}}
{{- if .Values.tls.internalCA.enabled }}
- name: internal-ca
  secret: { secretName: {{ .Values.tls.internalCA.secretName }}, items: [{ key: ca.crt, path: ca.crt }] }
{{- end }}
{{- end -}}
{{- define "soc.caMount" -}}
{{- if .Values.tls.internalCA.enabled }}
- { name: internal-ca, mountPath: /etc/vyrex/ca, readOnly: true }
{{- end }}
{{- end -}}

{{/* Where the LLM is: an address set by the site, else the chart's own Ollama. */}}
{{- define "soc.ollamaUrl" -}}
{{- default (printf "http://%s-ollama:11434" (include "soc.fullname" .)) .Values.orchestrator.ollamaUrl -}}
{{- end -}}

{{/* Common naming + labels */}}
{{- define "soc.name" -}}vyrex{{- end -}}

{{- define "soc.fullname" -}}
{{- printf "%s-%s" .Release.Name "vyrex" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "soc.labels" -}}
app.kubernetes.io/name: {{ include "soc.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: vyrex
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* Per-component selector labels: pass a dict {root, component}.
     Used for `spec.selector.matchLabels`, which Kubernetes treats as IMMUTABLE on an
     existing Deployment - so nothing may be added here without forcing a delete/recreate
     of every workload. Pod labels go in soc.podLabels below instead. */}}
{{- define "soc.selector" -}}
app.kubernetes.io/name: {{ include "soc.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Labels stamped on POD templates: the selector plus `part-of`.

     This exists because of a real defect. networkpolicy.yaml - the production air-gap
     primitive (DECISIONS D-042) - selects pods on `app.kubernetes.io/part-of: vyrex`, but
     `part-of` was only ever in soc.labels, which lands on the Deployment OBJECT. A
     NetworkPolicy selects PODS, and object labels are not pod labels, so the
     default-deny-egress policy matched ZERO of the 9 pod templates: every workload had
     unrestricted egress in Kubernetes while the chart claimed to be air-gapped.
     Verified by rendering the chart and counting - 9 pod templates, 0 with `part-of`.

     Kept separate from soc.selector so matchLabels stays byte-identical and existing
     deployments upgrade in place rather than needing to be recreated. */}}
{{- define "soc.podLabels" -}}
{{ include "soc.selector" . }}
app.kubernetes.io/part-of: vyrex
{{- end -}}

{{/* Fully-qualified image ref from registry + name + tag */}}
{{- define "soc.image" -}}
{{- $root := .root -}}
{{- printf "%s/%s:%s" $root.Values.global.imageRegistry .name (default $root.Values.global.imageTag .tag) -}}
{{- end -}}

{{/* Shared pod securityContext */}}
{{- define "soc.podSecurity" -}}
runAsNonRoot: {{ .Values.podSecurity.runAsNonRoot }}
runAsUser: {{ .Values.podSecurity.runAsUser }}
fsGroup: {{ .Values.podSecurity.runAsUser }}
seccompProfile:
  type: {{ .Values.podSecurity.seccompProfile }}
{{- end -}}

{{- define "soc.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: {{ .Values.podSecurity.readOnlyRootFilesystem }}
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/* NFR-REL-04: spread a component's replicas across nodes, so one node failure or drain
     cannot take every replica. ScheduleAnyway by default (a single-node pilot still
     schedules); set availability.whenUnsatisfiable=DoNotSchedule on a 3-node cluster to make
     the spread a guarantee. */}}
{{- define "soc.availability" -}}
{{- if .root.Values.availability.spread }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: {{ .root.Values.availability.whenUnsatisfiable }}
    labelSelector:
      matchLabels: {{- include "soc.selector" (dict "root" .root "component" .component) | nindent 8 }}
{{- end }}
{{- with .root.Values.availability.evictAfterSeconds }}
# Reschedule off a dead node after this long, not the Kubernetes default of 300 s.
tolerations:
  - { key: node.kubernetes.io/not-ready, operator: Exists, effect: NoExecute, tolerationSeconds: {{ . }} }
  - { key: node.kubernetes.io/unreachable, operator: Exists, effect: NoExecute, tolerationSeconds: {{ . }} }
{{- end }}
{{- end -}}

{{/* NFR-REL-04: on deletion, keep serving while the endpoint is withdrawn from every node's
     Service rules, so a rollout or drain does not route requests to a stopped process. */}}
{{- define "soc.drain" -}}
{{- with .Values.availability.preStopSleepSeconds }}
lifecycle:
  preStop:
    sleep: { seconds: {{ . }} }
{{- end }}
{{- end -}}
