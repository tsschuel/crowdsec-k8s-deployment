{{- define "crowdsec-waf.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "crowdsec-waf.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "crowdsec-waf.name" .) | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "crowdsec-waf.proxyName" -}}
{{- printf "%s-proxy" (include "crowdsec-waf.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "crowdsec-waf.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/name: {{ include "crowdsec-waf.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "crowdsec-waf.proxySelectorLabels" -}}
app.kubernetes.io/name: {{ include "crowdsec-waf.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: waf-proxy
{{- end }}

{{/* Detect mode never blocks. */}}
{{- define "crowdsec-waf.isBlock" -}}
{{- if eq .Values.waf.mode "block" }}true{{ end -}}
{{- end }}

{{/* Access log format: common is forced when the CrowdSec agent parses the logs. */}}
{{- define "crowdsec-waf.accessLogFormat" -}}
{{- if and .Values.crowdsec.agent .Values.crowdsec.agent.enabled }}common{{ else }}{{ .Values.proxy.accessLog.format }}{{ end -}}
{{- end }}

{{/* Services created by the official crowdsec chart are named after the release. */}}
{{- define "crowdsec-waf.lapiHost" -}}
{{ .Release.Name }}-service.{{ .Release.Namespace }}:8080
{{- end }}
{{- define "crowdsec-waf.appsecHost" -}}
{{ .Release.Name }}-appsec-service.{{ .Release.Namespace }}:7422
{{- end }}

{{/* shutdownGrace as whole seconds (accepts values like 60s, 2m). */}}
{{- define "crowdsec-waf.shutdownGraceSeconds" -}}
{{- $d := .Values.proxy.timeouts.shutdownGrace | toString -}}
{{- if hasSuffix "m" $d }}{{ mul (trimSuffix "m" $d | int) 60 }}{{ else }}{{ trimSuffix "s" $d | int }}{{ end -}}
{{- end }}

{{- define "crowdsec-waf.validate" -}}
{{- if not (has .Values.waf.mode (list "detect" "block")) }}{{ fail "waf.mode must be 'detect' or 'block'" }}{{ end }}
{{- required "tls.secretName is required (kubernetes.io/tls Secret for incoming TLS)" .Values.tls.secretName | quote | trunc 0 }}
{{- required "upstream.host is required" .Values.upstream.host | quote | trunc 0 }}
{{- include "crowdsec-waf.validatePorts" . }}
{{- include "crowdsec-waf.validateProxyProtocol" . }}
{{- include "crowdsec-waf.validateCapi" . }}
{{- include "crowdsec-waf.validateAgent" . }}
{{- include "crowdsec-waf.validateTls" . }}
{{- end }}

{{/* TLS options: names as accepted by Traefik v3.8 (pkg/tls/certificate.go, cipher.go). Fails early
     instead of letting Traefik drop the TLS options at runtime. */}}
{{- define "crowdsec-waf.validateTls" -}}
{{- $versions := list "VersionTLS12" "VersionTLS13" }}
{{- $order := dict "VersionTLS12" 12 "VersionTLS13" 13 }}
{{- $pqc := list "X25519MLKEM768" "SecP256r1MLKEM768" "SecP384r1MLKEM1024" "x25519mlkem768" "secp256r1mlkem768" "secp384r1mlkem1024" }}
{{- $classic := list "X25519" "x25519" "CurveP256" "secp256r1" "CurveP384" "secp384r1" "CurveP521" "secp521r1" }}
{{- $ciphers := list "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305" "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305" "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256" "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256" "TLS_RSA_WITH_AES_128_GCM_SHA256" "TLS_RSA_WITH_AES_256_GCM_SHA384" "TLS_RSA_WITH_AES_128_CBC_SHA" "TLS_RSA_WITH_AES_256_CBC_SHA" "TLS_RSA_WITH_AES_128_CBC_SHA256" }}
{{- $min := toString .Values.tls.minVersion }}
{{- if not (has $min $versions) }}{{ fail (printf "tls.minVersion must be one of %s" (join ", " $versions)) }}{{ end }}
{{- with .Values.tls.maxVersion }}
{{- if not (has . $versions) }}{{ fail (printf "tls.maxVersion must be empty or one of %s" (join ", " $versions)) }}{{ end }}
{{- if lt (get $order .) (get $order $min) }}{{ fail "tls.maxVersion is lower than tls.minVersion" }}{{ end }}
{{- end }}
{{- range .Values.tls.cipherSuites }}
{{- if hasPrefix "TLS_AES_" . }}{{ fail (printf "tls.cipherSuites: %s is a TLS 1.3 suite; TLS 1.3 suites cannot be configured (Go always offers them)" .) }}{{ end }}
{{- if hasPrefix "TLS_CHACHA20_" . }}{{ fail (printf "tls.cipherSuites: %s is a TLS 1.3 suite; TLS 1.3 suites cannot be configured (Go always offers them)" .) }}{{ end }}
{{- if not (has . $ciphers) }}{{ fail (printf "tls.cipherSuites: unknown or insecure cipher suite %q" .) }}{{ end }}
{{- end }}
{{- $hasClassic := false }}
{{- range .Values.tls.curvePreferences }}
{{- if not (or (has . $pqc) (has . $classic)) }}{{ fail (printf "tls.curvePreferences: unknown group %q (allowed: %s)" . (join ", " (concat $pqc $classic))) }}{{ end }}
{{- if has . $classic }}{{ $hasClassic = true }}{{ end }}
{{- end }}
{{- if and .Values.tls.curvePreferences (not $hasClassic) (ne $min "VersionTLS13") }}{{ fail "tls.curvePreferences has only post-quantum groups, which work with TLS 1.3 only: set tls.minVersion to VersionTLS13" }}{{ end }}
{{- if and (eq (toString .Values.tls.maxVersion) "VersionTLS12") .Values.tls.curvePreferences (not $hasClassic) }}{{ fail "tls.maxVersion VersionTLS12 cannot be combined with post-quantum-only curvePreferences" }}{{ end }}
{{- end }}

{{/* With the agent on, an acquisition entry must match this release's proxy pod log files
     (/var/log/containers/<podName>_<namespace>_*.log), unless only additionalAcquisition is used. */}}
{{- define "crowdsec-waf.validateAgent" -}}
{{- $agent := .Values.crowdsec.agent | default dict }}
{{- if and .Values.crowdsec.enabled $agent.enabled }}
{{- $acq := $agent.acquisition | default list }}
{{- if and (not $acq) (not $agent.additionalAcquisition) }}{{ fail "crowdsec.agent.enabled=true needs crowdsec.agent.acquisition for the proxy pods" }}{{ end }}
{{- if $acq }}
{{- $pod := printf "%s-5f6d7c8b9-abcde" (include "crowdsec-waf.proxyName" .) }}
{{- $ok := false }}
{{- range $acq }}
{{- $podRe := printf "^%s$" (regexQuoteMeta (toString .podName) | replace "\\*" ".*") }}
{{- $nsRe := printf "^%s$" (regexQuoteMeta (toString .namespace) | replace "\\*" ".*") }}
{{- if and (regexMatch $podRe $pod) (regexMatch $nsRe $.Release.Namespace) (eq (toString .program) "traefik") }}{{ $ok = true }}{{ end }}
{{- end }}
{{- if not $ok }}{{ fail (printf "crowdsec.agent.acquisition has no entry with program \"traefik\" whose podName and namespace match the proxy pods (%s-* in namespace %s)" (include "crowdsec-waf.proxyName" .) .Release.Namespace) }}{{ end }}
{{- end }}
{{- end }}
{{- end }}

{{/* The CAPI switch only works if the LAPI loads the ConfigMap and nothing overrides it. */}}
{{- define "crowdsec-waf.validateCapi" -}}
{{- if not (kindIs "bool" .Values.capi.enabled) }}{{ fail "capi.enabled must be true or false" }}{{ end }}
{{- $lapi := .Values.crowdsec.lapi | default dict }}
{{- if and .Values.crowdsec.enabled (dig "enabled" true $lapi) }}
{{- $hasRef := false }}
{{- range ($lapi.envFrom | default list) }}{{ if eq (dig "configMapRef" "name" "" .) "crowdsec-waf-capi" }}{{ $hasRef = true }}{{ end }}{{ end }}
{{- if not $hasRef }}{{ fail "crowdsec.lapi.envFrom must keep {configMapRef: {name: crowdsec-waf-capi}}, otherwise capi.enabled has no effect" }}{{ end }}
{{- $literal := "" }}
{{- range ($lapi.env | default list) }}{{ if eq .name "DISABLE_ONLINE_API" }}{{ $literal = toString .value }}{{ end }}{{ end }}
{{- if and .Values.capi.enabled (eq $literal "true") }}{{ fail "capi.enabled=true conflicts with DISABLE_ONLINE_API=true in crowdsec.lapi.env; remove it from env" }}{{ end }}
{{- if and (ne $literal "") (ne $literal "true") }}{{ fail "remove DISABLE_ONLINE_API from crowdsec.lapi.env and use capi.enabled instead" }}{{ end }}
{{- /* Without a config volume the subchart registers with CAPI in a pre-install hook Job, unless it sees the literal env. */}}
{{- $credsInSecret := or (dig "storeCAPICredentialsInSecret" false $lapi) (not (dig "persistentVolume" "config" "enabled" true $lapi)) }}
{{- if and (not .Values.capi.enabled) $credsInSecret (ne $literal "true") }}{{ fail "capi.enabled=false with crowdsec.lapi.persistentVolume.config.enabled=false or storeCAPICredentialsInSecret=true: the crowdsec chart would still register with CAPI in a hook Job. Add {name: DISABLE_ONLINE_API, value: \"true\"} to crowdsec.lapi.env" }}{{ end }}
{{- end }}
{{- end }}

{{/* Validate the HTTPS port and tcpPassthrough.ports. Names and ports must be unique and must not clash with the proxy's own ports. */}}
{{- define "crowdsec-waf.validatePorts" -}}
{{- $names := list "https" "websecure" "metrics" "ping" }}
{{- $port := required "proxy.service.port is required" .Values.proxy.service.port | int }}
{{- if or (lt $port 1) (gt $port 65535) }}{{ fail (printf "proxy.service.port %d must be between 1 and 65535" $port) }}{{ end }}
{{- $ports := list $port }}
{{- $cport := required "proxy.service.containerPort is required" .Values.proxy.service.containerPort | int }}
{{- if or (lt $cport 1024) (gt $cport 65535) }}{{ fail (printf "proxy.service.containerPort %d must be between 1024 and 65535 (the proxy runs as non-root)" $cport) }}{{ end }}
{{- if has $cport (list 9100 8082) }}{{ fail (printf "proxy.service.containerPort %d is used by the proxy's metrics (9100) or ping (8082) port" $cport) }}{{ end }}
{{- $containerPorts := list $cport 9100 8082 }}
{{- range $i, $p := .Values.tcpPassthrough.ports }}
{{- $ctx := printf "tcpPassthrough.ports[%d]" $i }}
{{- $name := required (printf "%s.name is required" $ctx) $p.name | toString }}
{{- if not (regexMatch "^[a-z]([-a-z0-9]{0,13}[a-z0-9])?$" $name) }}{{ fail (printf "%s.name %q must be lowercase alphanumeric or '-', start with a letter, max 15 chars" $ctx $name) }}{{ end }}
{{- if has $name $names }}{{ fail (printf "%s.name %q is reserved or used twice" $ctx $name) }}{{ end }}
{{- $names = append $names $name }}
{{- $port := required (printf "%s.port is required" $ctx) $p.port | int }}
{{- if has $port $ports }}{{ fail (printf "%s.port %d is already used by the proxy Service" $ctx $port) }}{{ end }}
{{- $ports = append $ports $port }}
{{- $cport := default $p.port $p.containerPort | int }}
{{- if lt $cport 1024 }}{{ fail (printf "%s.containerPort %d must be >= 1024 (the proxy runs as non-root); set containerPort" $ctx $cport) }}{{ end }}
{{- if has $cport $containerPorts }}{{ fail (printf "%s.containerPort %d is already used in the proxy pod" $ctx $cport) }}{{ end }}
{{- $containerPorts = append $containerPorts $cport }}
{{- if not $p.upstream }}{{ fail (printf "%s.upstream.host is required" $ctx) }}{{ end }}
{{- required (printf "%s.upstream.host is required" $ctx) $p.upstream.host | quote | trunc 0 }}
{{- with $p.upstream.proxyProtocol }}
{{- if not (kindIs "map" .) }}{{ fail (printf "%s.upstream.proxyProtocol must be a map, e.g. {version: 2}" $ctx) }}{{ end }}
{{- if not (has (toString (default 2 .version)) (list "1" "2")) }}{{ fail (printf "%s.upstream.proxyProtocol.version must be 1 or 2" $ctx) }}{{ end }}
{{- end }}
{{- if not (kindIs "bool" (default false $p.proxyProtocol)) }}{{ fail (printf "%s.proxyProtocol must be true or false" $ctx) }}{{ end }}
{{- end }}
{{- end }}

{{/* True if any port expects a PROXY header. */}}
{{- define "crowdsec-waf.proxyProtocolUsed" -}}
{{- $used := .Values.proxy.service.proxyProtocol }}
{{- range .Values.tcpPassthrough.ports }}{{ if eq (toString .proxyProtocol) "true" }}{{ $used = true }}{{ end }}{{ end }}
{{- if $used }}true{{ end }}
{{- end }}

{{/* PROXY protocol: flags are bools, trusted sources are required, the load balancer must not add its own
     header, and the HTTP upstream cannot receive one. */}}
{{- define "crowdsec-waf.validateProxyProtocol" -}}
{{- if not (kindIs "bool" (default false .Values.proxy.service.proxyProtocol)) }}{{ fail "proxy.service.proxyProtocol must be true or false" }}{{ end }}
{{- if hasKey .Values.upstream "proxyProtocol" }}{{ fail "upstream.proxyProtocol is not supported: Traefik cannot send a PROXY header to an HTTP upstream. The upstream gets the client address in X-Forwarded-For and X-Real-Ip. Use tcpPassthrough.ports[].upstream.proxyProtocol for TCP upstreams" }}{{ end }}
{{- if include "crowdsec-waf.proxyProtocolUsed" . }}
{{- $trusted := .Values.proxyProtocol.trustedIPs }}
{{- if not $trusted }}{{ fail "proxyProtocol.trustedIPs is required when a port has PROXY protocol switched on: list the source addresses of the TCP proxy in front (e.g. the Cloudflare ranges)" }}{{ end }}
{{- range $trusted }}
{{- $ip := toString . }}
{{- if not (regexMatch "^[0-9a-fA-F:.]+(/[0-9]{1,3})?$" $ip) }}{{ fail (printf "proxyProtocol.trustedIPs: %q is not an IP address or CIDR" $ip) }}{{ end }}
{{- if has $ip (list "0.0.0.0/0" "::/0") }}{{ fail (printf "proxyProtocol.trustedIPs: %q would let any client set its own address in a PROXY header and bypass CrowdSec decisions; list the TCP proxy's source ranges" $ip) }}{{ end }}
{{- end }}
{{- range $k, $v := .Values.proxy.service.annotations }}
{{- if hasSuffix "/aws-load-balancer-proxy-protocol" $k }}{{ fail (printf "proxy.service.annotations: %s makes the load balancer add its own PROXY header, which cannot be combined with proxyProtocol (the proxy would see the load balancer as the client, and ports without PROXY protocol would break). Remove the annotation; the TCP proxy in front sends the header through the load balancer" $k) }}{{ end }}
{{- end }}
{{- end }}
{{- end }}

{{/* Entry point settings of websecure. */}}
{{- define "crowdsec-waf.websecureEntryPoint" -}}
transport:
  respondingTimeouts:
    readTimeout: {{ .Values.proxy.timeouts.read | quote }}
    writeTimeout: {{ .Values.proxy.timeouts.write | quote }}
    idleTimeout: {{ .Values.proxy.timeouts.idle | quote }}
  lifeCycle:
    requestAcceptGraceTimeout: {{ .Values.proxy.timeouts.requestAcceptGrace | quote }}
    graceTimeOut: {{ .Values.proxy.timeouts.shutdownGrace | quote }}
{{- with .Values.proxy.trustedIPs }}
forwardedHeaders:
  trustedIPs: {{ toJson . }}
{{- end }}
{{- end }}

{{/* Entry point settings shared by the TCP passthrough entry points. */}}
{{- define "crowdsec-waf.tcpEntryPoint" -}}
transport:
  respondingTimeouts:
    readTimeout: {{ .Values.tcpPassthrough.timeouts.read | quote }}
    writeTimeout: {{ .Values.tcpPassthrough.timeouts.write | quote }}
  lifeCycle:
    graceTimeOut: {{ .Values.proxy.timeouts.shutdownGrace | quote }}
{{- end }}

{{/* Accept PROXY headers (v1 and v2) from the trusted sources only. */}}
{{- define "crowdsec-waf.proxyProtocolEntryPoint" -}}
proxyProtocol:
  trustedIPs: {{ toJson .Values.proxyProtocol.trustedIPs }}
{{- end }}
