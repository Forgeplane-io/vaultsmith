{{- define "vaultsmith.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vaultsmith.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "vaultsmith.valkeyFullname" -}}
{{- $name := default "valkey" .Values.valkey.nameOverride }}
{{- if .Values.valkey.fullnameOverride }}
{{- .Values.valkey.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vaultsmith.valkeyAuthSecretName" -}}
{{- if eq .Values.valkey.auth.usersExistingSecret `{{ include "valkey.fullname" . }}-auth` -}}
{{- printf "%s-auth" (include "vaultsmith.valkeyFullname" .) -}}
{{- else -}}
{{- .Values.valkey.auth.usersExistingSecret -}}
{{- end -}}
{{- end }}

{{- define "vaultsmith.redisAddress" -}}
{{- if .Values.valkey.enabled }}
{{- printf "%s:%d" (include "vaultsmith.valkeyFullname" .) (int .Values.valkey.service.port) -}}
{{- else }}
{{- .Values.auth.redis.address -}}
{{- end }}
{{- end }}

{{- define "vaultsmith.redisUsername" -}}
{{- if .Values.valkey.enabled }}default{{ else }}{{ .Values.auth.redis.username }}{{ end }}
{{- end }}

{{- define "vaultsmith.redisPasswordSecretName" -}}
{{- if .Values.valkey.enabled }}{{ include "vaultsmith.valkeyAuthSecretName" . }}{{ else }}{{ .Values.auth.redis.password.existingSecret }}{{ end }}
{{- end }}

{{- define "vaultsmith.redisPasswordKey" -}}
{{- if .Values.valkey.enabled }}default{{ else }}{{ .Values.auth.redis.password.key }}{{ end }}
{{- end }}

{{- define "vaultsmith.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "vaultsmith.labels" -}}
helm.sh/chart: {{ include "vaultsmith.chart" . }}
{{ include "vaultsmith.selectorLabels" . }}
{{- with .Chart.AppVersion }}
app.kubernetes.io/version: {{ . | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "vaultsmith.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vaultsmith.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "vaultsmith.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "vaultsmith.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "vaultsmith.image" -}}
{{- $image := .Values.image -}}
{{- $packagedDigest := index .Chart.Annotations "vaultsmith.io/image-digest" -}}
{{- if and $image.tag $image.digest }}
{{- printf "%s:%s@%s" $image.repository $image.tag $image.digest }}
{{- else if $image.digest }}
{{- printf "%s@%s" $image.repository $image.digest }}
{{- else if and (not $image.tag) $packagedDigest }}
{{- printf "%s:%s@%s" $image.repository .Chart.AppVersion $packagedDigest }}
{{- else }}
{{- printf "%s:%s" $image.repository (default .Chart.AppVersion $image.tag) }}
{{- end }}
{{- end }}

{{- define "vaultsmith.validate" -}}
{{- $seenIDs := dict -}}
{{- $seenEnvs := dict -}}
{{- $reservedEnvs := list "VAULT_PROFILES_JSON" "HTTP_ADDR" "AUTH_MODE" "CSRF_SECRET" "OIDC_ISSUER_URL" "OIDC_CLIENT_ID" "OIDC_CLIENT_SECRET" "OIDC_CA_FILE" "OIDC_REDIRECT_URL" "PUBLIC_BASE_URL" "OIDC_GROUPS_CLAIM" "OIDC_SCOPES" "AUTHZ_POLICY_FILE" "REDIS_ADDR" "REDIS_USERNAME" "REDIS_PASSWORD" "REDIS_DB" "REDIS_TLS" "REDIS_CONNECT_TIMEOUT" "REDIS_READ_TIMEOUT" "REDIS_WRITE_TIMEOUT" "REDIS_POOL_SIZE" "REDIS_REFRESH_LOCK_TTL" "REDIS_REFRESH_LOCK_WAIT" "REDIS_REFRESH_LOCK_RETRY" "REDIS_PROVIDER_TIMEOUT" "REDIS_KEY_PREFIX" "COOKIE_SECURE" "COOKIE_SAME_SITE" "SESSION_ABSOLUTE_LIFETIME" "SESSION_IDLE_LIFETIME" "CORS_ALLOWED_ORIGINS" "MCP_ENABLED" "PROOFS_ENABLED" "PROOFS_KEYRING_FILE" "MCPGODEBUG" -}}
{{- range .Values.profiles }}
{{- if hasKey $seenIDs .id }}{{ fail (printf "profiles contains duplicate id %q" .id) }}{{ end }}
{{- $_ := set $seenIDs .id true }}
{{- if hasKey $seenEnvs .passwordEnv }}{{ fail (printf "profiles contains duplicate passwordEnv %q" .passwordEnv) }}{{ end }}
{{- $_ := set $seenEnvs .passwordEnv true }}
{{- if has .passwordEnv $reservedEnvs }}{{ fail (printf "profiles passwordEnv %q is reserved" .passwordEnv) }}{{ end }}
{{- end }}
{{- if gt (len .Values.profiles) 0 }}
{{- $_ := required "secret.existingSecret is required when profiles are configured" .Values.secret.existingSecret }}
{{- end }}
{{- if .Values.proofs.enabled }}
{{- $_ := required "proofs.existingSecret is required when proofs.enabled is true" .Values.proofs.existingSecret }}
{{- end }}
{{- $mode := required "auth.mode must be explicitly set to native or off" .Values.auth.mode -}}
{{- if not (has $mode (list "off" "native")) }}{{ fail (printf "auth.mode must be off or native, got %q" $mode) }}{{ end }}
{{- if and .Values.auth.policy.data .Values.auth.policy.existingConfigMap }}{{ fail "auth.policy.data and auth.policy.existingConfigMap are mutually exclusive" }}{{ end }}
{{- if .Values.valkey.enabled }}
{{- if eq (include "vaultsmith.fullname" .) (include "vaultsmith.valkeyFullname" .) }}
{{- fail (printf "Vaultsmith and bundled Valkey resolve to the same fullname %q; set fullnameOverride to a distinct name" (include "vaultsmith.fullname" .)) }}
{{- end }}
{{- if not .Values.valkey.auth.enabled }}{{ fail "valkey.auth.enabled must remain true when the bundled Valkey chart is enabled" }}{{ end }}
{{- if ne .Values.valkey.deploymentStrategy "Recreate" }}{{ fail "valkey.deploymentStrategy must be Recreate for the bundled standalone Valkey chart" }}{{ end }}
{{- $secretName := .Values.valkey.auth.usersExistingSecret }}
{{- if ne $secretName `{{ include "valkey.fullname" . }}-auth` }}
{{- if or (gt (len $secretName) 253) (not (regexMatch `^[a-z0-9]([-a-z0-9]*[a-z0-9])?([.][a-z0-9]([-a-z0-9]*[a-z0-9])?)*$` $secretName)) }}{{ fail "valkey.auth.usersExistingSecret must be a literal Kubernetes Secret name" }}{{ end }}
{{- if not (kindIs "string" (index (fromYaml (printf "name: %s" $secretName)) "name")) }}{{ fail "valkey.auth.usersExistingSecret must render as a YAML string; choose a non-ambiguous name" }}{{ end }}
{{- end }}
{{- if ne (len .Values.valkey.auth.aclUsers) 1 }}{{ fail "valkey.auth.aclUsers must contain exactly the managed default user" }}{{ end }}
{{- if not (hasKey .Values.valkey.auth.aclUsers "default") }}{{ fail "valkey.auth.aclUsers.default is required for the bundled Valkey chart" }}{{ end }}
{{- if hasKey .Values.valkey.auth.aclUsers.default "password" }}{{ fail "valkey.auth.aclUsers.default.password must not be set; the parent Secret owns the password" }}{{ end }}
{{- if ne .Values.valkey.auth.aclUsers.default.passwordKey "default" }}{{ fail "valkey.auth.aclUsers.default.passwordKey must be default for the bundled Valkey chart" }}{{ end }}
{{- if .Values.valkey.auth.aclConfig }}{{ fail "valkey.auth.aclConfig cannot be set when the parent chart manages Valkey authentication" }}{{ end }}
{{- end }}
{{- if eq $mode "native" }}
{{- $_ := required "auth.csrf.existingSecret is required in native mode" .Values.auth.csrf.existingSecret }}
{{- $_ := required "auth.oidc.issuerURL is required in native mode" .Values.auth.oidc.issuerURL }}
{{- if and (not .Values.auth.oidc.clientID) (not .Values.auth.oidc.clientIDSecret.existingSecret) }}{{ fail "auth.oidc.clientID or auth.oidc.clientIDSecret.existingSecret is required in native mode" }}{{ end }}
{{- if and .Values.auth.oidc.clientID .Values.auth.oidc.clientIDSecret.existingSecret }}{{ fail "auth.oidc.clientID and auth.oidc.clientIDSecret.existingSecret are mutually exclusive" }}{{ end }}
{{- $_ := required "auth.oidc.clientSecret.existingSecret is required in native mode" .Values.auth.oidc.clientSecret.existingSecret }}
{{- $_ := required "auth.oidc.redirectURL is required in native mode" .Values.auth.oidc.redirectURL }}
{{- $_ := required "auth.oidc.publicBaseURL is required in native mode" .Values.auth.oidc.publicBaseURL }}
{{- $_ := required "auth.policy.data or auth.policy.existingConfigMap is required in native mode" (default .Values.auth.policy.existingConfigMap .Values.auth.policy.data) }}
{{- if not .Values.auth.session.secure }}{{ fail "auth.session.secure must be true in native mode" }}{{ end }}
{{- if .Values.valkey.enabled }}
{{- if .Values.auth.redis.address }}{{ fail "auth.redis.address must be empty when the bundled Valkey chart is enabled" }}{{ end }}
{{- if and .Values.auth.redis.username (ne .Values.auth.redis.username "default") }}{{ fail "auth.redis.username must be default when the bundled Valkey chart is enabled" }}{{ end }}
{{- if .Values.auth.redis.password.existingSecret }}{{ fail "auth.redis.password.existingSecret must be empty when the bundled Valkey chart is enabled" }}{{ end }}
{{- else }}
{{- $_ := required "auth.redis.address is required when valkey.enabled is false" .Values.auth.redis.address }}
{{- if and .Values.auth.redis.username (not .Values.auth.redis.password.existingSecret) }}{{ fail "auth.redis.password.existingSecret is required when auth.redis.username is configured" }}{{ end }}
{{- end }}
{{- if and .Values.networkPolicy.enabled (not .Values.networkPolicy.allowedEgress) }}{{ fail "networkPolicy.allowedEgress must allow OIDC and Redis egress in native mode, or disable networkPolicy explicitly" }}{{ end }}
{{- end }}
{{- if and .Values.networkPolicy.enabled .Values.networkPolicy.denyAllIngress .Values.networkPolicy.allowedIngress }}{{ fail "networkPolicy.denyAllIngress cannot be combined with allowedIngress" }}{{ end }}
{{- if .Values.networkPolicy.enabled }}
{{- range .Values.networkPolicy.allowedIngress }}
{{- if and (not .namespaceSelector) (not .podSelector) }}{{ fail "networkPolicy.allowedIngress rules need namespaceSelector or podSelector" }}{{ end }}
{{- end }}
{{- range .Values.networkPolicy.allowedEgress }}
{{- if and (not .to) (not .ports) }}{{ fail "networkPolicy.allowedEgress rules need to or ports" }}{{ end }}
{{- end }}
{{- end }}
{{- end }}
