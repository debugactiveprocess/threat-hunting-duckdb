#!/usr/bin/env sh
# Envia um arquivo de eventos HEC (um JSON por linha) ao Splunk, em lotes.
# Uso: sh enviar_hec.sh achados_hec.json
#
# Variáveis de ambiente:
#   SPLUNK_HEC_URL      ex.: https://splunk.empresa.local:8088   (obrigatória)
#   SPLUNK_HEC_TOKEN    token do HEC                             (obrigatória)
#   SPLUNK_HEC_LOTE     eventos por requisição (padrão 500)
#   SPLUNK_HEC_INSECURE=1  aceita certificado autoassinado (só em lab)
set -eu

ARQ="${1:?informe o arquivo gerado pelo COPY, ex.: achados_hec.json}"
: "${SPLUNK_HEC_URL:?defina SPLUNK_HEC_URL}"
: "${SPLUNK_HEC_TOKEN:?defina SPLUNK_HEC_TOKEN}"
LOTE="${SPLUNK_HEC_LOTE:-500}"
CURL_OPTS="-sS"
[ "${SPLUNK_HEC_INSECURE:-0}" = "1" ] && CURL_OPTS="$CURL_OPTS -k"

TOTAL=$(wc -l < "$ARQ" | tr -d ' ')
[ "$TOTAL" -gt 0 ] || { echo "nada para enviar: $ARQ está vazio"; exit 0; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
split -l "$LOTE" "$ARQ" "$TMP/lote_"

ENVIADOS=0
for f in "$TMP"/lote_*; do
  N=$(wc -l < "$f" | tr -d ' ')
  # shellcheck disable=SC2086
  RESP=$(curl $CURL_OPTS -w '\n%{http_code}' \
    "$SPLUNK_HEC_URL/services/collector/event" \
    -H "Authorization: Splunk $SPLUNK_HEC_TOKEN" \
    --data-binary @"$f")
  CODE=$(printf '%s' "$RESP" | tail -n 1)
  BODY=$(printf '%s' "$RESP" | sed '$d')
  if [ "$CODE" != "200" ]; then
    echo "ERRO no lote $(basename "$f") (HTTP $CODE): $BODY" >&2
    echo "enviados antes da falha: $ENVIADOS de $TOTAL" >&2
    exit 1
  fi
  ENVIADOS=$((ENVIADOS + N))
done

echo "ok: $ENVIADOS de $TOTAL eventos enviados ao Splunk"
