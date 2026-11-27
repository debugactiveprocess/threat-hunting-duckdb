# Envia um arquivo de eventos HEC (um JSON por linha) ao Splunk, em lotes.
# Uso: powershell -File enviar_hec.ps1 achados_hec.json
#
# Variáveis de ambiente:
#   SPLUNK_HEC_URL      ex.: https://splunk.empresa.local:8088   (obrigatória)
#   SPLUNK_HEC_TOKEN    token do HEC                             (obrigatória)
#   SPLUNK_HEC_LOTE     eventos por requisição (padrão 500)
#   SPLUNK_HEC_INSECURE=1  aceita certificado autoassinado (só em lab, PowerShell 7+)
param([Parameter(Mandatory = $true)][string]$Arquivo)
$ErrorActionPreference = 'Stop'

if (-not $env:SPLUNK_HEC_URL)   { throw 'defina SPLUNK_HEC_URL' }
if (-not $env:SPLUNK_HEC_TOKEN) { throw 'defina SPLUNK_HEC_TOKEN' }
$lote = if ($env:SPLUNK_HEC_LOTE) { [int]$env:SPLUNK_HEC_LOTE } else { 500 }

$linhas = @(Get-Content -Path $Arquivo -Encoding UTF8 | Where-Object { $_.Trim() })
if ($linhas.Count -eq 0) { Write-Output "nada para enviar: $Arquivo está vazio"; exit 0 }

$params = @{
  Uri         = "$($env:SPLUNK_HEC_URL)/services/collector/event"
  Method      = 'Post'
  Headers     = @{ Authorization = "Splunk $($env:SPLUNK_HEC_TOKEN)" }
  ContentType = 'application/json; charset=utf-8'
}
if ($env:SPLUNK_HEC_INSECURE -eq '1') { $params.SkipCertificateCheck = $true }

$enviados = 0
for ($i = 0; $i -lt $linhas.Count; $i += $lote) {
  $fim = [Math]::Min($i + $lote, $linhas.Count) - 1
  $corpo = [Text.Encoding]::UTF8.GetBytes(($linhas[$i..$fim] -join "`n"))
  try {
    $null = Invoke-RestMethod @params -Body $corpo
  } catch {
    Write-Error "ERRO no lote iniciado na linha $($i + 1): $($_.Exception.Message). Enviados antes da falha: $enviados de $($linhas.Count)"
    exit 1
  }
  $enviados += ($fim - $i + 1)
}
Write-Output "ok: $enviados de $($linhas.Count) eventos enviados ao Splunk"
