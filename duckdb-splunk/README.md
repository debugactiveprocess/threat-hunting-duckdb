# duckdb-splunk

Envia o resultado do fim da investigação (por exemplo, a tabela `achados`) do DuckDB para o Splunk, via **HTTP Event Collector (HEC)**.

Usa só o core do DuckDB, sem extensões da comunidade. Funciona offline até o envio e não depende de baixar nada.

## Arquivos

| Arquivo | Para quê |
|---|---|
| `splunk_hec.sql` | Macros `hec_events()` e `hec_preview()`, que transformam qualquer tabela em eventos no formato do HEC |
| `enviar_hec.sh` | Envia o arquivo gerado em lotes (Linux/macOS) e para no primeiro erro |
| `enviar_hec.ps1` | O mesmo para Windows (PowerShell) |

Neste repositório, rode da raiz e use os caminhos com o prefixo `duckdb-splunk/`, por exemplo `.read duckdb-splunk/splunk_hec.sql`. Para testar sem Splunk, use `python3 tools/mock_hec.py`.

## Pré-requisitos no Splunk

1. Um token de HEC habilitado (Settings › Data inputs › HTTP Event Collector).
2. Um índice permitido para esse token, por exemplo `threat_hunting`.

## Uso

```sql
-- 1. carrega as macros (ou coloque esta linha no ~/.duckdbrc)
.read splunk_hec.sql

-- 2. confere como os eventos vão chegar
FROM hec_preview('achados');

-- 3. gera o arquivo de eventos (um JSON por linha)
COPY (FROM hec_events('achados',
                      indice       := 'threat_hunting',
                      sourcetype   := 'duckdb:hunting',
                      investigacao := 'INC-2026-001'))
  TO 'achados_hec.json' (FORMAT json);

-- 4. envia (Linux/macOS)
.shell sh enviar_hec.sh achados_hec.json
-- 4. envia (Windows)
.shell powershell -File enviar_hec.ps1 achados_hec.json
```

Antes de abrir o DuckDB, defina as variáveis de ambiente:

```sh
export SPLUNK_HEC_URL=https://splunk.empresa.local:8088
export SPLUNK_HEC_TOKEN=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
# opcionais
export SPLUNK_HEC_LOTE=500       # eventos por requisição
export SPLUNK_HEC_INSECURE=1     # só em lab, com certificado autoassinado
```

O token fica nas variáveis de ambiente, nunca no SQL nem no histórico do DuckDB.

## O que chega no Splunk

```json
{"time":1796464800.0,"host":"duckdb-hunting","source":"duckdb",
 "sourcetype":"duckdb:hunting","index":"threat_hunting",
 "event":{"ts":"2026-12-05 10:00:00","host":"WS-0","hipotese":"H1 lsass",
          "ator":"C:\\Temp\\x.exe","investigacao":"INC-2026-001",
          "enviado_em":"2026-11-27 17:47:28-03"}}
```

Busca no Splunk:

```
index=threat_hunting sourcetype="duckdb:hunting" event.investigacao="INC-2026-001"
| table _time event.host event.hipotese event.ator
```

## Regras e limites

- A tabela precisa de uma coluna `ts` (`TIMESTAMP` ou `TIMESTAMPTZ`). Um `TIMESTAMP` sem fuso é lido como UTC, o que bate com EVTX e CloudTrail. Se a coluna tiver outro nome, crie uma view: `CREATE VIEW v AS SELECT eventTime::TIMESTAMP AS ts, * FROM ...`.
- Todas as colunas da linha vão dentro de `event`. Para enviar menos campos, crie uma view só com eles.
- O envio é em lotes. Se um lote falhar, o script para e informa quantos eventos já foram aceitos, para você não duplicar ao reenviar.
- Parâmetros de `hec_events`: `indice` (padrão `main`), `sourcetype` (`duckdb:hunting`), `origem`, que vai no campo `host` do HEC (`duckdb-hunting`), e `investigacao` (id do caso).
