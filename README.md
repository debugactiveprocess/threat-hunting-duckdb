# Threat Hunting com DuckDB: dos logs às hipóteses de ataque

Material da palestra de **Ialle Teixeira** e **Neriberto Prado** no
[307c · Blue Team Village](https://307c.tmp.br/), 5 de dezembro de 2026.

Tudo aqui roda no notebook, sem SIEM: dados de exemplo, as consultas das duas
demos e um plugin para mandar os achados ao Splunk.

> **Todos os dados são sintéticos.** Hosts, usuários, chaves AWS
> (`AKIAEXAMPLE...`) e IPs são fictícios. Os IPs usam as faixas reservadas
> para documentação (RFC 5737).

## Conteúdo

| Pasta | O que tem |
|---|---|
| `dados/` | Gerador dos dados sintéticos e as amostras prontas |
| `dados/endpoint/eventos.parquet` | 200 mil eventos de processo (Parquet zstd, 1,5 MB) |
| `dados/cloudtrail/` | ~60 mil eventos de CloudTrail, no layout `AWSLogs/...` do S3 |
| `sql/caso-endpoint.sql` | Demo do endpoint: Parquet → LIKE → FTS → llm → linha do tempo → MCP → Splunk |
| `sql/caso-cloudtrail.sql` | Demo da nuvem: CloudTrail → hipóteses H1–H3 → Parquet particionado → Splunk |
| `sql/olap-explain.sql` | Leitura colunar e poda medidas com `EXPLAIN ANALYZE` |
| `duckdb-splunk/` | Plugin que envia qualquer tabela ao Splunk via HTTP Event Collector |
| `tools/mock_hec.py` | Simulador do Splunk HEC para testar o envio sem Splunk |

## O cenário

As duas demos contam a mesma história:

1. **Endpoint (WS-07, 03/12/2026, UTC):** a Ana abre `fatura_dezembro.docm`. O Word
   abre um PowerShell oculto com comando codificado, que baixa um script de
   `198.51.100.23`, faz dump do LSASS, cria persistência numa chave Run e, às
   **09:31**, lê `C:\Users\ana\.aws\credentials` e envia o arquivo para fora.
2. **Nuvem:** às **09:47** a chave `AKIAEXAMPLEANAXX` aparece pela primeira vez
   vinda de `203.0.113.50`. Em seguida vêm uma rajada de enumeração (cerca de
   30 chamadas por minuto), testes de escrita e exclusão em 3 buckets e o
   download de 40 arquivos do bucket `financeiro-backup`.

## Como rodar

Pré-requisito: [DuckDB](https://duckdb.org) 2.0 ou mais novo. Sem instalar
nada, `uvx duckdb-cli` também funciona.

```sh
git clone https://github.com/debugactiveprocess/threat-hunting-duckdb
cd threat-hunting-duckdb

# Demo 1 · endpoint
duckdb investigacao.duckdb -c ".read sql/caso-endpoint.sql"

# Demo 2 · CloudTrail
duckdb hunting-aws.duckdb -c ".read sql/caso-cloudtrail.sql"

# OLAP por dentro (rode depois da demo 2)
duckdb -c ".read sql/olap-explain.sql"
```

Rode sempre a partir da raiz do repositório, porque os caminhos dos arquivos
são relativos a ela.

Os passos de **llm** e **MCP** usam extensões da comunidade e ficam
comentados no SQL. Descomente quando tiver um modelo local ou um agente
configurado. O passo de **Full-Text Search** usa a extensão `fts`, que o
DuckDB baixa na primeira execução.

### Recriar os dados

As amostras já estão no repositório. Para gerar de novo, inclusive o JSON
bruto de 47 MB usado no passo de conversão para Parquet:

```sh
python3 dados/gerar_dados.py
```

O gerador é determinístico (seed fixa) e não tem dependências.

### Ler o CloudTrail direto do S3

No início de `sql/caso-cloudtrail.sql` está a versão comentada com `httpfs`
e `CREATE SECRET ... PROVIDER credential_chain`. Troque `SEU-BUCKET` pelo
bucket de vocês e comente a view local.

## Enviar os achados ao Splunk

```sh
# terminal 1: Splunk simulado (ou use o seu HEC de verdade)
python3 tools/mock_hec.py

# terminal 2
export SPLUNK_HEC_URL=http://127.0.0.1:8088
export SPLUNK_HEC_TOKEN=TESTTOKEN
duckdb investigacao.duckdb
```

```sql
.read duckdb-splunk/splunk_hec.sql
COPY (FROM hec_events('achados', indice := 'threat_hunting', investigacao := 'INC-2026-001'))
  TO 'achados_hec.json' (FORMAT json);
.shell sh duckdb-splunk/enviar_hec.sh achados_hec.json
```

No Windows, o envio é feito com
`.shell powershell -ExecutionPolicy Bypass -File duckdb-splunk/enviar_hec.ps1 achados_hec.json`.
Os detalhes estão em [`duckdb-splunk/README.md`](duckdb-splunk/README.md).

## O que foi testado

No DuckDB 2.0.1 (Linux), rodaram de ponta a ponta:

- as consultas de Parquet, LIKE, linha do tempo e EXPLAIN;
- todas as consultas de CloudTrail;
- o envio ao Splunk, contra o `tools/mock_hec.py`.

Não puderam ser testados no ambiente de preparação, por falta de acesso para
baixar extensões e de conta na AWS:

- os blocos de **FTS**, **llm** e **MCP**;
- a **leitura direta do S3**;
- o script **`enviar_hec.ps1`** (Windows).

A sintaxe desses trechos segue a documentação de cada extensão.
