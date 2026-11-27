-- ============================================================================
-- Caso 1 · Cloud: caçando a chave vazada no CloudTrail
-- Pista: a chave da Ana saiu da WS-07 às 09:31 UTC (veja sql/caso-endpoint.sql).
--
-- Rodar da raiz do repositório:
--   duckdb hunting-aws.duckdb
--   .read sql/caso-cloudtrail.sql
--
-- Por padrão lê os arquivos de exemplo em dados/cloudtrail. Para ler direto do
-- bucket, troque a view do passo 1 pela versão S3 comentada.
-- ============================================================================
SET TimeZone = 'UTC';

-- 1 · Fonte de dados ----------------------------------------------------------
-- Versão S3 (credenciais pela cadeia padrão da AWS: perfil, SSO ou role):
-- INSTALL httpfs; LOAD httpfs;
-- CREATE SECRET aws (TYPE s3, PROVIDER credential_chain, REGION 'sa-east-1');
-- CREATE OR REPLACE VIEW cloudtrail AS SELECT unnest(Records) AS r
-- FROM read_json_auto('s3://SEU-BUCKET/AWSLogs/*/CloudTrail/*/2026/12/*/*.json.gz',
--                     union_by_name = true);

CREATE OR REPLACE VIEW cloudtrail AS SELECT unnest(Records) AS r
FROM read_json_auto('dados/cloudtrail/AWSLogs/*/CloudTrail/*/2026/12/*/*.json.gz',
                    union_by_name = true);

-- 2 · Quanto tem aqui? ----------------------------------------------------------
SELECT count(*) AS eventos, count(DISTINCT r.userIdentity.accessKeyId) AS chaves,
       min(r.eventTime) AS inicio, max(r.eventTime) AS fim
FROM cloudtrail;

-- 3 · O que acontece nessa conta? ----------------------------------------------
SELECT r.eventName, count(*) AS n FROM cloudtrail GROUP BY ALL ORDER BY n DESC LIMIT 8;

-- 4 · H1: chave usada pela primeira vez a partir de um IP novo -----------------
WITH uso AS (
  SELECT r.userIdentity.accessKeyId AS chave, r.sourceIPAddress AS ip,
         min(r.eventTime) AS primeiro_uso, count(*) AS eventos
  FROM cloudtrail GROUP BY ALL)
SELECT * FROM uso
WHERE ip NOT IN (SELECT ip FROM uso WHERE primeiro_uso < '2026-12-02')  -- linha de base
ORDER BY primeiro_uso;

-- 5 · H2: rajada de enumeração (List/Describe/Get por minuto) -----------------
SELECT r.userIdentity.accessKeyId AS chave,
       time_bucket(INTERVAL 1 MINUTE, r.eventTime) AS minuto,
       count(*) AS chamadas, count(DISTINCT r.eventName) AS apis
FROM cloudtrail
WHERE regexp_matches(r.eventName, '^(List|Describe|Get)') AND r.eventName <> 'GetObject'
GROUP BY ALL HAVING chamadas >= 20
ORDER BY minuto;

-- 6 · H3: escreve e apaga em segundos (teste de permissão no S3) ---------------
WITH s3 AS (
  SELECT r.eventTime AS ts, r.eventName AS op, r.sourceIPAddress AS ip,
         r.requestParameters.bucketName AS bucket, r.requestParameters.key AS obj
  FROM cloudtrail WHERE r.eventName IN ('PutObject', 'DeleteObject'))
SELECT p.bucket, p.obj, p.ts AS escreveu, d.ts AS apagou, p.ip
FROM s3 p JOIN s3 d
  ON p.op = 'PutObject' AND d.op = 'DeleteObject'
 AND d.bucket = p.bucket AND d.obj = p.obj
 AND d.ts BETWEEN p.ts AND p.ts + INTERVAL 60 SECOND
ORDER BY escreveu;

-- 7 · O que a chave levou ------------------------------------------------------
SELECT r.requestParameters.bucketName AS bucket, count(*) AS arquivos,
       min(r.eventTime) AS inicio, max(r.eventTime) AS fim
FROM cloudtrail
WHERE r.eventName = 'GetObject' AND r.sourceIPAddress = '203.0.113.50'
GROUP BY ALL;

-- 8 · Arquivar em Parquet particionado por dia e provar a poda -----------------
-- No S3 use APPEND em vez de OVERWRITE (OVERWRITE só funciona em disco local).
COPY (SELECT r.*, r.eventTime::DATE AS dia FROM cloudtrail)
  TO 'saida_cloudtrail' (FORMAT parquet, PARTITION_BY (dia), COMPRESSION zstd, OVERWRITE);

-- Procure "Scanning Files: 1/5" no plano: só a partição do dia é lida.
EXPLAIN ANALYZE
SELECT count(*) FROM read_parquet('saida_cloudtrail/*/*.parquet') WHERE dia = '2026-12-03';

-- 9 · Achados para o Splunk -----------------------------------------------------
CREATE OR REPLACE TABLE achados AS
SELECT r.eventTime AS ts, r.eventName AS api, r.sourceIPAddress AS ip,
       r.userIdentity.accessKeyId AS chave
FROM cloudtrail WHERE r.sourceIPAddress = '203.0.113.50';

-- Defina SPLUNK_HEC_URL e SPLUNK_HEC_TOKEN antes de abrir o DuckDB e rode:
-- .read duckdb-splunk/splunk_hec.sql
-- COPY (FROM hec_events('achados', indice := 'threat_hunting', investigacao := 'INC-2026-001'))
--   TO 'achados_hec.json' (FORMAT json);
-- .shell sh duckdb-splunk/enviar_hec.sh achados_hec.json
