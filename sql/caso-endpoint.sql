-- ============================================================================
-- Caso 2 · Endpoint: do alerta ao Splunk
-- Alerta: PowerShell suspeito na estação WS-07 (dados sintéticos).
--
-- Rodar da raiz do repositório:
--   duckdb investigacao.duckdb
--   .read sql/caso-endpoint.sql
--
-- Os passos 5 (llm) e 7 (MCP) usam extensões da comunidade e ficam comentados:
-- descomente quando tiver o modelo local / o agente configurados.
-- ============================================================================
SET TimeZone = 'UTC';

-- 1 · Arquivar: JSON bruto → Parquet zstd ------------------------------------
-- O repositório já traz dados/endpoint/eventos.parquet. Para refazer a partir
-- do JSON, rode antes:  python3 dados/gerar_dados.py
-- e descomente:
-- COPY (FROM read_json_auto('dados/endpoint/*.json'))
--   TO 'dados/endpoint/eventos.parquet' (FORMAT parquet, COMPRESSION zstd);

-- 2 · Carregar no banco da investigação --------------------------------------
CREATE OR REPLACE TABLE eventos AS
  SELECT row_number() OVER () AS id, * FROM 'dados/endpoint/eventos.parquet';

SELECT count(*) AS eventos, count(DISTINCT host) AS hosts,
       min(ts) AS inicio, max(ts) AS fim
FROM eventos;

-- 3 · LIKE só acha o que você já sabe ------------------------------------------
SELECT count(*) FILTER (command_line ILIKE '%mimikatz%')   AS mimikatz,
       count(*) FILTER (command_line ILIKE '%powershell%') AS powershell
FROM eventos;

-- 4 · Full-Text Search ranqueia o que importa (BM25) ---------------------------
-- stemmer/stopwords desligados e ignore customizado para não perder IPs,
-- hashes e nomes de arquivo (o padrão descarta tudo que não é letra).
INSTALL fts; LOAD fts;
PRAGMA create_fts_index('eventos', 'id', 'command_line',
  stemmer = 'none', stopwords = 'none', ignore = '[^a-z0-9._]+', overwrite = 1);

CREATE OR REPLACE TABLE top5 AS
SELECT id, host, score, command_line FROM (
  SELECT *, fts_main_eventos.match_bm25(id,
    'encodedcommand hidden minidump credentials 198.51.100.23') AS score
  FROM eventos)
WHERE score IS NOT NULL
ORDER BY score DESC
LIMIT 5;

SELECT id, host, round(score, 2) AS score, left(command_line, 62) AS command_line
FROM top5 ORDER BY score DESC;

-- 5 · llm: um modelo local classifica só o top 5 (extensão da comunidade) -----
-- Requer um servidor local compatível com OpenAI (padrão http://localhost:1234).
-- Valide a sintaxe na versão instalada: a documentação da extensão não traz
-- exemplo com LATERAL.
-- INSTALL llm FROM community; LOAD llm;
-- SET llm_default_provider = 'local';
-- SELECT e.id, r.response->>'value' AS veredito
-- FROM top5 e, LATERAL llm('Classifique como benigno, suspeito ou malicioso, '
--   || 'com uma justificativa curta: ' || e.command_line,
--   return_type := 'VARCHAR') r;

-- 6 · Linha do tempo em WS-07 ---------------------------------------------------
CREATE OR REPLACE VIEW linha_do_tempo AS
SELECT ts, host, image, command_line
FROM eventos
WHERE host = 'WS-07'
  AND ts BETWEEN '2026-12-03 09:10' AND '2026-12-03 09:35'
  AND parent_image NOT IN ('explorer.exe', 'services.exe', 'svchost.exe', 'chrome.exe');

SELECT strftime(ts, '%H:%M:%S') AS hora, image, left(command_line, 74) AS command_line
FROM linha_do_tempo
ORDER BY ts;

-- Achados = linha do tempo sem o ruído conhecido (git pull do desenvolvedor)
CREATE OR REPLACE TABLE achados AS
FROM linha_do_tempo WHERE image <> 'git.exe';

-- 7 · MCP: os achados viram contexto para um agente (extensão da comunidade) --
-- INSTALL duckdb_mcp FROM community; LOAD duckdb_mcp;
-- SELECT mcp_server_start('stdio');
-- SELECT mcp_publish_table('achados', 'data://tables/achados', 'Cadeia de ataque em WS-07');

-- 8 · Fim da investigação: achados para o Splunk -------------------------------
-- Defina SPLUNK_HEC_URL e SPLUNK_HEC_TOKEN antes de abrir o DuckDB
-- (para testar sem Splunk: python3 tools/mock_hec.py) e rode:
-- .read duckdb-splunk/splunk_hec.sql
-- COPY (FROM hec_events('achados', indice := 'threat_hunting', investigacao := 'INC-2026-001'))
--   TO 'achados_hec.json' (FORMAT json);
-- .shell sh duckdb-splunk/enviar_hec.sh achados_hec.json
