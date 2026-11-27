-- ============================================================================
-- duckdb-splunk · envia os achados da investigação ao Splunk via HEC
-- (HTTP Event Collector). Só usa o core do DuckDB: nenhuma extensão.
--
-- Carregar numa sessão:   .read splunk_hec.sql
-- Ou de vez:              coloque a linha acima no ~/.duckdbrc
-- ============================================================================

-- hec_events(tabela, ...) transforma cada linha de uma tabela ou view em um
-- evento no formato do HEC: {"time", "host", "source", "sourcetype", "index",
-- "event"}. A linha inteira vai dentro de "event", com o id da investigação.
--
-- Requisito: a tabela precisa de uma coluna "ts" (TIMESTAMP ou TIMESTAMPTZ).
CREATE OR REPLACE MACRO hec_events(
    tabela,
    indice      := 'main',
    sourcetype  := 'duckdb:hunting',
    origem      := 'duckdb-hunting',
    investigacao := NULL
) AS TABLE
SELECT
    round(epoch(a.ts), 3)                                   AS "time",
    origem                                                  AS "host",
    'duckdb'                                                AS "source",
    sourcetype                                              AS "sourcetype",
    indice                                                  AS "index",
    struct_insert(a, investigacao := investigacao,
                     enviado_em   := now()::VARCHAR)        AS "event"
FROM query_table(tabela) AS a;

-- hec_preview(tabela) mostra como os 5 primeiros eventos vão chegar ao Splunk.
CREATE OR REPLACE MACRO hec_preview(tabela) AS TABLE
SELECT to_json(e) AS evento_hec
FROM (FROM hec_events(tabela) LIMIT 5) AS e;
