-- ============================================================================
-- OLAP por dentro: medindo leitura colunar e poda com EXPLAIN ANALYZE
-- Rodar da raiz do repositório:  duckdb -c ".read sql/olap-explain.sql"
-- Para o último bloco, rode antes sql/caso-cloudtrail.sql (gera saida_cloudtrail).
-- Números de uma execução em dados pequenos não são benchmark: compare
-- o campo "Data Read" e o número de arquivos, não os milissegundos.
-- ============================================================================

-- Leitura colunar: só a coluna host sai do disco ("Data Read" pequeno)
EXPLAIN ANALYZE
SELECT count(DISTINCT host) FROM 'dados/endpoint/eventos.parquet';

-- Mesma tabela, todas as colunas ("Data Read" ~10x maior)
EXPLAIN ANALYZE
SELECT count(DISTINCT command_line || host || msg || image || parent_image || user || ts::VARCHAR)
FROM 'dados/endpoint/eventos.parquet';

-- Quanto cada coluna ocupa e quanto comprimiu
SELECT path_in_schema AS coluna, compression,
       sum(total_compressed_size)   AS comprimido,
       sum(total_uncompressed_size) AS original
FROM parquet_metadata('dados/endpoint/eventos.parquet')
GROUP BY ALL ORDER BY comprimido DESC;

-- Estatísticas min/max por row group (base da poda)
SELECT row_group_id, row_group_num_rows, stats_min_value, stats_max_value
FROM parquet_metadata('dados/endpoint/eventos.parquet')
WHERE path_in_schema = 'ts';

-- Poda por partição Hive: procure "Scanning Files: 1/5"
EXPLAIN ANALYZE
SELECT count(*) FROM read_parquet('saida_cloudtrail/*/*.parquet') WHERE dia = '2026-12-03';
