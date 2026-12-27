-- One line per table and the head of both chains. The same text before and after, or something is missing.
SELECT 'table ' || table_name || ' ' || (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM public.%I', table_name), false, true, '')))[1]::text
  FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> 'heartbeats' ORDER BY table_name;
SELECT 'chain action_audit ' || coalesce((SELECT hash FROM action_audit ORDER BY seq DESC LIMIT 1), 'empty');
SELECT 'chain compliance_evidence ' || coalesce((SELECT hash FROM compliance_evidence ORDER BY seq DESC LIMIT 1), 'empty');
