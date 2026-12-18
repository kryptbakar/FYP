-- FR-RSK-04 (b2): patch-by coverage of open CVE findings. Read-only; run against soc_central.
\pset footer off
SELECT now()::date AS as_of;
-- 1. findings with a CVE, and how many carry a patch-by date, by basis
SELECT count(*) FILTER (WHERE cve_id IS NOT NULL)                         AS cve_findings,
       count(*) FILTER (WHERE cve_id IS NOT NULL AND patch_by IS NOT NULL) AS with_patch_by,
       round(100.0 * count(*) FILTER (WHERE cve_id IS NOT NULL AND patch_by IS NOT NULL)
             / nullif(count(*) FILTER (WHERE cve_id IS NOT NULL), 0), 1)   AS pct
FROM findings WHERE status = 'open';
SELECT coalesce(patch_by_basis, '(none)') AS basis, count(*) AS findings, count(DISTINCT cve_id) AS cves
FROM findings WHERE status = 'open' AND cve_id IS NOT NULL GROUP BY 1 ORDER BY 1;
-- 2. distinct CVEs: dated vs not
SELECT count(DISTINCT cve_id) AS cves,
       count(DISTINCT cve_id) FILTER (WHERE patch_by IS NOT NULL) AS cves_dated
FROM findings WHERE status = 'open' AND cve_id IS NOT NULL;
-- 3. the undated CVEs, and which feeds know them
SELECT f.cve_id, count(*) AS findings,
       EXISTS (SELECT 1 FROM nvd_cve n WHERE n.cve_id = f.cve_id)      AS in_nvd,
       EXISTS (SELECT 1 FROM epss e WHERE e.cve_id = f.cve_id)         AS in_epss,
       EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = f.cve_id)          AS in_kev,
       (SELECT string_agg(DISTINCT d.distro || ':' || d.package, ',') FROM distro_fixes d
         WHERE d.cve_id = f.cve_id)                                    AS distro_advisories
FROM findings f
WHERE f.status = 'open' AND f.cve_id IS NOT NULL AND f.patch_by IS NULL
GROUP BY f.cve_id ORDER BY f.cve_id;
