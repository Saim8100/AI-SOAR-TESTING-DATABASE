-- =====================================================================================
-- Aggregate-at-source views (all nodes). postgres_fdw will not push down expressions on
-- user-defined types (our enums) or DISTINCT, so global reports would otherwise ship every
-- incident row to Lahore. These views do the reduction on the owning site; only a handful
-- of aggregate rows cross the network, and no row-level data leaves the site.
-- =====================================================================================
SET search_path = soc, public;

CREATE OR REPLACE VIEW v_site_kpi AS
SELECT site_id,
       count(*)::bigint                                        AS n,
       sum((verdict = 'false_positive')::int)::bigint          AS fp,
       sum(extract(epoch FROM acknowledged_at - created_at) / 60)::float8 AS ack_sum,
       count(acknowledged_at)::bigint                          AS ack_n
  FROM incident GROUP BY site_id;

CREATE OR REPLACE VIEW v_site_ioc_set AS
SELECT DISTINCT ioc_id FROM incident_ioc;

GRANT SELECT ON v_site_kpi, v_site_ioc_set TO fdw_reader;
