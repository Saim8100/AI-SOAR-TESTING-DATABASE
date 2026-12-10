-- =====================================================================================
-- Secondary indexes, added by experiment E01 *after* measuring the un-indexed baseline.
-- Each one is justified by a query in experiments/e01_query_optimization.py.
-- =====================================================================================
SET search_path = soc, public;

-- Q1 analyst timeline: alerts for one asset, newest first (partition-local btree).
CREATE INDEX IF NOT EXISTS alert_asset_time_idx ON alert (asset_id, event_time DESC);
-- Q2 threat hunt inside JSONB payloads (containment queries @>).
CREATE INDEX IF NOT EXISTS alert_payload_gin ON alert USING gin (payload jsonb_path_ops);
-- Q3 time-window scans on an append-mostly table: tiny BRIN instead of a big btree.
CREATE INDEX IF NOT EXISTS alert_event_time_brin ON alert USING brin (event_time)
    WITH (pages_per_range = 32);
-- Q4 open-incident queue: partial index only covers the small 'live' part of the table.
CREATE INDEX IF NOT EXISTS incident_open_queue_idx ON incident (tenant_id, risk_score DESC)
    WHERE status IN ('new', 'triaged');
-- Correlation lookup used by ingest_alert() for every new alert.
CREATE INDEX IF NOT EXISTS incident_correlation_idx
    ON incident (asset_id, category, first_alert_at DESC) WHERE status IN ('new', 'triaged');
-- Q5 audit search by entity.
CREATE INDEX IF NOT EXISTS audit_entity_idx ON audit_log (entity_type, entity_id, occurred_at);
-- Q6 regional report: covering index so the aggregate can use an index-only scan.
CREATE INDEX IF NOT EXISTS incident_report_idx
    ON incident (created_at) INCLUDE (site_id, verdict, acknowledged_at, contained_at);
-- Foreign keys PostgreSQL does not index automatically.
CREATE INDEX IF NOT EXISTS alert_incident_idx ON alert (incident_id) WHERE incident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS response_action_incident_idx ON response_action (incident_id);
CREATE INDEX IF NOT EXISTS evidence_incident_idx ON evidence (incident_id);
CREATE INDEX IF NOT EXISTS incident_ioc_ioc_idx ON incident_ioc (ioc_id);
CREATE INDEX IF NOT EXISTS outbox_unpublished_idx ON outbox_event (created_at)
    WHERE published_at IS NULL;
ANALYZE;
