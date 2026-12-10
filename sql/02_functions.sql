-- =====================================================================================
-- Partitions, triggers, stored procedures and views (identical on every site node)
-- =====================================================================================
SET search_path = soc, public;

-- Monthly range partitions for the alert stream + default catch-all for very late data.
CREATE TABLE alert_2026_09 PARTITION OF alert FOR VALUES FROM ('2026-09-01') TO ('2026-10-01');
CREATE TABLE alert_2026_10 PARTITION OF alert FOR VALUES FROM ('2026-10-01') TO ('2026-11-01');
CREATE TABLE alert_2026_11 PARTITION OF alert FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE alert_2026_12 PARTITION OF alert FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE alert_default PARTITION OF alert DEFAULT;

ALTER TABLE alert ADD CONSTRAINT alert_incident_fk
    FOREIGN KEY (incident_id) REFERENCES incident (incident_id);

-- ---------- Audit log: append-only + tamper-evident hash chain ----------------------
CREATE FUNCTION audit_hash(p_prev bytea, p_id bigint, p_at timestamptz, p_actor text,
                           p_action text, p_etype text, p_eid bigint, p_details jsonb)
RETURNS bytea LANGUAGE sql IMMUTABLE AS $$
    SELECT digest(coalesce(p_prev, ''::bytea)
                  || convert_to(concat_ws('|', p_id, to_char(p_at AT TIME ZONE 'UTC',
                        'YYYY-MM-DD"T"HH24:MI:SS.US'), p_actor, p_action, p_etype, p_eid,
                        p_details::text), 'UTF8'), 'sha256')
$$;

CREATE FUNCTION audit_chain_trg() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Serialize writers so the chain is linear (audit writes are low-rate business events).
    PERFORM pg_advisory_xact_lock(hashtext('soc.audit_log.chain'));
    IF NEW.audit_id IS NULL THEN
        NEW.audit_id := nextval('audit_id_seq');
    END IF;
    SELECT row_hash INTO NEW.prev_hash FROM audit_log ORDER BY audit_id DESC LIMIT 1;
    NEW.row_hash := audit_hash(NEW.prev_hash, NEW.audit_id, NEW.occurred_at, NEW.actor,
                               NEW.action, NEW.entity_type, NEW.entity_id, NEW.details);
    RETURN NEW;
END $$;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_chain_trg();

CREATE FUNCTION audit_immutable_trg() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only (% blocked)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_immutable_trg();

-- Used once after bulk COPY (triggers disabled during the load).
CREATE PROCEDURE rebuild_audit_chain() LANGUAGE plpgsql AS $$
DECLARE r record; prev bytea := NULL; h bytea;
BEGIN
    ALTER TABLE audit_log DISABLE TRIGGER audit_no_update;
    FOR r IN SELECT * FROM audit_log ORDER BY audit_id LOOP
        h := audit_hash(prev, r.audit_id, r.occurred_at, r.actor, r.action,
                        r.entity_type, r.entity_id, r.details);
        UPDATE audit_log SET prev_hash = prev, row_hash = h WHERE audit_id = r.audit_id;
        prev := h;
    END LOOP;
    ALTER TABLE audit_log ENABLE TRIGGER audit_no_update;
END $$;

-- Returns the first audit_id whose hash does not match, or NULL if the chain is intact.
CREATE FUNCTION verify_audit_chain() RETURNS bigint LANGUAGE plpgsql STABLE AS $$
DECLARE r record; prev bytea := NULL;
BEGIN
    FOR r IN SELECT * FROM audit_log ORDER BY audit_id LOOP
        IF r.prev_hash IS DISTINCT FROM prev
           OR r.row_hash <> audit_hash(prev, r.audit_id, r.occurred_at, r.actor, r.action,
                                       r.entity_type, r.entity_id, r.details) THEN
            RETURN r.audit_id;
        END IF;
        prev := r.row_hash;
    END LOOP;
    RETURN NULL;
END $$;

CREATE FUNCTION write_audit(p_actor text, p_action text, p_etype text, p_eid bigint,
                            p_details jsonb DEFAULT '{}') RETURNS void
LANGUAGE sql AS $$
    INSERT INTO audit_log (site_id, occurred_at, actor, action, entity_type, entity_id, details)
    SELECT site_id, clock_timestamp(), p_actor, p_action, p_etype, p_eid, p_details
    FROM node_identity
$$;

-- ---------- Ingestion: dedup + rule-based correlation --------------------------------
-- Returns the stored alert id and whether this delivery was a duplicate.
CREATE FUNCTION ingest_alert(p_tenant integer, p_asset bigint, p_source text,
                             p_source_ref text, p_event_time timestamptz,
                             p_severity severity_t, p_category text, p_payload jsonb,
                             OUT alert_id bigint, OUT is_duplicate boolean,
                             OUT incident_id bigint)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
    v_hash bytea := digest(p_source || ':' || p_source_ref, 'sha256');
    v_site smallint;
    v_new_id bigint := nextval('alert_id_seq');
BEGIN
    INSERT INTO alert_dedup (tenant_id, dedup_hash, alert_id)
    VALUES (p_tenant, v_hash, v_new_id)
    ON CONFLICT (tenant_id, dedup_hash)
        DO UPDATE SET duplicate_count = alert_dedup.duplicate_count + 1
    RETURNING alert_dedup.alert_id, (xmax <> 0) INTO alert_id, is_duplicate;

    IF is_duplicate THEN
        incident_id := NULL;
        RETURN;
    END IF;

    SELECT site_id INTO v_site FROM node_identity;

    -- Correlate: join an open incident on the same asset+category within 1 hour, otherwise
    -- open a new incident for high/critical alerts. The advisory lock serialises correlation
    -- per (asset, category) so two concurrent alerts cannot open two incidents.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_asset::text || ':' || p_category, 0));
    SELECT i.incident_id INTO incident_id
      FROM incident i
     WHERE i.asset_id = p_asset AND i.category = p_category
       AND i.status IN ('new', 'triaged')
       AND i.first_alert_at > p_event_time - interval '1 hour'
     ORDER BY i.first_alert_at DESC
     LIMIT 1;

    IF incident_id IS NULL AND p_severity IN ('high', 'critical') THEN
        INSERT INTO incident (incident_id, tenant_id, site_id, asset_id, title, category,
                              severity, risk_score, created_at, first_alert_at)
        SELECT nextval('incident_id_seq'), p_tenant, v_site, p_asset,
               p_category || ' on ' || a.hostname, p_category, p_severity,
               least(100, a.criticality * 12 + CASE p_severity WHEN 'critical' THEN 40
                                                               ELSE 25 END),
               clock_timestamp(), p_event_time
          FROM asset a WHERE a.asset_id = p_asset
        RETURNING incident.incident_id INTO incident_id;
    END IF;

    INSERT INTO alert (alert_id, tenant_id, site_id, asset_id, source, source_ref,
                       event_time, severity, category, incident_id, payload)
    VALUES (v_new_id, p_tenant, v_site, p_asset, p_source, p_source_ref,
            p_event_time, p_severity, p_category, incident_id, p_payload);
END $$;

-- ---------- Incident ownership --------------------------------------------------------
-- Atomic compare-and-set: succeeds only if nobody owns the incident yet and the analyst
-- belongs to this site. Returns true if this analyst won the claim.
CREATE FUNCTION claim_incident(p_incident bigint, p_analyst integer) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE v_ok boolean;
BEGIN
    UPDATE incident i
       SET owner_analyst_id = p_analyst,
           acknowledged_at  = clock_timestamp(),
           status  = 'triaged',
           version = i.version + 1
      FROM analyst a
     WHERE i.incident_id = p_incident
       AND i.owner_analyst_id IS NULL
       AND a.analyst_id = p_analyst AND a.site_id = i.site_id AND a.active;
    v_ok := FOUND;
    IF v_ok THEN
        PERFORM write_audit('analyst:' || p_analyst, 'claim', 'incident', p_incident);
    END IF;
    RETURN v_ok;
END $$;

-- ---------- Idempotent containment request ------------------------------------------
-- 1) Same idempotency key -> return the original action (safe client retries).
-- 2) Another live action of the same type on the same asset -> return that one.
-- 3) If other sites must coordinate, the action waits in 'pending_coordination'.
CREATE FUNCTION request_containment(p_incident bigint, p_type action_type_t, p_target text,
                                    p_idem_key text, p_requested_by integer,
                                    p_requires_sites smallint[] DEFAULT '{}',
                                    OUT action_id bigint, OUT created boolean,
                                    OUT status action_status_t)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE v_asset bigint; v_site smallint;
BEGIN
    SELECT ra.action_id, false, ra.status INTO action_id, created, status
      FROM response_action ra WHERE ra.idempotency_key = p_idem_key;
    IF FOUND THEN RETURN; END IF;

    SELECT i.asset_id, i.site_id INTO v_asset, v_site
      FROM incident i WHERE i.incident_id = p_incident;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'incident % not on this site', p_incident USING ERRCODE = 'no_data_found';
    END IF;

    BEGIN
        INSERT INTO response_action (action_id, incident_id, site_id, asset_id, action_type,
                                     target, idempotency_key, status, requested_by,
                                     requires_sites, requested_at)
        VALUES (nextval('action_id_seq'), p_incident, v_site, v_asset, p_type, p_target,
                p_idem_key,
                CASE WHEN cardinality(p_requires_sites) > 0 THEN 'pending_coordination'
                     ELSE 'requested' END::action_status_t,
                p_requested_by, p_requires_sites, clock_timestamp())
        RETURNING response_action.action_id, true, response_action.status
             INTO action_id, created, status;
        PERFORM write_audit('analyst:' || p_requested_by, 'request_' || p_type,
                            'response_action', action_id,
                            jsonb_build_object('incident', p_incident, 'key', p_idem_key));
    EXCEPTION WHEN unique_violation THEN
        -- Lost the race: someone else holds the live action (or the same key).
        SELECT ra.action_id, false, ra.status INTO action_id, created, status
          FROM response_action ra
         WHERE ra.idempotency_key = p_idem_key
            OR (ra.asset_id = v_asset AND ra.action_type = p_type
                AND ra.status IN ('requested', 'approved', 'pending_coordination'))
         LIMIT 1;
    END;
END $$;

-- Four-eyes approval + dry-run "execution" + outbox event, all in one transaction.
CREATE FUNCTION approve_and_simulate(p_action bigint, p_approver integer) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE r response_action%ROWTYPE; v_iocs jsonb;
BEGIN
    UPDATE response_action
       SET status = 'simulated', approved_by = p_approver, executed_at = clock_timestamp()
     WHERE action_id = p_action AND status = 'requested' AND requested_by <> p_approver
    RETURNING * INTO r;
    IF NOT FOUND THEN RETURN false; END IF;

    UPDATE incident SET status = 'contained', contained_at = clock_timestamp(),
                        verdict = 'true_positive', version = version + 1
     WHERE incident_id = r.incident_id AND status IN ('new', 'triaged');

    SELECT coalesce(jsonb_agg(jsonb_build_object('ioc_id', s.ioc_id, 'type', s.ioc_type,
                                                 'value', s.value)), '[]')
      INTO v_iocs
      FROM incident_ioc ii JOIN ioc_shared s USING (ioc_id)
     WHERE ii.incident_id = r.incident_id;

    INSERT INTO outbox_event (site_id, aggregate_type, aggregate_id, event_type, payload)
    SELECT r.site_id, 'incident', r.incident_id, 'containment_approved',
           jsonb_build_object('incident_id', r.incident_id, 'site_id', r.site_id,
                              'tenant_id', i.tenant_id, 'category', i.category,
                              'severity', i.severity, 'asset_id', r.asset_id,
                              'asset_criticality', a.criticality,
                              'action', r.action_type, 'iocs', v_iocs)
      FROM incident i JOIN asset a ON a.asset_id = i.asset_id
     WHERE i.incident_id = r.incident_id;

    PERFORM write_audit('analyst:' || p_approver, 'approve_simulate', 'response_action',
                        p_action, jsonb_build_object('dry_run', true));
    RETURN true;
END $$;

-- ---------- AI claim verification against evidence and hashes ----------------------
-- grounded:      cited evidence exists, belongs to the same incident, stored hash matches
--                the recomputed hash of the raw payload, and matches the hash the AI cited.
-- contradicted:  cited evidence is from another incident, does not exist, or any hash
--                mismatches (fabricated or tampered evidence).
-- unverifiable:  the claim cites no evidence at all.
CREATE FUNCTION verify_ai_claim(p_validation bigint) RETURNS claim_state_t
LANGUAGE plpgsql AS $$
DECLARE v ai_validation%ROWTYPE; e evidence%ROWTYPE; v_raw text; v_state claim_state_t;
BEGIN
    SELECT * INTO v FROM ai_validation WHERE validation_id = p_validation FOR UPDATE;
    IF v.cited_evidence_id IS NULL THEN
        v_state := 'unverifiable';
    ELSE
        SELECT * INTO e FROM evidence WHERE evidence_id = v.cited_evidence_id;
        SELECT raw_content INTO v_raw FROM evidence_payload
         WHERE evidence_id = v.cited_evidence_id;
        IF e.evidence_id IS NULL OR e.incident_id <> v.incident_id
           OR v_raw IS NULL
           OR digest(v_raw, 'sha256') <> e.sha256
           OR v.claimed_sha256 IS DISTINCT FROM e.sha256 THEN
            v_state := 'contradicted';
        ELSE
            v_state := 'grounded';
        END IF;
    END IF;
    UPDATE ai_validation SET claim_state = v_state, verified_at = clock_timestamp()
     WHERE validation_id = p_validation;
    RETURN v_state;
END $$;

-- ---------- Sanitized views (the only objects remote sites may read) ----------------
CREATE VIEW v_incident_summary AS
SELECT i.incident_id, i.site_id, i.tenant_id, i.category, i.severity, i.risk_score,
       i.status, i.verdict, i.created_at, i.acknowledged_at, i.contained_at, i.closed_at,
       a.criticality AS asset_criticality
  FROM incident i JOIN asset a USING (asset_id);

CREATE VIEW v_incident_ioc AS
SELECT ii.incident_id, s.ioc_id, s.ioc_type, s.value
  FROM incident_ioc ii JOIN ioc_shared s USING (ioc_id);

-- Power BI-ready regional report: response times and false-positive rate.
CREATE VIEW v_incident_metrics AS
SELECT s.site_code, t.name AS tenant, i.category, i.severity, i.verdict,
       date_trunc('day', i.created_at) AS day,
       extract(epoch FROM i.acknowledged_at - i.created_at) / 60 AS mtta_minutes,
       extract(epoch FROM i.contained_at   - i.created_at) / 60 AS mttc_minutes,
       (i.verdict = 'false_positive') AS is_false_positive
  FROM incident i JOIN site s USING (site_id) JOIN tenant t USING (tenant_id);
