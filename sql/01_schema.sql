-- =====================================================================================
-- AI-SOAR Distributed SOC database: schema (identical DDL on every site node)
-- Each node only stores rows for its own site (horizontal fragmentation); the predicate
-- is enforced by CHECK (site_id = <node site>) constraints added by 05_fragment.sql.
-- Normalized to 3NF: reference data (site, tenant, analyst) is separate from facts.
-- =====================================================================================
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;

DROP SCHEMA IF EXISTS soc CASCADE;
CREATE SCHEMA soc;
SET search_path = soc, public;

-- ---------- Enumerated domains ------------------------------------------------------
CREATE TYPE severity_t        AS ENUM ('info', 'low', 'medium', 'high', 'critical');
CREATE TYPE incident_status_t AS ENUM ('new', 'triaged', 'contained', 'closed');
CREATE TYPE verdict_t         AS ENUM ('undetermined', 'true_positive', 'false_positive');
CREATE TYPE action_type_t     AS ENUM ('isolate_host', 'block_ip', 'disable_user',
                                       'kill_process', 'quarantine_file');
CREATE TYPE action_status_t   AS ENUM ('requested', 'approved', 'simulated', 'rejected',
                                       'pending_coordination', 'cancelled');
CREATE TYPE claim_state_t     AS ENUM ('grounded', 'contradicted', 'unverifiable');
CREATE TYPE ioc_type_t        AS ENUM ('ipv4', 'domain', 'sha256', 'url');

-- ---------- Node identity (one row; tells code which fragment it is on) --------------
CREATE TABLE node_identity (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    site_id    smallint NOT NULL,
    site_code  char(3)  NOT NULL
);

-- ---------- Reference data (owned by Lahore, replicated to all nodes) ----------------
CREATE TABLE site (
    site_id    smallint PRIMARY KEY,
    site_code  char(3)  NOT NULL UNIQUE,              -- LHR / KHI / DXB
    name       text     NOT NULL,
    region     text     NOT NULL,
    timezone   text     NOT NULL,
    data_residency_restricted boolean NOT NULL DEFAULT false
);

CREATE TABLE tenant (
    tenant_id  integer  PRIMARY KEY,
    site_id    smallint NOT NULL REFERENCES site,      -- owning SOC
    name       text     NOT NULL UNIQUE,
    sector     text     NOT NULL,
    sla_minutes integer NOT NULL CHECK (sla_minutes > 0)
);

CREATE TABLE analyst (
    analyst_id integer  PRIMARY KEY,
    site_id    smallint NOT NULL REFERENCES site,
    full_name  text     NOT NULL,
    tier       smallint NOT NULL CHECK (tier BETWEEN 1 AND 3),
    active     boolean  NOT NULL DEFAULT true
);

-- ---------- Shared, sanitized threat indicators (published by Lahore) --------------
-- Lahore keeps the full threat_indicator table (with private source context);
-- only sanitized, shareable columns/rows are copied into ioc_shared and replicated.
CREATE TABLE threat_indicator (               -- populated on Lahore only
    ioc_id       bigint PRIMARY KEY,
    ioc_type     ioc_type_t NOT NULL,
    value        text NOT NULL,
    confidence   smallint NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    sharing_level text NOT NULL CHECK (sharing_level IN ('shared', 'restricted')),
    source_feed  text NOT NULL,
    source_context text,                     -- sensitive (analyst notes, client names)
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    UNIQUE (ioc_type, value)
);

CREATE TABLE ioc_shared (                    -- replicated Lahore -> Karachi, Dubai
    ioc_id      bigint PRIMARY KEY,
    ioc_type    ioc_type_t NOT NULL,
    value       text NOT NULL,
    confidence  smallint NOT NULL,
    first_seen  timestamptz NOT NULL,
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (ioc_type, value)
);

-- ---------- Site-local fragments ------------------------------------------------------
CREATE TABLE asset (
    asset_id    bigint PRIMARY KEY,
    tenant_id   integer  NOT NULL REFERENCES tenant,
    site_id     smallint NOT NULL REFERENCES site,
    hostname    text     NOT NULL,
    ip_address  inet     NOT NULL,
    os_family   text     NOT NULL,
    criticality smallint NOT NULL CHECK (criticality BETWEEN 1 AND 5),
    UNIQUE (tenant_id, hostname)
);

-- Dedup registry: unique per tenant across all time (alert table is partitioned by time,
-- and a partitioned unique key would have to include event_time, which defeats dedup of
-- late duplicates). Insert here first; only the winner inserts into alert.
CREATE TABLE alert_dedup (
    tenant_id   integer NOT NULL,
    dedup_hash  bytea   NOT NULL,                   -- sha256(source, source_ref)
    alert_id    bigint  NOT NULL,
    first_ingested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    duplicate_count integer NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, dedup_hash)
);

CREATE SEQUENCE alert_id_seq;                        -- START set per node in 05_fragment.sql

CREATE TABLE alert (
    alert_id    bigint      NOT NULL DEFAULT nextval('alert_id_seq'),
    tenant_id   integer     NOT NULL REFERENCES tenant,
    site_id     smallint    NOT NULL REFERENCES site,
    asset_id    bigint      NOT NULL REFERENCES asset,
    source      text        NOT NULL CHECK (source IN ('wazuh', 'suricata', 'firewall')),
    source_ref  text        NOT NULL,                -- id given by the sensor
    event_time  timestamptz NOT NULL,                -- when it happened
    ingested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    severity    severity_t  NOT NULL,
    category    text        NOT NULL,
    incident_id bigint,                              -- set by correlation
    payload     jsonb       NOT NULL,
    PRIMARY KEY (alert_id, event_time)
) PARTITION BY RANGE (event_time);

CREATE TABLE incident (
    incident_id   bigint      PRIMARY KEY,
    tenant_id     integer     NOT NULL REFERENCES tenant,
    site_id       smallint    NOT NULL REFERENCES site,
    asset_id      bigint      NOT NULL REFERENCES asset,
    title         text        NOT NULL,
    category      text        NOT NULL,
    severity      severity_t  NOT NULL,
    risk_score    numeric(5,2) NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    status        incident_status_t NOT NULL DEFAULT 'new',
    verdict       verdict_t   NOT NULL DEFAULT 'undetermined',
    owner_analyst_id integer  REFERENCES analyst,
    version       integer     NOT NULL DEFAULT 1,     -- optimistic concurrency token
    created_at    timestamptz NOT NULL,
    first_alert_at timestamptz NOT NULL,
    acknowledged_at timestamptz,
    contained_at  timestamptz,
    closed_at     timestamptz,
    CHECK (owner_analyst_id IS NOT NULL OR acknowledged_at IS NULL),
    CHECK (contained_at IS NULL OR contained_at >= created_at),
    CHECK (closed_at IS NULL OR closed_at >= created_at)
);
CREATE SEQUENCE incident_id_seq;

CREATE TABLE incident_ioc (                          -- junction: incident <-> shared IOC
    incident_id bigint NOT NULL REFERENCES incident ON DELETE CASCADE,
    ioc_id      bigint NOT NULL REFERENCES ioc_shared,
    PRIMARY KEY (incident_id, ioc_id)
);

CREATE TABLE response_action (
    action_id       bigint PRIMARY KEY,
    incident_id     bigint NOT NULL REFERENCES incident,
    site_id         smallint NOT NULL REFERENCES site,
    asset_id        bigint NOT NULL REFERENCES asset,
    action_type     action_type_t NOT NULL,
    target          text NOT NULL,
    idempotency_key text NOT NULL UNIQUE,              -- client-supplied; retries are safe
    status          action_status_t NOT NULL DEFAULT 'requested',
    requested_by    integer NOT NULL REFERENCES analyst,
    approved_by     integer REFERENCES analyst,
    requires_sites  smallint[] NOT NULL DEFAULT '{}',  -- other sites that must coordinate
    dry_run         boolean NOT NULL DEFAULT true CHECK (dry_run),  -- never real containment
    requested_at    timestamptz NOT NULL,
    executed_at     timestamptz,
    CHECK (approved_by IS NULL OR approved_by <> requested_by)       -- four-eyes rule
);
CREATE SEQUENCE action_id_seq;
-- At most one live containment of a given type per asset: duplicate requests racing for
-- the same host cannot both succeed.
CREATE UNIQUE INDEX response_action_one_active
    ON response_action (asset_id, action_type)
    WHERE status IN ('requested', 'approved', 'pending_coordination');

-- Evidence: metadata (shareable) vertically separated from raw payload (restricted).
CREATE TABLE evidence (
    evidence_id   bigint PRIMARY KEY,
    incident_id   bigint NOT NULL REFERENCES incident ON DELETE CASCADE,
    site_id       smallint NOT NULL REFERENCES site,
    evidence_type text   NOT NULL CHECK (evidence_type IN ('pcap_summary', 'process_tree',
                                         'log_excerpt', 'file_hash', 'netflow')),
    sha256        bytea  NOT NULL CHECK (octet_length(sha256) = 32),
    size_bytes    integer NOT NULL CHECK (size_bytes >= 0),
    collected_at  timestamptz NOT NULL
);
CREATE TABLE evidence_payload (                      -- vertical fragment, never leaves site
    evidence_id   bigint PRIMARY KEY REFERENCES evidence ON DELETE CASCADE,
    classification text NOT NULL DEFAULT 'restricted',
    raw_content   text NOT NULL
);

-- Mock AI recommendations: each claim cites evidence and the hash it believes it saw.
CREATE TABLE ai_validation (
    validation_id     bigint PRIMARY KEY,
    incident_id       bigint NOT NULL REFERENCES incident ON DELETE CASCADE,
    site_id           smallint NOT NULL REFERENCES site,
    model_name        text NOT NULL,
    claim_text        text NOT NULL,
    cited_evidence_id bigint REFERENCES evidence,
    claimed_sha256    bytea,
    self_confidence   numeric(3,2) NOT NULL CHECK (self_confidence BETWEEN 0 AND 1),
    claim_state       claim_state_t,                   -- NULL until verified
    verified_at       timestamptz,
    created_at        timestamptz NOT NULL
);

-- Append-only, hash-chained audit log.
CREATE TABLE audit_log (
    audit_id    bigint PRIMARY KEY,
    site_id     smallint NOT NULL REFERENCES site,
    occurred_at timestamptz NOT NULL,
    actor       text NOT NULL,
    action      text NOT NULL,
    entity_type text NOT NULL,
    entity_id   bigint NOT NULL,
    details     jsonb NOT NULL DEFAULT '{}',
    prev_hash   bytea,
    row_hash    bytea
);
CREATE SEQUENCE audit_id_seq;

-- Transactional outbox: written in the same transaction as the business change,
-- relayed to Neo4j by an idempotent consumer.
CREATE TABLE outbox_event (
    event_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    site_id      smallint NOT NULL REFERENCES site,
    aggregate_type text NOT NULL,
    aggregate_id bigint NOT NULL,
    event_type   text NOT NULL,
    payload      jsonb NOT NULL,                       -- sanitized only
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    published_at timestamptz,
    attempts     integer NOT NULL DEFAULT 0
);

-- Cross-site escalation: durable request (sender side) + idempotent inbox (receiver side).
CREATE TABLE escalation_request (
    request_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id  bigint NOT NULL REFERENCES incident,
    from_site    smallint NOT NULL REFERENCES site,
    to_site      smallint NOT NULL REFERENCES site,
    reason       text NOT NULL,
    summary      jsonb NOT NULL,                       -- sanitized incident summary
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'acked', 'failed')),
    attempts     integer NOT NULL DEFAULT 0,
    last_error   text,
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    acked_at     timestamptz,
    CHECK (from_site <> to_site)
);
CREATE TABLE escalation_inbox (
    request_id   uuid PRIMARY KEY,                     -- same id => exactly-once receipt
    from_site    smallint NOT NULL REFERENCES site,
    incident_ref bigint NOT NULL,
    summary      jsonb NOT NULL,
    received_at  timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Coordinator decision log for two-phase commit recovery (used on the coordinating node).
CREATE TABLE coordinator_log (
    gid          text PRIMARY KEY,                     -- global transaction id
    participants smallint[] NOT NULL,
    decision     text NOT NULL CHECK (decision IN ('commit', 'abort')),
    decided_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz
);
