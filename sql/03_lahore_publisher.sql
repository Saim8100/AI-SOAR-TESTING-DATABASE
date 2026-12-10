-- =====================================================================================
-- Lahore (head SOC) only: sanitize + publish shared IOCs and reference data.
-- threat_indicator keeps private context (source_context, source_feed); only sanitized,
-- 'shared' rows are copied into ioc_shared, and only ioc_shared is replicated.
-- =====================================================================================
SET search_path = soc, public;

CREATE FUNCTION share_ioc_trg() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.sharing_level = 'shared' THEN
        INSERT INTO ioc_shared (ioc_id, ioc_type, value, confidence, first_seen)
        VALUES (NEW.ioc_id, NEW.ioc_type, NEW.value, NEW.confidence, NEW.first_seen)
        ON CONFLICT (ioc_id) DO UPDATE
            SET confidence = EXCLUDED.confidence, published_at = clock_timestamp();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER share_ioc AFTER INSERT OR UPDATE ON threat_indicator
    FOR EACH ROW EXECUTE FUNCTION share_ioc_trg();

CREATE PUBLICATION pub_reference FOR TABLE site, tenant, analyst;
CREATE PUBLICATION pub_ioc FOR TABLE ioc_shared;
