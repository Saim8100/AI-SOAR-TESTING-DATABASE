"""E08 - Transactional outbox -> Neo4j, idempotent relay, Neo4j CRUD and traversals.

Graph model (sanitized, approved relationships only):
  (:Site)<-[:AT_SITE]-(:Incident)-[:ON_ASSET]->(:Asset)-[:OWNED_BY]->(:Tenant)
  (:Incident)-[:INDICATES]->(:IOC)
  (:Event {id})   processed outbox event ids (consumer-side idempotency record)
Steps: relay all pending events from the 3 sites -> replay 1,000 already-delivered events
(counts must not change) -> CRUD demo -> traversals, compared with SQL where meaningful.
"""

from __future__ import annotations

import json
import time
import uuid

from neo4j import GraphDatabase

from src.common import NEO4J_BOLT_PORT, SITES, connect, load_secrets, save_result

BATCH = 500

CYPHER_APPLY = """
UNWIND $events AS ev
MERGE (e:Event {id: ev.event_id})
  ON CREATE SET e.first_seen = datetime(), e.batch = $batch
  ON MATCH  SET e.replays = coalesce(e.replays, 0) + 1
WITH ev, e WHERE e.batch = $batch          // already-applied events stop here
MERGE (s:Site {site_id: ev.p.site_id})
MERGE (t:Tenant {tenant_id: ev.p.tenant_id})
MERGE (a:Asset {asset_id: ev.p.asset_id}) SET a.criticality = ev.p.asset_criticality
MERGE (a)-[:OWNED_BY]->(t)
MERGE (i:Incident {incident_id: ev.p.incident_id})
  SET i.category = ev.p.category, i.severity = ev.p.severity, i.technique = ev.p.technique
MERGE (i)-[:AT_SITE]->(s)
MERGE (i)-[:ON_ASSET]->(a)
WITH i, ev
UNWIND ev.p.iocs AS x
MERGE (o:IOC {key: x.type + ':' + x.value}) SET o.type = x.type, o.value = x.value
MERGE (i)-[:INDICATES]->(o)
"""


def driver():
    return GraphDatabase.driver(f"bolt://127.0.0.1:{NEO4J_BOLT_PORT}",
                                auth=("neo4j", load_secrets()["NEO4J_PASSWORD"]))


def ensure_schema(drv) -> None:
    with drv.session() as s:
        for q in ("CREATE CONSTRAINT event_id IF NOT EXISTS FOR (e:Event) REQUIRE e.id IS UNIQUE",
                  "CREATE CONSTRAINT incident_id IF NOT EXISTS FOR (i:Incident) REQUIRE i.incident_id IS UNIQUE",
                  "CREATE CONSTRAINT asset_id IF NOT EXISTS FOR (a:Asset) REQUIRE a.asset_id IS UNIQUE",
                  "CREATE CONSTRAINT ioc_key IF NOT EXISTS FOR (o:IOC) REQUIRE o.key IS UNIQUE",
                  "CREATE CONSTRAINT site_id IF NOT EXISTS FOR (s:Site) REQUIRE s.site_id IS UNIQUE",
                  "CREATE CONSTRAINT tenant_id IF NOT EXISTS FOR (t:Tenant) REQUIRE t.tenant_id IS UNIQUE"):
            s.run(q).consume()


def relay_site(drv, site, limit: int | None = None) -> int:
    """Relay pending events for one site. Postgres rows are locked (SKIP LOCKED) and only
    marked published after Neo4j committed -> at-least-once delivery; the MERGE on Event.id
    makes re-delivery harmless (effectively-once)."""
    sent = 0
    with connect(site, autocommit=False) as c:
        while limit is None or sent < limit:
            rows = c.execute("""SELECT event_id::text, payload FROM outbox_event
                 WHERE published_at IS NULL ORDER BY created_at
                 LIMIT %s FOR UPDATE SKIP LOCKED""", (BATCH,)).fetchall()
            if not rows:
                break
            events = [{"event_id": r[0], "p": r[1]} for r in rows]
            batch = uuid.uuid4().hex
            with drv.session() as s:
                s.execute_write(lambda tx: tx.run(CYPHER_APPLY, events=events,
                                                  batch=batch).consume())
            c.execute("UPDATE outbox_event SET published_at = now(), attempts = attempts + 1 "
                      "WHERE event_id = ANY(%s::uuid[])", ([e["event_id"] for e in events],))
            c.commit()
            sent += len(rows)
    return sent


def graph_counts(drv) -> dict:
    with drv.session() as s:
        nodes = {r["l"]: r["n"] for r in s.run(
            "MATCH (n) UNWIND labels(n) AS l RETURN l, count(*) AS n")}
        rels = {r["t"]: r["n"] for r in s.run(
            "MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS n")}
    return {"nodes": nodes, "relationships": rels}


def timed_query(drv, q: str, **params) -> tuple[float, list]:
    with drv.session() as s:
        s.run(q, **params).consume()            # warm-up
        t0 = time.perf_counter()
        rows = [r.data() for r in s.run(q, **params)]
    return round((time.perf_counter() - t0) * 1000, 1), rows


def main() -> None:
    drv = driver()
    with drv.session() as s:
        s.run("MATCH (n) DETACH DELETE n").consume()
    ensure_schema(drv)
    for site in SITES.values():                 # fresh run: mark every event pending again
        with connect(site) as c:
            c.execute("UPDATE outbox_event SET published_at = NULL, attempts = 0 "
                      "WHERE aggregate_type = 'incident'")
    res: dict = {}
    t0 = time.perf_counter()
    per_site = {code: relay_site(drv, s) for code, s in SITES.items()}
    elapsed = time.perf_counter() - t0
    res["relay"] = {"events_per_site": per_site, "total": sum(per_site.values()),
                    "seconds": round(elapsed, 2),
                    "events_per_s": round(sum(per_site.values()) / elapsed, 1)}
    res["graph_after_relay"] = graph_counts(drv)

    # idempotency: re-deliver 1,000 already-applied events
    with connect(SITES["LHR"]) as c:
        c.execute("""UPDATE outbox_event SET published_at = NULL WHERE event_id IN
                     (SELECT event_id FROM outbox_event ORDER BY created_at LIMIT 1000)""")
    replayed = relay_site(drv, SITES["LHR"])
    after = graph_counts(drv)
    res["idempotent_replay"] = {"replayed_events": replayed,
                                "graph_unchanged": after == res["graph_after_relay"]}

    # CRUD
    crud = {}
    with drv.session() as s:
        crud["create"] = s.run("CREATE (i:Incident {incident_id: -1, category: 'crud_demo', "
                               "severity: 'low'}) RETURN i.incident_id AS id").single()["id"]
        crud["read"] = s.run("MATCH (i:Incident {incident_id: -1}) RETURN i.category AS c"
                             ).single()["c"]
        crud["update"] = s.run("MATCH (i:Incident {incident_id: -1}) SET i.severity = 'high' "
                               "RETURN i.severity AS s").single()["s"]
        crud["delete"] = s.run("MATCH (i:Incident {incident_id: -1}) DETACH DELETE i "
                               "RETURN count(*) AS n").single()["n"]
    res["crud"] = crud

    # traversals
    t = {}
    # tuned versions: aggregate per IOC / collect DISTINCT before the next expansion, so the
    # hub IOC (1000+ incidents) does not explode into incident-pair paths
    t["T1 tuned: IOCs linking incidents at 2+ sites"] = timed_query(drv, """
        MATCH (o:IOC)<-[:INDICATES]-(i:Incident)-[:AT_SITE]->(s:Site)
        WITH o, count(DISTINCT s) AS sites, count(DISTINCT i) AS incidents,
             collect(DISTINCT s.site_id) AS site_ids
        WHERE sites >= 2
        RETURN o.value AS ioc, incidents, site_ids ORDER BY incidents DESC LIMIT 10""")
    t["T1 naive: IOCs linking incidents at 2+ sites"] = timed_query(drv, """
        MATCH (s1:Site)<-[:AT_SITE]-(i1:Incident)-[:INDICATES]->(o:IOC)
              <-[:INDICATES]-(i2:Incident)-[:AT_SITE]->(s2:Site)
        WHERE s1.site_id < s2.site_id
        RETURN o.value AS ioc, count(DISTINCT i1) + count(DISTINCT i2) AS incidents,
               collect(DISTINCT s1.site_id) + collect(DISTINCT s2.site_id) AS sites
        ORDER BY incidents DESC LIMIT 10""")
    with drv.session() as s:
        top_ioc = s.run("MATCH (o:IOC)<-[:INDICATES]-(i) RETURN o.key AS k, count(i) AS n "
                        "ORDER BY n DESC LIMIT 1").single()["k"]
        crit_asset = s.run("MATCH (a:Asset)<-[:ON_ASSET]-(:Incident)-[:INDICATES]->(:IOC {key: $k}) "
                           "RETURN a.asset_id AS a LIMIT 1", k=top_ioc).single()["a"]
    t["T2 tuned: blast radius within 4 hops of the most common IOC"] = timed_query(drv, """
        MATCH (o:IOC {key: $k})<-[:INDICATES]-(:Incident)-[:ON_ASSET]->(a:Asset)
        WITH collect(DISTINCT a) AS ring1
        UNWIND ring1 AS a
        MATCH (a)<-[:ON_ASSET]-(:Incident)-[:INDICATES]->(o2:IOC)
        WITH ring1, collect(DISTINCT o2) AS iocs
        UNWIND iocs AS o2
        MATCH (o2)<-[:INDICATES]-(:Incident)-[:ON_ASSET]->(a2:Asset)
        RETURN size(ring1) AS direct_assets, count(DISTINCT a2) AS second_ring_assets""",
                                                                                 k=top_ioc)
    t["T2 naive: blast radius within 4 hops of the most common IOC"] = timed_query(drv, """
        MATCH (o:IOC {key: $k})<-[:INDICATES]-(:Incident)-[:ON_ASSET]->(a:Asset)
        OPTIONAL MATCH (a)<-[:ON_ASSET]-(:Incident)-[:INDICATES]->(o2:IOC)
                       <-[:INDICATES]-(:Incident)-[:ON_ASSET]->(a2:Asset)
        RETURN count(DISTINCT a) AS direct_assets, count(DISTINCT a2) AS second_ring_assets""",
                                                                                  k=top_ioc)
    t["T3 shortest IOC path from a critical asset to a Dubai asset"] = timed_query(drv, """
        MATCH (a:Asset {asset_id: $a}), (b:Asset) WHERE b.asset_id >= 3000000000
        WITH a, b LIMIT 200
        MATCH p = shortestPath((a)-[:ON_ASSET|INDICATES*..8]-(b))
        RETURN length(p) AS hops, [n IN nodes(p) | coalesce(n.value, toString(n.asset_id),
               toString(n.incident_id))] AS path ORDER BY hops LIMIT 1""", a=crit_asset)
    res["traversals"] = {k: {"ms": v[0], "rows": v[1][:5]} for k, v in t.items()}

    # same 2-hop question in PostgreSQL (global, through FDW) for comparison
    with connect(SITES["LHR"]) as c:
        t0 = time.perf_counter()
        c.execute("""SELECT g1.ioc_id, count(DISTINCT s1.site_id) FROM soc.global_incident_ioc g1
               JOIN soc.global_incident_summary s1 USING (incident_id)
               GROUP BY g1.ioc_id HAVING count(DISTINCT s1.site_id) >= 2
               ORDER BY 2 DESC LIMIT 10""").fetchall()
        res["sql_equivalent_T1_ms"] = round((time.perf_counter() - t0) * 1000, 1)
    drv.close()
    save_result("e08_neo4j_outbox", res)
    print(json.dumps(res, indent=1, default=str)[:4000])


if __name__ == "__main__":
    main()
