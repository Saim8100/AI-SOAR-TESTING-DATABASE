"""E10 - Verify mock-AI claims against evidence and SHA-256 hashes (all three sites).

verify_ai_claim() runs inside each site's database (evidence payloads never leave the site).
The generator recorded the intended label of every claim, so we can score the verifier.
Then: tamper with one evidence payload and show the previously grounded claim flips to
'contradicted'.
"""

from __future__ import annotations

import json
import time
from collections import Counter

from src.common import RESULTS, SITES, connect, save_result


def main() -> None:
    expected = json.loads((RESULTS / "00_ai_expected.json").read_text())
    confusion: Counter = Counter()
    per_site = {}
    for code, site in SITES.items():
        with connect(site) as c:
            ids = [r[0] for r in c.execute("SELECT validation_id FROM ai_validation ORDER BY 1")]
            t0 = time.perf_counter()
            states = {vid: c.execute("SELECT verify_ai_claim(%s)", (vid,)).fetchone()[0]
                      for vid in ids}
            per_site[code] = {"claims": len(ids),
                              "ms_per_claim": round((time.perf_counter() - t0) * 1000 / len(ids), 3),
                              "states": dict(Counter(states.values()))}
            for vid, st in states.items():
                confusion[(expected[str(vid)], st)] += 1
    total = sum(confusion.values())
    correct = sum(v for (e, s), v in confusion.items() if e == s)

    # tamper test on Lahore
    with connect(SITES["LHR"]) as c:
        vid, ev = c.execute("SELECT validation_id, cited_evidence_id FROM ai_validation "
                            "WHERE claim_state = 'grounded' LIMIT 1").fetchone()
        original = c.execute("SELECT raw_content FROM evidence_payload WHERE evidence_id=%s",
                             (ev,)).fetchone()[0]
        c.execute("UPDATE evidence_payload SET raw_content = raw_content || ' [edited]' "
                  "WHERE evidence_id=%s", (ev,))
        after_tamper = c.execute("SELECT verify_ai_claim(%s)", (vid,)).fetchone()[0]
        c.execute("UPDATE evidence_payload SET raw_content = %s WHERE evidence_id=%s",
                  (original, ev))
        after_restore = c.execute("SELECT verify_ai_claim(%s)", (vid,)).fetchone()[0]

    res = {"per_site": per_site, "total_claims": total, "verifier_accuracy": round(correct / total, 4),
           "confusion_expected_vs_verified": {f"{e} -> {s}": v for (e, s), v in sorted(confusion.items())},
           "tamper_test": {"validation_id": vid, "evidence_id": ev, "after_tamper": after_tamper,
                           "after_restore": after_restore}}
    save_result("e10_ai_verification", res)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
