"""Cloud / host investigation rules. Owned by Cloud-Platform; change via PR to this repo."""
from __future__ import annotations

GATHER = [
    ("opsramp.alerts", {"minutes": 60, "lob": "Cloud"}),
    ("sap.wp.status", {}),
    ("dynatrace.problems", {"minutes": 120}),
]


def analyze(context: dict, d: dict) -> dict:
    alerts = (d.get("opsramp.alerts") or {}).get("alerts", [])
    scope = set(context.get("impacted_cis") or [])
    sap = not scope or any("sap" in c for c in scope)
    wp = (d.get("sap.wp.status") or {}).get("dialog", {}) if sap else {}
    host = [a for a in alerts if ("cpu" in a["subject"].lower() or "memory" in a["subject"].lower())
            and (not scope or a.get("resource") in scope)]
    evidence = [f"alert:{a['id']} {a['subject']}: {a.get('description')}" for a in host[:3]]
    for p in (d.get("dynatrace.problems") or {}).get("problems", []):
        if p.get("root_cause") and (not scope or p["root_cause"] in scope) and p.get("severity") == "RESOURCE_CONTENTION":
            evidence.append(f"Dynatrace {p.get('id')}: {p.get('title')} on {p['root_cause']}")
    if wp:
        evidence.append(f"SM50: {wp.get('busy')}/{wp.get('total')} dialog WPs busy")
    if host and wp.get("busy_ratio", 0) >= 0.95:
        return {"status": "ruled_out", "confidence": 0.8, "evidence": evidence, "proposed_actions": [],
                "hypothesis": f"{host[0]['resource']} high CPU is a symptom of the SAP workload (all dialog WPs busy), "
                              "not the cause. No host or platform fault found."}
    if host:
        return {"status": "contributing", "confidence": 0.55, "evidence": evidence, "proposed_actions": ["Check VM sizing"],
                "hypothesis": f"Host pressure on {host[0]['resource']} without application saturation"}
    return {"status": "ruled_out", "confidence": 0.75, "evidence": evidence or ["No host alerts"],
            "proposed_actions": [], "hypothesis": "No host or platform alerts on the impacted CIs; hosting healthy."}
