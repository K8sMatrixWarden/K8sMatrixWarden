"""
Runtime-aware issue priority: fold Falco correlation into the Issues list.

The scan scores issues from configuration alone, and runtime events arrive afterwards (pulled
at scan time, or pushed later by falcosidekick). This is a pure read-time view over the stored
issues plus the stored runtime block, so a pushed event changes priority immediately and the
scan's own stored score is never rewritten.

  confirmed, fresh      the matching issue's score × RUNTIME_MULTIPLIER, badge "Exploited live"
  confirmed, historical badge only ("seen N days ago"); no score change, history is not an
                        intrusion in progress
  confirmed, unmatched  its own issue (the finding it named is not in the issue list, e.g.
                        suppressed), so the evidence is never silently dropped
  corroborated          hint badge only; a tactic coincidence is not proof
  runtime-only          its own issue, one per (Falco rule, namespace, pod), so fifty repeats
                        of one alert are one thing to look at

Cluster risk is recomputed with the same saturating formula as scoring.py and reported next to
the stored value, never in place of it.
"""
from __future__ import annotations

import hashlib

from .models import Severity
from .scoring import SATURATION_K

#: A live, resource-level match is the strongest signal the tool has that a weakness is
#: being acted on. 1.5 matches the internet-reachability bonus: "attacker is already here"
#: weighs at least as much as "attacker could get here".
RUNTIME_MULTIPLIER = 1.5


def _issue_keys(issue: dict) -> set:
    return {(issue.get("rule_id"), r) for r in issue.get("resources") or []}


def _runtime_issue(tier: str, c: dict) -> dict:
    """A standalone issue for runtime evidence that no static issue can carry.

    Scored like a static issue with the narrowest factors (Local exploitability, Pod blast
    radius = 1 × 1), times the runtime multiplier: behaviour was observed, but nothing about
    reachability or blast radius is known.
    """
    rt = c.get("runtime") or {}
    sev = Severity.parse(c.get("severity") or "MEDIUM")
    score = sev.weight * RUNTIME_MULTIPLIER
    pod, ns = c.get("resource") or "", c.get("namespace") or ""
    rule = rt.get("rule_id") or rt.get("title") or "runtime-event"
    group = "runtime:" + hashlib.sha1(f"{tier}\x1f{rule}\x1f{ns}\x1f{pod}".encode()).hexdigest()[:16]
    return {
        "aggregation_group": group, "source": "runtime", "rule_id": rule,
        "title": rt.get("title") or rule, "severity": sev.label,
        "workload": f"Pod/{pod}" if pod else "unknown pod", "workload_kind": "Pod",
        "workload_name": pod, "namespace": ns, "owning_shard": "runtime",
        "tactics": [c["tactic"]] if c.get("tactic") else [],
        "resource_count": 1, "resources": [], "resource_finding_ids": [],
        "score": round(score, 3), "base_score": 0.0,
        "score_breakdown": {"severity": {"label": sev.label, "weight": sev.weight},
                            "runtime_multiplier": {"weight": RUNTIME_MULTIPLIER},
                            "score": round(score, 3),
                            "formula": "severity × runtime_multiplier (runtime event, no static finding)"},
        "runtime": {"level": tier, "fresh": c.get("freshness") != "historical",
                    "age_days": c.get("age_days"), "events": 0, "last_seen": "",
                    "verdict": c.get("verdict", ""), "related": c.get("static_findings") or []},
    }


def _touch(rt: dict, c: dict) -> None:
    rt["events"] += 1
    rt["last_seen"] = max(rt["last_seen"], c.get("timestamp") or "")


def _as_of_now(c: dict, now: str) -> dict:
    """The correlation with its age measured against NOW, not against when it was collected.

    `correlate()` judges freshness at collection time, which is right for the stored record
    but wrong for a view opened weeks later: a scan saved 20 days ago would keep calling its
    events "recent" and its issue "Exploited live" forever. An unparseable timestamp keeps
    the stored verdict rather than guessing.
    """
    from .correlation import RUNTIME_FRESHNESS_DAYS, _age_days
    age = _age_days(c.get("timestamp") or "", now)
    if age is None:
        return c
    return dict(c, age_days=round(age, 2),
                freshness="historical" if age > RUNTIME_FRESHNESS_DAYS else "recent")


def apply_runtime(issues: list, runtime: dict | None, base_risk: float | None = None,
                  now: str | None = None) -> dict:
    """Issues with runtime evidence folded in, plus the runtime-adjusted cluster risk.

    Returns {"issues": [...], "risk": {...} | None}. Input issue dicts are copied, not mutated.
    `now` (ISO time, default: the current time) is what "live" is measured against.
    """
    import datetime as _dt
    now = now or _dt.datetime.now(_dt.timezone.utc).isoformat()
    out = [dict(i) for i in issues or []]
    correlations = ((runtime or {}).get("correlation") or {}).get("correlations") or []
    if not correlations:
        return {"issues": out, "risk": None}

    index = {}
    for i in out:
        for k in _issue_keys(i):
            index.setdefault(k, []).append(i)

    extra: dict = {}
    for c in correlations:
        c = _as_of_now(c, now)
        tier = c.get("confidence") or c.get("correlation_level")
        if tier not in ("confirmed", "corroborated", "runtime-only"):
            continue
        fresh = c.get("freshness") != "historical"
        hits = {id(i): i for sf in c.get("static_findings") or []
                for i in index.get((sf.get("rule_id"), sf.get("resource")), [])}.values()
        if tier == "runtime-only" or (tier == "confirmed" and not hits):
            new = _runtime_issue(tier, c)
            issue = extra.setdefault(new["aggregation_group"], new)
            _touch(issue["runtime"], c)
            issue["runtime"]["fresh"] = issue["runtime"]["fresh"] or fresh
            continue
        for issue in hits:
            rt = issue.setdefault("runtime", {"level": tier, "fresh": False, "age_days": None,
                                              "events": 0, "last_seen": ""})
            if tier == "confirmed" and rt["level"] != "confirmed":
                rt.update(level="confirmed", fresh=False, age_days=None)
            if tier != rt["level"]:
                continue                     # a corroboration never dilutes a confirmation
            _touch(rt, c)
            if fresh:
                rt["fresh"] = True
            age = c.get("age_days")
            if age is not None and (rt["age_days"] is None or age < rt["age_days"]):
                rt["age_days"] = age

    for issue in out:
        rt = issue.get("runtime")
        if rt and rt["level"] == "confirmed" and rt["fresh"]:
            base = float(issue.get("score") or 0.0)
            issue["base_score"] = base
            issue["score"] = round(base * RUNTIME_MULTIPLIER, 3)
            issue["score_breakdown"] = {**(issue.get("score_breakdown") or {}),
                                        "runtime_multiplier": {"weight": RUNTIME_MULTIPLIER},
                                        "score": issue["score"]}

    out += list(extra.values())
    risk = None
    if base_risk is not None:
        raw = sum(float(i.get("score") or 0.0) for i in out)
        adjusted = round(10.0 * raw / (raw + SATURATION_K), 1) if raw > 0 else 0.0
        risk = {"stored": base_risk, "with_runtime": adjusted,
                "multiplier": RUNTIME_MULTIPLIER}
    return {"issues": out, "risk": risk}


def is_live_confirmed(issue: dict) -> bool:
    rt = issue.get("runtime") or {}
    return rt.get("level") == "confirmed" and bool(rt.get("fresh"))


def fix_first_key(issue: dict):
    """The one "fix these first" order, shared by the CLI brief and the dashboard: live
    exploitation first, then severity, then score (which carries reachability)."""
    return (not is_live_confirmed(issue), -Severity.parse(issue.get("severity") or "INFO").order,
            -float(issue.get("score") or 0.0))
