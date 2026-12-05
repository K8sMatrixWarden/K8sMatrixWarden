from k8smatrixwarden.core.runtime_priority import RUNTIME_MULTIPLIER, apply_runtime

RES = "Deployment/web (shop)"


def issue(rule="workload-privileged", score=20.0, res=RES):
    return {"aggregation_group": f"{rule}@{res}", "rule_id": rule, "title": rule,
            "severity": "HIGH", "resources": [res], "score": score,
            "score_breakdown": {"score": score}}


def corr(level, rule="workload-privileged", res=RES, fresh=True, sev="HIGH",
         pod="web-5f9586cd5b-9zskz", falco="Terminal shell in container", ts=None):
    ts = ts or ("2026-12-01T10:00:00" if fresh else "2026-10-20T10:00:00")
    return {"confidence": level, "tactic": "Execution", "severity": sev, "timestamp": ts,
            "freshness": "recent" if fresh else "historical", "age_days": 0.5 if fresh else 40,
            "resource": pod, "namespace": "shop", "verdict": "v",
            "runtime": {"rule_id": falco, "title": falco},
            "static_findings": [] if level == "runtime-only" else [{"rule_id": rule, "resource": res}]}


NOW = "2026-12-02T00:00:00+00:00"   # the fixtures' events are hours old as of this


def run(issues, *cs, risk=2.5):    # 2.5 = 10 × 20 / (20 + K)
    return apply_runtime(issues, {"correlation": {"correlations": list(cs)}}, risk, now=NOW)


def test_live_confirmed_raises_score_and_cluster_risk():
    out = run([issue()], corr("confirmed"))
    i = out["issues"][0]
    assert i["score"] == 20.0 * RUNTIME_MULTIPLIER and i["base_score"] == 20.0
    assert i["runtime"]["level"] == "confirmed" and i["runtime"]["fresh"]
    assert out["risk"]["with_runtime"] > out["risk"]["stored"]


def test_historical_confirmed_is_badge_only():
    i = run([issue()], corr("confirmed", fresh=False))["issues"][0]
    assert i["score"] == 20.0 and i["runtime"]["level"] == "confirmed" and not i["runtime"]["fresh"]


def test_corroborated_is_hint_only_and_never_dilutes_confirmed():
    i = run([issue()], corr("corroborated"))["issues"][0]
    assert i["score"] == 20.0 and i["runtime"]["level"] == "corroborated"
    i = run([issue()], corr("confirmed"), corr("corroborated"))["issues"][0]
    assert i["runtime"]["level"] == "confirmed" and i["score"] == 30.0


def test_unmatched_confirmed_becomes_its_own_issue():
    out = run([issue()], corr("confirmed", rule="suppressed-rule"))
    assert out["issues"][0]["score"] == 20.0
    extra = out["issues"][1]
    assert extra["source"] == "runtime" and extra["runtime"]["level"] == "confirmed"


def test_runtime_only_grouped_by_rule_and_pod():
    out = run([], *[corr("runtime-only", ts=f"2026-12-01T10:0{n}:00") for n in range(5)],
              corr("runtime-only", pod="other-pod"))
    issues = out["issues"]
    assert len(issues) == 2
    first = next(i for i in issues if i["workload_name"] == "web-5f9586cd5b-9zskz")
    assert first["runtime"]["events"] == 5 and first["runtime"]["last_seen"] == "2026-12-01T10:04:00"
    assert first["severity"] == "HIGH" and first["score"] == 7 * RUNTIME_MULTIPLIER


def test_no_runtime_and_inputs_untouched():
    src = [issue()]
    assert run(src)["issues"] == src and run(src)["risk"] is None
    run(src, corr("confirmed"))
    assert src[0]["score"] == 20.0 and "runtime" not in src[0]
    assert apply_runtime(src, {"correlation": {"correlations": [corr("confirmed")]}}, None)["risk"] is None


def test_fix_first_order_is_live_then_severity_then_score():
    from k8smatrixwarden.core.runtime_priority import fix_first_key
    high = dict(issue(score=63.0), severity="HIGH", rule_id="audit")
    crit = dict(issue(score=60.0), severity="CRITICAL", rule_id="admin")
    live_med = dict(issue(score=5.0), severity="MEDIUM",
                    runtime={"level": "confirmed", "fresh": True})
    old_med = dict(issue(score=90.0), severity="MEDIUM",
                   runtime={"level": "confirmed", "fresh": False})
    got = [i["rule_id"] if "runtime" not in i else i["runtime"]["fresh"]
           for i in sorted([high, old_med, crit, live_med], key=fix_first_key)]
    assert got == [True, "admin", "audit", False]


def test_live_is_measured_against_now_not_against_collection_time():
    """A scan opened 20 days after its events were collected must not still say
    "Exploited live": the stored verdict was `recent` only as of collection."""
    c = corr("confirmed")                      # stored as recent, timestamp 2026-12-01
    later = apply_runtime([issue()], {"correlation": {"correlations": [c]}}, 2.5,
                          now="2026-12-21T00:00:00+00:00")
    i = later["issues"][0]
    assert i["runtime"]["level"] == "confirmed" and not i["runtime"]["fresh"]
    assert i["score"] == 20.0 and round(i["runtime"]["age_days"]) == 20


def test_loading_a_saved_scan_re_ages_its_runtime_block():
    """Every surface reads the runtime block through ScanResult.from_dict, so the Runtime
    page, attack paths and /api/runtime agree with the Issues list on what is live today."""
    from k8smatrixwarden.core.correlation import runtime_as_of
    block = {"correlation": {"confirmed_exploitation": 1,
                             "correlations": [dict(corr("confirmed"),
                                                   verdict="live Execution activity ...")]},
             "drift": {"drift_count": 1, "drift": [{"timestamp": "2026-12-01T10:00:00"}]}}
    fresh = runtime_as_of(block, now=NOW)
    assert fresh["correlation"]["live_confirmed"] == 1
    later = runtime_as_of(block, now="2026-12-21T00:00:00+00:00")
    c = later["correlation"]["correlations"][0]
    assert later["correlation"]["live_confirmed"] == 0
    assert c["freshness"] == "historical" and "not a live intrusion" in c["verdict"]
    assert later["drift"]["drift"][0]["freshness"] == "historical"
    assert block["correlation"]["correlations"][0]["verdict"].startswith("live")   # copy
