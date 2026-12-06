"""Precision and top-k prioritization on a saved Kubernetes Goat scan.

usage: python3 eval/goat_ranking.py ~/.k8smatrixwarden/reports/goat-with-falco-*.json

Ground truth is Kubernetes Goat's own scenario list (an independent source), restricted to
the scenarios a configuration scanner can see. Precision labels were assigned by hand per
rule after reading each finding's stored evidence; the exceptions below are the findings
judged wrong. Writes eval/results/goat_ranking.md.
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from k8smatrixwarden.core.results import ScanResult            # noqa: E402
from k8smatrixwarden.core.runtime_priority import fix_first_key  # noqa: E402
from k8smatrixwarden.core.suppressions import BY_DESIGN_RULES, SYSTEM_COMPONENTS  # noqa: E402
from k8smatrixwarden.web.graph_page import build_graph         # noqa: E402

ESCAPE = {"cut", "workload-privileged-container", "workload-hostpath-root", "workload-docker-socket",
          "workload-host-pid", "workload-host-ipc", "workload-hostpath-writable"}
# Goat scenario -> (impact, predicate on (rule_id, workload)).
SCENARIOS = {
    "S2 DIND exploitation": ("high", lambda r, w: w == "Deployment/health-check-deployment" and r in ESCAPE),
    "S3/S8 SSRF via NodePort entry": ("high", lambda r, w: w in ("Service/internal-proxy-info-app-service",
                                                                 "Deployment/internal-proxy-deployment")),
    "S4 Container escape to host": ("high", lambda r, w: w == "Deployment/system-monitor-deployment" and r in ESCAPE),
    "S16 RBAC least privilege": ("high", lambda r, w: w == "Role/secret-reader" and r == "rbac-wildcard-resources"),
    "S12 Environment information": ("medium", lambda r, w: w == "Deployment/system-monitor-deployment" and r == "sec-env-var-secrets"),
    "S11 Namespace bypass": ("medium", lambda r, w: w == "Namespace/secure-middleware" and r == "net-no-networkpolicy"),
    "S13 DoS memory/CPU": ("medium", lambda r, w: w == "Deployment/hunger-check-deployment" and r == "workload-missing-limits"),
}
# Findings judged wrong after reading their evidence: (rule, workload) -> reason.
WRONG = {
    ("rbac-sa-token-create", "ClusterRole/calico-node"): "ignores resourceNames: limited to calico-cni-plugin",
    ("rbac-node-proxy", "Role/secret-reader"): "a namespaced Role cannot grant the cluster-scoped nodes/proxy",
    ("sec-configmap-credentials", "ConfigMap/kube-proxy"): "kubeconfig.conf points at a token file, holds no secret",
}
# Correct, but the platform needs it (CNI, kube-proxy, Falco, static control-plane Pods, admin group).
PLATFORM = ("kube-system", "falco")


def platform(i):
    w = i["workload"]
    return i.get("namespace") in PLATFORM or w.startswith(("Node/", "ControlPlane/", "ClusterRole/calico")) \
        or w in ("ClusterRoleBinding/kubeadm:cluster-admins", "ConfigMap/kube-proxy")


def hits(rows, k):
    found = {n for n, (_, ok) in SCENARIOS.items() for r, w in rows[:k] if ok(r, w)}
    return found


def first_rank(rows, ok):
    return next((n for n, (r, w) in enumerate(rows, 1) if ok(r, w)), None)


def main(path):
    d = json.load(open(path))
    issues = d["workload_issues"]
    sev = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    owner = {i["aggregation_group"]: i["workload"] for i in issues}

    # A: every finding, severity order, report order within a severity (a flat scanner list).
    a = [(f["rule_id"], owner.get(f["aggregation_group"], "")) for f in
         sorted(d["findings"], key=lambda f: sev[f["severity"]])]
    # B: one row per issue, severity order, alphabetical within a severity (grouped, not ranked).
    b = [(i["rule_id"], i["workload"]) for i in sorted(issues, key=lambda i: (sev[i["severity"]], i["rule_id"], i["workload"]))]
    # C: the tool's fix-first order, configuration only (no runtime boost).
    c = [(i["rule_id"], i["workload"]) for i in sorted(issues, key=fix_first_key)]
    # C2: the same order with the built-in system-component allowlist (added 4 Dec 2026, after
    # this scan) applied, as a scan with the current version would report it.
    allow = lambda i: f"{i.get('namespace') or ''}/{i['workload']}" in SYSTEM_COMPONENTS and i["rule_id"] in BY_DESIGN_RULES
    c2 = [(i["rule_id"], i["workload"]) for i in sorted(issues, key=fix_first_key) if not allow(i)]
    # D: the attack path view's "cut these first" list, one row per cut, at the object it changes.
    cuts = build_graph(ScanResult.from_dict(d))["cuts"]
    dd = [("cut", "/".join(c["at"].replace("id:", "").replace(":", "/").split("/")[-2:])) for c in cuts]

    out = ["# Kubernetes Goat: precision and prioritization", "", f"Scan: `{d['scan_id']}`", ""]
    wrong = [i for i in issues if (i["rule_id"], i["workload"]) in WRONG]
    plat = [i for i in issues if platform(i) and (i["rule_id"], i["workload"]) not in WRONG]
    n = len(issues)
    out += ["## Precision (all issues labeled)", "",
            "| Label | Issues | Share |", "|---|---|---|",
            f"| Correct, on application workloads or cluster settings | {n - len(wrong) - len(plat)} | {(n - len(wrong) - len(plat)) / n:.1%} |",
            f"| Correct, but required by a platform component | {len(plat)} | {len(plat) / n:.1%} |",
            f"| Wrong (false positive) | {len(wrong)} | {len(wrong) / n:.1%} |",
            f"| **Precision** (correct / all) | {n - len(wrong)} of {n} | {(n - len(wrong)) / n:.1%} |", ""]
    for i in wrong:
        out.append(f"- FP `{i['rule_id']}` on {i['workload']} ({i['severity']}): {WRONG[(i['rule_id'], i['workload'])]}")
    crit_high = [i for i in issues if i["severity"] in ("CRITICAL", "HIGH")]
    out += ["", f"Critical and high only: {len(crit_high) - len([i for i in wrong if i in crit_high])} of {len(crit_high)} correct.", ""]

    high = [s for s, (imp, _) in SCENARIOS.items() if imp == "high"]
    out += ["## Top-k: Goat scenarios reached in the first k rows", "",
            f"{len(SCENARIOS)} in-scope scenarios, {len(high)} high-impact.", "",
            "| Ordering | Rows | Top 5 | Top 10 | Top 20 | High-impact in top 10 |", "|---|---|---|---|---|---|"]
    for name, rows in (("A. Flat findings, severity sort", a), ("B. Issues, severity sort", b),
                       ("C. K8sMatrixWarden fix-first", c), ("C2. Fix-first, current allowlist", c2),
                       ("D. Attack path cuts", dd)):
        out.append(f"| {name} | {len(rows)} | {len(hits(rows, 5))} | {len(hits(rows, 10))} | {len(hits(rows, 20))} | "
                   f"{len(hits(rows, 10) & set(high))} of {len(high)} |")
    out += ["", "First rank of each scenario:", "", "| Scenario | Impact | A | B | C | C2 | D |", "|---|---|---|---|---|---|---|"]
    for s, (imp, ok) in SCENARIOS.items():
        out.append(f"| {s} | {imp} | {first_rank(a, ok)} | {first_rank(b, ok)} | {first_rank(c, ok)} | {first_rank(c2, ok)} | {first_rank(dd, ok) or '-'} |")

    out += ["", "## Attack path cuts", "", "| # | Routes broken | At | Change |", "|---|---|---|---|"]
    for n_, (cut, row) in enumerate(zip(cuts, dd), 1):
        out.append(f"| {n_} | {len(cut['routes'])} | {row[1]} | {cut['do'][:110]} |")
    dest = pathlib.Path(__file__).parent / "results" / "goat_ranking.md"
    dest.write_text("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main(sys.argv[1])
