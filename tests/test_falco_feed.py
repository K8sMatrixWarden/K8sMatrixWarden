"""Auto Falco feed on --live: log parsing, event-window parsing, runtime persistence on the
scan result, and the cmd_scan wiring that pulls + correlates the feed."""
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from k8smatrixwarden.core.falco_feed import parse_falco_log, since_to_seconds
from k8smatrixwarden.core.evidence import EvidenceCollector
from k8smatrixwarden.core.results import ScanResult
from k8smatrixwarden.core.models import (Finding, MitreTag, ResourceRef, Scope, ScopeLevel,
                                         Severity, Tactic)
from k8smatrixwarden.cli.main import _attach_runtime_feed


# --------------------------------------------------------------------------- #
# parse_falco_log
# --------------------------------------------------------------------------- #
def test_parse_falco_log_keeps_only_falco_shaped_json_lines():
    log = "\n".join([
        '{"source":"syscall","rule":"Terminal shell","priority":"Notice",'
        '"output_fields":{"proc.name":"bash","k8s.pod.name":"web-abc"}}',
        "Fri Jan 01 12:00:00 2026: Falco initialized with configuration file", # banner
        '{"source":"k8s_audit","output_fields":{"ka.verb":"create",'
        '"ka.target.resource":"clusterrolebindings"}}',
        '{"hello":"world"}',             # valid JSON but not a Falco event
        "   ",                            # blank
    ])
    events = parse_falco_log(log)
    assert len(events) == 2
    assert events[0]["output_fields"]["proc.name"] == "bash"
    assert events[1]["source"] == "k8s_audit"


def test_parse_falco_log_tolerates_leading_prefix_and_bad_lines():
    log = ("2026-01-01T00:00:00Z "  # a kubectl --timestamps style prefix before the JSON
           '{"source":"syscall","output_fields":{"proc.name":"nmap"}}\n'
           "not json at all\n")
    events = parse_falco_log(log)
    assert len(events) == 1 and events[0]["output_fields"]["proc.name"] == "nmap"


def test_parse_falco_log_empty():
    assert parse_falco_log("") == []
    assert parse_falco_log(None) == []


# --------------------------------------------------------------------------- #
# since_to_seconds
# --------------------------------------------------------------------------- #
def test_since_to_seconds_units():
    assert since_to_seconds("45s") == 45
    assert since_to_seconds("30m") == 1800
    assert since_to_seconds("2h") == 7200
    assert since_to_seconds("1d") == 86400
    assert since_to_seconds("90") == 90          # bare number == seconds
    assert since_to_seconds(120) == 120          # numeric passthrough


def test_since_to_seconds_falls_back_on_garbage():
    assert since_to_seconds("") == 3600
    assert since_to_seconds(None) == 3600
    assert since_to_seconds("nonsense") == 3600
    assert since_to_seconds("-5m", default=99) == 99   # non-positive -> default


# --------------------------------------------------------------------------- #
# base collector has no live stream
# --------------------------------------------------------------------------- #
def test_base_collector_pulls_no_runtime_events():
    assert EvidenceCollector().collect_runtime_events() == []


# --------------------------------------------------------------------------- #
# ScanResult.runtime persistence (round-trip through the report store shape)
# --------------------------------------------------------------------------- #
_BASE = {"scan_id": "s-1", "name": "", "scope": "cluster", "selector": "all",
         "risk": {"cluster_risk": 1.0, "security_score": 90, "rating": "Good"},
         "counts": {}, "findings": []}


def test_runtime_survives_as_dict_from_dict_round_trip():
    block = {"source": "falco-logs", "events_seen": 3,
             "correlation": {"confirmed_exploitation": 1, "correlated": 1,
                             "total_alerts": 3, "runtime_only": 1, "correlations": []},
             "drift": {"drift_count": 0, "drift": []}}
    r = ScanResult.from_dict({**_BASE, "runtime": block})
    # Loading re-ages the block against now (as_of, live_confirmed); nothing else changes.
    added = {"as_of"}
    got = {k: v for k, v in r.runtime.items() if k not in added}
    got["correlation"] = {k: v for k, v in got["correlation"].items() if k != "live_confirmed"}
    assert got == block and r.runtime["correlation"]["live_confirmed"] == 0
    again = r.as_dict()["runtime"]
    assert {k: v for k, v in again.items() if k not in added}["source"] == "falco-logs"


def test_runtime_absent_stays_absent():
    r = ScanResult.from_dict(dict(_BASE))
    assert r.runtime is None
    assert "runtime" not in r.as_dict()   # kept out so old reports are unchanged


# --------------------------------------------------------------------------- #
# _attach_runtime_feed, the cmd_scan wiring, with a fake live collector
# --------------------------------------------------------------------------- #
def _finding(tactic, ns="default", name="health-check-deployment"):
    return Finding(rule_id="workload-shell", title="Shell allowed", severity=Severity.HIGH,
                   resource=ResourceRef(kind="Pod", name=name, namespace=ns),
                   message="x", owning_shard="workload_pod_security",
                   mitre=[MitreTag(tactic, "T1059", "Command and Scripting Interpreter")])


class _FakeCollector:
    """Stands in for LiveEvidenceCollector: hands back raw Falco events + pods for drift."""
    def __init__(self, events, pods=None):
        self._events = events
        self._pods = pods or []
        self.warnings = []

    def collect_runtime_events(self, *, namespace="falco", since_seconds=3600,
                               tail_lines=2000):
        return self._events

    def collect(self, needs, scope):
        return {"Pod": self._pods}


def _args(**over):
    base = dict(mock=False, live=True, no_runtime=False,
                falco_namespace="falco", falco_since="1h")
    base.update(over)
    return types.SimpleNamespace(**base)


def _result():
    return types.SimpleNamespace(findings=[_finding(Tactic.EXECUTION)], runtime=None)


def _request():
    return types.SimpleNamespace(scope=Scope(ScopeLevel.CLUSTER))


def test_attach_runtime_feed_correlates_and_persists():
    # a raw Falco shell event in the same namespace/pod as the finding -> confirmed
    raw = [{"source": "syscall",
            "output_fields": {"proc.name": "bash", "k8s.ns.name": "default",
                              "k8s.pod.name": "health-check-deployment-5f8b94447d-blx"}}]
    result = _result()
    _attach_runtime_feed(result, _FakeCollector(raw), _request(), _args())
    assert result.runtime is not None
    assert result.runtime["source"] == "falco-logs"
    assert result.runtime["events_seen"] == 1
    assert result.runtime["correlation"]["confirmed_exploitation"] == 1
    assert "drift" in result.runtime


def test_attach_runtime_feed_never_pulls_the_cluster_when_not_live_or_opted_out():
    """A non-live scan never reads the collector's Falco stream: it gets the labelled
    sample feed instead (or nothing), and --no-runtime gets nothing at all."""
    real = [{"source": "syscall", "output_fields": {"proc.name": "bash"}}]
    for a in (_args(live=False), _args(mock=True)):
        result = _result()
        _attach_runtime_feed(result, _FakeCollector(real), _request(), a)
        assert result.runtime is None or result.runtime["source"] == "mock-demo"
    result = _result()
    _attach_runtime_feed(result, _FakeCollector(real), _request(), _args(no_runtime=True))
    assert result.runtime is None


def test_attach_runtime_feed_no_events_leaves_result_static():
    result = _result()
    _attach_runtime_feed(result, _FakeCollector([]), _request(), _args())
    assert result.runtime is None


def test_attach_runtime_feed_never_raises_on_collector_error():
    class _Boom(_FakeCollector):
        def collect_runtime_events(self, **_):
            raise RuntimeError("pods/log forbidden")
    result = _result()
    _attach_runtime_feed(result, _Boom([]), _request(), _args())  # must not raise
    assert result.runtime is None


# --------------------------------------------------------------------------- #
# the "no Falco pods at all" state (core/falco_feed.not_installed_diagnosis)
# --------------------------------------------------------------------------- #
class _EmptyPods:
    def list_namespaced_pod(self, namespace, label_selector=None, _request_timeout=None):
        return types.SimpleNamespace(items=[])


class _FakeClientModule:
    def CoreV1Api(self, _api):
        return _EmptyPods()


def _live_collector():
    """A LiveEvidenceCollector built with __new__ (no real kubeconfig/cluster), its
    CoreV1Api faked to report zero pods -- matches the __new__ pattern already used in
    tests/test_live_resilience.py for unit-testing _fetch/collect without a real cluster."""
    from k8smatrixwarden.core.evidence import LiveEvidenceCollector
    coll = LiveEvidenceCollector.__new__(LiveEvidenceCollector)
    EvidenceCollector.__init__(coll)
    coll._client = _FakeClientModule()
    coll._api = object()
    return coll


def test_no_falco_pods_sets_structured_state_not_just_a_generic_warning():
    """Regression: `runtime_feed_state` was only ever set in two of the three exit paths
    of collect_runtime_events. The third (no Falco pod found at all, the single most
    common case for a cluster that has never had Falco deployed) left it at its empty
    default, so the dashboard's fallback showed a generic "could not be read" instead of
    the specific, already-written "install Falco" sentence sitting unused in `warnings`."""
    from k8smatrixwarden.core.falco_feed import NOT_INSTALLED

    coll = _live_collector()
    events = coll.collect_runtime_events(namespace="falco")
    assert events == []
    assert coll.runtime_feed_state["state"] == NOT_INSTALLED
    assert coll.runtime_feed_state["severity"] == "warning"
    assert "No Falco pod found in ns/falco" in coll.runtime_feed_state["message"]
    assert "helm install falco" in coll.runtime_feed_state["remediation"]
    assert any("No Falco pod found" in w for w in coll.warnings)
