from types import SimpleNamespace

from k8smatrixwarden.core import dependencies, tool_install
from k8smatrixwarden.web.app import WebApp


def test_grype_db_status_is_remembered_only_when_valid(monkeypatch):
    calls, state = [], {"state": "missing"}
    monkeypatch.setattr(tool_install, "grype_db_status", lambda: calls.append(1) or dict(state))
    st: dict = {}
    for _ in range(2):
        WebApp._grype_db(None, st)
    assert len(calls) == 2            # a missing database is re-checked, so a download shows up
    state["state"] = "valid"
    for _ in range(3):
        assert WebApp._grype_db(None, st)["state"] == "valid"
    assert len(calls) == 3


def test_grype_answer_is_saved_and_dropped_on_database_update(tmp_path, monkeypatch):
    runs = []

    def fake_run(*_a, **_k):
        runs.append(1)
        return SimpleNamespace(returncode=0, stdout='{"matches": []}', stderr="")
    monkeypatch.setattr(dependencies, "_resolve_tool", lambda _n: "grype")
    store = dependencies.SbomStore(cache_dir=str(tmp_path), run=fake_run)
    open(store.path("k"), "w").close()
    store.vulnerabilities("k")
    store.vulnerabilities("k")
    assert len(runs) == 1
    store.forget_vulnerabilities()
    store.vulnerabilities("k")
    assert len(runs) == 2
