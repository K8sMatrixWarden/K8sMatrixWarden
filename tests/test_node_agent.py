import json
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from k8smatrixwarden.core import dep_watch, dependencies, node_agent

CID = "a" * 64


def test_agent_lines_are_filed_under_the_image_the_container_runs(tmp_path):
    pod = {"metadata": {"name": "web-1", "namespace": "lab"}, "spec": {"containers": [{"name": "web", "image": "web:1"}]},
           "status": {"phase": "Running", "containerStatuses": [
               {"name": "web", "image": "web:1", "imageID": "docker://sha256:1", "containerID": f"docker://{CID}",
                "state": {"running": {}}}]}}
    images = dependencies.inventory([pod])
    log = (f"KMWL 2026-12-13T10:00:00Z {CID} /lib/libssl.so.1.1\n"
           f"KMWL 2026-12-13T10:00:00Z {'b' * 64} /lib/libgone.so\nnoise\n")
    loads = node_agent.parse({"agent-x": log})
    assert dep_watch.record(str(tmp_path), loads, images) == 1       # unknown container skipped
    assert list(dep_watch.load(str(tmp_path))[images[0]["key"]]) == ["/lib/libssl.so.1.1"]
    assert dep_watch.summary(str(tmp_path))["seen"] == 1


def test_manifest_asks_for_no_more_than_it_needs():
    ds = json.loads(node_agent.manifest())["items"][1]["spec"]["template"]["spec"]
    sc = ds["containers"][0]["securityContext"]
    assert ds["hostPID"] and not ds["automountServiceAccountToken"] and "hostNetwork" not in ds
    assert sc["capabilities"] == {"drop": ["ALL"], "add": ["SYS_PTRACE"]} and "privileged" not in sc


@pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX shell")
def test_exec_check_does_not_report_its_own_processes(tmp_path):
    """Run the script's skip logic in a real shell over a fake /proc: itself and its children drop out."""
    for pid, ppid in (("10", "1"), ("42", "10"), ("77", "1")):
        d = tmp_path / pid
        d.mkdir()
        (d / "stat").write_text(f"{pid} (a b) S {ppid} 0 0\n")
    skip = dependencies.OBSERVE_SCRIPT.split("echo \"C ")[0].replace("/proc/", f"{tmp_path.as_posix()}/")
    out = subprocess.run(["sh", "-c", f"set -e; me=10; {skip.replace('$$', '$me')} echo ${{p##*/}}; done"],
                         capture_output=True, text=True).stdout
    assert out.split() == ["77"]


def test_repeated_reports_keep_first_and_last_and_mark_the_package(tmp_path):
    images = [{"key": "k", "pods": [{"id": CID}]}]
    dep_watch.record(str(tmp_path), [("2026-12-13T11:00:00Z", CID, "/lib/libssl.so.1.1")], images)
    dep_watch.record(str(tmp_path), [("2026-12-13T10:00:00Z", CID, "/lib/libssl.so.1.1")], images)
    seen = dep_watch.load(str(tmp_path))["k"]
    pkg = {"id": "a", "name": "openssl", "version": "1.1", "type": "apk", "purl": "", "kind": "direct", "neededBy": [],
           "needs": [], "nested": False, "paths": [], "files": ["/lib/libssl.so.1.1"]}
    row = dependencies.report({"distro": "", "packages": [pkg]}, {}, set(seen), seen)["packages"][0]
    assert row["usage"] == "in-use" and row["seen"] == ["2026-12-13T10:00:00Z", "2026-12-13T11:00:00Z"]


def test_python_files_are_listed_as_absolute_paths():
    art = {"id": "p", "name": "flask", "version": "1", "type": "python",
           "locations": [{"path": "/usr/lib/python3/site-packages/flask-1.dist-info/METADATA"}],
           "metadata": {"files": [{"path": "flask/app.py"}, {"path": "../../../bin/flask"}, {"path": "/etc/x"}]}}
    files = dependencies.normalize({"artifacts": [art]})["packages"][0]["files"]
    assert files == ["/usr/lib/python3/site-packages/flask/app.py", "/usr/bin/flask", "/etc/x"]


def test_parallel_saves_lose_nothing(tmp_path):
    images = [{"key": "k", "pods": [{"id": CID}]}]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda n: dep_watch.record(str(tmp_path), [("t", CID, f"/lib/{n}.so")], images), range(40)))
    assert len(dep_watch.load(str(tmp_path))["k"]) == 40
