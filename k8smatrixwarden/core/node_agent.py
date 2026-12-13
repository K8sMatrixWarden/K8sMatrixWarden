"""Node agent (prototype): which files each container has loaded, read from the host's /proc.

One pod per node, so nothing grows with the number of images: no file list is pushed to the
cluster. Each pass prints only (container, file) pairs it has not printed before, and the dashboard
matches them against the package lists. No exec into application pods.

    python -m k8smatrixwarden.core.node_agent | kubectl apply -f -

It needs root, the host PID namespace and SYS_PTRACE (to read other processes' maps).
"""
from __future__ import annotations

import json

NAMESPACE = "k8smw-agent"
SELECTOR = "app=k8smw-node-agent"
MARK = "KMWL"
IMAGE = "busybox:1.36"

# ponytail: polls /proc, so a process that starts and exits between passes is missed; watch exec and
# open events with eBPF if that starts to matter. The sent set is cleared hourly so that a rotated
# log or a late dashboard still gets the full picture.
SCRIPT = r"""cd /tmp; : > sent; age=0
while :; do
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  for p in /proc/[0-9]*; do
    c=$(grep -oE '[0-9a-f]{64}' $p/cgroup 2>/dev/null | tail -n 1); [ -n "$c" ] || continue
    { awk '$6 ~ /^\// {print $6}' $p/maps; for f in $p/fd/*; do readlink "$f"; done; readlink $p/exe; } 2>/dev/null |
      awk -v c="$c" '/^\// && /(\.so(\.[0-9A-Za-z_.]+)?|\.jar|\.py|\/s?bin\/[^\/]+)$/ {print c" "$0}'
  done | sort -u > pass
  comm -23 pass sent | while read -r line; do echo "KMWL $now $line"; done
  sort -u sent pass > merged; mv merged sent
  sleep $INTERVAL; age=$((age + INTERVAL))
  [ $age -ge 3600 ] && { : > sent; age=0; }
done
"""


def parse(logs: dict) -> list[tuple[str, str, str]]:
    """{pod: log text} from every node -> [(time, container id, path)]."""
    out = []
    for text in logs.values():
        for line in str(text).splitlines():
            parts = line.split(" ", 3)
            if len(parts) == 4 and parts[0] == MARK and parts[3].startswith("/"):
                out.append((parts[1], parts[2], parts[3]))
    return out


def manifest(interval: int = 60) -> str:
    """The namespace and DaemonSet, as one JSON List (kubectl applies JSON like YAML)."""
    labels = {"app": "k8smw-node-agent", "app.kubernetes.io/managed-by": "K8sMatrixWarden"}
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "name": NAMESPACE, "labels": {"pod-security.kubernetes.io/enforce": "privileged"}}},
        {"apiVersion": "apps/v1", "kind": "DaemonSet",
         "metadata": {"name": "k8smw-node-agent", "namespace": NAMESPACE, "labels": labels},
         "spec": {"selector": {"matchLabels": {"app": labels["app"]}}, "template": {
             "metadata": {"labels": labels},
             "spec": {"hostPID": True, "automountServiceAccountToken": False,
                      "tolerations": [{"operator": "Exists"}],
                      "containers": [{
                          "name": "agent", "image": IMAGE, "command": ["/bin/sh", "-c", SCRIPT],
                          "env": [{"name": "INTERVAL", "value": str(int(interval))}],
                          "securityContext": {"runAsUser": 0, "allowPrivilegeEscalation": False,
                                              "readOnlyRootFilesystem": True,
                                              "capabilities": {"drop": ["ALL"], "add": ["SYS_PTRACE"]}},
                          "resources": {"requests": {"cpu": "20m", "memory": "16Mi"},
                                        "limits": {"cpu": "200m", "memory": "128Mi"}},
                          "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}],
                      "volumes": [{"name": "tmp", "emptyDir": {}}]}}}}]}, indent=1)


if __name__ == "__main__":
    print(manifest())
