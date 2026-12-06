"""Secrets shard: a ConfigMap that points at a credential file is not a credential."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from k8smatrixwarden.core.evidence import Evidence
from k8smatrixwarden.core.models import Scope, ScopeLevel
from k8smatrixwarden.shards.secrets import SecretsShard


def _run(data):
    shard = SecretsShard()
    rule = next(r for r in shard.rules() if r.id == "sec-configmap-credentials")
    cm = {"kind": "ConfigMap", "metadata": {"name": "cm", "namespace": "kube-system"}, "data": data}
    ev = Evidence({"configmaps": [cm]}, Scope(ScopeLevel.CLUSTER))
    return list(rule.check(rule, ev, Scope(ScopeLevel.CLUSTER)))


KUBE_PROXY_KUBECONFIG = """apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
    server: https://control-plane.minikube.internal:8443
  name: default
users:
- name: default
  user:
    tokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
"""


def test_kubeconfig_with_token_file_is_not_a_credential():
    assert _run({"kubeconfig.conf": KUBE_PROXY_KUBECONFIG}) == []


def test_embedded_credentials_are_still_flagged():
    assert len(_run({"config": "user:\n  token: abc123"})) == 1
    assert len(_run({"DB_PASSWORD": "hunter2"})) == 1
