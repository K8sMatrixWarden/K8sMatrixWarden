"""What each image has been seen loading, as reported by the node agent (core/node_agent).

The exec snapshot (core/dependencies) sees one moment. This store only grows: a file seen once
stays marked, with the first and last time it was reported. It is inventory, never a security alert.
"""
from __future__ import annotations

import json
import os
import threading

STATE_FILE = "dep_watch.json"
_LOCK = threading.Lock()          # the dashboard serves requests in parallel; this is read-modify-write


def load(base: str) -> dict:
    """{image key: {path: [first, last]}}."""
    try:
        with open(os.path.join(base, STATE_FILE), encoding="utf-8") as fh:
            return json.load(fh).get("seen") or {}
    except (OSError, ValueError):
        return {}


def record(base: str, loads: list, images: list) -> int:
    """File the agent's (time, container id, path) lines under the image each container runs.
    A container that is already gone cannot be named, so its lines are skipped."""
    by_id = {p["id"]: i["key"] for i in images for p in i["pods"] if p.get("id")}
    mine = [(at, by_id[cid], path) for at, cid, path in loads if cid in by_id]
    if mine:
        with _LOCK:
            seen = load(base)
            for at, key, path in mine:
                first, last = seen.setdefault(key, {}).get(path, [at, at])
                seen[key][path] = [min(first, at), max(last, at)]
            os.makedirs(base, exist_ok=True)
            target = os.path.join(base, STATE_FILE)
            with open(target + ".tmp", "w", encoding="utf-8") as fh:
                json.dump({"seen": seen}, fh)
            os.replace(target + ".tmp", target)      # a reader never sees half a file (which would read as empty)
    return len(mine)


def summary(base: str) -> dict:
    times = [t[1] for paths in load(base).values() for t in paths.values()]
    return {"seen": len(times), "last": max(times, default="")}
