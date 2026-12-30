"""Load the two advisory feeds into one shape.

Every advisory becomes a dict:
  {"id", "source": "OPA"|"SEC", "ecosystem", "package", "aliases": [..],
   "withdrawn": bool, "vector": str|None,
   "ranges": [{"introduced", "fixed", "last_affected"}, ...],  # fixed / last_affected may be None
   "versions": [..]}
"""
from __future__ import annotations

import csv
import json
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                r = {"introduced": "0", "fixed": None, "last_affected": None}
                for event in rg["events"]:
                    r.update(event)
                ranges.append(r)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({"id": rec["id"], "source": "OPA", "ecosystem": aff["package"]["ecosystem"],
                        "package": aff["package"]["name"], "aliases": list(rec.get("aliases", [])),
                        "withdrawn": bool(rec.get("withdrawn")), "vector": vector,
                        "ranges": ranges, "versions": list(aff.get("versions", []))})
    return out


def _empty_to_none(val: str | None) -> str | None:
    if val is None:
        return None
    v = val.strip()
    return v if v else None


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    by_id: dict[str, dict] = {}
    with Path(path).open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            bid = row["bulletin_id"].strip()
            aliases = [a.strip() for a in (row.get("aliases") or "").split(";") if a.strip()]
            withdrawn = (row.get("status") or "").strip().lower() == "withdrawn"
            vector = _empty_to_none(row.get("cvss_vector") or row.get("vector"))
            intro = _empty_to_none(row.get("introduced")) or "0"
            fixed = _empty_to_none(row.get("fixed"))
            last_aff = _empty_to_none(row.get("last_affected"))

            if bid not in by_id:
                by_id[bid] = {
                    "id": bid,
                    "source": "SEC",
                    "ecosystem": (row.get("ecosystem") or "").strip(),
                    "package": (row.get("package") or "").strip(),
                    "aliases": aliases,
                    "withdrawn": withdrawn,
                    "vector": vector,
                    "ranges": [],
                    "versions": [],
                }
            else:
                existing = by_id[bid]
                for a in aliases:
                    if a not in existing["aliases"]:
                        existing["aliases"].append(a)
                if withdrawn:
                    existing["withdrawn"] = True
                if not existing["vector"] and vector:
                    existing["vector"] = vector

            if intro or fixed or last_aff:
                by_id[bid]["ranges"].append({
                    "introduced": intro,
                    "fixed": fixed,
                    "last_affected": last_aff,
                })
    return list(by_id.values())


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Remember: groups can be chains, and can contain IDs that have no record.
    """
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    known_ids = set()
    for adv in advisories:
        aid = adv["id"]
        known_ids.add(aid)
        find(aid)
        for alias in adv.get("aliases", []):
            union(aid, alias)

    groups: dict[str, list[str]] = {}
    for node in parent:
        root = find(node)
        groups.setdefault(root, []).append(node)

    out: dict[str, list[str]] = {}
    for members in groups.values():
        members_sorted = sorted(set(members))
        # Prefer OPA/SEC ID as primary if present, otherwise smallest ID
        primaries = [m for m in members_sorted if m in known_ids]
        primary = primaries[0] if primaries else members_sorted[0]
        out[primary] = members_sorted
    return out