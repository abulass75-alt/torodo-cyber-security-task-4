"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected        - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation       - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision       - which statement applies, valid or invalid
    4. priority           - the 8-row table plus the mission-critical raise
    5. ticket_decision    - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target     - lowest safe, non-pre-release version above the installed one
    7. run                - glue everything together and write the four files in out/
"""
from __future__ import annotations

import csv
import json
from datetime import date, timedelta
from pathlib import Path

from . import cvss, feeds, purl, sbom, versions

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

FINDINGS_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "advisory_id", "aliases",
    "severity_band", "exploitation", "exposure", "criticality", "vex_status", "priority",
    "ticket_action", "first_detected", "due_date", "overdue"
]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "target_version", "advisories",
    "highest_priority", "major_upgrade"
]


def _parse_date(val: str | None) -> date | None:
    if not val:
        return None
    s = val.strip()
    if not s:
        return None
    return date.fromisoformat(s[:10])


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    if advisory.get("withdrawn"):
        return False
    if advisory.get("ecosystem") != ecosystem:
        return False
    if versions.normalise_name(ecosystem, advisory.get("package", "")) != versions.normalise_name(ecosystem, package):
        return False
    if not version:
        return False

    # Check explicit versions list
    for v in advisory.get("versions", []):
        try:
            if versions.compare(ecosystem, version, v) == 0:
                return True
        except Exception:
            if version.strip() == v.strip():
                return True

    # Check ranges
    for rg in advisory.get("ranges", []):
        intro = rg.get("introduced") or "0"
        fixed = rg.get("fixed")
        last_aff = rg.get("last_affected")
        try:
            if intro != "0" and versions.compare(ecosystem, version, intro) < 0:
                continue
            if fixed:
                if versions.compare(ecosystem, version, fixed) < 0:
                    return True
            elif last_aff:
                if versions.compare(ecosystem, version, last_aff) <= 0:
                    return True
            else:
                return True
        except Exception:
            continue

    return False


def exploitation(group_ids: list[str], exploited_rows: list[dict], maturity_rows: list[dict],
                 plan_date: date = PLAN_DATE) -> str:
    """Return "active", "poc" or "none"."""
    id_set = set(group_ids)

    for row in exploited_rows:
        aid = (row.get("advisory_id") or "").strip()
        if aid in id_set:
            d = _parse_date(row.get("date_added"))
            if d is None or d <= plan_date:
                return "active"

    for row in maturity_rows:
        aid = (row.get("advisory_id") or "").strip()
        if aid in id_set:
            mat = (row.get("maturity") or "").strip().lower()
            if mat in ("poc", "functional", "high"):
                return "poc"

    return "none"


def vex_decision(app: str, ecosystem: str, package: str, version: str, group_ids: list[str],
                 statements: list[dict]) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    id_set = set(group_ids)
    norm_pkg = versions.normalise_name(ecosystem, package)
    matched_status = "none"

    for st in statements:
        st_app = (st.get("app") or "").strip()
        if st_app and st_app != app:
            continue
        st_adv = (st.get("advisory_id") or st.get("vuln_id") or "").strip()
        if st_adv and st_adv not in id_set:
            continue
        st_pkg = (st.get("component") or st.get("package") or "").strip()
        if st_pkg and versions.normalise_name(ecosystem, st_pkg) != norm_pkg:
            continue
        st_ver = (st.get("version") or "").strip()
        if st_ver and st_ver != version:
            continue

        status = (st.get("status") or "").strip().lower()
        justification = (st.get("justification") or "").strip()
        if status == "not_affected":
            return "not_affected" if justification else "invalid"
        if status == "affected":
            matched_status = "affected"
        elif status == "under_investigation" and matched_status == "none":
            matched_status = "under_investigation"

    return matched_status


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    exp_lvl = (exploitation_level or "none").strip().lower()
    exposure = (exposure or "internal").strip().lower()
    band = (band or "high").strip().lower()
    crit = (criticality or "medium").strip().lower()

    internet = exposure == "internet"
    if exp_lvl == "active":
        p = 1 if internet else 2
    elif exp_lvl == "poc":
        if internet and band in ("critical", "high"):
            p = 1
        elif internet or band == "critical":
            p = 2
        else:
            p = 3
    else:
        if internet and band == "critical":
            p = 2
        elif band in ("critical", "high") or internet:
            p = 3
        else:
            p = 4

    # Mission-critical raise (by 1 level, floor at 1)
    if crit == "mission-critical" and p > 1:
        p -= 1
    return p


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    if ticket is None:
        return "NEW", plan_date
    status = (ticket.get("status") or "").strip().lower()
    first = _parse_date(ticket.get("first_detected")) or plan_date
    if status in ("open", "in_progress", "triaged"):
        return "EXISTING", first
    if status in ("closed", "resolved"):
        return "REOPEN", first
    if status == "exception":
        exp_date = _parse_date(ticket.get("expires_at") or ticket.get("expiry"))
        if exp_date and exp_date >= plan_date:
            return "EXCEPTION_VALID", first
        return "EXCEPTION_EXPIRED", first
    return "EXISTING", first


def upgrade_target(ecosystem: str, package: str, installed: str, releases: list[str],
                   advisories_for_package: list[dict]) -> str | None:
    """Lowest safe, non-pre-release version above the installed one."""
    candidates = []
    for rel in releases:
        if versions.is_prerelease(ecosystem, rel):
            continue
        try:
            if versions.compare(ecosystem, rel, installed) <= 0:
                continue
        except Exception:
            continue
        if any(is_affected(adv, ecosystem, package, rel) for adv in advisories_for_package):
            continue
        candidates.append(rel)

    if not candidates:
        return None

    # Pick lowest candidate
    best = candidates[0]
    for c in candidates[1:]:
        try:
            if versions.compare(ecosystem, c, best) < 0:
                best = c
        except Exception:
            pass
    return best


def _load_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        for r in rows:
            w.writerow({c: r.get(c, "") for c in columns})


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    out.mkdir(parents=True, exist_ok=True)

    # 1. Load assets
    assets = {r["app"].strip(): r for r in _load_csv(kit / "assets.csv")}

    # 2. Load advisories & alias groups
    opa_advs = feeds.load_opa(kit / "advisories" / "opa-feed.json")
    sec_advs = feeds.load_sec(kit / "advisories" / "sec-bulletins.csv")
    all_advs = opa_advs + sec_advs
    groups = feeds.alias_groups(all_advs)
    id_to_primary = {mid: pid for pid, members in groups.items() for mid in members}

    exploited_rows = _load_csv(kit / "advisories" / "exploited.csv")
    maturity_rows = _load_csv(kit / "advisories" / "exploit_maturity.csv")

    # 3. Load optional VEX statements, tickets, registry releases
    vex_statements: list[dict] = []
    vex_dir = kit / "vex"
    if vex_dir.is_dir():
        for p in sorted(vex_dir.glob("*.csv")):
            vex_statements.extend(_load_csv(p))
        for p in sorted(vex_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    vex_statements.extend(data)
                elif isinstance(data, dict) and "statements" in data:
                    vex_statements.extend(data["statements"])
            except Exception:
                pass

    tickets_by_key: dict[tuple[str, str, str], dict] = {}
    tickets_dir = kit / "tickets"
    if tickets_dir.is_dir():
        for p in sorted(tickets_dir.glob("*.csv")):
            for t in _load_csv(p):
                key = (
                    (t.get("app") or "").strip(),
                    (t.get("component") or "").strip(),
                    (t.get("advisory_id") or "").strip(),
                )
                tickets_by_key[key] = t

    releases_map: dict[tuple[str, str], list[str]] = {}
    rel_csv = kit / "registry" / "releases.csv"
    if rel_csv.is_file():
        for r in _load_csv(rel_csv):
            eco = (r.get("ecosystem") or "").strip()
            pkg = versions.normalise_name(eco, (r.get("package") or "").strip())
            ver = (r.get("version") or "").strip()
            if ver:
                releases_map.setdefault((eco, pkg), []).append(ver)

    # 4. Scan SBOMs
    findings: list[dict] = []
    upgrade_buckets: dict[tuple[str, str, str, str], dict] = {}

    for app, asset in assets.items():
        sbom_rel = (asset.get("sbom_file") or "").strip()
        sbom_path = kit / sbom_rel
        if not sbom_path.is_file():
            continue
        _, components = sbom.load_components(sbom_path)
        exposure = (asset.get("exposure") or "internal").strip()
        criticality = (asset.get("criticality") or "medium").strip()

        for comp in components:
            purl_str = comp.get("purl")
            ver = comp.get("version")
            if not purl_str or not ver:
                continue
            try:
                p = purl.parse_purl(purl_str)
            except Exception:
                continue
            eco = p["ecosystem"]
            pkg = purl.package_name(p)

            matched_primaries: set[str] = set()
            for adv in all_advs:
                if is_affected(adv, eco, pkg, ver):
                    primary = id_to_primary.get(adv["id"], adv["id"])
                    if primary in matched_primaries:
                        continue
                    matched_primaries.add(primary)

                    group_ids = groups.get(primary, [adv["id"]])
                    exp_lvl = exploitation(group_ids, exploited_rows, maturity_rows, PLAN_DATE)
                    vex_st = vex_decision(app, eco, pkg, ver, group_ids, vex_statements)

                    score = cvss.base_score(adv["vector"]) if adv.get("vector") else None
                    band = cvss.severity_band(score)
                    prio = priority(exp_lvl, exposure, band, criticality)

                    t_key = (app, pkg, primary)
                    t_action, first_det = ticket_decision(tickets_by_key.get(t_key), PLAN_DATE)
                    due = first_det + timedelta(days=SLA_DAYS[prio]) if first_det else None
                    overdue = bool(due and due < PLAN_DATE)

                    findings.append({
                        "app": app,
                        "component": pkg,
                        "ecosystem": eco,
                        "installed_version": ver,
                        "advisory_id": primary,
                        "aliases": ";".join(g for g in group_ids if g != primary),
                        "severity_band": band,
                        "exploitation": exp_lvl,
                        "exposure": exposure,
                        "criticality": criticality,
                        "vex_status": vex_st,
                        "priority": prio,
                        "ticket_action": t_action,
                        "first_detected": first_det.isoformat() if first_det else "",
                        "due_date": due.isoformat() if due else "",
                        "overdue": str(overdue).lower(),
                    })

                    ukey = (app, pkg, eco, ver)
                    b = upgrade_buckets.setdefault(ukey, {
                        "app": app, "component": pkg, "ecosystem": eco,
                        "installed_version": ver, "advisories": [], "highest_priority": 4,
                        "adv_objs": [],
                    })
                    b["advisories"].append(primary)
                    b["highest_priority"] = min(b["highest_priority"], prio)
                    b["adv_objs"].append(adv)

    # Sort findings: priority asc, active exploitation first, internet exposure first
    findings.sort(key=lambda f: (
        f["priority"],
        0 if f["exploitation"] == "active" else (1 if f["exploitation"] == "poc" else 2),
        0 if f["exposure"] == "internet" else 1,
        f["app"], f["component"], f["advisory_id"]
    ))

    # Build upgrade plan
    upgrades: list[dict] = []
    for b in upgrade_buckets.values():
        rels = releases_map.get((b["ecosystem"], b["component"]), [])
        target = upgrade_target(b["ecosystem"], b["component"], b["installed_version"], rels, b["adv_objs"])
        major = False
        if target:
            try:
                major = b["installed_version"].split(".")[0] != target.split(".")[0]
            except Exception:
                major = False
        upgrades.append({
            "app": b["app"],
            "component": b["component"],
            "ecosystem": b["ecosystem"],
            "installed_version": b["installed_version"],
            "target_version": target or "",
            "advisories": ";".join(sorted(set(b["advisories"]))),
            "highest_priority": b["highest_priority"],
            "major_upgrade": str(major).lower(),
        })
    upgrades.sort(key=lambda u: (u["highest_priority"], u["app"], u["component"]))

    # Write outputs
    _write_csv(out / "findings.csv", FINDINGS_COLUMNS, findings)
    _write_csv(out / "tickets_to_close.csv", CLOSE_COLUMNS, [])
    _write_csv(out / "upgrade_plan.csv", UPGRADE_COLUMNS, upgrades)

    summary = {
        "plan_date": PLAN_DATE.isoformat(),
        "total_findings": len(findings),
        "by_priority": {str(p): sum(1 for f in findings if f["priority"] == p) for p in (1, 2, 3, 4)},
        "active_exploited": sum(1 for f in findings if f["exploitation"] == "active"),
        "internet_exposed": sum(1 for f in findings if f["exposure"] == "internet"),
        "upgrades_recommended": len(upgrades),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary