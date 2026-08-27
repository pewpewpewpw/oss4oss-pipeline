# -*- coding: utf-8 -*-
"""통합 findings → SQLite 적재."""
import csv
import json
from datetime import datetime, timezone

from src.db import get_connection, init_db

from .common import SEV_RANK, jload, make_purl, norm_pkg


def sbom_components(sbom_path, eco: str):
    data = jload(sbom_path)
    comps = {}
    for c in data.get("components") or []:
        name = c.get("name") or ""
        ver = c.get("version") or ""
        if not name:
            continue
        purl = c.get("purl") or make_purl(eco, name, ver)
        entry = dict(purl=purl, name=name, version=ver, eco=eco)
        comps[(norm_pkg(name, eco), ver)] = entry
    return comps


def load_findings(scan_meta: dict, findings: dict, sbom_path: str, db_path: str = None):
    """
    scan_meta: name, eco, url, source
    returns scan_id
    """
    init_db(db_path)
    conn = get_connection(db_path)
    sbom_comps = sbom_components(sbom_path, scan_meta["eco"])
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO scan(name, ecosystem, url, source_path, scanned_at) VALUES (?,?,?,?,?)",
        (
            scan_meta["name"],
            scan_meta["eco"],
            scan_meta.get("url"),
            scan_meta.get("source"),
            now,
        ),
    )
    scan_id = cur.lastrowid

    for c in sbom_comps.values():
        cur.execute(
            "INSERT OR IGNORE INTO component(purl, name, version, ecosystem) VALUES (?,?,?,?)",
            (c["purl"], c["name"], c["version"], c["eco"]),
        )

    for f in findings.values():
        purl = f.get("purl") or make_purl(f["eco"], f["pkg"], f["ver"])
        cur.execute(
            "INSERT OR IGNORE INTO component(purl, name, version, ecosystem) VALUES (?,?,?,?)",
            (purl, f["pkg"], f["ver"], f["eco"]),
        )
        cur.execute("SELECT id FROM component WHERE purl=?", (purl,))
        row = cur.fetchone()
        if not row:
            cur.execute(
                "SELECT id FROM component WHERE lower(name)=lower(?) AND version=?",
                (f["pkg"], f["ver"]),
            )
            row = cur.fetchone()
        if not row:
            continue
        component_id = row[0]

        aliases = sorted(f["aliases"])
        cur.execute(
            "INSERT INTO vulnerability(vuln_id, aliases, severity, fixed_version) VALUES (?,?,?,?) "
            "ON CONFLICT(vuln_id) DO UPDATE SET "
            "aliases=excluded.aliases, "
            "severity=CASE WHEN excluded.severity!='UNKNOWN' THEN excluded.severity ELSE vulnerability.severity END, "
            "fixed_version=COALESCE(NULLIF(excluded.fixed_version,''), vulnerability.fixed_version)",
            (f["vuln"], json.dumps(aliases), f["sev"], f["fixed"] or None),
        )
        cur.execute("SELECT id FROM vulnerability WHERE vuln_id=?", (f["vuln"],))
        vulnerability_id = cur.fetchone()[0]

        scanners = sorted(f["scanners"])
        cur.execute(
            "INSERT OR IGNORE INTO finding(scan_id, component_id, vulnerability_id, scanners, scanner_count) "
            "VALUES (?,?,?,?,?)",
            (scan_id, component_id, vulnerability_id, json.dumps(scanners), len(scanners)),
        )
        cur.execute(
            "SELECT id FROM finding WHERE scan_id=? AND component_id=? AND vulnerability_id=?",
            (scan_id, component_id, vulnerability_id),
        )
        finding_id = cur.fetchone()[0]
        cur.execute(
            "INSERT OR IGNORE INTO judgment(finding_id, verdict, rationale) VALUES (?,?,?)",
            (finding_id, None, None),
        )

    conn.commit()
    counts = {
        t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        for t in ("scan", "component", "vulnerability", "finding", "judgment")
    }
    conn.close()
    return scan_id, counts


def export_csv(findings, path):
    rows = sorted(
        findings.values(),
        key=lambda f: (-SEV_RANK.get(f["sev"], -1), f["pkg"], f["vuln"]),
    )
    with open(path, "w", newline="", encoding="utf-8-sig") as fp:
        w = csv.writer(fp)
        w.writerow([
            "패키지", "버전", "purl", "심각도", "대표취약점ID",
            "탐지(G/T/O)", "동의스캐너수", "수정버전", "별칭",
        ])
        for f in rows:
            det = "".join([
                "G" if "grype" in f["scanners"] else ".",
                "T" if "trivy" in f["scanners"] else ".",
                "O" if "osv" in f["scanners"] else ".",
            ])
            w.writerow([
                f["pkg"], f["ver"], f.get("purl", ""), f["sev"], f["vuln"],
                det, len(f["scanners"]), f["fixed"] or "",
                " | ".join(sorted(f["aliases"])),
            ])
