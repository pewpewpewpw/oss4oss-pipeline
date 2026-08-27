# -*- coding: utf-8 -*-
"""스캐너 3종 JSON → alias 통합 findings."""
from .common import (
    GHSA_RE, SEV_RANK, UF, id_kind, jload, make_purl, norm_pkg, sev_up,
)


def parse_grype(data, eco):
    out = []
    for m in data.get("matches", []) or []:
        v = m["vulnerability"]
        a = m["artifact"]
        ids = [v["id"]] + [rv["id"] for rv in m.get("relatedVulnerabilities", [])]
        fixed = v.get("fix", {}).get("versions", []) or []
        purl = a.get("purl") or make_purl(eco, a["name"], a.get("version", ""))
        out.append(dict(
            pkg=a["name"], ver=a.get("version", ""), eco=eco, purl=purl,
            ids=ids, sev=sev_up(v.get("severity")), fixed=",".join(fixed),
        ))
    return out


def parse_trivy(data, eco):
    out = []
    for r in data.get("Results", []) or []:
        for v in (r.get("Vulnerabilities") or []):
            ids = [v["VulnerabilityID"]]
            for ref in (v.get("References") or []):
                ids += GHSA_RE.findall(ref)
            name = v["PkgName"]
            ver = v.get("InstalledVersion", "")
            purl = (v.get("PkgIdentifier") or {}).get("PURL") or make_purl(eco, name, ver)
            out.append(dict(
                pkg=name, ver=ver, eco=eco, purl=purl,
                ids=ids, sev=sev_up(v.get("Severity")),
                fixed=v.get("FixedVersion", "") or "",
            ))
    return out


def parse_osv(data, eco):
    out = []
    for r in data.get("results", []) or []:
        for p in r.get("packages", []) or []:
            pk = p.get("package", {})
            name = pk.get("name", "")
            ver = pk.get("version", "")
            e = (pk.get("ecosystem", "") or eco).lower()
            e = "pypi" if e.startswith("pypi") else ("npm" if "npm" in e else eco)
            purl = pk.get("purl") or make_purl(e, name, ver)
            for v in p.get("vulnerabilities", []) or []:
                ids = [v["id"]] + (v.get("aliases") or [])
                sev = "UNKNOWN"
                ds = v.get("database_specific", {}) or {}
                if isinstance(ds.get("severity"), str):
                    sev = sev_up(ds["severity"])
                out.append(dict(
                    pkg=name, ver=ver, eco=e, purl=purl,
                    ids=ids, sev=sev, fixed="",
                ))
    return out


def consolidate(scanners):
    uf = UF()
    for s in scanners:
        for r in scanners[s]:
            if not r["ids"]:
                continue
            base = r["ids"][0]
            for i in r["ids"]:
                uf.union(base, i)

    def canon(ids):
        root = uf.find(ids[0])
        members = [k for k in uf.p if uf.find(k) == root]
        cves = sorted(m for m in members if id_kind(m) == "CVE")
        ghsa = sorted(m for m in members if id_kind(m) == "GHSA")
        rep = cves[0] if cves else (ghsa[0] if ghsa else sorted(members)[0])
        return rep, members

    findings = {}
    for s in scanners:
        for r in scanners[s]:
            if not r["ids"]:
                continue
            rep, members = canon(r["ids"])
            key = (norm_pkg(r["pkg"], r["eco"]), r["ver"], rep)
            f = findings.get(key)
            if not f:
                f = dict(
                    pkg=r["pkg"], ver=r["ver"], eco=r["eco"],
                    purl=r.get("purl") or make_purl(r["eco"], r["pkg"], r["ver"]),
                    vuln=rep, aliases=set(members),
                    sev="UNKNOWN", fixed="", scanners=set(),
                )
                findings[key] = f
            f["scanners"].add(s)
            f["aliases"].update(members)
            if SEV_RANK.get(r["sev"], -1) > SEV_RANK.get(f["sev"], -1):
                f["sev"] = r["sev"]
            if not f["fixed"] and r["fixed"]:
                f["fixed"] = r["fixed"]
            if r.get("purl"):
                f["purl"] = r["purl"]
    return findings


def consolidate_from_files(grype_path, trivy_path, osv_path, eco: str):
    scanners = {
        "grype": parse_grype(jload(grype_path), eco),
        "trivy": parse_trivy(jload(trivy_path), eco),
        "osv": parse_osv(jload(osv_path), eco),
    }
    raw = {s: len(scanners[s]) for s in scanners}
    return consolidate(scanners), raw
