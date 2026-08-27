# -*- coding: utf-8 -*-
import json
import re

GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.I)
SEV_RANK = {
    "CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "MODERATE": 2,
    "LOW": 1, "NEGLIGIBLE": 0, "UNKNOWN": -1, "": -1, None: -1,
}


def sev_up(s):
    if not s:
        return "UNKNOWN"
    s = s.upper()
    return "MEDIUM" if s == "MODERATE" else s


def id_kind(i):
    u = i.upper()
    for k in ("CVE", "GHSA", "PYSEC", "OSV"):
        if u.startswith(k + "-"):
            return k
    return "기타"


def norm_pkg(name, eco):
    n = name.strip()
    return re.sub(r"[-_.]+", "-", n).lower() if eco == "pypi" else n.lower()


def make_purl(eco, name, ver):
    if eco == "npm":
        if name.startswith("@"):
            enc = name.replace("@", "%40")
            return f"pkg:npm/{enc}@{ver}"
        return f"pkg:npm/{name}@{ver}"
    if eco == "pypi":
        return f"pkg:pypi/{norm_pkg(name, 'pypi')}@{ver}"
    return f"pkg:{eco}/{name}@{ver}"


class UF:
    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[ra] = rb


def jload(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return json.load(f)
