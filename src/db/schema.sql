-- 공용 DB 스키마 (파트 1)
-- judgment.verdict / rationale 는 비워 두고 2-A·2-B·4가 채움

CREATE TABLE IF NOT EXISTS scan (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    url TEXT,
    source_path TEXT,
    scanned_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS component (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    purl TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    UNIQUE(purl)
);

CREATE TABLE IF NOT EXISTS vulnerability (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_id TEXT NOT NULL UNIQUE,
    aliases TEXT NOT NULL,
    severity TEXT NOT NULL,
    fixed_version TEXT
);

CREATE TABLE IF NOT EXISTS finding (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    component_id INTEGER NOT NULL,
    vulnerability_id INTEGER NOT NULL,
    scanners TEXT NOT NULL,
    scanner_count INTEGER NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scan(id),
    FOREIGN KEY(component_id) REFERENCES component(id),
    FOREIGN KEY(vulnerability_id) REFERENCES vulnerability(id),
    UNIQUE(scan_id, component_id, vulnerability_id)
);

CREATE TABLE IF NOT EXISTS judgment (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL UNIQUE,
    verdict TEXT,
    rationale TEXT,
    FOREIGN KEY(finding_id) REFERENCES finding(id)
);
