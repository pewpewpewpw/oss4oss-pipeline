# -*- coding: utf-8 -*-
"""원샷 파이프라인: resolve → scan → consolidate → load."""
import os
import re
import shutil
import subprocess
from collections import defaultdict
from urllib.parse import urlparse

from src.paths import DB_PATH, RAW_DIR, WORKSPACE_DIR, ensure_dirs

from .common import SEV_RANK
from .consolidate import consolidate_from_files
from .load import export_csv, load_findings
from .scan import run_scanners


def detect_ecosystem(source_path: str) -> str:
    if os.path.isfile(os.path.join(source_path, "package-lock.json")) or os.path.isfile(
        os.path.join(source_path, "package.json")
    ):
        return "npm"
    if os.path.isfile(os.path.join(source_path, "requirements.txt")) or os.path.isfile(
        os.path.join(source_path, "pyproject.toml")
    ):
        return "pypi"
    return "npm"


def _slug_from_repo(repo: str) -> str:
    if re.match(r"^https?://", repo) or repo.startswith("git@"):
        path = urlparse(repo).path if repo.startswith("http") else repo.split(":")[-1]
        name = path.rstrip("/").split("/")[-1]
        return re.sub(r"\.git$", "", name) or "repo"
    abs_path = os.path.abspath(repo).rstrip("\\/")
    base = os.path.basename(abs_path) or "repo"
    # .../dvna/src 형태면 상위 폴더명을 프로젝트명으로 사용
    if base.lower() in ("src", "source", "."):
        parent = os.path.basename(os.path.dirname(abs_path))
        if parent:
            return parent
    return base


def resolve_source(repo: str) -> tuple[str, str, str | None]:
    """
    Returns: (source_path, name, url_or_none)
    로컬 경로면 그대로, URL이면 workspace/에 clone.
    """
    ensure_dirs()
    name = _slug_from_repo(repo)

    if os.path.isdir(repo):
        return os.path.abspath(repo), name, None

    if re.match(r"^https?://", repo) or repo.startswith("git@"):
        dest = os.path.join(WORKSPACE_DIR, name)
        if os.path.isdir(dest):
            shutil.rmtree(dest, ignore_errors=True)
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", repo, dest],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git clone 실패: {proc.stderr or proc.stdout}")
        return dest, name, repo

    raise FileNotFoundError(f"레포를 찾을 수 없음: {repo}")


def _npm_cmd() -> list[str]:
    npm = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm:
        raise RuntimeError(
            "npm 이 없습니다. Node.js를 설치하거나 Docker 이미지를 사용하세요."
        )
    # Windows: npm.cmd 는 shell 없이 바로 실행 가능
    return [npm]


def prepare_dependencies(source_path: str, eco: str) -> str | None:
    """
    스캔 전 의존성 버전을 확정한다.
    npm: package.json 만 있고 package-lock.json 없으면 npm install --package-lock-only
         (실패 시 npm install 로 폴백)
    반환: 수행한 작업 설명 또는 None
    """
    if eco != "npm":
        return None

    pkg = os.path.join(source_path, "package.json")
    lock = os.path.join(source_path, "package-lock.json")
    if not os.path.isfile(pkg):
        return None
    if os.path.isfile(lock):
        return None

    npm = _npm_cmd()
    # 1) lock만 생성 (빠르고 SBOM에 충분)
    proc = subprocess.run(
        npm + ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=source_path,
        capture_output=True,
        text=True,
        timeout=600,
    )
    if proc.returncode == 0 and os.path.isfile(lock):
        return "npm install --package-lock-only (lock 생성)"

    # 2) 폴백: 전체 install
    proc = subprocess.run(
        npm + ["install", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=source_path,
        capture_output=True,
        text=True,
        timeout=900,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "package-lock.json 이 없어 npm install 을 시도했으나 실패했습니다.\n"
            f"{proc.stderr or proc.stdout}"
        )
    return "npm install (lock/node_modules 생성)"


def _paths_from_raw(raw_dir: str, name: str) -> dict:
    paths = dict(
        sbom=os.path.join(raw_dir, f"{name}_sbom.json"),
        grype=os.path.join(raw_dir, f"{name}_grype.json"),
        trivy=os.path.join(raw_dir, f"{name}_trivy.json"),
        osv=os.path.join(raw_dir, f"{name}_osv.json"),
    )
    for k, p in paths.items():
        if not os.path.isfile(p):
            raise FileNotFoundError(f"raw 파일 없음 ({k}): {p}")
    return paths


def run_pipeline(repo: str, eco: str | None = None, from_raw: str | None = None) -> dict:
    """
    repo: URL 또는 로컬 경로
    from_raw: 이미 있는 JSON 폴더를 쓰면 스캐너 실행을 건너뜀
    """
    source, name, url = resolve_source(repo)
    eco = eco or detect_ecosystem(source)
    raw_dir = os.path.join(RAW_DIR, name)
    prepared = None

    if from_raw:
        raw_dir = os.path.abspath(from_raw)
        paths = _paths_from_raw(raw_dir, name)
    else:
        prepared = prepare_dependencies(source, eco)
        paths = run_scanners(source, raw_dir, name)

    findings, raw = consolidate_from_files(
        paths["grype"], paths["trivy"], paths["osv"], eco,
    )

    by_count = defaultdict(int)
    sevc = defaultdict(int)
    for f in findings.values():
        by_count[len(f["scanners"])] += 1
        sevc[f["sev"]] += 1

    csv_path = os.path.join(raw_dir, f"{name}_consolidated.csv")
    export_csv(findings, csv_path)

    scan_meta = dict(name=name, eco=eco, url=url, source=source)
    scan_id, counts = load_findings(scan_meta, findings, paths["sbom"], DB_PATH)

    return dict(
        name=name,
        eco=eco,
        source=source,
        url=url,
        raw=raw,
        finding_count=len(findings),
        by_count=dict(by_count),
        severity=dict(sevc),
        scan_id=scan_id,
        db_path=DB_PATH,
        csv_path=csv_path,
        raw_dir=raw_dir,
        counts=counts,
        prepared=prepared,
    )
