# -*- coding: utf-8 -*-
"""Syft + Grype/Trivy/osv-scanner 실행 (상세가이드: SBOM 입력)."""
import os
import shutil
import subprocess

from src.paths import BIN_DIR, ensure_dirs


def _tool(name: str, linux_name: str) -> str:
    """bin/<name>/<exe> → BIN_DIR/<linux> → PATH 순으로 탐색."""
    win_exe = f"{linux_name}.exe"
    candidates = [
        os.path.join(BIN_DIR, name, win_exe),
        os.path.join(BIN_DIR, name, linux_name),
        os.path.join(BIN_DIR, win_exe),
        os.path.join(BIN_DIR, linux_name),
        shutil.which(linux_name) or "",
        shutil.which(win_exe) or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    raise FileNotFoundError(
        f"도구 없음: {linux_name}. BIN_DIR={BIN_DIR} 또는 PATH를 확인하세요."
    )


def _run(cmd, timeout=600):
    env = os.environ.copy()
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
    # Windows Device Guard: 직접 CreateProcess 차단되는 경우 cmd 경유
    if os.name == "nt":
        cmd = ["cmd", "/c"] + list(cmd)
    # osv는 취약점 있으면 exit 1 → 정상
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, env=env,
    )
    return proc


def run_scanners(source_path: str, raw_dir: str, name: str) -> dict:
    """
    source_path 스캔 → raw_dir 에 JSON 저장.
    Returns: {sbom, grype, trivy, osv, sbom_cdx}
    """
    ensure_dirs()
    os.makedirs(raw_dir, exist_ok=True)
    source_path = os.path.abspath(source_path)

    syft = _tool("syft", "syft")
    grype = _tool("grype", "grype")
    trivy = _tool("trivy", "trivy")
    osv = _tool("osv", "osv-scanner")

    sbom = os.path.join(raw_dir, f"{name}_sbom.json")
    sbom_cdx = os.path.join(raw_dir, f"{name}_sbom.cdx.json")
    gout = os.path.join(raw_dir, f"{name}_grype.json")
    tout = os.path.join(raw_dir, f"{name}_trivy.json")
    oout = os.path.join(raw_dir, f"{name}_osv.json")

    r = _run([syft, f"dir:{source_path}", "-o", f"cyclonedx-json={sbom}", "-q"], 300)
    if r.returncode != 0 or not os.path.isfile(sbom):
        raise RuntimeError(f"Syft 실패: {r.stderr or r.stdout}")

    r = _run([grype, f"sbom:{sbom}", "-o", "json", "--file", gout], 300)
    if r.returncode != 0 or not os.path.isfile(gout):
        raise RuntimeError(f"Grype 실패: {r.stderr or r.stdout}")

    r = _run(
        [trivy, "sbom", sbom, "--format", "json", "--output", tout],
        600,
    )
    if not os.path.isfile(tout):
        raise RuntimeError(f"Trivy 실패: {r.stderr or r.stdout}")

    shutil.copy2(sbom, sbom_cdx)
    r = _run(
        [osv, "-L", sbom_cdx, "--format=json", f"--output-file={oout}"],
        300,
    )
    # exit 1 = vulns found (ok); missing file = fail
    if not os.path.isfile(oout):
        raise RuntimeError(f"osv-scanner 실패: {r.stderr or r.stdout}")

    return dict(sbom=sbom, sbom_cdx=sbom_cdx, grype=gout, trivy=tout, osv=oout)
