# -*- coding: utf-8 -*-
"""CLI: python -m src.cli scan <레포>"""
import sys

import click

from src.pipeline import run_pipeline


@click.group()
def main():
    """oss4oss - OpenSource for OpenSource CLI"""


@main.command("scan")
@click.argument("repo")
@click.option("--eco", type=click.Choice(["npm", "pypi"]), default=None, help="생태계 강제")
@click.option(
    "--from-raw",
    default=None,
    help="기존 스캐너 JSON 폴더 (스캐너 실행 생략, 예: ../scan-demo/pipeline/proj-out)",
)
def scan_cmd(repo: str, eco: str | None, from_raw: str | None):
    """레포 URL 또는 로컬 경로를 스캔해 DB에 적재한다."""
    click.echo(f"[oss4oss] scan target: {repo}")
    try:
        result = run_pipeline(repo, eco=eco, from_raw=from_raw)
    except Exception as e:
        click.echo(f"[oss4oss] FAILED: {e}", err=True)
        sys.exit(1)

    click.echo(f"[oss4oss] name={result['name']} eco={result['eco']}")
    click.echo(f"[oss4oss] source={result['source']}")
    if result.get("prepared"):
        click.echo(f"[oss4oss] prepare: {result['prepared']}")
    raw = result["raw"]
    click.echo(f"[oss4oss] raw G/T/O = {raw['grype']}/{raw['trivy']}/{raw['osv']}")
    click.echo(f"[oss4oss] findings = {result['finding_count']}")
    bc = result["by_count"]
    click.echo(
        f"[oss4oss] agreement 3/2/1 = {bc.get(3, 0)}/{bc.get(2, 0)}/{bc.get(1, 0)}"
    )
    click.echo(f"[oss4oss] scan_id={result['scan_id']} db={result['db_path']}")
    click.echo(f"[oss4oss] csv={result['csv_path']}")
    click.echo(f"[oss4oss] raw_dir={result['raw_dir']}")


if __name__ == "__main__":
    main()
