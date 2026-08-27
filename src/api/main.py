# -*- coding: utf-8 -*-
"""FastAPI 서버 — 심사위원/CLI가 호출하는 API."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from src.pipeline import run_pipeline

app = FastAPI(
    title="oss4oss",
    description="OpenSource for OpenSource - 코어 파이프라인 API",
    version="0.2.0",
)


class ScanRequest(BaseModel):
    repo: str
    eco: str | None = None


@app.get("/health")
def health():
    return {"status": "ok", "service": "oss4oss"}


@app.post("/scan")
def scan(body: ScanRequest):
    """레포 URL 또는 로컬 경로 스캔."""
    try:
        result = run_pipeline(body.repo, eco=body.eco)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    return {
        "status": "ok",
        "scan_id": result["scan_id"],
        "name": result["name"],
        "ecosystem": result["eco"],
        "source_path": result["source"],
        "finding_count": result["finding_count"],
        "raw": result["raw"],
        "by_count": result["by_count"],
        "db_path": result["db_path"],
        "csv_path": result["csv_path"],
    }
