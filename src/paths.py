# -*- coding: utf-8 -*-
"""프로젝트 루트 기준 경로. 데모(scan-demo)와 분리된 제품 작업 디렉터리."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.environ.get("OSS4OSS_DATA", os.path.join(ROOT, "data"))
WORKSPACE_DIR = os.environ.get("OSS4OSS_WORKSPACE", os.path.join(ROOT, "workspace"))
RAW_DIR = os.environ.get("OSS4OSS_RAW", os.path.join(ROOT, "raw"))
DB_PATH = os.path.join(DATA_DIR, "oss4oss.db")
SCHEMA_PATH = os.path.join(ROOT, "src", "db", "schema.sql")

# 스캐너 바이너리: OSS4OSS_BIN > oss4oss/bin > 옆 scan-demo/pipeline/bin
_default_bin = os.path.join(ROOT, "bin")
_demo_bin = os.path.normpath(
    os.path.join(ROOT, "..", "scan-demo", "pipeline", "bin")
)
if os.environ.get("OSS4OSS_BIN"):
    BIN_DIR = os.environ["OSS4OSS_BIN"]
elif os.path.isdir(_default_bin):
    BIN_DIR = _default_bin
else:
    BIN_DIR = _demo_bin


def ensure_dirs():
    for d in (DATA_DIR, WORKSPACE_DIR, RAW_DIR):
        os.makedirs(d, exist_ok=True)
