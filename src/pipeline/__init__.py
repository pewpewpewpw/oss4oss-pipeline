"""스캔 파이프라인: resolve → SBOM → scanners → consolidate → DB."""
from .runner import run_pipeline

__all__ = ["run_pipeline"]
