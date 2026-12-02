from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
FIXTURES = ROOT / "tests" / "fixtures"


def _ensure_importable() -> None:
    if str(SRC) not in sys.path:
        sys.path.insert(0, str(SRC))


_ensure_importable()

from staticpe.analysis.orchestrator import analyze_file  # noqa: E402


def fixture_path(name: str) -> Path:
    return FIXTURES / name


@pytest.fixture(scope="session")
def analysis():
    cache: dict[str, dict] = {}

    def _analyze(name: str) -> dict:
        if name not in cache:
            cache[name] = analyze_file(fixture_path(name))
        return cache[name]

    return _analyze
