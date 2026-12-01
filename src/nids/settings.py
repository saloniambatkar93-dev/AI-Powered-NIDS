"""Environment-based configuration. Read at call time (no hard-coded secrets)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:  # .env is optional
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parents[2]


def _path(env: str, default: str) -> Path:
    p = Path(os.getenv(env, default))
    return p if p.is_absolute() else ROOT / p


@dataclass(frozen=True)
class Settings:
    database_url: str
    model_dir: Path
    reports_dir: Path
    api_url: str
    api_key: str


def get_settings() -> Settings:
    db = os.getenv("DATABASE_URL", "sqlite:///nids.db")
    if db.startswith("sqlite:///") and not db.startswith("sqlite:////") and ":memory:" not in db:
        db = "sqlite:///" + str(ROOT / db[len("sqlite:///"):])
    return Settings(
        database_url=db,
        model_dir=_path("MODEL_DIR", "models"),
        reports_dir=_path("REPORTS_DIR", "reports"),
        api_url=os.getenv("API_URL", "http://127.0.0.1:8000").rstrip("/"),
        api_key=os.getenv("API_KEY", ""),
    )
