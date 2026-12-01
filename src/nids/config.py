"""Central configuration. All values come from environment variables / .env (no hardcoded secrets).
Settings are read at call time so tests can override them with monkeypatch."""
import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:  # python-dotenv is optional at runtime
    pass


@dataclass(frozen=True)
class Settings:
    database_url: str
    model_path: Path
    api_url: str
    recall_target: float
    reports_dir: Path


def get_settings() -> Settings:
    model = Path(os.getenv("NIDS_MODEL_PATH", str(ROOT / "models" / "nids_model.joblib")))
    if not model.is_absolute():
        model = ROOT / model
    return Settings(
        database_url=os.getenv("DATABASE_URL", f"sqlite:///{ROOT / 'nids.db'}"),
        model_path=model,
        api_url=os.getenv("NIDS_API_URL", "http://127.0.0.1:8000"),
        recall_target=float(os.getenv("NIDS_RECALL_TARGET", "0.98")),
        reports_dir=ROOT / "reports",
    )
