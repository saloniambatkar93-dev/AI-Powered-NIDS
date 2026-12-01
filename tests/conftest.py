import pytest

from nids.monitoring.simulator import simulate_records


@pytest.fixture(scope="session")
def model_path(tmp_path_factory):
    """Trains a SMALL model on SYNTHETIC flows. Tests check pipeline mechanics, not real-world accuracy."""
    from nids.training.train import train_synthetic
    d = tmp_path_factory.mktemp("model")
    path = d / "model.joblib"
    train_synthetic(path, n_per_class=150, seed=1, reports_dir=d, n_estimators=40, write_db=False)
    return path


@pytest.fixture()
def env(monkeypatch, tmp_path, model_path):
    monkeypatch.setenv("NIDS_MODEL_PATH", str(model_path))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    return tmp_path


@pytest.fixture(scope="session")
def detector(model_path):
    from nids.detection.detector import Detector
    return Detector.load(model_path)


@pytest.fixture()
def sample_records():
    return simulate_records("mixed", 60, seed=99)
