"""Dataset loading. CIC-IDS2017 'MachineLearningCVE' CSVs and the UNSW-NB15 training/testing CSVs."""
import re
from pathlib import Path
from typing import Optional

import pandas as pd

from nids.features.feature_schema import FEATURES

CATEGORY_MAP = {
    "benign": "Normal",
    "dos hulk": "DoS", "dos goldeneye": "DoS", "dos slowloris": "DoS", "dos slowhttptest": "DoS",
    "ddos": "DDoS", "portscan": "PortScan",
    "ftp-patator": "BruteForce", "ssh-patator": "BruteForce", "web attack - brute force": "BruteForce",
    "bot": "Botnet",
    "web attack - xss": "WebAttack", "web attack - sql injection": "WebAttack",
    "infiltration": "Other", "heartbleed": "Other",
}


def normalize_label(label) -> str:
    """Fix the corrupted dash in CIC-IDS2017 web-attack labels ('Web Attack \x96 XSS')."""
    s = re.sub(r"\s*[^\x20-\x7e]+\s*", " - ", str(label))
    return re.sub(r"\s+", " ", s).strip()


def to_category(label: str) -> str:
    return CATEGORY_MAP.get(normalize_label(label).lower(), "Other")


def load_cic_ids2017(data_dir, max_benign: Optional[int] = None, seed: int = 42) -> pd.DataFrame:
    files = sorted(Path(data_dir).glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files in {data_dir}. Download CIC-IDS2017 (MachineLearningCVE) there.")
    wanted = set(FEATURES) | {"Label"}
    frames = []
    for f in files:
        # encoding latin-1: the original files contain a cp1252 byte in web-attack labels
        df = pd.read_csv(f, encoding="latin-1", low_memory=False, skipinitialspace=True)
        df.columns = [c.strip() for c in df.columns]
        missing = wanted - set(df.columns)
        if missing:
            raise ValueError(f"{f.name} lacks expected columns: {sorted(missing)[:5]}")
        frames.append(df[list(wanted)])
        print(f"  loaded {f.name}: {len(df):,} rows")
    df = pd.concat(frames, ignore_index=True)
    df["Label"] = df["Label"].map(normalize_label)
    df["Category"] = df["Label"].map(to_category)
    if max_benign:
        benign = df[df["Category"] == "Normal"]
        if len(benign) > max_benign:
            df = pd.concat([df[df["Category"] != "Normal"], benign.sample(max_benign, random_state=seed)])
    return df.reset_index(drop=True)


def load_unsw_nb15(path) -> pd.DataFrame:
    """UNSW-NB15 (UNSW_NB15_training-set.csv). Features differ from CIC, so it gets its own model."""
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip() for c in df.columns]
    if "attack_cat" not in df.columns or "label" not in df.columns:
        raise ValueError("Expected the UNSW-NB15 training/testing-set CSV with 'attack_cat' and 'label' columns.")
    df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip().replace({"": "Normal"})
    return df.drop(columns=[c for c in ("id",) if c in df.columns])
