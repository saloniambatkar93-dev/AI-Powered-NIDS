"""THE feature contract.

Training, the Scapy flow aggregator, the simulator and the API all use this exact list and order.
Every feature is a CIC-IDS2017 column that can be computed from raw packets. CICFlowMeter-only
features (active/idle, bulk, subflow, header-length variants...) are deliberately NOT used,
because a packet-capture pipeline cannot reproduce them faithfully.

Units follow CICFlowMeter: durations / IATs in microseconds, lengths are TCP/UDP payload bytes.
"""
from typing import Iterable, Mapping, Union

import numpy as np
import pandas as pd

FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
]


class FeatureMismatchError(ValueError):
    """Raised when a feature vector does not match the training schema."""


def validate_vector(data: Union[pd.DataFrame, Mapping[str, float], Iterable[Mapping[str, float]]]) -> pd.DataFrame:
    """Return a float DataFrame with columns exactly in FEATURES order, or raise FeatureMismatchError."""
    if isinstance(data, pd.DataFrame):
        df = data
    elif isinstance(data, Mapping):
        df = pd.DataFrame([data])
    else:
        df = pd.DataFrame(list(data))
    cols = set(df.columns)
    missing = [f for f in FEATURES if f not in cols]
    extra = sorted(cols - set(FEATURES))
    if missing or extra:
        raise FeatureMismatchError(f"Feature mismatch. Missing: {missing[:8]} Unexpected: {extra[:8]}")
    out = df[FEATURES].apply(pd.to_numeric, errors="coerce").astype(float)
    if out.isna().any().any() or not np.isfinite(out.to_numpy()).all():
        raise FeatureMismatchError("Feature values must be finite numbers (no NaN/inf/non-numeric).")
    return out
