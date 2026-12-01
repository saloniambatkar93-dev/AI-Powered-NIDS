"""Shared feature math: turns the packets of ONE flow into the FEATURES vector.
Used by the live Scapy capture and the simulator, so both match the training schema."""
from dataclasses import dataclass
from typing import Dict, List

import numpy as np

from .feature_schema import FEATURES

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


@dataclass
class Packet:
    ts: float          # seconds
    src: str
    dst: str
    sport: int
    dport: int
    proto: str         # "TCP" | "UDP"
    payload_len: int   # transport payload bytes
    flags: int = 0     # TCP flag bits (0 for UDP)
    win: int = 0       # TCP window size


def _stats(values):
    """(max, min, mean, std) with sample std (ddof=1) like pandas/CICFlowMeter; zeros if empty."""
    if len(values) == 0:
        return 0.0, 0.0, 0.0, 0.0
    a = np.asarray(values, dtype=float)
    std = float(a.std(ddof=1)) if len(a) > 1 else 0.0
    return float(a.max()), float(a.min()), float(a.mean()), std


def compute_flow_features(packets: List[Packet]) -> Dict[str, float]:
    if not packets:
        raise ValueError("A flow needs at least one packet")
    pk = sorted(packets, key=lambda p: p.ts)
    first = pk[0]
    fwd_ep = (first.src, first.sport)
    fwd = [p for p in pk if (p.src, p.sport) == fwd_ep]
    bwd = [p for p in pk if (p.src, p.sport) != fwd_ep]

    ts = np.array([p.ts for p in pk], dtype=float)
    duration_us = float((ts[-1] - ts[0]) * 1e6)
    iat = np.diff(ts) * 1e6
    iat_max, iat_min, iat_mean, iat_std = _stats(iat)

    f_len = [p.payload_len for p in fwd]
    b_len = [p.payload_len for p in bwd]
    a_len = f_len + b_len
    fmax, fmin, fmean, fstd = _stats(f_len)
    bmax, bmin, bmean, bstd = _stats(b_len)
    amax, amin, amean, astd = _stats(a_len)

    total_bytes = float(sum(a_len))
    secs = duration_us / 1e6
    flag_count = lambda bit: float(sum(1 for p in pk if p.flags & bit))

    f = {
        "Destination Port": float(first.dport),
        "Flow Duration": duration_us,
        "Total Fwd Packets": float(len(fwd)),
        "Total Backward Packets": float(len(bwd)),
        "Total Length of Fwd Packets": float(sum(f_len)),
        "Total Length of Bwd Packets": float(sum(b_len)),
        "Fwd Packet Length Max": fmax, "Fwd Packet Length Min": fmin,
        "Fwd Packet Length Mean": fmean, "Fwd Packet Length Std": fstd,
        "Bwd Packet Length Max": bmax, "Bwd Packet Length Min": bmin,
        "Bwd Packet Length Mean": bmean, "Bwd Packet Length Std": bstd,
        "Flow Bytes/s": total_bytes / secs if secs > 0 else 0.0,
        "Flow Packets/s": len(pk) / secs if secs > 0 else 0.0,
        "Flow IAT Mean": iat_mean, "Flow IAT Std": iat_std, "Flow IAT Max": iat_max, "Flow IAT Min": iat_min,
        "FIN Flag Count": flag_count(FIN), "SYN Flag Count": flag_count(SYN), "RST Flag Count": flag_count(RST),
        "PSH Flag Count": flag_count(PSH), "ACK Flag Count": flag_count(ACK), "URG Flag Count": flag_count(URG),
        "Min Packet Length": amin, "Max Packet Length": amax,
        "Packet Length Mean": amean, "Packet Length Std": astd,
        # CICFlowMeter uses -1 when no window value exists (UDP or no packet in that direction)
        "Init_Win_bytes_forward": float(fwd[0].win) if first.proto == "TCP" else -1.0,
        "Init_Win_bytes_backward": float(bwd[0].win) if (bwd and bwd[0].proto == "TCP") else -1.0,
    }
    assert list(f.keys()) == FEATURES, "feature order drifted from feature_schema"
    return f
