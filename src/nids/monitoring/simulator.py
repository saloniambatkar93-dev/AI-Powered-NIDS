"""Simulated traffic. Generates PACKETS for each scenario and runs them through the same
FlowAggregator used for live capture, so the features obey the same contract.

IMPORTANT: this is synthetic data. It is for demos and unit tests of pipeline mechanics.
It does NOT measure real-world detection quality; use CIC-IDS2017 for that."""
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

from nids.features.feature_schema import FEATURES
from nids.features.flow_features import ACK, FIN, PSH, RST, SYN, Packet
from .flow_aggregator import FlowAggregator

KINDS = ["Normal", "DoS", "DDoS", "PortScan", "BruteForce", "Botnet"]

SCENARIOS = {
    "Normal":     dict(ports=[80, 443, 443, 53, 22, 8080, 25], n=(6, 40), gap=("exp", 0.05), p_fwd=0.5,
                       fwd=(0, 600), bwd=(0, 1400), flags=PSH | ACK, win_f=[8192, 29200, 64240, 65535],
                       win_b=[8192, 29200, 64240, 65535], fin=True),
    "DoS":        dict(ports=[80], n=(40, 200), gap=("exp", 0.002), p_fwd=0.9, fwd=(100, 500), bwd=(0, 100),
                       flags=PSH | ACK, win_f=[29200], win_b=[235], fin=False),
    "DDoS":       dict(ports=[80, 443], n=(20, 100), gap=("exp", 0.001), p_fwd=0.95, fwd=(0, 60), bwd=(0, 20),
                       flags=ACK, win_f=[256, 512, 1024], win_b=[0], fin=False),
    "PortScan":   dict(ports=list(range(1, 10000)), n=(1, 3), gap=("exp", 0.0005), p_fwd=0.0, fwd=(0, 1),
                       bwd=(0, 1), flags=RST | ACK, win_f=[1024, 4096], win_b=[0], fin=False),
    "BruteForce": dict(ports=[22, 21], n=(12, 30), gap=("norm", 0.04, 0.01), p_fwd=0.5, fwd=(30, 90),
                       bwd=(20, 60), flags=PSH | ACK, win_f=[229, 14600], win_b=[227, 14480], fin=True),
    "Botnet":     dict(ports=[8080, 6667, 443], n=(4, 10), gap=("norm", 1.0, 0.05), p_fwd=0.5, fwd=(20, 60),
                       bwd=(20, 100), flags=PSH | ACK, win_f=[8192], win_b=[8192], fin=True),
}


def build_flow_packets(kind: str, rng: np.random.Generator, t0: float, src: str, dst: str) -> List[Packet]:
    s = SCENARIOS[kind]
    dport = int(rng.choice(s["ports"]))
    sport = int(rng.integers(1024, 65535))
    n = int(rng.integers(s["n"][0], s["n"][1]))
    udp = kind == "Normal" and dport == 53 and rng.random() < 0.5
    proto = "UDP" if udp else "TCP"
    win_f, win_b = int(rng.choice(s["win_f"])), int(rng.choice(s["win_b"]))
    t, pk = t0, []
    for i in range(n):
        if i > 0:
            g = s["gap"]
            t += max(1e-6, rng.exponential(g[1]) if g[0] == "exp" else rng.normal(g[1], g[2]))
        fwd = i == 0 or (rng.random() < s["p_fwd"] and kind != "PortScan")
        if kind == "PortScan" and i == 1:
            fwd = False
        if udp:
            flags, win = 0, 0
        elif i == 0:
            flags, win = SYN, win_f
        elif kind == "PortScan":
            flags, win = RST | ACK, win_b
        elif s["fin"] and i == n - 1:
            flags, win = FIN | ACK, win_f if fwd else win_b
        else:
            flags, win = s["flags"], win_f if fwd else win_b
        lo, hi = s["fwd"] if fwd else s["bwd"]
        payload = 0 if i == 0 else int(rng.integers(lo, max(hi, lo + 1)))
        a, b, sp, dp = (src, dst, sport, dport) if fwd else (dst, src, dport, sport)
        pk.append(Packet(t, a, b, sp, dp, proto, payload, flags, win))
    return pk


def _flows_for(kind: str, rng: np.random.Generator, src: str, dst: str):
    agg = FlowAggregator()
    out = []
    for p in build_flow_packets(kind, rng, 0.0, src, dst):
        out += agg.add(p)
    return out + agg.flush()


def make_labeled_flows(n_per_class: int = 500, seed: int = 42) -> pd.DataFrame:
    """Labelled SYNTHETIC dataset (FEATURES + Label + Category) for tests and the demo model."""
    rng = np.random.default_rng(seed)
    rows = []
    for kind in KINDS:
        for _ in range(n_per_class):
            for fr in _flows_for(kind, rng, "10.0.0.5", "192.168.1.10"):
                rows.append({**fr.features, "Category": kind})
    df = pd.DataFrame(rows)
    df["Label"] = np.where(df["Category"] == "Normal", "BENIGN", df["Category"])
    return df[FEATURES + ["Label", "Category"]]


def simulate_records(scenario: str = "mixed", count: int = 50, seed: Optional[int] = None) -> List[Dict]:
    """Flow records (IPs, ports, features, true_label) ready for the detection service."""
    rng = np.random.default_rng(seed)
    attackers = [f"203.0.113.{i}" for i in rng.integers(2, 250, size=3)]  # TEST-NET-3 documentation range
    records = []
    for _ in range(count):
        if scenario == "mixed":
            kind = "Normal" if rng.random() < 0.7 else str(rng.choice(KINDS[1:]))
        else:
            kind = scenario
        if kind == "Normal":
            src = f"10.0.0.{int(rng.integers(2, 60))}"
        elif kind == "DDoS":
            src = f"203.0.113.{int(rng.integers(2, 250))}"  # many sources
        else:
            src = str(rng.choice(attackers))
        dst = f"192.168.1.{int(rng.integers(2, 20))}"
        for fr in _flows_for(kind, rng, src, dst):
            records.append(dict(src_ip=fr.src_ip, dst_ip=fr.dst_ip, src_port=fr.src_port, dst_port=fr.dst_port,
                                protocol=fr.protocol, features=fr.features, true_label=kind))
    return records
