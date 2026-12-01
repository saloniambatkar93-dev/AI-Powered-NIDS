"""Packets -> bidirectional flows (5-tuple), emitting the shared feature schema."""
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from nids.features.flow_features import FIN, RST, Packet, compute_flow_features


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    start_ts: float
    features: Dict[str, float] = field(default_factory=dict)


def _key(p: Packet) -> Tuple:
    a, b = (p.src, p.sport), (p.dst, p.dport)
    return (p.proto,) + (a + b if a <= b else b + a)


class FlowAggregator:
    """A flow ends on: RST, second FIN (both sides closing), idle timeout, or flush()."""

    def __init__(self, idle_timeout: float = 120.0):
        self.idle_timeout = idle_timeout
        self._flows: Dict[Tuple, List[Packet]] = {}

    @staticmethod
    def _finish(pkts: List[Packet]) -> FlowRecord:
        first = pkts[0]
        return FlowRecord(first.src, first.dst, first.sport, first.dport, first.proto,
                          first.ts, compute_flow_features(pkts))

    def add(self, p: Packet) -> List[FlowRecord]:
        done: List[FlowRecord] = []
        k = _key(p)
        cur = self._flows.get(k)
        if cur is not None and p.ts - cur[-1].ts > self.idle_timeout:
            done.append(self._finish(self._flows.pop(k)))
            cur = None
        if cur is None:
            cur = self._flows[k] = []
        cur.append(p)
        fins = sum(1 for x in cur if x.flags & FIN)
        if p.flags & RST or fins >= 2:
            done.append(self._finish(self._flows.pop(k)))
        return done

    def expire(self, now: float) -> List[FlowRecord]:
        stale = [k for k, v in self._flows.items() if now - v[-1].ts > self.idle_timeout]
        return [self._finish(self._flows.pop(k)) for k in stale]

    def flush(self) -> List[FlowRecord]:
        out = [self._finish(v) for v in self._flows.values()]
        self._flows.clear()
        return out
