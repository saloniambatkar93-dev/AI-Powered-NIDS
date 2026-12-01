"""Alert engine: tracks recent malicious flows per source IP and builds alert records."""
import time
from collections import defaultdict, deque
from typing import Dict, Optional

from .severity import compute_severity


class AlertEngine:
    def __init__(self, window_seconds: float = 60.0):
        self.window = window_seconds
        self._hits: Dict[str, deque] = defaultdict(deque)

    def build_alert(self, src_ip: Optional[str], dst_ip: Optional[str], protocol: Optional[str],
                    category: str, confidence: float, now: Optional[float] = None) -> Dict:
        now = time.time() if now is None else now
        q = self._hits[src_ip or "unknown"]
        q.append(now)
        while q and now - q[0] > self.window:
            q.popleft()
        severity, score = compute_severity(category, confidence, len(q))
        return {"src_ip": src_ip, "dst_ip": dst_ip, "protocol": protocol, "attack_category": category,
                "severity": severity, "confidence": confidence, "score": score,
                "message": (f"{category} suspected from {src_ip or 'unknown'} to {dst_ip or 'unknown'} "
                            f"(confidence {confidence:.2f}, {len(q)} flows/{int(self.window)}s, score {score})")}


DEFAULT_ENGINE = AlertEngine()
