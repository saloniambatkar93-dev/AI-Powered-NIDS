"""Live packet capture with Scapy.

AUTHORIZED USE ONLY: capture only on networks you own or have written permission to monitor.
Needs Npcap (Windows) and an Administrator PowerShell, or root on Linux. Detection only; nothing is blocked.

    python -m nids.monitoring.live_capture --iface "Wi-Fi" --duration 60 --i-am-authorized
"""
import argparse
import time
from typing import Optional

from nids.features.flow_features import Packet
from .flow_aggregator import FlowAggregator


def scapy_to_packet(pkt) -> Optional[Packet]:
    """Convert a Scapy packet to our Packet; returns None for non-IP / non TCP-UDP traffic."""
    from scapy.all import IP, TCP, UDP
    if IP not in pkt:
        return None
    ip = pkt[IP]
    if TCP in pkt:
        l4 = pkt[TCP]
        return Packet(float(pkt.time), ip.src, ip.dst, int(l4.sport), int(l4.dport), "TCP",
                      len(bytes(l4.payload)), int(l4.flags), int(l4.window))
    if UDP in pkt:
        l4 = pkt[UDP]
        return Packet(float(pkt.time), ip.src, ip.dst, int(l4.sport), int(l4.dport), "UDP",
                      len(bytes(l4.payload)), 0, 0)
    return None


def run_capture(iface: Optional[str], duration: int, authorized: bool, bpf: str = "ip"):
    if not authorized:
        raise SystemExit("Refusing to capture: pass --i-am-authorized to confirm you may monitor this network.")
    from scapy.all import sniff
    from nids.db.session import get_session
    from nids.detection.detector import load_detector
    from nids.detection.service import analyze_records

    detector, session, agg = load_detector(), get_session(), FlowAggregator()

    def emit(flows):
        if flows:
            recs = [dict(src_ip=f.src_ip, dst_ip=f.dst_ip, src_port=f.src_port, dst_port=f.dst_port,
                         protocol=f.protocol, features=f.features) for f in flows]
            for r in analyze_records(session, detector, recs):
                if r["is_malicious"]:
                    print(f"[ALERT] {r['severity']:<8} {r['attack_category']:<10} {r['src_ip']} -> {r['dst_ip']}")

    def handle(raw):
        p = scapy_to_packet(raw)
        if p:
            emit(agg.add(p) + agg.expire(p.ts))

    print(f"Capturing on {iface or 'default interface'} for {duration}s ...")
    sniff(iface=iface, prn=handle, store=False, timeout=duration, filter=bpf)
    emit(agg.flush())
    session.close()
    print("Capture finished.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", default=None)
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--i-am-authorized", action="store_true")
    a = ap.parse_args()
    run_capture(a.iface, a.duration, a.i_am_authorized)
