import pytest

from nids.features.feature_schema import FEATURES, FeatureMismatchError, validate_vector
from nids.features.flow_features import ACK, FIN, PSH, SYN, Packet, compute_flow_features
from nids.monitoring.flow_aggregator import FlowAggregator


def _pkts():
    return [Packet(0.0, "1.1.1.1", "2.2.2.2", 5000, 80, "TCP", 0, SYN, 1000),
            Packet(0.1, "2.2.2.2", "1.1.1.1", 80, 5000, "TCP", 0, SYN | ACK, 2000),
            Packet(0.2, "1.1.1.1", "2.2.2.2", 5000, 80, "TCP", 100, PSH | ACK, 1000),
            Packet(0.4, "2.2.2.2", "1.1.1.1", 80, 5000, "TCP", 300, PSH | ACK, 2000)]


def test_feature_math_hand_checked():
    f = compute_flow_features(_pkts())
    assert list(f) == FEATURES
    assert f["Destination Port"] == 80
    assert f["Flow Duration"] == pytest.approx(400_000)          # microseconds
    assert f["Total Fwd Packets"] == 2 and f["Total Backward Packets"] == 2
    assert f["Total Length of Fwd Packets"] == 100 and f["Total Length of Bwd Packets"] == 300
    assert f["Flow Bytes/s"] == pytest.approx(400 / 0.4)
    assert f["Flow Packets/s"] == pytest.approx(4 / 0.4)
    assert f["SYN Flag Count"] == 2 and f["ACK Flag Count"] == 3 and f["PSH Flag Count"] == 2
    assert f["Init_Win_bytes_forward"] == 1000 and f["Init_Win_bytes_backward"] == 2000
    assert f["Flow IAT Max"] == pytest.approx(200_000) and f["Flow IAT Min"] == pytest.approx(100_000)


def test_aggregator_groups_bidirectional_packets_into_one_flow():
    agg = FlowAggregator()
    done = []
    for p in _pkts():
        done += agg.add(p)
    done += agg.flush()
    assert len(done) == 1
    assert done[0].src_ip == "1.1.1.1" and done[0].dst_port == 80
    assert list(done[0].features) == FEATURES


def test_aggregator_closes_flow_on_two_fins_and_idle_timeout():
    agg = FlowAggregator(idle_timeout=10)
    a = Packet(0, "a", "b", 1, 2, "TCP", 0, FIN | ACK, 1)
    b = Packet(1, "b", "a", 2, 1, "TCP", 0, FIN | ACK, 1)
    assert agg.add(a) == [] and len(agg.add(b)) == 1
    agg.add(Packet(100, "a", "b", 1, 2, "TCP", 5, ACK, 1))
    assert len(agg.expire(200)) == 1


def test_scapy_packet_conversion_matches_contract():
    from scapy.all import IP, TCP, Raw
    from nids.monitoring.live_capture import scapy_to_packet
    raw = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=4444, dport=22, flags="PA", window=512) / Raw(b"x" * 40)
    raw.time = 12.5
    p = scapy_to_packet(raw)
    assert (p.src, p.dport, p.payload_len, p.win, p.proto) == ("10.0.0.1", 22, 40, 512, "TCP")
    assert p.flags & PSH and p.flags & ACK
    assert list(compute_flow_features([p])) == FEATURES


def test_validate_vector_rejects_bad_schema():
    ok = {f: 1.0 for f in FEATURES}
    assert list(validate_vector(ok).columns) == FEATURES
    with pytest.raises(FeatureMismatchError):
        validate_vector({"Flow Duration": 1.0})
    with pytest.raises(FeatureMismatchError):
        validate_vector({**ok, "Bogus": 1.0})
    with pytest.raises(FeatureMismatchError):
        validate_vector({**ok, "Flow Duration": float("inf")})
