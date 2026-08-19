"""
Shared 41-field KDD99-compatible feature builder.

parrot_bridge.py and pcap_bridge.py each hand-rolled a near-identical version of this
logic. This module is the single source of truth both the live sensors and the demo/
scenario API now use, so a fix or tuning change only has to happen once.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

PROTO_MAP = {"tcp": 6, "udp": 2, "icmp": 1}
SERVICE_MAP = {
    80: 3, 443: 3, 8080: 3, 8180: 3,
    22: 7, 21: 5, 2121: 5, 23: 19,
    25: 15, 53: 4, 3306: 20, 5432: 21,
    139: 12, 445: 12, 1524: 8, 6667: 10,
    512: 8, 513: 8, 514: 8,
}
HOT_PORTS = {22, 23, 1524, 512, 513, 514}
SHELL_PORTS = {1524, 512, 513, 514}

# Flood/scan classification thresholds — tuned against the parrot_bridge.py baseline.
FLOOD_SYN_THRESHOLD = 50
FLOOD_MAX_SRC_BYTES = 300
SCAN_UNIQUE_PORT_THRESHOLD = 10


@dataclass
class FlowWindow:
    """Accumulated packet statistics for one (attacker, target, port, proto) flow."""

    proto: str
    dport: int
    src_bytes: int = 0
    dst_bytes: int = 0
    pkts: int = 0
    t0: float = field(default_factory=time.time)
    t_last: float = field(default_factory=time.time)
    syn: int = 0
    ack: int = 0
    rst: int = 0
    fin: int = 0
    hot: int = 0
    failed_logins: int = 0
    serr: int = 0
    rerr: int = 0

    def observe(self, *, plen: int, is_from_target: bool,
                syn: bool, ack: bool, rst: bool, fin: bool, is_syn_no_ack_to_target: bool) -> None:
        self.pkts += 1
        self.t_last = time.time()
        if is_from_target:
            self.dst_bytes += plen
        else:
            self.src_bytes += plen
        if syn:
            self.syn += 1
        if ack:
            self.ack += 1
        if rst:
            self.rst += 1
            self.rerr += 1
        if fin:
            self.fin += 1
        if is_syn_no_ack_to_target:
            self.serr += 1
        if self.dport in HOT_PORTS:
            self.hot += 1
        if self.dport == 22 and syn and not ack:
            self.failed_logins += 1


def build_feature_vector(window: FlowWindow, unique_ports: int = 0) -> list[float]:
    """Map a FlowWindow to the 41 KDD99 feature columns (label column excluded)."""
    pkts = max(window.pkts, 1)
    duration = max(window.t_last - window.t0, 0.0)
    serr = min(window.serr / pkts, 1.0)
    rerr = min(window.rerr / pkts, 1.0)
    count = min(window.pkts, 511)

    is_scan = unique_ports > SCAN_UNIQUE_PORT_THRESHOLD
    is_flood = (
        window.syn > FLOOD_SYN_THRESHOLD
        and window.src_bytes < FLOOD_MAX_SRC_BYTES
        and not is_scan
    )

    if is_flood:
        count, serr, rerr = 511, 1.0, 0.0
        same_srv, diff_srv, flag = 1.0, 0.0, 9
    elif is_scan:
        rerr, serr = 0.99, 0.0
        count = min(unique_ports, 511)
        same_srv, diff_srv, flag = 0.06, 0.07, 3
    else:
        same_srv, diff_srv = 1.0, 0.0
        flag = 3 if window.rst > 0 else 5

    root_shell = 1 if window.dport == 1524 else 0
    num_shells = 1 if window.dport in SHELL_PORTS else 0
    logged_in = 1 if window.ack > 0 else 0

    return [
        duration, PROTO_MAP.get(window.proto, 6), SERVICE_MAP.get(window.dport, 7), flag,
        window.src_bytes, window.dst_bytes, 0, 0, 0,
        min(window.hot, 10), min(window.failed_logins, 10), logged_in,
        root_shell, root_shell, 0, root_shell, 0, num_shells, 0, 0, 0, 0,
        count, count, serr, serr, rerr, rerr, same_srv, diff_srv, 0.0,
        min(count, 255), min(count, 255), same_srv, diff_srv,
        1.0 if count > 50 else 0.1, 0.0, serr, serr, rerr, rerr,
    ]


# Pre-built 41-field vectors for the /predict_demo API — no live traffic required.
DEMO_SCENARIOS: dict[str, list[float]] = {
    "dos_syn": [0,6,11,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,511,511,1.0,1.0,0,0,0,1.0,0,255,255,1.0,0,1.0,0,1.0,1.0,0,0],
    "dos_udp": [0,2,19,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,511,511,0.98,0.98,0,0,0.01,0.99,0,255,255,1.0,0,1.0,0,1.0,1.0,0,0],
    "port_scan": [0,6,7,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,214,0,0,0.99,0.99,0.06,0.07,0.05,1,1,1.0,0.06,0,0,0,0,0.99,0.99],
    "brute_force": [0,6,7,5,4,0,0,0,0,2,5,0,0,0,0,0,0,0,0,0,0,0,5,5,0,0,0,0,1.0,0,0,5,5,1.0,0,1.0,0,0,0,0,0],
    "sql_injection": [1,6,3,5,1000,1500,0,0,0,10,0,1,5,0,0,0,3,0,2,0,0,0,2,2,0,0,0,0,1.0,0,0,2,2,1.0,0,0.5,0,0,0,0,0],
    "reverse_shell": [5,6,7,5,500,2000,0,0,0,8,0,1,3,1,0,2,1,1,1,0,0,0,1,1,0,0,0,0,1.0,0,0,1,1,1.0,0,1.0,0,0,0,0,0],
    "normal": [0,6,7,5,232,8153,0,0,0,5,0,1,0,0,0,0,0,0,0,0,0,0,8,8,0,0,0,0,1.0,0,0,9,9,1.0,0,0.11,0,0,0,0,0],
}
