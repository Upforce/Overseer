"""
OverSeer live traffic sensor.

Merges parrot_bridge.py (Linux/Parrot OS, real iptables containment) and
pcap_bridge.py (Windows/WinPcap) into one config-driven sensor — the only
difference between "the Parrot sensor" and "the Windows sensor" was the
interface name/GUID and a couple of thresholds, both of which now come from
overseer/config/settings.py instead of being hardcoded per-file.

Detects: port scans, DoS/flood, brute force, root-shell/backdoor traffic (via the
shared KDD feature extractor + the OverSeer API's ML ensemble), plus IP spoofing
and DNS tunneling (via direct packet-level heuristics in sensors/detectors.py,
since those don't need the ML round-trip). SOAR containment (iptables) runs
locally on the sensor host, since that's the host that's actually on-path for the
monitored traffic — the API server can score a flow, but it can't block traffic on
a network it isn't attached to.

USAGE:  sudo python -m overseer.sensors.scapy_sensor
"""
from __future__ import annotations

import sys
import threading
import time
from datetime import datetime

import requests

from overseer.config import get_settings
from overseer.features import FlowWindow, build_feature_vector
from overseer.risk import RiskEngine
from overseer.sensors.detectors import DNSTunnelDetector, IPSpoofDetector, PortScanDetector
from overseer.soar import ContainmentEngine


class LiveSensor:
    def __init__(self, settings=None):
        self.settings = settings or get_settings()
        s = self.settings

        self.iface = s.sensor_windows_iface if sys.platform.startswith("win") and s.sensor_windows_iface else s.sensor_iface
        self.target = s.sensor_target
        self.subnet = s.sensor_subnet
        self.api_predict_url = f"{s.api_url}/predict"
        self.api_health_url = f"{s.api_url}/health"
        self.api_inject_url = f"{s.api_url}/inject_alert"

        self.flows: dict[tuple, FlowWindow] = {}
        self.last_score: dict[tuple, float] = {}
        self.lock = threading.Lock()
        self.api_semaphore = threading.Semaphore(s.sensor_max_api_threads)
        self.last_alert: dict[str, float] = {}

        self.port_scan = PortScanDetector()
        self.ip_spoof = IPSpoofDetector(self.subnet)
        self.dns_tunnel = DNSTunnelDetector()
        self.risk_engine = RiskEngine(self.settings)
        self.containment = ContainmentEngine(self.settings)

        self.stats = {"pkts": 0, "scored": 0, "threats": 0, "blocked": 0, "t0": time.time()}

    # ── Packet handling ──────────────────────────────────────────────────
    def handle_packet(self, pkt) -> None:
        from scapy.all import ICMP, IP, TCP, UDP

        try:
            if not pkt.haslayer(IP):
                return
            src, dst = pkt[IP].src, pkt[IP].dst
            if dst != self.target and src != self.target:
                return
            if dst.endswith(".255") or dst.startswith("224."):
                return

            self._check_ip_spoofing(src, dst)
            self._check_dns_tunneling(pkt, src)

            self.stats["pkts"] += 1

            proto, dport, sport = "tcp", 0, 0
            syn = ack = rst = fin = False
            if pkt.haslayer(TCP):
                dport, sport = pkt[TCP].dport, pkt[TCP].sport
                flags = pkt[TCP].flags
                syn, ack, rst, fin = bool(flags & 0x02), bool(flags & 0x10), bool(flags & 0x04), bool(flags & 0x01)
            elif pkt.haslayer(UDP):
                proto = "udp"
                dport, sport = pkt[UDP].dport, pkt[UDP].sport
            elif pkt.haslayer(ICMP):
                proto = "icmp"
            else:
                return

            if src == self.target:
                attacker, flow_port = dst, sport
            else:
                attacker, flow_port = src, dport

            if self.port_scan.observe_port(attacker, flow_port):
                self._fast_block(attacker, "port scan early detection (15 unique ports)")

            key = (attacker, self.target, flow_port, proto)
            with self.lock:
                if len(self.flows) > self.settings.sensor_max_flows:
                    return
                window = self.flows.setdefault(key, FlowWindow(proto=proto, dport=flow_port))
                window.observe(
                    plen=len(pkt), is_from_target=(src == self.target),
                    syn=syn, ack=ack, rst=rst, fin=fin,
                    is_syn_no_ack_to_target=(syn and not ack and dst == self.target),
                )
                if window.pkts >= self.settings.sensor_min_packets:
                    self._try_score(key, window, attacker)
        except Exception:
            pass

    def _try_score(self, key: tuple, window: FlowWindow, attacker: str) -> None:
        now = time.time()
        if now - self.last_score.get(key, 0) < self.settings.sensor_score_interval:
            return
        self.last_score[key] = now
        unique_ports = self.port_scan.unique_port_count(attacker)
        features = build_feature_vector(window, unique_ports=unique_ports)
        threading.Thread(target=self._score_and_react, args=(key, features), daemon=True).start()

    def _score_and_react(self, key: tuple, features: list[float]) -> None:
        with self.api_semaphore:
            src, dst, dport, proto = key
            try:
                r = requests.post(self.api_predict_url, json={"features": features}, timeout=2)
                if r.status_code != 200:
                    return
                result = r.json()
            except requests.exceptions.ConnectionError:
                return
            except Exception:
                return

            self.stats["scored"] += 1
            if not result.get("is_threat"):
                return

            family = result.get("attack_family", "BENIGN")
            score = result.get("threat_score", 0.0)
            soar = result.get("soar_actions", [])
            alert_key = f"{src}-{family}"
            now = time.time()
            if now - self.last_alert.get(alert_key, 0) < self.settings.sensor_alert_cooldown:
                return
            self.last_alert[alert_key] = now
            self.stats["threats"] += 1

            ts = datetime.now().strftime("%H:%M:%S")
            top = result.get("xai_top_features", [{}])[0].get("feature", "?")
            print(f"\n{'━'*56}\n  THREAT  [{ts}]  score={score:.3f}\n"
                  f"  Family : {family}\n  Flow   : {src} -> {dst}:{dport} ({proto.upper()})\n"
                  f"  SOAR   : {', '.join(soar)}\n  XAI    : {top}\n{'━'*56}")

            assessment = self.risk_engine.assess(ml_score=score)
            for action in self.containment.execute(risk_level=assessment.level, target_ip=self.target):
                if action.executed:
                    self.stats["blocked"] += action.action == "BLOCK_IP"
                print(f"  [SOAR] {action.action}: {action.detail}")

    def _fast_block(self, attacker: str, reason: str) -> None:
        print(f"\n  FAST BLOCK: {attacker} — {reason}")
        for action in self.containment.execute(risk_level="HIGH", target_ip=self.target):
            print(f"  [SOAR] {action.action}: {action.detail}")

    # ── Advanced (non-ML) detectors ─────────────────────────────────────
    def _check_ip_spoofing(self, src: str, dst: str) -> None:
        event = self.ip_spoof.check(src, dst)
        if event:
            self._report_detection(event)
            threading.Thread(target=self._fast_block, args=(src, "IP spoofing"), daemon=True).start()

    def _check_dns_tunneling(self, pkt, src: str) -> None:
        from scapy.all import DNS, UDP

        if not (pkt.haslayer(UDP) and pkt[UDP].dport == 53 and pkt.haslayer(DNS)):
            return
        dns = pkt[DNS]
        if dns.qr != 0 or not dns.qd:
            return
        try:
            query = dns.qd.qname.decode("utf-8", errors="ignore")
        except Exception:
            return
        event = self.dns_tunnel.check(src, query)
        if event:
            self._report_detection(event)

    def _report_detection(self, event) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"\n{'━'*56}\n  {event.family.upper()} DETECTED  [{ts}]\n"
              f"  Source : {event.src}\n  Detail : {event.detail}\n"
              f"  SOAR   : {', '.join(event.soar_actions)}\n{'━'*56}")
        threading.Thread(target=self._push_detection, args=(event,), daemon=True).start()

    def _push_detection(self, event) -> None:
        try:
            requests.post(self.api_inject_url, json={
                "attack_family": event.family, "src": event.src, "dst": event.dst,
                "threat_score": event.score, "soar_actions": event.soar_actions,
                "detail": event.detail, "timestamp": time.time(),
            }, timeout=2)
        except Exception:
            pass

    # ── Housekeeping ─────────────────────────────────────────────────────
    def cleanup_loop(self) -> None:
        while True:
            time.sleep(3)
            now = time.time()
            with self.lock:
                dead = [k for k, w in self.flows.items() if now - w.t_last > self.settings.sensor_flow_timeout]
                for k in dead:
                    del self.flows[k]
                    self.last_score.pop(k, None)

    def stats_loop(self) -> None:
        while True:
            time.sleep(20)
            up = int(time.time() - self.stats["t0"])
            print(f"\n  [stats] {up}s | pkts={self.stats['pkts']} | scored={self.stats['scored']} | "
                  f"threats={self.stats['threats']} | blocked={self.stats['blocked']} | flows={len(self.flows)}\n")

    def run(self) -> None:
        from scapy.all import sniff

        print("\n" + "=" * 56)
        print("  OVERSEER — Live Sensor")
        print(f"  Interface : {self.iface}")
        print(f"  Target    : {self.target}")
        print(f"  API       : {self.api_predict_url}")
        print(f"  Dry run   : {self.settings.dry_run}")
        print("=" * 56 + "\n")

        try:
            requests.get(self.api_health_url, timeout=3)
            print("[OK] OverSeer API reachable")
        except Exception:
            print(f"[!] Cannot reach OverSeer API at {self.settings.api_url}")

        threading.Thread(target=self.cleanup_loop, daemon=True).start()
        threading.Thread(target=self.stats_loop, daemon=True).start()

        try:
            sniff(
                iface=self.iface, prn=self.handle_packet,
                filter=f"host {self.target} or (udp port 53)", store=False,
            )
        except KeyboardInterrupt:
            print("\n[*] Shutting down — removing containment rules...")
            self.containment.unblock_all()
        except Exception as exc:
            print(f"\n[!] Sniff error: {exc}")
            print("    On Linux this needs root/CAP_NET_RAW; on Windows run as Administrator.")


if __name__ == "__main__":
    LiveSensor().run()
