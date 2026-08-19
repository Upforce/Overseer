"""
SOAR (Security Orchestration, Automation, and Response) containment layer.

Two things drive behavior here, matching the README's own tables:

  1. `SOAR_ACTIONS` — attack-family playbook, i.e. what response makes sense for
     this *kind* of attack (a brute-force gets its session reset; a port scan
     doesn't get the host isolated). Used for display/context, not execution.

  2. `LEVEL_ACTIONS` — the risk-score-band table (README "Risk Score Bands"):
     this is what actually executes, gated by the assessed risk level.

Every action in ACTION_KIND is honestly tagged REAL or STUB:
  - REAL executes an actual command (iptables/nftables/ip-route) or does a real
    logging/alert action.
  - STUB has no downstream system to fulfill it in this codebase (revoking
    credentials needs an IdP integration, forensic snapshotting needs an EDR/host
    agent, honeypot redirect needs a honeypot). It logs the *intent* and is
    reported as "not wired up" — it never pretends to have happened.

`dry_run` (from settings, default True) makes every REAL network action a no-op
that only logs what it would have run.
"""
from __future__ import annotations

import ipaddress
import logging
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum

from overseer.config import get_settings

logger = logging.getLogger("overseer.soar")


class ActionKind(str, Enum):
    REAL = "real"
    STUB = "stub"


@dataclass
class ActionResult:
    action: str
    kind: ActionKind
    executed: bool
    detail: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "action": self.action, "kind": self.kind.value,
            "executed": self.executed, "detail": self.detail, "timestamp": self.timestamp,
        }


# Attack-family playbook — context/display only, ported from overseer_engine.py.
SOAR_ACTIONS: dict[str, list[str]] = {
    "BENIGN": [],
    "DoS/DDoS": ["BLOCK_IP", "RATE_LIMIT", "ALERT_SOC"],
    "Port Scan / Probe": ["LOG_ENHANCED", "ALERT_SOC", "HONEYPOT_REDIRECT"],
    "Remote-to-Local": ["BLOCK_IP", "RESET_SESSION", "ALERT_SOC"],
    "User-to-Root": ["ISOLATE_HOST", "REVOKE_CREDENTIALS", "ALERT_SOC", "FORENSIC_SNAPSHOT"],
    "Zero-Day Anomaly": ["ISOLATE_HOST", "BLOCK_IP", "ALERT_SOC", "FORENSIC_SNAPSHOT"],
}

# Risk-level -> auto-executed actions, exactly the README's "Risk Score Bands" table.
LEVEL_ACTIONS: dict[str, list[str]] = {
    "CRITICAL": ["BLOCK_IP", "ISOLATE_HOST", "RESTRICT_ROUTING"],
    "HIGH": ["BLOCK_IP"],
    "MEDIUM": ["ALERT_SOC"],
    "LOW": ["LOG_ENHANCED"],
    "SAFE": [],
}

ACTION_KIND: dict[str, ActionKind] = {
    "BLOCK_IP": ActionKind.REAL,
    "RATE_LIMIT": ActionKind.REAL,
    "RESET_SESSION": ActionKind.REAL,
    "ISOLATE_HOST": ActionKind.REAL,
    "RESTRICT_ROUTING": ActionKind.REAL,
    "ALERT_SOC": ActionKind.REAL,
    "LOG_ENHANCED": ActionKind.REAL,
    "HONEYPOT_REDIRECT": ActionKind.STUB,
    "REVOKE_CREDENTIALS": ActionKind.STUB,
    "FORENSIC_SNAPSHOT": ActionKind.STUB,
}


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


class ContainmentEngine:
    def __init__(self, settings=None):
        self.settings = settings or get_settings()
        self._blocked_ips: set[str] = set()

    @staticmethod
    def recommended_actions(attack_family: str) -> list[str]:
        return SOAR_ACTIONS.get(attack_family, [])

    def execute(self, *, risk_level: str, target_ip: str) -> list[ActionResult]:
        actions = LEVEL_ACTIONS.get(risk_level, [])
        return [self._run(action, target_ip) for action in actions]

    def _run(self, action: str, target_ip: str) -> ActionResult:
        kind = ACTION_KIND.get(action, ActionKind.STUB)
        if kind is ActionKind.STUB:
            detail = f"{action} has no integration wired up — logged as intent only"
            logger.info("[SOAR][STUB] %s target=%s", action, target_ip)
            return ActionResult(action=action, kind=kind, executed=False, detail=detail)

        handler = getattr(self, f"_action_{action.lower()}", None)
        if handler is None:
            return ActionResult(action=action, kind=kind, executed=False, detail="no handler registered")
        return handler(target_ip)

    # ── REAL actions ──────────────────────────────────────────────────────
    def _dry_run_result(self, action: str, cmd_desc: str) -> ActionResult:
        logger.info("[SOAR][DRY-RUN] %s would run: %s", action, cmd_desc)
        return ActionResult(action=action, kind=ActionKind.REAL, executed=False,
                             detail=f"dry_run: would execute `{cmd_desc}`")

    def _run_commands(self, action: str, commands: list[list[str]], detail: str) -> ActionResult:
        if self.settings.dry_run:
            return self._dry_run_result(action, " && ".join(" ".join(c) for c in commands))
        try:
            for cmd in commands:
                subprocess.run(cmd, check=True, capture_output=True)
            logger.info("[SOAR] %s executed: %s", action, detail)
            return ActionResult(action=action, kind=ActionKind.REAL, executed=True, detail=detail)
        except Exception as exc:
            logger.warning("[SOAR] %s failed: %s", action, exc)
            return ActionResult(action=action, kind=ActionKind.REAL, executed=False, detail=f"failed: {exc}")

    def _action_block_ip(self, target_ip: str) -> ActionResult:
        if not _valid_ip(target_ip):
            return ActionResult(action="BLOCK_IP", kind=ActionKind.REAL, executed=False, detail="invalid IP")
        self._blocked_ips.add(target_ip)
        return self._run_commands(
            "BLOCK_IP",
            [
                ["iptables", "-I", "OUTPUT", "1", "-d", target_ip, "-j", "DROP"],
                ["iptables", "-I", "INPUT", "1", "-s", target_ip, "-j", "DROP"],
            ],
            f"blocked {target_ip} (both directions)",
        )

    def _action_isolate_host(self, target_ip: str) -> ActionResult:
        # Same primitive as BLOCK_IP but framed/logged as full isolation — this
        # codebase has no VLAN/switch-port control to do a "real" network isolate.
        if not _valid_ip(target_ip):
            return ActionResult(action="ISOLATE_HOST", kind=ActionKind.REAL, executed=False, detail="invalid IP")
        return self._run_commands(
            "ISOLATE_HOST",
            [
                ["iptables", "-I", "FORWARD", "1", "-s", target_ip, "-j", "DROP"],
                ["iptables", "-I", "FORWARD", "1", "-d", target_ip, "-j", "DROP"],
            ],
            f"isolated {target_ip} from forwarded traffic",
        )

    def _action_restrict_routing(self, target_ip: str) -> ActionResult:
        if not _valid_ip(target_ip):
            return ActionResult(action="RESTRICT_ROUTING", kind=ActionKind.REAL, executed=False, detail="invalid IP")
        return self._run_commands(
            "RESTRICT_ROUTING",
            [["ip", "route", "add", "blackhole", target_ip]],
            f"blackholed routes to {target_ip}",
        )

    def _action_rate_limit(self, target_ip: str) -> ActionResult:
        if not _valid_ip(target_ip):
            return ActionResult(action="RATE_LIMIT", kind=ActionKind.REAL, executed=False, detail="invalid IP")
        return self._run_commands(
            "RATE_LIMIT",
            [["iptables", "-I", "INPUT", "1", "-s", target_ip, "-m", "limit", "--limit", "10/sec", "-j", "ACCEPT"]],
            f"rate-limited {target_ip} to 10/sec",
        )

    def _action_reset_session(self, target_ip: str) -> ActionResult:
        if not _valid_ip(target_ip):
            return ActionResult(action="RESET_SESSION", kind=ActionKind.REAL, executed=False, detail="invalid IP")
        return self._run_commands(
            "RESET_SESSION",
            [["iptables", "-I", "INPUT", "1", "-s", target_ip, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"]],
            f"resetting TCP sessions from {target_ip}",
        )

    def _action_alert_soc(self, target_ip: str) -> ActionResult:
        logger.warning("[SOAR][ALERT_SOC] target=%s", target_ip)
        return ActionResult(action="ALERT_SOC", kind=ActionKind.REAL, executed=True,
                             detail=f"SOC alert raised for {target_ip}")

    def _action_log_enhanced(self, target_ip: str) -> ActionResult:
        logger.info("[SOAR][LOG_ENHANCED] target=%s", target_ip)
        return ActionResult(action="LOG_ENHANCED", kind=ActionKind.REAL, executed=True,
                             detail=f"enhanced logging recorded for {target_ip}")

    def unblock_all(self) -> None:
        if self.settings.dry_run:
            self._blocked_ips.clear()
            return
        for ip in list(self._blocked_ips):
            subprocess.run(["iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP"], capture_output=True)
            subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True)
        self._blocked_ips.clear()
