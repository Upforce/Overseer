"""
Cross-platform network interface listing — replaces find_iface.py (which only
worked on Windows via scapy.arch.windows). Run directly to find the interface
name/GUID to put in OVERSEER_SENSOR_IFACE / OVERSEER_SENSOR_WINDOWS_IFACE:

    python -m overseer.sensors.interfaces
"""
from __future__ import annotations

import sys
from dataclasses import dataclass


@dataclass
class InterfaceInfo:
    name: str
    description: str
    ips: list[str]


def list_interfaces() -> list[InterfaceInfo]:
    if sys.platform.startswith("win"):
        return _list_windows()
    return _list_posix()


def _list_windows() -> list[InterfaceInfo]:
    from scapy.arch.windows import get_windows_if_list

    return [
        InterfaceInfo(
            name=iface.get("name", "?"),
            description=iface.get("description", ""),
            ips=iface.get("ips", []),
        )
        for iface in get_windows_if_list()
    ]


def _list_posix() -> list[InterfaceInfo]:
    from scapy.all import get_if_addr, get_if_list

    infos = []
    for name in get_if_list():
        try:
            ip = get_if_addr(name)
        except Exception:
            ip = ""
        infos.append(InterfaceInfo(name=name, description="", ips=[ip] if ip else []))
    return infos


def _main() -> None:
    print("\nNetwork interfaces on this machine:\n")
    for i, iface in enumerate(list_interfaces()):
        print(f"[{i}] {iface.name}")
        if iface.description:
            print(f"     Description: {iface.description}")
        print(f"     IPs: {iface.ips}")
        print()


if __name__ == "__main__":
    _main()
