"""AlienVault OTX threat-intelligence client — refactored from overseer_engine.py's
module-level otx_enrich() so the key is read from settings instead of hardcoded."""
from __future__ import annotations

import json
import urllib.request

from overseer.intel.base import IntelClient, IntelResult

OTX_BASE_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4"


class OTXClient(IntelClient):
    source_name = "otx"

    def _lookup(self, ip: str) -> IntelResult:
        url = f"{OTX_BASE_URL}/{ip}/general"
        req = urllib.request.Request(url, headers={"X-OTX-API-KEY": self.api_key})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())

        pulse_info = data.get("pulse_info", {})
        pulse_count = pulse_info.get("count", 0)
        reputation = data.get("reputation", 0)
        families: set[str] = set()
        for pulse in pulse_info.get("pulses", [])[:5]:
            families.update(pulse.get("tags", []))

        score = round(min(pulse_count / 10, 1.0) * 0.7 + min(abs(reputation) / 10, 1.0) * 0.3, 3)
        return IntelResult(
            ip=ip, source=self.source_name, score=score, available=True,
            raw={
                "pulse_count": pulse_count,
                "reputation": reputation,
                "country": data.get("country_name", "Unknown"),
                "asn": data.get("asn", "Unknown"),
                "malware_families": list(families)[:5],
            },
        )
