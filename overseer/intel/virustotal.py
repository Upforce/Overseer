"""VirusTotal IP-reputation client (v3 API) — feeds the risk engine's 25% VT weight."""
from __future__ import annotations

import json
import urllib.request

from overseer.intel.base import IntelClient, IntelResult

VT_BASE_URL = "https://www.virustotal.com/api/v3/ip_addresses"


class VirusTotalClient(IntelClient):
    source_name = "virustotal"

    def _lookup(self, ip: str) -> IntelResult:
        req = urllib.request.Request(f"{VT_BASE_URL}/{ip}", headers={"x-apikey": self.api_key})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1

        score = round(min((malicious * 1.0 + suspicious * 0.5) / total, 1.0), 3)
        return IntelResult(
            ip=ip, source=self.source_name, score=score, available=True,
            raw={
                "malicious_engines": malicious,
                "suspicious_engines": suspicious,
                "total_engines": total,
                "reputation": attrs.get("reputation", 0),
                "country": attrs.get("country", "Unknown"),
                "as_owner": attrs.get("as_owner", "Unknown"),
            },
        )
