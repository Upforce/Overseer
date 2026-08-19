"""AbuseIPDB reputation client — feeds the risk engine's 15% Abuse weight."""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

from overseer.intel.base import IntelClient, IntelResult

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBClient(IntelClient):
    source_name = "abuseipdb"

    def _lookup(self, ip: str) -> IntelResult:
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        req = urllib.request.Request(
            f"{ABUSEIPDB_URL}?{query}",
            headers={"Key": self.api_key, "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())

        d = data.get("data", {})
        confidence = d.get("abuseConfidenceScore", 0)
        score = round(min(confidence / 100.0, 1.0), 3)
        return IntelResult(
            ip=ip, source=self.source_name, score=score, available=True,
            raw={
                "abuse_confidence_score": confidence,
                "total_reports": d.get("totalReports", 0),
                "country_code": d.get("countryCode", "Unknown"),
                "is_tor": d.get("isTor", False),
                "usage_type": d.get("usageType", "Unknown"),
            },
        )
