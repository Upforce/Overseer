"""GreyNoise Community API client — flags mass-internet-scanner / benign-crawler noise
so it doesn't get conflated with targeted attack traffic."""
from __future__ import annotations

import json
import urllib.request

from overseer.intel.base import IntelClient, IntelResult

GREYNOISE_URL = "https://api.greynoise.io/v3/community"

_CLASSIFICATION_SCORE = {"malicious": 1.0, "unknown": 0.3, "benign": 0.0}


class GreyNoiseClient(IntelClient):
    source_name = "greynoise"

    def _lookup(self, ip: str) -> IntelResult:
        req = urllib.request.Request(f"{GREYNOISE_URL}/{ip}", headers={"key": self.api_key})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())

        classification = data.get("classification", "unknown")
        score = _CLASSIFICATION_SCORE.get(classification, 0.3)
        return IntelResult(
            ip=ip, source=self.source_name, score=score, available=True,
            raw={
                "classification": classification,
                "name": data.get("name", "Unknown"),
                "noise": data.get("noise", False),
                "riot": data.get("riot", False),
            },
        )
