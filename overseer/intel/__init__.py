"""Threat-intelligence fusion — VirusTotal, AbuseIPDB, OTX AlienVault, GreyNoise.

Every client degrades gracefully: no API key configured means `available=False` and
a neutral score, not an exception. The risk engine treats an unavailable source as
"no signal", not "clean" or "malicious".
"""
from __future__ import annotations

from overseer.config import get_settings
from overseer.intel.abuseipdb import AbuseIPDBClient
from overseer.intel.base import IntelClient, IntelResult, is_private_ip
from overseer.intel.greynoise import GreyNoiseClient
from overseer.intel.otx import OTXClient
from overseer.intel.virustotal import VirusTotalClient


class IntelAggregator:
    def __init__(self):
        settings = get_settings()
        ttl = settings.intel_cache_ttl_seconds
        self.virustotal = VirusTotalClient(settings.virustotal_api_key, ttl)
        self.abuseipdb = AbuseIPDBClient(settings.abuseipdb_api_key, ttl)
        self.otx = OTXClient(settings.otx_api_key, ttl)
        self.greynoise = GreyNoiseClient(settings.greynoise_api_key, ttl)

    def enrich(self, ip: str) -> dict[str, IntelResult]:
        return {
            "virustotal": self.virustotal.enrich(ip),
            "abuseipdb": self.abuseipdb.enrich(ip),
            "otx": self.otx.enrich(ip),
            "greynoise": self.greynoise.enrich(ip),
        }


__all__ = ["IntelAggregator", "IntelClient", "IntelResult", "is_private_ip"]
