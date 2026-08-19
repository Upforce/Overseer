"""
Central configuration for OverSeer.

Every value that used to be hardcoded across overseer_engine.py, parrot_bridge.py and
pcap_bridge.py (API keys, SMTP credentials, lab IPs, interface names/GUIDs, ML thresholds,
risk weights) lives here and is read from the environment. Nothing here has a real secret
baked in — see .env.example for the full list of variables this reads.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="OVERSEER_",
        extra="ignore",
    )

    # ── Artifacts ──────────────────────────────────────────────────────────
    model_path: Path = BASE_DIR / "overseer_models.pkl"
    kdd_path: Path = BASE_DIR / "kdd99_10percent.csv"
    kdd_url_primary: str = "http://kdd.ics.uci.edu/databases/kddcup99/kddcup.data_10_percent.gz"
    kdd_url_mirror: str = (
        "https://archive.ics.uci.edu/ml/machine-learning-databases/"
        "kddcup99-mld/kddcup.data_10_percent.gz"
    )

    # ── ML / drift thresholds (README "Configuration Reference") ─────────────
    reconstruction_error_threshold: float = 0.35
    adwin_delta: float = 0.002
    retraining_cooldown_seconds: int = 300
    use_keras_autoencoder: bool = True

    # ── Risk engine ────────────────────────────────────────────────────────
    weight_ml_anomaly: float = 0.40
    weight_graph: float = 0.20
    weight_virustotal: float = 0.25
    weight_abuseipdb: float = 0.15

    risk_critical: float = 0.85
    risk_high: float = 0.70
    risk_medium: float = 0.45
    risk_low: float = 0.20

    auto_block_threshold: float = 0.85
    auto_isolate_threshold: float = 0.90

    # ── SOAR ───────────────────────────────────────────────────────────────
    dry_run: bool = True

    # ── API gateway ────────────────────────────────────────────────────────
    api_host: str = "0.0.0.0"
    api_port: int = 5000

    # ── Sensor / lab network (was hardcoded in parrot_bridge.py / pcap_bridge.py) ──
    sensor_iface: str = "enp0s3"
    sensor_target: str = "192.168.56.101"
    sensor_attacker: str = "192.168.56.102"
    sensor_engine_host: str = "192.168.56.1"
    sensor_subnet: str = "192.168.56."
    # Windows/WinPcap NPF device GUID — only used on Windows sensors.
    sensor_windows_iface: str | None = None
    sensor_flow_timeout: float = 4.0
    sensor_min_packets: int = 3
    sensor_score_interval: float = 1.5
    sensor_max_flows: int = 1500
    sensor_max_api_threads: int = 8
    sensor_alert_cooldown: float = 15.0

    @property
    def api_url(self) -> str:
        host = self.sensor_engine_host if self.sensor_engine_host else "localhost"
        return f"http://{host}:{self.api_port}"

    # ── Threat intelligence (all optional — features degrade gracefully) ────
    virustotal_api_key: str | None = None
    abuseipdb_api_key: str | None = None
    otx_api_key: str | None = None
    greynoise_api_key: str | None = None
    intel_cache_ttl_seconds: int = 300

    # ── Storage (all optional — falls back to in-memory) ─────────────────────
    es_host: str | None = None
    es_index: str = "overseer-events"
    neo4j_uri: str | None = None
    neo4j_user: str = "neo4j"
    neo4j_password: str | None = None
    postgres_dsn: str | None = None
    redis_host: str | None = None
    redis_port: int = 6379

    # ── Email alerts (optional — no-op if unset) ──────────────────────────
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_sender: str | None = None
    smtp_sender_password: str | None = None
    smtp_receiver: str | None = None
    email_cooldown_seconds: float = 30.0

    @property
    def email_enabled(self) -> bool:
        return bool(self.smtp_sender and self.smtp_sender_password and self.smtp_receiver)

    @property
    def storage_backends_configured(self) -> dict[str, bool]:
        return {
            "elasticsearch": bool(self.es_host),
            "neo4j": bool(self.neo4j_uri),
            "postgres": bool(self.postgres_dsn),
            "redis": bool(self.redis_host),
        }


@lru_cache
def get_settings() -> Settings:
    return Settings()
