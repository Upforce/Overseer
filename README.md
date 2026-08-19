# OverSeer — Flaggers United
### Adaptive AI-Driven Cybersecurity Architecture
**Version 2.0 · Classification: Confidential**

---

## Overview

OverSeer is an adaptive AI cybersecurity platform that detects, analyses, and
automatically contains multi-stage threats in real time. It combines a
supervised + unsupervised ML ensemble (Random Forest + Gradient Boost + Keras
autoencoder), ADWIN concept-drift detection, NetworkX-based lateral-movement
graph analysis, multi-source threat-intel fusion, and closed-loop SOAR
containment — behind one FastAPI gateway and a zero-dependency SOC dashboard.

Everything runs with **zero external services**: storage falls back to an
in-memory backend, threat intel degrades gracefully without API keys, and SOAR
defaults to `dry_run` so nothing touches your firewall until you say so.
Elasticsearch, Neo4j, PostgreSQL, and Redis are opt-in via `docker-compose.yml`.

---

## Project Structure

```
Overseer/
├── main.py                          # CLI entrypoint: --train-only / --simulate / --serve / live sensor
├── overseer/
│   ├── config/settings.py           # Every threshold/IP/key, read from env — see .env.example
│   ├── data/kdd.py                  # KDD99 download + synthetic fallback + loading
│   ├── features/extractor.py        # Shared 41-field KDD feature builder (flows -> vectors)
│   ├── ml/
│   │   ├── ensemble.py              # RandomForest + GradientBoost + Autoencoder, XAI, save/load
│   │   ├── autoencoder.py           # Keras autoencoder (sklearn fallback), reconstruction scoring
│   │   └── family_classifier.py     # Attack-family classifier (DoS/probe/R2L/U2R/zero-day)
│   ├── drift/adwin.py               # ADWIN concept-drift detector -> gates ensemble retraining
│   ├── graph/lateral_movement.py    # NetworkX host graph: degree/betweenness/PageRank scoring
│   ├── intel/                       # VirusTotal, AbuseIPDB, OTX AlienVault, GreyNoise clients
│   ├── risk/engine.py               # Weighted risk fusion + CRITICAL/HIGH/MEDIUM/LOW/SAFE bands
│   ├── soar/containment.py          # iptables/nftables playbooks, dry_run-aware, honest REAL/STUB actions
│   ├── storage/                     # Pluggable: memory (default), Elasticsearch, Neo4j, PostgreSQL, Redis
│   ├── notify/email_alerts.py       # SMTP threat alerts (no-op unless configured)
│   ├── sensors/
│   │   ├── scapy_sensor.py          # Live traffic sensor (Linux + Windows, config-driven)
│   │   ├── detectors.py             # IP-spoofing / DNS-tunneling / fast port-scan detectors
│   │   └── interfaces.py            # Cross-platform interface listing
│   ├── api/server.py                # FastAPI gateway: /predict /predict_demo /stats /health ...
│   └── pipeline.py                  # Wires every layer together end to end
├── overseer_dashboard.html          # Real-time browser dashboard (zero dependencies)
├── attack_scripts.sh                # Attack simulation suite (dos/scan/brute/sqli/shell/demo/all)
├── overseer_setup.sh                # One-shot environment setup (installs deps, writes .env)
├── docker-compose.yml               # Optional Elasticsearch/Neo4j/PostgreSQL/Redis stack
├── tests/                           # pytest suite — risk engine, features, ADWIN, SOAR, API, storage
├── requirements.txt / pyproject.toml
├── .env.example                     # Every secret/threshold this reads, none of it required to run
├── kdd99_10percent.csv              # KDD99 dataset (gitignored — auto-downloaded/generated)
└── overseer_models.pkl              # Trained model bundle (gitignored — created by --train-only)
```

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure (optional)
```bash
cp .env.example .env
# fill in whatever you have — VIRUSTOTAL_API_KEY, OTX_API_KEY, SMTP creds, etc.
# nothing below requires any of this.
```

### 3. Train the ensemble
```bash
python main.py --train-only              # full KDD99 dataset
python main.py --train-only --warmup 5000 # faster, smaller sample for iteration
```

### 4. Run it
```bash
# Synthetic traffic through the full pipeline — no live capture, no root required
python main.py --simulate

# Start the FastAPI detection gateway
python main.py --serve

# Live capture via the sensor (requires root / CAP_NET_RAW)
sudo python main.py
```

### 5. Open the dashboard
Open `overseer_dashboard.html` in a browser while `--serve` is running — it
polls the API at `http://localhost:5000` every second.

### 6. Run the tests
```bash
pytest tests/ -v
```

### 7. Optional: real storage backends
```bash
docker compose up -d elasticsearch neo4j postgres redis
# then set OVERSEER_ES_HOST / OVERSEER_NEO4J_URI / OVERSEER_POSTGRES_DSN / OVERSEER_REDIS_HOST in .env
```

---

## Architecture Pipeline

```
Network Traffic
      ↓
Packet Capture          (Scapy — overseer/sensors/scapy_sensor.py)
      ↓
Feature Extraction      (41-field KDD-compatible vector per flow window)
      ↓
Anomaly Detection       (RandomForest + GradientBoost + Keras Autoencoder ensemble)
      ↓
Drift Detection         (ADWIN → gates automatic retraining)
      ↓
Graph Attack Analysis   (NetworkX — degree/betweenness/PageRank lateral-movement scoring)
      ↓
Threat Intelligence     (VirusTotal · AbuseIPDB · OTX AlienVault · GreyNoise)
      ↓
Risk Scoring            (weighted: 40% ML + 20% Graph + 25% VT + 15% Abuse)
      ↓
Automated Containment   (SOAR: block IP · isolate host · restrict routing — dry_run by default)
      ↓
Storage                 (Elasticsearch/PostgreSQL event log · Neo4j graph mirror · Redis IoC cache)
      ↓
Dashboard               (overseer_dashboard.html, polling the FastAPI gateway)
```

Every non-ML integration (storage, intel, email) is optional and degrades
gracefully — the pipeline above runs end to end with nothing configured.

---

## Risk Score Bands

| Score Range | Threat Level | Auto-Actions |
|-------------|-------------|--------------|
| ≥ 0.85      | CRITICAL    | Block IP + Isolate Host + Restrict Routing |
| 0.70 – 0.85 | HIGH        | Block IP |
| 0.45 – 0.70 | MEDIUM      | Alert SOC |
| 0.20 – 0.45 | LOW         | Enhanced logging |
| < 0.20      | SAFE        | — |

SOAR actions are honestly tagged REAL or STUB in `overseer/soar/containment.py`:
`BLOCK_IP`, `ISOLATE_HOST`, `RESTRICT_ROUTING`, `RATE_LIMIT`, `RESET_SESSION`,
`ALERT_SOC`, and `LOG_ENHANCED` execute real iptables/routing commands (or are
no-ops when `dry_run=True`). `HONEYPOT_REDIRECT`, `REVOKE_CREDENTIALS`, and
`FORENSIC_SNAPSHOT` have no integration in this codebase (they'd need a
honeypot, an IdP, and an EDR/host agent respectively) — they log intent only
and are reported as "not wired up", never pretended.

---

## Configuration Reference

Every variable is prefixed `OVERSEER_` and documented in `.env.example`. Key ones:

| Variable | Default | Description |
|-----------|---------|-------------|
| `OVERSEER_RECONSTRUCTION_ERROR_THRESHOLD` | `0.35` | Autoencoder anomaly threshold |
| `OVERSEER_ADWIN_DELTA` | `0.002` | ADWIN sensitivity (lower = more sensitive) |
| `OVERSEER_RETRAINING_COOLDOWN_SECONDS` | `300` | Min seconds between drift-triggered retrains |
| `OVERSEER_USE_KERAS_AUTOENCODER` | `true` | Use TensorFlow/Keras; falls back to sklearn if unavailable |
| `OVERSEER_WEIGHT_ML_ANOMALY` | `0.40` | ML signal weight in risk score |
| `OVERSEER_WEIGHT_GRAPH` | `0.20` | Lateral-movement graph weight |
| `OVERSEER_WEIGHT_VIRUSTOTAL` | `0.25` | VirusTotal weight |
| `OVERSEER_WEIGHT_ABUSEIPDB` | `0.15` | AbuseIPDB weight |
| `OVERSEER_DRY_RUN` | `true` | Set false to let SOAR actually run containment commands |
| `OVERSEER_VIRUSTOTAL_API_KEY` / `OTX_API_KEY` / `ABUSEIPDB_API_KEY` / `GREYNOISE_API_KEY` | unset | Threat-intel sources (all optional) |
| `OVERSEER_ES_HOST` / `NEO4J_URI` / `POSTGRES_DSN` / `REDIS_HOST` | unset | Storage backends (all optional) |
| `OVERSEER_SMTP_SENDER` / `SMTP_SENDER_PASSWORD` / `SMTP_RECEIVER` | unset | Email alerts (optional) |

---

## Feature Reference

The ML ensemble scores a 41-field KDD99-compatible feature vector built per
flow window by `overseer/features/extractor.py`. The headline signals:

| Feature | Description |
|---------|-------------|
| `count` / `srv_count` | Connections to same host/service in the window |
| `serror_rate` / `rerror_rate` | SYN-error / reset-error rate — flood & scan tell |
| `same_srv_rate` / `diff_srv_rate` | Service diversity — scans hit many distinct services |
| `num_failed_logins` | Failed auth attempts — brute-force tell |
| `root_shell` / `num_shells` | Shell-port activity — backdoor/U2R tell |
| `src_bytes` / `dst_bytes` | Payload volume asymmetry |

---

## Technology Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.11+ |
| Packet Capture | Scapy |
| Feature Processing | Pandas / NumPy |
| ML — Ensemble | Scikit-learn (RandomForest, GradientBoost) |
| ML — Anomaly Detection | TensorFlow/Keras Autoencoder (sklearn MLPRegressor fallback) |
| Drift Detection | ADWIN (pure Python, `overseer/drift/adwin.py`) |
| Graph Analysis | NetworkX |
| Threat Intelligence | VirusTotal · AbuseIPDB · OTX AlienVault · GreyNoise |
| API Gateway | FastAPI + Uvicorn |
| Log Storage | Elasticsearch (PostgreSQL fallback) — in-memory by default |
| Graph Storage | Neo4j (optional mirror) |
| IoC Cache | Redis — in-memory by default |
| Dashboard | Zero-dependency HTML/JS/Canvas |
| Containment | Python + iptables/nftables/`ip route` |
| Tests | pytest (30 tests — risk engine, features, ADWIN, SOAR, storage, API) |

---

## Security Notes

- Nothing in this repository has a real secret baked in. Copy `.env.example`
  to `.env` and fill in what you have — every integration is optional.
- `kdd99_10percent.csv` and `overseer_models.pkl` are gitignored; both are
  regenerated automatically (`main.py --train-only` downloads/synthesizes the
  dataset and trains the model bundle).
- `OVERSEER_DRY_RUN` defaults to `true`. Flip it only after you've verified
  SOAR behavior against `--simulate` output.

---

## Planned Enhancements (v3.0)

- Graph Neural Networks (GNNs) for richer attack-path modelling
- Apache Kafka + Flink for large-scale streaming analytics
- Reinforcement learning for automated attack prediction
- SOAR platform integration (Splunk SOAR, Palo Alto XSOAR)
- Federated learning for multi-tenant threat-intelligence sharing

---

*OverSeer Flaggers United · Confidential · v2.0*
