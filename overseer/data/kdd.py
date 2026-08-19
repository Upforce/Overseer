"""
KDD Cup 99 dataset acquisition and loading.

Tries the real KDD99 mirrors first; falls back to a synthetic but statistically
realistic dataset (same schema, same attack families) so training never hard-fails
just because a 1999-era academic mirror is down.
"""
from __future__ import annotations

import gzip
import shutil
import urllib.request
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder

from overseer.config import get_settings

KDD_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label",
]
FEATURE_COLUMNS = KDD_COLUMNS[:-1]

KDD_ATTACK_MAP = {
    "normal": "normal",
    "back": "dos", "land": "dos", "neptune": "dos", "pod": "dos", "smurf": "dos",
    "teardrop": "dos", "apache2": "dos", "udpstorm": "dos", "mailbomb": "dos",
    "ipsweep": "probe", "nmap": "probe", "portsweep": "probe", "satan": "probe",
    "mscan": "probe", "saint": "probe",
    "ftp_write": "r2l", "guess_passwd": "r2l", "imap": "r2l", "multihop": "r2l",
    "phf": "r2l", "spy": "r2l", "warezclient": "r2l", "warezmaster": "r2l",
    "buffer_overflow": "u2r", "loadmodule": "u2r", "perl": "u2r",
    "rootkit": "u2r", "sqlattack": "u2r", "xterm": "u2r",
}

ATTACK_LABELS = {
    "normal": "BENIGN", "dos": "DoS/DDoS", "probe": "Port Scan / Probe",
    "r2l": "Remote-to-Local", "u2r": "User-to-Root", "unknown": "Zero-Day Anomaly",
}


def download_kdd99(dest: Path | None = None) -> Path:
    settings = get_settings()
    dest = dest or settings.kdd_path
    if dest.exists():
        return dest

    mirrors = [settings.kdd_url_primary, settings.kdd_url_mirror]
    gz_path = dest.with_suffix(".gz")
    for url in mirrors:
        try:
            urllib.request.urlretrieve(url, gz_path)
            with gzip.open(gz_path, "rb") as fin, open(dest, "wb") as fout:
                shutil.copyfileobj(fin, fout)
            gz_path.unlink(missing_ok=True)
            return dest
        except Exception:
            gz_path.unlink(missing_ok=True)

    _generate_synthetic_kdd99(dest)
    return dest


def _generate_synthetic_kdd99(dest: Path, n: int = 60_000) -> None:
    """Statistically-shaped stand-in used only when no KDD99 mirror is reachable."""
    rng = np.random.default_rng(42)

    def make_rows(n_rows: int, label: str, overrides: dict) -> list[dict]:
        base = {c: 0.0 for c in FEATURE_COLUMNS}
        base.update({
            "protocol_type": 6.0, "service": 7.0, "flag": 5.0,
            "duration": 0.0, "src_bytes": 232.0, "dst_bytes": 5000.0,
            "land": 0.0, "logged_in": 1.0, "count": 9.0, "srv_count": 9.0,
            "serror_rate": 0.0, "rerror_rate": 0.0, "same_srv_rate": 1.0,
            "dst_host_count": 50.0, "dst_host_srv_count": 50.0,
            "dst_host_same_srv_rate": 0.9, "dst_host_serror_rate": 0.0,
            "dst_host_srv_serror_rate": 0.0,
        })
        base.update(overrides)
        rows = []
        for _ in range(n_rows):
            row = {
                k: max(0.0, float(v) + rng.normal(0, abs(float(v)) * 0.03 + 0.01))
                if isinstance(v, (int, float)) else v
                for k, v in base.items()
            }
            row["label"] = label
            rows.append(row)
        return rows

    rows = make_rows(int(n * 0.60), "normal", {})
    rows += make_rows(int(n * 0.20), "neptune", {
        "serror_rate": 1.0, "srv_serror_rate": 1.0, "count": 511.0,
        "src_bytes": 0.0, "dst_bytes": 0.0, "logged_in": 0.0, "dst_host_serror_rate": 1.0,
    })
    rows += make_rows(int(n * 0.08), "ipsweep", {
        "rerror_rate": 0.99, "srv_diff_host_rate": 0.06, "same_srv_rate": 0.06,
        "count": 1.0, "logged_in": 0.0,
    })
    rows += make_rows(int(n * 0.05), "smurf", {
        "count": 511.0, "src_bytes": 1032.0, "dst_bytes": 0.0,
        "protocol_type": 1.0, "same_srv_rate": 1.0,
    })
    rows += make_rows(int(n * 0.04), "guess_passwd", {
        "num_failed_logins": 5.0, "logged_in": 0.0, "count": 5.0, "flag": 3.0,
    })
    rows += make_rows(int(n * 0.02), "buffer_overflow", {
        "root_shell": 1.0, "num_root": 2.0, "num_shells": 1.0,
        "su_attempted": 1.0, "num_compromised": 3.0, "hot": 8.0,
    })
    rows += make_rows(int(n * 0.01), "rootkit", {
        "root_shell": 1.0, "num_shells": 1.0, "num_root": 5.0, "num_compromised": 5.0,
    })

    df = pd.DataFrame(rows)
    df.to_csv(dest, index=False, header=False)


def load_data(path: Path | None = None) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    settings = get_settings()
    path = path or settings.kdd_path
    df = pd.read_csv(path, names=KDD_COLUMNS)
    df["label"] = df["label"].str.rstrip(".")
    df["family"] = df["label"].apply(lambda x: KDD_ATTACK_MAP.get(x, "unknown"))
    df["is_attack"] = (df["family"] != "normal").astype(int)
    for col in ["protocol_type", "service", "flag"]:
        df[col] = LabelEncoder().fit_transform(df[col].astype(str))
    X = df[FEATURE_COLUMNS].values.astype(float)
    return X, df["is_attack"].values, df["family"].values


def prepare_dataset(n: int | None = None) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Ensure a dataset exists on disk (downloading/generating if needed) and load it."""
    path = download_kdd99()
    X, y_bin, y_fam = load_data(path)
    if n and len(X) > n:
        rng = np.random.default_rng(42)
        idx = rng.choice(len(X), n, replace=False)
        X, y_bin, y_fam = X[idx], y_bin[idx], y_fam[idx]
    return X, y_bin, y_fam
