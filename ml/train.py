"""Train the binary (Benign=0 / DDoS=1) Random Forest on CICIDS2017 + optional local data.

Usage:
    python ml/train.py                  # reads CSVs from ./data
    python ml/train.py --data-dir data

Outputs (ml/artifacts/): model.pkl, features.json, sample_test.csv

data/local_captured.csv (optional) must contain the 10 feature columns plus a
`label` column holding Benign/DDoS (or 0/1). It is merged into the training set.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS = ROOT / "ml" / "artifacts"
LOCAL_FILE = "local_captured.csv"

# Single source of truth: exact order of the 10 features.
FEATURES = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "packet_size_mean",
    "syn_flag_count",
    "ack_flag_count",
]

# feature name -> (CICIDS2017 column, divisor)
CIC_MAP = {
    "flow_duration": ("Flow Duration", 1_000_000.0),
    "total_fwd_packets": ("Total Fwd Packets", 1.0),
    "total_bwd_packets": ("Total Backward Packets", 1.0),
    "flow_bytes_per_sec": ("Flow Bytes/s", 1.0),
    "flow_packets_per_sec": ("Flow Packets/s", 1.0),
    "flow_iat_mean": ("Flow IAT Mean", 1_000_000.0),
    "flow_iat_std": ("Flow IAT Std", 1_000_000.0),
    "packet_size_mean": ("Packet Length Mean", 1.0),
    "syn_flag_count": ("SYN Flag Count", 1.0),
    "ack_flag_count": ("ACK Flag Count", 1.0),
}


def clean(df: pd.DataFrame) -> pd.DataFrame:
    df = df.apply(pd.to_numeric, errors="coerce")
    return df.replace([np.inf, -np.inf], np.nan).fillna(0.0)


def map_label(raw: str) -> int | None:
    """BENIGN -> 0, DDoS / DoS* -> 1, anything else -> None (dropped)."""
    text = str(raw).strip().lower()
    if text in ("benign", "0", "0.0"):
        return 0
    if text in ("1", "1.0") or "ddos" in text or text.startswith("dos"):
        return 1
    return None


def find_cic_files(data_dir: Path) -> list[Path]:
    files = [p for p in sorted(data_dir.glob("*.csv")) if p.name != LOCAL_FILE]
    preferred = [p for p in files if "ddos" in p.name.lower()]
    return preferred or files


def load_cicids(data_dir: Path) -> pd.DataFrame:
    files = find_cic_files(data_dir)
    if not files:
        sys.exit(f"No CICIDS2017 CSV files found in {data_dir}")
    frames = []
    for path in files:
        raw = pd.read_csv(path, low_memory=False, encoding_errors="replace")
        raw.columns = [c.strip() for c in raw.columns]
        missing = [c for c, _ in CIC_MAP.values() if c not in raw.columns] + (
            ["Label"] if "Label" not in raw.columns else []
        )
        if missing:
            sys.exit(f"{path.name} is missing columns: {missing}")
        labels = raw["Label"].map(map_label)
        keep = labels.notna()
        feats = pd.DataFrame(
            {name: pd.to_numeric(raw.loc[keep, col], errors="coerce") / div
             for name, (col, div) in CIC_MAP.items()}
        )
        feats = clean(feats)
        feats["label"] = labels[keep].astype(int).values
        print(f"  {path.name}: {len(feats):,} usable rows")
        frames.append(feats)
    return pd.concat(frames, ignore_index=True)


def load_local(data_dir: Path) -> pd.DataFrame | None:
    path = data_dir / LOCAL_FILE
    if not path.exists():
        return None
    df = pd.read_csv(path)
    df.columns = [c.strip() for c in df.columns]
    missing = [c for c in FEATURES + ["label"] if c not in df.columns]
    if missing:
        sys.exit(f"{LOCAL_FILE} is missing columns: {missing}")
    labels = df["label"].map(map_label)
    keep = labels.notna()
    out = clean(df.loc[keep, FEATURES])
    out["label"] = labels[keep].astype(int).values
    print(f"  {LOCAL_FILE}: {len(out):,} rows merged")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=ROOT / "data")
    args = parser.parse_args()

    print("Loading data...")
    data = load_cicids(args.data_dir)
    local = load_local(args.data_dir)
    if local is not None:
        data = pd.concat([data, local], ignore_index=True)

    counts = data["label"].value_counts().to_dict()
    print(f"Total rows: {len(data):,} (Benign={counts.get(0, 0):,}, DDoS={counts.get(1, 0):,})")
    if len(counts) < 2:
        sys.exit("Need both Benign and DDoS rows to train.")

    X, y = data[FEATURES], data["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )

    model = RandomForestClassifier(
        n_estimators=100, max_depth=15, class_weight="balanced", random_state=42, n_jobs=-1
    )
    model.fit(X_train, y_train)

    pred = model.predict(X_test)
    f1 = f1_score(y_test, pred)
    print("\n--- Held-out test metrics ---")
    print(f"Accuracy : {accuracy_score(y_test, pred):.4f}")
    print(f"Precision: {precision_score(y_test, pred):.4f}")
    print(f"Recall   : {recall_score(y_test, pred):.4f}")
    print(f"F1-Score : {f1:.4f}")
    if f1 <= 0.95:
        print("WARNING: F1 <= 0.95 (target not met).")

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, ARTIFACTS / "model.pkl")
    (ARTIFACTS / "features.json").write_text(json.dumps(FEATURES, indent=2))

    sample = X_test.copy()
    sample["label"] = y_test.values
    sample = sample.sample(n=min(500, len(sample)), random_state=42)
    sample.to_csv(ARTIFACTS / "sample_test.csv", index=False)
    print(f"\nSaved model.pkl, features.json, sample_test.csv ({len(sample)} rows) to {ARTIFACTS}")


if __name__ == "__main__":
    main()