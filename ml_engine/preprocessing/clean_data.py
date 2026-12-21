"""Dataset loading, quality inspection, and deterministic cleanup."""
from pathlib import Path
import logging
import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "data" / "raw" / "PhiUSIIL_Phishing_URL_Dataset.csv"
LOG = logging.getLogger(__name__)

def load_dataset(path=DATASET):
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")
    try:
        data = pd.read_csv(path, low_memory=False)
    except UnicodeDecodeError:
        data = pd.read_csv(path, encoding="latin-1", low_memory=False)
    if "label" not in data:
        raise ValueError("Required target column 'label' is absent")
    labels = set(data.label.dropna().unique())
    if data.label.isna().any() or not labels.issubset({0, 1}) or labels != {0, 1}:
        raise ValueError(f"label must contain both 0=phishing and 1=legitimate; got {labels}")
    data = data.drop_duplicates().reset_index(drop=True)
    LOG.info("Loaded %d rows, %d columns", *data.shape)
    return data

def inspection(data):
    counts = data.label.value_counts().sort_index()
    return {"shape": list(data.shape), "columns": list(data.columns),
            "dtypes": data.dtypes.astype(str).to_dict(),
            "missing": data.isna().sum().astype(int).to_dict(),
            "duplicate_rows": int(data.duplicated().sum()),
            "target_counts": {int(k): int(v) for k,v in counts.items()},
            "target_percent": {int(k): round(v / len(data) * 100, 4) for k,v in counts.items()}}
