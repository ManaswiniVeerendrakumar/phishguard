from pathlib import Path
import pandas as pd

# Project paths
PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)

OUTPUT_DIR = PROJECT_ROOT / "research" / "dataset_analysis"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

REPORT_PATH = OUTPUT_DIR / "dataset_inspection_report.txt"


def load_dataset():
    """Load the original dataset."""
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found at: {DATASET_PATH}\n"
            "Place the CSV file inside data/raw/."
        )

    try:
        return pd.read_csv(DATASET_PATH)
    except UnicodeDecodeError:
        return pd.read_csv(DATASET_PATH, encoding="latin-1")


def inspect_dataset(df):
    """Inspect dataset structure, quality and target distribution."""

    report = []

    def add(text=""):
        report.append(str(text))
        print(text)

    add("=" * 65)
    add("PHIUSIIL DATASET INSPECTION")
    add("=" * 65)

    # 1. Dataset dimensions
    add(f"\nDataset shape: {df.shape}")
    add(f"Number of records: {df.shape[0]}")
    add(f"Number of columns: {df.shape[1]}")

    # 2. Column names
    add("\nCOLUMN NAMES")
    for column in df.columns:
        add(f"- {column}")

    # 3. Data types
    add("\nDATA TYPES")
    add(df.dtypes.to_string())

    # 4. Missing values
    add("\nMISSING VALUES")
    missing = df.isnull().sum()
    add(missing[missing > 0].to_string() if missing.sum() else "No missing values.")
    add(f"Total missing values: {missing.sum()}")

    # 5. Duplicate records
    duplicates = df.duplicated().sum()
    add(f"\nDuplicate records: {duplicates}")

    # 6. Target distribution
    add("\nTARGET LABEL DISTRIBUTION")

    if "label" in df.columns:
        counts = df["label"].value_counts(dropna=False)
        add(counts.to_string())

        # PhiUSIIL label convention:
        # 1 = Legitimate
        # 0 = Phishing
        add("\nLABEL MEANING")
        add("1 = Legitimate")
        add("0 = Phishing")

        for label, count in counts.items():
            percentage = (count / len(df)) * 100
            add(f"Label {label}: {count} records ({percentage:.2f}%)")
    else:
        add("WARNING: A column named 'label' was not found.")

    # 7. Numeric statistical summary
    add("\nNUMERIC STATISTICAL SUMMARY")
    add(df.describe().to_string())

    # 8. Save report
    REPORT_PATH.write_text("\n".join(report), encoding="utf-8")

    # 9. Save a separate missing-value report
    missing.to_csv(OUTPUT_DIR / "missing_values.csv")

    # 10. Save label distribution
    if "label" in df.columns:
        df["label"].value_counts(dropna=False).to_csv(
            OUTPUT_DIR / "label_distribution.csv"
        )

    add("\n" + "=" * 65)
    add(f"Inspection report saved to: {REPORT_PATH}")
    add("=" * 65)


def main():
    print("Loading dataset...")
    df = load_dataset()

    print("Inspecting dataset...")
    inspect_dataset(df)


if __name__ == "__main__":
    main()