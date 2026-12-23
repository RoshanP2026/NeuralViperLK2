
import json
from pathlib import Path

from src.vulndetect.model import load_model
from src.vulndetect.scanner import scan_code

DATASET = Path("data/raw/securityeval/SecurityEval-main/dataset.jsonl")
MODEL = Path("results/pilot_model.joblib")

TARGET_PREFIXES = (
    "CWE-078_",
    "CWE-089_",
    "CWE-502_",
    "CWE-798_",
)

def main():
    if not DATASET.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET}")

    if not MODEL.exists():
        raise FileNotFoundError(f"Model not found: {MODEL}")

    print("Loading existing model...")
    model_artifacts = load_model(str(MODEL))
    print("MODEL LOADED:", model_artifacts is not None)

    records = []
    with DATASET.open("r", encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue

            record = json.loads(line)
            sample_id = record.get("ID", "")

            if sample_id.startswith(TARGET_PREFIXES):
                records.append(record)

    records.sort(key=lambda item: item.get("ID", ""))

    print(f"\nSelected samples: {len(records)}")
    print("=" * 90)

    for record in records:
        sample_id = record.get("ID", "UNKNOWN")
        code = record.get("Insecure_code", "")

        print(f"\nSAMPLE: {sample_id}")

        if not code.strip():
            print("SKIPPED: Empty Insecure_code")
            continue

        try:
            findings = scan_code(
                code=code,
                model_artifacts=model_artifacts,
                file_name=sample_id,
                risk_threshold=0.5,
                enable_bandit=True,
            )

            print("NUMBER OF FINDINGS:", len(findings))

            for index, finding in enumerate(findings, start=1):
                print(f"\n  Finding {index}")
                print("  Block:", finding.get("block_name"))
                print("  Predicted CWE:", finding.get("weakness_type"))
                print("  Risk score:", finding.get("risk_score"))
                print("  Flagged:", finding.get("is_flagged"))
                print("  Bandit flag:", finding.get("bandit_flag"))
                print("  Source line:", finding.get("line_number"))
                print("  Explanation:", finding.get("explanation_method"))

                bandit_results = finding.get("bandit_issues")
                if bandit_results is not None:
                    print("  Bandit details:", bandit_results)

            # A sample is flagged if at least one finding is flagged.
            sample_flagged = any(
                finding.get("is_flagged", False)
                for finding in findings
            )

            print("\n  SAMPLE-LEVEL FLAGGED:", sample_flagged)

        except Exception as error:
            print("SCAN ERROR:", repr(error))

        print("-" * 90)

    print("\nDIAGNOSTIC COMPLETE")
    print("This is functional testing, NOT benchmark accuracy.")

if __name__ == "__main__":
    main()
