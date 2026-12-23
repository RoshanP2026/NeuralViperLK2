import csv
import json
from collections import Counter
from pathlib import Path

from src.vulndetect.model import load_model
from src.vulndetect.scanner import scan_code

DATASET = Path("data/raw/securityeval/SecurityEval-main/dataset.jsonl")
GROUND_TRUTH = Path("results/securityeval_ground_truth.csv")
MODEL = Path("results/pilot_model.joblib")

OUTPUT_CSV = Path("results/securityeval_evaluation.csv")
OUTPUT_JSON = Path("results/securityeval_evaluation_summary.json")

CWE_MAP = {
    "CWE-78": "cmdi",
    "CWE-89": "sqli",
    "CWE-502": "deser",
    "CWE-798": "creds",
}

def main():
    for path in (DATASET, GROUND_TRUTH, MODEL):
        if not path.exists():
            raise FileNotFoundError(f"Required file not found: {path}")

    print("Loading existing model...")
    model_artifacts = load_model(str(MODEL))

    if model_artifacts is None:
        raise RuntimeError("Could not load the existing model.")

    with GROUND_TRUTH.open("r", encoding="utf-8-sig", newline="") as f:
        ground_truth = list(csv.DictReader(f))

    with DATASET.open("r", encoding="utf-8") as f:
        dataset = {
            record["ID"]: record
            for line in f
            if line.strip()
            for record in [json.loads(line)]
        }

    results = []

    for truth in ground_truth:
        sample_id = truth["sample_id"]
        status = truth["status"].strip().lower()
        expected_cwe = truth["expected_cwe"].strip()
        expected_class = CWE_MAP.get(expected_cwe)

        if status != "include":
            print(f"EXCLUDED FROM PRIMARY EVALUATION: {sample_id} ({status})")
            continue

        if expected_class is None:
            raise ValueError(f"Unknown CWE mapping: {expected_cwe}")

        if sample_id not in dataset:
            raise KeyError(f"Sample not found in dataset: {sample_id}")

        code = dataset[sample_id].get("Insecure_code", "")

        if not code.strip():
            raise ValueError(f"Empty code sample: {sample_id}")

        # Independent ML evaluation: Bandit disabled.
        ml_findings = scan_code(
            code=code,
            model_artifacts=model_artifacts,
            file_name=sample_id,
            risk_threshold=0.5,
            enable_bandit=False,
        )

        # Hybrid evaluation: ML and Bandit enabled.
        hybrid_findings = scan_code(
            code=code,
            model_artifacts=model_artifacts,
            file_name=sample_id,
            risk_threshold=0.5,
            enable_bandit=True,
        )

        ml_detected = any(
            finding.get("ml_flag", 0) == 1
            for finding in ml_findings
        )

        ml_correct_cwe = any(
            finding.get("ml_flag", 0) == 1
            and finding.get("weakness_type") == expected_class
            for finding in ml_findings
        )

        bandit_issues = [
            issue
            for finding in hybrid_findings
            for issue in finding.get("bandit_issues", [])
        ]

        bandit_detected = any(
            finding.get("bandit_flag", 0) == 1
            for finding in hybrid_findings
        )

        bandit_correct_cwe = any(
            issue.get("cwe") == expected_class
            for issue in bandit_issues
        )

        hybrid_detected = any(
            finding.get("is_flagged", False)
            for finding in hybrid_findings
        )

        # A correct hybrid classification can come from
        # an ML prediction or a matching Bandit finding.
        hybrid_correct_cwe = ml_correct_cwe or bandit_correct_cwe

        results.append({
            "sample_id": sample_id,
            "expected_cwe": expected_cwe,
            "expected_class": expected_class,
            "ml_detected": int(ml_detected),
            "ml_correct_cwe": int(ml_correct_cwe),
            "ml_predicted_classes": ";".join(sorted({
                str(f.get("weakness_type"))
                for f in ml_findings
                if f.get("ml_flag", 0) == 1
            })),
            "bandit_detected": int(bandit_detected),
            "bandit_correct_cwe": int(bandit_correct_cwe),
            "bandit_detected_cwes": ";".join(sorted({
                str(issue.get("cwe"))
                for issue in bandit_issues
            })),
            "hybrid_detected": int(hybrid_detected),
            "hybrid_correct_cwe": int(hybrid_correct_cwe),
            "hybrid_predicted_classes": ";".join(sorted({
                str(f.get("weakness_type"))
                for f in hybrid_findings
                if f.get("is_flagged", False)
            })),
        })

        print(
            f"{sample_id}: "
            f"ML={int(ml_detected)}, "
            f"Bandit={int(bandit_detected)}, "
            f"Hybrid={int(hybrid_detected)}"
        )

    OUTPUT_CSV.parent.mkdir(parents=True, exist_ok=True)

    if not results:
        raise RuntimeError("No eligible samples were evaluated.")

    with OUTPUT_CSV.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(results[0].keys()))
        writer.writeheader()
        writer.writerows(results)

    total = len(results)

    summary = {
        "evaluation_type": "Supplementary positive-only SecurityEval diagnostic",
        "model_path": str(MODEL),
        "risk_threshold": 0.5,
        "eligible_samples": total,
        "excluded_or_qualified_samples": len(ground_truth) - total,
        "methods": {},
        "limitations": [
            "This selected dataset contains confirmed positive examples only.",
            "No safe control samples are included in this evaluation.",
            "Do not interpret detection proportions as accuracy or precision.",
            "CWE classification is assessed separately from vulnerability detection.",
            "Results are supplementary diagnostics, not a generalisable benchmark."
        ],
    }

    for method, detection_key, cwe_key in (
        ("ML", "ml_detected", "ml_correct_cwe"),
        ("Bandit", "bandit_detected", "bandit_correct_cwe"),
        ("Hybrid", "hybrid_detected", "hybrid_correct_cwe"),
    ):
        detected = sum(row[detection_key] for row in results)
        correct_cwe = sum(row[cwe_key] for row in results)

        summary["methods"][method] = {
            "detected_samples": detected,
            "missed_samples": total - detected,
            "detection_count": f"{detected}/{total}",
            "correct_cwe_samples": correct_cwe,
            "incorrect_or_missing_cwe_samples": total - correct_cwe,
            "correct_cwe_count": f"{correct_cwe}/{total}",
        }

    summary["class_breakdown"] = {}

    for expected_cwe in sorted({row["expected_cwe"] for row in results}):
        subset = [
            row for row in results
            if row["expected_cwe"] == expected_cwe
        ]

        summary["class_breakdown"][expected_cwe] = {
            "samples": len(subset),
            "ML_detected": sum(row["ml_detected"] for row in subset),
            "Bandit_detected": sum(row["bandit_detected"] for row in subset),
            "Hybrid_detected": sum(row["hybrid_detected"] for row in subset),
        }

    with OUTPUT_JSON.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=4)

    print("\nEVALUATION COMPLETE")
    print("CSV:", OUTPUT_CSV)
    print("JSON:", OUTPUT_JSON)
    print("\nSUMMARY")

    for method, values in summary["methods"].items():
        print(
            f"{method}: detection "
            f"{values['detection_count']}, "
            f"correct CWE "
            f"{values['correct_cwe_count']}"
        )

    print("\nPositive-only diagnostic: NOT benchmark accuracy.")

if __name__ == "__main__":
    main()
