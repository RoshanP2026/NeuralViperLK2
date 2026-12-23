# Reproducibility Guide

## 1. Verified Environment

| Component | Version |
|---|---|
| Python | 3.12.10 |
| pip | 25.0.1 |
| Node.js | 22.16.0 |
| npm | 11.7.0 |
| Bun | 1.5.0 |
| scikit-learn | 1.5.2 |
| pandas | 2.2.3 |
| NumPy | 1.26.4 |
| SciPy | 1.14.1 |
| Streamlit | 1.39.1 |
| pytest | 8.3.5 |

Python dependencies are specified in `requirements.txt`. Frontend dependencies are managed through `package.json` and `bun.lock`.

## 2. Python Setup

From the project root, create and activate a Python 3.12 virtual environment:

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    pip check

## 3. Run the Application

    streamlit run app/streamlit_app.py

Open the local address displayed by Streamlit.

## 4. Automated Tests

Run:

    python -m pytest -v

The recorded test run completed with 26 passing tests.

## 5. Reproduce the Pilot Experiment

Run:

    python scripts/run_pilot.py

The script loads `data/sample_dataset.csv`. If unavailable, it generates synthetic sample data.

Main outputs:

- `results/pilot_model.joblib`
- `results/pilot_metrics.csv`
- `results/pilot_run.json`

## 6. Supplementary SecurityEval Evaluation

The supplementary scripts are:

    python scripts/diagnose_securityeval.py
    python scripts/evaluate_securityeval.py

The raw third-party dataset is excluded from the public repository pending licence and redistribution review.

## 7. Frontend Setup and Verification

Install dependencies and verify the frontend:

    bun install --frozen-lockfile
    bun run lint
    bun run build

The recorded TypeScript validation and production build completed successfully.

## 8. Research Output Locations

| Output | Location |
|---|---|
| Trained pilot model | `results/pilot_model.joblib` |
| Pilot metrics | `results/pilot_metrics.csv` |
| Pilot summary | `results/pilot_run.json` |
| SecurityEval predictions | `results/securityeval_evaluation.csv` |
| SecurityEval summary | `results/securityeval_evaluation_summary.json` |
| SecurityEval ground truth | `results/securityeval_ground_truth.csv` |
| Application screenshots | `screenshots/` |

## 9. Reproducibility Notes

- Run commands from the project root.
- Use Python 3.12 to match the verified environment.
- Preserve the frontend lockfile when reproducing the build.
- Results may vary if dependencies, data, random seeds or experiment settings change.
- The pilot is a small synthetic-data evaluation and does not establish real-world performance.
- The supplementary SecurityEval diagnostic uses a limited positive-only sample.
- Raw third-party data is excluded pending licence review.
