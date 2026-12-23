# NeuralViperLK



### An Explainable Machine Learning Approach to Detecting Security Vulnerabilities in Python Code: A Comparative Evaluation Against Static Analysis



**NeuralViperLK** is a postgraduate research prototype that investigates the use of explainable machine learning and static analysis to identify selected security vulnerabilities in Python source code.



The project combines machine learning classification, Abstract Syntax Tree (AST)-based feature extraction, Bandit static analysis and a hybrid detection approach. It also provides risk scoring, vulnerability explanations and persistent scan history.



## 1. Key Features



\- **Source Code Analysis:** Analyse Python source files for selected security weaknesses.

\- **Machine Learning:** Random Forest-based vulnerability classification.

\- **AST-Based Feature Extraction:** Extract structural and contextual features from Python code.

\- **Static Analysis:** Integrate Bandit as a comparative detection baseline.

\- **Hybrid Detection:** Combine machine learning and static analysis results using agreement and union strategies.

\- **Explainability:** Provide explanations and contextual information for identified findings.

\- **Risk Assessment:** Assign risk scores to detected findings.

\- **Scan History:** Store previous scan records and findings using SQLite.



## 2. Target Vulnerabilities



The research prototype focuses on four vulnerability categories:



| Vulnerability | CWE |

|---|---|

| SQL Injection | CWE-89 |

| OS Command Injection | CWE-78 |

| Hard-coded Credentials | CWE-798 |

| Unsafe Deserialisation | CWE-502 |



## 3. Technology Stack



| Area | Technologies |

|---|---|

| Programming | Python, TypeScript |

| Machine Learning | Scikit-learn |

| Data Processing | Pandas, NumPy |

| Explainability | SHAP |

| Static Analysis | Bandit |

| Code Analysis | Python AST |

| Application | Streamlit, React, Vite |

| Database | SQLite |

| Testing | Pytest, TypeScript compiler |



## 4. Application Screenshots



The following screenshots demonstrate the main features of NeuralViperLK.

### Scan Results Dashboard
![NeuralViperLK scan results](screenshots/01_scan_results.png)

### Explainable Credential Detection
![Credential detection explanation](screenshots/02a_credentials_explanation.png)

### SQL Injection Analysis
![SQL injection analysis](screenshots/02b_credentials_detail.png)

### Deserialisation and Command Injection
![Deserialisation and command injection analysis](screenshots/02c_sql_injection_and_deserialization.png)

### Additional Vulnerability Analysis
![Additional vulnerability analysis](screenshots/02d_deserialization_and_command_injection.png)

### ML Threshold Comparison (0.70, Bandit Disabled)

![ML Threshold Comparison — 0.70, Bandit Disabled](screenshots/03_ml_threshold_070_bandit_disabled.png)
*Figure 6. ML-only scan results using a 0.70 risk threshold with the Bandit baseline disabled.*

This screenshot demonstrates the effect of increasing the ML risk decision threshold to 0.70 while disabling the Bandit baseline. Three code blocks were analysed, and none exceeded the configured ML decision threshold. The highest ML risk score was 66.00%. This illustrates how configurable thresholds influence vulnerability classification and should not be interpreted as proof that the code is vulnerability-free.

## 5. System Architecture



The system follows a multi-stage analysis process:



1\. Python source code is submitted for scanning.

2\. The source is processed to extract relevant code features.

3\. The machine learning model evaluates the extracted features.

4\. Bandit performs independent static analysis.

5\. The hybrid detection strategies compare or combine the results.

6\. Findings are presented with risk scores and explanations.

7\. Scan information is stored in the SQLite database.



## 6. Installation and Execution



### Requirements



\- Python 3.12

\- Node.js

\- Bun package manager (for frontend dependency management)

\- Git



### Clone the repository



```bash

git clone <YOUR\_GITHUB\_REPOSITORY\_URL>

cd NeuralViperLK

```



### Set up the Python environment



**Windows PowerShell:**



```powershell

py -3.12 -m venv .venv

.venv\\Scripts\\Activate.ps1

```



### Install Python dependencies



```bash

python -m pip install --upgrade pip

python -m pip install -r requirements.txt

```



### Run the Streamlit application



```bash

python -m streamlit run app/streamlit\_app.py

```



### Install frontend dependencies



```bash

bun install --frozen-lockfile

```



### Run frontend checks



```bash

bun run lint

bun run build

```



## 7. Research Evaluation



The project includes a preliminary pilot evaluation and a supplementary SecurityEval diagnostic.



### Preliminary pilot evaluation



The recorded pilot used 21 held-out samples:



\- 12 positive samples

\- 9 negative samples

\- 78 training samples

\- 9 training projects and 3 held-out projects



| Method | Precision | Recall | F1-score | False Positive Rate |

|---|---:|---:|---:|---:|

| Random Forest | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

| Bandit | 0.8000 | 1.0000 | 0.8889 | 0.3333 |

| Hybrid Agreement | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

| Hybrid Union | 0.8000 | 1.0000 | 0.8889 | 0.3333 |



**Important:** These are preliminary results from a small evaluation set. The observed scores do not establish generalisable superiority or real-world detection performance.



The recorded McNemar comparisons did not establish statistically significant differences between the evaluated methods.



### Supplementary SecurityEval diagnostic



A separate diagnostic evaluated eight selected positive examples:



\- Machine Learning: 4 of 8 detected.

\- Bandit: 7 of 8 detected.

\- Hybrid: 7 of 8 detected.



This diagnostic contains no safe negative controls and must not be interpreted as an accuracy or precision benchmark.



## 8. Project Structure



```text

NeuralViperLK/

├── app/

├── data/

├── docs/

├── public/

├── results/

├── scripts/

├── src/

├── tests/

├── requirements.txt

├── package.json

├── bun.lock

├── README.md

└── .gitignore

```



## 9. Testing



The Python test suite was executed successfully with:



```bash

python -m pytest -v

```



**Recorded result:** 26 tests passed.



The frontend TypeScript validation and production build were also completed successfully during development.



## 10. Research and Responsible Use



NeuralViperLK is an academic research prototype developed to investigate explainable machine learning approaches to Python security vulnerability detection.



The system is intended for research, experimentation and educational purposes. Its findings should be independently reviewed before being used to make security decisions.



It is not a replacement for professional security audits, comprehensive testing or secure software development practices.



## 11. Author



**M.C. Roshan Perera**

MSc Computer Science Dissertation Project

Student Number: SXXXXX203



\---



*NeuralViperLK — Exploring Explainable Machine Learning for Python Code Security.*
