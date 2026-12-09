# CryptoDetect Project & Research Documentation Hub

**Project:** CryptoDetect — Endpoint Cryptojacking Detection & Response Platform  
**Target Environment:** Windows 10/11 (Monitoring Agent & Actuators) & Cross-Platform (FastAPI & React 19)  
**Release Version:** v1.0  
**Repository:** [https://github.com/salesmayn-code/Cryptojacking_Detection_Tool](https://github.com/salesmayn-code/Cryptojacking_Detection_Tool)  

---

## Overview

This directory contains the engineering, operational, and evaluation documentation for the **CryptoDetect** platform.

---

## Document Index

| # | Document | Area |
|---|---|---|
| 1 | [System Architecture & Workflow Specification](system_architecture_and_workflow.md) | Engineering & system architecture |
| 2 | [Master's Thesis Project Specification & Traceability Matrix](masters_thesis_specification.md) | Requirements & verification |
| 3 | [SOC Incident Response Playbook](soc_incident_response_playbook.md) | Operations & forensics |
| 4 | [Results directory](results/) | Evaluation results |

### 1. [System Architecture & Workflow Specification](system_architecture_and_workflow.md)
- **Purpose:** Exhaustive engineering design document detailing the 4-tier system architecture, component diagrams, end-to-end communication sequence diagrams, evasion detection state machines (Win32 `GetLastInputInfo`, 24-sample spectral sliding window, DNS cache & TLS :443 beacons, in-process NVML per-PID GPU attribution), anti-TOCTOU containment mechanics, and REST API/JSON telemetry schemas.
- **Target Audience:** Systems architects, core developers, security software engineers.

### 2. [Master's Thesis Project Specification & Traceability Matrix](masters_thesis_specification.md)
- **Purpose:** Formal requirements specification containing 12 Functional Capabilities (FC-01 through FC-12), 8 Quality Attributes (QA-01 through QA-08), and a complete Verification & Validation (V&V) matrix mapping each requirement directly to test cases in the 148-test automated pytest suite.
- **Target Audience:** Software quality engineers, academic examiners, technical auditors.

### 3. [SOC Incident Response Playbook](soc_incident_response_playbook.md)
- **Purpose:** Standard Operating Procedure (SOP) aligned with NIST SP 800-61 Rev. 2 and MITRE ATT&CK (T1496 / T1496.001) for Tier-1 and Tier-2 SOC analysts. Covers alert triage, interpreting dynamic SHAP attribution bars, anti-TOCTOU containment decision trees, cryptographic binary quarantine, Windows Firewall pool isolation, and multi-vector persistence eradication (Scheduled Tasks, Registry Run, Services, WSL2).
- **Target Audience:** SOC analysts, incident response teams, threat hunters.

### 4. Results Directory (`results/`)
- **[results.md](results/results.md):** Detailed tabular evaluation metrics and confusion matrices for the Kaggle dataset.
- **[windows_benchmark.json](results/windows_benchmark.json):** JSON metrics for the 72-episode Windows benchmark, whose episodes are simulated by `ml_models/benchmark_windows.py`.
- **[windows_ablation.png](results/windows_ablation.png):** Chart comparing recall and false positive rates across the four detector variants in that benchmark.

---

## Automated Verification & Reproduction

All components documented above are verified by the automated test suite:
```powershell
# Run backend, ML, evasion, and containment verification tests (148 tests)
pytest test/ -v

# Run frontend tests
$env:CI='true'; npm test -- --watchAll=false

# Compile production frontend dashboard
npm run build

# Run the 72-episode Windows multi-workload benchmark
python -m ml_models.benchmark_windows
```

