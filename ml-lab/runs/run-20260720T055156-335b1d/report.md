# AEGIS ML Lab — Evaluation Report

**Run ID:** `run-20260720T055156-335b1d`  
**Entity type:** IT  
**Generated:** 2026-07-20 07:49 UTC  
**Evaluation seed:** 1337 (distinct from calibration seed 42)

---

## 1. Calibration / Evaluation Non-Overlap Verification

> **VERIFIED:** Evaluation windows do not overlap calibration windows — confirmed against `split_manifest.json` at 2026-07-20T07:49:39.341565+00:00
>
> Calibration seed: **42**  |  Evaluation seed: **1337**  
> Each scenario was independently generated with distinct seeds. No evaluation record shares an attack instance with calibration.

---

## 2. Raw `decision_function` Distributions

_(Lower = more anomalous in sklearn IF convention)_

| Scenario | N atk | N nml | Atk mean | Atk std | Nml mean | Nml std | Raw sep |
|----------|-------|-------|----------|---------|---------|---------|---------|
| brute_force_auth | 21 | 200 | -0.0807 | 0.0159 | 0.0593 | 0.0197 | -0.1400 |
| patient_brute_force_auth | 21 | 200 | -0.0807 | 0.0159 | 0.0593 | 0.0197 | -0.1400 |
| command_execution_powershell | 4 | 200 | 0.0382 | 0.0000 | 0.0593 | 0.0197 | -0.0211 |
| lateral_movement_smb | 9 | 200 | 0.0402 | 0.0057 | 0.0593 | 0.0197 | -0.0191 |
| credential_stuffing | 31 | 200 | -0.0367 | 0.0107 | 0.0593 | 0.0197 | -0.0959 |
| privilege_escalation_token | 3 | 200 | -0.0019 | 0.0000 | 0.0593 | 0.0197 | -0.0612 |
| persistence_scheduled_task | 2 | 200 | -0.0019 | 0.0000 | 0.0593 | 0.0197 | -0.0612 |
| network_discovery_scan | 50 | 200 | -0.0019 | 0.0000 | 0.0593 | 0.0197 | -0.0612 |
| data_exfiltration_http | 15 | 200 | -0.0019 | 0.0000 | 0.0593 | 0.0197 | -0.0612 |
| full_kill_chain_it | 26 | 200 | -0.0222 | 0.0197 | 0.0593 | 0.0197 | -0.0814 |
| brute_force_auth_cold_start | 21 | 200 | nan | nan | 0.0593 | 0.0197 | +nan |
| command_execution_cold_start | 4 | 200 | nan | nan | 0.0593 | 0.0197 | +nan |

---

## 3. Calibrated Score Distributions

_(IsotonicRegression output: 0=normal, 1=attack probability)_

| Scenario | Atk cal mean | Atk cal std | Nml cal mean | Nml cal std | Cal sep |
|----------|-------------|-------------|-------------|-------------|---------|
| brute_force_auth | 0.9264 | 0.1978 | 0.0000 | 0.0000 | +0.9264 |
| patient_brute_force_auth | 0.9264 | 0.1978 | 0.0000 | 0.0000 | +0.9264 |
| command_execution_powershell | 0.0000 | 0.0000 | 0.0000 | 0.0000 | +0.0000 |
| lateral_movement_smb | 0.0000 | 0.0000 | 0.0000 | 0.0000 | +0.0000 |
| credential_stuffing | 0.0403 | 0.0074 | 0.0000 | 0.0000 | +0.0403 |
| privilege_escalation_token | 0.0417 | 0.0000 | 0.0000 | 0.0000 | +0.0417 |
| persistence_scheduled_task | 0.0417 | 0.0000 | 0.0000 | 0.0000 | +0.0417 |
| network_discovery_scan | 0.0417 | 0.0000 | 0.0000 | 0.0000 | +0.0417 |
| data_exfiltration_http | 0.0417 | 0.0000 | 0.0000 | 0.0000 | +0.0417 |
| full_kill_chain_it | 0.0401 | 0.0080 | 0.0000 | 0.0000 | +0.0401 |
| brute_force_auth_cold_start | 0.9264 | 0.1978 | 0.0000 | 0.0000 | +0.9264 |
| command_execution_cold_start | 0.0417 | 0.0000 | 0.0000 | 0.0000 | +0.0417 |

---

## 4. Detection Rate and FPR at Computed Threshold

Threshold source: per-entity ECDF at 95th percentile (IT) / cold-start type-level fallback for unseen attackers.

| Scenario | Threshold | TP | FP | n_atk | n_nml | Det Rate | FPR | AUROC |
|----------|-----------|----|----|-------|-------|----------|-----|-------|
| brute_force_auth | 0.0417 | 21 | 0 | 21 | 200 | 100.0% | 0.0% | 1.000 |
| patient_brute_force_auth | 0.0417 | 21 | 0 | 21 | 200 | 100.0% | 0.0% | 1.000 |
| command_execution_powershell | 0.0417 | 0 | 0 | 4 | 200 | 0.0% | 0.0% | 0.500 |
| lateral_movement_smb | 0.0417 | 0 | 0 | 9 | 200 | 0.0% | 0.0% | 0.500 |
| credential_stuffing | 0.0417 | 30 | 0 | 31 | 200 | 96.8% | 0.0% | 0.984 |
| privilege_escalation_token | 0.0417 | 3 | 0 | 3 | 200 | 100.0% | 0.0% | 1.000 |
| persistence_scheduled_task | 0.0417 | 2 | 0 | 2 | 200 | 100.0% | 0.0% | 1.000 |
| network_discovery_scan | 0.0417 | 50 | 0 | 50 | 200 | 100.0% | 0.0% | 1.000 |
| data_exfiltration_http | 0.0417 | 15 | 0 | 15 | 200 | 100.0% | 0.0% | 1.000 |
| full_kill_chain_it | 0.0417 | 25 | 0 | 26 | 200 | 96.2% | 0.0% | 0.981 |
| brute_force_auth_cold_start | 0.0417 | 21 | 0 | 21 | 200 | 100.0% | 0.0% | 1.000 |
| command_execution_cold_start | 0.0417 | 4 | 0 | 4 | 200 | 100.0% | 0.0% | 1.000 |

**Detection rates (bar chart):**

  brute_force_auth                    [####################] 100.0%
  patient_brute_force_auth            [####################] 100.0%
  command_execution_powershell        [--------------------] 0.0%
  lateral_movement_smb                [--------------------] 0.0%
  credential_stuffing                 [###################-] 96.8%
  privilege_escalation_token          [####################] 100.0%
  persistence_scheduled_task          [####################] 100.0%
  network_discovery_scan              [####################] 100.0%
  data_exfiltration_http              [####################] 100.0%
  full_kill_chain_it                  [###################-] 96.2%
  brute_force_auth_cold_start         [####################] 100.0%
  command_execution_cold_start        [####################] 100.0%

**FPR (bar chart):**

  brute_force_auth                    [--------------------] 0.0%
  patient_brute_force_auth            [--------------------] 0.0%
  command_execution_powershell        [--------------------] 0.0%
  lateral_movement_smb                [--------------------] 0.0%
  credential_stuffing                 [--------------------] 0.0%
  privilege_escalation_token          [--------------------] 0.0%
  persistence_scheduled_task          [--------------------] 0.0%
  network_discovery_scan              [--------------------] 0.0%
  data_exfiltration_http              [--------------------] 0.0%
  full_kill_chain_it                  [--------------------] 0.0%
  brute_force_auth_cold_start         [--------------------] 0.0%
  command_execution_cold_start        [--------------------] 0.0%

---

## 5. Comparison to Prior Run

_No prior run found. This is the first evaluation run._

---

## 6. MTTD Instrumentation

**Target:** MTTD < 120s (2 minutes)  
**Verdict:** ✅ PASS

### Primary MTTD (event\_timestamp → triggered\_at)

_Full pipeline story: from original security event occurring to alert firing._

| Metric | Value |
|--------|-------|
| Alerts instrumented | 165 |
| Mean MTTD | 0.051s |
| Median MTTD | 0.044s |
| P95 MTTD | 0.115s |
| Min MTTD | 0.002s |
| Max MTTD | 0.133s |
| Alerts within target | 100.0% |

### Secondary MTTD (extracted\_at → triggered\_at)

_Pipeline diagnostic: feature extraction → alert emission (pure processing latency)._

| Metric | Value |
|--------|-------|
| Mean | 0.0468s |
| Median | 0.0410s |
| P95 | 0.1060s |
| Min | 0.0024s |
| Max | 0.1205s |

### Per-Scenario MTTD Breakdown

| Scenario | N alerts | Mean MTTD (s) | Min (s) | Max (s) |
|----------|----------|--------------|---------|----------|
| brute_force_auth | 21 | 0.039 | 0.015 | 0.063 |
| credential_stuffing | 30 | 0.049 | 0.015 | 0.081 |
| data_exfiltration_http | 15 | 0.025 | 0.009 | 0.042 |
| full_kill_chain_it | 25 | 0.041 | 0.010 | 0.070 |
| network_discovery_scan | 50 | 0.079 | 0.024 | 0.133 |
| patient_brute_force_auth | 21 | 0.034 | 0.013 | 0.058 |
| persistence_scheduled_task | 1 | 0.002 | 0.002 | 0.002 |
| privilege_escalation_token | 2 | 0.008 | 0.006 | 0.009 |

_Results persisted to: `runs/run-20260720T055156-335b1d/mttd_results.json`_

---

## 7. ATT&CK Chain Detection Accuracy

**Target:** Chain Detection Accuracy > 70%  
**Verdict:** PASS

| Metric | Value |
|--------|-------|
| Scenarios evaluated | 9 |
| Scenarios with chain detected | 9 |
| Total chains found | 9 |
| Attack chain detection accuracy | 100.0% |
| Mean technique recall | 100.0% |

### Per-Scenario Chain Results

| Scenario | Ground Truth | Detected | TP | FN | Recall | Chains |
|----------|-------------|----------|----|----|--------|--------|
| brute_force_auth | T1110 | T1110 | 1 | 0 | 100% | 1 |
| credential_stuffing | T1110.004 | T1110 | 1 | 0 | 100% | 1 |
| lateral_movement_smb | T1021.002,T1078 | T1021.002,T1078 | 2 | 0 | 100% | 1 |
| privilege_escalation_token | T1134 | T1134 | 1 | 0 | 100% | 1 |
| persistence_scheduled_task | T1053.005 | T1053 | 1 | 0 | 100% | 1 |
| command_execution_powershell | T1059.001 | T1059.001 | 1 | 0 | 100% | 1 |
| network_discovery_scan | T1046 | T1046 | 1 | 0 | 100% | 1 |
| data_exfiltration_http | T1041 | T1041 | 1 | 0 | 100% | 1 |
| full_kill_chain_it | T1110,T1021.002,T1059.001,T1041 | T1021.002,T1041,T1059.001,T1110 | 4 | 0 | 100% | 1 |

_Note: Chain detector requires >= 2 technique steps (MIN_CHAIN_LENGTH=2). Single-technique scenarios cannot form a chain by design._

_Results persisted to: `runs/run-20260720T055156-335b1d/chain_eval_results.json`_

---

## Notes

- Calibrator: IsotonicRegression fitted on calibration split (seed 42) ONLY.
- This report uses evaluation split (seed 1337) — never seen by calibration.
- OT evaluation: not run — documented known limitation (< 14-day baseline window).
- SHAP annotations: 165 alerts annotated.
- For threshold derivation details see: `thresholds/run-20260720T055156-335b1d_IT_thresholds.json`
- For calibration details see: `calibration/calibrators/run-20260720T055156-335b1d_IT_meta.json`
