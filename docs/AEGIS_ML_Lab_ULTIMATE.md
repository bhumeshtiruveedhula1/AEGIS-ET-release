# AEGIS ML Lab — Final Build Prompt (merged)

Supersedes both prior drafts. Config-driven CLI (teammate's structure) + statistical rigor for "is this improvement real" and robustness/adversarial testing (mine), holdout split + cold-start fixes folded in as locked requirements, not options.

---

## 1. Locked, one screen

**Never touches:** Isolation Forest is the only model. SHAP TreeExplainer is the only explainability layer. Attack graph / LLM enrichment / human approval / audit ledger are downstream — read-only if needed, never modified. No second model fused with IF's output, ever, in any command.

**Already fixed, lab only verifies it holds:** baseline-before-scoring gate; `contamination='auto'`; `max_samples≈256`; `n_estimators` 150–200; `max_features≈0.8`.

**In scope — what the lab exists to support:** 7→12–13 feature expansion, IT/OT baseline+model split, isotonic calibration, per-entity thresholding, SHAP-driven pruning, an evaluation harness that proves the flat-score bug is fixed with numbers — using properly held-out data and cold-start-safe thresholds.

---

## 2. Lab structure

```
aegis_ml_lab/
├── config/
│   ├── feature_registry.yaml      # id, description, entity_type, extractor_fn, status(active|candidate|deprecated)
│   ├── model_config.yaml          # IF hyperparams, per entity_type
│   ├── baseline_config.yaml       # warm-up windows, per entity_type
│   └── threshold_config.yaml      # target percentile per entity_type + cold_start_min_events
├── features/
│   ├── extractors.py
│   └── build_feature_vector.py    # assembles vector from status=="active" features ONLY
├── models/
│   ├── train.py                   # IT model + OT model, separately, never pooled
│   ├── score.py                   # returns raw decision_function/score_samples
│   └── registry/                  # versioned artifacts: model+features+calibrator+threshold as ONE unit
├── calibration/
│   ├── fit_isotonic.py            # fits on CALIBRATION split only (see §4.9)
│   └── calibrators/
├── thresholds/
│   └── compute_ecdf.py            # per-entity percentile, entity-type fallback below cold_start_min_events
├── explain/
│   └── shap_report.py             # top-3-per-alert log + running "never-in-top-3" tally
├── robustness/
│   ├── seed_sweep.py              # re-run train+evaluate across N seeds, log variance
│   └── adversarial_drift.py       # slow-drift evasion simulation via SyntheticAttackService
├── evaluate/
│   ├── run_e2e_suite.py           # EVALUATION/holdout split ONLY
│   └── compare_runs.py            # statistical "is this real" check — see §5
├── runs/                          # timestamped: report.md + raw metrics json per run
├── cli.py
└── README.md                      # non-ML-specialist facing — manual, build later, see §7
```

---

## 3. CLI

| Command | Does |
|---|---|
| `generate-baseline --entity-type IT\|OT` | Warms baseline (7+ / 14+ simulated days) |
| `audit-baseline --check-contamination` | Confirms no attack pattern leaked into "normal" window |
| `train --entity-type IT\|OT` | Trains that model on active-status features |
| `calibrate --entity-type IT\|OT` | Fits isotonic regression, calibration split only |
| `threshold --entity-type IT\|OT` | Computes per-entity percentile cutoff, cold-start-aware |
| `evaluate --all-scenarios [--seeds N] [--adversarial-drift]` | Runs holdout scenarios; `--seeds N` re-runs across N random seeds for variance; `--adversarial-drift` runs the slow-drift evasion test |
| `compare <run_a> <run_b>` | Statistical verdict — real improvement or noise (§5) |
| `shap-audit` | Tallies features never in top-3; nothing auto-removed |
| `judge-summary` | One-page report pulling final numbers + explicit deferred-items list |
| `status` | Shows what's built, what's missing, what to run next |

Point is unchanged from your teammate's framing: adding a feature is a one-line `status` flip in `feature_registry.yaml` + `train` + `evaluate` — not a new agent conversation.

---

## 4. THE PROMPT — paste into Antigravity, pointed at the AEGIS repo

```
Working inside the existing "Operation AEGIS" codebase. Do not redesign the
architecture — Isolation Forest is the sole detector, SHAP TreeExplainer the
sole explainability layer. Attack graph, LLM enrichment, human approval,
audit ledger: downstream, read-only if needed, never modified.

GOAL: build a self-contained, config-driven ML Lab at aegis_ml_lab/, per the
directory structure and CLI below, so ML iteration (features, baselines,
calibration, thresholds) happens via config edit + CLI run, not a new agent
session per change.

BEFORE WRITING ANYTHING: read the existing CanonicalEvent schema,
EntityBaseline, SyntheticAttackService, the current ~7-feature extraction
code, the current IsolationForest train/score code (currently producing flat
~0.47-0.49 scores for both normal and attack traffic — the lab wraps/replaces
this, does not duplicate it), and the existing E2E scenario runner (use
whatever it's actually named/located in this repo).

LOCKED DECISIONS

1. Tag every CanonicalEvent entity_type: IT | OT from existing metadata.

2. Two independent models (IT-only baseline, OT-only baseline). Route
   inference by entity_type. Never pool.

3. Hyperparameters, both models, unless data justifies a documented per-type
   deviation (note deviations in README, never apply silently):
     contamination='auto', n_estimators=175, max_samples=256,
     max_features=0.8, bootstrap=False, random_state=<fixed, logged>

4. Baseline warm-up gate: no scoring without a non-null EntityBaseline.
   Targets: >=7 simulated days IT, >=14 OT. Anything scored earlier is
   tagged "unprofiled" and excluded — never silently zero-featured.

5. Feature registry at config/feature_registry.yaml (id, description,
   entity_type, extractor_fn, status). Model consumes status=="active"
   only. Reconcile existing ~7 features against these 13 candidates —
   inspect actual extractor code, add only what's genuinely missing:

   Network (IT & OT): connection rate; unique dest ports; bytes in/out
   ratio; off-baseline-hours flag; new dest IP not in baseline window.
   Auth/access (IT + OT HMI/engineering stations): failed login rate;
   privilege escalation events; login from new source/device.
   OT-specific: function-code frequency deviation; register/coil write
   rate; polling-interval deviation.
   Host/system (both): process spawn rate anomaly; new/unsigned binary
   execution.

6. Calibration: sklearn.isotonic.IsotonicRegression per entity-type model,
   fit ONLY on the CALIBRATION split (rule 9). Persist calibrator versioned
   alongside its model.

7. Thresholding: per-entity percentile on calibrated scores. Directional
   defaults — 95th IT, 99.5th OT (consistent with existing >0.70 IT/>0.85
   OT intuition) — but derive actual cutoffs from each entity's observed
   distribution, never hardcode the raw values.

8. SHAP: TreeExplainer per entity-type model. Every alert logs top-3
   contributing features. Running tally of top-3 appearance rate per
   feature, surfaced via shap-audit. Never auto-remove a feature — flag
   for human review only.

9. CALIBRATION/EVALUATION HOLDOUT SPLIT (mandatory, not optional): for every
   SyntheticAttackService scenario, generate >=2 independent instances
   (distinct seed/timing). One instance's windows -> CALIBRATION split
   (fit_isotonic.py only). A separate instance's windows -> EVALUATION split
   (run_e2e_suite.py only). These must never share an underlying attack
   instance. Log which split each window belongs to, in runs/, for audit.

10. THRESHOLD COLD START (mandatory): define cold_start_min_events (config,
    default 30) in threshold_config.yaml. Below that count for an entity,
    score against the entity-TYPE-level threshold (IT-wide/OT-wide) instead
    of that entity's own history. Switch to per-entity threshold once met.

11. ROBUSTNESS: `evaluate --seeds N` re-runs train+evaluate across N (>=5)
    fixed seeds on the SAME holdout split, logs per-seed detection
    rate/FPR, reports variance. A result that doesn't hold across seeds is
    not a result — flag it as such in the report, don't just average it away.

12. ADVERSARIAL: `evaluate --adversarial-drift` uses SyntheticAttackService
    to simulate slow, low-and-slow baseline drift (gradual absorption of
    attack-adjacent behavior as "normal"). Report whether it's caught or
    log it as a named, explicit limitation — do not silently pass this test.

13. compare_runs.py MUST NOT do a naive metric diff. For two runs (or one
    run's per-seed array from rule 11), compute a bootstrap confidence
    interval on the metric compared; only report "B better than A" if CIs
    don't overlap (or a paired test is significant at p<0.05, your choice,
    documented). If they overlap: state plainly "this looks like noise, not
    a real improvement" and do not let it register as a win in judge-summary.

14. Model registry: each versioned artifact = model + active feature list +
    calibrator + threshold config, saved together, traceable to one run_id.
    No separate deployment pipeline — versioning discipline only.

15. Deferred, explicitly, in judge-summary output — do not implement: 
    Conformal Risk Control, ADWIN drift detection, SHAP-to-natural-language
    translation. One-line reason each, framed as a deliberate choice.

DELIVERABLE: directory structure and CLI exactly as specified above (§2-3
of the accompanying spec doc). `evaluate --all-scenarios` output in
runs/<timestamp>/report.md must contain: raw decision_function distribution
(normal vs. each attack scenario, per entity_type), calibrated distribution
(same breakdown), detection rate + FPR at computed threshold, a diff against
the immediately previous run, and explicit confirmation that evaluation
windows do not overlap calibration windows.

ACCEPTANCE CRITERIA
- train -> calibrate -> threshold -> evaluate --all-scenarios end-to-end on
  real Digital Twin data must show visible score separation, normal vs.
  attack — concrete proof the flat-score bug is fixed.
- Calibration/evaluation use non-overlapping attack instances; report states
  this was verified, not assumed.
- Per-entity thresholding respects cold-start minimum; no entity judged
  against insufficient history.
- Every existing downstream consumer of a detection score or SHAP output
  (attack graph, LLM enrichment) keeps the same interface/shape it had
  before — check current call sites before changing anything they depend on.
- Do not modify: LLM enrichment call, attack graph construction, response/
  orchestration layer, audit ledger schema.
- If this spec conflicts with what already exists in the repo (different
  scenario names, different schema field names), follow what exists and
  note the deviation in README rather than silently improvising.
- Fail loud: missing baseline/calibration artifact -> clear CLI error, exit;
  never a silently zeroed or fabricated result.
- compare_runs.py implements the bootstrap/CI rule (rule 13), not a raw diff.

BUILD ORDER — report status after each phase, don't do this silently in one
pass:
  1. Directory scaffold + feature registry + entity_type tagging
  2. Baseline warm-up gate + two-model training
  3. Calibration + thresholding, including holdout split (rule 9) and
     cold-start fallback (rule 10)
  4. SHAP audit loop
  5. Evaluation harness + report generator (holdout-only, overlap-verified)
  6. Robustness (seed sweep) + adversarial drift test
  7. compare_runs.py with the bootstrap/CI significance rule
  8. judge-summary command
  9. README for a non-ML-specialist (see §7 of accompanying spec — full
     manual comes in a follow-up pass, keep this to command reference +
     one-paragraph purpose per command for now)
```

---

## 5. Session-splitting, if Antigravity's limit won't cover it in one pass

Split at: **Session 1** = build-order steps 1–2 only, stop, verify raw scores actually separate. **Session 2** = paste the same prompt, replace BUILD ORDER with *"Steps 1–2 built and verified — continue from step 3 through 9."* Don't start Session 2 until Session 1's raw-score checkpoint shows a real gap between normal and attack — if it doesn't, that's still a feature/baseline problem, not something calibration or thresholding can fix.

---

## 6. Day-to-day loop once the lab exists

1. Change one thing — a feature's `status`, a baseline window, a threshold percentile.
2. `train` (+ `calibrate`, `threshold` if relevant) for the affected entity type.
3. `evaluate --all-scenarios --seeds 5`.
4. `compare <new_run> <previous_run>` — keep the change only if it's a real improvement per the bootstrap check, not just a higher number.
5. Every few iterations: `shap-audit` — act on anything consistently absent from top-3.
6. Before a demo/judge pass: `judge-summary`.

---

## 7. On the manual

Deferring the full manual as you said — the README the lab builds in step 9 above will cover command reference, and Section 6 here is the seed of it. Once the lab actually exists and you've run it once for real, tell me and I'll write the fuller walkthrough version grounded in what it actually produced, rather than guessing at output formats now.
