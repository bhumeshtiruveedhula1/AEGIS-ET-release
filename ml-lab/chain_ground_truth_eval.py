"""
Ground-truth eval harness for the full attack pipeline.

KNOWN LIMITATION: all scenarios currently target the same entity
(hospital-server-01 / svc-iis), causing every scenario's anomaly to be
dominated by the same temporal-novelty feature (time_since_last_seen_hours)
rather than scenario-specific behavior. This means the current aggregate
numbers do NOT represent true per-technique detection accuracy.
"""
import sys, warnings
warnings.filterwarnings('ignore')
import os
from pathlib import Path

_LAB_ROOT = Path(__file__).parent
_CYBERSHIELD_ROOT = _LAB_ROOT.parent / "cybershield"
if str(_CYBERSHIELD_ROOT) not in sys.path:
    sys.path.insert(0, str(_CYBERSHIELD_ROOT))
if str(Path.cwd()) not in sys.path:
    sys.path.insert(0, str(Path.cwd()))

import logging
logging.disable(logging.WARNING)

from backend.detection.service import DetectionService
from backend.baseline.reader_api import BaselineReader
from backend.synthetic_attack.service import SyntheticAttackService
from backend.synthetic_attack.templates import get_all_templates
from backend.features.pipeline import FeaturePipeline
from backend.mitre.mapper import MitreMapper
from backend.mitre.knowledge_base import get_knowledge_base
from backend.explainability.service import ExplainabilityService
from backend.attack_graph.graph_builder import AttackGraphBuilder
from backend.chain_detection.detector import AttackChainDetector, MIN_CHAIN_LENGTH
from evaluate.chain_eval import _normalise_for_match
from backend.mitre.override_filter import extract_technique_set

# A3 fix: extract_technique_set(chains, snapshot) is the single authoritative
# call — it decides the all_techniques fallback using BOTH chain-path and
# snapshot-scan results simultaneously, preventing SHAP-cluster noise from
# leaking in when isolated override nodes (e.g. T1110) exist.

def run_eval():
    svc = DetectionService(
        auto_load=True,
        models_dir=_CYBERSHIELD_ROOT / 'models',
        features_dir=_CYBERSHIELD_ROOT / 'data' / 'features'
    )
    expl_svc = ExplainabilityService()
    expl_svc.initialize_from_detection_service(svc)

    if not svc.is_model_loaded:
        print("No model loaded")
        sys.exit(1)

    reader = BaselineReader(baseline_dir=_LAB_ROOT / 'models' / 'baselines' / 'IT')
    fp = FeaturePipeline(baseline_reader=reader, primary_only=False)

    kb = get_knowledge_base()
    mapper = MitreMapper(kb)

    results = []

    SCENARIO_ENTITIES: dict[str, tuple[str, str]] = {
        "brute_force_auth":             ("hospital-server-01", "corp__admin"),
        "credential_stuffing":          ("hospital-server-01", "corp__admin"),
        "lateral_movement_smb":         ("hospital-server-01", "svc-db"),
        "command_execution_powershell": ("hospital-server-01", "corp__nurse01"),
        "persistence_scheduled_task":   ("hospital-server-01", "corp__nurse01"),
        "privilege_escalation_token":   ("hospital-server-01", "corp__nurse01"),
        "network_discovery_scan":       ("hospital-server-01", "svc-iis"),
        "data_exfiltration_http":       ("hospital-server-01", "svc-iis"),
        "kerberoasting":                ("dc-01", "system"),
        "dcsync":                       ("dc-01", "system"),
        "ot_register_manipulation":     ("plc-01", "scada"),
        "ot_firmware_tamper":           ("plc-01", "scada"),
        "full_kill_chain_it":           ("hospital-server-01", "corp__admin"),
    }

    templates = get_all_templates()
    for template in templates:
        template_name = template.template_id
        if not template.mitre_techniques:
            continue

        ground_truth = list(template.mitre_techniques)
        is_multi = len(ground_truth) >= 2

        target_host, attacker_user = SCENARIO_ENTITIES.get(
            template_name, ("hospital-server-01", "svc-iis")
        )

        atk_svc = SyntheticAttackService(persist=False, seed=1337)
        try:
            rpt = atk_svc.generate(
                template_name,
                target_host=target_host,
                attacker_user=attacker_user,
                compress_time=True,
            )
        except Exception as e:
            try:
                rpt = atk_svc.generate(template_name, compress_time=True)
            except Exception as e2:
                print(f"Skipping {template_name} - failed to generate: {e2}")
                continue

        events = atk_svc.get_canonical_events(rpt)
        records, _ = fp.process_batch(events)

        result = svc.score_batch_from_features(feature_records=records)
        report = expl_svc.explain_detection_result(result, records)
        mapped_attacks = mapper.map_batch(result.alerts, report.explanations)

        builder = AttackGraphBuilder()
        builder.add_batch(mapped_attacks)
        _, snapshot = builder.build()

        effective_min_length = 1 if len(ground_truth) == 1 else MIN_CHAIN_LENGTH
        detector = AttackChainDetector(min_chain_length=effective_min_length)
        chains = detector.detect(snapshot)

        # A3 fix: single extract_technique_set call replaces the old two-call union.
        # Decides the all_techniques fallback only after examining both chain-path
        # and snapshot sources — prevents SHAP-cluster noise from leaking in when
        # isolated override nodes (e.g. T1110 from R1) exist but no chain carries them.
        detected_raw = extract_technique_set(chains, snapshot)
        detected_list = sorted(detected_raw)

        gt_normalised = _normalise_for_match(ground_truth)
        detected_normalised = _normalise_for_match(detected_list)

        tp = sum(
            1 for tid in ground_truth
            if tid in detected_normalised or tid.split(".")[0] in detected_normalised
        )
        fp_count = len(detected_raw - gt_normalised)
        fn = len(ground_truth) - tp

        precision = round(tp / (tp + fp_count), 4) if (tp + fp_count) > 0 else 0.0
        recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
        full_chain_detected = (tp == len(ground_truth))

        results.append({
            'scenario': template_name,
            'is_multi': is_multi,
            'ground_truth': ground_truth,
            'detected': detected_list,
            'full_chain': full_chain_detected,
            'precision': precision,
            'recall': recall,
            'tp': tp,
            'fn': fn,
            'fp': fp_count
        })

    multi_stage = [r for r in results if r['is_multi']]
    single_stage = [r for r in results if not r['is_multi']]

    print("\n" + "="*90)
    print("REAL END-TO-END ATT&CK CHAIN DETECTION - GROUND TRUTH EVALUATION")
    print("="*90)

    print("\n[MULTI-STAGE CHAIN SCENARIOS (2+ Techniques)]")
    print("-" * 90)
    print(f"{'Scenario':<30} {'GT':<25} {'Detected':<25} {'Full Chain':<10} {'Recall':<6} {'Precision':<9}")
    print("-" * 90)
    for r in multi_stage:
        gt_str = ",".join(r['ground_truth'])
        det_str = ",".join(r['detected']) or "-"
        fc_str = "YES" if r['full_chain'] else "NO"
        print(f"{r['scenario']:<30} {gt_str:<25} {det_str:<25} {fc_str:<10} {r['recall']:<6.0%} {r['precision']:<9.0%}")

    print("-" * 90)
    if multi_stage:
        agg_full = sum(1 for r in multi_stage if r['full_chain'])
        print(f"AGGREGATE MULTI-STAGE RECALL (FULL CHAIN DETECTED): {agg_full}/{len(multi_stage)} ({agg_full/len(multi_stage):.1%})")

    print("\n[SINGLE-TECHNIQUE SCENARIOS (1 Technique)]")
    print("-" * 90)
    print(f"{'Scenario':<30} {'GT':<25} {'Detected':<25} {'Detected?':<10} {'Recall':<6} {'Precision':<9}")
    print("-" * 90)
    for r in single_stage:
        gt_str = ",".join(r['ground_truth'])
        det_str = ",".join(r['detected']) or "-"
        fc_str = "YES" if r['full_chain'] else "NO"
        print(f"{r['scenario']:<30} {gt_str:<25} {det_str:<25} {fc_str:<10} {r['recall']:<6.0%} {r['precision']:<9.0%}")

    print("-" * 90)
    if single_stage:
        agg_single = sum(1 for r in single_stage if r['full_chain'])
        print(f"AGGREGATE SINGLE-TECHNIQUE RECALL: {agg_single}/{len(single_stage)} ({agg_single/len(single_stage):.1%})")

if __name__ == "__main__":
    run_eval()
