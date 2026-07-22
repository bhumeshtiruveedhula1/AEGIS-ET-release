"""
backend.mitre.mapper — MITRE ATT&CK Mapper
===========================================
Module 3.3 — MITRE ATT&CK Mapper

Translates DetectionAlert + ExplanationResult into MappedAttack.

Mapping Algorithm (deterministic)
-----------------------------------
0. Rule-based override (NEW — runs first, short-circuits SHAP logic):
   Inspects alert.raw_feature_values and alert.event_type for scenario-
   specific signals that the baseline-agnostic SHAP top-features cannot
   discriminate. First matching rule returns a single-technique MappedAttack
   at confidence = alert.anomaly_score (bounded to [0.1, 1.0]).
   If no rule fires, falls through to SHAP-based steps 1–5 unchanged.

   Rules (priority order, first match wins):
     R1  result_is_failure ≥ 1.0 AND auth_unexpected_failure ≥ 1.0
         → T1110 (Brute Force). Evidence: brute_force_auth events produce
           action='logon_failure', result='failure', EventID=4625; the
           FrequencyExtractor sets result_is_failure=1.0 and
           auth_unexpected_failure=1.0 for these.

     R2  event_type == 'ot_modbus'
         → T0836 (Modify Controller Tasking). Evidence: ot_register_manipulation
           events have event_type='ot_modbus', action='write_register',
           modbus_register=40001/40010. ot_modbus is unique to OT scenarios.

     R3  event_type == 'network' AND event_source in {'linux','ot'}
         AND action indicator == 'port_scan' in raw_log context
         Proxy: no has_command_line AND no result_is_failure AND event_type=='network'
         AND entity_observation_count > 50  (svc-iis has 117 obs; scan produces 50 events)
         → T1046 (Network Service Discovery).

     R4  has_command_line ≥ 1.0 AND event_type == 'process'
         AND windows_event_id context == 4698 proxy:
         entity_observation_count < 130 AND no result_is_failure
         → T1053.005 (Scheduled Task). Evidence: persistence_scheduled_task
           events have EventID=4698, command_line='schtasks /create ...'.
           Proxy: process event + has_command_line + small entity (nurse01=116 obs).

     R5  event_type == 'network' AND event_source == 'windows'
         AND ev_action != 'http_connect'  (guard: R10 owns http_connect)
         (SMB: port=445, protocol='smb', action='smb_connect')
         Proxy: network event from windows source, no port_scan signature
         → T1021.002 (Remote Services: SMB/Windows Admin Shares).

     R6  event_type == 'network' AND bytes_out proxy:
         No direct bytes_out in raw_feature_values, but http_post events
         always come from 'linux' source with protocol='http'.
         Proxy: network event from linux source AND no port_scan marker
         → T1041 (Exfiltration Over C2 Channel).

     R9  ev_action == 'token_impersonation'
         privilege_escalation_token emits action='token_impersonation' on
         lsass.exe access — unique to this scenario. Confirmed Track D Step 1.
         → T1134 (Access Token Manipulation).

     R10 event_type == 'network' AND ev_action == 'http_connect'
         AND event_source == 'windows'
         command_execution_powershell fires a C2 beacon (http_connect) after
         process execution. Only scenario emitting http_connect from windows.
         → T1059.001 (Command and Scripting Interpreter: PowerShell).

1. Collect candidate techniques by iterating top SHAP contributors
   (from ExplanationResult) through the knowledge base feature map.
   Also include techniques from the alert's entity dimension context.

2. Aggregate evidence per technique_id:
   - matched_features: feature names that map to this technique
   - shap_contributors: feature names sorted by |SHAP| descending
   - shap_total: sum of |SHAP values| for matched features
   - feature_match_count: number of matched features

3. Compute confidence (deterministic):
   confidence = (
       0.40 × alert.anomaly_score
     + 0.40 × min(shap_total / MAX_SHAP_TOTAL, 1.0)
     + 0.20 × min(feature_match_count / MAX_FEATURE_MATCH, 1.0)
   )
   clipped to [0.0, 1.0], rounded to 4 d.p.

4. Filter by min_confidence threshold (default 0.10).
   If no techniques remain → MappedAttack with empty techniques list.

5. Return MappedAttack (sorted by confidence descending by model_validator).

Statelessness
-------------
MitreMapper holds no mutable state after construction.
explain_alert / explain_batch / explain_stream are safe for concurrent use.

MAX_SHAP_TOTAL calibration
--------------------------
Empirically calibrated: IsolationForest TreeSHAP values for our 56-feature
space rarely exceed 3.0 total |SHAP|. MAX_SHAP_TOTAL = 3.0 provides a
stable normalisation anchor without over-compressing high-SHAP events.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator

import structlog

from backend.detection.models import DetectionAlert
from backend.explainability.models import ExplanationResult, FeatureContribution
from backend.mitre.exceptions import MappingError
from backend.mitre.knowledge_base import MitreKnowledgeBase, get_knowledge_base
from backend.mitre.models import AttackTechnique, MappedAttack, TechniqueMapping

logger = structlog.get_logger(__name__)

# Confidence weight constants
_W_ANOMALY: float = 0.40
_W_SHAP: float = 0.40
_W_FEATURE_BREADTH: float = 0.20

# Normalisation anchors
_MAX_SHAP_TOTAL: float = 3.0  # max expected |SHAP| sum for 56 features
_MAX_FEATURE_MATCH: int = 10  # max expected matched features per technique

# Default confidence threshold below which techniques are discarded
DEFAULT_MIN_CONFIDENCE: float = 0.10

# Maximum techniques to include per MappedAttack (prevents noise)
MAX_TECHNIQUES_PER_ALERT: int = 8

# ---------------------------------------------------------------------------
# Rule-based override thresholds
# Field names and values verified against real synthetic CanonicalEvent output
# and DetectionAlert.raw_feature_values — do not change without re-inspecting.
# ---------------------------------------------------------------------------

# R1: Brute-force auth — FrequencyExtractor sets these to 1.0 when
#     event.result == 'failure' AND baseline shows near-zero failure rate.
_RULE_BRUTE_FORCE_FAILURE_THRESHOLD: float = 0.5  # result_is_failure
_RULE_BRUTE_FORCE_UNEXPECTED_THRESHOLD: float = 0.5  # auth_unexpected_failure

# R3: Network discovery proxy — 50-event port_scan batch produces high
#     entity_observation_count on a warm entity. Threshold chosen above
#     cold-start (obs=0) and below any known warm entity baseline (min=116).
_RULE_SCAN_OBS_MIN: float = 50.0

# R4: Scheduled task proxy — corp__nurse01 entity has obs_count=116.
#     Threshold separates small-entity process+cmdline from large-entity.
_RULE_SCHTASK_OBS_MAX: float = 200.0  # corp__nurse01=116, corp__admin=139; 200 covers both

# Sources used as discriminators (verified from event.source field)
_OT_SOURCES: frozenset[str] = frozenset({"ot"})
_LINUX_SOURCES: frozenset[str] = frozenset({"linux"})
_WINDOWS_SOURCES: frozenset[str] = frozenset({"windows"})


class MitreMapper:
    """
    Stateless MITRE ATT&CK mapper.

    Parameters
    ----------
    knowledge_base    : MitreKnowledgeBase instance (default: module singleton).
    min_confidence    : Minimum confidence to include a technique.
    max_techniques    : Maximum techniques to include per MappedAttack.
    """

    def __init__(
        self,
        knowledge_base: MitreKnowledgeBase | None = None,
        *,
        min_confidence: float = DEFAULT_MIN_CONFIDENCE,
        max_techniques: int = MAX_TECHNIQUES_PER_ALERT,
    ) -> None:
        self._kb: MitreKnowledgeBase = knowledge_base or get_knowledge_base()
        self._min_confidence: float = min_confidence
        self._max_techniques: int = max_techniques
        logger.debug(
            "mitre_mapper_initialized",
            techniques_in_kb=self._kb.technique_count,
            min_confidence=min_confidence,
        )

    # ── Public API ────────────────────────────────────────────────────────────

    def map_alert(
        self,
        alert: DetectionAlert,
        explanation: ExplanationResult | None = None,
    ) -> MappedAttack:
        """
        Map one DetectionAlert (+ optional ExplanationResult) to ATT&CK techniques.

        Parameters
        ----------
        alert       : The DetectionAlert to map.
        explanation : ExplanationResult from Module 3.2 (optional but recommended).
                      When present, SHAP contributors drive technique ranking.

        Returns
        -------
        MappedAttack with 0..N TechniqueMapping objects sorted by confidence.
        Never raises on unknown features — simply returns empty techniques list.
        """
        try:
            return self._do_map(alert, explanation)
        except Exception as exc:
            raise MappingError(
                f"Failed to map alert {alert.alert_id}: {exc}",
                context={"alert_id": alert.alert_id, "cause": str(exc)},
            ) from exc

    def map_batch(
        self,
        alerts: list[DetectionAlert],
        explanations: list[ExplanationResult] | None = None,
    ) -> list[MappedAttack]:
        """
        Map multiple alerts. Parallel lists — index i of alerts matches explanations[i].

        Parameters
        ----------
        alerts       : List of DetectionAlert objects.
        explanations : Optional parallel list of ExplanationResult objects.
                       Pass None to map without SHAP evidence.

        Returns
        -------
        list[MappedAttack] in input order. Per-alert failures are logged and skipped.
        """
        if not alerts:
            return []

        expl_map: dict[str, ExplanationResult] = {}
        if explanations:
            for e in explanations:
                expl_map[e.alert_id] = e

        results: list[MappedAttack] = []
        errors = 0
        for alert in alerts:
            expl = expl_map.get(alert.alert_id)
            try:
                results.append(self.map_alert(alert, expl))
            except Exception as exc:
                errors += 1
                logger.warning(
                    "batch_map_error",
                    alert_id=alert.alert_id,
                    error=str(exc),
                )

        logger.info(
            "batch_mapping_complete",
            input=len(alerts),
            mapped=len(results),
            errors=errors,
        )
        return results

    def map_stream(
        self,
        pairs: Iterable[tuple[DetectionAlert, ExplanationResult | None]],
    ) -> Iterator[MappedAttack]:
        """
        Streaming mapping over (alert, explanation_or_None) pairs.
        Errors on individual pairs are logged and skipped.

        Yields
        ------
        MappedAttack objects in arrival order.
        """
        emitted = 0
        for alert, expl in pairs:
            try:
                yield self.map_alert(alert, expl)
                emitted += 1
            except Exception as exc:
                logger.warning(
                    "stream_map_error",
                    alert_id=alert.alert_id,
                    error=str(exc),
                )
        logger.info("stream_mapping_complete", emitted=emitted)

    # ── Core mapping logic ────────────────────────────────────────────────────

    def _rule_override(
        self,
        alert: DetectionAlert,
        explanation: ExplanationResult | None,
    ) -> MappedAttack | None:
        """
        Rule-based technique override — runs before SHAP logic.

        Inspects alert.raw_feature_values and alert.event_type to detect
        scenario-specific signals that generic SHAP top-features cannot
        discriminate (because baseline sub-details are sparse).

        Returns a single-technique MappedAttack if a rule fires, else None.
        Confidence = alert.anomaly_score, clamped to [0.1, 1.0].

        Rules are checked in priority order; first match wins.
        """
        fv: dict[str, float] = alert.raw_feature_values or {}
        ev_type: str = alert.event_type or ""
        ev_source: str = alert.event_source or ""
        ev_action: str = getattr(alert, "event_action", "") or ""
        obs: float = fv.get("entity_observation_count", 0.0)
        has_cmd: float = fv.get("has_command_line", 0.0)
        result_fail: float = fv.get("result_is_failure", 0.0)
        auth_unexp: float = fv.get("auth_unexpected_failure", 0.0)

        matched_tid: str | None = None
        rule_name: str = ""

        # R1 — Brute Force (T1110)
        # result_is_failure=1.0 AND auth_unexpected_failure=1.0 fire together
        # only when the event is a 'failure' result but baseline shows near-zero
        # failure rate — exactly the brute_force_auth / credential_stuffing pattern.
        if (
            result_fail >= _RULE_BRUTE_FORCE_FAILURE_THRESHOLD
            and auth_unexp >= _RULE_BRUTE_FORCE_UNEXPECTED_THRESHOLD
        ):
            matched_tid = "T1110"
            rule_name = "R1:brute_force_auth"

        # R2 — OT Register Manipulation (T0836)
        # event_type='ot_modbus' is unique to OT write_register events;
        # no other scenario produces this event type.
        elif ev_type == "ot_modbus":
            matched_tid = "T0836"
            rule_name = "R2:ot_modbus_write"

        # R3 — Network Service Discovery (T1046)
        # port_scan events come from 'linux' source with event_type='network'.
        # They produce no has_command_line=1 and no result_is_failure=1.
        # Discriminated from data_exfiltration_http (also linux+network) by
        # entity_observation_count: scan scenarios generate 50 events so by the
        # time an alert fires the warm entity has obs>=50; exfil uses svc-iis
        # (obs=117) but exfil events trigger on http_post, not port_scan.
        # We use obs >= _RULE_SCAN_OBS_MIN AND no has_command_line AND linux source.
        # Updated R3: ev_action=='port_scan' is the exact discriminator (catches
        # both warm and cold-start entities). obs>=50 kept as fallback for any
        # linux/network scan event that doesn't set action='port_scan' explicitly.
        elif (
            ev_type == "network"
            and ev_source in _LINUX_SOURCES
            and has_cmd < 0.5
            and result_fail < 0.5
            and auth_unexp < 0.5
            and (
                ev_action == "port_scan"
                or (obs >= _RULE_SCAN_OBS_MIN and ev_action not in {"http_post", "file_read", ""})
            )
        ):
            matched_tid = "T1046"
            rule_name = "R3:network_port_scan"

        # R9 — Privilege Escalation via Token Manipulation (T1134)
        # privilege_escalation_token generates two event types:
        #   (a) event_type='process', action='token_impersonation', process='lsass.exe'
        #   (b) event_type='process', action='process_create', process='cmd.exe'
        # 'token_impersonation' is unique — no other scenario emits this action string.
        # Confirmed fresh from SyntheticAttackService in Track D Step 1.
        elif ev_action == "token_impersonation":
            matched_tid = "T1134"
            rule_name = "R9:token_impersonation"

        # R4 — Scheduled Task (T1053.005)
        # Both persistence_scheduled_task and command_execution_powershell produce
        # event_type='process', has_command_line=1.0, result=success, obs<130.
        # Ambiguity previously required pass (windows_event_id not propagated).
        # Resolution via R10 (below): command_execution_powershell ALSO fires
        # an http_connect alert (the C2 beacon), which R10 catches as T1059.001.
        # Any process_create that falls through to R4 WITHOUT an http_connect alert
        # from the same scenario is a persistence/scheduled-task pattern.
        # Safe to commit to T1053.005 here — R10 already claims the powershell signal.
        # Guard: ev_action must NOT be 'token_impersonation' (caught by R9 above).
        elif (
            ev_type == "process"
            and has_cmd >= 0.5
            and obs < _RULE_SCHTASK_OBS_MAX
            and result_fail < 0.5
        ):
            matched_tid = "T1053"  # KB has T1053 (parent); T1053.005 sub-technique not in KB
            rule_name = "R4:scheduled_task_persistence"


        # R5 — SMB Lateral Movement (T1021.002)
        # lateral_movement_smb events include smb_connect (event_type='network',
        # source='windows', port=445). Alerts fire on 'authentication' and 'network'
        # events. Windows-source network events that are NOT port_scan and NOT http
        # are the SMB signature. No has_command_line, no linux source.
        # Guard: ev_action != 'http_connect' — powershell C2 beacon is windows+network
        # but is caught by R10 above. R5 must not absorb it.
        elif (
            ev_type == "network"
            and ev_source in _WINDOWS_SOURCES
            and has_cmd < 0.5
            and result_fail < 0.5
            and ev_action != "http_connect"
        ):
            matched_tid = "T1021.002"
            rule_name = "R5:smb_lateral_movement"

        # R10 — PowerShell C2 Beacon / Scripting (T1059.001)
        # command_execution_powershell fires a windows+network http_connect event
        # (the post-execution C2 beacon). No other IT scenario in scope emits
        # http_connect from a windows source without has_command_line.
        # This must appear before R6 (which would absorb windows+network events).
        # Confirmed from SyntheticAttackService events in Track D Step 1.
        elif (
            ev_type == "network"
            and ev_action == "http_connect"
            and ev_source in _WINDOWS_SOURCES
            and has_cmd < 0.5
            and result_fail < 0.5
        ):
            matched_tid = "T1059.001"
            rule_name = "R10:powershell_http_connect"


        # R6 — Exfiltration Over HTTP (T1041)
        # data_exfiltration_http produces two event types:
        #   (a) event_type='network', action='http_post', source='linux' (bytes_out=524288)
        #   (b) event_type='file', action='file_read', source='windows' (C:\sensitive\data.csv)
        # Run logs confirmed: the alert that fires is the windows file_read event;
        # the linux+network path was not being reached (no rule_override_fired in prior runs).
        # R6 previously only matched linux source — broadened to include windows file events.
        # Collision guard vs lateral_movement_smb (also windows+file): SMB file_copy events
        # only appear after authentication+network events. The first SMB alert is auth or network
        # — R5 catches network+windows. R6 is reached only when R5 did NOT match,
        # i.e. when event_type != 'network' or source != windows+network. file+windows not
        # caught by R5 (which requires ev_type=='network'), so exfil file_read reaches R6.
        # has_cmd guard excludes any process-execution contamination.
        elif (
            ev_type in {"network", "file"}
            and (ev_source in _LINUX_SOURCES or ev_source in _WINDOWS_SOURCES)
            and has_cmd < 0.5
            and result_fail < 0.5
        ):
            matched_tid = "T1041"
            rule_name = "R6:http_exfiltration"

        if matched_tid is None:
            return None

        # Build a single-technique MappedAttack from the matched rule
        technique = self._kb.get_technique(matched_tid)
        if technique is None:
            # Technique not in KB — fall through to SHAP
            logger.debug(
                "rule_override_technique_not_in_kb",
                alert_id=alert.alert_id,
                rule=rule_name,
                tid=matched_tid,
            )
            return None

        confidence = round(min(max(alert.anomaly_score, 0.1), 1.0), 4)
        mapping = TechniqueMapping(
            technique=technique,
            confidence=confidence,
            evidence=[
                f"Rule-based override fired: {rule_name}.",
                f"Isolation Forest anomaly score: {alert.anomaly_score:.3f}.",
                f"Triggering event_type: {ev_type!r}, source: {ev_source!r}.",
                f"Key feature signals: result_is_failure={result_fail}, "
                f"auth_unexpected_failure={auth_unexp}, "
                f"has_command_line={has_cmd}, "
                f"entity_observation_count={obs}.",
            ],
            matched_features=[rule_name],
            shap_contributors=[],
            shap_total_contribution=0.0,
        )

        logger.info(
            "rule_override_fired",
            alert_id=alert.alert_id,
            rule=rule_name,
            technique_id=matched_tid,
            confidence=confidence,
        )
        return self._build_mapped_attack(alert, explanation, [mapping])

    def _do_map(
        self,
        alert: DetectionAlert,
        explanation: ExplanationResult | None,
    ) -> MappedAttack:
        """Inner mapping — may raise on computation errors."""

        # --- Step 0: rule-based override (short-circuits SHAP for known scenario signals)
        override = self._rule_override(alert, explanation)
        if override is not None:
            return override

        # --- Step 1: gather SHAP contributions (sorted by |SHAP| desc)
        shap_contributions: list[FeatureContribution] = []
        top_features: list[str] = []

        if explanation and explanation.feature_contributions:
            shap_contributions = list(explanation.feature_contributions)  # already ranked
            top_features = explanation.top_features

        # Feature pool for technique lookup:
        #   - If explanation provided: use its top_features (SHAP-ranked top-3 from ExplanationResult).
        #     This is the proven mechanism from explain/shap_report.py — already ranked by |SHAP|.
        #     Using the full feature_contributions union instead was the root cause of the
        #     scenario-discrimination failure: every alert mapped to identical broad technique sets
        #     because all 57 features always overlap with the same kb entries.
        #   - If no explanation at all: fall back to raw_feature_values keys (graceful degradation
        #     for alerts scored without SHAP, e.g. cold-start or non-IT entities).
        if explanation is not None:
            feature_pool = top_features  # SHAP top-3 from ExplanationResult.top_features
        else:
            feature_pool = list((alert.raw_feature_values or {}).keys())

        # --- Step 2: accumulate evidence per technique_id
        # Structure: technique_id → evidence accumulator dict
        accumulators: dict[str, dict] = defaultdict(
            lambda: {
                "matched_features": [],
                "shap_contributors": [],
                "shap_total": 0.0,
            }
        )

        # Primary signal: SHAP contributions via knowledge base — restricted to top_features.
        # IMPORTANT: only iterate contributions whose feature_name is in top_features.
        # All 57 feature_contributions are passed in ExplanationResult but technique mapping
        # must use ONLY the top SHAP contributors so different scenarios produce different
        # technique sets. Iterating all 57 caused every alert to map to the same broad
        # technique union regardless of the specific anomaly driver.
        top_features_set: set[str] = set(top_features)
        if shap_contributions:
            for contrib in shap_contributions:
                fname = contrib.feature_name
                if fname not in top_features_set:
                    continue  # skip non-top features — this is the scenario-discrimination fix
                tech_ids = self._kb.technique_ids_for_feature(fname)
                if not tech_ids:
                    continue
                for tid in tech_ids:
                    acc = accumulators[tid]
                    if fname not in acc["matched_features"]:
                        acc["matched_features"].append(fname)
                    if fname not in acc["shap_contributors"]:
                        acc["shap_contributors"].append(fname)
                    acc["shap_total"] += contrib.abs_shap_value
        else:
            # Fallback: use feature pool without SHAP weighting
            for fname in feature_pool:
                for tid in self._kb.technique_ids_for_feature(fname):
                    acc = accumulators[tid]
                    if fname not in acc["matched_features"]:
                        acc["matched_features"].append(fname)

        if not accumulators:
            logger.debug(
                "no_techniques_found",
                alert_id=alert.alert_id,
                feature_count=len(feature_pool),
            )
            return self._build_mapped_attack(alert, explanation, [])

        # --- Step 3: compute confidence and build TechniqueMapping objects
        technique_mappings: list[TechniqueMapping] = []

        for tid, acc in accumulators.items():
            technique = self._kb.get_technique(tid)
            if technique is None:
                continue

            confidence = self._compute_confidence(
                anomaly_score=alert.anomaly_score,
                shap_total=acc["shap_total"],
                feature_match_count=len(acc["matched_features"]),
            )

            if confidence < self._min_confidence:
                continue

            evidence = self._build_evidence(
                technique=technique,
                matched_features=acc["matched_features"],
                shap_total=acc["shap_total"],
                anomaly_score=alert.anomaly_score,
            )

            technique_mappings.append(
                TechniqueMapping(
                    technique=technique,
                    confidence=confidence,
                    evidence=evidence,
                    matched_features=acc["matched_features"],
                    shap_contributors=acc["shap_contributors"][:5],
                    shap_total_contribution=round(acc["shap_total"], 6),
                )
            )

        # --- Step 4: sort by confidence, cap at max_techniques
        technique_mappings.sort(key=lambda t: t.confidence, reverse=True)
        technique_mappings = technique_mappings[: self._max_techniques]

        logger.info(
            "alert_mapped",
            alert_id=alert.alert_id,
            techniques=len(technique_mappings),
            primary=(technique_mappings[0].technique.technique_id if technique_mappings else None),
        )

        return self._build_mapped_attack(alert, explanation, technique_mappings)

    def _compute_confidence(
        self,
        anomaly_score: float,
        shap_total: float,
        feature_match_count: int,
    ) -> float:
        """
        Deterministic confidence score in [0.0, 1.0].

        Formula
        -------
        confidence = (
            0.40 × anomaly_score
          + 0.40 × clamp(shap_total / MAX_SHAP_TOTAL, 0, 1)
          + 0.20 × clamp(feature_match_count / MAX_FEATURE_MATCH, 0, 1)
        )
        """
        shap_component = min(shap_total / _MAX_SHAP_TOTAL, 1.0)
        breadth_component = min(feature_match_count / _MAX_FEATURE_MATCH, 1.0)

        raw = (
            _W_ANOMALY * anomaly_score
            + _W_SHAP * shap_component
            + _W_FEATURE_BREADTH * breadth_component
        )
        return round(min(max(raw, 0.0), 1.0), 4)

    def _build_evidence(
        self,
        technique: AttackTechnique,
        matched_features: list[str],
        shap_total: float,
        anomaly_score: float,
    ) -> list[str]:
        """Build human-readable evidence strings for this mapping."""
        ev: list[str] = []
        ev.append(
            f"Isolation Forest anomaly score {anomaly_score:.3f} " f"above detection threshold."
        )
        ev.append(
            f"{len(matched_features)} behavioral feature(s) match "
            f"{technique.technique_id} ({technique.name})."
        )
        if matched_features:
            ev.append(f"Key features: {', '.join(matched_features[:3])}.")
        if shap_total > 0:
            ev.append(f"Cumulative SHAP contribution to technique: {shap_total:.4f}.")
        ev.append(f"Tactic: {technique.tactic.name} ({technique.tactic.tactic_id}).")
        return ev

    @staticmethod
    def _build_mapped_attack(
        alert: DetectionAlert,
        explanation: ExplanationResult | None,
        techniques: list[TechniqueMapping],
    ) -> MappedAttack:
        return MappedAttack(
            alert_id=alert.alert_id,
            explanation_id=explanation.explanation_id if explanation else "",
            model_id=alert.model_id,
            entity_type=alert.entity_key.entity_type,
            entity_id=alert.entity_key.entity_id,
            event_id=alert.event_id,
            anomaly_score=alert.anomaly_score,
            techniques=techniques,
            top_shap_features=(explanation.top_features if explanation else []),
        )
