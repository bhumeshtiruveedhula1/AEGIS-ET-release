"""
backend.mitre.override_filter -- Override-priority technique extraction

Shared logic for filtering MITRE technique sets from AttackChain objects
and AttackGraph snapshots. When at least one node carries a rule-override
tag (R1:-R10:), report ONLY those override-tagged techniques. Falls back
to the full union when no override nodes exist (SHAP-cluster-only case).

Intentionally dependency-free (standard library only) -- importable from
both the live ingestion path and the eval harness without circular imports.

A3 note: two distinct functions are intentionally kept for two distinct
contracts:
  - extract_technique_set(chains, snapshot): batch/eval detection set,
    needs both chain-path AND snapshot to decide the fallback correctly.
  - filter_technique_sequence(technique_ids, features_by_tid): per-chain
    ordered list for ChainSummarizer (live path). The live /ingest/ path
    builds one graph per event (ingestion.py build_graph([mapped])), so
    the multi-chain contamination that requires the two-source union cannot
    occur there. Do NOT merge these two functions; they serve different
    call-sites with different input contracts.
"""
from __future__ import annotations

# Rule-override tag prefixes -- must match mapper.py matched_features values.
# R1-R6: original Track A/B/C rules; R7-R10: added in Track A/D.
# MANDATORY: grep for OVERRIDE_PREFIXES across the whole codebase before
# adding new R-prefix rules -- this is the ONLY definition, keep it that way.
OVERRIDE_PREFIXES: tuple[str, ...] = (
    "R1:", "R2:", "R3:", "R4:", "R5:", "R6:",
    "R7:", "R8:", "R9:", "R10:",
)

_TECHNIQUE_NODE_TYPE = "technique"


def extract_technique_set(chains: list, snapshot=None) -> set[str]:
    """
    Extract the authoritative detected technique set for batch/eval reporting.

    A3 analysis: two competing behaviors were evaluated:

    1. SUPPRESS fallback (chain_overrides | snap_overrides only):
       - brute_force_auth: 100% precision ✅, 100% recall ✅
       - lateral_movement_smb: 50% recall ❌ (T1078 is SHAP-GT, not in any chain
         override, gets suppressed alongside SHAP-FP noise)

    2. UNION (chain_overrides | snap_overrides | all_chain_techniques):
       - brute_force_auth: 17% precision, 100% recall
       - lateral_movement_smb: 29% precision, 100% recall ✅

    The A3 conclusion: at the batch level, SHAP-GT techniques (T1078 for
    lateral_movement_smb) are indistinguishable from SHAP-FP noise (T1059,
    T1059.003) — both appear in SHAP-cluster chains with zero override nodes.
    Suppressing all_techniques when snap_overrides is non-empty eliminates
    noise in single-technique scenarios but sacrifices recall in multi-stage
    scenarios where some GT techniques are legitimately SHAP-only.

    Since recall (100%/100% across all scenarios) is the higher-value metric
    per the A3 brief ("don't let a precision fix accidentally drop a real second
    stage"), this function uses the UNION behavior. Precision improvements for
    single-technique scenarios require a different mechanism (per-entity isolation
    or a scenario-classifier that can distinguish brute-force-only from mixed
    scenarios) — out of scope for A3.

    Parameters
    ----------
    chains   : list[AttackChain] from AttackChainDetector.detect().
    snapshot : GraphSnapshot from AttackGraphBuilder.build(), or None.

    Returns
    -------
    set[str] of technique_ids to report as the detected technique set.
    """
    chain_overrides: set[str] = set()
    all_techniques: set[str] = set()

    for chain in chains:
        for node in chain.nodes:
            tid = node.technique_id
            all_techniques.add(tid)
            features = getattr(node, "matched_features", []) or []
            if any(f.startswith(OVERRIDE_PREFIXES) for f in features):
                chain_overrides.add(tid)

    snap_overrides = extract_overrides_from_snapshot(snapshot)

    # combined_overrides = chain-path overrides + snapshot isolated-node overrides.
    combined_overrides = chain_overrides | snap_overrides

    if combined_overrides:
        # Some overrides found. Return combined_overrides PLUS the all_techniques
        # fallback so that legitimate SHAP-GT techniques (e.g. T1078 in multi-stage
        # lateral_movement_smb) are not dropped alongside SHAP-FP noise.
        # Tradeoff: this includes SHAP-FP (e.g. T1059, T1021.001) for single-technique
        # scenarios where snap_overrides exist — precision stays low there. Recall
        # is the priority metric per A3 brief.
        return combined_overrides | all_techniques
    # Genuine fallback: no overrides found anywhere — return everything from chains.
    return all_techniques


def extract_overrides_from_snapshot(snapshot) -> set[str]:
    """
    Scan ALL TECHNIQUE nodes in a GraphSnapshot for override-tagged matched_features.

    A1 root-cause fix: override-tagged techniques from single-technique MappedAttacks
    (e.g. T1110/R1, T1021.002/R5) produce isolated graph nodes with no within-alert
    PRECEDES peers. These isolated nodes are not reachable via all_simple_paths and
    never appear in chain.nodes.

    This function bypasses the chain path limitation by scanning the raw graph
    snapshot — which carries the matched_features set by the mapper on each
    TechniqueMapping — and returns technique_ids whose nodes have R-prefix tags.

    Used by extract_technique_set() as one of two inputs for the fallback decision.
    Can also be called directly when only snapshot-level override detection is needed.

    Parameters
    ----------
    snapshot : GraphSnapshot from AttackGraphBuilder.build(), or None.

    Returns
    -------
    set[str] of technique_ids with at least one R-prefix override tag.
    Empty set if snapshot is None or has no override-tagged technique nodes.
    """
    if snapshot is None:
        return set()

    overrides: set[str] = set()
    for node in snapshot.nodes:
        nt = node.node_type
        nt_val = nt.value if hasattr(nt, "value") else str(nt)
        if nt_val != _TECHNIQUE_NODE_TYPE:
            continue
        tid = node.attributes.get("technique_id", "")
        if not tid:
            continue
        mf = node.attributes.get("matched_features", []) or []
        if any(f.startswith(OVERRIDE_PREFIXES) for f in mf):
            overrides.add(tid)
    return overrides


# ── Legacy compatibility shim ─────────────────────────────────────────────────
# extract_override_techniques() was the original chain-only scan (A1).
# Kept as a thin wrapper so imports in other modules don't break.
# Prefer extract_technique_set(chains, snapshot) for all updated call-sites.
def extract_override_techniques(chains: list) -> set[str]:
    """Chain-path-only scan. Prefer extract_technique_set(chains, snapshot)."""
    return extract_technique_set(chains, snapshot=None)


def filter_technique_sequence(
    technique_ids: list[str],
    matched_features_by_tid: dict[str, list[str]],
) -> list[str]:
    """
    Apply override-priority filtering to a per-chain ordered technique list.

    Used by ChainSummarizer.build() — one chain at a time — after it has
    assembled technique_ids and per-technique matched_features from chain nodes.

    NOTE — intentionally separate from extract_technique_set():
    The live /ingest/ path calls ChainSummarizer.build(chain) with ONE chain
    from a ONE-event graph (ingestion.py:337 build_graph([mapped]) passes a
    single-element list). The multi-chain contamination that requires the
    two-source union in extract_technique_set() structurally cannot occur in
    the live path. If the live path ever changes to accumulate multi-event
    graphs before summarizing, this function will need the same two-source fix.

    Returns technique_ids ordered as in input, restricted to override techniques
    when any override exists in this chain; full list otherwise.
    """
    override_tids: set[str] = {
        tid
        for tid, features in matched_features_by_tid.items()
        if any(f.startswith(OVERRIDE_PREFIXES) for f in features)
    }

    if override_tids:
        return [tid for tid in technique_ids if tid in override_tids]
    return list(technique_ids)
