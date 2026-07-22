/* ==========================================================================
   AEGIS Defender Console — Backend API Client & Adapter
   ==========================================================================
   Fetches real data from the 7 registered dashboard endpoints.
   Normalises each response into the shape expected by dashboard.js.
   Falls back to fixtures.js if the backend is unreachable.

   Endpoints consumed (all read-only, no POST/PUT):
     GET /api/v1/dashboard/overview
     GET /api/v1/dashboard/incidents
     GET /api/v1/dashboard/metrics
     GET /api/v1/dashboard/chains
     GET /api/v1/dashboard/context/{context_id}
     GET /api/v1/dashboard/orchestrator
     GET /api/v1/dashboard/orchestrator/{orchestration_id}

   NOT wired (infra probes, not dashboard data):
     GET /health, GET /ready, GET /version
   ========================================================================== */

import {
  mockAssets,
  mockAlerts,
  mockAuditLogs,
  graphStructure as mockGraphStructure,
} from './fixtures.js';

// ---------------------------------------------------------------------------
// Config — Vite exposes VITE_* from .env via import.meta.env
// Falls back to localhost:8000 in production builds without .env
// ---------------------------------------------------------------------------
const API_BASE = (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_URL)
  ? import.meta.env.VITE_API_URL
  : 'http://localhost:8000';

const DASHBOARD = `${API_BASE}/api/v1/dashboard`;

// Dev mode flag — set to true to force fixtures even when backend is reachable
export const USE_FIXTURES = false;

// ---------------------------------------------------------------------------
// Core fetch wrapper — returns null on any error (no throw)
// ---------------------------------------------------------------------------
async function apiFetch(path) {
  if (USE_FIXTURES) return null;
  try {
    const res = await fetch(`${DASHBOARD}${path}`, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      console.warn(`[AEGIS API] ${path} → HTTP ${res.status}`);
      return null;
    }
    return await res.json();
  } catch (err) {
    console.warn(`[AEGIS API] ${path} unreachable:`, err.message);
    return null;
  }
}

// ---------------------------------------------------------------------------
// 1. Overview  →  platform status banner (no direct DOM equivalent in
//    fixtures — injected into header status badge if element exists)
// ---------------------------------------------------------------------------
export async function fetchOverview() {
  const data = await apiFetch('/overview');
  if (!data) return null;

  // platform_status is now a proper dict from the backend
  const platformStatus = (typeof data.platform_status === 'object' && data.platform_status !== null)
    ? data.platform_status
    : {};

  return {
    generatedAt: data.generated_at,
    status: platformStatus?.status ?? 'unknown',
    components: platformStatus?.components ?? {},
    snapshotAvailable: data.snapshot_available,
    metrics: data.metrics,                  // all may be null (no snapshots yet)
    orchestrationToday: data.orchestration_today,
  };
}

// ---------------------------------------------------------------------------
// 2. Incidents  →  normalised into the mockAlerts shape dashboard.js expects
// ---------------------------------------------------------------------------
//  Backend returns:
//    { context_id, alert_id, entity_id, host, user, timestamp, severity,
//      anomaly_score, detection_confidence, status }
//
//  dashboard.js expects:
//    { id, assetId, title, tactic, severity, status, timestamp,
//      details, shapFeatures: [{name, value, direction}] }
//
//  Fields not in the backend (tactic, shapFeatures, details) are synthesised
//  from available data. assetId maps entity_id → asset list fallback.
// ---------------------------------------------------------------------------
export async function fetchIncidents() {
  const data = await apiFetch('/incidents?limit=50');
  if (!data || !data.incidents?.length) return null;     // null → caller uses fixtures

  return data.incidents.map((inc, idx) => ({
    id: inc.alert_id || inc.context_id || `INC-${idx}`,
    assetId: _mapHostToAsset(inc.entity_id || inc.host),
    title: inc.mitre_technique_id
      ? `${inc.mitre_technique_id} — ${inc.mitre_technique || 'Unknown Technique'}`
      : `Anomaly detected on ${inc.host || inc.entity_id || 'entity'}`,
    // tactic stored as plain name (no TA ID) so STAGE column and SHAP panel render cleanly
    tactic: inc.mitre_tactic || null,
    mitreDetail: {
      tactic: inc.mitre_tactic ?? null,
      tacticId: inc.mitre_tactic_id ?? null,
      technique: inc.mitre_technique ?? null,
      techniqueId: inc.mitre_technique_id ?? null,
      confidence: inc.mitre_confidence ?? null,
    },
    severity: _deriveSeverity(inc.mitre_tactic, inc.anomaly_score),
    status: _mapStatus(inc.status),
    timestamp: _fmtTime(inc.timestamp),
    details: `[${_fmtTime(inc.timestamp)}] Entity: ${inc.entity_id || '\u2014'} | Host: ${inc.host || '\u2014'} | Score: ${
      inc.anomaly_score != null ? inc.anomaly_score.toFixed(3) : 'N/A'
    } | Confidence: ${inc.mitre_confidence != null ? (inc.mitre_confidence * 100).toFixed(1) + '%' : (inc.anomaly_score != null ? (inc.anomaly_score * 100).toFixed(1) + '%' : 'N/A')}`,
    shapFeatures: [
      {
        name: 'anomaly_score',
        value: inc.anomaly_score ?? 0,
        direction: (inc.anomaly_score ?? 0) > 0.5 ? 'positive' : 'negative',
      },
      {
        name: 'mitre_confidence',
        value: inc.mitre_confidence ?? inc.anomaly_score ?? 0,
        direction: (inc.mitre_confidence ?? inc.anomaly_score ?? 0) > 0.6 ? 'positive' : 'negative',
      },
    ],
  }));
}

// ---------------------------------------------------------------------------
// 3. Metrics  →  returned as-is for display; no fixture equivalent
// ---------------------------------------------------------------------------
export async function fetchMetrics() {
  const data = await apiFetch('/metrics');
  if (!data) return null;
  return data.snapshot;   // null when no MetricSnapshot persisted yet
}

// ---------------------------------------------------------------------------
// 4. Chains  →  map into graphStructure.nodes / links shape for the canvas
// ---------------------------------------------------------------------------
export async function fetchChains() {
  const data = await apiFetch('/chains?limit=20');
  if (!data || !data.chains?.length) return null;

  // Backend chains have tactic_sequence + technique_sequence arrays.
  // Build a deduplicated node+link graph. Nodes positioned to fit the
  // canvas coordinate system (0-520 x, 0-300 y).
  const nodesMap = new Map();
  const linksSet = new Set();
  const links = [];

  // Canonical ATT&CK tactic order — used for left-to-right x positioning
  const tacticOrder = [
    'Initial Access', 'Execution', 'Persistence', 'Defense Evasion',
    'Credential Access', 'Discovery', 'Lateral Movement', 'Collection',
    'Exfiltration', 'Impact'
  ];
  // Canvas usable x range: 40–480 (divided by 520 → percentage 7.7%–92.3%)
  const X_MIN = 40, X_MAX = 480, Y_CENTER = 150;

  data.chains.forEach((entry) => {
    const chain = entry.chain ?? {};
    const tactics    = Array.isArray(chain.tactic_sequence)    ? chain.tactic_sequence    : [];
    const techniques = Array.isArray(chain.technique_sequence) ? chain.technique_sequence : [];
    const isActive   = (chain.confidence ?? 0) > 0.4;

    tactics.forEach((tactic, i) => {
      const nodeId = tactic;
      const techId = techniques[i] || tactic;
      if (!nodesMap.has(nodeId)) {
        const orderIdx = tacticOrder.indexOf(tactic);
        // Map orderIdx (0-9) → x within canvas range
        const xRatio = orderIdx >= 0
          ? orderIdx / (tacticOrder.length - 1)
          : nodesMap.size / 10;
        const x = Math.round(X_MIN + xRatio * (X_MAX - X_MIN));
        nodesMap.set(nodeId, {
          id: nodeId,
          technique: techId,
          state: isActive ? 'critical' : 'nominal',
          x,
          y: Y_CENTER,
        });
      }
      // Link to previous tactic in this chain
      if (i > 0) {
        const prevId = tactics[i - 1];
        const linkKey = `${prevId}->${nodeId}`;
        if (!linksSet.has(linkKey)) {
          linksSet.add(linkKey);
          links.push({ source: prevId, target: nodeId, state: isActive ? 'critical' : 'nominal' });
        }
      }
    });
  });

  const nodes = Array.from(nodesMap.values());
  if (!nodes.length) return null;

  // If only isolated single-tactic chains exist (no cross-chain links),
  // build synthetic links in tactic order so the graph has edges to draw.
  if (links.length === 0 && nodes.length > 1) {
    const sorted = nodes.slice().sort((a, b) => a.x - b.x);
    for (let i = 1; i < sorted.length; i++) {
      links.push({ source: sorted[i - 1].id, target: sorted[i].id, state: 'critical' });
    }
  }

  return { nodes, links };
}

// ---------------------------------------------------------------------------
// 5. Orchestrator  →  audit log rows (closest fixture equivalent: mockAuditLogs)
// ---------------------------------------------------------------------------
export async function fetchOrchestrator() {
  const data = await apiFetch('/orchestrator?limit=30');
  if (!data || !data.records?.length) return null;

  return data.records.map((rec) => ({
    timestamp: _fmtTime(rec.created_at),
    event: `ORCHESTRATOR [${rec.orchestration_id?.slice(0, 8) || '—'}]: playbook=${
      rec.playbook?.name || 'N/A'
    } | approval=${rec.approval?.status || '—'} | blast_radius=${rec.blast_radius?.impact_level || '—'}`,
    type: _orchType(rec.approval?.status),
  }));
}

// ---------------------------------------------------------------------------
// 6. Single context — used when an incident row has a known context_id
// ---------------------------------------------------------------------------
export async function fetchContext(contextId) {
  return apiFetch(`/context/${contextId}`);
}

// ---------------------------------------------------------------------------
// 7. Single orchestration record — for drill-down (future use)
// ---------------------------------------------------------------------------
export async function fetchOrchestrationRecord(orchestrationId) {
  return apiFetch(`/orchestrator/${orchestrationId}`);
}

// ---------------------------------------------------------------------------
// Main data loader — called from dashboard.js instead of the fixtures import.
// Returns the full data bag dashboard.js needs. Falls back gracefully.
// ---------------------------------------------------------------------------
export async function loadDashboardData() {
  const [overview, incidents, metrics, chains, orchLogs] = await Promise.all([
    fetchOverview(),
    fetchIncidents(),
    fetchMetrics(),
    fetchChains(),
    fetchOrchestrator(),
  ]);

  const backendAvailable = overview !== null || incidents !== null;

  return {
    backendAvailable,
    // Asset list: backend has no /assets endpoint → always use fixtures
    assets: mockAssets,

    // Alerts: use real data if available, else fixtures
    alerts: incidents ?? mockAlerts,

    // Audit logs: use backend orchestrator records when available.
    // Do NOT inject stale fixture logs when the backend is live — an empty
    // ticker is correct; fixture timestamps (15:24:02 etc.) are misleading.
    auditLogs: orchLogs
      ? orchLogs                       // real backend events only
      : (incidents ? [] : mockAuditLogs), // empty when live, fixtures only when fully offline

    // Graph: use real chain data if available, else fixtures
    graphStructure: chains ?? mockGraphStructure,

    // New fields not in fixtures (null when no data)
    overview,
    metrics,
  };
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function _fmtTime(isoStr) {
  if (!isoStr) return '--:--:--';
  try {
    const d = new Date(isoStr);
    return `${d.getHours().toString().padStart(2, '0')}:${d.getMinutes().toString().padStart(2, '0')}:${d.getSeconds().toString().padStart(2, '0')}`;
  } catch {
    return isoStr;
  }
}

// Maps backend host/entity_id strings to the mock asset panel IDs used by the
// sidebar filter. Without this, live alerts never match any asset and the
// filter empties the table whenever a specific asset is selected.
function _mapHostToAsset(raw) {
  if (!raw) return 'hospital-net';       // safe default — all live demo traffic is hospital
  const h = raw.toLowerCase();
  if (h.includes('domain') || h.includes('dc-') || h.includes('dc01') || h.includes('controller')) return 'domain-controllers';
  if (h.includes('ot') || h.includes('modbus') || h.includes('scada') || h.includes('plc')) return 'ot-modbus-scada';
  // hospital-server-01, svc-db::hospital-server-01, medical*, gateway* → hospital-net
  return 'hospital-net';
}


function _mapStatus(backendStatus) {
  if (!backendStatus) return 'pending';
  const s = String(backendStatus).toUpperCase();
  if (s === 'ACTIVE' || s === 'PENDING') return 'pending';
  if (s === 'RESOLVED' || s === 'MITIGATED') return 'mitigated';
  if (s === 'DISMISSED') return 'dismissed';
  if (s === 'ESCALATED') return 'escalated';
  return 'pending';
}

function _orchType(approvalStatus) {
  if (!approvalStatus) return 'reasoner';
  const s = String(approvalStatus).toUpperCase();
  if (s === 'APPROVED') return 'analyst';
  if (s === 'REJECTED') return 'analyst';
  return 'reasoner';
}

// Derive a display severity from MITRE tactic + anomaly score.
// Backend severity is always null — this makes the column actually escalate.
function _deriveSeverity(tactic, anomalyScore) {
  const t = (tactic || '').toLowerCase();
  if (t.includes('exfiltration') || t.includes('impact') || t.includes('collection')) return 'critical';
  if (t.includes('lateral') || t.includes('privilege') || t.includes('defense evasion') || t.includes('credential')) return 'high';
  if (t.includes('discovery') || t.includes('persistence') || t.includes('execution') || t.includes('initial')) return 'medium';
  // Fall back to score-based: ≥0.75 = high, ≥0.6 = medium, else low
  if (anomalyScore != null) {
    if (anomalyScore >= 0.75) return 'high';
    if (anomalyScore >= 0.6)  return 'medium';
  }
  return 'low';
}
