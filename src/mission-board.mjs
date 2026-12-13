import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DEFAULT_LEDGER_DIR, RunLedger, withFileLockAsync } from './ledger.mjs';
import {
  AGENT_CAPABILITY_PROFILES,
  probeMeshTopology,
} from './mesh-manager.mjs';
import { queryPeerHistory } from './peer-history.mjs';
import { resolveDaemonPaths } from './orcad-daemon.mjs';
import {
  SecurityError,
  assertOwnedHtmlDestination,
  containsSensitiveLeak,
  protectWindowsState,
  sanitizeData,
  sanitizeString,
} from './security.mjs';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(MODULE_DIR, '..');

export function resolveDefaultMissionBoardPath(options = {}) {
  const { stateDir } = resolveDaemonPaths({ pluginDir: options.pluginDir, stateDir: options.pluginStateDir });
  return path.resolve(stateDir, 'mission-board.html');
}

export const DEFAULT_MISSION_BOARD_PATH = resolveDefaultMissionBoardPath();

const ATLAS_ORDER = ['nami-pro', 'nami-max', 'codex', 'claude', 'antigravity', 'cursor'];

function escapeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function classifyAgentProfileId(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('opus') || s.includes('nami-pro') || s.includes('claude-opus')) return 'nami-pro';
  if (s.includes('astra') || s.includes('gpt-6') || s.includes('nami-max')) return 'nami-max';
  if (s.includes('codex')) return 'codex';
  if (s.includes('claude')) return 'claude';
  if (s.includes('antigravity') || s.includes('agy') || s.includes('gemini')) return 'antigravity';
  if (s.includes('cursor')) return 'cursor';
  return null;
}

function formatRoleLabel(roleKey, readOnly = false) {
  if (roleKey === 'maker' || roleKey === 'maker-coder') return '主创构建';
  if (roleKey === 'checker' || roleKey === 'checker-reviewer' || readOnly) return '独立只读质检';
  if (roleKey === 'refactor') return '多文件重构';
  if (roleKey === 'final-review') return '逻辑终审';
  return '跨端执行';
}

function buildCapabilityAtlas(topology, rawRuns) {
  const stats = new Map();
  for (const id of ATLAS_ORDER) {
    stats.set(id, { total: 0, passed: 0, elapsedSum: 0, elapsedCount: 0, devices: new Set() });
  }

  for (const node of topology.nodes || []) {
    const nodeName = node.node || 'local';
    const tiers = Array.isArray(node.namiwork?.modelTiers) ? node.namiwork.modelTiers : [];
    if (node.namiwork?.installed || node.namiwork?.ready) {
      if (tiers.some((t) => t.includes('Pro') || t.includes('Opus')) || node.source === 'local') {
        stats.get('nami-pro').devices.add(nodeName);
      }
      if (tiers.some((t) => t.includes('Max') || t.includes('Astra')) || node.source === 'local') {
        stats.get('nami-max').devices.add(nodeName);
      }
    }
    for (const ag of node.agents || []) {
      const pid = classifyAgentProfileId(ag.id);
      if (pid && stats.has(pid) && ag.installed !== false) {
        stats.get(pid).devices.add(nodeName);
      }
    }
  }

  for (const r of rawRuns || []) {
    if (r.type === 'multi-agent-collab' && Array.isArray(r.participants)) {
      for (const p of r.participants) {
        const rawKey = p.profileId || p.actualModel || p.agent;
        let pid = classifyAgentProfileId(rawKey);
        if (!pid && String(p.agent || '').toLowerCase() === 'namiwork') pid = 'nami-pro';
        if (pid && stats.has(pid)) {
          const st = stats.get(pid);
          st.total += 1;
          if (p.status === 'completed' && (!p.qa || p.qa.verdict === 'PASS')) st.passed += 1;
          if (typeof p.elapsedMs === 'number') {
            st.elapsedSum += p.elapsedMs;
            st.elapsedCount += 1;
          }
          st.devices.add(p.node || r.node || 'local');
        }
      }
    } else if (r.type === 'maker-checker') {
      const makerId = classifyAgentProfileId(r.maker?.agent || 'codex');
      if (makerId && stats.has(makerId)) {
        const st = stats.get(makerId);
        st.total += 1;
        if (r.maker?.status === 'completed') st.passed += 1;
        if (typeof r.maker?.elapsedMs === 'number') {
          st.elapsedSum += r.maker.elapsedMs;
          st.elapsedCount += 1;
        }
        st.devices.add(r.node || 'local');
      }
      const checkerId = classifyAgentProfileId(r.checker?.agent || 'antigravity');
      if (checkerId && stats.has(checkerId)) {
        const st = stats.get(checkerId);
        st.total += 1;
        if (r.checker?.status === 'completed' && r.verdict === 'PASS') st.passed += 1;
        if (typeof r.checker?.elapsedMs === 'number') {
          st.elapsedSum += r.checker.elapsedMs;
          st.elapsedCount += 1;
        }
        st.devices.add(r.node || 'local');
      }
    } else {
      const pid = classifyAgentProfileId(r.modelMeta?.actual || r.target || r.agent);
      if (pid && stats.has(pid)) {
        const st = stats.get(pid);
        st.total += 1;
        if (r.status === 'completed') st.passed += 1;
        if (typeof r.elapsedMs === 'number') {
          st.elapsedSum += r.elapsedMs;
          st.elapsedCount += 1;
        }
        st.devices.add(r.node || 'local');
      }
    }
  }

  return ATLAS_ORDER.map((id) => {
    const base = AGENT_CAPABILITY_PROFILES[id];
    const st = stats.get(id);
    const devices = [...st.devices];
    if (devices.length === 0 && (id === 'nami-pro' || id === 'nami-max')) {
      devices.push('local');
    }
    const successRatePct = st.total > 0 ? Math.round((st.passed / st.total) * 100) : 100;
    const avgElapsedMs = st.elapsedCount > 0 ? Math.round(st.elapsedSum / st.elapsedCount) : null;
    return sanitizeData({
      ...base,
      devices,
      runCount: st.total,
      passedCount: st.passed,
      successRatePct,
      avgElapsedMs,
    });
  });
}

function integrityLabel(run) {
  const evidence = run.integrity;
  if (!evidence) return "unverified";
  if (evidence.tamperDetected === true) return "changed";
  if (evidence.unchanged !== true) return "unverified";
  if (evidence.verified === true) return "unchanged";
  const validDigest = /^[a-f0-9]{64}$/.test(evidence.beforeSha256 || "");
  return run.type === "maker-checker" && evidence.directoryCheck?.verified === true &&
    validDigest && evidence.beforeSha256 === evidence.afterSha256 ? "unchanged" : "unverified";
}

function buildCollaborationBatches(rawRuns) {
  const batches = [];

  for (const r of (rawRuns || []).slice(0, 20)) {
    const nodeName = r.node || "local";
    const integrityStatus = integrityLabel(r);
    if (r.type === 'multi-agent-collab' && Array.isArray(r.participants) && r.participants.length > 0) {
      const totalElapsedMs =
        Number(r.totalElapsedMs) ||
        r.participants.reduce((acc, p) => acc + (Number(p.elapsedMs) || 0), 0) ||
        1000;
      const resolvedWithoutTamper = integrityStatus !== "changed";
      const verdict = r.verdict || (r.status === 'completed' && resolvedWithoutTamper ? 'PASS' : 'FAIL');
      let cursorPct = 0;
      const participants = r.participants.map((p) => {
        const pElapsed = Number(p.elapsedMs) || 300;
        const calcWidth = Math.max(12, Math.round((pElapsed / Math.max(totalElapsedMs, 1)) * 100));
        const startPct = typeof p.startPct === 'number' ? p.startPct : Math.min(88, cursorPct);
        const widthPct = typeof p.widthPct === 'number' ? p.widthPct : Math.min(100 - startPct, calcWidth);
        cursorPct = Math.min(88, startPct + widthPct);
        const reqModel = p.requestedModel || p.model || p.agent || 'unknown';
        const actModel = p.actualModel || p.model || reqModel;
        const fallbackUsed = Boolean(p.fallbackUsed);
        const zeroDegradation =
          typeof p.zeroDegradation === 'boolean' ? p.zeroDegradation : !fallbackUsed && reqModel === actModel;
        const pArtifacts = (p.artifacts || []).map((a) => ({
          name: a.name || (a.path ? path.basename(a.path) : 'artifact'),
          bytes: a.bytes ?? null,
          sha256Short: a.sha256Short || (a.sha256 ? String(a.sha256).slice(0, 12) : null),
          integrityStatus: "unverified",
        }));
        const pQa = p.qa || {
          verdict: p.status === 'completed' ? 'PASS' : 'FAIL',
          issues: p.status === 'completed' ? 0 : 1,
        };
        return {
          node: p.node || nodeName,
          agent: p.agent || 'codex',
          displayName: p.displayName || AGENT_CAPABILITY_PROFILES[p.agent]?.displayName || p.agent || 'Agent',
          role: p.role || formatRoleLabel(p.readOnly ? 'checker' : 'maker', Boolean(p.readOnly)),
          status: p.status || 'completed',
          requestedModel: reqModel,
          actualModel: actModel,
          fallbackUsed,
          zeroDegradation,
          elapsedMs: pElapsed,
          startPct,
          widthPct,
          summary: sanitizeString(String(p.summary || '已完成协同阶段任务。').slice(0, 260)),
          artifacts: pArtifacts,
          qa: pQa,
        };
      });
      batches.push(
        sanitizeData({
          batchId: r.bridgeRunId,
          title: r.title || `多 Agent 协同任务 · ${r.bridgeRunId}`,
          mode: r.mode || 'multi-agent-collab',
          timestamp: r.updatedAt || r.createdAt || new Date().toISOString(),
          totalElapsedMs,
          verdict,
          integrityStatus,
          status: r.status,
          participants,
        })
      );
    } else if (r.type === 'maker-checker') {
      const makerElapsed = Number(r.maker?.elapsedMs) || 1200;
      const checkerElapsed = Number(r.checker?.elapsedMs) || 900;
      const totalElapsedMs = makerElapsed + checkerElapsed;
      const artifacts = (r.artifacts || []).map((a) => ({
        name: a.path ? path.basename(a.path) : 'artifact',
        bytes: a.bytes ?? null,
        sha256Short: a.sha256 ? String(a.sha256).slice(0, 12) : null,
        integrityStatus: typeof r.integrity?.beforeSha256 === "string" && a.sha256 === r.integrity?.afterSha256
          ? (r.integrity.beforeSha256 === a.sha256 ? "unchanged" : "changed") : "unverified",
      }));
      const verdict = r.verdict || (r.status === 'completed' ? 'PASS' : 'FAIL');
      const issueCount = verdict === 'PASS' ? 0 : 1;

      batches.push(
        sanitizeData({
          batchId: r.bridgeRunId,
          title: `创审分离协同 · ${r.artifactPath ? path.basename(r.artifactPath) : r.bridgeRunId}`,
          mode: 'serial-maker-checker',
          timestamp: r.updatedAt || r.createdAt || new Date().toISOString(),
          totalElapsedMs,
          verdict,
          integrityStatus,
          status: r.status,
          participants: [
            {
              node: nodeName,
              agent: r.maker?.agent || 'codex',
              displayName: AGENT_CAPABILITY_PROFILES[r.maker?.agent]?.displayName || r.maker?.agent || 'Codex',
              role: '主创构建',
              status: r.maker?.status || 'completed',
              requestedModel: r.maker?.model || r.maker?.agent || 'codex',
              actualModel: r.maker?.model || r.maker?.agent || 'codex',
              fallbackUsed: false,
              zeroDegradation: true,
              elapsedMs: makerElapsed,
              startPct: 0,
              widthPct: Math.max(15, Math.round((makerElapsed / Math.max(totalElapsedMs, 1)) * 100)),
              summary: sanitizeString(String(r.maker?.message || '完成沙箱主创构建并落盘交付产物。').slice(0, 220)),
              artifacts,
              qa: { verdict: r.maker?.status === 'completed' ? 'PASS' : 'FAIL', issues: r.maker?.status === 'completed' ? 0 : 1 },
            },
            {
              node: nodeName,
              agent: r.checker?.agent || 'antigravity',
              displayName:
                AGENT_CAPABILITY_PROFILES[r.checker?.agent]?.displayName || r.checker?.agent || 'Antigravity',
              role: '独立只读质检',
              status: r.checker?.status || 'completed',
              requestedModel: r.checker?.model || r.checker?.agent || 'antigravity',
              actualModel: r.checker?.model || r.checker?.agent || 'antigravity',
              fallbackUsed: false,
              zeroDegradation: true,
              elapsedMs: checkerElapsed,
              startPct: Math.min(85, Math.round((makerElapsed / Math.max(totalElapsedMs, 1)) * 100)),
              widthPct: Math.max(15, Math.round((checkerElapsed / Math.max(totalElapsedMs, 1)) * 100)),
              summary: sanitizeString(String(r.checker?.message || '独立只读质检。').slice(0, 220)),
              artifacts,
              qa: { verdict, issues: issueCount },
            },
          ],
        })
      );
    } else {
      const target = r.target || r.agent || 'codex';
      const elapsedMs = Number(r.elapsedMs) || 400;
      const requested = r.modelMeta?.requested || r.model || target;
      const actual = r.modelMeta?.actual || r.model || requested;
      const fallbackUsed = Boolean(r.modelMeta?.fallback_used);
      const verdict = r.status === "completed" && integrityStatus !== "changed" ? 'PASS' : r.status === 'cancelled' || r.status === 'stopped' ? 'CANCELLED' : 'FAIL';
      const localChecks = (!r.node || r.node === 'local') && !r.terminalHandle && Array.isArray(r.integrity?.checks)
        ? r.integrity.checks : [];
      const artifacts = (r.artifacts || []).map((a) => {
        const check = localChecks.find((entry) => entry.path === a.path && entry.verified === true &&
          /^[a-f0-9]{64}$/.test(entry.beforeSha256 || '') && entry.afterSha256 === a.sha256);
        return {
          name: a.path ? path.basename(a.path) : a.name || 'artifact',
          bytes: a.bytes ?? null,
          sha256Short: a.sha256 ? String(a.sha256).slice(0, 12) : a.sha256Short || null,
          integrityStatus: check ? (check.unchanged === true && check.beforeSha256 === a.sha256 ? 'unchanged' : 'changed') : 'unverified',
          integrityScope: check ? 'artifact' : null,
        };
      });

      batches.push(
        sanitizeData({
          batchId: r.bridgeRunId,
          title:
            r.type === 'peer-dispatch'
              ? `跨端执行 [${nodeName} · ${target}] · ${r.bridgeRunId}`
              : `单 Agent 调度 [${target}] · ${r.bridgeRunId}`,
          mode: r.type === 'peer-dispatch' ? 'cross-node-dispatch' : 'single-agent-stream',
          timestamp: r.updatedAt || r.createdAt || new Date().toISOString(),
          totalElapsedMs: elapsedMs,
          verdict,
          integrityStatus,
          status: r.status,
          participants: [
            {
              node: nodeName,
              agent: target,
              displayName: AGENT_CAPABILITY_PROFILES[target]?.displayName || target,
              role: formatRoleLabel(r.readOnly ? 'checker' : r.type === 'peer-dispatch' ? 'cross-node' : 'maker', Boolean(r.readOnly)),
              status: r.status || 'completed',
              requestedModel: requested,
              actualModel: actual,
              fallbackUsed,
              zeroDegradation: !fallbackUsed && requested === actual,
              elapsedMs,
              startPct: 0,
              widthPct: 100,
              summary: sanitizeString(String(r.summary || r.message || `节点 ${nodeName} 执行 ${target} 完成。`).slice(0, 220)),
              artifacts,
              qa: { verdict, issues: verdict === 'PASS' ? 0 : 1 },
            },
          ],
        })
      );
    }
  }

  return batches;
}

export async function collectMissionBoardData(options = {}) {
  const ledger = options.ledger || new RunLedger(options.stateDir || DEFAULT_LEDGER_DIR);
  const historyLimit = Math.min(Math.max(Number(options.historyLimit) || 50, 10), 200);

  const [topology, history] = await Promise.all([
    probeMeshTopology(options),
    queryPeerHistory({
      ...options,
      ledger,
      node: 'all',
      limit: historyLimit,
    }),
  ]);

  const rawRuns = ledger.list(60);
  const capabilityAtlas = buildCapabilityAtlas(topology, rawRuns);
  const batches = buildCollaborationBatches(rawRuns);

  return sanitizeData({
    schemaVersion: '2.0.0',
    generatedAt: new Date().toISOString(),
    credentialsRedacted: true,
    topology,
    capabilityAtlas,
    batches,
    history,
  });
}

/**
 * Render a zero-external-dependency, responsive (1280x860 & 390x844), dark/light
 * single-file HTML Mission Board from sanitized board data.
 */
export function renderMissionBoardHtml(boardData) {
  const inputData = boardData && typeof boardData === 'object' && !Array.isArray(boardData) ? boardData : {};
  const safeData = sanitizeData(inputData);
  const text = (value) => typeof value === 'string' ? value : undefined;
  const historyItems = Array.isArray(safeData.history?.items) ? safeData.history.items : [];
  safeData.history = {
    items: historyItems.filter((item) => item && typeof item === 'object').map((item) => ({
      node: text(item.node),
      source: text(item.source),
      title: text(item.title),
      summary: text(item.summary),
      modelOrAgent: text(item.modelOrAgent),
      status: text(item.status),
      sessionId: text(item.sessionId),
      runId: text(item.runId),
      timestamp: text(item.timestamp),
      artifactCount: Array.isArray(item.artifacts) ? item.artifacts.length : 0,
    })),
  };
  const jsonPayload = escapeJsonForScript(safeData);

  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>纳米 Work · 多端多 Agent 协同任务指挥看板 (Mission Board)</title>
  <style>
    :root {
      --bg: #090e18;
      --bg-elevated: #111827;
      --bg-card: #141e30;
      --bg-card-2: #19253b;
      --bg-subtle: rgba(148, 163, 184, 0.08);
      --border: rgba(148, 163, 184, 0.16);
      --border-strong: rgba(148, 163, 184, 0.3);
      --text: #f1f5f9;
      --text-secondary: #94a3b8;
      --text-muted: #64748b;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.14);
      --ok: #22c55e;
      --ok-soft: rgba(34, 197, 94, 0.15);
      --warn: #f59e0b;
      --warn-soft: rgba(245, 158, 11, 0.16);
      --danger: #ef4444;
      --danger-soft: rgba(239, 68, 68, 0.16);
      --purple: #a78bfa;
      --purple-soft: rgba(167, 139, 250, 0.16);
      --cyan: #06b6d4;
      --cyan-soft: rgba(6, 182, 212, 0.15);
      --shadow: 0 12px 30px rgba(2, 6, 23, 0.42);
      --radius-lg: 16px;
      --radius-md: 12px;
      --radius-sm: 8px;
      --font-sans: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif;
      --font-mono: ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace;
    }

    html[data-theme="light"] {
      --bg: #f1f5f9;
      --bg-elevated: #ffffff;
      --bg-card: #ffffff;
      --bg-card-2: #f8fafc;
      --bg-subtle: rgba(15, 23, 42, 0.045);
      --border: rgba(15, 23, 42, 0.1);
      --border-strong: rgba(15, 23, 42, 0.2);
      --text: #0f172a;
      --text-secondary: #475569;
      --text-muted: #64748b;
      --accent: #0284c7;
      --accent-soft: rgba(2, 132, 199, 0.1);
      --ok: #15803d;
      --ok-soft: rgba(21, 128, 61, 0.12);
      --warn: #b45309;
      --warn-soft: rgba(180, 83, 9, 0.12);
      --danger: #dc2626;
      --danger-soft: rgba(220, 38, 38, 0.12);
      --purple: #6d28d9;
      --purple-soft: rgba(109, 40, 217, 0.1);
      --cyan: #0e7490;
      --cyan-soft: rgba(14, 116, 144, 0.1);
      --shadow: 0 10px 26px rgba(15, 23, 42, 0.08);
    }

    *, *::before, *::after { box-sizing: border-box; }

    html, body {
      margin: 0;
      padding: 0;
      width: 100%;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .shell {
      width: 100%;
      max-width: 1248px;
      margin: 0 auto;
      padding: 20px 18px 48px;
    }

    .topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      padding: 18px 20px;
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow);
      margin-bottom: 18px;
    }

    .brand { min-width: 0; flex: 1 1 260px; }
    .brand h1 {
      margin: 0 0 4px;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.01em;
      word-break: break-word;
    }
    .brand-sub {
      color: var(--text-secondary);
      font-size: 12.5px;
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
    }

    .topbar-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--bg-subtle);
      color: var(--text-secondary);
      max-width: 100%;
    }
    .pill.ok { background: var(--ok-soft); color: var(--ok); border-color: transparent; }
    .pill.warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }
    .pill.danger { background: var(--danger-soft); color: var(--danger); border-color: transparent; }
    .pill.accent { background: var(--accent-soft); color: var(--accent); border-color: transparent; }
    .pill.purple { background: var(--purple-soft); color: var(--purple); border-color: transparent; }

    .btn {
      appearance: none;
      border: 1px solid var(--border-strong);
      background: var(--bg-card-2);
      color: var(--text);
      padding: 7px 13px;
      border-radius: var(--radius-sm);
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .btn:hover { border-color: var(--accent); background: var(--accent-soft); }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 14px;
      margin-bottom: 20px;
    }
    .kpi-card {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 15px 16px;
      min-width: 0;
    }
    .kpi-label { font-size: 12px; color: var(--text-secondary); margin-bottom: 4px; }
    .kpi-val { font-size: 24px; font-weight: 700; letter-spacing: -0.02em; }
    .kpi-meta { font-size: 11.5px; color: var(--text-muted); margin-top: 3px; }

    .section {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 18px 20px;
      margin-bottom: 20px;
      box-shadow: var(--shadow);
      min-width: 0;
    }
    .section-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 14px;
    }
    .section-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .section-desc { font-size: 12px; color: var(--text-secondary); margin: 2px 0 0; }

    .dot {
      width: 9px;
      height: 9px;
      border-radius: 50%;
      display: inline-block;
      flex-shrink: 0;
    }
    .dot.online { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
    .dot.offline { background: var(--text-muted); }

    /* Section 1: Mesh Topology */
    .mesh-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
      gap: 14px;
    }
    .node-card {
      background: var(--bg-card-2);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      min-width: 0;
    }
    .node-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      min-width: 0;
    }
    .node-title-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }
    .node-name {
      font-weight: 700;
      font-size: 15px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .os-icon {
      width: 18px;
      height: 18px;
      color: var(--accent);
      flex-shrink: 0;
    }
    .node-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      font-size: 12px;
      color: var(--text-secondary);
    }
    .badge-row {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .mini-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 6px;
      font-size: 11.5px;
      font-weight: 600;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      color: var(--text);
      max-width: 100%;
      word-break: break-word;
    }
    .mini-badge.ready { background: var(--ok-soft); color: var(--ok); border-color: transparent; }
    .mini-badge.warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }

    /* Filter Bar */
    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 14px;
    }
    .filter-select, .search-input {
      background: var(--bg-card-2);
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-sm);
      padding: 7px 11px;
      font-size: 13px;
      font-family: var(--font-sans);
      min-width: 0;
      max-width: 100%;
    }
    .search-input { flex: 1 1 220px; }

    /* Section 2: Capability Atlas */
    .atlas-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
      gap: 14px;
    }
    .atlas-card {
      background: var(--bg-card-2);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 15px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      min-width: 0;
    }
    .atlas-head {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 8px;
    }
    .atlas-name {
      font-size: 15px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 7px;
      word-break: break-word;
    }
    .color-bar {
      width: 4px;
      height: 16px;
      border-radius: 4px;
      flex-shrink: 0;
    }
    .atlas-summary {
      font-size: 12.5px;
      color: var(--text-secondary);
      margin: 0;
    }
    .atlas-metrics {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      background: var(--bg-subtle);
      font-size: 12px;
    }

    /* Section 3: Swimlane + Side-by-Side Comparison */
    .swimlane-box {
      background: var(--bg-card-2);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 14px;
      margin-bottom: 16px;
      min-width: 0;
    }
    .flow-svg {
      width: 100%;
      height: auto;
      display: block;
      margin-bottom: 12px;
    }
    .lane-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .lane-row {
      display: grid;
      grid-template-columns: 165px minmax(0, 1fr) 74px;
      gap: 10px;
      align-items: center;
      min-width: 0;
    }
    .lane-label {
      font-size: 12.5px;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .lane-track {
      position: relative;
      height: 22px;
      background: var(--bg-subtle);
      border-radius: 999px;
      overflow: hidden;
      border: 1px solid var(--border);
    }
    .lane-bar {
      position: absolute;
      top: 2px;
      bottom: 2px;
      border-radius: 999px;
      background: linear-gradient(90deg, var(--accent), var(--purple));
      min-width: 12%;
    }
    .lane-bar.ok { background: linear-gradient(90deg, var(--ok), var(--cyan)); }
    .lane-bar.fail { background: linear-gradient(90deg, var(--danger), var(--warn)); }
    .lane-time {
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--text-secondary);
      text-align: right;
    }

    .compare-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 14px;
    }
    .result-card {
      background: var(--bg-card-2);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 15px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      min-width: 0;
    }
    .result-summary {
      margin: 0;
      font-size: 13px;
      color: var(--text-secondary);
      word-break: break-word;
    }
    .duration-bar-wrap {
      height: 6px;
      border-radius: 999px;
      background: var(--bg-subtle);
      overflow: hidden;
    }
    .duration-bar-fill {
      height: 100%;
      border-radius: 999px;
      background: var(--accent);
    }
    .artifact-item {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      padding: 8px 10px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      font-size: 12px;
    }
    .mono {
      font-family: var(--font-mono);
      font-size: 11.5px;
      overflow-wrap: anywhere;
    }

    /* Section 4: History */
    .history-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .history-item {
      background: var(--bg-card-2);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      padding: 12px 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      min-width: 0;
    }
    .history-top {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .history-title {
      font-weight: 700;
      font-size: 13.5px;
      word-break: break-word;
    }
    .history-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      font-size: 11.5px;
      color: var(--text-muted);
    }

    .empty-state {
      padding: 20px;
      text-align: center;
      color: var(--text-muted);
      border: 1px dashed var(--border);
      border-radius: var(--radius-md);
      font-size: 13px;
    }

    .footer {
      text-align: center;
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 12px;
    }

    @media (max-width: 900px) {
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }

    @media (max-width: 640px) {
      .shell { padding: 12px 12px 36px; }
      .topbar { padding: 14px; }
      .brand h1 { font-size: 17px; }
      .section { padding: 14px; }
      .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
      .kpi-val { font-size: 20px; }
      .mesh-grid, .atlas-grid, .compare-grid { grid-template-columns: minmax(0, 1fr); }
      .lane-row { grid-template-columns: minmax(0, 1fr); gap: 4px; }
      .lane-time { text-align: left; }
      .section-head { flex-direction: column; align-items: stretch; }
      .filter-bar { flex-direction: column; align-items: stretch; }
      .filter-select, .search-input { width: 100%; max-width: 100%; flex: 0 0 auto; }
    }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <h1>纳米 Work · 多端多 Agent 协同任务指挥看板</h1>
        <div class="brand-sub">
          <span id="meta-generated">加载中...</span>
          <span class="pill ok">0 密钥泄露脱敏</span>
          <span class="pill accent">零外网 CDN 依赖</span>
        </div>
      </div>
      <div class="topbar-actions">
        <button id="theme-toggle" class="btn" type="button" aria-label="切换深色或浅色主题">切换浅色主题</button>
      </div>
    </header>

    <section class="kpi-grid" aria-label="核心态势指标">
      <div class="kpi-card">
        <div class="kpi-label">互联节点（在线 / 总计）</div>
        <div class="kpi-val" id="kpi-nodes">-</div>
        <div class="kpi-meta" id="kpi-nodes-meta">本机 + Orca 环境 + 自定义节点</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">跨端就绪 Agent 总数</div>
        <div class="kpi-val" id="kpi-agents">-</div>
        <div class="kpi-meta">含 6 大主力能力画像矩阵</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">协同任务批次</div>
        <div class="kpi-val" id="kpi-batches">-</div>
        <div class="kpi-meta" id="kpi-batches-meta">创审分离 + 跨端派单台账</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">跨端纳米 Work 会话 / 历史</div>
        <div class="kpi-val" id="kpi-sessions">-</div>
        <div class="kpi-meta" id="kpi-history-meta">只读脱敏聚合视图</div>
      </div>
    </section>

    <section class="section" id="sec-mesh">
      <div class="section-head">
        <div>
          <h2 class="section-title">1. 多端互联拓扑（Mesh Topology）</h2>
          <p class="section-desc">实时展示各节点在线状态、平台类型、探测延迟、纳米 Work 就绪度与节点内 Agent 矩阵</p>
        </div>
      </div>
      <div class="mesh-grid" id="mesh-grid"></div>
    </section>

    <section class="section" id="sec-atlas">
      <div class="section-head">
        <div>
          <h2 class="section-title">2. 多 Agent 能力画像矩阵（Capability Atlas）</h2>
          <p class="section-desc">按设备与推荐角色筛选，快速决策主创构建、多文件重构、独立只读质检与逻辑终审分工</p>
        </div>
      </div>
      <div class="filter-bar">
        <select id="atlas-device-filter" class="filter-select" aria-label="按设备筛选">
          <option value="all">全部设备</option>
        </select>
        <select id="atlas-role-filter" class="filter-select" aria-label="按角色筛选">
          <option value="all">全部角色类型</option>
          <option value="主创构建">主创构建</option>
          <option value="多文件重构">多文件重构</option>
          <option value="独立只读质检">独立只读质检</option>
          <option value="逻辑终审">逻辑终审</option>
          <option value="跨端执行">跨端执行</option>
        </select>
      </div>
      <div class="atlas-grid" id="atlas-grid"></div>
    </section>

    <section class="section" id="sec-swimlane">
      <div class="section-head">
        <div>
          <h2 class="section-title">3. 多端多 Agent 协同泳道与成果对比（Swimlane &amp; Deliverables）</h2>
          <p class="section-desc">可视化展示纳米 Work 派发流向、各节点/Agent 执行耗时、零降级徽章与 SHA-256 防篡改印章</p>
        </div>
        <select id="batch-selector" class="filter-select" aria-label="切换历史协同任务批次"></select>
      </div>
      <div class="swimlane-box" id="swimlane-box"></div>
      <div class="compare-grid" id="compare-grid"></div>
    </section>

    <section class="section" id="sec-history">
      <div class="section-head">
        <div>
          <h2 class="section-title">4. 跨端纳米 Work 会话与执行台账检索</h2>
          <p class="section-desc">支持按关键词、节点与来源实时过滤，全部内容已通过统一脱敏审计器</p>
        </div>
      </div>
      <div class="filter-bar">
        <input id="history-search" class="search-input" type="search" placeholder="输入关键词搜索标题、摘要、模型、节点或 runId..." />
        <select id="history-node-filter" class="filter-select" aria-label="按节点过滤历史">
          <option value="all">全部节点</option>
        </select>
        <select id="history-source-filter" class="filter-select" aria-label="按来源过滤历史">
          <option value="all">全部来源</option>
          <option value="namiwork-session">纳米 Work 会话</option>
          <option value="nami-orca-ledger">跨 Agent 执行台账</option>
          <option value="remote-orca-session">远端 Orca 会话</option>
          <option value="remote-orca-worktree">远端 Orca 工作区</option>
        </select>
      </div>
      <div class="history-list" id="history-list"></div>
    </section>

    <footer class="footer">
      nami-orca-bridge Phase 2 Mission Board · Zero-Dependency Single-File HTML · Secret Redaction Verified
    </footer>
  </div>

  <script id="mission-board-data" type="application/json">${jsonPayload}</script>
  <script>
    (function () {
      var dataEl = document.getElementById('mission-board-data');
      var DATA = {};
      try {
        DATA = JSON.parse(dataEl ? dataEl.textContent : '{}');
      } catch (e) {
        DATA = {};
      }

      var THEME_KEY = 'nami-orca-mission-board-theme';
      var themeBtn = document.getElementById('theme-toggle');
      function applyTheme(theme) {
        var next = theme === 'light' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next);
        if (themeBtn) {
          themeBtn.textContent = next === 'dark' ? '切换浅色主题' : '切换深色主题';
        }
        try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
      }
      try {
        var saved = localStorage.getItem(THEME_KEY);
        if (saved === 'light' || saved === 'dark') applyTheme(saved);
      } catch (e) {}
      if (themeBtn) {
        themeBtn.addEventListener('click', function () {
          var curr = document.documentElement.getAttribute('data-theme') || 'dark';
          applyTheme(curr === 'dark' ? 'light' : 'dark');
        });
      }

      function esc(val) {
        return String(val === undefined || val === null ? '' : val)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }

      function safeColor(val) {
        var s = String(val || '').trim();
        return /^#[0-9a-fA-F]{3,8}$/.test(s) ? s : '#38bdf8';
      }

      function clampPct(val, fallback) {
        var n = Number(val);
        if (!Number.isFinite(n)) n = fallback;
        return Math.max(0, Math.min(100, n));
      }

      function fmtMs(ms) {
        if (typeof ms !== 'number' || isNaN(ms)) return '-';
        if (ms < 1000) return ms + ' ms';
        return (ms / 1000).toFixed(2) + ' s';
      }

      function fmtBytes(b) {
        if (typeof b !== 'number' || isNaN(b)) return '-';
        if (b < 1024) return b + ' B';
        if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
        return (b / (1024 * 1024)).toFixed(2) + ' MB';
      }

      function platformIconSvg(platform) {
        if (platform === 'win32') {
          return '<svg class="os-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3 5.5L10.8 4.4V11.5H3V5.5ZM11.8 4.2L21 3V11.5H11.8V4.2ZM3 12.5H10.8V19.6L3 18.5V12.5ZM11.8 12.5H21V21L11.8 19.8V12.5Z"/></svg>';
        }
        if (platform === 'linux') {
          return '<svg class="os-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M6 20c0-4 2.5-7 6-7s6 3 6 7"/></svg>';
        }
        return '<svg class="os-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg>';
      }

      var topology = DATA.topology || { nodes: [], summary: {} };
      var nodes = Array.isArray(topology.nodes) ? topology.nodes : [];
      var atlas = Array.isArray(DATA.capabilityAtlas) ? DATA.capabilityAtlas : [];
      var batches = Array.isArray(DATA.batches) ? DATA.batches : [];
      var historyItems = Array.isArray(DATA.history && DATA.history.items) ? DATA.history.items : [];

      var genEl = document.getElementById('meta-generated');
      if (genEl) genEl.textContent = '生成时间：' + (DATA.generatedAt || '-');

      var kpiNodes = document.getElementById('kpi-nodes');
      if (kpiNodes) kpiNodes.textContent = (topology.summary.onlineNodes || 0) + ' / ' + (topology.summary.totalNodes || nodes.length);
      var kpiAgents = document.getElementById('kpi-agents');
      if (kpiAgents) kpiAgents.textContent = String(topology.summary.totalReadyAgents || 0);
      var kpiBatches = document.getElementById('kpi-batches');
      if (kpiBatches) kpiBatches.textContent = String(batches.length);
      var kpiSessions = document.getElementById('kpi-sessions');
      if (kpiSessions) kpiSessions.textContent = String(topology.summary.totalNamiWorkSessions || historyItems.length);

      // 1. Render Mesh Topology
      var meshGrid = document.getElementById('mesh-grid');
      if (meshGrid) {
        if (nodes.length === 0) {
          meshGrid.innerHTML = '<div class="empty-state">暂未发现互联节点</div>';
        } else {
          meshGrid.innerHTML = nodes.map(function (n) {
            var online = Boolean(n.online);
            var nw = n.namiwork || {};
            var tiers = Array.isArray(nw.modelTiers) && nw.modelTiers.length > 0 ? nw.modelTiers.slice(0, 3).join(' / ') : '未探测档位';
            var agHtml = (Array.isArray(n.agents) && n.agents.length > 0)
              ? n.agents.map(function (a) {
                  var cls = a.status === 'ready' ? 'ready' : a.installed ? 'warn' : '';
                  return '<span class="mini-badge ' + cls + '">' + esc(a.displayName || a.id) + '</span>';
                }).join('')
              : '<span class="mini-badge">暂无已登记 Agent</span>';

            return '<article class="node-card">' +
              '<div class="node-head">' +
                '<div class="node-title-wrap">' +
                  '<span class="dot ' + (online ? 'online' : 'offline') + '"></span>' +
                  platformIconSvg(n.platform) +
                  '<span class="node-name">' + esc(n.node) + '</span>' +
                '</div>' +
                '<span class="pill ' + (online ? 'ok' : '') + '">' + (online ? '在线' : '离线') + '</span>' +
              '</div>' +
              '<div class="node-meta">' +
                '<span>来源: ' + esc(n.source) + '</span>' +
                '<span>平台: ' + esc(n.platform || 'unknown') + '</span>' +
                '<span>延迟: ' + fmtMs(n.latencyMs) + '</span>' +
              '</div>' +
              '<div class="node-meta">' +
                '<span class="pill ' + (nw.ready ? 'purple' : '') + '">纳米 Work: ' + (nw.installed ? (nw.ready ? '就绪' : '已安装') : '未安装') + (typeof nw.sessionCount === 'number' ? ' · ' + nw.sessionCount + ' 会话' : '') + '</span>' +
              '</div>' +
              '<div style="font-size:11.5px;color:var(--text-muted)">模型档位：' + esc(tiers) + '</div>' +
              '<div class="badge-row">' + agHtml + '</div>' +
            '</article>';
          }).join('');
        }
      }

      // Populate device filter dropdowns
      var atlasDeviceFilter = document.getElementById('atlas-device-filter');
      var atlasRoleFilter = document.getElementById('atlas-role-filter');
      var historyNodeFilter = document.getElementById('history-node-filter');
      var deviceNames = [];
      nodes.forEach(function (n) {
        if (n.node && deviceNames.indexOf(n.node) === -1) deviceNames.push(n.node);
      });
      deviceNames.forEach(function (name) {
        if (atlasDeviceFilter) {
          var o1 = document.createElement('option');
          o1.value = name;
          o1.textContent = '仅设备：' + name;
          atlasDeviceFilter.appendChild(o1);
        }
        if (historyNodeFilter) {
          var o2 = document.createElement('option');
          o2.value = name;
          o2.textContent = '节点：' + name;
          historyNodeFilter.appendChild(o2);
        }
      });

      // 2. Render Capability Atlas
      var atlasGrid = document.getElementById('atlas-grid');
      function renderAtlas() {
        if (!atlasGrid) return;
        var dev = atlasDeviceFilter ? atlasDeviceFilter.value : 'all';
        var role = atlasRoleFilter ? atlasRoleFilter.value : 'all';
        var filtered = atlas.filter(function (item) {
          var devOk = dev === 'all' || (Array.isArray(item.devices) && item.devices.indexOf(dev) !== -1);
          var roleOk = role === 'all' || (Array.isArray(item.recommendedRoles) && item.recommendedRoles.indexOf(role) !== -1);
          return devOk && roleOk;
        });
        if (filtered.length === 0) {
          atlasGrid.innerHTML = '<div class="empty-state">当前筛选条件下无匹配 Agent 画像</div>';
          return;
        }
        atlasGrid.innerHTML = filtered.map(function (c) {
          var rolesHtml = (c.recommendedRoles || []).map(function (r) {
            return '<span class="pill accent">' + esc(r) + '</span>';
          }).join('');
          var specsHtml = (c.specialties || []).map(function (s) {
            return '<span class="mini-badge">' + esc(s) + '</span>';
          }).join('');
          var devsHtml = (c.devices && c.devices.length > 0 ? c.devices : ['local']).map(function (d) {
            return '<span class="mini-badge ready">' + esc(d) + '</span>';
          }).join('');
          return '<article class="atlas-card">' +
            '<div class="atlas-head">' +
              '<div class="atlas-name"><span class="color-bar" style="background:' + safeColor(c.badgeColor) + '"></span>' + esc(c.displayName) + '</div>' +
              '<span class="pill ok">成功率 ' + esc(c.successRatePct) + '%</span>' +
            '</div>' +
            '<p class="atlas-summary">' + esc(c.summary) + '</p>' +
            '<div class="badge-row">' + rolesHtml + '</div>' +
            '<div class="badge-row">' + specsHtml + '</div>' +
            '<div class="atlas-metrics">' +
              '<div><div style="color:var(--text-muted)">历史执行 / 平均耗时</div><strong>' + esc(c.runCount || 0) + ' 次 · ' + (c.avgElapsedMs !== null ? fmtMs(c.avgElapsedMs) : '待统计') + '</strong></div>' +
              '<div><div style="color:var(--text-muted)">安全执行模式</div><strong>' + (c.supportsSandboxMaker ? '沙箱主创' : '') + (c.supportsReadOnlyReview ? ' / 只读质检' : '') + '</strong></div>' +
            '</div>' +
            '<div class="badge-row"><span style="font-size:11.5px;color:var(--text-muted)">所在设备：</span>' + devsHtml + '</div>' +
          '</article>';
        }).join('');
      }
      if (atlasDeviceFilter) atlasDeviceFilter.addEventListener('change', renderAtlas);
      if (atlasRoleFilter) atlasRoleFilter.addEventListener('change', renderAtlas);
      renderAtlas();

      // 3. Render Swimlane & Comparison Cards
      var batchSelector = document.getElementById('batch-selector');
      var swimlaneBox = document.getElementById('swimlane-box');
      var compareGrid = document.getElementById('compare-grid');

      function renderBatch(idx) {
        if (!swimlaneBox || !compareGrid) return;
        if (batches.length === 0) {
          swimlaneBox.innerHTML = '<div class="empty-state">暂无协同执行台账记录；运行创审分离流水线或跨端派单后将自动刷新</div>';
          compareGrid.innerHTML = '';
          return;
        }
        var b = batches[idx] || batches[0];
        compareGrid.dataset.runId = b.batchId || b.id || '';
        compareGrid.dataset.runStatus = b.status || '';
        compareGrid.dataset.integrityStatus = b.integrityStatus || 'unverified';
        var parts = Array.isArray(b.participants) ? b.participants : [];
        var flowNodesSvg =
          '<svg class="flow-svg" viewBox="0 0 820 92" role="img" aria-label="多端多 Agent 协同执行流向图">' +
            '<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/></marker></defs>' +
            '<rect x="8" y="21" width="160" height="48" rx="10" fill="rgba(99,102,241,0.18)" stroke="#6366f1"/>' +
            '<text x="88" y="41" text-anchor="middle" fill="currentColor" font-size="12" font-weight="700">纳米 Work 编排器</text>' +
            '<text x="88" y="57" text-anchor="middle" fill="#94a3b8" font-size="10">派发 · ' + esc(b.mode) + '</text>' +
            '<line x1="168" y1="45" x2="212" y2="45" stroke="#38bdf8" stroke-width="2" marker-end="url(#arrow)"/>' +
            '<rect x="218" y="15" width="380" height="60" rx="10" fill="rgba(56,189,248,0.12)" stroke="#38bdf8"/>' +
            '<text x="408" y="38" text-anchor="middle" fill="currentColor" font-size="11" font-weight="700">' + esc(parts.map(function (p) { return p.node + '/' + p.agent; }).join(' → ')) + '</text>' +
            '<text x="408" y="58" text-anchor="middle" fill="#94a3b8" font-size="10">参与节点/Agent: ' + parts.length + ' · 总耗时 ' + fmtMs(b.totalElapsedMs) + '</text>' +
            '<line x1="598" y1="45" x2="642" y2="45" stroke="#22c55e" stroke-width="2" marker-end="url(#arrow)"/>' +
            '<rect x="648" y="21" width="164" height="48" rx="10" fill="' + (b.verdict === 'PASS' ? 'rgba(34,197,94,0.16)' : 'rgba(239,68,68,0.16)') + '" stroke="' + (b.verdict === 'PASS' ? '#22c55e' : '#ef4444') + '"/>' +
            '<text class="batch-status" x="730" y="41" text-anchor="middle" fill="currentColor" font-size="12" font-weight="700">' + esc(b.status || 'unknown') + ' · ' + esc(b.verdict) + '</text>' +
            '<text class="batch-integrity" x="730" y="57" text-anchor="middle" fill="#94a3b8" font-size="10">' + (b.integrityStatus === 'unchanged' ? 'SHA-256 unchanged' : b.integrityStatus === 'changed' ? 'Tamper Alert' : 'Integrity unverified') + '</text>' +
          '</svg>';

        var lanesHtml = parts.map(function (p) {
          var barCls = p.status === 'completed' ? 'ok' : (p.status === 'failed' ? 'fail' : '');
          var leftPct = clampPct(p.startPct, 0);
          var widthPct = Math.min(100 - leftPct, clampPct(p.widthPct, 100));
          return '<div class="lane-row">' +
            '<div class="lane-label" title="' + esc(p.node + ' / ' + p.displayName) + '">' + esc(p.node) + ' · ' + esc(p.displayName) + '</div>' +
            '<div class="lane-track"><div class="lane-bar ' + barCls + '" style="left:' + leftPct + '%;width:' + widthPct + '%"></div></div>' +
            '<div class="lane-time">' + fmtMs(p.elapsedMs) + '</div>' +
          '</div>';
        }).join('');

        swimlaneBox.innerHTML = flowNodesSvg + '<div class="lane-list">' + lanesHtml + '</div>';

        compareGrid.innerHTML = parts.map(function (p) {
          var pct = Math.max(10, Math.min(100, Math.round(((p.elapsedMs || 1) / Math.max(b.totalElapsedMs || 1, 1)) * 100)));
          var zeroDegBadge = p.zeroDegradation
            ? '<span class="pill ok">零降级 requested == actual (' + esc(p.actualModel || p.agent) + ')</span>'
            : '<span class="pill warn">模型回退: ' + esc(p.requestedModel) + ' → ' + esc(p.actualModel) + '</span>';
          var artHtml = (Array.isArray(p.artifacts) && p.artifacts.length > 0)
            ? p.artifacts.map(function (a) {
                return '<div class="artifact-item">' +
                  '<div><strong>' + esc(a.name) + '</strong> <span style="color:var(--text-muted)">(' + fmtBytes(a.bytes) + ')</span></div>' +
                  '<div class="badge-row">' +
                    (a.sha256Short ? '<span class="mono">#' + esc(a.sha256Short) + '</span>' : '') +
                    '<span class="pill ' + (a.integrityStatus === 'unchanged' ? 'ok' : a.integrityStatus === 'changed' ? 'danger' : 'warn') + '">' + (a.integrityStatus === 'unchanged' ? 'SHA-256 unchanged' : a.integrityStatus === 'changed' ? 'HASH CHANGED' : 'Integrity unverified') + (a.integrityScope === 'artifact' ? ' · 单文件' : '') + '</span>' +
                  '</div>' +
                '</div>';
              }).join('')
            : '<div class="artifact-item"><span>只读/无新增产物文件</span></div>';

          var qa = p.qa || { verdict: 'PASS', issues: 0 };
          return '<article class="result-card">' +
            '<div class="badge-row">' +
              '<span class="pill purple">' + esc(p.node) + '</span>' +
              '<span class="pill accent">' + esc(p.displayName) + '</span>' +
              '<span class="pill">' + esc(p.role) + '</span>' +
              '<span class="pill ' + (p.status === 'completed' ? 'ok' : 'warn') + '">' + esc(p.status) + '</span>' +
            '</div>' +
            '<div>' + zeroDegBadge + '</div>' +
            '<div>' +
              '<div style="display:flex;justify-content:space-between;font-size:12px;color:var(--text-muted);margin-bottom:4px"><span>执行耗时占比</span><span class="mono">' + fmtMs(p.elapsedMs) + ' (' + pct + '%)</span></div>' +
              '<div class="duration-bar-wrap"><div class="duration-bar-fill" style="width:' + pct + '%"></div></div>' +
            '</div>' +
            '<p class="result-summary">' + esc(p.summary) + '</p>' +
            '<div style="display:flex;flex-direction:column;gap:6px">' + artHtml + '</div>' +
            '<div class="badge-row" style="justify-content:space-between;border-top:1px solid var(--border);padding-top:8px">' +
              '<span style="font-size:12px;color:var(--text-secondary)">质检清单</span>' +
              '<span class="pill ' + (qa.verdict === 'PASS' ? 'ok' : 'danger') + '">' + esc(qa.verdict) + ' · 发现问题 ' + esc(qa.issues) + '</span>' +
            '</div>' +
          '</article>';
        }).join('');
      }

      if (batchSelector) {
        if (batches.length === 0) {
          var opt0 = document.createElement('option');
          opt0.value = '0';
          opt0.textContent = '暂无批次记录';
          batchSelector.appendChild(opt0);
        } else {
          batches.forEach(function (b, idx) {
            var opt = document.createElement('option');
            opt.value = String(idx);
            opt.textContent = b.title + ' (' + b.verdict + ')';
            batchSelector.appendChild(opt);
          });
        }
        batchSelector.addEventListener('change', function () {
          renderBatch(Number(batchSelector.value) || 0);
        });
      }
      renderBatch(0);

      // 4. Render Cross-Node History Search
      var historySearch = document.getElementById('history-search');
      var historySourceFilter = document.getElementById('history-source-filter');
      var historyList = document.getElementById('history-list');
      var historyShowAll = false;

      function renderHistory() {
        if (!historyList) return;
        var kw = (historySearch ? historySearch.value : '').trim().toLowerCase();
        var nodeVal = historyNodeFilter ? historyNodeFilter.value : 'all';
        var srcVal = historySourceFilter ? historySourceFilter.value : 'all';

        var matched = historyItems.filter(function (it) {
          if (nodeVal !== 'all' && it.node !== nodeVal) return false;
          if (srcVal !== 'all' && it.source !== srcVal) return false;
          if (!kw) return true;
          var hay = [it.node, it.source, it.title, it.summary, it.modelOrAgent, it.status, it.sessionId, it.runId]
            .filter(Boolean).join(' ').toLowerCase();
          return hay.indexOf(kw) !== -1;
        });

        if (matched.length === 0) {
          historyList.innerHTML = '<div class="empty-state">无匹配的历史会话或执行记录</div>';
          return;
        }

        var isDefaultView = !kw && nodeVal === 'all' && srcVal === 'all';
        var limit = (isDefaultView && !historyShowAll) ? 20 : 60;
        var cardsHtml = matched.slice(0, limit).map(function (it) {
          var statusCls = it.status === 'completed' || it.status === 'ready' ? 'ok' : (it.status === 'running' ? 'accent' : 'warn');
          return '<article class="history-item">' +
            '<div class="history-top">' +
              '<div class="history-title">' + esc(it.title) + '</div>' +
              '<div class="badge-row">' +
                '<span class="pill purple">' + esc(it.node) + '</span>' +
                '<span class="pill">' + esc(it.source) + '</span>' +
                '<span class="pill ' + statusCls + '">' + esc(it.status) + '</span>' +
              '</div>' +
            '</div>' +
            '<div style="font-size:12.5px;color:var(--text-secondary);word-break:break-word">' + esc(it.summary) + '</div>' +
            '<div class="history-meta">' +
              '<span>模型/Agent: ' + esc(it.modelOrAgent) + '</span>' +
              (it.runId ? '<span class="mono">runId: ' + esc(it.runId) + '</span>' : '') +
              (it.sessionId ? '<span class="mono">sessionId: ' + esc(it.sessionId) + '</span>' : '') +
              '<span>时间: ' + esc(it.timestamp) + '</span>' +
              '<span>产物: ' + esc(it.artifactCount || 0) + '</span>' +
            '</div>' +
          '</article>';
        }).join('');
        var toggleHtml = (isDefaultView && matched.length > 20)
          ? '<button id="history-expand-btn" class="btn" type="button" style="width:100%;justify-content:center">' + (historyShowAll ? '收起历史列表（保留前 20 条）' : '展开全部 ' + matched.length + ' 条历史记录') + '</button>'
          : '';
        historyList.innerHTML = cardsHtml + toggleHtml;
        var expandBtn = document.getElementById('history-expand-btn');
        if (expandBtn) {
          expandBtn.addEventListener('click', function () {
            historyShowAll = !historyShowAll;
            renderHistory();
          });
        }
      }

      if (historySearch) historySearch.addEventListener('input', renderHistory);
      if (historyNodeFilter) historyNodeFilter.addEventListener('change', renderHistory);
      if (historySourceFilter) historySourceFilter.addEventListener('change', renderHistory);
      renderHistory();
    })();
  </script>
</body>
</html>
`;
}

export function buildSyntheticDemoBoardData() {
  const generatedAt = '2026-12-11T00:00:00.000Z';
  return sanitizeData({
    schemaVersion: '2.0.0',
    generatedAt,
    credentialsRedacted: true,
    topology: {
      summary: {
        totalNodes: 3,
        onlineNodes: 3,
        offlineNodes: 0,
        totalReadyAgents: 11,
        totalNamiWorkSessions: 42,
      },
      nodes: [
        {
          node: 'local',
          source: 'local',
          platform: 'darwin',
          online: true,
          latencyMs: 12,
          namiwork: {
            installed: true,
            ready: true,
            version: '1.0.0',
            sessionCount: 18,
            modelTiers: ['纳米 Pro', '纳米 Max'],
          },
          agents: [
            { id: 'codex', displayName: 'Codex', installed: true, status: 'ready' },
            { id: 'claude', displayName: 'Claude Code', installed: true, status: 'ready' },
            { id: 'antigravity', displayName: 'Antigravity', installed: true, status: 'ready' },
            { id: 'cursor', displayName: 'Cursor', installed: true, status: 'ready' },
          ],
        },
        {
          node: 'workstation-win',
          source: 'orca-env',
          platform: 'win32',
          online: true,
          latencyMs: 38,
          namiwork: {
            installed: true,
            ready: true,
            version: '1.0.0',
            sessionCount: 14,
            modelTiers: ['纳米 Pro', '纳米 Max'],
          },
          agents: [
            { id: 'codex', displayName: 'Codex', installed: true, status: 'ready' },
            { id: 'claude', displayName: 'Claude Code', installed: true, status: 'ready' },
            { id: 'antigravity', displayName: 'Antigravity', installed: true, status: 'ready' },
          ],
        },
        {
          node: 'studio-mac',
          source: 'custom-peer',
          platform: 'darwin',
          online: true,
          latencyMs: 24,
          namiwork: {
            installed: true,
            ready: true,
            version: '1.0.0',
            sessionCount: 10,
            modelTiers: ['纳米 Pro', '纳米 Max'],
          },
          agents: [
            { id: 'codex', displayName: 'Codex', installed: true, status: 'ready' },
            { id: 'claude', displayName: 'Claude Code', installed: true, status: 'ready' },
            { id: 'antigravity', displayName: 'Antigravity', installed: true, status: 'ready' },
            { id: 'cursor', displayName: 'Cursor', installed: true, status: 'ready' },
          ],
        },
      ],
    },
    capabilityAtlas: ATLAS_ORDER.map((id) => {
      const profile = AGENT_CAPABILITY_PROFILES[id] || {};
      const demoStats = {
        'nami-pro': { runs: 14, avgMs: 28400, devices: ['local', 'workstation-win', 'studio-mac'] },
        'nami-max': { runs: 9, avgMs: 35200, devices: ['local', 'workstation-win', 'studio-mac'] },
        codex: { runs: 18, avgMs: 21500, devices: ['local', 'workstation-win', 'studio-mac'] },
        claude: { runs: 11, avgMs: 19800, devices: ['local', 'workstation-win', 'studio-mac'] },
        antigravity: { runs: 12, avgMs: 16400, devices: ['local', 'workstation-win', 'studio-mac'] },
        cursor: { runs: 7, avgMs: 24100, devices: ['local', 'studio-mac'] },
      }[id] || { runs: 4, avgMs: 18000, devices: ['local'] };
      return {
        id,
        displayName: profile.displayName || id,
        badgeColor: profile.badgeColor || '#38bdf8',
        summary: profile.summary || '',
        recommendedRoles: profile.recommendedRoles || [],
        specialties: profile.specialties || [],
        supportsSandboxMaker: profile.supportsSandboxMaker !== false,
        supportsReadOnlyReview: profile.supportsReadOnlyReview !== false,
        runCount: demoStats.runs,
        successRatePct: 100,
        avgElapsedMs: demoStats.avgMs,
        devices: demoStats.devices,
      };
    }),
    batches: [
      {
        id: 'demo_batch_001',
        title: '示例批次：跨端创审分离与多 Agent 联调演示（Synthetic Demo）',
        mode: 'maker-checker + cross-node',
        status: 'completed',
        verdict: 'PASS',
        integrityStatus: "unchanged",
        totalElapsedMs: 42600,
        createdAt: generatedAt,
        participants: [
          {
            node: 'local',
            agent: 'codex',
            displayName: 'Codex',
            role: '主创构建',
            status: 'completed',
            requestedModel: 'codex',
            actualModel: 'codex',
            zeroDegradation: true,
            startPct: 0,
            widthPct: 48,
            elapsedMs: 20400,
            summary: '在允许沙箱 ~/Developer/nami-orca-bridge-sandbox 中完成模块实现与自测。',
            artifacts: [
              { name: 'metrics-helper.mjs', bytes: 3840, sha256Short: 'demo1a2b3c4d', integrityStatus: "unchanged" },
            ],
            qa: { verdict: 'PASS', issues: 0 },
          },
          {
            node: 'workstation-win',
            agent: 'namiwork',
            displayName: '纳米 Pro',
            role: '跨端执行',
            status: 'completed',
            requestedModel: 'nami-pro',
            actualModel: 'nami-pro',
            zeroDegradation: true,
            startPct: 24,
            widthPct: 42,
            elapsedMs: 17900,
            summary: '在远端 Windows 节点通过 Base64 EncodedCommand 完成跨平台兼容验证。',
            artifacts: [
              { name: 'win-compat-check.json', bytes: 1290, sha256Short: 'demo5e6f7a8b', integrityStatus: "unchanged" },
            ],
            qa: { verdict: 'PASS', issues: 0 },
          },
          {
            node: 'studio-mac',
            agent: 'antigravity',
            displayName: 'Antigravity',
            role: '独立只读质检',
            status: 'completed',
            requestedModel: 'antigravity',
            actualModel: 'antigravity',
            zeroDegradation: true,
            startPct: 68,
            widthPct: 32,
            elapsedMs: 13600,
            summary: '独立只读上下文核验代码质量、权限护栏与产物 SHA-256 零篡改。',
            artifacts: [],
            qa: { verdict: 'PASS', issues: 0 },
          },
        ],
      },
      {
        id: 'demo_batch_002',
        title: '示例批次 2：只读安全复核与远端探活演练（Synthetic Demo）',
        mode: 'read-only-audit + mesh-probe',
        status: 'completed',
        verdict: 'PASS',
        integrityStatus: 'unverified',
        totalElapsedMs: 18400,
        createdAt: generatedAt,
        participants: [
          {
            node: 'studio-mac',
            agent: 'claude',
            displayName: 'Claude Code',
            role: '独立只读质检',
            status: 'completed',
            requestedModel: 'claude',
            actualModel: 'claude',
            zeroDegradation: true,
            startPct: 0,
            widthPct: 55,
            elapsedMs: 10100,
            summary: '只读核查跨端编排策略与状态文件 0600 权限。',
            artifacts: [],
            qa: { verdict: 'PASS', issues: 0 },
          },
          {
            node: 'local',
            agent: 'namiwork',
            displayName: '纳米 Max',
            role: '逻辑终审',
            status: 'completed',
            requestedModel: 'nami-max',
            actualModel: 'nami-max',
            zeroDegradation: true,
            startPct: 55,
            widthPct: 45,
            elapsedMs: 8300,
            summary: '汇总多端探活结果并确认零密钥泄露。',
            artifacts: [],
            qa: { verdict: 'PASS', issues: 0 },
          },
        ],
      },
    ],
    history: {
      total: 3,
      items: [
        {
          node: 'local',
          source: 'bridge-ledger',
          title: '[示例] Maker-Checker 创审分离流水线验收',
          summary: 'Codex 主创生成 + Antigravity 只读质检，SHA-256 校验零篡改。',
          modelOrAgent: 'codex + antigravity',
          status: 'completed',
          runId: 'br_demo_001',
          sessionId: 'sess_demo_local_01',
          timestamp: generatedAt,
          artifacts: ['metrics-helper.mjs'],
        },
        {
          node: 'workstation-win',
          source: 'namiwork-session',
          title: '[示例] Windows 远端节点环境自检',
          summary: '探测远端 namiwork CLI 与受控沙箱目录 C:\\Users\\dev\\sandbox。',
          modelOrAgent: 'nami-pro',
          status: 'completed',
          runId: 'br_demo_002',
          sessionId: 'sess_demo_win_02',
          timestamp: generatedAt,
          artifacts: ['win-compat-check.json'],
        },
        {
          node: 'studio-mac',
          source: 'orca-session',
          title: '[示例] 只读代码审查与安全脱敏复核',
          summary: '确认 127.0.0.1 回环绑定、0600 凭据存储与 0 密钥泄露。',
          modelOrAgent: 'antigravity',
          status: 'completed',
          runId: 'br_demo_003',
          sessionId: 'sess_demo_mac_03',
          timestamp: generatedAt,
          artifacts: [],
        },
      ],
    },
  });
}

function safeChmod(targetPath, mode) {
  if (process.platform === 'win32') return;
  try {
    fs.chmodSync(targetPath, mode);
  } catch {
    // ignore on filesystems that disallow chmod
  }
}

function isSameFileOrCaseAlias(candidateAbs, protectedAbs) {
  const realProtected = fs.existsSync(protectedAbs) ? fs.realpathSync(protectedAbs) : path.resolve(protectedAbs);
  const normA = path.resolve(candidateAbs);
  const normB = path.resolve(realProtected);
  if (normA === normB) return true;
  if ((process.platform === 'darwin' || process.platform === 'win32') && normA.toLowerCase() === normB.toLowerCase()) {
    return true;
  }
  try {
    if (fs.existsSync(normA) && fs.existsSync(normB)) {
      const stA = fs.statSync(normA);
      const stB = fs.statSync(normB);
      if (stA.dev === stB.dev && stA.ino === stB.ino) return true;
    }
  } catch {
    // ignore stat error
  }
  return false;
}

function assertSafeBoardOutputPath(targetPath, { allowDemoOverwrite = false } = {}) {
  const abs = path.resolve(targetPath);
  const demoHtmlPath = path.resolve(REPO_ROOT, 'ui', 'mission-board.html');
  if (!allowDemoOverwrite && isSameFileOrCaseAlias(abs, demoHtmlPath)) {
    throw new SecurityError(
      'Refusing to overwrite tracked demo ui/mission-board.html with runtime data.',
      'PROTECTED_DEMO_PATH'
    );
  }

  // Block sensitive directories and system prefixes
  const normalized = abs.replace(/\\/g, '/').toLowerCase();
  const forbiddenSegments = new Set(['.ssh', '.aws', '.gnupg', '.kube', '.docker', '.secrets']);
  const parts = abs.split(/[\\/]+/).filter(Boolean);
  for (const part of parts) {
    if (forbiddenSegments.has(part)) {
      throw new SecurityError(
        `Refusing to write Mission Board into protected directory "${part}".`,
        'SENSITIVE_PATH_DENIED'
      );
    }
  }
  for (const sysPrefix of ['/etc', '/private/etc', '/system', '/var/root']) {
    if (normalized === sysPrefix || normalized.startsWith(`${sysPrefix}/`)) {
      throw new SecurityError('Refusing to write Mission Board into system directory.', 'SENSITIVE_PATH_DENIED');
    }
  }

  // Refuse symlink target itself or symlinked parent directory traversal
  try {
    const lst = fs.lstatSync(abs);
    if (lst.isSymbolicLink()) {
      throw new SecurityError('Refusing to overwrite symlink destination for Mission Board.', 'SYMLINK_ESCAPE_DENIED');
    }
  } catch (err) {
    if (err instanceof SecurityError) throw err;
    if (err?.code !== 'ENOENT') throw err;
  }

  // Walk EVERY existing ancestor all the way up to filesystem root to reject ANY symlinked ancestor
  let cursor = path.dirname(abs);
  while (cursor && cursor !== path.dirname(cursor)) {
    if (fs.existsSync(cursor)) {
      const lst = fs.lstatSync(cursor);
      if (lst.isSymbolicLink()) {
        // Allow OS temp symlinks (/tmp -> /private/tmp, /var -> /private/var) on macOS; reject all other symlinks
        const real = fs.realpathSync(cursor);
        const isOsTempAlias =
          (cursor === '/tmp' && real === '/private/tmp') ||
          (cursor === '/var' && real === '/private/var');
        if (!isOsTempAlias) {
          throw new SecurityError(
            `Refusing to write Mission Board through symlinked ancestor "${cursor}".`,
            'SYMLINK_ESCAPE_DENIED'
          );
        }
      }
    }
    cursor = path.dirname(cursor);
  }
  assertOwnedHtmlDestination(abs, '<!-- nami-orca mission board -->', {
    overwrite: allowDemoOverwrite && isSameFileOrCaseAlias(abs, demoHtmlPath),
    legacy: '<title>纳米 Work · 多端多 Agent 协同任务指挥看板 (Mission Board)</title>',
  });
  return abs;
}

export async function renderMissionBoard(options = {}) {
  const rawTarget = options.outPath || options.out || resolveDefaultMissionBoardPath(options);
  const allowDemoOverwrite = Boolean(options.allowDemoOverwrite);
  const checked = assertSafeBoardOutputPath(rawTarget, { allowDemoOverwrite });
  fs.mkdirSync(path.dirname(checked), { recursive: true, mode: 0o700 });
  const physical = path.join(fs.realpathSync(path.dirname(checked)), path.basename(checked));
  assertSafeBoardOutputPath(physical, { allowDemoOverwrite });
  return withFileLockAsync(physical, () => renderMissionBoardUnderLock(options, physical, allowDemoOverwrite), Date.now() + 45000);
}

async function renderMissionBoardUnderLock(options, rawTarget, allowDemoOverwrite) {
  assertSafeBoardOutputPath(rawTarget, { allowDemoOverwrite });
  const boardData = options.boardData || (await collectMissionBoardData(options));
  const html = '<!-- nami-orca mission board -->\n' + renderMissionBoardHtml(boardData);

  const leakAudit = containsSensitiveLeak(html);
  if (leakAudit.leaked) {
    return {
      ok: false,
      errorCode: 'SECRET_LEAK_BLOCKED',
      error: `Refused to write mission board HTML due to sensitive patterns: ${leakAudit.reasons.join(', ')}`,
      leakedSecrets: leakAudit.reasons.length,
    };
  }

  // Re-validate immediately before writing (after async collection) and write through canonical parent dir
  const verifiedAbs = assertSafeBoardOutputPath(rawTarget, { allowDemoOverwrite });
  const outDir = path.dirname(verifiedAbs);
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const realOutDir = fs.realpathSync(outDir);
  const outPath = path.join(realOutDir, path.basename(verifiedAbs));
  assertSafeBoardOutputPath(outPath, { allowDemoOverwrite });
  const tmp = `${outPath}.tmp.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(
    tmp,
    fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0),
    0o600
  );
  try {
    protectWindowsState(tmp, { repair: true });
    fs.writeFileSync(fd, html, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  safeChmod(tmp, 0o600);
  assertSafeBoardOutputPath(outPath, { allowDemoOverwrite });
  fs.renameSync(tmp, outPath);
  safeChmod(outPath, 0o600);

  const hash = crypto.createHash('sha256').update(html, 'utf8').digest('hex');

  return sanitizeData({
    ok: true,
    outputPath: outPath,
    bytes: Buffer.byteLength(html, 'utf8'),
    sha256: hash,
    leakedSecrets: 0,
    summary: {
      totalNodes: boardData.topology?.summary?.totalNodes ?? 0,
      onlineNodes: boardData.topology?.summary?.onlineNodes ?? 0,
      capabilityProfiles: Array.isArray(boardData.capabilityAtlas) ? boardData.capabilityAtlas.length : 0,
      batches: Array.isArray(boardData.batches) ? boardData.batches.length : 0,
      historyItems: Array.isArray(boardData.history?.items) ? boardData.history.items.length : 0,
    },
    generatedAt: boardData.generatedAt || new Date().toISOString(),
    credentialsRedacted: true,
  });
}
