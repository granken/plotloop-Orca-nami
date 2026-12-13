import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { resolveOrcaCommand } from './executors.mjs';
import { DEFAULT_LEDGER_DIR, RunLedger } from './ledger.mjs';
import {
  DEFAULT_NAMIWORK_SESSIONS_DIR,
  discoverOrcaEnvironments,
  readPeersStoreRaw,
  resolveNamiWorkBin,
  resolveOrcaBin,
  resolvePeerConnection,
} from './mesh-manager.mjs';
import {
  assertSafeNodeName,
  sanitizeData,
  sanitizeString,
} from './security.mjs';

const execFileAsync = promisify(execFile);
const HOME = os.homedir();

function buildExpandedPath() {
  const extras = [
    path.join(HOME, '.local', 'bin'),
    '/opt/homebrew/bin',
    '/usr/local/bin',
    '/Applications/Orca.app/Contents/Resources/bin',
    '/Applications/Namiwork.app/Contents/Resources/bundled-nmcore/darwin-arm64',
  ];
  const existing = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  return [...new Set([...extras, ...existing])].join(path.delimiter);
}

function toIsoTimestamp(value) {
  if (!value) return new Date(0).toISOString();
  if (typeof value === 'number') {
    const ms = value > 1e12 ? value : value * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? new Date(0).toISOString() : d.toISOString();
  }
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? new Date(0).toISOString() : d.toISOString();
}

async function execJsonSafe(bin, args, { timeoutMs = 4500, env = null } = {}) {
  if (!bin) return { ok: false, data: null, error: 'BIN_MISSING' };
  try {
    const command = resolveOrcaCommand(bin, args);
    const { stdout } = await execFileAsync(command.command, command.args, {
      timeout: timeoutMs,
      maxBuffer: 10 * 1024 * 1024,
      env: {
        ...process.env,
        PATH: buildExpandedPath(),
        ...(env || {}),
      },
    });
    const text = (stdout || '').trim();
    if (!text) return { ok: false, data: null, error: 'EMPTY_OUTPUT' };
    try {
      return { ok: true, data: JSON.parse(text), error: null };
    } catch {
      const lines = text.split('\n').reverse();
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
          try {
            return { ok: true, data: JSON.parse(trimmed), error: null };
          } catch {
            // continue
          }
        }
      }
      return { ok: false, data: null, error: 'INVALID_JSON' };
    }
  } catch (err) {
    return {
      ok: false,
      data: null,
      error: sanitizeString(err?.code === 'ETIMEDOUT' || err?.killed ? 'TIMEOUT' : err?.message || 'EXEC_FAILED'),
    };
  }
}

function normalizeArtifacts(rawArtifacts) {
  if (!Array.isArray(rawArtifacts)) return [];
  return rawArtifacts
    .filter((a) => a && typeof a === 'object')
    .map((a) => ({
      name: sanitizeString(a.name || (a.path ? path.basename(a.path) : 'artifact')),
      path: a.path ? sanitizeString(a.path) : null,
      bytes: typeof a.bytes === 'number' ? a.bytes : null,
      sha256Short: a.sha256 ? String(a.sha256).slice(0, 12) : a.sha256Short || null,
    }));
}

function scanLocalSessionMetadataFallback(sessionsDir, maxItems = 50) {
  try {
    if (!sessionsDir || !fs.existsSync(sessionsDir)) return [];
    const results = [];
    const topEntries = fs.readdirSync(sessionsDir, { withFileTypes: true });
    for (const ent of topEntries) {
      if (ent.name.startsWith('.')) continue;
      const full = path.join(sessionsDir, ent.name);
      if (ent.isDirectory()) {
        let subEntries = [];
        try {
          subEntries = fs.readdirSync(full, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const sub of subEntries) {
          if (sub.name.startsWith('.')) continue;
          const subPath = path.join(full, sub.name);
          try {
            const st = fs.statSync(subPath);
            results.push({
              node: 'local',
              source: 'namiwork-session',
              sessionId: sanitizeString(sub.name.replace(/\.[^.]+$/, '')),
              runId: null,
              title: sanitizeString(`NamiWork Session ${sub.name.replace(/\.[^.]+$/, '').slice(0, 24)}`),
              summary: '本地纳米 Work 会话目录只读元数据摘要',
              modelOrAgent: 'namiwork',
              status: 'completed',
              timestamp: st.mtime.toISOString(),
              artifacts: [],
              shareUrl: null,
            });
          } catch {
            // skip unreadable
          }
        }
      } else {
        try {
          const st = fs.statSync(full);
          results.push({
            node: 'local',
            source: 'namiwork-session',
            sessionId: sanitizeString(ent.name.replace(/\.[^.]+$/, '')),
            runId: null,
            title: sanitizeString(`NamiWork Session ${ent.name.replace(/\.[^.]+$/, '').slice(0, 24)}`),
            summary: '本地纳米 Work 会话只读元数据摘要',
            modelOrAgent: 'namiwork',
            status: 'completed',
            timestamp: st.mtime.toISOString(),
            artifacts: [],
            shareUrl: null,
          });
        } catch {
          // skip
        }
      }
    }
    return results
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
      .slice(0, maxItems);
  } catch {
    return [];
  }
}

export async function collectLocalNamiWorkHistory(options = {}) {
  const limit = Math.min(Math.max(Number(options.limit) || 20, 1), 200);
  const binPath = resolveNamiWorkBin(options);
  const sessionsDir = options.namiworkSessionsDir || DEFAULT_NAMIWORK_SESSIONS_DIR;

  if (binPath) {
    const cliLimit = Math.min(Math.max(limit * 2, 50), 200);
    const res = await execJsonSafe(binPath, ['sessions', 'list', '--limit', String(cliLimit), '--json'], {
      timeoutMs: options.probeTimeoutMs || 4500,
    });
    const rawList = res.ok
      ? Array.isArray(res.data)
        ? res.data
        : Array.isArray(res.data?.sessions)
          ? res.data.sessions
          : []
      : [];

    if (rawList.length > 0) {
      return {
        source: 'namiwork-cli',
        warning: null,
        items: rawList.map((s) => {
          const sid = sanitizeString(String(s.sessionId || s.id || s.key || ''));
          const label = sanitizeString(String(s.label || s.title || sid || '未命名纳米 Work 会话'));
          const msgCount = typeof s.messageCount === 'number' ? `${s.messageCount} 条消息` : '会话记录';
          const kind = s.kind ? ` · ${sanitizeString(String(s.kind))}` : '';
          return sanitizeData({
            node: 'local',
            source: 'namiwork-session',
            sessionId: sid || null,
            runId: null,
            title: label,
            summary: sanitizeString(`纳米 Work ${msgCount}${kind}`),
            modelOrAgent: sanitizeString(String(s.model || s.agentId || 'namiwork')),
            status: s.generating ? 'running' : sanitizeString(String(s.status || 'completed')),
            timestamp: toIsoTimestamp(s.updatedAt || s.createdAt),
            artifacts: [],
            shareUrl: s.shareUrl ? sanitizeString(String(s.shareUrl)) : null,
          });
        }),
      };
    }
  }

  const fallback = scanLocalSessionMetadataFallback(sessionsDir, Math.max(limit * 2, 40));
  return {
    source: 'namiwork-fs-metadata',
    warning: binPath ? 'namiwork CLI session query returned empty; used read-only metadata fallback.' : null,
    items: fallback.map((item) => sanitizeData(item)),
  };
}

export function collectLocalLedgerHistory({ ledger, nodeFilter = 'all', environmentId = null, limit = 50 } = {}) {
  const activeLedger = ledger || new RunLedger(DEFAULT_LEDGER_DIR);
  const rawRuns = activeLedger.list(Math.min(Math.max(limit * 3, 80), 300));
  const items = [];

  for (const r of rawRuns) {
    const runNode = sanitizeString(String(r.node || 'local'));
    if (nodeFilter !== 'all' && (environmentId && r.environmentId
      ? r.environmentId !== environmentId
      : runNode !== nodeFilter && r.environmentId !== nodeFilter)) continue;

    const isMakerChecker = r.type === 'maker-checker';
    const isPeerDispatch = r.type === 'peer-dispatch';
    const artifactLabel = r.artifactPath ? path.basename(r.artifactPath) : null;

    const title = r.title
      ? sanitizeString(String(r.title))
      : isMakerChecker
        ? `创审分离流水线 · ${artifactLabel || r.bridgeRunId}`
        : isPeerDispatch
          ? `跨端派单 [${runNode}/${r.target || r.agent || 'agent'}] · ${r.bridgeRunId}`
          : `${r.agent || 'agent'} · ${r.bridgeRunId}`;

    const rawSummary =
      r.summary ||
      r.message ||
      (isMakerChecker
        ? `Maker(${r.maker?.agent || 'codex'}) -> Checker(${r.checker?.agent || 'antigravity'}) · Verdict: ${r.verdict || r.status}`
        : '') ||
      `status=${r.status || 'unknown'}`;

    const modelOrAgent =
      r.modelMeta?.actual ||
      r.actualModel ||
      r.model ||
      (isMakerChecker
        ? `${r.maker?.agent || 'codex'} + ${r.checker?.agent || 'antigravity'}`
        : r.target || r.agent || 'unknown');

    const status =
      isMakerChecker && r.verdict === 'PASS'
        ? 'completed'
        : sanitizeString(String(r.status || 'unknown'));

    items.push(
      sanitizeData({
        node: runNode,
        source: 'nami-orca-ledger',
        sessionId: r.dispatchId || r.sessionId || null,
        runId: r.bridgeRunId || null,
        title,
        summary: sanitizeString(String(rawSummary).slice(0, 280)),
        modelOrAgent: sanitizeString(String(modelOrAgent)),
        status,
        timestamp: toIsoTimestamp(r.updatedAt || r.createdAt),
        artifacts: normalizeArtifacts(r.artifacts),
        shareUrl: r.shareUrl ? sanitizeString(String(r.shareUrl)) : null,
      })
    );
  }

  return items;
}

export async function collectRemotePeerHistory(peerConn, options = {}) {
  const timeoutMs = options.probeTimeoutMs || 4500;
  const limit = Math.min(Math.max(Number(options.limit) || 20, 1), 100);
  const orcaBin = peerConn.orcaBin || resolveOrcaBin(options);

  if (!orcaBin) {
    return { items: [], warning: `orca CLI unavailable while querying peer "${peerConn.node}".` };
  }

  const environment = peerConn.environmentId || peerConn.orcaEnvironment;
  const baseArgs = environment ? ['--environment', environment] : [];
  const env = peerConn.pairingCode ? { ORCA_PAIRING_CODE: peerConn.pairingCode } : null;

  if (!environment && !peerConn.pairingCode) {
    return { items: [], warning: `Peer "${peerConn.node}" has no pairing code or Orca environment binding.` };
  }

  const [agentListRes, worktreeListRes] = await Promise.all([
    execJsonSafe(orcaBin, [...baseArgs, 'agent', 'list', '--json'], { timeoutMs, env }),
    execJsonSafe(orcaBin, [...baseArgs, 'worktree', 'list', '--limit', String(limit), '--json'], {
      timeoutMs,
      env,
    }),
  ]);

  const items = [];
  const warnings = [];

  const listRows = (response, keys, label) => {
    const result = response.data?.result;
    const rows = keys.map((key) => result?.[key]).find(Array.isArray);
    const code = !response.ok ? response.error || 'transport_failed'
      : response.data?.ok !== true ? 'request_rejected'
      : !rows ? 'invalid_response' : null;
    if (code) { warnings.push(`peer ${peerConn.node} ${label}: ${code}`); return []; }
    if (rows.some((row) => !row || typeof row !== 'object' || Array.isArray(row))) {
      warnings.push(`peer ${peerConn.node} ${label}: invalid_rows`);
    }
    return rows.filter((row) => row && typeof row === 'object' && !Array.isArray(row));
  };
  {
    const rawAgents = listRows(agentListRes, ['agents', 'sessions', 'items'], 'agent list');
    if (Array.isArray(rawAgents)) {
      for (const a of rawAgents) {
        const sid = a.sessionId || a.id || a.handle || null;
        items.push(
          sanitizeData({
            node: peerConn.node,
            source: 'remote-orca-session',
            sessionId: sid ? sanitizeString(String(sid)) : null,
            runId: null,
            title: sanitizeString(String(a.title || a.name || a.agent || 'Remote Orca Agent Session')),
            summary: sanitizeString(
              String(a.summary || a.cwd || a.worktreePath || `Remote ${a.agent || 'agent'} (${a.status || 'active'})`).slice(0, 240)
            ),
            modelOrAgent: sanitizeString(String(a.model || a.agent || 'orca-agent')),
            status: sanitizeString(String(a.status || 'active')),
            timestamp: toIsoTimestamp(a.updatedAt || a.createdAt || Date.now()),
            artifacts: [],
            shareUrl: null,
          })
        );
      }
    }
  }

  {
    const rawWorktrees = listRows(worktreeListRes, ['worktrees', 'items'], 'worktree list');
    if (Array.isArray(rawWorktrees)) {
      for (const wt of rawWorktrees.slice(0, limit)) {
        const wtPath = wt.path || wt.directory || '';
        items.push(
          sanitizeData({
            node: peerConn.node,
            source: 'remote-orca-worktree',
            sessionId: wt.id ? sanitizeString(String(wt.id)) : null,
            runId: null,
            title: sanitizeString(String(wt.displayName || wt.name || wt.branch || path.basename(wtPath) || 'Remote Worktree')),
            summary: sanitizeString(`远端工作区 ${wt.branch ? `(${wt.branch}) ` : ''}${wtPath}`.slice(0, 240)),
            modelOrAgent: sanitizeString(String(wt.agent || 'orca-worktree')),
            status: sanitizeString(String(wt.status || 'ready')),
            timestamp: toIsoTimestamp(wt.updatedAt || wt.lastUsedAt || wt.createdAt || Date.now()),
            artifacts: [],
            shareUrl: null,
          })
        );
      }
    }
  }

  return {
    items,
    warning: warnings.length > 0 ? warnings.join('; ') : null,
  };
}

function matchesQuery(item, normalizedQuery) {
  if (!normalizedQuery) return true;
  const haystack = [
    item.node,
    item.source,
    item.sessionId,
    item.runId,
    item.title,
    item.summary,
    item.modelOrAgent,
    item.status,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  return haystack.includes(normalizedQuery);
}

/**
 * Unified read-only cross-node history query aggregating local NamiWork sessions,
 * nami-orca cross-agent execution ledgers, and remote Orca / custom headless orcad peers.
 */
export async function queryPeerHistory(options = {}) {
  const rawNode = String(options.node || 'local').trim();
  const node = rawNode === 'all' ? 'all' : assertSafeNodeName(rawNode);
  const limit = Math.min(Math.max(Number(options.limit) || 20, 1), 200);
  const query = typeof options.query === 'string' ? options.query.trim() : '';
  const normalizedQuery = query.toLowerCase();
  const ledger = options.ledger || new RunLedger(options.stateDir || DEFAULT_LEDGER_DIR);

  const items = [];
  const warnings = [];
  const nodesQueried = [];
  const sources = new Set();
  let remotePartial = false;
  let requestedPeer = null;
  if (node !== 'all' && node !== 'local') {
    try { requestedPeer = await resolvePeerConnection(node, { ...options, skipWorkspaceProbe: true }); }
    catch (err) {
      warnings.push(sanitizeString(err?.message || 'Peer lookup failed.'));
      remotePartial = true;
      if (['STOP_DISCOVERY_FAILED', 'STOP_DISCOVERY_TIMEOUT'].includes(err?.code)) {
        try {
          requestedPeer = await resolvePeerConnection(node, { ...options, skipWorkspaceProbe: true, boundCustomPeer: true });
          remotePartial = false;
        } catch {}
      }
    }
  }

  // 1. Always collect ledger items filtered by target node (includes cross-node dispatches stored locally)
  const ledgerItems = collectLocalLedgerHistory({
    ledger, nodeFilter: requestedPeer?.node || node, environmentId: requestedPeer?.environmentId, limit,
  });
  if (ledgerItems.length > 0) {
    items.push(...ledgerItems);
    sources.add('nami-orca-ledger');
  }

  // 2. Local NamiWork sessions
  if (node === 'local' || node === 'all') {
    nodesQueried.push('local');
    const localNw = await collectLocalNamiWorkHistory({ ...options, limit });
    if (localNw.items.length > 0) {
      items.push(...localNw.items);
      sources.add('namiwork-session');
    }
    if (localNw.warning) warnings.push(localNw.warning);
  }

  // 3. Remote peer(s)
  if (node === 'all') {
    const orcaBin = resolveOrcaBin(options);
    const store = readPeersStoreRaw(options);
    const includeOrcaEnvs = options.includeOrcaEnvs !== false;
    const orcaEnvs = includeOrcaEnvs && orcaBin
      ? await discoverOrcaEnvironments(orcaBin, options.probeTimeoutMs || 4000, { strict: true }).catch((error) => {
        remotePartial = true;
        warnings.push(error.message);
        return [];
      })
      : [];

    const remoteTargets = [];
    for (const p of store.peers) {
      if (p?.name) remoteTargets.push({ name: p.name, boundCustomPeer: true });
    }
    for (const e of orcaEnvs) {
      if (e?.name) remoteTargets.push({ name: e.name, boundEnvironmentId: e.id || undefined });
    }

    const remoteTasks = remoteTargets.map(async ({ name, ...binding }) => {
      nodesQueried.push(binding.boundEnvironmentId || name);
      try {
        const conn = await resolvePeerConnection(name, { ...options, ...binding, skipWorkspaceProbe: true });
        return await collectRemotePeerHistory(conn, { ...options, limit });
      } catch (err) {
        return { items: [], warning: sanitizeString(err?.message || `Failed to query peer ${name}`) };
      }
    });

    const remoteResults = await Promise.all(remoteTasks);
    for (const res of remoteResults) {
      if (res.items.length > 0) {
        items.push(...res.items);
        for (const it of res.items) sources.add(it.source);
      }
      if (res.warning) { warnings.push(res.warning); remotePartial = true; }
    }
  } else if (requestedPeer) {
    nodesQueried.push(node);
    const remoteRes = await collectRemotePeerHistory(requestedPeer, { ...options, limit });
    if (remoteRes.items.length > 0) {
      items.push(...remoteRes.items);
      for (const it of remoteRes.items) sources.add(it.source);
    }
    if (remoteRes.warning) { warnings.push(remoteRes.warning); remotePartial = true; }
  }

  // Deduplicate by (node, source, runId, sessionId)
  const seenKey = new Set();
  const deduped = [];
  for (const item of items) {
    const k = `${item.node}|${item.source}|${item.runId || ''}|${item.sessionId || ''}|${item.title}`;
    if (seenKey.has(k)) continue;
    seenKey.add(k);
    deduped.push(item);
  }

  const filtered = deduped
    .filter((item) => matchesQuery(item, normalizedQuery))
    .sort((a, b) => (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0));

  const sliced = filtered.slice(0, limit);

  return sanitizeData({
    ok: !remotePartial,
    partial: remotePartial,
    node,
    query: query ? sanitizeString(query) : '',
    limit,
    totalMatched: filtered.length,
    count: sliced.length,
    nodesQueried: [...new Set(nodesQueried)],
    sources: [...sources],
    warnings,
    items: sliced,
    credentialsRedacted: true,
    checkedAt: new Date().toISOString(),
  });
}
