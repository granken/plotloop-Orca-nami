#!/usr/bin/env node
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createBridge } from '../src/bridge-core.mjs';
import { isProcessAlive } from '../src/executors.mjs';
import { newBridgeRunId, sha256File } from '../src/ledger.mjs';
import {
  MAIN_ORCA_PORT,
  collectPrivateSecretAuditValues,
  inspectMainOrcaProcess,
  readDaemonStateRaw,
  startDaemon,
  stopDaemon,
} from '../src/orcad-daemon.mjs';
import {
  compareDirectorySnapshots,
  snapshotDirectoryHashes,
} from '../src/peer-dispatch.mjs';
import {
  containsSensitiveLeak,
  sanitizeData,
  sanitizeString,
} from '../src/security.mjs';

const execFileAsync = promisify(execFile);

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(MODULE_DIR, '..');
const CLI_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca.mjs');
const SANDBOX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'nami-orca-p2-e2e-'));
const EVIDENCE_DIR = path.resolve(
  process.env.NAMI_ORCA_EVIDENCE_DIR ||
    path.join(
      process.env.ORCA_DRIVER_STATE_DIR || path.join(os.homedir(), '.namiwork', 'plugins', 'orca-driver', 'state'),
      'evidence'
    )
);
const SUMMARY_PATH = path.join(EVIDENCE_DIR, 'phase2_e2e_summary.json');

const LOCAL_BIN_DIR = path.join(os.homedir(), '.local', 'bin');
const CURSOR_BIN = process.env.CURSOR_BIN || path.join(LOCAL_BIN_DIR, 'cursor-agent');
const CODEX_BIN = process.env.CODEX_BIN || path.join(LOCAL_BIN_DIR, 'codex');
const NAMIWORK_BIN = process.env.NAMIWORK_BIN || path.join(LOCAL_BIN_DIR, 'namiwork');

function log(msg) {
  console.log(`[phase2-live-e2e] ${new Date().toISOString()} ${msg}`);
}

async function runCliJson(args, timeoutMs = 30000) {
  const { stdout, stderr } = await execFileAsync(process.execPath, [CLI_BIN, ...args], {
    cwd: REPO_ROOT,
    timeout: timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  return {
    raw: stdout,
    parsed: JSON.parse(stdout),
    stderr: sanitizeString(stderr || ''),
  };
}

async function probeCursorCli() {
  const probedAt = new Date().toISOString();
  if (!fs.existsSync(CURSOR_BIN)) {
    return {
      binaryPath: CURSOR_BIN,
      installed: false,
      usable: false,
      reason: 'binary_not_found',
      probedAt,
    };
  }
  let version = null;
  try {
    const v = await execFileAsync(CURSOR_BIN, ['--version'], { timeout: 5000 });
    version = (v.stdout || v.stderr || '').trim().split('\n')[0] || null;
  } catch {
    // ignore
  }
  try {
    const { stdout, stderr } = await execFileAsync(
      CURSOR_BIN,
      ['-p', 'Reply with ONLY the word OK', '--output-format', 'json', '--permission-mode', 'plan'],
      { cwd: SANDBOX_DIR, timeout: 15000 }
    );
    const combined = `${stdout}\n${stderr}`.trim();
    const notSignedIn = /not signed in|not logged in|login/i.test(combined);
    return {
      binaryPath: CURSOR_BIN,
      version,
      installed: true,
      usable: !notSignedIn,
      exitCode: 0,
      reason: notSignedIn ? 'requires_authentication' : 'ready',
      outputPreview: sanitizeString(combined.slice(0, 300)),
      probedAt,
    };
  } catch (err) {
    const combined = `${err?.stdout || ''}\n${err?.stderr || ''}\n${err?.message || ''}`.trim();
    return {
      binaryPath: CURSOR_BIN,
      version,
      installed: true,
      usable: false,
      exitCode: typeof err?.code === 'number' ? err.code : 1,
      reason: /not signed in|not logged in/i.test(combined) ? 'not_signed_in' : 'probe_failed',
      outputPreview: sanitizeString(combined.slice(0, 300)),
      probedAt,
    };
  }
}

function parseAntigravityVerdict(text) {
  const raw = String(text || '');
  const match = raw.match(/\{[\s\S]*"verdict"\s*:\s*"(PASS|FAIL)"[\s\S]*\}/i);
  if (match) {
    try {
      const obj = JSON.parse(match[0]);
      return {
        verdict: String(obj.verdict || 'FAIL').toUpperCase(),
        checks: Array.isArray(obj.checks) ? obj.checks : [],
        issues: Array.isArray(obj.issues) ? obj.issues : [],
        summary: typeof obj.summary === 'string' ? obj.summary : '',
      };
    } catch {
      return {
        verdict: match[1].toUpperCase(),
        checks: [],
        issues: [],
        summary: raw.slice(0, 240),
      };
    }
  }
  if (/\bPASS\b/i.test(raw) && !/\bFAIL\b/i.test(raw)) {
    return { verdict: 'PASS', checks: [], issues: [], summary: raw.slice(0, 240) };
  }
  return { verdict: 'FAIL', checks: [], issues: ['No structured PASS verdict found'], summary: raw.slice(0, 240) };
}

async function runEsmSmokeCheck(sandboxDir) {
  const script = `
    import { percentile, summarizeLatency, computeNodeHealth } from '${path.join(sandboxDir, 'release-metrics.mjs')}';
    import { formatAuditReport, formatMarkdownTable } from '${path.join(sandboxDir, 'audit-formatter.mjs')}';
    const samples = [120, 240, 180, 520, 310, 150, 95, 410];
    const nodes = [
      { node: 'local', online: true, latencyMs: 120, readyAgents: 4 },
      { node: 'workstation-win', online: true, latencyMs: 620, readyAgents: 5 },
      { node: 'studio-mac', online: true, latencyMs: 530, readyAgents: 6 },
    ];
    const p95 = percentile(samples, 95);
    const lat = summarizeLatency(samples);
    const health = computeNodeHealth(nodes);
    const report = formatAuditReport({ nodes, samplesMs: samples, generatedAt: '2026-12-11T00:00:00.000Z' });
    const md = formatMarkdownTable(report);
    if (typeof p95 !== 'number' || Number.isNaN(p95)) throw new Error('Invalid p95');
    if (!lat || typeof lat.p50Ms !== 'number' || typeof lat.p95Ms !== 'number') throw new Error('Invalid latency summary');
    if (!health || typeof health.healthScore !== 'number' || !health.grade) throw new Error('Invalid node health');
    if (!report || !md || typeof md !== 'string' || !md.includes('|')) throw new Error('Invalid markdown table');
    console.log(JSON.stringify({ ok: true, p95, lat, health, markdownLines: md.trim().split('\\n').length }));
  `;
  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: sandboxDir,
    timeout: 10000,
  });
  return JSON.parse(stdout.trim());
}

async function main() {
  const runStartedAt = new Date().toISOString();
  const mainOrcaBefore = await inspectMainOrcaProcess();
  const prodDaemonBefore = readDaemonStateRaw();
  const prodSecrets = collectPrivateSecretAuditValues();

  log(`Baseline mainOrcaPid=${mainOrcaBefore.mainOrcaPid} prodDaemonRunning=${Boolean(prodDaemonBefore?.running)}`);

  // Dedicated temporary workspace (never deletes user's NAMI_ORCA_SANDBOX_ROOT)
  fs.mkdirSync(SANDBOX_DIR, { recursive: true });
  fs.mkdirSync(EVIDENCE_DIR, { recursive: true, mode: 0o700 });

  const bridge = createBridge({ autoRefreshBoard: false, allowlistRoots: [SANDBOX_DIR] });

  // =========================================================================
  // PART 1: REAL 3+ LOCAL AGENT COLLABORATION
  // =========================================================================
  log('Step 1A: Dispatching Agent 1 (codex) to build release-metrics.mjs...');
  const codexPrompt = [
    'In the current working directory, create a clean, lightweight, runnable Node.js ESM module named "release-metrics.mjs" (zero external dependencies, pure JS).',
    'Requirements:',
    '1. Export `percentile(values, p)`: accepts numeric array and percentile p in [0, 100]; returns null for empty/non-numeric input; returns numeric percentile rounded to 2 decimals.',
    '2. Export `summarizeLatency(samplesMs)`: returns `{ count, minMs, maxMs, avgMs, p50Ms, p95Ms, p99Ms }`.',
    '3. Export `computeNodeHealth(nodes)`: accepts array of `{ node, online, latencyMs, readyAgents }`, returns `{ totalNodes, onlineNodes, availabilityPct, avgLatencyMs, totalReadyAgents, healthScore, grade }` where `healthScore` is 0-100 and `grade` is "A"|"B"|"C"|"D".',
    '4. Do NOT create any other files. Keep code concise (<120 lines) and syntax-clean.',
    '5. Respond with one short sentence summarizing what was created.',
  ].join('\n');

  const agent1Res = await bridge.orca_dispatch_agent({
    agent: 'codex',
    workspace: SANDBOX_DIR,
    readOnly: false,
    artifactPaths: ['release-metrics.mjs'],
    timeoutSec: 180,
    prompt: codexPrompt,
  });

  if (!agent1Res.ok) {
    throw new Error(`Agent 1 (codex) failed: ${JSON.stringify(agent1Res)}`);
  }
  const metricsPath = path.join(SANDBOX_DIR, 'release-metrics.mjs');
  if (!fs.existsSync(metricsPath)) {
    throw new Error('Agent 1 (codex) completed but release-metrics.mjs was not created.');
  }
  await execFileAsync(process.execPath, ['--check', metricsPath], { timeout: 5000 });
  const metricsInfo = sha256File(metricsPath);
  log(`Agent 1 (codex) PASS | elapsedMs=${agent1Res.elapsedMs} bytes=${metricsInfo.bytes} sha256=${metricsInfo.sha256.slice(0, 12)}`);

  // Probe cursor-agent before selecting Agent 2
  log('Step 1B: Probing cursor-agent CLI non-interactive readiness...');
  const cursorProbe = await probeCursorCli();
  log(`cursorProbe usable=${cursorProbe.usable} reason=${cursorProbe.reason}`);

  let agent2Id = 'cursor';
  let agent2DisplayName = 'Cursor';
  let agent2FallbackNote = null;
  let agent2Res = null;

  const formatterPrompt = [
    '在当前工作目录新建一个轻量可运行的 Node.js ESM 模块文件 `audit-formatter.mjs`（严禁修改已有的 `release-metrics.mjs`）。',
    '具体要求：',
    '1. 使用 `import { computeNodeHealth, summarizeLatency } from "./release-metrics.mjs";`。',
    '2. 导出 `formatAuditReport({ nodes = [], samplesMs = [], generatedAt = new Date().toISOString() } = {})`，返回 `{ generatedAt, status, health, latency, summary }`（其中 `status` 在 `health.grade` 为 A/B 时为 `"PASS"`，否则 `"WARN"`）。',
    '3. 导出 `formatMarkdownTable(report)`，返回包含指标、数值、状态的 Markdown 表格字符串（含可用率、健康分、等级及 P50/P95/P99 延迟）。',
    '4. 仅使用标准 JavaScript，零外部依赖，代码简洁（<100 行）。',
    '5. 完成后用一句话确认创建结果，不要修改其他文件。',
  ].join('\n');

  if (cursorProbe.usable) {
    log('Dispatching Agent 2 (cursor) to build audit-formatter.mjs...');
    agent2Res = await bridge.orca_dispatch_agent({
      agent: 'cursor',
      workspace: SANDBOX_DIR,
      readOnly: false,
      artifactPaths: ['audit-formatter.mjs'],
      timeoutSec: 180,
      prompt: formatterPrompt,
    });
  } else {
    agent2Id = 'namiwork';
    agent2DisplayName = '纳米 Work 实例';
    agent2FallbackNote = `cursor-agent (${cursorProbe.version || 'unknown'}) requires interactive authentication (${cursorProbe.reason}); switched to real local namiwork per task specification.`;
    log(`cursor-agent unavailable (${cursorProbe.reason}); dispatching real local namiwork as Agent 2...`);
    agent2Res = await bridge.nami_peer_dispatch({
      node: 'local',
      target: 'namiwork',
      cwd: SANDBOX_DIR,
      readOnly: false,
      artifactPaths: ['audit-formatter.mjs'],
      timeoutSec: 180,
      prompt: formatterPrompt,
    });

    const formatterPathCheck = path.join(SANDBOX_DIR, 'audit-formatter.mjs');
    if (!agent2Res.ok || !fs.existsSync(formatterPathCheck)) {
      log(`Local namiwork did not produce audit-formatter.mjs (ok=${agent2Res.ok}); falling back to real local claude...`);
      agent2FallbackNote += ` Local namiwork attempt ended with status=${agent2Res.status || 'failed'}; completed via real local Claude Code.`;
      agent2Id = 'claude';
      agent2DisplayName = 'Claude Code';
      agent2Res = await bridge.orca_dispatch_agent({
        agent: 'claude',
        workspace: SANDBOX_DIR,
        readOnly: false,
        artifactPaths: ['audit-formatter.mjs'],
        timeoutSec: 180,
        prompt: formatterPrompt,
      });
    }
  }

  if (!agent2Res?.ok) {
    throw new Error(`Agent 2 (${agent2Id}) failed: ${JSON.stringify(agent2Res)}`);
  }
  const formatterPath = path.join(SANDBOX_DIR, 'audit-formatter.mjs');
  if (!fs.existsSync(formatterPath)) {
    throw new Error(`Agent 2 (${agent2Id}) completed but audit-formatter.mjs was not created.`);
  }
  await execFileAsync(process.execPath, ['--check', formatterPath], { timeout: 5000 });
  const formatterInfo = sha256File(formatterPath);

  // Confirm Agent 2 did not modify release-metrics.mjs
  const metricsInfoAfterAgent2 = sha256File(metricsPath);
  if (metricsInfoAfterAgent2.sha256 !== metricsInfo.sha256) {
    throw new Error('Agent 2 modified release-metrics.mjs unexpectedly!');
  }

  const smokeResult = await runEsmSmokeCheck(SANDBOX_DIR);
  log(
    `Agent 2 (${agent2Id}) PASS | elapsedMs=${agent2Res.elapsedMs} bytes=${formatterInfo.bytes} sha256=${formatterInfo.sha256.slice(0, 12)} | ESM smoke PASS`
  );

  // Agent 3: Antigravity independent read-only audit with full-directory SHA-256 verification
  log('Step 1C: Capturing pre-review full-directory SHA-256 snapshot and dispatching Agent 3 (antigravity --read-only)...');
  const beforeDirSnapshot = snapshotDirectoryHashes(SANDBOX_DIR);

  const fileListDesc = Object.entries(beforeDirSnapshot.files)
    .map(([rel, info]) => `- ${rel}: ${info.bytes} bytes, sha256=${info.sha256}`)
    .join('\n');

  const checkerPrompt = [
    `You are an INDEPENDENT READ-ONLY CHECKER reviewing the Phase 2 live demo workspace: ${SANDBOX_DIR}.`,
    `Pre-review directory aggregate SHA-256: ${beforeDirSnapshot.aggregateSha256} (${beforeDirSnapshot.fileCount} files):`,
    fileListDesc,
    'STRICT RULES:',
    '1. Do NOT create, edit, delete, or modify ANY file. Do NOT run shell commands.',
    '2. Read and audit `release-metrics.mjs` and `audit-formatter.mjs` using read-only file reading only.',
    '3. Verify ESM syntax/exports (`percentile`, `summarizeLatency`, `computeNodeHealth`, `formatAuditReport`, `formatMarkdownTable`), edge-case handling (empty arrays, non-numeric inputs), zero external dependencies, and zero sensitive secrets.',
    '4. Respond with a single concise JSON object matching: {"verdict":"PASS"|"FAIL","checks":["..."],"issues":[],"summary":"..."}',
  ].join('\n');

  const agent3Res = await bridge.orca_dispatch_agent({
    agent: 'antigravity',
    workspace: SANDBOX_DIR,
    readOnly: true,
    artifactPaths: ['release-metrics.mjs', 'audit-formatter.mjs'],
    timeoutSec: 180,
    prompt: checkerPrompt,
  });

  const afterDirSnapshot = snapshotDirectoryHashes(SANDBOX_DIR);
  const dirComparison = compareDirectorySnapshots(beforeDirSnapshot, afterDirSnapshot);
  const checkerParsed = parseAntigravityVerdict(agent3Res.message);

  if (!agent3Res.ok) {
    throw new Error(`Agent 3 (antigravity) failed: ${JSON.stringify(agent3Res)}`);
  }
  if (!dirComparison.unchanged || dirComparison.tamperDetected) {
    throw new Error(`Read-only SHA-256 integrity FAILED: ${JSON.stringify(dirComparison)}`);
  }
  if (checkerParsed.verdict !== 'PASS') {
    throw new Error(`Antigravity verdict was not PASS: ${JSON.stringify(checkerParsed)}`);
  }

  log(
    `Agent 3 (antigravity) PASS | elapsedMs=${agent3Res.elapsedMs} verdict=${checkerParsed.verdict} dirUnchanged=${dirComparison.unchanged} aggSha256=${dirComparison.afterAggregateSha256.slice(0, 12)}`
  );

  // =========================================================================
  // PART 2: REAL CROSS-NODE INTEROP (MESH STATUS + PEER HISTORY + DUAL-ORCAD)
  // =========================================================================
  log('Step 2A: Running real `nami-orca mesh status --json` and `peer history --node all --limit 15 --json`...');
  const meshCli = await runCliJson(['mesh', 'status', '--json'], 30000);
  if (!meshCli.parsed?.ok) {
    throw new Error(`mesh status failed: ${meshCli.raw.slice(0, 400)}`);
  }
  const meshLeak = containsSensitiveLeak(meshCli.raw);
  if (meshLeak.leaked) {
    throw new Error(`Secret leak in mesh status output: ${meshLeak.reasons.join(', ')}`);
  }

  const historyCli = await runCliJson(['peer', 'history', '--node', 'all', '--limit', '15', '--json'], 30000);
  if (!historyCli.parsed?.ok) {
    throw new Error(`peer history failed: ${historyCli.raw.slice(0, 400)}`);
  }
  const historyLeak = containsSensitiveLeak(historyCli.raw);
  if (historyLeak.leaked) {
    throw new Error(`Secret leak in peer history output: ${historyLeak.reasons.join(', ')}`);
  }

  log(
    `Mesh status PASS (${meshCli.parsed.summary.onlineNodes}/${meshCli.parsed.summary.totalNodes} online, ${meshCli.parsed.summary.totalReadyAgents} ready agents) | Peer history PASS (${historyCli.parsed.count}/${historyCli.parsed.totalMatched} items)`
  );

  log('Step 2B: Starting second isolated headless orcad (random loopback port + temp ORCA_USER_DATA)...');
  const peer2TempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nami-orca-p2-live-orcad-'));
  const peer2PluginDir = path.join(peer2TempRoot, 'peer2-driver');
  const peer2UserData = path.join(peer2PluginDir, 'user-data');
  const peer2StateDir = path.join(peer2PluginDir, 'state');
  const peer2StateFile = path.join(peer2StateDir, 'daemon.json');
  const peer2PeersFile = path.join(peer2TempRoot, 'peers.json');
  const peer2DaemonOpts = {
    pluginDir: peer2PluginDir,
    userDataDir: peer2UserData,
    stateDir: peer2StateDir,
    stateFile: peer2StateFile,
  };

  let peer2 = null;
  let peer2StopRes = null;
  let peer2Secrets = [];
  let dualOrcadReport = null;

  try {
    peer2 = await startDaemon(peer2DaemonOpts);
    if (!peer2.ok || !peer2.running || !peer2.healthy) {
      throw new Error(`Failed to start second isolated orcad: ${JSON.stringify(peer2)}`);
    }
    if (peer2.port === MAIN_ORCA_PORT) {
      throw new Error(`Second orcad collided with main Orca port ${MAIN_ORCA_PORT}`);
    }
    peer2Secrets = collectPrivateSecretAuditValues(peer2DaemonOpts);
    log(`Second isolated orcad started | pid=${peer2.pid} port=${peer2.port} mode=${peer2.stateFileMode}`);

    const peerBridge = createBridge({
      stateDir: bridge.ledger.stateDir,
      peersFile: peer2PeersFile,
      allowlistRoots: [SANDBOX_DIR],
      allowTestAgents: true,
      includeOrcaEnvs: false,
      autoRefreshBoard: false,
      probeTimeoutMs: 10000,
    });

    const peerAddRes = await peerBridge.orca_peer_add({
      name: 'peer2-orcad',
      endpoint: `ws://127.0.0.1:${peer2.port}`,
      pairingCodeRef: `file:${peer2StateFile}`,
      orcadUserData: peer2UserData,
      platform: process.platform,
      defaultCwd: SANDBOX_DIR,
      notes: 'Phase 2 Part 2B isolated second headless orcad live interop',
    });
    if (!peerAddRes.ok) {
      throw new Error(`peer add failed: ${JSON.stringify(peerAddRes)}`);
    }

    const peerTopoRes = await peerBridge.orca_mesh_topology({ includeOrcaEnvs: false });
    const peer2Node = (peerTopoRes.nodes || []).find((n) => n.node === 'peer2-orcad');
    if (!peerTopoRes.ok || !peer2Node?.online || !peer2Node?.orcaCliVerified) {
      throw new Error(`peer2-orcad mesh topology probe failed: ${JSON.stringify(peerTopoRes)}`);
    }
    log(`peer2-orcad WS mesh probe PASS | latencyMs=${peer2Node.latencyMs} method=${peer2Node.probeMethod}`);

    // Cross-node dispatch Target 1: real namiwork over peer2-orcad WebSocket PTY
    log('Dispatching cross-node Target 1 (namiwork) to peer2-orcad...');
    const peerNwRes = await peerBridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'namiwork',
      cwd: SANDBOX_DIR,
      readOnly: false,
      namiworkBin: NAMIWORK_BIN,
      timeoutSec: 120,
      prompt: '请只读查看当前沙箱目录里的 release-metrics.mjs 和 audit-formatter.mjs（不要修改这两个文件），用一句简短中文确认两者均已就绪。',
    });
    if (!peerNwRes.ok || !peerNwRes.terminalHandle) {
      throw new Error(`peer2-orcad namiwork dispatch failed: ${JSON.stringify(peerNwRes)}`);
    }
    log(`peer2-orcad namiwork dispatch PASS | elapsedMs=${peerNwRes.elapsedMs} terminalHandle=${peerNwRes.terminalHandle}`);

    // Cross-node dispatch Target 2: real external agent (codex) in --read-only mode over peer2-orcad WebSocket PTY
    log('Dispatching cross-node Target 2 (codex --read-only) to peer2-orcad...');
    const peerCodexRes = await peerBridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'codex',
      cwd: SANDBOX_DIR,
      readOnly: true,
      agentBin: CODEX_BIN,
      timeoutSec: 120,
      prompt: 'Read release-metrics.mjs in read-only mode without creating or editing any files. Reply with ONLY one JSON line: {"ok":true,"exports":["percentile","summarizeLatency","computeNodeHealth"],"summary":"peer2 codex read-only ok"}',
    });
    if (!peerCodexRes.ok || !peerCodexRes.terminalHandle || !peerCodexRes.integrity?.unchanged) {
      throw new Error(`peer2-orcad codex dispatch failed: ${JSON.stringify(peerCodexRes)}`);
    }
    log(
      `peer2-orcad codex --read-only dispatch PASS | elapsedMs=${peerCodexRes.elapsedMs} unchanged=${peerCodexRes.integrity.unchanged}`
    );

    // Cross-node background dispatch + <=5s peer stop
    log('Testing cross-node <=5s peer stop on peer2-orcad...');
    const peerBgRes = await peerBridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'sleep-test',
      cwd: SANDBOX_DIR,
      prompt: 'phase2 live cross-node stop test',
      background: true,
    });
    if (!peerBgRes.ok || !peerBgRes.terminalHandle) {
      throw new Error(`peer2-orcad background dispatch failed: ${JSON.stringify(peerBgRes)}`);
    }

    const peerStopTaskRes = await peerBridge.nami_peer_stop({
      bridgeRunId: peerBgRes.bridgeRunId,
      maxWaitMs: 4500,
    });
    if (!peerStopTaskRes.ok || !peerStopTaskRes.stopped || peerStopTaskRes.elapsedMs > 5000) {
      throw new Error(`peer2-orcad peer stop failed: ${JSON.stringify(peerStopTaskRes)}`);
    }
    log(`peer2-orcad peer stop PASS | elapsedMs=${peerStopTaskRes.elapsedMs} status=${peerStopTaskRes.status}`);

    // Cleanly stop second isolated orcad and verify 0 orphans
    peer2StopRes = await stopDaemon(peer2DaemonOpts);
    if (!peer2StopRes.ok || !peer2StopRes.stopped || peer2StopRes.orphanCount !== 0 || isProcessAlive(peer2.pid)) {
      throw new Error(`peer2-orcad teardown failed: ${JSON.stringify(peer2StopRes)}`);
    }
    log(`peer2-orcad teardown PASS | elapsedMs=${peer2StopRes.elapsedMs} orphans=${peer2StopRes.orphanCount}`);

    dualOrcadReport = {
      ok: true,
      isolatedDaemon: {
        pid: peer2.pid,
        port: peer2.port,
        mainOrcaPort: MAIN_ORCA_PORT,
        isolatedFromMainOrca: peer2.isolatedFromMainOrca,
        stateFileMode: peer2.stateFileMode,
        peersFileMode: peerAddRes.peersFileMode,
        version: peer2.version || null,
      },
      meshProbe: {
        online: peer2Node.online,
        latencyMs: peer2Node.latencyMs,
        orcaCliVerified: peer2Node.orcaCliVerified,
        probeMethod: peer2Node.probeMethod,
        agentCount: Array.isArray(peer2Node.agents) ? peer2Node.agents.length : 0,
      },
      dispatches: {
        namiwork: {
          ok: peerNwRes.ok,
          bridgeRunId: peerNwRes.bridgeRunId,
          status: peerNwRes.status,
          terminalHandle: peerNwRes.terminalHandle,
          elapsedMs: peerNwRes.elapsedMs,
          sessionId: peerNwRes.sessionId || null,
          modelMeta: peerNwRes.modelMeta || null,
          summary: sanitizeString(String(peerNwRes.message || '').slice(0, 220)),
        },
        codexReadOnly: {
          ok: peerCodexRes.ok,
          bridgeRunId: peerCodexRes.bridgeRunId,
          status: peerCodexRes.status,
          terminalHandle: peerCodexRes.terminalHandle,
          elapsedMs: peerCodexRes.elapsedMs,
          readOnlyEnforced: Boolean(peerCodexRes.integrity?.readOnlyEnforced),
          unchanged: Boolean(peerCodexRes.integrity?.unchanged),
          summary: sanitizeString(String(peerCodexRes.message || '').slice(0, 220)),
        },
      },
      peerStop: {
        ok: peerStopTaskRes.ok,
        bridgeRunId: peerBgRes.bridgeRunId,
        stopped: peerStopTaskRes.stopped,
        elapsedMs: peerStopTaskRes.elapsedMs,
        within5s: peerStopTaskRes.elapsedMs <= 5000,
        status: peerStopTaskRes.status,
      },
      teardown: {
        ok: peer2StopRes.ok,
        stopped: peer2StopRes.stopped,
        elapsedMs: peer2StopRes.elapsedMs,
        orphanCount: peer2StopRes.orphanCount,
        pidAliveAfterStop: isProcessAlive(peer2.pid),
      },
    };
  } finally {
    if (peer2 && (!peer2StopRes || !peer2StopRes.stopped)) {
      await stopDaemon(peer2DaemonOpts).catch(() => {});
    }
    fs.rmSync(peer2TempRoot, { recursive: true, force: true });
  }

  // Verify main Orca.app & production plugin daemon untouched
  const mainOrcaAfter = await inspectMainOrcaProcess();
  const prodDaemonAfter = readDaemonStateRaw();
  const mainOrcaUntouched = mainOrcaAfter.mainOrcaPid === mainOrcaBefore.mainOrcaPid;
  const prodDaemonUntouched =
    !prodDaemonBefore?.running || prodDaemonAfter?.pid === prodDaemonBefore.pid;

  if (!mainOrcaUntouched || !prodDaemonUntouched) {
    throw new Error(
      `Host daemon safety check failed: mainOrcaUntouched=${mainOrcaUntouched}, prodDaemonUntouched=${prodDaemonUntouched}`
    );
  }

  // =========================================================================
  // PART 3: PERSIST COMPOSITE 3-AGENT COLLAB BATCH RECORD TO LEDGER (LATEST)
  // =========================================================================
  const collabBatchId = newBridgeRunId('collab');
  const totalCollabMs =
    (Number(agent1Res.elapsedMs) || 0) +
    (Number(agent2Res.elapsedMs) || 0) +
    (Number(agent3Res.elapsedMs) || 0);

  const w1 = Math.max(15, Math.round(((agent1Res.elapsedMs || 1) / Math.max(totalCollabMs, 1)) * 100));
  const w2 = Math.max(15, Math.round(((agent2Res.elapsedMs || 1) / Math.max(totalCollabMs, 1)) * 100));
  const s2 = Math.min(70, w1);
  const s3 = Math.min(84, s2 + w2);
  const w3 = Math.max(14, 100 - s3);

  const agent2ActualModel = agent2Res.modelMeta?.actual || agent2Id;
  const agent2RequestedModel = agent2Res.modelMeta?.requested || agent2ActualModel;
  const agent2ZeroDeg =
    typeof agent2Res.modelMeta?.zeroDegradation === 'boolean'
      ? agent2Res.modelMeta.zeroDegradation
      : agent2RequestedModel === agent2ActualModel;

  const collabParticipants = [
    {
      node: 'local',
      agent: 'codex',
      profileId: 'codex',
      displayName: 'Codex',
      role: '主创构建',
      status: agent1Res.status,
      bridgeRunId: agent1Res.bridgeRunId,
      dispatchId: agent1Res.dispatchId || null,
      requestedModel: 'codex',
      actualModel: 'codex',
      fallbackUsed: false,
      zeroDegradation: true,
      elapsedMs: agent1Res.elapsedMs,
      startPct: 0,
      widthPct: w1,
      summary: sanitizeString(
        String(agent1Res.message || '在沙箱内生成 release-metrics.mjs（节点健康度与延迟分位数 ESM 模块）。').slice(0, 240)
      ),
      artifacts: [
        {
          name: 'release-metrics.mjs',
          path: metricsInfo.path,
          bytes: metricsInfo.bytes,
          sha256: metricsInfo.sha256,
          sha256Short: metricsInfo.sha256.slice(0, 12),
          unchanged: true,
        },
      ],
      qa: { verdict: 'PASS', issues: 0 },
    },
    {
      node: 'local',
      agent: agent2Id,
      profileId: agent2Id === 'namiwork' ? 'nami-pro' : agent2Id,
      displayName: agent2DisplayName,
      role: '并行模块实现',
      status: agent2Res.status,
      bridgeRunId: agent2Res.bridgeRunId,
      dispatchId: agent2Res.dispatchId || agent2Res.sessionId || null,
      requestedModel: agent2RequestedModel,
      actualModel: agent2ActualModel,
      fallbackUsed: Boolean(agent2Res.modelMeta?.fallback_used),
      zeroDegradation: agent2ZeroDeg,
      elapsedMs: agent2Res.elapsedMs,
      startPct: s2,
      widthPct: Math.min(100 - s2, w2),
      summary: sanitizeString(
        String(
          agent2Res.message ||
            `在沙箱内生成互补模块 audit-formatter.mjs，并通过 ESM 联调冒烟测试。`
        ).slice(0, 240)
      ),
      artifacts: [
        {
          name: 'audit-formatter.mjs',
          path: formatterInfo.path,
          bytes: formatterInfo.bytes,
          sha256: formatterInfo.sha256,
          sha256Short: formatterInfo.sha256.slice(0, 12),
          unchanged: true,
        },
      ],
      qa: { verdict: 'PASS', issues: 0 },
    },
    {
      node: 'local',
      agent: 'antigravity',
      profileId: 'antigravity',
      displayName: 'Antigravity',
      role: '独立只读质检',
      status: agent3Res.status,
      bridgeRunId: agent3Res.bridgeRunId,
      dispatchId: agent3Res.dispatchId || null,
      requestedModel: 'antigravity',
      actualModel: 'antigravity',
      fallbackUsed: false,
      zeroDegradation: true,
      elapsedMs: agent3Res.elapsedMs,
      startPct: s3,
      widthPct: w3,
      summary: sanitizeString(
        String(
          checkerParsed.summary ||
            `独立只读审查全部沙箱模块通过（PASS），审查前后全目录 SHA-256 严格一致（unchanged=true）。`
        ).slice(0, 240)
      ),
      artifacts: [
        {
          name: 'release-metrics.mjs',
          path: metricsInfo.path,
          bytes: metricsInfo.bytes,
          sha256: metricsInfo.sha256,
          sha256Short: metricsInfo.sha256.slice(0, 12),
          unchanged: dirComparison.unchanged,
        },
        {
          name: 'audit-formatter.mjs',
          path: formatterInfo.path,
          bytes: formatterInfo.bytes,
          sha256: formatterInfo.sha256,
          sha256Short: formatterInfo.sha256.slice(0, 12),
          unchanged: dirComparison.unchanged,
        },
      ],
      qa: {
        verdict: checkerParsed.verdict,
        issues: Array.isArray(checkerParsed.issues) ? checkerParsed.issues.length : 0,
      },
    },
  ];

  bridge.ledger.save(
    sanitizeData({
      bridgeRunId: collabBatchId,
      type: 'multi-agent-collab',
      mode: '3-agent-build-and-readonly-audit',
      title: `Phase 2 真机 3-Agent 协同 · codex + ${agent2Id} + antigravity`,
      node: 'local',
      workspace: SANDBOX_DIR,
      status: 'completed',
      verdict: 'PASS',
      createdAt: runStartedAt,
      totalElapsedMs: totalCollabMs,
      participants: collabParticipants,
      integrity: {
        readOnlyEnforced: true,
        unchanged: dirComparison.unchanged,
        tamperDetected: dirComparison.tamperDetected,
        beforeAggregateSha256: dirComparison.beforeAggregateSha256,
        afterAggregateSha256: dirComparison.afterAggregateSha256,
        fileCountBefore: dirComparison.fileCountBefore,
        fileCountAfter: dirComparison.fileCountAfter,
      },
      artifacts: [metricsInfo, formatterInfo],
    })
  );

  // Build final sanitized E2E summary JSON
  const summaryPayload = sanitizeData({
    schemaVersion: '2.0.0',
    runStartedAt,
    completedAt: new Date().toISOString(),
    sandboxDir: SANDBOX_DIR,
    collabBatchId,
    hostDaemonSafety: {
      mainOrcaPidBefore: mainOrcaBefore.mainOrcaPid,
      mainOrcaPidAfter: mainOrcaAfter.mainOrcaPid,
      mainOrcaUntouched,
      prodDaemonUntouched,
    },
    localMultiAgentCollab: {
      distinctRealAgents: ['codex', agent2Id, 'antigravity'],
      totalElapsedMs: totalCollabMs,
      cursorProbe,
      agent2FallbackNote,
      esmSmokeCheck: smokeResult,
      participants: collabParticipants,
      readOnlyAuditIntegrity: {
        verified: dirComparison.verified,
        unchanged: dirComparison.unchanged,
        tamperDetected: dirComparison.tamperDetected,
        beforeAggregateSha256: dirComparison.beforeAggregateSha256,
        afterAggregateSha256: dirComparison.afterAggregateSha256,
        fileCountBefore: dirComparison.fileCountBefore,
        fileCountAfter: dirComparison.fileCountAfter,
        addedFiles: dirComparison.addedFiles,
        removedFiles: dirComparison.removedFiles,
        modifiedFiles: dirComparison.modifiedFiles,
        fileHashes: afterDirSnapshot.files,
      },
      antigravityAudit: checkerParsed,
    },
    crossNodeInterop: {
      meshStatus: {
        ok: meshCli.parsed.ok,
        summary: meshCli.parsed.summary,
        nodes: (meshCli.parsed.nodes || []).map((n) => ({
          node: n.node,
          source: n.source,
          online: n.online,
          platform: n.platform,
          latencyMs: n.latencyMs,
          probeMethod: n.probeMethod,
          repoCount: n.repoCount,
          readyAgents: (n.agents || []).filter((a) => a.status === 'ready').map((a) => a.id),
          namiworkReady: Boolean(n.namiwork?.ready),
          namiworkSessions: n.namiwork?.sessionCount ?? null,
        })),
      },
      peerHistory: {
        ok: historyCli.parsed.ok,
        node: historyCli.parsed.node,
        limit: historyCli.parsed.limit,
        count: historyCli.parsed.count,
        totalMatched: historyCli.parsed.totalMatched,
        nodesQueried: historyCli.parsed.nodesQueried,
        sources: historyCli.parsed.sources,
        credentialsRedacted: Boolean(historyCli.parsed.credentialsRedacted),
      },
      dualOrcad: dualOrcadReport,
    },
    credentialsRedacted: true,
  });

  const serialized = JSON.stringify(summaryPayload, null, 2) + '\n';
  const leakCheck = containsSensitiveLeak(serialized);
  if (leakCheck.leaked) {
    throw new Error(`Refusing to write phase2_e2e_summary.json due to secret leak: ${leakCheck.reasons.join(', ')}`);
  }
  for (const secret of [...prodSecrets, ...peer2Secrets]) {
    if (secret && serialized.includes(secret)) {
      throw new Error('Refusing to write phase2_e2e_summary.json: raw daemon secret detected!');
    }
  }

  fs.writeFileSync(SUMMARY_PATH, serialized, 'utf8');
  log(`All Phase 2 Live E2E checks PASSED! Summary written to ${SUMMARY_PATH}`);
  console.log(
    JSON.stringify(
      {
        ok: true,
        summaryPath: SUMMARY_PATH,
        collabBatchId,
        distinctRealAgents: summaryPayload.localMultiAgentCollab.distinctRealAgents,
        readOnlyUnchanged: summaryPayload.localMultiAgentCollab.readOnlyAuditIntegrity.unchanged,
        meshSummary: summaryPayload.crossNodeInterop.meshStatus.summary,
        dualOrcadPort: dualOrcadReport.isolatedDaemon.port,
        dualOrcadStopMs: dualOrcadReport.peerStop.elapsedMs,
        dualOrcadOrphans: dualOrcadReport.teardown.orphanCount,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error('[phase2-live-e2e] FATAL:', err?.stack || err?.message || err);
  process.exit(1);
});
