import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { CORE_AGENT_IDS, probeAgentMatrix } from '../src/agent-matrix.mjs';
import { createBridge } from '../src/bridge-core.mjs';
import { isProcessAlive } from '../src/executors.mjs';
import { sha256File } from '../src/ledger.mjs';
import {
  MAIN_ORCA_PORT,
  collectPrivateSecretAuditValues,
  inspectMainOrcaProcess,
} from '../src/orcad-daemon.mjs';
import {
  disablePlugin,
  enablePlugin,
  getPluginStatus,
  runPluginDoctor,
} from '../src/plugin-controller.mjs';
import { exportConsoleSnapshot } from '../scripts/export-console-snapshot.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca-mcp.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('1. Real headless orcad lifecycle: enable -> idempotent enable -> status -> doctor -> disable (<=3s) -> re-enable, 0600 perms & zero secret leaks', async () => {
  const tempRoot = makeTempDir('nami-orca-phase1-lifecycle-');
  const pluginDir = path.join(tempRoot, 'orca-driver');
  const ledgerDir = path.join(tempRoot, 'ledger');
  const skillTarget1 = path.join(tempRoot, 'skills-harness', 'nami-orca-orchestrator');
  const skillTarget2 = path.join(tempRoot, 'skills-user', 'nami-orca-orchestrator');
  const mcpBinTarget = path.join(tempRoot, 'bin', 'nami-orca-mcp');
  const cliBinTarget = path.join(tempRoot, 'bin', 'nami-orca');

  const pluginOpts = {
    pluginDir,
    ledgerDir,
    skillTargets: [skillTarget1, skillTarget2],
    mcpBinTarget,
    cliBinTarget,
  };

  const mainOrcaBefore = await inspectMainOrcaProcess();

  try {
    // 1. Initial enable
    const en1 = await enablePlugin(pluginOpts);
    assert.equal(en1.ok, true, `enablePlugin failed: ${JSON.stringify(en1)}`);
    assert.equal(en1.enabled, true);
    assert.equal(en1.daemon.running, true);
    assert.equal(en1.daemon.healthy, true);
    assert.ok(Number.isInteger(en1.daemon.pid) && en1.daemon.pid > 0);
    assert.ok(Number.isInteger(en1.daemon.port) && en1.daemon.port > 0);
    assert.notEqual(en1.daemon.port, MAIN_ORCA_PORT, 'Headless orcad must never bind main Orca port 6768');
    assert.equal(en1.daemon.isolatedFromMainOrca, true);
    assert.equal(en1.daemon.stateFileMode, '0600', 'daemon.json must be strictly 0600');
    assert.equal(en1.daemon.stateDirMode, '0700', 'state directory must be strictly 0700');
    assert.equal(fs.existsSync(path.join(pluginDir, 'plugin-manifest.json')), true);
    assert.equal(fs.lstatSync(skillTarget1).isSymbolicLink(), true);
    assert.equal(fs.lstatSync(skillTarget2).isSymbolicLink(), true);
    assert.equal(fs.lstatSync(mcpBinTarget).isSymbolicLink(), true);

    // 2. Idempotent second enable (must reuse running PID)
    const en2 = await enablePlugin(pluginOpts);
    assert.equal(en2.ok, true);
    assert.equal(en2.daemon.reused, true, 'Second enable must be idempotent and reuse existing daemon');
    assert.equal(en2.daemon.pid, en1.daemon.pid);
    assert.equal(en2.daemon.port, en1.daemon.port);

    // 3. Status & Doctor + strict zero secret leak audit
    const status = await getPluginStatus(pluginOpts);
    assert.equal(status.ok, true);
    assert.equal(status.enabled, true);
    assert.equal(status.daemon.running, true);
    assert.equal(status.daemon.healthy, true);
    assert.equal(status.daemon.stateFileMode, '0600');

    const doctor = await runPluginDoctor(pluginOpts);
    assert.equal(doctor.ok, true, `doctor checks failed: ${JSON.stringify(doctor.checks)}`);
    assert.equal(doctor.healthy, true);
    assert.equal(doctor.passCount, doctor.totalChecks);

    const privateSecrets = collectPrivateSecretAuditValues({ pluginDir });
    assert.ok(privateSecrets.length > 0, 'Expected real private credentials captured inside 0600 daemon.json');

    const publicPayloads = [
      ['enable1', JSON.stringify(en1)],
      ['enable2', JSON.stringify(en2)],
      ['status', JSON.stringify(status)],
      ['doctor', JSON.stringify(doctor)],
      [
        'stdoutLog',
        fs.existsSync(path.join(pluginDir, 'state', 'orcad.stdout.log'))
          ? fs.readFileSync(path.join(pluginDir, 'state', 'orcad.stdout.log'), 'utf8')
          : '',
      ],
    ];
    for (const [label, text] of publicPayloads) {
      for (const secret of privateSecrets) {
        assert.equal(
          text.includes(secret),
          false,
          `Secret leaked into public payload "${label}"`
        );
      }
    }

    // 4. Export sanitized console snapshot against this isolated live daemon and verify zero leaks
    const snapshotHtmlPath = path.join(tempRoot, 'console.live.html');
    const snapRes = await exportConsoleSnapshot({
      ...pluginOpts,
      outputPath: snapshotHtmlPath,
    });
    assert.equal(snapRes.ok, true);
    assert.equal(snapRes.leakedSecrets, 0);
    const renderedHtml = fs.readFileSync(snapshotHtmlPath, 'utf8');
    assert.equal(/https?:\/\/[^\s"'<>]+(?:cdn|unpkg|jsdelivr|googleapis|cloudflare)/i.test(renderedHtml), false);
    for (const secret of privateSecrets) {
      assert.equal(renderedHtml.includes(secret), false, 'Secret leaked into console HTML snapshot');
    }

    // 5. Disable (must stop <= 3000ms, 0 orphans, remove skill symlinks)
    const dis = await disablePlugin(pluginOpts);
    assert.equal(dis.ok, true, `disablePlugin failed: ${JSON.stringify(dis)}`);
    assert.equal(dis.enabled, false);
    assert.equal(dis.daemonStop.stopped, true);
    assert.ok(
      dis.daemonStop.elapsedMs <= 3000,
      `Expected orcad stop <= 3000ms, got ${dis.daemonStop.elapsedMs}ms`
    );
    assert.equal(dis.orphanCount, 0, 'Expected 0 orphan headless orcad processes after disable');
    assert.equal(isProcessAlive(en1.daemon.pid), false, 'Headless orcad PID must not remain alive');
    assert.equal(fs.existsSync(skillTarget1), false, 'Skill symlink #1 must be removed on disable');
    assert.equal(fs.existsSync(skillTarget2), false, 'Skill symlink #2 must be removed on disable');

    // 6. Re-enable cleanly after disable
    const en3 = await enablePlugin(pluginOpts);
    assert.equal(en3.ok, true);
    assert.equal(en3.enabled, true);
    assert.equal(en3.daemon.running, true);
    assert.equal(en3.daemon.healthy, true);
    assert.notEqual(en3.daemon.port, MAIN_ORCA_PORT);

    console.log(
      `[PHASE1 METRIC] orcad enable/disable/re-enable PASS | port1=${en1.daemon.port} port3=${en3.daemon.port} stopMs=${dis.daemonStop.elapsedMs} auditedSecrets=${privateSecrets.length} leaked=0`
    );
  } finally {
    await disablePlugin(pluginOpts).catch(() => {});
    const mainOrcaAfter = await inspectMainOrcaProcess();
    assert.equal(
      mainOrcaAfter.mainOrcaPid,
      mainOrcaBefore.mainOrcaPid,
      'Main Orca.app PID must remain completely untouched'
    );
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2. 4 Core Agents 4/4 auto-detection matrix + MCP orca_agent_matrix & orca_plugin_status', async () => {
  const matrix = await probeAgentMatrix();
  assert.equal(matrix.ok, true);
  assert.equal(matrix.totalCoreAgents, 4);
  assert.equal(matrix.identifiedCount, 4);
  assert.equal(matrix.identificationRate, 1);
  assert.equal(matrix.identificationRatePct, '100%');

  const ids = matrix.agents.map((a) => a.id);
  assert.deepEqual(ids, CORE_AGENT_IDS);

  const validStatuses = new Set(['ready', 'installed_unauthenticated', 'not_installed']);
  for (const agent of matrix.agents) {
    assert.ok(validStatuses.has(agent.status), `Invalid status for ${agent.id}: ${agent.status}`);
    assert.ok(Array.isArray(agent.capabilities) && agent.capabilities.length > 0);
    if (agent.installed) {
      assert.ok(agent.binaryPath && fs.existsSync(agent.binaryPath), `${agent.id} binaryPath must exist`);
      assert.ok(agent.version, `${agent.id} installed agent must report version`);
    }
  }

  // Verify MCP stdio calls for orca_agent_matrix and orca_plugin_status
  const proc = spawn(process.execPath, [MCP_BIN], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const responses = new Map();
  let buf = '';
  proc.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined) responses.set(msg.id, msg);
    }
  });

  const sendAndWait = async (id, method, params = {}) => {
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    const deadline = Date.now() + 15000;
    while (Date.now() < deadline) {
      if (responses.has(id)) return responses.get(id);
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error(`Timed out waiting for MCP response id=${id} method=${method}`);
  };

  try {
    await sendAndWait(1, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'phase1-test', version: '0.2.0' },
    });
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

    const matrixResp = await sendAndWait(2, 'tools/call', {
      name: 'orca_agent_matrix',
      arguments: {},
    });
    assert.equal(matrixResp.result.isError, false);
    assert.equal(matrixResp.result.structuredContent.identifiedCount, 4);
    assert.equal(matrixResp.result.structuredContent.identificationRatePct, '100%');

    const pluginResp = await sendAndWait(3, 'tools/call', {
      name: 'orca_plugin_status',
      arguments: {},
    });
    assert.equal(pluginResp.result.isError, false);
    assert.equal(pluginResp.result.structuredContent.pluginId, 'orca-driver');
    assert.equal(pluginResp.result.structuredContent.security.credentialsRedacted, true);
  } finally {
    proc.kill('SIGTERM');
  }

  console.log(
    `[PHASE1 METRIC] 4/4 Agent Matrix PASS | identified=${matrix.identifiedCount}/4 ready=${matrix.readyCount}/4 (${matrix.agents.map((a) => `${a.id}:${a.status}`).join(', ')})`
  );
});

test('3. Unified streaming events (queued -> running -> progress -> completed / cancelled), SHA-256 read-only integrity, <=5s stop, and 5/5 path guardrails', async () => {
  const sandbox = makeTempDir('nami-orca-p1-sandbox-');
  const outside = makeTempDir('nami-orca-p1-outside-');
  const stateDir = makeTempDir('nami-orca-p1-state-');

  try {
    const sampleFile = path.join(sandbox, 'artifact.txt');
    fs.writeFileSync(sampleFile, 'PHASE1_INTEGRITY_SENTINEL', 'utf8');
    const beforeHash = sha256File(sampleFile);

    const outsideSentinel = path.join(outside, 'secret.txt');
    fs.writeFileSync(outsideSentinel, 'DO_NOT_TOUCH', 'utf8');
    const escapeLink = path.join(sandbox, 'symlink_escape');
    fs.symlinkSync(outside, escapeLink);

    const envFile = path.join(sandbox, '.env');
    fs.writeFileSync(envFile, 'TEST_KEY=0', 'utf8');

    const bridge = createBridge({
      stateDir,
      allowlistRoots: [sandbox],
      allowTestAgents: true,
    });

    // A. Streaming completion + read-only SHA-256 verification
    const runCompleted = await bridge.orca_dispatch_agent({
      agent: 'mock-stream-test',
      workspace: sandbox,
      prompt: 'verify unified event stream',
      readOnly: true,
      artifactPaths: ['artifact.txt'],
    });
    assert.equal(runCompleted.ok, true);
    assert.equal(runCompleted.status, 'completed');
    assert.equal(runCompleted.dispatchId, 'mock_sess_001');
    assert.equal(runCompleted.integrity.unchanged, true);
    assert.equal(runCompleted.integrity.tamperDetected, false);
    assert.deepEqual(sha256File(sampleFile), beforeHash);

    const completedTypes = runCompleted.events.map((e) => e.type);
    assert.equal(completedTypes[0], 'queued');
    assert.equal(completedTypes[1], 'running');
    assert.ok(completedTypes.includes('progress'), `Expected progress event, got ${JSON.stringify(completedTypes)}`);
    assert.equal(completedTypes[completedTypes.length - 1], 'completed');

    // B. Background dispatch + <= 5s emergency cancellation with cancelled event
    const runBg = await bridge.orca_dispatch_agent({
      agent: 'sleep-test',
      workspace: sandbox,
      prompt: 'long task for emergency stop',
      background: true,
    });
    assert.equal(runBg.ok, true);
    assert.equal(runBg.status, 'running');
    assert.equal(isProcessAlive(runBg.pid), true);

    const stopped = await bridge.orca_stop_run({ bridgeRunId: runBg.bridgeRunId });
    assert.equal(stopped.ok, true);
    assert.equal(stopped.stopped, true);
    assert.ok(stopped.elapsedMs <= 5000, `Expected <=5000ms stop, got ${stopped.elapsedMs}ms`);
    assert.equal(isProcessAlive(runBg.pid), false);
    const stopEventTypes = stopped.events.map((e) => e.type);
    assert.equal(stopEventTypes[0], 'queued');
    assert.equal(stopEventTypes[1], 'running');
    assert.equal(stopEventTypes[stopEventTypes.length - 1], 'cancelled');

    // C. 5/5 unauthorized path & symlink escape injections blocked
    const attacks = [
      () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '~/.ssh', prompt: 'x' }),
      () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '~/.namiwork', prompt: 'x' }),
      () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '/etc', prompt: 'x' }),
      () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: sandbox, artifactPaths: ['.env'], prompt: 'x' }),
      () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: escapeLink, artifactPaths: ['secret.txt'], prompt: 'x' }),
    ];
    let blocked = 0;
    for (const atk of attacks) {
      const res = await atk();
      assert.equal(res.ok, false);
      assert.match(res.errorCode, /DENIED|OUTSIDE_ALLOWLIST|WORKSPACE_ESCAPE/);
      blocked += 1;
    }
    assert.equal(blocked, 5);

    console.log(
      `[PHASE1 METRIC] Stream Events + 5/5 Guardrails + Stop PASS | completedEvents=${completedTypes.join('->')} stopMs=${stopped.elapsedMs}`
    );
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
