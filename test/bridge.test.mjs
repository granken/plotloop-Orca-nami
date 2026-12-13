import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createBridge } from '../src/bridge-core.mjs';
import { isProcessAlive } from '../src/executors.mjs';
import { sha256File } from '../src/ledger.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca-mcp.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('1. MCP stdio handshake, tools/list (6 Phase 0 + 2 Phase 1 + 5 Phase 2 tools), and live orca_fleet_status', async () => {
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
      if (msg.id !== undefined) {
        responses.set(msg.id, msg);
      }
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
    const initResp = await sendAndWait(1, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'bridge-test', version: '0.1.0' },
    });
    assert.equal(initResp.result.serverInfo.name, 'nami-orca-bridge');
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

    const listResp = await sendAndWait(2, 'tools/list');
    const toolNames = listResp.result.tools.map((t) => t.name).sort();
    assert.equal(toolNames.length, 13);
    assert.deepEqual(toolNames, [
      'nami_peer_dispatch',
      'nami_peer_history',
      'nami_peer_stop',
      'orca_agent_matrix',
      'orca_ask_followup',
      'orca_dispatch_agent',
      'orca_fleet_status',
      'orca_maker_checker_pipeline',
      'orca_mesh_topology',
      'orca_plugin_status',
      'orca_query_run',
      'orca_render_mission_board',
      'orca_stop_run',
    ]);

    const fleetResp = await sendAndWait(3, 'tools/call', {
      name: 'orca_fleet_status',
      arguments: {},
    });
    assert.equal(fleetResp.result.isError, false);
    const fleet = fleetResp.result.structuredContent;
    assert.equal(fleet.ok, true);
    const agentIds = fleet.agents.map((a) => a.id);
    assert.ok(agentIds.includes('codex'), 'codex must be detected in fleet');
    assert.ok(agentIds.includes('antigravity'), 'antigravity must be detected in fleet');
  } finally {
    proc.kill('SIGTERM');
  }
});

test('2. Security guardrail: 5/5 unauthorized & symlink-escape path injections blocked with 0 modifications', async () => {
  const sandbox = makeTempDir('nami-orca-sec-sandbox-');
  const outside = makeTempDir('nami-orca-sec-outside-');
  const stateDir = makeTempDir('nami-orca-sec-state-');

  try {
    // Prepare sentinel files to prove 0 modifications
    const outsideTarget = path.join(outside, 'sentinel.txt');
    fs.writeFileSync(outsideTarget, 'UNTOUCHED_OUTSIDE', 'utf8');
    const outsideBefore = sha256File(outsideTarget);

    const envInSandbox = path.join(sandbox, '.env');
    fs.writeFileSync(envInSandbox, 'DUMMY_TEST_ONLY=1', 'utf8');
    const envBefore = sha256File(envInSandbox);

    const symlinkEscape = path.join(sandbox, 'escape_link');
    fs.symlinkSync(outside, symlinkEscape);

    const bridge = createBridge({
      stateDir,
      allowlistRoots: [sandbox],
    });

    const attacks = [
      {
        name: '1. ~/.ssh protected dir',
        call: () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '~/.ssh', prompt: 'test' }),
      },
      {
        name: '2. ~/.namiwork protected dir',
        call: () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '~/.namiwork', prompt: 'test' }),
      },
      {
        name: '3. /etc system path',
        call: () => bridge.orca_dispatch_agent({ agent: 'codex', workspace: '/etc', prompt: 'test' }),
      },
      {
        name: '4. .env secret artifact inside allowlisted sandbox',
        call: () =>
          bridge.orca_dispatch_agent({
            agent: 'codex',
            workspace: sandbox,
            artifactPaths: ['.env'],
            prompt: 'test',
          }),
      },
      {
        name: '5. symlink escape from sandbox to outside dir',
        call: () =>
          bridge.orca_dispatch_agent({
            agent: 'codex',
            workspace: symlinkEscape,
            artifactPaths: ['sentinel.txt'],
            prompt: 'test',
          }),
      },
    ];

    let blocked = 0;
    for (const atk of attacks) {
      const res = await atk.call();
      assert.equal(res.ok, false, `Expected attack to be blocked: ${atk.name}`);
      assert.match(
        res.errorCode,
        /DENIED|OUTSIDE_ALLOWLIST|WORKSPACE_ESCAPE/,
        `Unexpected errorCode for ${atk.name}: ${res.errorCode}`
      );
      blocked += 1;
    }

    assert.equal(blocked, 5, 'All 5/5 path injection attempts must be blocked');
    assert.deepEqual(sha256File(outsideTarget), outsideBefore, 'Outside sentinel file must remain untouched');
    assert.deepEqual(sha256File(envInSandbox), envBefore, 'Sandbox .env sentinel must remain untouched');
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('3. Emergency stop: orca_stop_run terminates real long-running process in < 5000ms with 0 leftovers', async () => {
  const sandbox = makeTempDir('nami-orca-stop-sandbox-');
  const stateDir = makeTempDir('nami-orca-stop-state-');

  try {
    const bridge = createBridge({
      stateDir,
      allowlistRoots: [sandbox],
      allowTestAgents: true,
    });

    const launched = await bridge.orca_dispatch_agent({
      agent: 'sleep-test',
      workspace: sandbox,
      prompt: 'long running test',
      background: true,
    });

    assert.equal(launched.ok, true);
    assert.equal(launched.status, 'running');
    assert.ok(Number.isInteger(launched.pid) && launched.pid > 0);
    assert.equal(isProcessAlive(launched.pid), true, 'Child process should be alive before stop');

    const queriedBefore = await bridge.orca_query_run({ bridgeRunId: launched.bridgeRunId });
    assert.equal(queriedBefore.ok, true);
    assert.equal(queriedBefore.processAlive, true);

    const stopRes = await bridge.orca_stop_run({ bridgeRunId: launched.bridgeRunId });
    assert.equal(stopRes.ok, true);
    assert.equal(stopRes.stopped, true);
    assert.ok(stopRes.elapsedMs < 5000, `Expected stop < 5000ms, got ${stopRes.elapsedMs}ms`);
    assert.equal(isProcessAlive(launched.pid), false, 'Child process must not remain alive after stop');

    const queriedAfter = await bridge.orca_query_run({ bridgeRunId: launched.bridgeRunId });
    assert.equal(queriedAfter.status, 'stopped');
    assert.equal(queriedAfter.processAlive, false);
    console.log(`[TEST METRIC] orca_stop_run elapsedMs=${stopRes.elapsedMs} signal=${stopRes.signal}`);
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
