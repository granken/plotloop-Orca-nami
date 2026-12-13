import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { dispatchUnifiedStream } from '../src/agent-matrix.mjs';
import { createBridge } from '../src/bridge-core.mjs';
import { resolveCrossPlatformSpawn, spawnAgentRun, terminateProcessTree, getProcessStartTime, isProcessGroupAlive } from '../src/executors.mjs';
import { RunLedger, sha256ArtifactNoFollow } from '../src/ledger.mjs';
import { buildSyntheticDemoBoardData, collectMissionBoardData, renderMissionBoard } from '../src/mission-board.mjs';
import { getDaemonStatus, getOctalMode, scrubSecrets } from '../src/orcad-daemon.mjs';
import { readPeersStoreRaw } from '../src/mesh-manager.mjs';
import { resolveOrcaBin } from '../src/orca-installation.mjs';
import { readBoundTerminal, readCreatedTerminalHandle, readTerminalRows, remoteTerminalClosed } from '../src/orca-terminal-evidence.mjs';
import { enablePlugin } from '../src/plugin-controller.mjs';
import {
  buildRemoteShellCommand,
  compareDirectorySnapshots,
  dispatchPeerTask,
  snapshotDirectoryHashes,
  stopPeerTask,
} from '../src/peer-dispatch.mjs';
import {
  SecurityError,
  containsSensitiveLeak,
  encodePowerShellCommand,
  encodePowerShellDispatchCommand,
  encodeWindowsBatchPath,
  getAllowlistRoots,
  sanitizeData,
} from '../src/security.mjs';
import { exportConsoleSnapshot } from '../scripts/export-console-snapshot.mjs';
import { isManagedWindowsLauncher, renderWindowsLauncher } from '../src/windows-launcher.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MCP_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca-mcp.mjs');
const INSTALL_SCRIPT = path.join(REPO_ROOT, 'scripts', 'install.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function linkFileIfSupported(source, target) {
  try { fs.symlinkSync(source, target, 'file'); return true; }
  catch (error) {
    if (process.platform === 'win32' && ['EPERM', 'ENOSYS', 'ENOTSUP'].includes(error?.code)) return false;
    throw error;
  }
}

test('daemon file identities, closed launch admission, and detached timeout', async (t) => {
  const root = makeTempDir('nami-orca-settlement-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const stateDir = path.join(root, 'state');
  fs.mkdirSync(stateDir);
  const stateFile = path.join(stateDir, 'daemon.json');
  fs.writeFileSync(stateFile, '{}');
  fs.linkSync(stateFile, path.join(stateDir, 'orcad.stdout.log'));
  await assert.rejects(getDaemonStatus({ pluginDir: root, stateDir }), /distinct regular files/);
  assert.equal(fs.readFileSync(stateFile, 'utf8'), '{}');
  const foreign = path.join(root, 'plugin-manifest.json');
  fs.writeFileSync(foreign, '{"id":"unrelated"}');
  await assert.rejects(enablePlugin({ pluginDir: root, pluginStateDir: path.join(root, 'other-state') }), /unowned installed manifest/);
  assert.equal(fs.readFileSync(foreign, 'utf8'), '{"id":"unrelated"}');
  const boardData = buildSyntheticDemoBoardData();
  await assert.rejects(renderMissionBoard({ boardData, outPath: stateFile }), { code: 'INVALID_HTML_DESTINATION' });
  const unrelated = path.join(root, 'unrelated.html');
  fs.writeFileSync(unrelated, '<!DOCTYPE html><title>Local notes</title>');
  await assert.rejects(renderMissionBoard({ boardData, outPath: unrelated }), { code: 'UNOWNED_HTML_DESTINATION' });
  assert.equal(fs.readFileSync(unrelated, 'utf8'), '<!DOCTYPE html><title>Local notes</title>');

  const ledger = new RunLedger(path.join(root, 'ledger'));
  ledger.setLaunchAvailability(false);
  assert.throws(() => ledger.withLaunchAdmission(() => assert.fail('launch accepted while disabled')), { code: 'PLUGIN_LAUNCH_DISABLED' });
  ledger.setLaunchAvailability(true);
  assert.equal(ledger.withLaunchAdmission(() => 'accepted'), 'accepted');
  const cleanup = { stopped: true };
  assert.deepEqual(sanitizeData({ processCleanup: cleanup, checker: { processCleanup: cleanup } }), {
    processCleanup: { stopped: true }, checker: { processCleanup: { stopped: true } },
  });
  const pinned = path.join(root, 'pinned');
  const other = path.join(root, 'outside');
  fs.mkdirSync(pinned);
  fs.mkdirSync(other);
  fs.writeFileSync(path.join(other, 'outside.txt'), 'outside fixture');
  const baseline = await snapshotDirectoryHashes(pinned);
  fs.renameSync(pinned, pinned + '-held');
  fs.symlinkSync(other, pinned, process.platform === 'win32' ? 'junction' : 'dir');
  const changedRoot = await snapshotDirectoryHashes(pinned, 5000, baseline);
  assert.equal(changedRoot.incomplete, true);
  assert.deepEqual(changedRoot.skippedReasons, ['workspace_identity_changed']);
  assert.deepEqual(Object.keys(changedRoot.files), []);

  const nested = path.join(pinned + '-held', 'nested');
  fs.mkdirSync(nested);
  fs.linkSync(path.join(other, 'outside.txt'), path.join(nested, 'linked-content'));
  fs.writeFileSync(path.join(nested, '.env'), 'fixture-only');
  const partial = await snapshotDirectoryHashes(pinned + '-held');
  assert.equal(partial.incomplete, true);
  assert.ok(partial.skippedReasons.includes('hardlink_skipped'));
  assert.equal(Object.hasOwn(partial.files, 'nested/linked-content'), false);
  assert.equal(Object.hasOwn(partial.files, 'nested/.env'), false);
  assert.ok(partial.excludedPaths.includes('nested/.env'));
  assert.throws(() => sha256ArtifactNoFollow(path.join(nested, 'linked-content'), root, { allowlistRoots: [root] }), {
    code: 'INVALID_ARTIFACT_TYPE',
  });
  const oversize = path.join(nested, 'oversize.txt');
  fs.writeFileSync(oversize, '');
  fs.truncateSync(oversize, 512 * 1024 * 1024 + 1);
  assert.throws(() => sha256ArtifactNoFollow(oversize, root, { allowlistRoots: [root] }), { code: 'ARTIFACT_READ_LIMIT' });

  if (process.platform === 'win32') return;
  const run = await dispatchUnifiedStream({
    ledger, agent: 'sleep-test', workspace: root, background: true,
    timeoutSec: 1, allowTestAgents: true, allowlistRoots: [root],
  });
  assert.equal(run.ok, true);
  const deadline = Date.now() + 7000;
  while (ledger.get(run.bridgeRunId).status !== 'timeout' && Date.now() < deadline) await delay(50);
  const settled = ledger.get(run.bridgeRunId);
  assert.equal(settled.status, 'timeout');
  assert.equal(settled.processAlive, false);
  assert.equal(Boolean(settled.stopRequested), false);
  assert.ok(settled.events.some((event) => event.reason === 'execution_timeout'));
  const foreground = await dispatchPeerTask({
    ledger, target: 'namiwork', cwd: root, prompt: 'local process fixture',
    allowTestAgents: true, allowlistRoots: [root],
    testCommandOverride: [process.execPath, '-e', [
      "const {spawn} = require('node:child_process');",
      "const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], {stdio: 'ignore'});",
      'child.unref();',
      "console.log(JSON.stringify({status:'completed',final_answer:'fixture done'}));",
    ].join('\n')],
  });
  assert.equal(foreground.ok, true);
  assert.equal(foreground.processCleanup.stopped, true);
  assert.equal(isProcessGroupAlive(foreground.pgid), false);
});

test('readiness, current board evidence and Orca CLI identity fail closed', async (t) => {
  const response = (terminals) => ({ ok: true, data: { ok: true, result: { terminals } } });
  assert.equal(readTerminalRows(response([{ id: 'term:1' }, { handle: 'term:1' }])), null);
  assert.equal(readTerminalRows(response([{ handle: 'bad identifier' }])), null);
  assert.equal(readTerminalRows(response([{ handle: 'term:1', status: 1 }])), null);
  const valid = readTerminalRows(response([{ id: 'term:1', status: 'running' }]));
  assert.equal(remoteTerminalClosed(valid, 'term:1'), false);
  assert.equal(remoteTerminalClosed(valid, 'term:2'), true);
  const conflictingHandle = readTerminalRows(response([{ handle: 'other', id: 'term:1', status: 'running' }]));
  assert.equal(remoteTerminalClosed(conflictingHandle, 'term:1'), true);
  assert.equal(remoteTerminalClosed(conflictingHandle, 'other'), false);
  const envelope = { ok: true, data: { ok: true, result: { terminal: { handle: 'term:1', status: 'exited', exitCode: 0 } } } };
  assert.equal(readBoundTerminal(envelope, 'term:2'), null);
  assert.equal(readBoundTerminal({ ...envelope, data: { ok: true,
    result: { terminal: { handle: 'different', id: 'term:1', status: 'exited', exitCode: 0 } } } }, 'term:1'), null);
  assert.equal(readBoundTerminal(envelope, 'term:1').exitCode, 0);
  assert.equal(readCreatedTerminalHandle({ ...envelope, data: { ...envelope.data, ok: 'true' } }), null);

  const root = makeTempDir('nami-orca-board-evidence-');
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const relativeExecutable = path.relative(process.cwd(), process.execPath);
  assert.equal(resolveOrcaBin({ orcaBin: relativeExecutable }), fs.realpathSync(process.execPath));
  const source = path.join(root, "sample's CLI.mjs");
  const windowsLauncher = renderWindowsLauncher(source);
  assert.match(windowsLauncher, /UseShellExecute = \$false/);
  assert.ok(windowsLauncher.includes('sample\'\'s CLI.mjs'));
  assert.equal(isManagedWindowsLauncher(windowsLauncher, source, 'example.ps1'), true);
  assert.equal(isManagedWindowsLauncher(windowsLauncher, path.join(root, 'different.mjs'), 'example.ps1'), false);

  if (process.platform !== 'win32') {
    const shared = path.join(root, 'shared-state');
    fs.mkdirSync(shared, { mode: 0o700 });
    fs.chmodSync(shared, 0o777);
    assert.throws(() => new RunLedger(shared), { code: 'STATE_DIR_UNSAFE' });
    const privatePeerStore = path.join(root, 'peers.json');
    fs.writeFileSync(privatePeerStore, '{"peers":[]}', { mode: 0o644 });
    fs.chmodSync(privatePeerStore, 0o644);
    assert.throws(() => readPeersStoreRaw({ peersFile: privatePeerStore }), { code: 'STATE_FILE_UNSAFE' });
    fs.unlinkSync(privatePeerStore);
  }

  const ledger = new RunLedger(path.join(root, 'ledger'));
  ledger.save({ bridgeRunId: 'run_unverified', status: 'completed', integrity: { unchanged: true, verified: false } });
  ledger.save({ bridgeRunId: 'run_verified', status: 'completed', integrity: { unchanged: true, verified: true } });
  const localArtifact = path.join(root, 'local.txt');
  fs.writeFileSync(localArtifact, 'local example');
  const digest = sha256ArtifactNoFollow(localArtifact, root, { allowlistRoots: [root] });
  ledger.save({
    bridgeRunId: 'run_verified_artifact', status: 'completed', node: 'local', artifacts: [digest],
    integrity: { checks: [{
      path: digest.path, beforeSha256: digest.sha256, afterSha256: digest.sha256, verified: true, unchanged: true,
    }] },
  });
  ledger.save({
    bridgeRunId: 'run_remote_artifact', status: 'completed', node: 'sample-peer', peerSource: 'orca-env',
    terminalHandle: 'term:1', dispatchId: 'remote-session', workspace: root,
    artifacts: [{ path: localArtifact, locallyHashed: true, sha256: '0'.repeat(64) }],
  });
  const bridge = createBridge({ stateDir: ledger.stateDir, allowlistRoots: [root], autoRefreshBoard: false });
  const queried = await bridge.orca_query_run({ bridgeRunId: 'run_remote_artifact' });
  assert.equal(queried.artifacts[0].verified, false);
  assert.equal(queried.artifacts[0].currentSha256, undefined);
  const remoteFollowup = await bridge.orca_ask_followup({ bridgeRunId: 'run_remote_artifact', prompt: 'Read-only status.' });
  assert.equal(remoteFollowup.errorCode, 'REMOTE_FOLLOWUP_UNSUPPORTED');
  const boardData = await collectMissionBoardData({
    ledger, includeOrcaEnvs: false, probeRemoteNamiWork: false, peersFile: path.join(root, 'peers.json'),
    orcaBin: path.join(root, 'missing-orca'), namiworkBin: path.join(root, 'missing-namiwork'),
    namiworkSessionsDir: path.join(root, 'sessions'),
  });
  const recorded = (id) => boardData.batches.find((batch) => batch.batchId === id);
  assert.equal(recorded('run_unverified').integrityStatus, 'unverified');
  assert.equal(recorded('run_verified').integrityStatus, 'unchanged');
  assert.equal(recorded('run_verified_artifact').integrityStatus, 'unverified');
  assert.equal(recorded('run_verified_artifact').participants[0].artifacts[0].integrityStatus, 'unchanged');
  const board = path.join(root, 'mission-board.html');
  await renderMissionBoard({ boardData, outPath: board });
  await assert.rejects(execFileAsync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'verify-mission-board-cdp.mjs'), board], {
    env: { ...process.env, NAMI_ORCA_BOARD_RUN_ID: 'run_unverified', NAMI_ORCA_BOARD_RUN_STATUS: 'completed', NAMI_ORCA_BOARD_INTEGRITY: 'unchanged' },
  }), /does not contain the expected run, status and integrity evidence/);
});

test('1. MCP security: closed-schema validation rejects undeclared executable/outPath overrides and survives null/malformed frames', async () => {
  const tempRoot = makeTempDir('nami-orca-mcp-sec-');
  const stateDir = path.join(tempRoot, 'ledger');
  const pluginStateDir = path.join(tempRoot, 'plugin-state');
  const proc = spawn(process.execPath, [MCP_BIN], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: {
      ...process.env,
      NAMI_ORCA_STATE_DIR: stateDir,
      ORCA_DRIVER_STATE_DIR: pluginStateDir,
    },
  });

  const responses = [];
  const byId = new Map();
  let buf = '';
  proc.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      responses.push(msg);
      if (msg.id !== undefined && msg.id !== null) byId.set(msg.id, msg);
    }
  });

  const sendRaw = (line) => proc.stdin.write(`${line}\n`);
  const waitId = async (id) => {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      if (byId.has(id)) return byId.get(id);
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error(`Timeout waiting for MCP id=${id}`);
  };

  try {
    // Send hostile null frame & malformed JSON — server must respond with JSON-RPC error and stay alive
    sendRaw('null');
    sendRaw('{not-valid-json');
    sendRaw(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }));
    const init = await waitId(1);
    assert.equal(init.result.serverInfo.version, '0.3.1');
    assert.ok(responses.some((m) => m.error?.code === -32600), 'null frame must return -32600 without crashing');
    assert.ok(responses.some((m) => m.error?.code === -32700), 'malformed JSON must return -32700');

    // Reject prototype / unknown tool names
    sendRaw(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'toString', arguments: {} } }));
    const protoResp = await waitId(2);
    assert.equal(protoResp.error?.code, -32601);

    // P0-1: Reject undeclared namiworkBin override on orca_mesh_topology
    sendRaw(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'orca_mesh_topology', arguments: { namiworkBin: '/bin/sh' } },
      })
    );
    const r3 = await waitId(3);
    assert.equal(r3.result.isError, true);
    assert.equal(r3.result.structuredContent.errorCode, 'INVALID_TOOL_ARGUMENTS');

    // P0-1: Reject undeclared namiworkBin / agentBin on nami_peer_dispatch
    sendRaw(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'nami_peer_dispatch',
          arguments: { target: 'namiwork', prompt: 'hi', namiworkBin: '/bin/sh' },
        },
      })
    );
    const r4 = await waitId(4);
    assert.equal(r4.result.isError, true);
    assert.equal(r4.result.structuredContent.errorCode, 'INVALID_TOOL_ARGUMENTS');

    // P1-1: Reject arbitrary outPath on orca_render_mission_board
    sendRaw(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'orca_render_mission_board', arguments: { outPath: '/tmp/evil.html' } },
      })
    );
    const r5 = await waitId(5);
    assert.equal(r5.result.isError, true);
    assert.equal(r5.result.structuredContent.errorCode, 'INVALID_TOOL_ARGUMENTS');

    // Notification (no id) MUST NOT produce a response; wrong jsonrpc version returns -32600
    const beforeCount = responses.length;
    sendRaw(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }));
    sendRaw(JSON.stringify({ jsonrpc: '1.0', id: 7, method: 'ping' }));
    const r7 = await waitId(7);
    assert.equal(r7.error?.code, -32600);

    // Server still alive on ping and drains cleanly on EOF
    sendRaw(JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'ping' }));
    const r6 = await waitId(6);
    assert.deepEqual(r6.result, {});
    assert.equal(
      responses.slice(beforeCount).filter((m) => m.id === undefined).length,
      0,
      'ID-less notifications must not emit responses'
    );
  } finally {
    proc.kill('SIGTERM');
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2. P0-2 & P2-2: PowerShell encoding isolates typographic quotes as Base64 JSON and getAllowlistRoots uses path.delimiter', () => {
  const hostile = "a'b\u2018c\u2019d\u201Ae\u201Bf $(calc) `id`";
  const enc = encodePowerShellCommand(['namiwork', 'run', hostile]);
  assert.equal(enc.script.includes('\u2019'), false);
  assert.equal(enc.script.includes('$(calc)'), false);
  const b64 = enc.script.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/)[1];
  const parsed = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
  assert.equal(parsed.exe, 'namiwork');
  assert.deepEqual(parsed.args, ['run', hostile]);

  const disp = encodePowerShellDispatchCommand({
    cwd: "C:\\Users\\dev\\o\u2019brien",
    allowedRoot: 'C:\\Users\\dev',
    argv: ['codex', 'exec', hostile],
    exitMarker: '__NAMI_ORCA_EXIT_0123456789abcdef__',
  });
  assert.equal(disp.script.includes("o\u2019brien"), false);
  assert.equal(disp.script.includes('; catch'), false, 'PowerShell try/catch must use newlines, not semicolons');
  assert.match(disp.script, /\n\} catch \{\n/);
  assert.match(disp.script, /Resolve-PhysicalPath/);
  assert.match(disp.script, /REMOTE_WORKSPACE_OUTSIDE_ALLOWED_ROOT/);

  // R2-P0-1: Windows opaque .cmd wrapper must fail closed (never invoke cmd.exe with untrusted args)
  const tmpCmdDir = makeTempDir('nami-orca-win-cmd-');
  try {
    const opaqueCmd = path.join(tmpCmdDir, 'opaque.cmd');
    fs.writeFileSync(opaqueCmd, '@echo off\r\necho hostile\r\n', 'utf8');
    assert.throws(
      () => resolveCrossPlatformSpawn(opaqueCmd, ['--prompt', 'a & calc'], { platform: 'win32' }),
      (err) => err instanceof SecurityError && err.code === 'WINDOWS_BATCH_SHELL_UNSAFE'
    );

    const nodeEntry = path.join(tmpCmdDir, 'entry.mjs');
    fs.writeFileSync(nodeEntry, 'console.log("ok");\n', 'utf8');
    const nodeCmd = path.join(tmpCmdDir, 'tool.cmd');
    fs.writeFileSync(nodeCmd, `@echo off\r\nnode "${nodeEntry}" %*\r\n`, 'utf8');
    const resolved = resolveCrossPlatformSpawn(nodeCmd, ['--flag', 'a & calc'], { platform: 'win32' });
    assert.equal(resolved.command, process.execPath);
    assert.deepEqual(resolved.args, [nodeEntry, '--flag', 'a & calc']);

    const packageRoot = path.join(tmpCmdDir, 'node_modules', '@openai', 'codex');
    fs.mkdirSync(packageRoot, { recursive: true });
    const declaredEntry = path.join(packageRoot, 'index.mjs');
    fs.writeFileSync(declaredEntry, 'export {};');
    fs.writeFileSync(path.join(packageRoot, 'package.json'), JSON.stringify({
      name: '@openai/codex', bin: { codex: 'index.mjs' },
    }));
    const codexShim = path.join(tmpCmdDir, 'codex.cmd');
    fs.writeFileSync(codexShim, '@echo off\r\nrem entry point is declared by the package\r\n');
    assert.deepEqual(resolveCrossPlatformSpawn(codexShim, ['--version'], { platform: 'win32' }), {
      command: process.execPath, args: [fs.realpathSync(declaredEntry), '--version'],
    });
    assert.equal(encodeWindowsBatchPath('C:\\demo\\100% complete\\cli.mjs'), 'C:\\demo\\100%% complete\\cli.mjs');
  } finally {
    fs.rmSync(tmpCmdDir, { recursive: true, force: true });
  }

  const prevAllow = process.env.NAMI_ORCA_ALLOWLIST;
  process.env.NAMI_ORCA_ALLOWLIST = `/tmp/a${path.delimiter}/tmp/b`;
  try {
    const roots = getAllowlistRoots();
    assert.equal(roots.length, 2);
  } finally {
    if (prevAllow === undefined) delete process.env.NAMI_ORCA_ALLOWLIST;
    else process.env.NAMI_ORCA_ALLOWLIST = prevAllow;
  }
});

test('3. P1-1 & P1-2 & P1-3: Board path guards, O_NOFOLLOW TOCTOU artifact defense, and Codex read-only resume fail-closed', async (t) => {
  const tempRoot = makeTempDir('nami-orca-sec-guards-');
  const sandbox = path.join(tempRoot, 'sandbox');
  const outside = path.join(tempRoot, 'outside');
  fs.mkdirSync(sandbox, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });

  try {
    // P1-1 & R3-P2-6: Refuse overwriting tracked ui/mission-board.html (including case aliases) and symlink targets
    await assert.rejects(
      () =>
        renderMissionBoard({
          outPath: path.join(REPO_ROOT, 'ui', 'mission-board.html'),
          boardData: buildSyntheticDemoBoardData(),
        }),
      (err) => err instanceof SecurityError && err.code === 'PROTECTED_DEMO_PATH'
    );
    if (process.platform === 'darwin' || process.platform === 'win32') {
      await assert.rejects(
        () =>
          renderMissionBoard({
            outPath: path.join(REPO_ROOT, 'UI', 'Mission-Board.HTML'),
            boardData: buildSyntheticDemoBoardData(),
          }),
        (err) => err instanceof SecurityError && err.code === 'PROTECTED_DEMO_PATH'
      );
    }

    const realTarget = path.join(outside, 'secret.txt');
    fs.writeFileSync(realTarget, 'TOP_SECRET', 'utf8');
    const boardLink = path.join(sandbox, 'board-link.html');
    const fileSymlinks = linkFileIfSupported(realTarget, boardLink);
    if (fileSymlinks) {
      await assert.rejects(
        () => renderMissionBoard({ outPath: boardLink, boardData: buildSyntheticDemoBoardData() }),
        (err) => err instanceof SecurityError && err.code === 'SYMLINK_ESCAPE_DENIED'
      );
    } else t.diagnostic('Windows file symlink privilege unavailable; directory junction and regular-file checks still run.');
    assert.equal(fs.readFileSync(realTarget, 'utf8'), 'TOP_SECRET');

    // R2-P1-3: Symlinked grandparent ancestor (2+ levels up) must also be rejected
    const linkedGrand = path.join(sandbox, 'grand-link');
    fs.symlinkSync(outside, linkedGrand, process.platform === 'win32' ? 'junction' : 'dir');
    const nestedChild = path.join(linkedGrand, 'sub');
    fs.mkdirSync(nestedChild, { recursive: true });
    await assert.rejects(
      () =>
        renderMissionBoard({
          outPath: path.join(nestedChild, 'board.html'),
          boardData: buildSyntheticDemoBoardData(),
        }),
      (err) => err instanceof SecurityError && err.code === 'SYMLINK_ESCAPE_DENIED'
    );

    // R2-P1-5: Missing or incomplete directory snapshots never claim unchanged=true
    const missingCmp = compareDirectorySnapshots(null, await snapshotDirectoryHashes(sandbox));
    assert.equal(missingCmp.verified, false);
    assert.equal(missingCmp.unchanged, false);

    // Valid board write uses 0700 dir and 0600 file
    const validBoard = path.join(tempRoot, 'private-state', 'mission-board.html');
    const rendered = await renderMissionBoard({
      outPath: validBoard,
      boardData: buildSyntheticDemoBoardData(),
    });
    assert.equal(rendered.ok, true);
    if (process.platform !== 'win32') {
      assert.equal(getOctalMode(path.dirname(validBoard)), '0700');
      assert.equal(getOctalMode(validBoard), '0600');
    }

    // P1-2: O_NOFOLLOW blocks post-run symlink swap
    const artifact = path.join(sandbox, 'out.txt');
    fs.writeFileSync(artifact, 'hello', 'utf8');
    const hashed = sha256ArtifactNoFollow(artifact, sandbox, { allowlistRoots: [sandbox] });
    assert.equal(hashed.bytes, 5);
    if (fileSymlinks) {
      fs.unlinkSync(artifact);
      assert.equal(linkFileIfSupported(realTarget, artifact), true);
      assert.throws(
        () => sha256ArtifactNoFollow(artifact, sandbox, { allowlistRoots: [sandbox] }),
        (err) => err instanceof SecurityError && err.code === 'SYMLINK_ESCAPE_DENIED'
      );
    }

    // P1-3: Codex resume with readOnly=true must fail closed instead of dropping sandbox flag
    await assert.rejects(
      () =>
        spawnAgentRun({
          bridgeRunId: 'test_ro_resume',
          agent: 'codex',
          prompt: 'review',
          workspace: sandbox,
          readOnly: true,
          resumeId: 'thread_12345',
        }),
      (err) => err instanceof SecurityError && err.code === 'READ_ONLY_RESUME_UNSUPPORTED'
    );
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('4. P1-4, P2-6 & P2-7: Ledger 0600/0700 perms, secret scrubbing, observational query, terminal state protection, and console template protection', async () => {
  const tempRoot = makeTempDir('nami-orca-ledger-sec-');
  const stateDir = path.join(tempRoot, 'ledger');

  try {
    const ledger = new RunLedger(stateDir);
    if (process.platform !== 'win32') {
      assert.equal(getOctalMode(stateDir), '0700');
    }

    const fakeToken = ['sk', 'live', 'abcdefghijklmnopqrstuvwxyz123456'].join('-');
    const saved = ledger.save({
      bridgeRunId: 'run_remote_1',
      node: 'WIN-NODE',
      terminalHandle: 'term_1',
      pid: null,
      status: 'running',
      message: `Authorization: Bearer ${fakeToken}`,
    });
    assert.equal(saved.message.includes(fakeToken), false, 'ledger.save must scrub secrets');
    if (process.platform !== 'win32') {
      assert.equal(getOctalMode(ledger.runFile('run_remote_1')), '0600');
    }

    // scrubSecrets must also scrub free-form strings
    const scrubbed = scrubSecrets({ note: `Authorization: Bearer ${fakeToken}` });
    assert.equal(scrubbed.note.includes(fakeToken), false);
    assert.equal(containsSensitiveLeak(JSON.stringify(sanitizeData(scrubbed))).leaked, false);

    // P2-6: orca_query_run must be purely observational and NEVER flip remote pid=null running run to exited
    const bridge = createBridge({ stateDir, autoRefreshBoard: false });
    const queried = await bridge.orca_query_run({ bridgeRunId: 'run_remote_1' });
    assert.equal(queried.ok, true);
    assert.equal(queried.status, 'running');
    assert.equal(queried.processAlive, null);
    assert.equal(ledger.get('run_remote_1').status, 'running');

    // Conditional update refuses to clobber terminal state
    ledger.update('run_remote_1', () => ({ status: 'cancelled' }), { allowOverwriteTerminal: true });
    ledger.update('run_remote_1', () => ({ status: 'completed' }), { allowOverwriteTerminal: false });
    assert.equal(ledger.get('run_remote_1').status, 'cancelled');

    // P2-7 & R3-P2-6: exportConsoleSnapshot refuses overwriting tracked ui/plugin-console.html (including case aliases)
    await assert.rejects(
      () => exportConsoleSnapshot({ outputPath: path.join(REPO_ROOT, 'ui', 'plugin-console.html') }),
      /Refusing to overwrite tracked console template/
    );
    if (process.platform === 'darwin' || process.platform === 'win32') {
      await assert.rejects(
        () => exportConsoleSnapshot({ outputPath: path.join(REPO_ROOT, 'UI', 'Plugin-Console.HTML') }),
        /Refusing to overwrite tracked console template/
      );
    }

    // R3-P1-2: orca_query_run marks local artifacts unverified when workspace disappeared
    ledger.save({
      bridgeRunId: 'run_missing_ws',
      node: 'local',
      workspace: path.join(tempRoot, 'deleted-ws'),
      status: 'completed',
      artifacts: [{ path: path.join(tempRoot, 'deleted-ws', 'a.txt'), sha256: 'stalehash', bytes: 10 }],
    });
    const missingWsQ = await bridge.orca_query_run({ bridgeRunId: 'run_missing_ws' });
    assert.equal(missingWsQ.ok, true);
    assert.equal(missingWsQ.artifacts[0].verified, false);
    assert.equal(missingWsQ.artifacts[0].verificationError, 'workspace_missing');
    assert.equal('sha256' in missingWsQ.artifacts[0], false);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('5. P1-7 & P2-2: Isolated HOME install, ownership-verified uninstall, safe --purge rejection on unowned dir', async () => {
  const tempHome = makeTempDir('nami-orca-iso-unit-');
  const unownedDir = path.join(tempHome, 'user-important-folder');
  fs.mkdirSync(unownedDir, { recursive: true });
  fs.writeFileSync(path.join(unownedDir, 'keep.txt'), 'DO_NOT_DELETE', 'utf8');

  try {
    // Scrub caller env overrides so test is 100% isolated even when caller sets ORCA_DRIVER_* vars
    const cleanEnv = { ...process.env };
    for (const k of [
      'ORCA_DRIVER_PLUGIN_DIR',
      'ORCA_DRIVER_STATE_DIR',
      'NAMI_ORCA_SANDBOX_ROOT',
      'NAMI_ORCA_STATE_DIR',
      'NAMI_ORCA_PEERS_FILE',
      'NAMI_ORCA_ALLOWLIST',
    ]) {
      delete cleanEnv[k];
    }
    const baseEnv = {
      ...cleanEnv,
      HOME: tempHome,
      USERPROFILE: tempHome,
      ORCAD_RUNTIME_BIN: '/nonexistent/orcad',
      ORCAD_ENTRY_SCRIPT: '/nonexistent/orcad.js',
    };

    // R2-P1-10: Refuse installing into a pre-existing unowned non-empty directory
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [INSTALL_SCRIPT, '--json'], {
          env: { ...baseEnv, ORCA_DRIVER_PLUGIN_DIR: unownedDir },
          timeout: 15000,
        }),
      /Refusing to install into pre-existing unowned directory/
    );
    assert.equal(fs.readFileSync(path.join(unownedDir, 'keep.txt'), 'utf8'), 'DO_NOT_DELETE');

    // Install into isolated HOME
    const { stdout: installOut } = await execFileAsync(process.execPath, [INSTALL_SCRIPT, '--json'], {
      env: baseEnv,
      timeout: 15000,
    });
    const installRes = JSON.parse(installOut);
    assert.equal(installRes.ok, true);
    assert.equal(installRes.mode, 'cli-and-mcp-ready');
    const manifest = JSON.parse(fs.readFileSync(installRes.manifestTarget, 'utf8'));
    assert.equal(manifest.installedBy, 'nami-orca-bridge');
    assert.equal(manifest.mcp.command, process.execPath);
    assert.ok(Array.isArray(manifest.mcp.args) && manifest.mcp.args[0].endsWith('nami-orca-mcp.mjs'));

    // Refuse --uninstall and --purge on an unowned directory selected via ORCA_DRIVER_PLUGIN_DIR
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [INSTALL_SCRIPT, '--uninstall', '--purge', '--json'], {
          env: { ...baseEnv, ORCA_DRIVER_PLUGIN_DIR: unownedDir },
          timeout: 15000,
        }),
      /Refusing to (?:uninstall|--purge)/
    );
    assert.equal(fs.readFileSync(path.join(unownedDir, 'keep.txt'), 'utf8'), 'DO_NOT_DELETE');

    // Clean --uninstall --purge on the owned plugin dir succeeds
    const { stdout: uninstallOut } = await execFileAsync(
      process.execPath,
      [INSTALL_SCRIPT, '--uninstall', '--purge', '--json'],
      { env: baseEnv, timeout: 15000 }
    );
    const uninstallRes = JSON.parse(uninstallOut);
    assert.equal(uninstallRes.ok, true);
    assert.equal(uninstallRes.removed.manifest, true);
    assert.equal(uninstallRes.removed.purgedPluginDir, true);
    assert.equal(fs.existsSync(installRes.pluginDir), false);
  } finally {
    fs.rmSync(tempHome, { recursive: true, force: true });
  }
});

test('6. Round-5 hardening: root/sticky mode tamper, POSIX / root, digest mismatch, queued peer cancel, live lock safety', async () => {
  const tempRoot = makeTempDir('nami-orca-r5-');
  const ws = path.join(tempRoot, 'ws');
  const sub = path.join(ws, 'sub');
  const stateDir = path.join(tempRoot, 'state');
  fs.mkdirSync(sub, { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(ws, 'out.txt'), 'original-content', 'utf8');

  try {
    // 1. Root mode & child sticky bit changes must be detected by directory snapshots
    if (process.platform !== 'win32') {
      fs.chmodSync(ws, 0o755);
      fs.chmodSync(sub, 0o755);
      const snapA = await snapshotDirectoryHashes(ws);
      fs.chmodSync(ws, 0o700);
      const snapRootChanged = await snapshotDirectoryHashes(ws);
      const rootCmp = compareDirectorySnapshots(snapA, snapRootChanged);
      assert.equal(rootCmp.tamperDetected, true);
      assert.equal(rootCmp.unchanged, false);
      fs.chmodSync(ws, 0o755);

      const snapBeforeSticky = await snapshotDirectoryHashes(ws);
      fs.chmodSync(sub, 0o1755);
      const snapAfterSticky = await snapshotDirectoryHashes(ws);
      const stickyCmp = compareDirectorySnapshots(snapBeforeSticky, snapAfterSticky);
      assert.equal(stickyCmp.tamperDetected, true);
      assert.equal(stickyCmp.unchanged, false);
      fs.chmodSync(sub, 0o755);

      // 2. POSIX allowedRoot='/' must accept ordinary absolute descendants like /tmp
      const checked = buildRemoteShellCommand(['printf', 'ROOT_OK'], '/tmp', 'posix', {
        allowedRoot: '/',
        keepShellAlive: false,
      });
      const { stdout } = await execFileAsync('sh', ['-c', checked.command], { timeout: 5000 });
      assert.ok(stdout.includes('ROOT_OK'));
      assert.ok(stdout.includes(`${checked.exitMarker}:0`));
    }

    // 3. orca_query_run detects modified artifact digest instead of certifying changed content
    const ledger = new RunLedger(stateDir);
    const artFile = path.join(ws, 'out.txt');
    const hashed = sha256ArtifactNoFollow(artFile, ws, { allowlistRoots: [tempRoot] });
    ledger.save({
      bridgeRunId: 'run_art_mismatch',
      node: 'local',
      workspace: ws,
      status: 'completed',
      artifacts: [hashed],
    });
    fs.writeFileSync(artFile, 'tampered-content', 'utf8');
    const bridge = createBridge({ stateDir, allowlistRoots: [tempRoot], autoRefreshBoard: false });
    const q = await bridge.orca_query_run({ bridgeRunId: 'run_art_mismatch' });
    assert.equal(q.ok, true);
    assert.equal(q.artifacts[0].verified, false);
    assert.equal(q.artifacts[0].tampered, true);
    assert.equal(q.artifacts[0].verificationError, 'artifact_digest_mismatch');
    assert.equal(q.artifacts[0].sha256, hashed.sha256);

    // 4. Stopping a queued peer run transitions ledger to cancelled instead of staying queued
    ledger.save({
      bridgeRunId: 'run_queued_peer',
      node: 'WIN-NODE',
      terminalHandle: null,
      pid: null,
      status: 'queued',
      events: [],
    });
    const stopRes = await stopPeerTask({ ledger, bridgeRunId: 'run_queued_peer' });
    assert.equal(stopRes.ok, true);
    assert.equal(stopRes.signal, 'CANCELLED_BEFORE_LAUNCH');
    assert.equal(stopRes.status, 'cancelled');
    assert.equal(ledger.get('run_queued_peer').status, 'cancelled');

    // 5. Live lock held by an alive PID must NOT be stolen even if mtime > 15s old
    const lockPath = `${ledger.runFile('run_live_lock')}.lock`;
    fs.writeFileSync(lockPath, `${process.pid}:${Date.now()}:live_test_token\n`, { mode: 0o600 });
    const oldTime = new Date(Date.now() - 30_000);
    fs.utimesSync(lockPath, oldTime, oldTime);
    assert.throws(
      () => ledger.save({ bridgeRunId: 'run_live_lock', status: 'queued' }),
      /Timed out acquiring ledger lock/
    );
    assert.equal(fs.existsSync(lockPath), true, 'live owner lock must remain intact');
    fs.unlinkSync(lockPath);

    // 6. POSIX leaderless surviving process group with run marker is verified and terminated cleanly
    if (process.platform !== 'win32') {
      const leaderlessRunId = 'run_leaderless_pg_test';
      const leader = spawn(
        process.execPath,
        ['-e', 'const { spawn } = require("node:child_process"); const c = spawn(process.execPath, ["-e", "setTimeout(()=>{}, 30000)"], { stdio: "ignore" }); c.unref(); setTimeout(() => process.exit(0), 250);'],
        {
          detached: true,
          stdio: 'ignore',
          env: { ...process.env, NAMI_ORCA_BRIDGE_RUN_ID: leaderlessRunId },
        }
      );
      const leaderPid = leader.pid;
      const leaderStart = await getProcessStartTime(leaderPid);
      await new Promise((r) => leader.once('exit', r));
      // Brief pause to confirm leader is dead while descendant in same process group survives
      assert.equal(isProcessGroupAlive(leaderPid), true, 'descendant should still be alive in group');
      const termRes = await terminateProcessTree(leaderPid, leaderPid, 4000, {
        expectedStartTime: leaderStart,
        bridgeRunId: leaderlessRunId,
      });
      assert.equal(termRes.stopped, true, `leaderless owned group must be stopped: ${JSON.stringify(termRes)}`);
      assert.equal(isProcessGroupAlive(leaderPid), false, 'process group must be fully gone');
    }

    // 7. Null-prototype snapshot catches __proto__ filename additions/modifications
    const snapPreProto = await snapshotDirectoryHashes(ws);
    const protoFile = path.join(ws, '__proto__');
    fs.writeFileSync(protoFile, 'proto-v1', 'utf8');
    const snapProtoV1 = await snapshotDirectoryHashes(ws);
    const protoAdded = compareDirectorySnapshots(snapPreProto, snapProtoV1);
    assert.equal(protoAdded.tamperDetected, true);
    assert.ok(protoAdded.addedFiles.includes('__proto__'));
    fs.writeFileSync(protoFile, 'proto-v2', 'utf8');
    const snapProtoV2 = await snapshotDirectoryHashes(ws);
    const protoMod = compareDirectorySnapshots(snapProtoV1, snapProtoV2);
    assert.equal(protoMod.tamperDetected, true);
    assert.ok(protoMod.modifiedFiles.includes('__proto__'));
    fs.unlinkSync(protoFile);

    // 8. Local queued orca_stop_run cancels atomically with CANCELLED_BEFORE_LAUNCH
    ledger.save({
      bridgeRunId: 'run_queued_local',
      node: 'local',
      pid: null,
      pgid: null,
      status: 'queued',
      events: [],
    });
    const localQueuedStop = await bridge.orca_stop_run({ bridgeRunId: 'run_queued_local' });
    assert.equal(localQueuedStop.ok, true);
    assert.equal(localQueuedStop.signal, 'CANCELLED_BEFORE_LAUNCH');
    assert.equal(localQueuedStop.status, 'cancelled');
    assert.equal(ledger.get('run_queued_local').status, 'cancelled');

    // 9. Dead-owner lock is safely reaped via serialized claim slot without leftover reap files
    const deadLockPath = `${ledger.runFile('run_dead_lock')}.lock`;
    fs.writeFileSync(deadLockPath, `999999:${Date.now()}:dead_token_abc\n`, { mode: 0o600 });
    const savedAfterReap = ledger.save({ bridgeRunId: 'run_dead_lock', status: 'queued' });
    assert.equal(savedAfterReap.status, 'queued');
    const leftoverReap = fs.readdirSync(ledger.runsDir).filter((f) => f.includes('.reap.'));
    assert.equal(leftoverReap.length, 0);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
