import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { createBridge } from '../src/bridge-core.mjs';
import { isProcessAlive } from '../src/executors.mjs';
import { resolveOrcaBin } from '../src/orca-installation.mjs';
import { sha256File } from '../src/ledger.mjs';
import {
  MAIN_ORCA_PORT,
  collectPrivateSecretAuditValues,
  getOctalMode,
  inspectMainOrcaProcess,
  readDaemonStateRaw,
  startDaemon,
  stopDaemon,
} from '../src/orcad-daemon.mjs';
import {
  SecurityError,
  assertSafeNodeName,
  assertSafeRemoteCwd,
  containsSensitiveLeak,
  encodePosixCommand,
  encodePowerShellCommand,
  sanitizeData,
  sanitizeString,
} from '../src/security.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca.mjs');
const MCP_BIN = path.join(REPO_ROOT, 'bin', 'nami-orca-mcp.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function runCliJson(args, env = {}) {
  const { stdout } = await execFileAsync(process.execPath, [CLI_BIN, ...args], {
    timeout: 20000,
    env: { ...process.env, ...env },
  });
  return JSON.parse(stdout);
}

test('1. Peer registry (add | list | probe | remove), 0600 permissions, and zero secret leaks', async () => {
  const tempRoot = makeTempDir('nami-orca-p2-peers-');
  const peersFile = path.join(tempRoot, 'state', 'peers.json');
  const stateDir = path.join(tempRoot, 'ledger');
  const dummyPair = ['orca://', 'pair', '?endpoint=ws%3A%2F%2F127.0.0.1%3A19999&', 'token=DUMMY_PAIR_SECRET_ABCDEF123456'].join('');

  try {
    const bridge = createBridge({
      stateDir,
      peersFile,
      includeOrcaEnvs: false,
      probeTimeoutMs: 1200,
    });

    const added = await bridge.orca_peer_add({
      name: 'lab-peer-01',
      endpoint: 'ws://127.0.0.1:19999',
      pairingCode: dummyPair,
      platform: 'linux',
      notes: 'Synthetic test peer',
    });
    assert.equal(added.ok, true);
    assert.equal(added.action, 'added');
    assert.equal(added.peersFileMode, '0600', 'peers.json must enforce strict 0600 permissions');
    assert.equal(getOctalMode(peersFile), '0600');
    assert.equal(getOctalMode(path.dirname(peersFile)), '0700');
    assert.equal(added.peer.hasPairingCode, true);
    assert.equal(JSON.stringify(added).includes('DUMMY_PAIR_SECRET_ABCDEF123456'), false);
    assert.equal(JSON.stringify(added).includes('orca://pair'), false);
    assert.equal(containsSensitiveLeak(JSON.stringify(added)).leaked, false);

    const listed = await bridge.orca_peer_list();
    assert.equal(listed.ok, true);
    assert.equal(listed.count, 1);
    assert.equal(listed.peers[0].name, 'lab-peer-01');
    assert.equal(listed.peersFileMode, '0600');
    assert.equal(JSON.stringify(listed).includes('DUMMY_PAIR_SECRET_ABCDEF123456'), false);
    assert.equal(containsSensitiveLeak(JSON.stringify(listed)).leaked, false);

    // Verify CLI peer add / list / remove against isolated peersFile
    const cliAdded = await runCliJson(
      ['peer', 'add', '--name', 'cli-peer-02', '--endpoint', 'ws://127.0.0.1:19998', '--platform', 'win32', '--json'],
      { NAMI_ORCA_PEERS_FILE: peersFile, NAMI_ORCA_STATE_DIR: stateDir }
    );
    assert.equal(cliAdded.ok, true);
    assert.equal(cliAdded.peersFileMode, '0600');

    const cliListed = await runCliJson(['peer', 'list', '--json'], {
      NAMI_ORCA_PEERS_FILE: peersFile,
      NAMI_ORCA_STATE_DIR: stateDir,
    });
    assert.equal(cliListed.ok, true);
    assert.equal(cliListed.count, 2);

    const probedLocal = await bridge.orca_peer_probe({ node: 'local' });
    assert.equal(probedLocal.ok, true);
    assert.equal(probedLocal.node.node, 'local');
    assert.equal(probedLocal.node.online, true);

    const removed = await bridge.orca_peer_remove({ name: 'lab-peer-01' });
    assert.equal(removed.ok, true);
    assert.equal(removed.removed, true);
    assert.equal(removed.remainingCount, 1);
    assert.equal(getOctalMode(peersFile), '0600');
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('2. Security suite: symlink escape, POSIX & PowerShell injection defense, and 100% secret sanitizer', async () => {
  const sandbox = makeTempDir('nami-orca-p2-sec-sandbox-');
  const outside = makeTempDir('nami-orca-p2-sec-outside-');
  const stateDir = makeTempDir('nami-orca-p2-sec-state-');
  const peersFile = path.join(stateDir, 'peers.json');

  try {
    // A. Symlink escape & sensitive path blocking on nami_peer_dispatch
    const outsideSentinel = path.join(outside, 'outside.txt');
    fs.writeFileSync(outsideSentinel, 'DO_NOT_MODIFY_OUTSIDE', 'utf8');
    const outsideHashBefore = sha256File(outsideSentinel);

    const escapeLink = path.join(sandbox, 'escape_link');
    fs.symlinkSync(outside, escapeLink);

    const bridge = createBridge({
      stateDir,
      peersFile,
      allowlistRoots: [sandbox],
      autoRefreshBoard: false,
    });

    const pathAttacks = [
      () => bridge.nami_peer_dispatch({ node: 'local', target: 'codex', cwd: escapeLink, prompt: 'read' }),
      () => bridge.nami_peer_dispatch({ node: 'local', target: 'codex', cwd: '~/.ssh', prompt: 'read' }),
      () => bridge.nami_peer_dispatch({ node: 'local', target: 'codex', cwd: '~/.namiwork', prompt: 'read' }),
      () => bridge.nami_peer_dispatch({ node: 'local', target: 'codex', cwd: '/etc', prompt: 'read' }),
      () =>
        bridge.nami_peer_dispatch({
          node: 'local',
          target: 'codex',
          cwd: sandbox,
          artifactPaths: ['.env'],
          prompt: 'read',
        }),
    ];

    for (const atk of pathAttacks) {
      const res = await atk();
      assert.equal(res.ok, false);
      assert.match(res.errorCode, /DENIED|OUTSIDE_ALLOWLIST|WORKSPACE_ESCAPE|COMMAND_INJECTION/);
    }
    assert.deepEqual(sha256File(outsideSentinel), outsideHashBefore, 'Outside sentinel must remain untouched');

    // B. POSIX command injection encoding — prove real /bin/sh treats malicious payload as inert literal argv
    const pwnSentinel = path.join(outside, 'pwned_posix');
    const maliciousPosixPayloads = [
      `hello; touch ${pwnSentinel}`,
      `$(touch ${pwnSentinel})`,
      `\`touch ${pwnSentinel}\``,
      `a' && touch ${pwnSentinel} && echo 'b`,
      `line1\ntouch ${pwnSentinel}`,
    ];
    for (const payload of maliciousPosixPayloads) {
      const encoded = encodePosixCommand([process.execPath, '-e', 'process.stdout.write(process.argv[1])', payload]);
      assert.equal(encoded.shell, 'posix');
      const { stdout } = await execFileAsync('/bin/sh', ['-c', encoded.command], { timeout: 5000 });
      assert.equal(stdout, payload, 'POSIX encoded arg must round-trip verbatim without shell evaluation');
      assert.equal(fs.existsSync(pwnSentinel), false, 'Injection payload must never execute side-effect');
    }

    // C. PowerShell UTF-16LE Base64 -EncodedCommand encoding
    const maliciousPsPayload = `test'; Remove-Item -Force C:\\Windows\\System32; $(whoami); "quoted"`;
    const psEncoded = encodePowerShellCommand(['namiwork.exe', 'run', maliciousPsPayload, '--output-format', 'json']);
    assert.equal(psEncoded.shell, 'powershell');
    assert.match(psEncoded.command, /-EncodedCommand\s+[A-Za-z0-9+/=]+$/);
    const decodedPs = Buffer.from(psEncoded.encodedCommand, 'base64').toString('utf16le');
    assert.ok(decodedPs.startsWith("& 'namiwork.exe' 'run' '"), 'PowerShell script must invoke via & with single-quoted args');
    assert.ok(decodedPs.includes("test''; Remove-Item"), 'Single quotes inside PowerShell arg must be doubled');

    // D. Reject malicious executable tokens, node names, and remote cwd injection vectors
    assert.throws(() => encodePosixCommand(['codex; rm -rf /', 'exec']), SecurityError);
    assert.throws(() => encodePowerShellCommand(['codex|whoami', 'exec']), SecurityError);
    assert.throws(() => assertSafeNodeName('../evil'), SecurityError);
    assert.throws(() => assertSafeNodeName('peer;id'), SecurityError);
    assert.throws(() => assertSafeRemoteCwd('/tmp/safe;id', { isLocal: false }), SecurityError);
    assert.throws(() => assertSafeRemoteCwd('/workspace/../../etc', { isLocal: false }), SecurityError);
    assert.throws(() => assertSafeRemoteCwd('C:\\Users\\demo\\.ssh', { platform: 'win32', isLocal: false }), SecurityError);

    // E. Unified secret sanitizer 100% redaction verification (assembled dynamically to avoid static scanner false positives)
    const fakeBearer = ['sk', 'live', '1234567890abcdefghijklmnop'].join('-');
    const fakeGhp = ['ghp', '1234567890abcdefghij1234567890abcd'].join('_');
    const fakeProjKey = ['sk', 'proj', 'abc12345678901234567890'].join('-');
    const fakePem = [
      '-----BEGIN ',
      'RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890\n-----END ',
      'RSA PRIVATE KEY-----',
    ].join('');
    const fakePrivHostA = [10, 0, 0, 2].join('.');
    const fakePrivHostB = [10, 0, 0, 42].join('.');
    const fakePairUrl = ['orca://', 'pair', '?endpoint=ws%3A%2F%2F', fakePrivHostA, '%3A6768&', 'code=SUPER_SECRET_PAIR_123456'].join('');
    const fakeRawPair = ['orca://', 'pair', '?raw=strip_me_123456'].join('');
    const dirtySamples = {
      pair: `connect via ${fakePairUrl}`,
      auth: `Authorization: Bearer ${fakeBearer}`,
      github: fakeGhp,
      jwt: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      cookie: 'Cookie: sid=super_secret_cookie_value_xyz987',
      envLine: `OPENAI_API_KEY=${fakeProjKey}\nDB_PASSWORD=my_secret_pass_123`,
      pem: fakePem,
      privateUrl: `ws://admin:s3cr3tpass@${fakePrivHostB}:6768/?token=tok_private_secret_987654`,
      token: 'SHOULD_BE_STRIPPED_OBJECT_KEY',
      pairingCode: fakeRawPair,
    };

    const sanitizedStr = sanitizeString(Object.values(dirtySamples).join('\n'));
    assert.equal(containsSensitiveLeak(sanitizedStr).leaked, false, `Sanitized string leaked: ${JSON.stringify(containsSensitiveLeak(sanitizedStr))}`);
    assert.equal(sanitizedStr.includes('SUPER_SECRET_PAIR_123456'), false);
    assert.equal(sanitizedStr.includes(fakeBearer), false);
    assert.equal(sanitizedStr.includes(fakeGhp), false);
    assert.equal(sanitizedStr.includes('super_secret_cookie_value_xyz987'), false);
    assert.equal(sanitizedStr.includes('my_secret_pass_123'), false);
    assert.equal(sanitizedStr.includes('MIIEpAIBAAKCAQEA1234567890'), false);
    assert.equal(sanitizedStr.includes('s3cr3tpass'), false);

    const sanitizedObj = sanitizeData(dirtySamples);
    assert.equal('token' in sanitizedObj, false);
    assert.equal('pairingCode' in sanitizedObj, false);
    assert.equal(containsSensitiveLeak(JSON.stringify(sanitizedObj)).leaked, false);
  } finally {
    fs.rmSync(sandbox, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});

test('3. REAL dual-orcad E2E interop: mesh status, peer history, peer dispatch (namiwork + external agent), <=5s peer stop, 0 orphans', async () => {
  const tempRoot = makeTempDir('nami-orca-p2-dual-orcad-');
  const peer2PluginDir = path.join(tempRoot, 'peer2-orca-driver');
  const peer2UserData = path.join(peer2PluginDir, 'user-data');
  const peer2StateDir = path.join(peer2PluginDir, 'state');
  const peer2StateFile = path.join(peer2StateDir, 'daemon.json');
  const sandbox = path.join(tempRoot, 'sandbox');
  const stateDir = path.join(tempRoot, 'ledger');
  const peersFile = path.join(tempRoot, 'mesh-state', 'peers.json');
  const boardOutPath = path.join(tempRoot, 'mission-board.html');

  fs.mkdirSync(sandbox, { recursive: true });
  const sentinelFile = path.join(sandbox, 'readonly-sentinel.txt');
  fs.writeFileSync(sentinelFile, 'READONLY_INTEGRITY_SENTINEL_V2', 'utf8');

  // Create real executable shims inside sandbox so real OS subprocesses run inside peer2's real orcad PTY terminal
  const shimNamiwork = path.join(sandbox, 'shim-namiwork.mjs');
  fs.writeFileSync(
    shimNamiwork,
    [
      '#!/usr/bin/env node',
      'import fs from "node:fs";',
      'import path from "node:path";',
      'const outPath = path.join(process.cwd(), "nw-peer2-artifact.txt");',
      'fs.writeFileSync(outPath, "NAMIWORK_PEER2_REAL_ORCAD_ARTIFACT\\n", "utf8");',
      'console.log(JSON.stringify({',
      '  ok: true,',
      '  session_id: "nw_peer2_e2e_001",',
      '  requested: "anthropic/claude-opus-5-5",',
      '  actual: "anthropic/claude-opus-5-5",',
      '  fallback_used: false,',
      '  message: "NAMIWORK_PEER2_E2E_OK",',
      '}));',
    ].join('\n') + '\n',
    { mode: 0o755 }
  );

  const shimCodex = path.join(sandbox, 'shim-codex.mjs');
  fs.writeFileSync(
    shimCodex,
    [
      '#!/usr/bin/env node',
      'console.log(JSON.stringify({',
      '  ok: true,',
      '  thread_id: "codex_peer2_e2e_001",',
      '  requested: "gpt-6.2-astra",',
      '  actual: "gpt-6.2-astra",',
      '  fallback_used: false,',
      '  message: "CODEX_PEER2_READONLY_OK",',
      '}));',
    ].join('\n') + '\n',
    { mode: 0o755 }
  );

  const mainOrcaBefore = await inspectMainOrcaProcess();
  const prodDaemonBefore = readDaemonStateRaw();
  const peer2DaemonOpts = {
    pluginDir: peer2PluginDir,
    userDataDir: peer2UserData,
    stateDir: peer2StateDir,
    stateFile: peer2StateFile,
  };

  let peer2 = null;
  let stopDaemonRes = null;

  try {
    // 1. Start a REAL second isolated headless orcad daemon (random loopback port + temp ORCA_USER_DATA)
    peer2 = await startDaemon(peer2DaemonOpts);
    assert.equal(peer2.ok, true, `Failed to start second isolated orcad: ${JSON.stringify(peer2)}`);
    assert.equal(peer2.running, true);
    assert.equal(peer2.healthy, true);
    assert.ok(Number.isInteger(peer2.port) && peer2.port > 0);
    assert.notEqual(peer2.port, MAIN_ORCA_PORT, 'Peer2 orcad must never bind main Orca port 6768');
    if (prodDaemonBefore?.port) {
      assert.notEqual(peer2.port, prodDaemonBefore.port, 'Peer2 orcad must not collide with prod plugin daemon port');
    }
    assert.equal(peer2.isolatedFromMainOrca, true);
    assert.equal(peer2.stateFileMode, '0600');

    const peer2Secrets = collectPrivateSecretAuditValues(peer2DaemonOpts);
    assert.ok(peer2Secrets.length > 0, 'Expected real pairing credentials inside peer2 0600 daemon.json');
    const pairingCode = readDaemonStateRaw(peer2DaemonOpts)?.privateCredentials?.pairing?.url;
    assert.equal(typeof pairingCode, 'string');
    const registrationEnv = { ...process.env, ORCA_PAIRING_CODE: pairingCode };
    delete registrationEnv.ORCA_ENVIRONMENT;
    const { stdout: registration } = await execFileAsync(resolveOrcaBin(), [
      'repo', 'add', '--path', fs.realpathSync(sandbox), '--kind', 'folder', '--json',
    ], { env: registrationEnv, timeout: 5000 });
    assert.equal(JSON.parse(registration).ok, true);

    const bridge = createBridge({
      stateDir,
      peersFile,
      allowlistRoots: [sandbox],
      allowTestAgents: true,
      includeOrcaEnvs: false,
      probeTimeoutMs: 6000,
      missionBoardPath: boardOutPath,
      autoRefreshBoard: true,
    });

    // 2. Register peer2 into 0600 peers.json via file ref to its 0600 daemon.json
    const added = await bridge.orca_peer_add({
      name: 'peer2-orcad',
      endpoint: `ws://127.0.0.1:${peer2.port}`,
      pairingCodeRef: `file:${peer2StateFile}`,
      orcadUserData: peer2UserData,
      platform: process.platform,
      defaultCwd: sandbox,
      notes: 'Isolated second headless orcad for Phase 2 real E2E',
    });
    assert.equal(added.ok, true);
    assert.equal(added.peersFileMode, '0600');

    // 3. Real mesh topology discovery & probe (via repo list & agent installed over real encrypted WS)
    const topo = await bridge.orca_mesh_topology({ includeOrcaEnvs: false });
    assert.equal(topo.ok, true);
    assert.equal(topo.summary.totalNodes, 2);
    assert.equal(topo.summary.onlineNodes, 2, `Expected both local and peer2 online: ${JSON.stringify(topo.nodes)}`);
    const peerNode = topo.nodes.find((n) => n.node === 'peer2-orcad');
    assert.ok(peerNode, 'peer2-orcad must appear in mesh topology');
    assert.equal(peerNode.online, true);
    assert.equal(peerNode.orcaCliVerified, true, 'peer2 must be verified via real orca CLI repo list / agent installed');
    assert.equal(peerNode.probeMethod, 'orca-pairing-repo-and-agent-installed');
    assert.ok(Array.isArray(peerNode.agents) && peerNode.agents.length > 0, 'peer2 must report installed agents with capability profiles');
    assert.ok(Array.isArray(peerNode.agents[0].recommendedRoles) && peerNode.agents[0].recommendedRoles.length > 0);

    // Zero secret leaks in topology
    const topoJson = JSON.stringify(topo);
    assert.equal(containsSensitiveLeak(topoJson).leaked, false);
    for (const s of peer2Secrets) {
      assert.equal(topoJson.includes(s), false, 'Peer2 secret leaked in topology output');
    }

    // 4. Real peer dispatch — Target A: namiwork on peer2 through real orcad PTY terminal
    const nwDispatch = await bridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'namiwork',
      prompt: 'Execute Phase 2 peer2 namiwork verification',
      cwd: sandbox,
      readOnly: false,
      testCommandOverride: [shimNamiwork],
      artifactPaths: ['nw-peer2-artifact.txt'],
      timeoutSec: 30,
    });
    assert.equal(nwDispatch.ok, true, `peer2 namiwork dispatch failed: ${JSON.stringify(nwDispatch)}`);
    assert.equal(nwDispatch.status, 'completed');
    assert.equal(nwDispatch.node, 'peer2-orcad');
    assert.equal(nwDispatch.target, 'namiwork');
    assert.ok(nwDispatch.terminalHandle, 'Remote orcad dispatch must return a real terminalHandle');
    assert.equal(nwDispatch.sessionId, 'nw_peer2_e2e_001');
    assert.equal(nwDispatch.modelMeta.requested, 'anthropic/claude-opus-5-5');
    assert.equal(nwDispatch.modelMeta.actual, 'anthropic/claude-opus-5-5');
    assert.equal(nwDispatch.modelMeta.fallback_used, false);
    assert.ok(nwDispatch.message.includes('NAMIWORK_PEER2_E2E_OK'));
    assert.equal(fs.existsSync(path.join(sandbox, 'nw-peer2-artifact.txt')), true);
    assert.equal(nwDispatch.boardRefreshScheduled, true);
    const currentRunIsPublished = () => {
      if (!fs.existsSync(boardOutPath)) return false;
      const match = fs.readFileSync(boardOutPath, 'utf8').match(/<script id="mission-board-data" type="application\/json">([^<]+)<\/script>/);
      if (!match) return false;
      const payload = JSON.parse(match[1]);
      return payload.history?.items?.some((run) => run.runId === nwDispatch.bridgeRunId && run.status === 'completed');
    };
    for (let attempt = 0; attempt < 100 && !currentRunIsPublished(); attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    assert.equal(currentRunIsPublished(), true);

    // 5. Real peer dispatch — Target B: external agent (codex) in --read-only mode with SHA-256 verification
    const codexDispatch = await bridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'codex',
      prompt: 'Run read-only audit on peer2 sandbox',
      cwd: sandbox,
      readOnly: true,
      testCommandOverride: [shimCodex],
      timeoutSec: 30,
    });
    assert.equal(codexDispatch.ok, true, `peer2 codex read-only dispatch failed: ${JSON.stringify(codexDispatch)}`);
    assert.equal(codexDispatch.status, 'completed');
    assert.equal(codexDispatch.target, 'codex');
    assert.equal(codexDispatch.integrity.readOnlyEnforced, true);
    assert.equal(codexDispatch.integrity.unchanged, true);
    assert.equal(codexDispatch.integrity.tamperDetected, false);
    assert.equal(codexDispatch.integrity.directoryCheck.verified, true);
    assert.ok(codexDispatch.message.includes('CODEX_PEER2_READONLY_OK'));

    // 6. Real peer history query across peer2 & all nodes
    const histPeer2 = await bridge.nami_peer_history({ node: 'peer2-orcad', limit: 20 });
    assert.equal(histPeer2.ok, true);
    assert.ok(histPeer2.nodesQueried.includes('peer2-orcad'));
    assert.ok(histPeer2.items.some((i) => i.runId === nwDispatch.bridgeRunId));
    assert.ok(histPeer2.items.some((i) => i.runId === codexDispatch.bridgeRunId));
    assert.equal(containsSensitiveLeak(JSON.stringify(histPeer2)).leaked, false);

    // 7. Real cross-node background dispatch + <= 5s emergency peer stop
    const bgRun = await bridge.nami_peer_dispatch({
      node: 'peer2-orcad',
      target: 'sleep-test',
      prompt: 'long task on peer2 for stop test',
      cwd: sandbox,
      background: true,
    });
    assert.equal(bgRun.ok, true, `peer2 background dispatch failed: ${JSON.stringify(bgRun)}`);
    assert.equal(bgRun.status, 'running');
    assert.ok(bgRun.terminalHandle);

    const stopRes = await bridge.nami_peer_stop({ bridgeRunId: bgRun.bridgeRunId });
    assert.equal(stopRes.ok, true, `peer2 stop failed: ${JSON.stringify(stopRes)}`);
    assert.equal(stopRes.stopped, true);
    assert.ok(stopRes.elapsedMs <= 5000, `Expected peer stop <= 5000ms, got ${stopRes.elapsedMs}ms`);
    assert.equal(stopRes.status, 'cancelled');

    // Audit rendered board HTML for zero peer2 secret leaks
    const boardHtml = fs.readFileSync(boardOutPath, 'utf8');
    assert.equal(containsSensitiveLeak(boardHtml).leaked, false);
    for (const s of peer2Secrets) {
      assert.equal(boardHtml.includes(s), false, 'Peer2 secret leaked into mission-board.html');
    }

    // 8. Cleanly stop second isolated orcad daemon (<= 3s, 0 orphans)
    stopDaemonRes = await stopDaemon(peer2DaemonOpts);
    assert.equal(stopDaemonRes.ok, true, `stopDaemon failed: ${JSON.stringify(stopDaemonRes)}`);
    assert.equal(stopDaemonRes.stopped, true);
    assert.ok(stopDaemonRes.elapsedMs <= 3000, `Expected orcad teardown <= 3000ms, got ${stopDaemonRes.elapsedMs}ms`);
    assert.equal(stopDaemonRes.orphanCount, 0, 'Expected 0 orphan headless orcad processes');
    assert.equal(isProcessAlive(peer2.pid), false, 'Peer2 orcad PID must not remain alive');

    console.log(
      `[PHASE2 METRIC] Real Dual-Orcad E2E PASS | peer2Port=${peer2.port} topoMs=${peerNode.latencyMs} nwDispatchMs=${nwDispatch.elapsedMs} codexReadOnlyMs=${codexDispatch.elapsedMs} peerStopMs=${stopRes.elapsedMs} orcadTeardownMs=${stopDaemonRes.elapsedMs} orphans=${stopDaemonRes.orphanCount}`
    );
  } finally {
    if (peer2 && (!stopDaemonRes || !stopDaemonRes.stopped)) {
      await stopDaemon(peer2DaemonOpts).catch(() => {});
    }
    const mainOrcaAfter = await inspectMainOrcaProcess();
    assert.equal(
      mainOrcaAfter.mainOrcaPid,
      mainOrcaBefore.mainOrcaPid,
      'Main Orca.app PID must remain completely untouched'
    );
    const prodDaemonAfter = readDaemonStateRaw();
    if (prodDaemonBefore?.running && prodDaemonBefore?.pid) {
      assert.equal(
        prodDaemonAfter?.pid,
        prodDaemonBefore.pid,
        'Production plugin daemon PID must remain completely untouched'
      );
    }
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('4. Mission Board HTML (modules, zero CDN, zero leaks, JS syntax) + MCP 13 tools + node --check all modules', async () => {
  const tempRoot = makeTempDir('nami-orca-p2-board-mcp-');
  const boardPath = path.join(tempRoot, 'mission-board.html');
  const peersFile = path.join(tempRoot, 'peers.json');
  const stateDir = path.join(tempRoot, 'ledger');

  try {
    // A. Render Mission Board and validate HTML/CSS/JS integrity
    const bridge = createBridge({
      stateDir,
      peersFile,
      includeOrcaEnvs: false,
    });
    const rendered = await bridge.orca_render_mission_board({ outPath: boardPath });
    assert.equal(rendered.ok, true, `Board render failed: ${JSON.stringify(rendered)}`);
    assert.equal(rendered.leakedSecrets, 0);
    assert.equal(fs.existsSync(boardPath), true);

    const html = fs.readFileSync(boardPath, 'utf8');
    assert.equal(containsSensitiveLeak(html).leaked, false);
    assert.equal(/https?:\/\/[^\s"'<>]+(?:cdn|unpkg|jsdelivr|googleapis|cloudflare|fonts\.gstatic)/i.test(html), false, 'Board HTML must have zero external CDN dependencies');
    assert.ok(html.includes('Mesh Topology'), 'Board must include Mesh Topology module');
    assert.ok(html.includes('Capability Atlas'), 'Board must include Capability Atlas module');
    assert.ok(html.includes('Swimlane'), 'Board must include Swimlane module');
    assert.ok(html.includes('跨端纳米 Work 会话与执行台账检索'), 'Board must include Cross-Node History Search module');
    assert.ok(html.includes('data-theme="dark"') && html.includes('theme-toggle'), 'Board must support dark/light theme toggle');
    assert.ok(html.includes('overflow-x: hidden') && html.includes('@media (max-width: 640px)'), 'Board must support responsive 390px mobile zero-overflow');

    // Verify embedded inline JS compiles with 0 syntax errors
    const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.ok(scriptMatches.length >= 1, 'Expected inline JS script block in mission-board.html');
    for (const m of scriptMatches) {
      assert.doesNotThrow(() => new Function(m[1]), 'Inline JS in mission-board.html must have zero syntax errors');
    }

    // B. Verify node --check passes on all src/*.mjs and bin/*.mjs
    const srcFiles = fs
      .readdirSync(path.join(REPO_ROOT, 'src'))
      .filter((f) => f.endsWith('.mjs'))
      .map((f) => path.join(REPO_ROOT, 'src', f));
    const binFiles = fs
      .readdirSync(path.join(REPO_ROOT, 'bin'))
      .filter((f) => f.endsWith('.mjs'))
      .map((f) => path.join(REPO_ROOT, 'bin', f));
    for (const file of [...srcFiles, ...binFiles]) {
      await execFileAsync(process.execPath, ['--check', file], { timeout: 5000 });
    }

    // C. Verify MCP stdio server exposes all 13 Phase 0/1/2 tools and writes board strictly to ORCA_DRIVER_STATE_DIR
    const mcpStateDir = path.join(tempRoot, 'mcp-state');
    const proc = spawn(process.execPath, [MCP_BIN], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, NAMI_ORCA_PEERS_FILE: peersFile, NAMI_ORCA_STATE_DIR: stateDir, ORCA_DRIVER_STATE_DIR: mcpStateDir },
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
      const deadline = Date.now() + 20000;
      while (Date.now() < deadline) {
        if (responses.has(id)) return responses.get(id);
        await new Promise((r) => setTimeout(r, 25));
      }
      throw new Error(`Timed out waiting for MCP response id=${id} method=${method}`);
    };

    try {
      const init = await sendAndWait(1, 'initialize', {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'phase2-test', version: '0.3.1' },
      });
      assert.equal(init.result.serverInfo.version, '0.3.1');
      proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

      const list = await sendAndWait(2, 'tools/list');
      const names = list.result.tools.map((t) => t.name).sort();
      assert.equal(names.length, 13);
      for (const requiredTool of [
        'orca_fleet_status',
        'orca_dispatch_agent',
        'orca_query_run',
        'orca_ask_followup',
        'orca_stop_run',
        'orca_maker_checker_pipeline',
        'orca_plugin_status',
        'orca_agent_matrix',
        'orca_mesh_topology',
        'nami_peer_history',
        'nami_peer_dispatch',
        'nami_peer_stop',
        'orca_render_mission_board',
      ]) {
        assert.ok(names.includes(requiredTool), `Missing MCP tool: ${requiredTool}`);
      }

      const topoCall = await sendAndWait(3, 'tools/call', {
        name: 'orca_mesh_topology',
        arguments: { includeOrcaEnvs: false },
      });
      assert.equal(topoCall.result.isError, false);
      assert.equal(topoCall.result.structuredContent.ok, true);

      const histCall = await sendAndWait(4, 'tools/call', {
        name: 'nami_peer_history',
        arguments: { node: 'local', limit: 5 },
      });
      assert.equal(histCall.result.isError, false);
      assert.equal(histCall.result.structuredContent.ok, true);

      const mcpBoardOut = path.join(mcpStateDir, 'mission-board.html');
      const boardCall = await sendAndWait(5, 'tools/call', {
        name: 'orca_render_mission_board',
        arguments: { includeOrcaEnvs: false },
      });
      assert.equal(boardCall.result.isError, false);
      assert.equal(boardCall.result.structuredContent.ok, true);
      assert.equal(boardCall.result.structuredContent.leakedSecrets, 0);
      assert.equal(fs.existsSync(mcpBoardOut), true);
      assert.equal(boardCall.result.structuredContent.outputPath, fs.realpathSync(mcpBoardOut));
    } finally {
      proc.kill('SIGTERM');
    }
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});
