import { readBoundTerminal, readCreatedTerminalHandle, readTerminalRows, rejectedOrcaResponse, remoteTerminalClosed } from './orca-terminal-evidence.mjs';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { probeAgentMatrix } from './agent-matrix.mjs';
import { withFileLock } from './ledger.mjs';
import { resolveOrcaCommand } from './executors.mjs';
import { isWindowsNativeExecutable, resolveOrcaBin } from './orca-installation.mjs';
import {
  DEFAULT_STATE_DIR,
  getDaemonStatus,
  getOctalMode,
  probeTcpPort,
  probeWebSocketEndpoint,
  writePrivateJsonAtomic,
} from './orcad-daemon.mjs';
import {
  SecurityError,
  assertSafeNodeName,
  openPrivateDirectory,
  protectWindowsState,
  readPrivateStateText,
  sanitizeData,
  sanitizeString,
} from './security.mjs';

const execFileAsync = promisify(execFile);
const HOME = os.homedir();

export const DEFAULT_PEERS_FILE = path.join(DEFAULT_STATE_DIR, 'peers.json');
export const DEFAULT_NAMIWORK_SESSIONS_DIR = path.join(HOME, '.namiwork', 'agents', 'namiwork', 'sessions');

export const AGENT_CAPABILITY_PROFILES = {
  'nami-pro': {
    id: 'nami-pro',
    displayName: '纳米 Pro (Claude Opus)',
    family: 'namiwork-model',
    badgeColor: '#a78bfa',
    specialties: ['复杂架构设计', '跨端任务编排', '深度代码重构', '安全边界审计'],
    recommendedRoles: ['主创构建', '跨端执行', '逻辑终审'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '纳米 Work 旗舰推理档位，擅长多端编排、端到端工程构建与高标准安全审校。',
  },
  'nami-max': {
    id: 'nami-max',
    displayName: '纳米 Max (GPT-6.2 Astra)',
    family: 'namiwork-model',
    badgeColor: '#38bdf8',
    specialties: ['高并发工程实现', '复杂算法推演', '全量回归验收', '长链路推理'],
    recommendedRoles: ['主创构建', '逻辑终审'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '纳米 Work 高算力模型档位，适合重型工程构建、复杂逻辑验证与终审把关。',
  },
  codex: {
    id: 'codex',
    displayName: 'Codex',
    family: 'cli-agent',
    badgeColor: '#22c55e',
    specialties: ['沙箱代码生成', '测试驱动开发', '多文件工程实现', 'JSONL 流式执行'],
    recommendedRoles: ['主创构建', '多文件重构'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '主力沙箱主创构建 Agent，支持 workspace-write 写入与 read-only 只读核验。',
  },
  claude: {
    id: 'claude',
    displayName: 'Claude Code',
    family: 'cli-agent',
    badgeColor: '#f59e0b',
    specialties: ['大规模多文件重构', '架构规范落地', '细粒度代码审校', '会话续接'],
    recommendedRoles: ['多文件重构', '主创构建', '独立只读质检'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '擅长复杂仓库上下文理解、多文件联动重构与 plan 模式独立审校。',
  },
  antigravity: {
    id: 'antigravity',
    displayName: 'Antigravity (Gemini 4)',
    family: 'cli-agent',
    badgeColor: '#06b6d4',
    specialties: ['独立只读代码质检', '安全漏洞扫描', '创审分离终审', '多视口布局校验'],
    recommendedRoles: ['独立只读质检', '逻辑终审'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '独立只读质检主力（--mode plan --sandbox），配合 SHA-256 零篡改校验闭环。',
  },
  cursor: {
    id: 'cursor',
    displayName: 'Cursor',
    family: 'cli-agent',
    badgeColor: '#ec4899',
    specialties: ['IDE 交互式重构', '前端视觉微调', '快速原型迭代', '工作区精准修改'],
    recommendedRoles: ['多文件重构', '跨端执行'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: 'IDE 深度集成与 headless cursor-agent 协同，适合交互式代码打磨。',
  },
  namiwork: {
    id: 'namiwork',
    displayName: '纳米 Work 实例',
    family: 'orchestrator',
    badgeColor: '#6366f1',
    specialties: ['多端任务调度', '会话持久化管理', '多模型档位切换', '产物归档交付'],
    recommendedRoles: ['跨端执行', '主创构建'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '节点上的纳米 Work 本地实例，可跨端接力执行任务并沉淀会话台账。',
  },
};

export function buildAgentCapabilityProfile(agentId, runtimeMeta = {}) {
  const normalized = String(agentId || '').trim().toLowerCase();
  const base = AGENT_CAPABILITY_PROFILES[normalized] || {
    id: normalized || 'unknown',
    displayName: runtimeMeta.displayName || runtimeMeta.name || agentId || 'Agent',
    family: 'cli-agent',
    badgeColor: '#64748b',
    specialties: ['通用代码辅助', '终端任务执行'],
    recommendedRoles: ['跨端执行'],
    supportsReadOnlyReview: true,
    supportsSandboxMaker: true,
    summary: '节点环境内已发现的 Orca 托管 Agent。',
  };

  return {
    id: base.id,
    displayName: runtimeMeta.displayName || base.displayName,
    family: base.family,
    badgeColor: base.badgeColor,
    status: runtimeMeta.status || (runtimeMeta.installed === false ? 'not_installed' : 'ready'),
    installed: runtimeMeta.installed !== undefined ? Boolean(runtimeMeta.installed) : true,
    authenticated: runtimeMeta.authenticated !== undefined ? Boolean(runtimeMeta.authenticated) : true,
    version: runtimeMeta.version || null,
    orcaManaged: Boolean(runtimeMeta.orcaManaged),
    isDefaultInOrca: Boolean(runtimeMeta.isDefaultInOrca || runtimeMeta.default),
    specialties: [...base.specialties],
    recommendedRoles: [...base.recommendedRoles],
    supportsReadOnlyReview: base.supportsReadOnlyReview,
    supportsSandboxMaker: base.supportsSandboxMaker,
    summary: base.summary,
  };
}

export function resolvePeersFile(options = {}) {
  if (options.peersFile) return path.resolve(options.peersFile);
  if (process.env.NAMI_ORCA_PEERS_FILE) return path.resolve(process.env.NAMI_ORCA_PEERS_FILE);
  if (options.pluginStateDir) return path.join(path.resolve(options.pluginStateDir), 'peers.json');
  if (options.pluginDir) return path.join(path.resolve(options.pluginDir), 'state', 'peers.json');
  return DEFAULT_PEERS_FILE;
}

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

function isExecutable(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return false;
    const st = fs.statSync(filePath);
    if (!st.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export { resolveOrcaBin };

export function resolveNamiWorkBin(options = {}) {
  const command = process.platform === 'win32' ? 'namiwork.exe' : 'namiwork';
  const candidates = [
    options.namiworkBin,
    process.env.NAMIWORK_CLI_BIN,
    path.join(HOME, '.local', 'bin', command),
    '/Applications/Namiwork.app/Contents/Resources/bundled-nmcore/darwin-arm64/namiwork',
    '/opt/homebrew/bin/namiwork',
    '/usr/local/bin/namiwork',
    ...(process.env.PATH || '').split(path.delimiter).filter(path.isAbsolute).map((part) => path.join(part, command)),
  ].filter(Boolean);

  for (const c of candidates) {
    try {
      const physical = fs.realpathSync(path.resolve(c));
      if (isExecutable(physical) && (process.platform !== 'win32' || isWindowsNativeExecutable(physical))) return physical;
    } catch {}
  }
  return null;
}

async function execJsonCommand(bin, args, { timeoutMs = 5000, env = null } = {}) {
  const started = Date.now();
  try {
    const command = resolveOrcaCommand(bin, args);
    const { stdout, stderr } = await execFileAsync(command.command, command.args, {
      timeout: timeoutMs,
      killSignal: 'SIGKILL',
      maxBuffer: 10 * 1024 * 1024,
      env: (() => {
        const childEnv = {
          ...process.env,
          PATH: buildExpandedPath(),
          ...(env || {}),
        };
        if (env && env.ORCA_PAIRING_CODE) {
          delete childEnv.ORCA_ENVIRONMENT;
        } else if (Array.isArray(args) && args.includes("--environment")) {
          delete childEnv.ORCA_PAIRING_CODE;
        }
        return childEnv;
      })(),
    });
    const elapsedMs = Date.now() - started;
    const text = (stdout || '').trim();
    if (!text) {
      return { ok: false, elapsedMs, data: null, raw: '', stderr: sanitizeString(stderr || ''), error: 'EMPTY_OUTPUT' };
    }
    try {
      const parsed = JSON.parse(text);
      return { ok: true, elapsedMs, data: parsed, raw: text, stderr: sanitizeString(stderr || ''), error: null };
    } catch {
      // Try last JSON object line
      const lines = text.split('\n').reverse();
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
          try {
            return {
              ok: true,
              elapsedMs,
              data: JSON.parse(trimmed),
              raw: trimmed,
              stderr: sanitizeString(stderr || ''),
              error: null,
            };
          } catch {
            // continue
          }
        }
      }
      return {
        ok: false,
        elapsedMs,
        data: null,
        raw: sanitizeString(text.slice(0, 400)),
        stderr: sanitizeString(stderr || ''),
        error: 'INVALID_JSON',
      };
    }
  } catch (err) {
    const rejected = rejectedOrcaResponse(err);
    if (rejected) return { ok: true, data: rejected, error: null, elapsedMs: Date.now() - started };
    return {
      ok: false,
      timedOut: Boolean(err?.killed && err?.signal === 'SIGKILL'),
      elapsedMs: Date.now() - started,
      data: null,
      raw: sanitizeString(String(err?.stdout || '').slice(0, 400)),
      stderr: sanitizeString(String(err?.stderr || err?.message || '').slice(0, 400)),
      error: sanitizeString(err?.code === 'ETIMEDOUT' || err?.killed ? 'TIMEOUT' : err?.message || 'EXEC_FAILED'),
    };
  }
}

export function readPeersStoreRaw(options = {}) {
  const peersFile = resolvePeersFile(options);
  const directory = openPrivateDirectory(path.dirname(peersFile));
  const text = readPrivateStateText(peersFile, directory, { maxBytes: 1024 * 1024, validateWindowsAcl: true });
  if (text === null) {
    return { schemaVersion: '1.0.0', updatedAt: null, peers: [] };
  }
  try {
    const parsed = JSON.parse(text);
    const peers = Array.isArray(parsed?.peers) ? parsed.peers : [];
    return {
      schemaVersion: parsed?.schemaVersion || '1.0.0',
      updatedAt: parsed?.updatedAt || null,
      peers,
    };
  } catch {
    return { schemaVersion: '1.0.0', updatedAt: null, peers: [] };
  }
}

function validateEndpointUrl(endpoint) {
  if (!endpoint) return null;
  if (typeof endpoint !== 'string' || !endpoint.trim()) return null;
  const trimmed = endpoint.trim();
  if (/^orca:\/\/pair/i.test(trimmed)) {
    throw new SecurityError(
      'Endpoint must be a ws(s):// or http(s):// URL; pass pairing codes via pairingCode / pairingCodeRef instead.',
      'INVALID_ENDPOINT'
    );
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new SecurityError(`Invalid endpoint URL "${sanitizeString(trimmed)}".`, 'INVALID_ENDPOINT');
  }
  if (!['ws:', 'wss:', 'http:', 'https:'].includes(parsed.protocol)) {
    throw new SecurityError(`Unsupported endpoint protocol "${parsed.protocol}".`, 'INVALID_ENDPOINT');
  }
  // Never store embedded username/password or query secrets in endpoint
  return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname}`;
}

function validatePlatform(platform) {
  const p = String(platform || 'darwin').trim().toLowerCase();
  if (!['darwin', 'win32', 'linux'].includes(p)) {
    throw new SecurityError(`Unsupported platform "${sanitizeString(p)}". Expected darwin | win32 | linux.`, 'INVALID_PLATFORM');
  }
  return p;
}

function sanitizePeerEntryForPublic(rawPeer) {
  return sanitizeData({
    name: rawPeer.name,
    source: rawPeer.source || 'custom-peer',
    platform: rawPeer.platform || 'darwin',
    endpoint: rawPeer.endpoint ? sanitizeString(rawPeer.endpoint) : null,
    pairingCodeRef: rawPeer.pairingCodeRef ? sanitizeString(rawPeer.pairingCodeRef) : null,
    hasPairingCode: Boolean(rawPeer.pairingCode || rawPeer.pairingCodeRef || rawPeer.orcadUserData),
    orcadUserData: rawPeer.orcadUserData || null,
    defaultCwd: rawPeer.defaultCwd || null,
    notes: rawPeer.notes ? sanitizeString(rawPeer.notes) : null,
    addedAt: rawPeer.addedAt || null,
    updatedAt: rawPeer.updatedAt || null,
  });
}

export function addPeer(peerInput = {}, options = {}) {
  const name = assertSafeNodeName(peerInput.name);
  if (name === 'local' || name === 'all') {
    throw new SecurityError(`Peer name "${name}" is reserved.`, 'RESERVED_NODE_NAME');
  }

  const platform = validatePlatform(peerInput.platform || process.platform);
  const endpoint = peerInput.endpoint ? validateEndpointUrl(peerInput.endpoint) : null;
  const pairingCodeRef =
    typeof peerInput.pairingCodeRef === 'string' && peerInput.pairingCodeRef.trim()
      ? peerInput.pairingCodeRef.trim()
      : null;
  const pairingCode =
    typeof peerInput.pairingCode === 'string' && peerInput.pairingCode.trim()
      ? peerInput.pairingCode.trim()
      : null;
  const orcadUserData =
    typeof peerInput.orcadUserData === 'string' && peerInput.orcadUserData.trim()
      ? path.resolve(peerInput.orcadUserData.trim())
      : null;
  const defaultCwd =
    typeof peerInput.defaultCwd === 'string' && peerInput.defaultCwd.trim()
      ? peerInput.defaultCwd.trim()
      : null;
  const notes = typeof peerInput.notes === 'string' && peerInput.notes.trim() ? peerInput.notes.trim() : null;

  const peersFile = resolvePeersFile(options);
  const directory = openPrivateDirectory(path.dirname(peersFile), { create: true });
  return withFileLock(peersFile, () => {
    directory.validate();
    const store = readPeersStoreRaw(options);
    const now = new Date().toISOString();

    const existingIdx = store.peers.findIndex((p) => p.name === name);
    const prev = existingIdx >= 0 ? store.peers[existingIdx] : null;

    const nextEntry = {
      name,
      source: 'custom-peer',
      platform,
      endpoint: endpoint ?? prev?.endpoint ?? null,
      pairingCodeRef: pairingCodeRef ?? prev?.pairingCodeRef ?? null,
      ...(pairingCode ? { pairingCode } : prev?.pairingCode ? { pairingCode: prev.pairingCode } : {}),
      orcadUserData: orcadUserData ?? prev?.orcadUserData ?? null,
      defaultCwd: defaultCwd ?? prev?.defaultCwd ?? null,
      notes: notes ?? prev?.notes ?? null,
      addedAt: prev?.addedAt || now,
      updatedAt: now,
    };

    if (existingIdx >= 0) {
      store.peers[existingIdx] = nextEntry;
    } else {
      store.peers.push(nextEntry);
    }
    store.updatedAt = now;

    writePrivateJsonAtomic(peersFile, store);

    return sanitizeData({
      ok: true,
      action: existingIdx >= 0 ? 'updated' : 'added',
      peersFile,
      peersFileMode: getOctalMode(peersFile),
      peersDirMode: getOctalMode(path.dirname(peersFile)),
      peer: sanitizePeerEntryForPublic(nextEntry),
      credentialsRedacted: true,
    });
  });
}

export function removePeer(nameInput, options = {}) {
  const name = assertSafeNodeName(nameInput);
  const peersFile = resolvePeersFile(options);
  fs.mkdirSync(path.dirname(peersFile), { recursive: true, mode: 0o700 });
  return withFileLock(peersFile, () => {
    const store = readPeersStoreRaw(options);
    const before = store.peers.length;
    store.peers = store.peers.filter((p) => p.name !== name);
    const removed = store.peers.length < before;

    if (removed || fs.existsSync(peersFile)) {
      store.updatedAt = new Date().toISOString();
      writePrivateJsonAtomic(peersFile, store);
    }

    return sanitizeData({
      ok: true,
      removed,
      name,
      remainingCount: store.peers.length,
      peersFile,
      peersFileMode: getOctalMode(peersFile),
      credentialsRedacted: true,
    });
  });
}

export function listPeers(options = {}) {
  const peersFile = resolvePeersFile(options);
  const store = readPeersStoreRaw(options);
  return sanitizeData({
    ok: true,
    peersFile,
    peersFileMode: getOctalMode(peersFile),
    count: store.peers.length,
    peers: store.peers.map(sanitizePeerEntryForPublic),
    credentialsRedacted: true,
  });
}

function readPrivatePeerFile(file) {
  try {
    const dir = openPrivateDirectory(path.dirname(file), { create: false });
    const text = readPrivateStateText(file, dir, { maxBytes: 65536, validateWindowsAcl: true });
    return typeof text === 'string' ? text.trim() : null;
  } catch {
    return null;
  }
}

/**
 * Internal-only helper: resolves the real secret pairingCode (if configured) for a custom peer.
 * NEVER expose the returned object directly to user output, logs, ledger, or HTML.
 */
function resolvePairingSecretFromPeer(rawPeer) {
  if (!rawPeer) return null;
  const isPairing = (candidate) => typeof candidate === 'string' && /^orca:\/\/pair\?/.test(candidate) && candidate.length <= 16384;
  if (isPairing(rawPeer.pairingCode)) {
    return rawPeer.pairingCode;
  }

  const tryRead = (file) => {
    const text = readPrivatePeerFile(file);
    if (isPairing(text)) return text;
    if (!text) return null;
    try {
      const parsed = JSON.parse(text);
      const code = parsed?.privateCredentials?.pairing?.url || parsed?.pairing?.url ||
        parsed?.pairingUrl || parsed?.pairingCode;
      return isPairing(code) ? code : null;
    } catch { return null; }
  };

  const ref = rawPeer.pairingCodeRef;
  if (typeof ref === 'string' && ref.trim()) {
    if (ref.startsWith('env:')) {
      const varName = ref.slice(4).trim();
      if (varName && isPairing(process.env[varName])) return process.env[varName];
    } else if (ref.startsWith('file:')) {
      const configured = tryRead(path.resolve(ref.slice(5).trim()));
      if (configured) return configured;
    }
  }

  if (rawPeer.orcadUserData) {
    const candidateState = path.join(path.dirname(path.resolve(rawPeer.orcadUserData)), 'state', 'daemon.json');
    return tryRead(candidateState);
  }

  return null;
}

function parseHostPort(endpoint) {
  if (!endpoint || typeof endpoint !== 'string') return { host: null, port: null };
  try {
    const u = new URL(endpoint);
    const port = u.port ? Number(u.port) : u.protocol === 'wss:' || u.protocol === 'https:' ? 443 : 80;
    return {
      host: u.hostname.replace(/^\[|\]$/g, ''), port: Number.isInteger(port) ? port : null,
      secure: ['https:', 'wss:'].includes(u.protocol), pathname: u.pathname,
    };
  } catch {
    return { host: null, port: null };
  }
}

function localPeerRecovery(peer, pairingCode) {
  if (!pairingCode || typeof peer.orcadUserData !== 'string') return null;
  const declared = parseHostPort(peer.endpoint);
  // Local headless orcad binds strictly to IPv4 127.0.0.1; require exact host match (no localhost/::1 mixing)
  if (declared.host !== '127.0.0.1') return null;
  try {
    const pair = new URL(pairingCode);
    const encoded = pair.searchParams.get('code');
    if (pair.protocol !== 'orca:' || pair.hostname !== 'pair' || !encoded || encoded.length > 16384) return null;
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    const target = parseHostPort(payload.endpoint);
    if (target.host !== declared.host || target.port !== declared.port ||
        target.secure !== declared.secure || target.pathname !== declared.pathname) return null;
    const userDataDir = fs.realpathSync(peer.orcadUserData);
    const pluginDir = path.dirname(userDataDir);
    const rawRef = peer.pairingCodeRef?.startsWith('file:') ? peer.pairingCodeRef.slice(5).trim() : null;
    const requestedState = path.resolve(rawRef || path.join(pluginDir, 'state', 'daemon.json'));
    const stateDirObj = openPrivateDirectory(path.dirname(requestedState), { create: false });
    const stateDir = stateDirObj.physical;
    const stateFile = path.join(stateDir, path.basename(requestedState));
    if (path.basename(stateFile) !== 'daemon.json' ||
        path.relative(pluginDir, stateDir).split(path.sep)[0] === '..') return null;
    const rawText = readPrivateStateText(stateFile, stateDirObj, { maxBytes: 65536, validateWindowsAcl: true });
    if (!rawText) return null;
    const raw = JSON.parse(rawText);
    if (raw?.privateCredentials?.pairing?.url !== pairingCode || !raw.running ||
        raw.host !== target.host ||
        raw.port !== target.port || typeof raw.runtimeId !== 'string' || !raw.runtimeId) return null;
    return { pluginDir, stateDir, stateFile, userDataDir, host: target.host, port: target.port, runtimeId: raw.runtimeId };
  } catch { return null; }
}

async function verifyLocalPeer(recovery, repoResponse) {
  if (!recovery || repoResponse?.ok !== true || repoResponse.data?.ok !== true ||
      repoResponse.data?._meta?.runtimeId !== recovery.runtimeId) return null;
  try {
    const status = await getDaemonStatus(recovery);
    if (!status.healthy || !status.listenerIdentity || !status.isolatedFromMainOrca ||
        status.host !== recovery.host ||
        status.port !== recovery.port || status.runtimeId !== recovery.runtimeId || !status.statePermissionsVerified) return null;
    return { ...recovery, listenerIdentity: status.listenerIdentity };
  } catch { return null; }
}

export async function verifyLocalPeerBinding(binding) {
  try {
    if (!binding || typeof binding.host !== 'string' || !binding.host) return false;
    const status = await getDaemonStatus(binding);
    return status.healthy && status.statePermissionsVerified && status.isolatedFromMainOrca &&
      status.host === binding.host &&
      status.port === binding.port && status.runtimeId === binding.runtimeId && status.listenerIdentity === binding.listenerIdentity;
  } catch { return false; }
}

function inferPlatformFromRepos(repos, fallback = 'unknown') {
  if (!Array.isArray(repos) || repos.length === 0) return fallback;
  for (const r of repos) {
    const p = String(r?.path || '');
    if (/^[A-Za-z]:[\\/]/.test(p)) return 'win32';
    if (p.startsWith('/Users/')) return 'darwin';
    if (p.startsWith('/home/') || p.startsWith('/root/') || p.startsWith('/var/')) return 'linux';
  }
  return fallback;
}

const REMOTE_PROBE_CACHE = new Map();
const DEFAULT_REMOTE_PROBE_CACHE_TTL_MS = 120000;

function readRemoteProbeCache(cacheKey, ttlMs) {
  if (!cacheKey || !ttlMs || ttlMs <= 0) return null;
  const entry = REMOTE_PROBE_CACHE.get(cacheKey);
  if (!entry) return null;
  if (Date.now() - entry.at > ttlMs) {
    REMOTE_PROBE_CACHE.delete(cacheKey);
    return null;
  }
  return entry.value;
}

function writeRemoteProbeCache(cacheKey, value) {
  if (!cacheKey) return;
  REMOTE_PROBE_CACHE.set(cacheKey, { at: Date.now(), value });
}

function buildRemoteWorktreeSelectors(repos) {
  const idSelectors = [];
  const pathSelectors = [];
  for (const r of Array.isArray(repos) ? repos : []) {
    const repoPath = String(r?.path || '');
    if (!repoPath) continue;
    if (r?.id) idSelectors.push(`id:${r.id}::${repoPath}`);
    pathSelectors.push(`path:${repoPath}`);
  }
  return [...new Set([...idSelectors, ...pathSelectors])];
}

function buildRemoteNamiWorkProbeCommand(platform) {
  if (platform === 'win32') {
    // Use cmd.exe (not PowerShell): Windows Group Policy can block powershell.exe entirely,
    // while `cmd.exe /c` works from both cmd and PowerShell host shells.
    // Detect batch-only installations without invoking their wrapper.
    return 'cmd.exe /c "where namiwork.exe >nul 2>&1 & if errorlevel 1 (where namiwork >nul 2>&1 && (echo NAMI_ORCA_NW_FOUND & echo NAMI_ORCA_NW_VER_ERR) || echo NAMI_ORCA_NW_MISSING) else (where namiwork.exe & echo NAMI_ORCA_NW_FOUND & (namiwork.exe --version || echo NAMI_ORCA_NW_VER_ERR)) & echo NAMI_ORCA_NW_DONE"';
  }

  const script =
    'if command -v namiwork >/dev/null 2>&1; then printf "NAMI_ORCA_NW_PATH:%s\\n" "$(command -v namiwork)"; namiwork --version || printf "NAMI_ORCA_NW_VER_ERR\\n"; else printf "NAMI_ORCA_NW_MISSING\\n"; fi; printf "NAMI_ORCA_NW_DONE\\n"';
  return `sh -lc '${script}'`;
}

const PROBE_ECHO_LINE_PATTERNS = [
  /echo\s+NAMI_ORCA_NW_/i,
  /where\s+namiwork/i,
  /command\s+-v\s+namiwork/i,
  /printf\s+"NAMI_ORCA_NW/i,
  /NAMI_ORCA_NW_PATH:%s/i,
];

/**
 * Parse probe output from a remote terminal tail.
 * The terminal echoes the typed command back, so only standalone output lines count;
 * echoed command fragments (including PTY-wrapped ones) are discarded before matching markers.
 */
function parseRemoteNamiWorkProbeTail(text) {
  const lines = String(text || '')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .filter((line) => !PROBE_ECHO_LINE_PATTERNS.some((rx) => rx.test(line)));

  const done = lines.some((line) => line === 'NAMI_ORCA_NW_DONE');
  const missing = lines.some((line) => line === 'NAMI_ORCA_NW_MISSING');
  const found = lines.some((line) => line === 'NAMI_ORCA_NW_FOUND');
  const versionError = lines.some((line) => line === 'NAMI_ORCA_NW_VER_ERR');

  let binaryPath = null;
  const pathLine = lines.find((line) => line.startsWith('NAMI_ORCA_NW_PATH:'));
  if (pathLine) {
    binaryPath = pathLine.slice('NAMI_ORCA_NW_PATH:'.length).trim() || null;
  } else {
    const whereLine = lines.find(
      (line) => !line.startsWith('NAMI_ORCA_NW') && /[\\/]namiwork(\.exe)?$/i.test(line)
    );
    if (whereLine) binaryPath = whereLine;
  }

  let version = null;
  const versionLine = lines.find((line) => /^namiwork\s+[0-9][0-9A-Za-z._-]*$/i.test(line));
  if (versionLine) version = versionLine.split(/\s+/)[1];

  return {
    done,
    missing,
    found,
    versionError,
    binaryPath,
    version,
  };
}

/**
 * Probe a remote node for a real `namiwork` CLI by running a fixed, input-free command
 * inside a short-lived Orca terminal (created, read, then always closed).
 * Never sends pairing codes or tokens through argv.
 */
export async function probeRemoteNamiWorkCli(
  orcaBin,
  {
    baseArgs = [],
    env = null,
    platform = 'unknown',
    repos = [],
    timeoutMs = 10000,
    cacheKey = null,
    cacheTtlMs = DEFAULT_REMOTE_PROBE_CACHE_TTL_MS,
  } = {}
) {
  if (!orcaBin) return { probed: false, reason: 'orca_cli_unavailable' };

  const selectors = buildRemoteWorktreeSelectors(repos);
  if (selectors.length === 0) return { probed: false, reason: 'no_remote_worktree' };

  const cached = readRemoteProbeCache(cacheKey, cacheTtlMs);
  if (cached) return cached;

  const command = buildRemoteNamiWorkProbeCommand(platform === 'win32' ? 'win32' : 'posix');
  const title = `nami-orca-probe-${randomBytes(12).toString('hex')}`;
  const deadline = Date.now() + Math.max(2000, Math.min(Number(timeoutMs) || 10000, 20000));
  let handle = null;
  let uncertainCreate = false;
  let cacheable = false;
  let cleanupVerified = true;
  let result = { probed: false, reason: 'remote_terminal_create_failed' };

  try {
    for (const selector of selectors) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const createRes = await execJsonCommand(
        orcaBin,
        [...baseArgs, 'terminal', 'create', '--worktree', selector, '--title', title, '--command', command, '--json'],
        { timeoutMs: remaining, env }
      );
      if (createRes.ok && createRes.data?.ok === false) continue;
      handle = readCreatedTerminalHandle(createRes, title);
      if (!handle) uncertainCreate = true;
      break;
    }

    if (!handle) {
      // Do not negative-cache transient terminal creation failures so a retry can recover immediately.
      return result;
    }

    let tailText = '';
    let terminalExited = false;
    while (Date.now() < deadline) {
      const readRes = await execJsonCommand(
        orcaBin,
        [...baseArgs, 'terminal', 'read', '--terminal', handle, '--limit', '200', '--json'],
        { timeoutMs: Math.max(1, Math.min(8000, deadline - Date.now())), env }
      );
      if (Date.now() >= deadline) break;
      const term = readBoundTerminal(readRes, handle);
      if (term) {
        const tail = Array.isArray(term.tail)
          ? term.tail.map((row) => (typeof row === 'string' ? row : row?.text ?? row?.line ?? '')).join('\n')
          : typeof term.tail === 'string'
            ? term.tail
            : '';
        if (tail) tailText = tail;
        if (parseRemoteNamiWorkProbeTail(tailText).done) break;
        if (term.status === 'exited') {
          terminalExited = true;
          break;
        }
      }
      if (Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, Math.min(250, deadline - Date.now())));
    }

    const parsed = parseRemoteNamiWorkProbeTail(tailText);
    if (!parsed.done) {
      result = { probed: false, reason: terminalExited ? 'remote_probe_incomplete' : 'remote_probe_timeout' };
    } else if (parsed.missing && !parsed.binaryPath && !parsed.found) {
      result = {
        probed: true,
        installed: false,
        ready: false,
        binaryPath: null,
        version: null,
        probeNote: 'remote_namiwork_cli_missing',
      };
      cacheable = true;
    } else if (!parsed.binaryPath && !parsed.found) {
      // DONE alone without explicit MISSING or FOUND is ambiguous; do not cache as missing.
      result = { probed: false, reason: 'remote_probe_ambiguous' };
    } else if (parsed.versionError || !parsed.version) {
      // Binary located, but version check failed or version could not be parsed: installed=true, readiness unverified, do not cache.
      result = {
        probed: true,
        installed: true,
        ready: false,
        binaryPath: sanitizeString(parsed.binaryPath),
        version: null,
        probeNote: parsed.versionError
          ? 'remote_namiwork_cli_version_failed'
          : 'remote_namiwork_cli_version_unverified',
      };
    } else {
      result = {
        probed: true,
        installed: true,
        ready: true,
        binaryPath: sanitizeString(parsed.binaryPath),
        version: parsed.version,
        probeNote: 'remote_namiwork_cli_probed',
      };
      cacheable = true;
    }

  } finally {
    const cleanupDeadline = Date.now() + 5000;
    while (!handle && uncertainCreate && Date.now() < cleanupDeadline) {
      const response = await execJsonCommand(orcaBin, [...baseArgs, 'terminal', 'list', '--json'], {
        timeoutMs: Math.min(1000, Math.max(1, cleanupDeadline - Date.now())), env,
      });
      const matches = (readTerminalRows(response) || []).filter((row) => row.title === title);
      if (matches.length === 1) handle = matches[0].handle || matches[0].id;
      const remaining = cleanupDeadline - Date.now();
      if (!handle && remaining > 0) await new Promise((resolve) => setTimeout(resolve, Math.min(220, remaining)));
    }
    if (handle) {
      cleanupVerified = false;
      while (!cleanupVerified && Date.now() < cleanupDeadline) {
        const remaining = () => Math.max(1, Math.min(1000, cleanupDeadline - Date.now()));
        await execJsonCommand(orcaBin, [...baseArgs, 'terminal', 'close', '--terminal', handle, '--json'], { timeoutMs: remaining(), env });
        if (Date.now() >= cleanupDeadline) break;
        const listed = await execJsonCommand(orcaBin, [...baseArgs, 'terminal', 'list', '--json'], { timeoutMs: remaining(), env });
        const rows = readTerminalRows(listed);
        if (rows) cleanupVerified = remoteTerminalClosed(rows, handle);
        if (!cleanupVerified && Date.now() < cleanupDeadline) await new Promise((resolve) => setTimeout(resolve, Math.min(220, cleanupDeadline - Date.now())));
      }
    }
    result.cleanupVerified = handle ? cleanupVerified : !uncertainCreate;
    if (!result.cleanupVerified && !result.probed) result.reason = 'remote_probe_cleanup_unverified';
  }
  if (!cleanupVerified) return { ...result, probed: false, ready: false, reason: 'remote_probe_cleanup_unverified' };
  if (cacheable) writeRemoteProbeCache(cacheKey, result);
  return result;
}

/**
 * Resolve remote Orca environment platform + default working directory from its registered repos.
 * Paired Orca environments expose no platform field, so repo paths are the reliable signal.
 */
export async function resolveOrcaEnvMeta(orcaBin, envName, options = {}) {
  if (!orcaBin || !envName) return { platform: 'unknown', defaultCwd: null, repoCount: 0, repos: [] };

  const cacheTtlMs = options.remoteEnvMetaCacheTtlMs ?? DEFAULT_REMOTE_PROBE_CACHE_TTL_MS;
  const cacheKey = `orca-env-meta:${orcaBin}:${envName}`;
  const cached = readRemoteProbeCache(cacheKey, cacheTtlMs);
  if (cached) return cached;

  const repoRes = await execJsonCommand(orcaBin, ['--environment', envName, 'repo', 'list', '--json'], {
    timeoutMs: options.probeTimeoutMs || 4000,
  });
  const hasReposArray = Boolean(repoRes.ok && repoRes.data?.ok !== false && Array.isArray(repoRes.data?.result?.repos));
  const repos = hasReposArray ? repoRes.data.result.repos : [];
  const meta = {
    platform: inferPlatformFromRepos(repos, 'unknown'),
    defaultCwd: repos.length > 0 && repos[0]?.path ? String(repos[0].path) : null,
    repoCount: repos.length,
    repos,
  };
  if (hasReposArray) {
    writeRemoteProbeCache(cacheKey, meta);
  }
  return hasReposArray ? meta : { ...meta, discoveryError: repoRes.timedOut ? 'REMOTE_REPO_DISCOVERY_TIMEOUT' : 'REMOTE_REPO_DISCOVERY_FAILED' };
}

function summarizeModelTiers(models) {
  if (!Array.isArray(models) || models.length === 0) {
    return { modelCount: 0, modelTiers: [], sampleModels: [] };
  }
  const tierSet = new Set();
  const sampleModels = [];
  for (const m of models) {
    const id = String(m?.id || m?.model || '');
    const name = String(m?.name || id);
    if (!id) continue;
    if (sampleModels.length < 8) {
      sampleModels.push({ id, name, provider: m?.provider || null });
    }
    const lower = `${id} ${name}`.toLowerCase();
    if (lower.includes('opus') || lower.includes('claude')) tierSet.add('纳米 Pro (Claude Opus)');
    if (lower.includes('astra') || lower.includes('gpt-6') || lower.includes('codex')) tierSet.add('纳米 Max (GPT-6.2 Astra)');
    if (lower.includes('gemini') || lower.includes('antigravity')) tierSet.add('Gemini / Antigravity');
    if (lower.includes('deepseek')) tierSet.add('DeepSeek');
    if (lower.includes('minimax')) tierSet.add('MiniMax');
    if (lower.includes('glm')) tierSet.add('GLM');
  }
  return {
    modelCount: models.length,
    modelTiers: [...tierSet],
    sampleModels,
  };
}

function countLocalSessionDirsReadOnly(sessionsDir = DEFAULT_NAMIWORK_SESSIONS_DIR) {
  try {
    if (!fs.existsSync(sessionsDir)) return 0;
    const entries = fs.readdirSync(sessionsDir, { withFileTypes: true });
    let count = 0;
    for (const ent of entries) {
      if (ent.name.startsWith('.')) continue;
      if (ent.isDirectory()) {
        const subDir = path.join(sessionsDir, ent.name);
        try {
          const subEntries = fs.readdirSync(subDir);
          count += subEntries.filter((n) => !n.startsWith('.')).length;
        } catch {
          count += 1;
        }
      } else {
        count += 1;
      }
    }
    return count;
  } catch {
    return 0;
  }
}

export async function probeLocalNamiWork(options = {}) {
  const binPath = resolveNamiWorkBin(options);
  if (!binPath) {
    const fallbackCount = countLocalSessionDirsReadOnly(options.namiworkSessionsDir);
    return {
      installed: false,
      ready: false,
      binaryPath: null,
      sessionCount: fallbackCount,
      modelCount: 0,
      modelTiers: [],
      sampleModels: [],
      probeSource: fallbackCount > 0 ? 'fs_metadata_count' : 'not_installed',
    };
  }

  const [sessionsRes, modelsRes] = await Promise.all([
    execJsonCommand(binPath, ['sessions', 'list', '--limit', '200', '--json'], { timeoutMs: 4500 }),
    execJsonCommand(binPath, ['models', 'list', '--json'], { timeoutMs: 4500 }),
  ]);

  let sessionCount = null;
  let probeSource = 'cli';
  if (sessionsRes.ok && sessionsRes.data) {
    if (typeof sessionsRes.data.count === 'number') {
      sessionCount = sessionsRes.data.count;
    } else if (Array.isArray(sessionsRes.data.sessions)) {
      sessionCount = sessionsRes.data.sessions.length;
    } else if (Array.isArray(sessionsRes.data)) {
      sessionCount = sessionsRes.data.length;
    }
  }
  if (sessionCount === null) {
    sessionCount = countLocalSessionDirsReadOnly(options.namiworkSessionsDir);
    probeSource = 'fs_metadata_count';
  }

  const modelsArr = Array.isArray(modelsRes.data)
    ? modelsRes.data
    : Array.isArray(modelsRes.data?.models)
      ? modelsRes.data.models
      : [];
  const modelSummary = summarizeModelTiers(modelsArr);

  return {
    installed: true,
    ready: Boolean(sessionsRes.ok || modelsRes.ok),
    binaryPath: binPath,
    sessionCount,
    modelCount: modelSummary.modelCount,
    modelTiers: modelSummary.modelTiers,
    sampleModels: modelSummary.sampleModels,
    probeSource,
  };
}

export async function discoverOrcaEnvironments(orcaBin, timeoutMs = 4500, { strict = false } = {}) {
  if (!orcaBin) return [];
  const res = await execJsonCommand(orcaBin, ['environment', 'list', '--json'], { timeoutMs });
  const usable = res.ok && res.data?.ok === true && Array.isArray(res.data?.result?.environments);
  if (strict && !usable) {
    throw new SecurityError(
      res.timedOut ? 'Orca environment discovery timed out.' : 'Orca environment discovery failed.',
      res.timedOut ? 'STOP_DISCOVERY_TIMEOUT' : 'STOP_DISCOVERY_FAILED'
    );
  }
  const envs = usable ? res.data.result.environments : [];
  return envs.map((e) => {
    const firstEp = Array.isArray(e.endpoints) && e.endpoints.length > 0 ? e.endpoints[0].endpoint : null;
    return {
      id: e.id || null,
      name: e.name,
      runtimeId: e.runtimeId || null,
      connectionDependency: e.connectionDependency || null,
      endpoint: firstEp ? sanitizeString(firstEp) : null,
      lastUsedAt: e.lastUsedAt || null,
    };
  });
}

/**
 * Probe a paired Orca environment strictly using `repo list --json` and `agent installed --json`
 * (NEVER `bot list` or `bots.roster`).
 */
export async function probeOrcaEnvironmentNode(orcaBin, envEntry, timeoutMs = 4500, options = {}) {
  const started = Date.now();
  if (!orcaBin) {
    return sanitizeData({
      node: envEntry.name,
      source: 'orca-env',
      environmentId: envEntry.id || null,
      online: false,
      latencyMs: Date.now() - started,
      platform: 'unknown',
      endpoint: envEntry.endpoint || null,
      connectionDependency: envEntry.connectionDependency || null,
      repoCount: 0,
      namiwork: {
        installed: false,
        ready: false,
        sessionCount: null,
        modelCount: 0,
        modelTiers: [],
        probeNote: 'orca_cli_unavailable',
      },
      agents: [],
      probeMethod: 'orca-repo-and-agent-installed',
      credentialsRedacted: true,
    });
  }

  const [repoRes, agentRes] = await Promise.all([
    execJsonCommand(orcaBin, ['--environment', envEntry.id || envEntry.name, 'repo', 'list', '--json'], { timeoutMs }),
    execJsonCommand(orcaBin, ['--environment', envEntry.id || envEntry.name, 'agent', 'installed', '--json'], { timeoutMs }),
  ]);

  const latencyMs = Date.now() - started;
  const repoOk = Boolean(repoRes.ok && repoRes.data?.ok);
  const agentOk = Boolean(agentRes.ok && agentRes.data?.ok);
  const online = repoOk || agentOk;

  const repos = repoOk && Array.isArray(repoRes.data?.result?.repos) ? repoRes.data.result.repos : [];
  const rawAgents = agentOk && Array.isArray(agentRes.data?.result?.agents) ? agentRes.data.result.agents : [];

  const platform = inferPlatformFromRepos(repos, 'unknown');
  const agents = rawAgents.map((a) =>
    buildAgentCapabilityProfile(a.id, {
      displayName: a.name,
      installed: true,
      authenticated: true,
      status: 'ready',
      orcaManaged: true,
      default: Boolean(a.default),
    })
  );

  const hasNamiWorkAgent = rawAgents.some((a) => String(a.id || '').toLowerCase() === 'namiwork');

  let namiworkInfo = {
    installed: hasNamiWorkAgent,
    ready: false,
    sessionCount: null,
    modelCount: 0,
    modelTiers: [],
    probeNote: online ? 'remote_orca_online' : 'remote_orca_offline',
  };

  if (online && options.probeRemoteNamiWork !== false) {
    const remoteProbe = await probeRemoteNamiWorkCli(orcaBin, {
      baseArgs: ['--environment', envEntry.id || envEntry.name],
      platform,
      repos,
      timeoutMs: options.remoteNamiWorkProbeTimeoutMs || 10000,
      cacheKey: `orca-env-namiwork:${orcaBin}:${envEntry.id || envEntry.name}`,
      cacheTtlMs: options.remoteNamiWorkCacheTtlMs ?? DEFAULT_REMOTE_PROBE_CACHE_TTL_MS,
    });

    if (remoteProbe.probed) {
      namiworkInfo = {
        installed: Boolean(remoteProbe.installed),
        ready: Boolean(remoteProbe.ready),
        binaryPath: remoteProbe.binaryPath || null,
        version: remoteProbe.version || null,
        sessionCount: null,
        modelCount: 0,
        modelTiers: [],
        cleanupVerified: remoteProbe.cleanupVerified ?? null,
        probeNote: remoteProbe.probeNote,
      };
    } else {
      namiworkInfo = {
        ...namiworkInfo,
        ready: false,
        cleanupVerified: remoteProbe.cleanupVerified ?? null,
        probeNote: `remote_namiwork_probe_unavailable:${remoteProbe.reason}`,
      };
    }
  }
  for (const agent of agents) {
    if (agent.id === 'namiwork') {
      agent.authenticated = false;
      agent.installed = Boolean(namiworkInfo.installed);
      agent.status = namiworkInfo.ready ? 'ready' : namiworkInfo.installed ? 'installed_unauthenticated' : 'not_installed';
    }
  }

  return sanitizeData({
    node: envEntry.name,
    source: 'orca-env',
    environmentId: envEntry.id || null,
    runtimeId: repoRes.data?._meta?.runtimeId || agentRes.data?._meta?.runtimeId || envEntry.runtimeId || null,
    online,
    latencyMs,
    platform,
    endpoint: envEntry.endpoint || null,
    connectionDependency: envEntry.connectionDependency || null,
    repoCount: repos.length,
    namiwork: namiworkInfo,
    namiworkRosterAgent: hasNamiWorkAgent,
    agents,
    probeMethod: 'orca-repo-and-agent-installed',
    error: online ? null : repoRes.error || agentRes.error || 'UNREACHABLE',
    credentialsRedacted: true,
  });
}

/**
 * Probe a custom headless orcad peer strictly via `repo list --json` and `agent installed --json`
 * passing ORCA_PAIRING_CODE in env (never argv), plus optional WebSocket handshake verification.
 */
export async function probeCustomPeerNode(orcaBin, rawPeer, options = {}) {
  const timeoutMs = options.probeTimeoutMs || 4500;
  const started = Date.now();
  const pairingCode = resolvePairingSecretFromPeer(rawPeer);
  const { host, port, secure, pathname } = parseHostPort(rawPeer.endpoint);

  let wsProbe = { reachable: false, statusCode: null, latencyMs: null };
  let tcpProbe = { reachable: false, latencyMs: null };
  if (host && port) {
    tcpProbe = await probeTcpPort(host, port, Math.min(timeoutMs, 1500));
    if (tcpProbe.reachable) {
      wsProbe = await probeWebSocketEndpoint(host, port, Math.min(timeoutMs, 1800), { secure, pathname });
    }
  }

  let repoRes = { ok: false, data: null, error: 'NO_PAIRING_OR_CLI' };
  let agentRes = { ok: false, data: null, error: 'NO_PAIRING_OR_CLI' };
  if (orcaBin && pairingCode) {
    const env = { ORCA_PAIRING_CODE: pairingCode };
    [repoRes, agentRes] = await Promise.all([
      execJsonCommand(orcaBin, ['repo', 'list', '--json'], { timeoutMs, env }),
      execJsonCommand(orcaBin, ['agent', 'installed', '--json'], { timeoutMs, env }),
    ]);
  }

  const latencyMs = Date.now() - started;
  const repoOk = Boolean(repoRes.ok && repoRes.data?.ok);
  const agentOk = Boolean(agentRes.ok && agentRes.data?.ok);
  const orcaCliOnline = repoOk || agentOk;
  const online = Boolean(orcaCliOnline || (wsProbe.reachable && !pairingCode));

  const repos = repoOk && Array.isArray(repoRes.data?.result?.repos) ? repoRes.data.result.repos : [];
  const rawAgents = agentOk && Array.isArray(agentRes.data?.result?.agents) ? agentRes.data.result.agents : [];

  const platform = rawPeer.platform || inferPlatformFromRepos(repos, 'darwin');
  const agents = rawAgents.map((a) =>
    buildAgentCapabilityProfile(a.id, {
      displayName: a.name,
      installed: true,
      authenticated: true,
      status: 'ready',
      orcaManaged: true,
      default: Boolean(a.default),
    })
  );

  const isLoopback = await verifyLocalPeer(localPeerRecovery(rawPeer, pairingCode), repoRes);
  let namiworkInfo = {
    installed: false,
    ready: false,
    sessionCount: null,
    modelCount: 0,
    modelTiers: [],
    probeNote: online ? 'custom_peer_online' : 'custom_peer_offline',
  };
  if (online && isLoopback) {
    const localNwBin = resolveNamiWorkBin(options);
    namiworkInfo = {
      installed: Boolean(localNwBin),
      ready: Boolean(localNwBin),
      sessionCount: null,
      modelCount: 0,
      modelTiers: localNwBin ? ['纳米 Pro (Claude Opus)', '纳米 Max (GPT-6.2 Astra)'] : [],
      probeNote: 'loopback_orcad_peer',
    };
  } else if (online && pairingCode && options.probeRemoteNamiWork !== false) {
    const remoteProbe = await probeRemoteNamiWorkCli(orcaBin, {
      baseArgs: [],
      env: { ORCA_PAIRING_CODE: pairingCode },
      platform,
      repos,
      timeoutMs: options.remoteNamiWorkProbeTimeoutMs || 10000,
      cacheKey: `custom-peer-namiwork:${rawPeer.name}`,
      cacheTtlMs: options.remoteNamiWorkCacheTtlMs ?? DEFAULT_REMOTE_PROBE_CACHE_TTL_MS,
    });

    if (remoteProbe.probed) {
      namiworkInfo = {
        installed: Boolean(remoteProbe.installed),
        ready: Boolean(remoteProbe.ready),
        binaryPath: remoteProbe.binaryPath || null,
        version: remoteProbe.version || null,
        sessionCount: null,
        modelCount: 0,
        modelTiers: [],
        cleanupVerified: remoteProbe.cleanupVerified ?? null,
        probeNote: remoteProbe.probeNote,
      };
    } else {
      namiworkInfo = {
        ...namiworkInfo,
        probeNote: `remote_namiwork_probe_unavailable:${remoteProbe.reason}`,
      };
    }
  }
  for (const agent of agents) {
    if (agent.id === 'namiwork') {
      agent.authenticated = false;
      agent.installed = Boolean(namiworkInfo.installed);
      agent.status = namiworkInfo.ready ? 'ready' : namiworkInfo.installed ? 'installed_unauthenticated' : 'not_installed';
    }
  }

  return sanitizeData({
    node: rawPeer.name,
    source: 'custom-peer',
    runtimeId: repoRes.data?._meta?.runtimeId || agentRes.data?._meta?.runtimeId || null,
    online,
    latencyMs,
    platform,
    endpoint: rawPeer.endpoint || null,
    tcpReachable: Boolean(tcpProbe.reachable),
    wsReachable: Boolean(wsProbe.reachable),
    wsProbeStatusCode: wsProbe.statusCode ?? null,
    orcaCliVerified: orcaCliOnline,
    hasPairingCode: Boolean(pairingCode),
    repoCount: repos.length,
    defaultCwd: rawPeer.defaultCwd || null,
    namiwork: namiworkInfo,
    agents,
    probeMethod: pairingCode ? 'orca-pairing-repo-and-agent-installed' : 'ws-handshake',
    error: online ? null : repoRes.error || agentRes.error || 'UNREACHABLE',
    credentialsRedacted: true,
  });
}

async function probeLocalNode(orcaBin, options = {}) {
  const started = Date.now();
  const [matrix, namiwork, repoRes] = await Promise.all([
    probeAgentMatrix(),
    probeLocalNamiWork(options),
    orcaBin
      ? execJsonCommand(orcaBin, ['repo', 'list', '--json'], { timeoutMs: 4000 })
      : Promise.resolve({ ok: false, data: null }),
  ]);

  const repos = repoRes.ok && repoRes.data?.ok && Array.isArray(repoRes.data?.result?.repos)
    ? repoRes.data.result.repos
    : [];

  const agents = (matrix.agents || []).map((a) =>
    buildAgentCapabilityProfile(a.id, {
      displayName: a.displayName,
      installed: a.installed,
      authenticated: a.authenticated,
      status: a.status,
      version: a.version,
      orcaManaged: a.orcaManaged,
      isDefaultInOrca: a.isDefaultInOrca,
    })
  );

  return sanitizeData({
    node: 'local',
    source: 'local',
    runtimeId: matrix.orcaRuntimeId || repoRes.data?._meta?.runtimeId || 'local',
    online: true,
    latencyMs: Date.now() - started,
    platform: process.platform,
    hostname: os.hostname(),
    endpoint: 'local',
    repoCount: repos.length,
    orcaAvailable: Boolean(matrix.orcaAvailable),
    namiwork,
    agents,
    probeMethod: 'local-matrix-and-namiwork',
    credentialsRedacted: true,
  });
}

/**
 * Resolve connection details for a named peer (internal use by peer-history / peer-dispatch).
 */
export async function resolvePeerConnection(nodeName, options = {}) {
  const discoveryBudget = () => {
    const remaining = (options.deadline ?? Infinity) - Date.now();
    if (remaining <= 0) throw new SecurityError('Peer discovery exceeded its deadline.', 'STOP_DISCOVERY_TIMEOUT');
    return Math.min(options.probeTimeoutMs || 4000, remaining);
  };
  const safeName = options.boundEnvironmentId ? null : assertSafeNodeName(nodeName);
  if (safeName === 'local') {
    return {
      node: 'local',
      source: 'local',
      platform: process.platform,
      orcaBin: resolveOrcaBin(options),
      orcaEnvironment: null,
      pairingCode: null,
      endpoint: null,
      defaultCwd: null,
    };
  }

  const orcaBin = resolveOrcaBin(options);
  const custom = options.boundEnvironmentId ? null : readPeersStoreRaw(options).peers.find((p) => p.name === safeName);
  const orcaEnvs = options.boundCustomPeer ? [] : await discoverOrcaEnvironments(orcaBin, discoveryBudget(), {
    strict: Boolean(orcaBin),
  });
  const ids = orcaEnvs.filter((e) => e.id === (options.boundEnvironmentId || safeName));
  if (ids.length > 1) throw new SecurityError('Duplicate Orca environment IDs.', 'AMBIGUOUS_ORCA_ENVIRONMENT');
  if (!ids.length && custom) {
    const pairingCode = resolvePairingSecretFromPeer(custom);
    const recovery = options.skipWorkspaceProbe ? null : localPeerRecovery(custom, pairingCode);
    const repoRes = recovery && orcaBin
      ? await execJsonCommand(orcaBin, ['repo', 'list', '--json'], {
          env: { ORCA_PAIRING_CODE: pairingCode },
          timeoutMs: discoveryBudget(),
        })
      : null;
    const localPeerBinding = await verifyLocalPeer(recovery, repoRes);
    return {
      node: custom.name,
      customConfig: custom,
      source: 'custom-peer',
      platform: localPeerBinding ? process.platform : custom.platform || 'darwin',
      orcaBin,
      orcaEnvironment: null,
      pairingCode,
      localPeerBinding,
      endpoint: custom.endpoint || null,
      orcadUserData: custom.orcadUserData || null,
      defaultCwd: custom.defaultCwd || null,
      workspaceRoots: localPeerBinding && Array.isArray(repoRes.data.result?.repos)
        ? repoRes.data.result.repos.flatMap((repo) => typeof repo?.path === 'string' ? [repo.path] : [])
        : [],
    };
  }
  const matching = ids.length || options.boundEnvironmentId ? ids : orcaEnvs.filter((e) => e.name === safeName);
  if (matching.length > 1) throw new SecurityError('More than one Orca environment matches the connection.', 'AMBIGUOUS_ORCA_ENVIRONMENT');
  const envMatch = matching[0];
  if (envMatch) {
    const envMeta = options.skipWorkspaceProbe
      ? { platform: null, defaultCwd: null }
      : await resolveOrcaEnvMeta(orcaBin, envMatch.id || envMatch.name, { ...options, probeTimeoutMs: discoveryBudget() });
    if (envMeta.discoveryError) throw new SecurityError('Remote workspace discovery failed.', envMeta.discoveryError);
    return {
      node: envMatch.name,
      environmentId: envMatch.id || null,
      environmentEntry: envMatch,
      runtimeId: envMatch.runtimeId || null,
      source: 'orca-env',
      platform: envMeta.platform,
      orcaBin,
      orcaEnvironment: envMatch.name,
      pairingCode: null,
      endpoint: envMatch.endpoint || null,
      defaultCwd: envMeta.defaultCwd,
      workspaceRoots: (envMeta.repos || []).flatMap((repo) => typeof repo?.path === 'string' ? [repo.path] : []),
    };
  }

  throw new SecurityError(`Peer node "${safeName}" not found in peers.json or Orca environments.`, 'PEER_NOT_FOUND', {
    node: safeName,
  });
}

export async function probeSinglePeer(name, options = {}) {
  const orcaBin = resolveOrcaBin(options);
  if (!name || name === 'all') {
    return probeMeshTopology(options);
  }
  const safeName = assertSafeNodeName(name);
  if (safeName === 'local') {
    const localNode = await probeLocalNode(orcaBin, options);
    return sanitizeData({
      ok: true,
      node: localNode,
      checkedAt: new Date().toISOString(),
      credentialsRedacted: true,
    });
  }

  const route = await resolvePeerConnection(safeName, { ...options, skipWorkspaceProbe: true });
  const result = route.source === 'custom-peer'
    ? await probeCustomPeerNode(orcaBin, route.customConfig, options)
    : await probeOrcaEnvironmentNode(orcaBin, route.environmentEntry, options.probeTimeoutMs || 4500, options);
  return sanitizeData({ ok: true, node: result, checkedAt: new Date().toISOString(), credentialsRedacted: true });
}

/**
 * Full multi-node mesh topology discovery & probe:
 * local + Orca paired environments (`orca environment list`) + 0600 custom peers (`peers.json`).
 */
export async function probeMeshTopology(options = {}) {
  const orcaBin = resolveOrcaBin(options);
  const peersFile = resolvePeersFile(options);
  const store = readPeersStoreRaw(options);
  const timeoutMs = options.probeTimeoutMs || 4500;
  const includeOrcaEnvs = options.includeOrcaEnvs !== false;

  let discoveryError = null;
  const [localNode, orcaEnvs] = await Promise.all([
    probeLocalNode(orcaBin, options),
    includeOrcaEnvs && orcaBin ? discoverOrcaEnvironments(orcaBin, timeoutMs, { strict: true }).catch((error) => {
      discoveryError = error.code || 'STOP_DISCOVERY_FAILED';
      return [];
    }) : Promise.resolve([]),
  ]);

  const seenNames = new Set(['local']);
  const remoteProbes = [];

  for (const envEntry of orcaEnvs) {
    if (!envEntry?.name) continue;
    seenNames.add(envEntry.name);
    remoteProbes.push(probeOrcaEnvironmentNode(orcaBin, envEntry, timeoutMs, options));
  }

  for (const rawPeer of store.peers) {
    if (!rawPeer?.name || seenNames.has(rawPeer.name)) continue;
    seenNames.add(rawPeer.name);
    remoteProbes.push(probeCustomPeerNode(orcaBin, rawPeer, { ...options, probeTimeoutMs: timeoutMs }));
  }

  const remoteNodes = await Promise.all(remoteProbes);
  const nodes = [localNode, ...remoteNodes];

  const onlineNodes = nodes.filter((n) => n.online).length;
  const offlineNodes = nodes.length - onlineNodes;
  const totalReadyAgents = nodes.reduce(
    (sum, n) => sum + (Array.isArray(n.agents) ? n.agents.filter((a) => a.status === 'ready').length : 0),
    0
  );
  const totalNamiWorkSessions = nodes.reduce(
    (sum, n) => sum + (typeof n.namiwork?.sessionCount === 'number' ? n.namiwork.sessionCount : 0),
    0
  );

  return sanitizeData({
    ok: !discoveryError,
    partial: Boolean(discoveryError),
    discoveryError,
    checkedAt: new Date().toISOString(),
    peersFile,
    peersFileMode: getOctalMode(peersFile),
    summary: {
      totalNodes: nodes.length,
      onlineNodes,
      offlineNodes,
      totalReadyAgents,
      totalNamiWorkSessions,
    },
    nodes,
    capabilityCatalog: Object.values(AGENT_CAPABILITY_PROFILES),
    credentialsRedacted: true,
  });
}
