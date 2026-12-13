import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { promisify } from 'node:util';
import {
  discoverOwnedProcessGroups,
  isProcessAlive,
  isProcessGroupAlive,
  observeProcessEnvironment,
  observeProcessEnvironmentIdentity,
  observeLaunchTree,
  spawnManagedProcess,
  terminateProcessTree,
  verifyOwnedProcessGroup,
  waitForChildSpawn,
  waitForManagedAdmission,
} from './executors.mjs';
import { withFileLockAsync } from './ledger.mjs';
import { discoverHeadlessRuntime } from './orca-installation.mjs';
import { protectWindowsState, sanitizeString, SecurityError } from './security.mjs';

const execFileAsync = promisify(execFile);

export { ORCAD_RUNTIME_BIN, ORCAD_ENTRY_SCRIPT } from './orca-installation.mjs';

export const DEFAULT_PLUGIN_DIR = path.resolve(process.env.ORCA_DRIVER_PLUGIN_DIR || path.join(os.homedir(), '.namiwork', 'plugins', 'orca-driver'));
export const DEFAULT_USER_DATA_DIR = path.join(DEFAULT_PLUGIN_DIR, 'user-data');
export const DEFAULT_STATE_DIR = path.resolve(process.env.ORCA_DRIVER_STATE_DIR || path.join(DEFAULT_PLUGIN_DIR, 'state'));
export const DEFAULT_DAEMON_STATE_FILE = path.join(DEFAULT_STATE_DIR, 'daemon.json');
export const MAIN_ORCA_PORT = 6768;
export const MAIN_ORCA_DEFAULT_USER_DATA = process.platform === 'win32'
  ? path.join(process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming'), 'Orca')
  : process.platform === 'linux'
    ? path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'Orca')
    : path.join(os.homedir(), 'Library', 'Application Support', 'orca');
const MAIN_ORCA_PROFILES = process.platform === 'linux'
  ? [MAIN_ORCA_DEFAULT_USER_DATA, path.join(path.dirname(MAIN_ORCA_DEFAULT_USER_DATA), 'orca')]
  : [MAIN_ORCA_DEFAULT_USER_DATA];

const SENSITIVE_KEY_RX =
  /(token|secret|pairing|password|passwd|credential|apikey|api_key|private|auth_?key|bearer|cookie|session_?key|jwt|nonce)/i;

const SAFE_AUTH_META_KEYS = new Set([
  'authenticated',
  'authMethod',
  'authSource',
  'authStatus',
  'stateFileMode',
  'stateDirMode',
  'secretRedaction',
  'publicRedaction',
  'hasPrivateCredentials',
  'credentialsRedacted',
]);

const SECRET_LEAF_KEY_RX =
  /(url|code|token|secret|key|password|passwd|credential|deviceid|pairing|nonce|jwt|bearer|cookie)/i;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function resolveDaemonPaths(options = {}) {
  const pluginDir = options.pluginDir ? path.resolve(options.pluginDir) : DEFAULT_PLUGIN_DIR;
  const userDataDir = options.userDataDir
    ? path.resolve(options.userDataDir)
    : path.join(pluginDir, 'user-data');
  const stateDir = options.stateDir ? path.resolve(options.stateDir) : options.pluginDir && pluginDir !== DEFAULT_PLUGIN_DIR
    ? path.join(pluginDir, 'state') : DEFAULT_STATE_DIR;
  const stateFile = options.stateFile
    ? path.resolve(options.stateFile)
    : path.join(stateDir, 'daemon.json');
  const stdoutLogFile = path.join(stateDir, 'orcad.stdout.log');
  const stderrLogFile = path.join(stateDir, 'orcad.stderr.log');
  const runtimeOverride = options.runtimeBin || process.env.ORCAD_RUNTIME_BIN;
  const entryOverride = options.entryScript || process.env.ORCAD_ENTRY_SCRIPT;
  const absolutePhysical = (file) => {
    if (!file) return null;
    const resolved = path.resolve(file);
    try { return fs.realpathSync(resolved); }
    catch (error) { if (error?.code === 'ENOENT') return resolved; throw error; }
  };
  const runtime = runtimeOverride || entryOverride
    ? { runtimeBin: absolutePhysical(runtimeOverride || process.execPath), entryScript: absolutePhysical(entryOverride) }
    : discoverHeadlessRuntime();
  return {
    pluginDir,
    userDataDir,
    stateDir,
    stateFile,
    stdoutLogFile,
    stderrLogFile,
    ...runtime,
  };
}

function canonicalProfile(target) {
  const missing = [];
  let existing = path.resolve(target);
  while (!fs.existsSync(existing)) {
    missing.unshift(path.basename(existing));
    const parent = path.dirname(existing);
    if (parent === existing) throw new Error('Could not resolve the daemon profile.');
    existing = parent;
  }
  return path.join(fs.realpathSync(existing), ...missing);
}

function checkProfileIsolation(paths) {
  const target = canonicalProfile(paths.userDataDir);
  const comparable = (value) => /^(win32|darwin)$/.test(process.platform) ? value.toLowerCase() : value;
  const a = comparable(target);
  return MAIN_ORCA_PROFILES.every((profile) => {
    const main = canonicalProfile(profile);
    const b = comparable(main);
    if (a === b || a.startsWith(b + path.sep) || b.startsWith(a + path.sep)) return false;
    if (!fs.existsSync(target) || !fs.existsSync(main)) return true;
    const left = fs.statSync(target), right = fs.statSync(main);
    return !(left.ino && left.ino === right.ino && left.dev === right.dev);
  });
}

function assertProfileIsolation(paths) {
  if (!checkProfileIsolation(paths)) {
    throw new SecurityError('The isolated daemon profile resolves to the main Orca profile or overlaps it.', 'ORCA_PROFILE_CONFLICT');
  }
}

function bindDaemonPaths(options) {
  const raw = resolveDaemonPaths(options);
  const paths = { ...raw };
  for (const key of ['pluginDir', 'userDataDir', 'stateDir']) {
    paths[key] = canonicalProfile(raw[key]);
  }
  for (const key of ['stateFile', 'stdoutLogFile', 'stderrLogFile']) {
    paths[key] = path.join(canonicalProfile(path.dirname(raw[key])), path.basename(raw[key]));
  }
  const directoryTargets = [paths.pluginDir, paths.userDataDir, paths.stateDir];
  const fileTargets = [paths.stateFile, paths.stdoutLogFile, paths.stderrLogFile];
  const comparableFiles = process.platform === 'linux' ? fileTargets : fileTargets.map((file) => file.toLowerCase());
  if (new Set(comparableFiles).size !== fileTargets.length || fileTargets.some((file) => path.dirname(file) !== paths.stateDir)) {
    throw new SecurityError('Daemon recovery and log files must reside in the verified state directory.', 'ORCA_STATE_PATH_CONFLICT');
  }
  const pinned = new Map();
  const bindChain = (directory) => {
    let current = directory;
    for (;;) {
      try {
        const stat = fs.lstatSync(current);
        if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Unsafe daemon directory ancestor.');
        const id = `${stat.dev}:${stat.ino}`;
        if (pinned.has(current) && pinned.get(current) !== id) throw new Error('Daemon directory identity changed.');
        pinned.set(current, id);
      } catch (error) {
        if (error?.code !== 'ENOENT' || pinned.has(current)) throw error;
      }
      const parent = path.dirname(current);
      if (parent === current) break;
      current = parent;
    }
  };
  const validate = () => {
    for (const directory of directoryTargets) assertProfileIsolation({ userDataDir: directory });
    for (const directory of [...directoryTargets, ...MAIN_ORCA_PROFILES.map(canonicalProfile)]) bindChain(directory);
    const identities = new Set();
    for (const file of fileTargets) {
      const stat = fs.lstatSync(file, { throwIfNoEntry: false });
      if (!stat) continue;
      const identity = `${stat.dev}:${stat.ino}`;
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || identities.has(identity)) {
        throw new Error('Daemon state and logs must be distinct regular files.');
      }
      identities.add(identity);
    }
  };
  validate();
  return { paths, validate };
}

const lifecycleContext = new AsyncLocalStorage();

export async function withDaemonLifecycle(options, action, deadline = Infinity) {
  const binding = bindDaemonPaths(options);
  const { paths, validate } = binding;
  const pluginDir = paths.pluginDir;
  const parent = path.dirname(pluginDir);
  validate();
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  validate();
  const lock = path.join(fs.realpathSync(parent), `.${path.basename(pluginDir)}.lifecycle`);
  const held = lifecycleContext.getStore() || new Set();
  if (held.has(lock)) {
    if (Date.now() >= deadline) throw new SecurityError('The daemon operation deadline has passed.', 'STOP_TIMEOUT');
    validate();
    return action(binding);
  }
  return withFileLockAsync(lock, () => lifecycleContext.run(new Set([...held, lock]), () => {
    validate();
    return action(binding);
  }), deadline);
}

function readDaemonRecovery(paths, { allowLegacy = false, deadline = Infinity } = {}) {
  protectWindowsState(paths.stateDir, { deadline });
  protectWindowsState(paths.stateFile, { deadline });
  try {
    const stat = fs.lstatSync(paths.stateFile);
    if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Invalid daemon recovery file type.');
    const recovery = JSON.parse(fs.readFileSync(paths.stateFile, 'utf8'));
    const positiveId = (v) => Number.isInteger(v) && v > 0;
    const validInstance = typeof recovery?.instanceId === 'string' && /^orcad_[a-f0-9]{48}$/.test(recovery.instanceId);
    const sameProfile = typeof recovery?.userDataDir === 'string' &&
      canonicalProfile(recovery.userDataDir) === canonicalProfile(paths.userDataDir);
    const loopback = recovery?.host == null || ['127.0.0.1', 'localhost'].includes(recovery.host);
    if (!recovery || recovery.schemaVersion !== '1.0.0' || typeof recovery.running !== 'boolean' || !sameProfile || !loopback ||
        (recovery.starting != null && typeof recovery.starting !== 'boolean') ||
        (recovery.running && (recovery.starting || !positiveId(recovery.pid) || !positiveId(recovery.pgid) ||
          !positiveId(recovery.port) || recovery.port > 65535 || recovery.port === MAIN_ORCA_PORT || (!validInstance && !allowLegacy))) ||
        (!recovery.running && !recovery.starting && [recovery.pid, recovery.pgid, recovery.terminalDaemonPid, recovery.port, recovery.instanceId].some((value) => value != null)) ||
        (recovery.starting && (!validInstance || recovery.port != null || recovery.terminalDaemonPid != null ||
          ((recovery.pid != null || recovery.pgid != null) && (!positiveId(recovery.pid) || recovery.pid !== recovery.pgid)))) ||
        (recovery.instanceId != null && !validInstance) ||
        (recovery.terminalDaemonPid != null && !positiveId(recovery.terminalDaemonPid))) {
      throw new Error('Invalid daemon recovery state.');
    }
    return recovery;
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw new Error('Could not verify daemon recovery state. Preserve it for recovery.', { cause: error });
  }
}

export function getOctalMode(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const mode = fs.statSync(filePath).mode & 0o777;
    return `0${mode.toString(8).padStart(3, '0')}`;
  } catch {
    return null;
  }
}

export function writePrivateJsonAtomic(filePath, data, deadline = Infinity, validate = null) {
  validate?.();
  const dir = path.dirname(filePath);
  const directoryExisted = fs.existsSync(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  protectWindowsState(dir, { repair: !directoryExisted, deadline });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    // ignore if unsupported
  }
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', mode: 0o600, flag: 'wx' });
  fs.chmodSync(tmp, 0o600);
  try {
    validate?.();
    protectWindowsState(dir, { deadline });
    protectWindowsState(tmp, { deadline });
    validate?.();
    if (Date.now() >= deadline) throw new SecurityError('Daemon stop deadline expired before state publication.', 'STOP_TIMEOUT');
    fs.renameSync(tmp, filePath);
  } catch (error) {
    try { validate?.(); fs.unlinkSync(tmp); } catch {}
    throw error;
  }
}

export function readDaemonStateRaw(options = {}) {
  const { stateFile } = resolveDaemonPaths(options);
  if (!fs.existsSync(stateFile)) return null;
  try {
    return JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  } catch {
    return null;
  }
}

function parsePortFromUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    if (u.port) {
      const p = Number(u.port);
      if (Number.isInteger(p) && p > 0 && p <= 65535) return p;
    }
  } catch {
    const m = value.match(/(?:127\.0\.0\.1|localhost):(\d{2,5})/);
    if (m) {
      const p = Number(m[1]);
      if (Number.isInteger(p) && p > 0 && p <= 65535) return p;
    }
  }
  return null;
}

function parseHostFromUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const u = new URL(value.trim());
    return u.hostname || null;
  } catch {
    return null;
  }
}

function extractSensitiveValues(value, keyHint = '', out = new Set()) {
  if (value === null || value === undefined) return out;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return out;
    if (/^wss?:\/\/(?:127\.0\.0\.1|localhost):\d{2,5}\/?$/i.test(trimmed)) {
      return out;
    }
    if (SECRET_LEAF_KEY_RX.test(keyHint) && trimmed.length >= 12) {
      out.add(trimmed);
      try {
        const u = new URL(trimmed);
        for (const [k, v] of u.searchParams.entries()) {
          if (v && v.length >= 12 && (SENSITIVE_KEY_RX.test(k) || v.length >= 20)) {
            out.add(v);
          }
        }
        if (u.hash && u.hash.length >= 12) {
          out.add(u.hash.slice(1));
        }
      } catch {
        // not a URL
      }
    }
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) extractSensitiveValues(item, keyHint, out);
    return out;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      extractSensitiveValues(v, k, out);
    }
  }
  return out;
}

export function scrubSecrets(input) {
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') return sanitizeString(input);
  if (Array.isArray(input)) return input.map((v) => scrubSecrets(v));
  if (typeof input !== 'object') return input;
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (!SAFE_AUTH_META_KEYS.has(k) && SENSITIVE_KEY_RX.test(k)) {
      continue;
    }
    if (k === 'privateCredentials' || k === 'rawReadiness') {
      continue;
    }
    out[k] = scrubSecrets(v);
  }
  return out;
}

export function parseOrcadReadiness(obj) {
  const safe = {
    host: '127.0.0.1',
    port: null,
    runtimeId: null,
    version: null,
    nodeVersion: null,
    terminalDaemonPid: null,
    protocol: 'ws',
    bindAddress: '127.0.0.1',
  };
  const privateCredentials = {};

  if (!obj || typeof obj !== 'object') {
    return { safe, privateCredentials };
  }

  const directPorts = [
    obj.port,
    obj.wsPort,
    obj.ws_port,
    obj.listenPort,
    obj.server?.port,
    obj.server?.wsPort,
    obj.endpoint?.port,
  ];
  for (const candidate of directPorts) {
    const n = Number(candidate);
    if (Number.isInteger(n) && n > 0 && n <= 65535) {
      safe.port = n;
      break;
    }
  }

  const urlCandidates = [
    obj.boundEndpoint,
    obj.endpoint,
    obj.advertisedEndpoint,
    obj.url,
    obj.wsUrl,
    obj.ws_url,
    obj.address,
    obj.webClientUrl,
    obj.pairingUrl,
    obj.pairing?.endpoint,
    obj.pairing?.url,
    obj.pairing?.pairingUrl,
    obj.server?.url,
  ];
  if (!safe.port) {
    for (const u of urlCandidates) {
      const p = parsePortFromUrl(u);
      if (p) {
        safe.port = p;
        break;
      }
    }
  }

  const hostCandidate =
    obj.host ||
    obj.bind ||
    obj.bindAddress ||
    obj.server?.host ||
    urlCandidates.map(parseHostFromUrl).find(Boolean);
  if (typeof hostCandidate === 'string' && hostCandidate.trim()) {
    safe.host = hostCandidate.trim() === 'localhost' ? '127.0.0.1' : hostCandidate.trim();
    safe.bindAddress = safe.host;
  }

  if (typeof obj.runtimeId === 'string') safe.runtimeId = obj.runtimeId;
  else if (typeof obj.runtime_id === 'string') safe.runtimeId = obj.runtime_id;

  if (typeof obj.health?.buildVersion === 'string') safe.version = obj.health.buildVersion;
  else if (typeof obj.version === 'string') safe.version = obj.version;
  else if (typeof obj.serverVersion === 'string') safe.version = obj.serverVersion;

  if (typeof obj.health?.nodeVersion === 'string') safe.nodeVersion = obj.health.nodeVersion;
  if (Number.isInteger(obj.health?.terminalDaemon?.pid) && obj.health.terminalDaemon.pid > 0) {
    safe.terminalDaemonPid = obj.health.terminalDaemon.pid;
  }

  for (const [k, v] of Object.entries(obj)) {
    if (
      SENSITIVE_KEY_RX.test(k) ||
      k === 'url' ||
      k === 'wsUrl' ||
      k === 'ws_url' ||
      k === 'webClientUrl' ||
      k === 'endpoint' ||
      k === 'boundEndpoint' ||
      k === 'advertisedEndpoint' ||
      k === 'offer'
    ) {
      privateCredentials[k] = v;
    }
  }

  return { safe, privateCredentials };
}

export function probeTcpPort(host = '127.0.0.1', port, timeoutMs = 1200) {
  return new Promise((resolve) => {
    if (!Number.isInteger(port) || port <= 0) {
      resolve({ reachable: false, latencyMs: null, error: 'INVALID_PORT' });
      return;
    }
    const started = Date.now();
    const socket = net.createConnection({ host, port });
    let done = false;
    const finish = (reachable, error = null) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ reachable, latencyMs: Date.now() - started, error });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true, null));
    socket.once('timeout', () => finish(false, 'TIMEOUT'));
    socket.once('error', (err) => finish(false, err?.code || err?.message || 'ERROR'));
  });
}

export function probeWebSocketEndpoint(host = '127.0.0.1', port, timeoutMs = 1500, { secure = false, pathname = '/' } = {}) {
  return new Promise((resolve) => {
    if (!Number.isInteger(port) || port <= 0 || !pathname.startsWith('/') || /[\x00-\x20\x7f]/.test(pathname)) {
      resolve({ reachable: false, statusCode: null, latencyMs: null, error: 'INVALID_PORT' });
      return;
    }
    const started = Date.now();
    const socket = secure
      ? tls.connect({ host, port, ...(net.isIP(host) ? {} : { servername: host }) })
      : net.createConnection({ host, port });
    let done = false;
    let buf = '';
    const wsKey = crypto.randomBytes(16).toString('base64');
    const expectedAccept = crypto.createHash('sha1')
      .update(wsKey + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    const finish = (res) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve({ latencyMs: Date.now() - started, ...res });
    };
    socket.setTimeout(timeoutMs);
    socket.once(secure ? 'secureConnect' : 'connect', () => {
      const req = [
        `GET ${pathname} HTTP/1.1`,
        `Host: ${net.isIP(host) === 6 ? `[${host}]` : host}:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
        '',
        '',
      ].join('\r\n');
      socket.write(req);
    });
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) {
        if (buf.length > 16384) finish({ reachable: false, statusCode: null, error: 'INVALID_UPGRADE' });
        return;
      }
      const [status, ...rows] = buf.slice(0, end).split('\r\n');
      const statusCode = Number(status.match(/^HTTP\/1\.[01]\s+(\d{3})\b/)?.[1]) || null;
      const headers = new Map(rows.filter((row) => row.includes(':')).map((row) => {
        const split = row.indexOf(':');
        return [row.slice(0, split).trim().toLowerCase(), row.slice(split + 1).trim()];
      }));
      const reachable = statusCode === 101 && /^websocket$/i.test(headers.get('upgrade') || '') &&
        /(?:^|,)\s*upgrade\s*(?:,|$)/i.test(headers.get('connection') || '') &&
        headers.get('sec-websocket-accept') === expectedAccept;
      finish({ reachable, statusCode, error: reachable ? null : 'INVALID_UPGRADE' });
    });
    socket.once('timeout', () => finish({ reachable: false, statusCode: null, error: 'TIMEOUT' }));
    socket.once('error', (err) =>
      finish({ reachable: false, statusCode: null, error: err?.code || err?.message || 'ERROR' })
    );
    socket.once('end', () => {
      if (!done) {
        const m = buf.match(/^HTTP\/1\.[01]\s+(\d{3})/);
        finish({ reachable: false, statusCode: m ? Number(m[1]) : null, error: 'CLOSED_BEFORE_UPGRADE' });
      }
    });
  });
}

async function readProcessCommand(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return '';
  try {
    const { stdout } = await execFileAsync('ps', ['-o', 'command=', '-p', String(pid)], {
      timeout: 3000,
    });
    return stdout.trim();
  } catch {
    return '';
  }
}

async function isManagedHeadlessOrcadPid(pid) {
  if (!isProcessAlive(pid)) return false;
  const cmd = await readProcessCommand(pid);
  if (!cmd) return false;
  if (
    cmd.includes('/Applications/Orca.app/Contents/MacOS/Orca') ||
    cmd.includes('Orca Helper') ||
    cmd.includes('daemon-entry.js') ||
    cmd.includes('orca-sidecar')
  ) {
    return false;
  }
  return cmd.includes('orcad-template/orcad.js') || (cmd.includes('Orca Agents') && cmd.includes('orcad'));
}

async function linuxLoopbackListeningPids(port, deadline) {
  const { readFile, readdir, readlink } = fs.promises;
  const ensureTime = () => { if (Date.now() >= deadline) throw new Error('Listener observation exceeded its deadline.'); };
  const addresses = new Set(['0100007F', '00000000', '0000000000000000FFFF00000100007F', '00000000000000000000000000000000']);
  const listSockets = async () => {
    const sockets = new Set();
    const tables = await Promise.all(['/proc/net/tcp', '/proc/net/tcp6'].map((file) =>
      readFile(file, 'utf8').catch((error) => {
        if (file.endsWith('tcp6') && error?.code === 'ENOENT') return '';
        throw error;
      })));
    for (const table of tables) {
      for (const row of table.split('\n')) {
        const fields = row.trim().split(/\s+/);
        const [address, hexPort] = (fields[1] || '').split(':');
        if (fields[3] === '0A' && addresses.has(address) && Number.parseInt(hexPort, 16) === port && /^\d+$/.test(fields[9])) {
          sockets.add(fields[9]);
        }
      }
    }
    return sockets;
  };
  const sockets = await listSockets();
  if (sockets.size === 0) return [];
  const seen = new Set();
  const owners = [];
  for (const entry of await readdir('/proc')) {
    ensureTime();
    if (!/^\d+$/.test(entry)) continue;
    const directory = `/proc/${entry}/fd`;
    let files;
    try { files = await readdir(directory); }
    catch (error) {
      if (['ENOENT', 'EACCES', 'EPERM', 'ESRCH'].includes(error?.code)) continue;
      throw error;
    }
    let ownsSocket = false;
    for (const file of files) {
      ensureTime();
      try {
        const inode = (await readlink(`${directory}/${file}`)).match(/^socket:\[(\d+)\]$/)?.[1];
        if (sockets.has(inode)) { seen.add(inode); ownsSocket = true; }
      } catch (error) {
        if (!['ENOENT', 'EACCES', 'EPERM', 'ESRCH', 'EINVAL'].includes(error?.code)) throw error;
      }
    }
    if (ownsSocket) owners.push(Number(entry));
  }
  const current = await listSockets();
  ensureTime();
  if (current.size !== sockets.size || [...sockets].some((inode) => !seen.has(inode) || !current.has(inode))) {
    throw new Error('Loopback socket ownership changed or could not be observed.');
  }
  return owners;
}

export async function inspectMainOrcaProcess(deadline = Date.now() + 3500) {
  let mainOrcaPid = null;
  let mainOrcaListening6768 = false;
  try {
    if (process.platform === 'linux') {
      const listeners = await linuxLoopbackListeningPids(MAIN_ORCA_PORT, deadline);
      mainOrcaPid = listeners.length === 1 ? listeners[0] : null;
      mainOrcaListening6768 = listeners.length > 0;
    } else {
    const { stdout } = await execFileAsync('lsof', ['-nP', '-iTCP:6768', '-sTCP:LISTEN', '-Fp'], {
      timeout: Math.max(1, Math.min(3000, deadline - Date.now())),
      killSignal: 'SIGKILL',
    });
    const m = stdout.match(/^p(\d+)/m);
    if (m) {
      mainOrcaPid = Number(m[1]);
      mainOrcaListening6768 = true;
    }
    }
  } catch {
    if (Date.now() < deadline) {
      const tcp = await probeTcpPort('127.0.0.1', MAIN_ORCA_PORT, Math.max(1, Math.min(500, deadline - Date.now())));
      mainOrcaListening6768 = tcp.reachable;
    }
  }
  return {
    mainOrcaPort: MAIN_ORCA_PORT,
    mainOrcaRunning: mainOrcaListening6768,
    mainOrcaPid,
    mainOrcaDefaultUserData: MAIN_ORCA_DEFAULT_USER_DATA,
  };
}

export async function findOrphanHeadlessOrcadProcesses(options = {}) {
  const paths = resolveDaemonPaths(options);
  const recorded = readDaemonStateRaw(options);

  const deadline = options.deadline ?? (Date.now() + 3000);
  const operationTimeout = () => Math.max(1, deadline - Date.now());
  if (process.platform === 'win32') {
    const profileExists = fs.existsSync(paths.userDataDir) && fs.readdirSync(paths.userDataDir).length > 0;
    if (options.strict && !recorded && profileExists) {
      throw new Error('Could not verify absence of a Windows daemon without its recovery state.');
    }
    if (Date.now() >= deadline) throw new Error('Windows daemon discovery timed out.');
    const physicalState = canonicalProfile(paths.stateDir);
    const physicalUserData = canonicalProfile(paths.userDataDir);
    const admissionLaunchIds = [];
    for (const name of fs.existsSync(physicalState) ? fs.readdirSync(physicalState) : []) {
      const admission = name.match(/^\.(orcad_[a-f0-9]{48})\.job\.admission$/);
      if (admission) admissionLaunchIds.push(admission[1]);
    }
    const shell = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = `
$ErrorActionPreference = 'Stop'
$dir = $env:NAMI_ORCA_WINDOWS_DAEMON_STATE
$ud = $env:NAMI_ORCA_WINDOWS_USER_DATA
$launchIds = @()
if ($env:NAMI_ORCA_WINDOWS_LAUNCH_IDS) { $launchIds = @($env:NAMI_ORCA_WINDOWS_LAUNCH_IDS -split ',' | Where-Object { $_ }) }
if (-not ('NamiOrcaJobProbe' -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NamiOrcaJobProbe {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern IntPtr OpenJobObject(uint access, bool inherit, string name);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool CloseHandle(IntPtr handle);
}
"@
}
$liveJobs = @()
foreach ($lid in $launchIds) {
  $h = [NamiOrcaJobProbe]::OpenJobObject(0x00100000, $false, "Local\\NamiOrcaBridge_" + $lid)
  if ($h -ne [IntPtr]::Zero) {
    [void][NamiOrcaJobProbe]::CloseHandle($h)
    $liveJobs += $lid
  }
}
$procs = Get-CimInstance Win32_Process
$hits = @($procs | Where-Object {
  $argsLine = [string]$_.CommandLine
  if (-not $argsLine) { return $false }
  if ($argsLine -match '(?i)windows-job-supervisor\\.ps1"?\\s+-Action\\s+run\\s+-LaunchId\\s+"?(orcad_[a-f0-9]{48})"?\\s+-StateFile\\s+(?:"([^"]+)"|(\\S+))') {
    $jobPath = if ($Matches[2]) { $Matches[2] } else { $Matches[3] }
    if ($jobPath -ieq (Join-Path $dir ('.' + $Matches[1] + '.job'))) { return $true }
  }
  if ($ud -and $argsLine.IndexOf($ud, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -and $argsLine -match '(?i)orcad(\\.js|-server\\.js)?\\b') {
    return $true
  }
  return $false
} | ForEach-Object { [int]$_.ProcessId })
ConvertTo-Json -Compress -InputObject @{ pids = @($hits); liveJobs = @($liveJobs) }
`;
    const { stdout } = await execFileAsync(shell, [
      '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64'),
    ], { timeout: operationTimeout(), windowsHide: true,
      env: {
        ...process.env,
        NAMI_ORCA_WINDOWS_DAEMON_STATE: physicalState,
        NAMI_ORCA_WINDOWS_USER_DATA: physicalUserData,
        NAMI_ORCA_WINDOWS_LAUNCH_IDS: admissionLaunchIds.join(','),
      } });
    const parsed = JSON.parse(stdout);
    const pids = Array.isArray(parsed?.pids) ? parsed.pids : null;
    const liveJobs = Array.isArray(parsed?.liveJobs) ? parsed.liveJobs : null;
    if (!pids || !liveJobs || !pids.every((pid) => Number.isInteger(pid) && pid > 0)) {
      throw new Error('Windows daemon discovery returned invalid evidence.');
    }
    if (liveJobs.length > 0) {
      throw new Error(`Windows Job object still alive for launch(es): ${liveJobs.join(', ')}`);
    }
    return pids.map((pid) => ({ pid, pgid: null }));
  }
  if (Date.now() >= deadline && options.strict) throw new Error('Daemon absence check timed out.');

  let psOut = '';
  try {
    const { stdout } = await execFileAsync('ps', ['-axo', 'pid=,pgid=,command='], { timeout: operationTimeout(), killSignal: 'SIGKILL' });
    psOut = stdout;
  } catch (error) {
    if (options.strict) throw error;
    return [];
  }

  const matches = [];
  const configuredEntry = path.resolve(paths.entryScript || paths.runtimeBin);
  let canonicalEntry = configuredEntry;
  try { canonicalEntry = fs.realpathSync(configuredEntry); } catch {}
  for (const line of psOut.split('\n')) {
    if (Date.now() >= deadline && options.strict) throw new Error('Daemon absence check timed out.');
    const m = line.trim().match(/^(\d+)\s+(\d+)\s+(.+)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    const pgid = Number(m[2]);
    const cmd = m[3];

    if (
      cmd.includes('/Applications/Orca.app/Contents/MacOS/Orca') ||
      cmd.includes('Orca Helper') ||
      cmd.includes('orca-sidecar') ||
      cmd.includes(MAIN_ORCA_DEFAULT_USER_DATA)
    ) {
      continue;
    }

    if (!cmd.includes(configuredEntry) && !cmd.includes(canonicalEntry)) {
      continue;
    }

    const environment = await observeProcessEnvironment(pid, `ORCA_USER_DATA=${paths.userDataDir}`, deadline);
    const belongsToPlugin = environment === true;
    if (environment === null && options.strict && isProcessAlive(pid)) {
      throw new Error('Could not classify a live daemon process.');
    }

    if (belongsToPlugin) {
      matches.push({ pid, pgid });
    }
  }

  return matches;
}

export async function reclaimStaleLock(options = {}) {
  const { paths, validate } = bindDaemonPaths(options);
  validate();
  fs.mkdirSync(paths.userDataDir, { recursive: true, mode: 0o700 });

  if (!fs.existsSync(paths.runtimeBin)) {
    return { ok: false, errorCode: 'ORCAD_RUNTIME_MISSING', error: `Missing ${paths.runtimeBin}` };
  }
  if (paths.entryScript && !fs.existsSync(paths.entryScript)) {
    return { ok: false, errorCode: 'ORCAD_ENTRY_MISSING', error: `Missing ${paths.entryScript}` };
  }

  try {
    validate();
    const { stdout, stderr } = await execFileAsync(
      paths.runtimeBin,
      [...(paths.entryScript ? [paths.entryScript] : []), '--reclaim-stale-lock', '--yes'],
      {
        timeout: 10000,
        env: {
          ...process.env,
          ORCA_USER_DATA: paths.userDataDir,
        },
      }
    );
    return {
      ok: true,
      exitCode: 0,
      reclaimed: true,
      status: 'reclaimed',
      detail: (stdout || stderr || '').trim().split('\n')[0]?.slice(0, 160) || 'reclaimed',
    };
  } catch (err) {
    const code = typeof err?.code === 'number' ? err.code : 1;
    const statusMap = { 0: 'reclaimed', 1: 'refused', 2: 'eligible', 4: 'none' };
    const status = statusMap[code] || 'error';
    return {
      ok: code === 0 || code === 4,
      exitCode: code,
      reclaimed: code === 0,
      status,
      detail: ((err?.stdout || err?.stderr || err?.message || '') + '')
        .trim()
        .split('\n')[0]
        ?.slice(0, 160),
    };
  }
}

async function isolatedListenerOwnership(paths, raw, deadline) {
  const profile = `ORCA_USER_DATA=${paths.userDataDir}`;
  if (!raw?.running || !raw.pid || !raw.port) return { leader: false, listener: false };
  if (process.platform === 'win32') {
    const observed = await observeLaunchTree({
      pid: raw.pid, launchId: raw.instanceId, port: raw.port,
      jobStateFile: raw.instanceId ? path.join(paths.stateDir, `.${raw.instanceId}.job`) : null,
    }, deadline);
    return {
      leader: observed.leader, listener: observed.listener,
      identity: observed.leader && observed.listener ? raw.instanceId : null,
    };
  }
  const marker = raw.instanceId ? `NAMI_ORCA_BRIDGE_RUN_ID=${raw.instanceId}` : profile;
  const required = [...new Set([profile, marker])];
  const leaderIdentity = await observeProcessEnvironmentIdentity(raw.pid, required, deadline);
  let leader = Boolean(leaderIdentity);
  if (leader && !raw.instanceId) {
    try {
      if (process.platform !== 'darwin' || Date.now() >= deadline) return { leader: false, listener: null };
      const started = Date.parse(raw.startedAt);
      const [seconds, micros] = leaderIdentity.split(':').map(Number);
      const actual = seconds * 1000 + micros / 1000;
      const { stdout } = await execFileAsync('ps', ['-o', 'comm=', '-p', String(raw.pid)], {
        timeout: Math.max(1, deadline - Date.now()), killSignal: 'SIGKILL',
      });
      leader = Number.isFinite(started) && Math.abs(started - actual) < 3000 &&
        canonicalProfile(stdout.trim()) === canonicalProfile(paths.runtimeBin) &&
        await observeProcessEnvironmentIdentity(raw.pid, required, deadline) === leaderIdentity;
    } catch {
      leader = false;
    }
  }
  if (!leader || Date.now() >= deadline) return { leader, listener: null };
  try {
    let listeners;
    if (process.platform === 'linux') listeners = await linuxLoopbackListeningPids(raw.port, deadline);
    else {
      const { stdout } = await execFileAsync('lsof', ['-nP', `-iTCP@127.0.0.1:${raw.port}`, '-sTCP:LISTEN', '-Fp'], {
        timeout: Math.max(1, deadline - Date.now()), killSignal: 'SIGKILL',
      });
      listeners = [...new Set([...stdout.matchAll(/^p(\d+)$/gm)].map((match) => Number(match[1])))];
    }
    if (!listeners.length || (!raw.instanceId && (listeners.length !== 1 || listeners[0] !== raw.pid))) return { leader, listener: null };
    const listenerIdentities = [];
    for (const listener of listeners.sort((a, b) => a - b)) {
      const identity = await observeProcessEnvironmentIdentity(listener, required, deadline);
      if (!identity) return { leader, listener: null };
      listenerIdentities.push([listener, identity]);
    }
    return { leader, listener: true, identity: JSON.stringify([raw.pid, leaderIdentity, listenerIdentities]) };
  } catch {
    return { leader, listener: null };
  }
}

export async function getDaemonStatus(options = {}) {
  const { paths } = bindDaemonPaths(options);
  let raw;
  let recoveryReadable = false;
  try {
    raw = readDaemonRecovery(paths, { allowLegacy: true });
    recoveryReadable = true;
  } catch {
    raw = null;
  }
  const mainOrca = await inspectMainOrcaProcess();
  const stateFileMode = getOctalMode(paths.stateFile);
  const stateDirMode = getOctalMode(paths.stateDir);

  const pid = Number.isInteger(raw?.pid) ? raw.pid : null;
  const pgid = Number.isInteger(raw?.pgid) ? raw.pgid : pid;
  const host = '127.0.0.1';
  const port = Number.isInteger(raw?.port) ? raw.port : null;
  const startedAt = raw?.startedAt || null;

  const ownership = await isolatedListenerOwnership(paths, raw, Date.now() + 1700);
  const pidAlive = ownership.leader === true;
  const tcpProbe = pidAlive && port && ownership.listener === true ? await probeTcpPort(host, port, 1200) : { reachable: false };
  const wsProbe =
    pidAlive && port && ownership.listener === true && tcpProbe.reachable
      ? await probeWebSocketEndpoint(host, port, 1500)
      : { reachable: false, statusCode: null };

  const running = Boolean(pidAlive);
  const confirmed = wsProbe.reachable ? await isolatedListenerOwnership(paths, raw, Date.now() + 1700) : null;
  const listenerVerified = Boolean(ownership.identity && ownership.identity === confirmed?.identity);
  const healthy = Boolean(running && listenerVerified && tcpProbe.reachable && wsProbe.reachable);
  const uptimeMs = running && startedAt ? Math.max(0, Date.now() - Date.parse(startedAt)) : 0;

  const userDataDiffers = checkProfileIsolation(paths);
  const portDiffers = !port || port !== MAIN_ORCA_PORT;
  const pidDiffers = !pid || !mainOrca.mainOrcaPid || pid !== mainOrca.mainOrcaPid;
  const isolatedFromMainOrca = Boolean(userDataDiffers && portDiffers && pidDiffers);

  return {
    running,
    healthy,
    pid: running ? pid : null,
    pgid: running ? pgid : null,
    host,
    port: running ? port : null,
    uptimeMs,
    startedAt: running ? startedAt : null,
    userDataDir: paths.userDataDir,
    stateFile: paths.stateFile,
    stateFileMode,
    stateDirMode,
    statePermissionsVerified: process.platform === 'win32'
      ? Boolean(recoveryReadable && stateFileMode && stateDirMode)
      : stateFileMode === '0600' && stateDirMode === '0700',
    listenerOwnershipVerified: listenerVerified,
    listenerIdentity: listenerVerified ? crypto.createHash('sha256').update(ownership.identity).digest('hex') : null,
    tcpReachable: Boolean(tcpProbe.reachable),
    wsReachable: Boolean(wsProbe.reachable),
    wsProbeStatusCode: wsProbe.statusCode ?? null,
    runtimeId: running ? raw?.runtimeId || null : null,
    version: running ? raw?.version || null : null,
    nodeVersion: running ? raw?.nodeVersion || null : null,
    isolatedFromMainOrca,
    mainOrcaPort: mainOrca.mainOrcaPort,
    mainOrcaRunning: mainOrca.mainOrcaRunning,
    mainOrcaPid: mainOrca.mainOrcaPid,
    credentialsRedacted: true,
    lastStopElapsedMs: raw?.stopElapsedMs ?? null,
    lastStoppedAt: raw?.stoppedAt ?? null,
  };
}

function tryExtractFirstJsonLine(text) {
  if (!text) return null;
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line.startsWith('{') || !line.endsWith('}')) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === 'object') {
        return parsed;
      }
    } catch {
      // wait for complete line
    }
  }
  return null;
}

export async function startDaemon(options = {}) {
  return withDaemonLifecycle(options, (binding) => startDaemonUnderLease(options, binding));
}

async function startDaemonUnderLease(options, { paths, validate }) {
  validate();
  const startTimeoutMs = options.startTimeoutMs || 20000;

  if (!fs.existsSync(paths.runtimeBin)) {
    throw new Error(`Headless orcad runtime not found at ${paths.runtimeBin}`);
  }
  if (paths.entryScript && !fs.existsSync(paths.entryScript)) {
    throw new Error(`Headless orcad entry script not found at ${paths.entryScript}`);
  }

  const prior = readDaemonRecovery(paths);
  const existing = await getDaemonStatus({ ...options, ...paths });
  if (existing.running && existing.healthy) {
    return {
      ok: true,
      reused: true,
      ...existing,
    };
  }

  validate();
  fs.mkdirSync(paths.pluginDir, { recursive: true, mode: 0o700 });
  const userDataExisted = fs.existsSync(paths.userDataDir);
  const stateExisted = fs.existsSync(paths.stateDir);
  fs.mkdirSync(paths.userDataDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 });
  protectWindowsState(paths.userDataDir, { repair: !userDataExisted });
  protectWindowsState(paths.stateDir, { repair: !stateExisted });
  fs.chmodSync(paths.stateDir, 0o700);

  if (prior?.running || prior?.starting || await observedOrcaOrphans({ ...options, ...paths })) {
    const stopped = await stopDaemon({ ...options, ...paths });
    if (!stopped.ok) throw new Error('An earlier isolated daemon could not be confirmed stopped.');
  }

  validate();
  await reclaimStaleLock({ ...options, ...paths });
  validate();

  const instanceId = 'orcad_' + crypto.randomBytes(24).toString('hex');
  const jobStateFile = path.join(paths.stateDir, `.${instanceId}.job`);
  const instance = {
    schemaVersion: '1.0.0',
    running: false,
    starting: true,
    pid: null,
    pgid: null,
    instanceId,
    startedAt: new Date().toISOString(),
    userDataDir: paths.userDataDir,
  };
  writePrivateJsonAtomic(paths.stateFile, instance, Infinity, validate);

  const replaceLog = (file) => {
    const temporary = file + '.' + crypto.randomBytes(12).toString('hex');
    const fd = fs.openSync(temporary, 'wx', 0o600);
    try {
      validate();
      fs.renameSync(temporary, file);
      return fd;
    } catch (error) {
      fs.closeSync(fd);
      fs.unlinkSync(temporary);
      throw error;
    }
  };

  const args = [
    ...(paths.entryScript ? [paths.entryScript] : []),
    '--bind',
    '127.0.0.1',
    '--refuse-public',
    '--port',
    '0',
    '--json',
  ];

  let child, outFd, errFd;
  try {
    outFd = replaceLog(paths.stdoutLogFile);
    errFd = replaceLog(paths.stderrLogFile);
    validate();
    child = spawnManagedProcess(paths.runtimeBin, args, {
      cwd: paths.userDataDir,
      detached: true,
      stdio: ['ignore', outFd, errFd],
      env: {
        ...process.env,
        ORCA_USER_DATA: paths.userDataDir,
        NAMI_ORCA_BRIDGE_RUN_ID: instanceId,
      },
    }, instanceId, jobStateFile);
    if (child.pid) {
      instance.pid = child.pid;
      instance.pgid = child.pid;
      writePrivateJsonAtomic(paths.stateFile, instance, Infinity, validate);
    }
    await waitForChildSpawn(child);
    await waitForManagedAdmission(child, instanceId, jobStateFile);
  } catch (error) {
    if (child?.pid) {
      await terminateProcessTree(child.pid, child.pid, 2500, { activeChild: child, bridgeRunId: instanceId, jobStateFile });
    }
    throw error;
  } finally {
    if (outFd !== undefined) fs.closeSync(outFd);
    if (errFd !== undefined) fs.closeSync(errFd);
  }
  child.on('error', () => {});
  child.unref();

  const pid = child.pid;
  const pgid = pid;
  const stopStartup = () => terminateProcessTree(pid, pgid, 2500, { activeChild: child, bridgeRunId: instanceId, jobStateFile });
  const deadline = Date.now() + startTimeoutMs;

  let readinessObj = null;
  while (Date.now() < deadline) {
    if (fs.existsSync(paths.stdoutLogFile)) {
      const content = fs.readFileSync(paths.stdoutLogFile, 'utf8');
      readinessObj = tryExtractFirstJsonLine(content);
      if (readinessObj) break;
    }
    if (!isProcessAlive(pid)) {
      const errPreview = fs.existsSync(paths.stderrLogFile)
        ? fs.readFileSync(paths.stderrLogFile, 'utf8').trim().slice(-400)
        : '';
      try {
        fs.truncateSync(paths.stdoutLogFile, 0);
      } catch {
        // ignore
      }
      await stopStartup();
      throw new Error(
        `Headless orcad exited prematurely during startup (pid=${pid}). ${errPreview ? `stderr: ${errPreview}` : ''}`
      );
    }
    await sleep(50);
  }

  try {
    fs.truncateSync(paths.stdoutLogFile, 0);
    fs.chmodSync(paths.stdoutLogFile, 0o600);
  } catch {
    // ignore
  }

  if (!readinessObj) {
    await stopStartup();
    throw new Error(`Timed out after ${startTimeoutMs}ms waiting for headless orcad --json readiness line.`);
  }

  const { safe, privateCredentials } = parseOrcadReadiness(readinessObj);
  if (!safe.port || safe.port === MAIN_ORCA_PORT) {
    await stopStartup();
    throw new Error(
      `Invalid or non-isolated port returned by headless orcad (port=${safe.port}). Refusing to touch main Orca port ${MAIN_ORCA_PORT}.`
    );
  }

  const persisted = {
    ...instance,
    starting: false,
    running: true,
    terminalDaemonPid: safe.terminalDaemonPid,
    host: safe.host,
    port: safe.port,
    runtimeId: safe.runtimeId,
    version: safe.version,
    nodeVersion: safe.nodeVersion,
    userDataDir: paths.userDataDir,
    isolatedFromMainOrca: true,
    privateCredentials,
    updatedAt: new Date().toISOString(),
  };
  try {
    writePrivateJsonAtomic(paths.stateFile, persisted, Infinity, validate);
  } catch (error) {
    await stopStartup();
    throw error;
  }

  let status = await getDaemonStatus({ ...options, ...paths });
  const probeDeadline = Date.now() + 5000;
  while (!status.healthy && Date.now() < probeDeadline) {
    await sleep(80);
    status = await getDaemonStatus({ ...options, ...paths });
  }

  return {
    ok: status.running && status.healthy,
    reused: false,
    ...status,
  };
}

async function readProcessGroup(pid, deadline) {
  if (process.platform === 'win32' || Date.now() >= deadline || !isProcessAlive(pid)) return null;
  try {
    const { stdout } = await execFileAsync('ps', ['-o', 'pgid=', '-p', String(pid)], {
      timeout: Math.max(1, deadline - Date.now()),
      killSignal: 'SIGKILL',
    });
    const group = Number(stdout.trim());
    return Number.isInteger(group) && group > 0 ? group : null;
  } catch {
    return null;
  }
}

export async function stopDaemon(options = {}) {
  const started = Date.now();
  const maxWaitMs = Math.min(options.maxWaitMs || 2800, 2900);
  const deadline = started + maxWaitMs;
  return withDaemonLifecycle(options, (binding) => stopDaemonUnderLease(options, binding, started, deadline, maxWaitMs), deadline);
}

async function observedOrcaOrphans(options, deadline) {
  return (await findOrphanHeadlessOrcadProcesses({ ...options, deadline, strict: true })).length > 0;
}

async function stopDaemonUnderLease(options, { paths, validate }, started, deadline, maxWaitMs) {
  validate();
  const raw = readDaemonRecovery(paths, { deadline });
  if (Date.now() >= deadline) throw new SecurityError('Daemon stop deadline exhausted during recovery read.', 'STOP_TIMEOUT');
  const mainOrcaBefore = await inspectMainOrcaProcess(Math.min(deadline, Date.now() + 400));
  const pid = Number.isInteger(raw?.pid) ? raw.pid : null;
  const pgid = Number.isInteger(raw?.pgid) ? raw.pgid : pid;
  const terminalPid = Number.isInteger(raw?.terminalDaemonPid) ? raw.terminalDaemonPid : null;
  const mainPid = mainOrcaBefore.mainOrcaPid;
  const mainGroup = await readProcessGroup(mainPid, deadline);
  const windows = process.platform === 'win32';
  let groups = new Map();
  let confirmed = true;
  let signal = 'NONE';
  let windowsAlreadyStopped = false;
  let discoveryUnverified = false;
  if (windows) {
    if (raw?.instanceId) {
      const jobStateFile = path.join(paths.stateDir, `.${raw.instanceId}.job`);
      // Strictly cap Job teardown at the discovery cutoff so independent process/Job discovery is never starved
      const discoveryCutoff = deadline - 900;
      if (Date.now() < discoveryCutoff) {
        const jobWaitMs = Math.max(1, discoveryCutoff - Date.now());
        const stopped = await terminateProcessTree(pid, pgid, jobWaitMs, {
          bridgeRunId: raw.instanceId,
          jobStateFile,
          deadline: discoveryCutoff,
        });
        confirmed = stopped.stopped;
        signal = stopped.signal;
        windowsAlreadyStopped = stopped.alreadyExited;
      } else {
        confirmed = false;
        signal = 'DISCOVERY_BUDGET_RESERVED';
      }
    } else if (pid && isProcessAlive(pid)) {
      confirmed = false;
    }
  } else {
    try {
      if (raw?.instanceId) groups = await discoverOwnedProcessGroups(raw.instanceId, deadline, { pgid: raw.pgid || raw.pid });
      if (pgid && (isProcessGroupAlive(pgid) || isProcessAlive(pid)) && !groups.has(pgid)) groups.set(pgid, pid);
      if (isProcessAlive(terminalPid)) {
        const terminalGroup = await readProcessGroup(terminalPid, deadline);
        if (!terminalGroup) confirmed = false;
        else if (!groups.has(terminalGroup)) groups.set(terminalGroup, terminalPid);
      }
      for (const [group, leader] of groups) {
        if (!isProcessGroupAlive(group) && !isProcessAlive(leader)) continue;
        if (group === mainPid || group === mainGroup || leader === mainPid || !raw?.instanceId ||
            !await verifyOwnedProcessGroup(group, raw.instanceId, Math.min(deadline, Date.now() + 1200))) {
          if (isProcessGroupAlive(group) || isProcessAlive(leader)) confirmed = false;
          continue;
        }
        const stopped = await terminateProcessTree(leader, group, maxWaitMs, { bridgeRunId: raw.instanceId, deadline });
        signal = stopped.signal;
        if (!stopped.stopped) confirmed = false;
      }
      if (confirmed && raw?.instanceId) confirmed = (await discoverOwnedProcessGroups(raw.instanceId, deadline, { pgid: raw.pgid || raw.pid })).size === 0;
    } catch {
      confirmed = false;
      discoveryUnverified = true;
    }
  }
  let observedOrphans = null;
  if (Date.now() < deadline) {
    try {
      observedOrphans = await findOrphanHeadlessOrcadProcesses({
        ...options, ...paths, deadline: windows ? deadline : Math.min(deadline, Date.now() + 650), strict: true,
      });
    } catch {}
  }
  if (!observedOrphans || observedOrphans.length) confirmed = false;

  const stillAlive = windows
    ? !confirmed
    : Boolean(isProcessAlive(pid) || isProcessAlive(terminalPid) || [...groups.keys()].some(isProcessGroupAlive));
  if (!confirmed || stillAlive) {
    return {
      ok: false, stopped: false, alreadyStopped: false, pid, pgid,
      elapsedMs: Date.now() - started,
      signal: signal === 'NONE' ? 'GROUP_IDENTITY_UNVERIFIED' : signal,
      orphanCount: observedOrphans && !discoveryUnverified ? new Set([
        ...[...groups.keys()].filter(isProcessGroupAlive), ...observedOrphans.map((orphan) => orphan.pgid || orphan.pid),
      ]).size : null,
      mainOrcaUntouched: true, mainOrcaPid: mainPid,
    };
  }
  if (Date.now() >= deadline) throw new SecurityError('Daemon stop deadline exhausted before recording teardown.', 'STOP_TIMEOUT');
  const elapsedMs = Date.now() - started;

  for (const logFile of [paths.stdoutLogFile, paths.stderrLogFile]) {
    validate();
    if (fs.existsSync(logFile)) {
      try {
        fs.truncateSync(logFile, 0);
        fs.chmodSync(logFile, 0o600);
      } catch {
        // ignore
      }
    }
  }

  if (fs.existsSync(paths.stateDir)) {
    writePrivateJsonAtomic(paths.stateFile, {
      schemaVersion: '1.0.0',
      running: false,
      pid: null,
      pgid: null,
      terminalDaemonPid: null,
      host: '127.0.0.1',
      port: null,
      userDataDir: paths.userDataDir,
      isolatedFromMainOrca: true,
      privateCredentials: null,
      stoppedAt: new Date().toISOString(),
      stopElapsedMs: elapsedMs,
      lastStopSignal: signal,
      updatedAt: new Date().toISOString(),
    }, deadline, validate);
  }

  return {
    ok: true,
    stopped: true,
    alreadyStopped: windows ? (!raw?.instanceId || windowsAlreadyStopped) : groups.size === 0,
    pid,
    pgid,
    elapsedMs,
    signal,
    orphanCount: 0,
    mainOrcaUntouched: true,
    mainOrcaPid: mainPid,
  };
}

export function collectPrivateSecretAuditValues(options = {}) {
  const raw = readDaemonStateRaw(options);
  if (!raw?.privateCredentials) return [];
  return [...extractSensitiveValues(raw.privateCredentials, 'privateCredentials')];
}
