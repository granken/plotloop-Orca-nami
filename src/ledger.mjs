import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openPrivateDirectory, readArtifactSafeNoFollow, readPrivateStateText, sanitizeData, SecurityError } from './security.mjs';

export const DEFAULT_LEDGER_DIR = path.resolve(
  process.env.NAMI_ORCA_STATE_DIR ||
  path.join(
    process.env.ORCA_DRIVER_STATE_DIR ||
      path.join(process.env.ORCA_DRIVER_PLUGIN_DIR || path.join(os.homedir(), '.namiwork', 'plugins', 'orca-driver'), 'state'),
    'bridge-ledger'
  )
);

export const TERMINAL_RUN_STATUSES = new Set(['completed', 'failed', 'cancelled', 'stopped', 'timeout', 'artifact_missing']);

export function hasStopIntent(record) {
  return Boolean(record?.stopRequested || record?.status === 'stopping' || record?.status === 'stop_failed');
}

function sleepSync(ms) {
  const sab = new SharedArrayBuffer(4);
  const view = new Int32Array(sab);
  Atomics.wait(view, 0, 0, ms);
}

export function newBridgeRunId(prefix = 'br') {
  const rand = crypto.randomBytes(6).toString('hex');
  return `${prefix}_${Date.now().toString(36)}_${rand}`;
}

export function sha256File(filePath) {
  const hash = crypto.createHash('sha256');
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, openFlags);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Refusing to hash non-regular file: ${filePath}`);
    }
    const data = fs.readFileSync(fd);
    hash.update(data);
    return {
      path: filePath,
      bytes: data.byteLength,
      sha256: hash.digest('hex'),
    };
  } finally {
    fs.closeSync(fd);
  }
}

export function sha256ArtifactNoFollow(artifactPath, workspaceRoot, secOpts = {}) {
  const hash = crypto.createHash('sha256');
  const { path: realPath, bytes } = readArtifactSafeNoFollow(artifactPath, workspaceRoot, secOpts, (chunk) => hash.update(chunk));
  return {
    path: realPath,
    bytes,
    sha256: hash.digest('hex'),
    locallyHashed: true,
  };
}

function isPidDefinitelyDead(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return false;
  } catch (err) {
    return err?.code === 'ESRCH';
  }
}

function readLockOwner(lockFile) {
  let fd;
  try {
    const st = fs.lstatSync(lockFile);
    if (!st.isFile()) return null;
    fd = fs.openSync(lockFile, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const opened = fs.fstatSync(fd);
    if (st.dev !== opened.dev || st.ino !== opened.ino || !opened.isFile() || opened.size > 256) return null;
    const raw = fs.readFileSync(fd, 'utf8').trim();
    const parts = raw.split(':');
    const pid = /^\d+$/.test(parts[0] || '') ? Number(parts[0]) : null;
    return { raw, pid, mtimeMs: st.mtimeMs, dev: st.dev, ino: st.ino };
  } catch {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function publishLock(lockFile, token) {
  const stagingFile = `${lockFile}.owner.${process.pid}.${crypto.randomBytes(8).toString('hex')}`;
  const fd = fs.openSync(stagingFile, 'wx', 0o600);
  try {
    fs.writeFileSync(fd, `${token}\n`, 'utf8');
    const stat = fs.fstatSync(fd);
    // A hard link publishes the complete owner record atomically and fails if
    // another process already holds the destination.
    fs.linkSync(stagingFile, lockFile);
    return stat;
  } finally {
    fs.closeSync(fd);
    try { fs.unlinkSync(stagingFile); } catch {}
  }
}

function sameLock(owner, other) {
  return owner && other && owner.dev === other.dev && owner.ino === other.ino && owner.raw === other.raw;
}

function trySerializedDeadLockReap(lockFile, owner) {
  // Serialize stale-lock recovery per unique dead lock token via monotonically advancing exclusive claim slots.
  // At most ONE live contender can ever hold the active claim slot for a given dead token; no contender can
  // unlink a replacement lock created after another contender reaped `owner`.
  const tokenHash = crypto
    .createHash('sha256')
    .update(`${owner.dev}:${owner.ino}:${owner.raw}`)
    .digest('hex')
    .slice(0, 16);
  const claimToken = `${process.pid}:${Date.now()}:${crypto.randomBytes(6).toString('hex')}`;
  let claimPath = null;
  let claimStat = null;
  let maxSlot = -1;

  for (let slot = 0; slot < 8; slot += 1) {
    const candidate = `${lockFile}.reap.${tokenHash}.${slot}`;
    try {
      claimStat = publishLock(candidate, claimToken);
      claimPath = candidate;
      maxSlot = slot;
      break;
    } catch (err) {
      if (err?.code !== 'EEXIST') return false;
      const existingClaim = readLockOwner(candidate);
      if (!existingClaim || !isPidDefinitelyDead(existingClaim.pid)) return false;
    }
  }

  if (!claimPath) return false;

  let reaped = false;
  try {
    const check = readLockOwner(lockFile);
    if (sameLock(check, owner)) {
      fs.unlinkSync(lockFile);
      reaped = true;
    }
  } catch {
    // ignore if already gone
  } finally {
    // Keep dead slots reserved while the original lock remains in place.
    if (reaped) {
      for (let slot = 0; slot < maxSlot; slot += 1) {
        try { fs.unlinkSync(`${lockFile}.reap.${tokenHash}.${slot}`); } catch {}
      }
    }
    try {
      if (sameLock(readLockOwner(claimPath), { dev: claimStat.dev, ino: claimStat.ino, raw: claimToken })) {
        fs.unlinkSync(claimPath);
      }
    } catch {}
  }
  return reaped;
}

function acquireFileLock(file, token) {
  const lockFile = `${file}.lock`;
  let stat;
  try {
    stat = publishLock(lockFile, token);
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error;
    const owner = readLockOwner(lockFile);
    if (owner && (isPidDefinitelyDead(owner.pid) || (owner.pid === null && Date.now() - owner.mtimeMs > 15000))) {
      trySerializedDeadLockReap(lockFile, owner);
    }
    return null;
  }
  return () => {
    try {
      if (sameLock(readLockOwner(lockFile), { dev: stat.dev, ino: stat.ino, raw: token })) fs.unlinkSync(lockFile);
    } catch {
      // A lock replaced by another owner must remain intact.
    }
  };
}

function lockAttempt(file, maxDeadline) {
  const deadline = Math.min(Date.now() + 3000, maxDeadline);
  const token = `${process.pid}:${Date.now()}:${crypto.randomBytes(8).toString('hex')}`;
  const timeout = () => new SecurityError(
    `Timed out acquiring ledger lock for "${path.basename(file)}".`,
    Number.isFinite(maxDeadline) ? 'STOP_TIMEOUT' : 'LEDGER_LOCK_TIMEOUT',
  );
  return () => {
    if (Date.now() >= deadline) throw timeout();
    const release = acquireFileLock(file, token);
    if (release) {
      if (Date.now() >= deadline) {
        release();
        throw timeout();
      }
      return { release, wait: 0 };
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw timeout();
    return { release: null, wait: Math.min(15, remaining) };
  };
}

export function withFileLock(file, fn, maxDeadline = Infinity) {
  const attempt = lockAttempt(file, maxDeadline);
  let lock = attempt();
  while (!lock.release) {
    sleepSync(lock.wait);
    lock = attempt();
  }
  try {
    return fn(file);
  } finally {
    lock.release();
  }
}

export async function withFileLockAsync(file, fn, maxDeadline = Infinity) {
  const attempt = lockAttempt(file, maxDeadline);
  let lock = attempt();
  while (!lock.release) {
    await new Promise((resolve) => setTimeout(resolve, lock.wait));
    lock = attempt();
  }
  try {
    return await fn();
  } finally {
    lock.release();
  }
}

export class RunLedger {
  constructor(stateDir = DEFAULT_LEDGER_DIR, { create = true } = {}) {
    this.directory = openPrivateDirectory(stateDir, { create });
    this.stateDir = this.directory?.physical || path.resolve(stateDir);
    this.runsDir = path.join(this.stateDir, 'runs');
    this.runsDirectory = this.directory ? openPrivateDirectory(this.runsDir, { create }) : null;
  }

  setLaunchAvailability(enabled) {
    this.directory?.validate();
    const gate = path.join(this.stateDir, 'launch-admission');
    withFileLock(gate, () => {
      if (enabled) {
        try { fs.unlinkSync(gate); } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
      } else {
        try { fs.closeSync(fs.openSync(gate, 'wx', 0o600)); } catch (error) {
          if (error?.code !== 'EEXIST') throw error;
        }
      }
    });
  }

  withLaunchAdmission(launch) {
    this.directory?.validate();
    const gate = path.join(this.stateDir, 'launch-admission');
    return withFileLock(gate, () => {
      if (fs.lstatSync(gate, { throwIfNoEntry: false })) {
        throw new SecurityError('Local launch admission is closed. Enable the plugin before dispatching.', 'PLUGIN_LAUNCH_DISABLED');
      }
      return launch();
    });
  }

  runFile(bridgeRunId) {
    if (typeof bridgeRunId !== 'string' || !bridgeRunId.length || bridgeRunId.length > 128 ||
        /[^a-zA-Z0-9_-]/.test(bridgeRunId)) {
      throw new Error('Invalid bridgeRunId');
    }
    return path.join(this.runsDir, `${bridgeRunId}.json`);
  }

  _withRunLock(bridgeRunId, fn, deadline) {
    this.directory?.validate();
    this.runsDirectory?.validate();
    return withFileLock(this.runFile(bridgeRunId), fn, deadline);
  }

  _readRecord(file) {
    this.directory?.validate();
    const text = readPrivateStateText(file, this.runsDirectory);
    return text === null ? null : JSON.parse(text);
  }

  _writeAtomicUnlocked(file, record, deadline = Infinity) {
    const existing = this._readRecord(file);
    const nextRevision = (Number.isInteger(existing?.revision) ? existing.revision : 0) + 1;
    const sanitized = sanitizeData({
      ...record,
      revision: nextRevision,
      updatedAt: new Date().toISOString(),
    });
    const tmp = `${file}.tmp.${process.pid}.${crypto.randomBytes(6).toString('hex')}`;
    const fd = fs.openSync(
      tmp,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0),
      0o600
    );
    try {
      fs.writeFileSync(fd, JSON.stringify(sanitized, null, 2) + '\n', 'utf8');
      if (process.platform !== 'win32') fs.fchmodSync(fd, 0o600);
    } finally {
      fs.closeSync(fd);
    }
    try {
      this.runsDirectory?.validate();
      if (Date.now() >= deadline) throw new SecurityError('Stop deadline exhausted before publishing ledger state.', 'STOP_TIMEOUT');
      fs.renameSync(tmp, file);
    } catch (error) {
      try { this.runsDirectory?.validate(); fs.unlinkSync(tmp); } catch {}
      throw error;
    }
    return sanitized;
  }

  save(record) {
    return this._withRunLock(record.bridgeRunId, (file) => this._writeAtomicUnlocked(file, record));
  }

  /**
   * Interprocess-locked conditional state transition: serializes read -> terminal-guard -> atomic write
   * across concurrent CLI, MCP, stop, and background-wrapper processes.
   */
  update(bridgeRunId, updater, { allowOverwriteTerminal = false, deadline } = {}) {
    return this._withRunLock(bridgeRunId, (file) => {
      const current = this._readRecord(file);
      if (deadline != null && Date.now() >= deadline) {
        throw new SecurityError('Stop deadline exhausted before recording a ledger update.', 'STOP_TIMEOUT');
      }
      if (
        !allowOverwriteTerminal &&
        current &&
        (hasStopIntent(current) || TERMINAL_RUN_STATUSES.has(String(current.status || '')))
      ) {
        return current;
      }
      const next = typeof updater === 'function' ? updater(current) : { ...(current || {}), ...updater };
      if (!next) return current;
      return this._writeAtomicUnlocked(file, {
        ...(current || {}),
        ...next,
        bridgeRunId,
      }, deadline);
    }, deadline);
  }

  get(bridgeRunId) {
    return this._readRecord(this.runFile(bridgeRunId));
  }

  transact(bridgeRunId, callback) {
    return this._withRunLock(bridgeRunId, (file) => callback(this.get(bridgeRunId), (record) =>
      this._writeAtomicUnlocked(file, { ...record, bridgeRunId })
    ));
  }

  getLocked(bridgeRunId) {
    return this._withRunLock(bridgeRunId, () => this.get(bridgeRunId));
  }

  list(limit = 20) {
    if (!this.runsDirectory) return [];
    this.runsDirectory.validate();
    const sorted = fs
      .readdirSync(this.runsDir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => {
        const full = path.join(this.runsDir, f);
        try {
          const st = fs.lstatSync(full);
          if (!st.isFile()) return null;
          return { full, mtimeMs: st.mtimeMs };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtimeMs - a.mtimeMs);

    const sliced = limit === null || limit === Infinity ? sorted : sorted.slice(0, limit);
    return sliced
      .map(({ full }) => {
        try {
          return this._readRecord(full);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  }
}
