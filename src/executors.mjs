import { ChildProcess, execFile, fork, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { TERMINAL_RUN_STATUSES, hasStopIntent, newBridgeRunId } from './ledger.mjs';
import { resolveOrcaBin } from './orca-installation.mjs';
import { SecurityError, WINDOWS_NODE_AGENT_PACKAGES } from './security.mjs';

const execFileAsync = promisify(execFile);
const WINDOWS_JOB_SCRIPT = fileURLToPath(new URL('./windows-job-supervisor.ps1', import.meta.url));
const DETACHED_RUNNER = fileURLToPath(new URL('./detached-runner.mjs', import.meta.url));

export async function handOffDetachedRun(task, timeoutMs) {
  const env = { ...process.env };
  delete env.NAMI_ORCA_BRIDGE_RUN_ID;
  const child = fork(DETACHED_RUNNER, [], { detached: true, windowsHide: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], execArgv: [], env });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new SecurityError('Detached launch acknowledgment timed out.', 'DETACHED_ACK_TIMEOUT')), timeoutMs);
    let settled = false;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child.connected) child.disconnect();
      child.unref();
      if (error) reject(error);
      else resolve(result);
    };
    child.on('error', (error) => finish(error));
    child.once('exit', () => finish(new Error('Detached launch finished before acknowledgment.')));
    child.once('message', (message) => {
      if (message?.accepted) finish(null, message.result);
      else finish(new Error('Detached launch could not be admitted.'));
    });
    child.send(task, (error) => { if (error) finish(error); });
  });
}

function windowsJobCommand(action, launchId, extra = []) {
  const shell = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return {
    shell,
    args: ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', WINDOWS_JOB_SCRIPT, '-Action', action, '-LaunchId', launchId, ...extra],
  };
}

export function spawnManagedProcess(command, args, options, launchId, jobStateFile = null) {
  if (process.platform !== 'win32') return spawn(command, args, options);
  if (typeof launchId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(launchId)) {
    throw new Error('Windows process launch requires a valid job identity.');
  }
  if (!jobStateFile) throw new Error('Windows process launch requires a private job recovery file.');
  const job = windowsJobCommand('run', launchId, ['-StateFile', jobStateFile]);
  return spawn(job.shell, job.args, {
    ...options,
    windowsHide: true,
    env: {
      ...options.env,
      NAMI_ORCA_JOB_NODE: process.execPath,
      NAMI_ORCA_JOB_LEADER_FILE: jobStateFile + '.leader',
      NAMI_ORCA_JOB_LAUNCH_ID: launchId,
      NAMI_ORCA_JOB_SPEC: Buffer.from(JSON.stringify({ command, args }), 'utf8').toString('base64'),
    },
  });
}

const activeChildren = new Map();

export function registerActiveChild(bridgeRunId, child) {
  activeChildren.set(bridgeRunId, child);
  child.once('exit', () => {
    if (activeChildren.get(bridgeRunId) === child) {
      activeChildren.delete(bridgeRunId);
    }
  });
}

export function getActiveChild(bridgeRunId) {
  return activeChildren.get(bridgeRunId) || null;
}

export function bufferChildStartup(child, background) {
  const captured = { exit: null };
  const out = [];
  const err = [];
  const saveOut = (chunk) => out.push(chunk);
  const saveErr = (chunk) => err.push(chunk);
  child.once('close', (code, signal) => { captured.exit = { code, signal }; });
  if (!background) {
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', saveOut);
    child.stderr?.on('data', saveErr);
  }
  captured.replay = () => {
    child.stdout?.off('data', saveOut);
    child.stderr?.off('data', saveErr);
    for (const chunk of out.splice(0)) child.stdout?.emit('data', chunk);
    for (const chunk of err.splice(0)) child.stderr?.emit('data', chunk);
  };
  return captured;
}

export function launchRecordedChild(ledger, bridgeRunId, spawnChild, fields = {}) {
  const launchId = newBridgeRunId('launch');
  const jobStateFile = process.platform === 'win32' ? path.join(ledger.runsDir, `.${launchId}.job`) : null;
  let child;
  try {
    const record = ledger.withLaunchAdmission(() => ledger.transact(bridgeRunId, (current, commit) => {
      if (!current || hasStopIntent(current) || TERMINAL_RUN_STATUSES.has(current.status)) return current;
      const prepared = commit({
        ...current, launchId, jobStateFile, launchState: 'prepared', pid: null, pgid: null, processStartTime: null,
        processCleanup: null, processAlive: null,
      });
      child = spawnChild(launchId, jobStateFile);
      child.on('error', () => {});
      if (!child.pid) return prepared;
      registerActiveChild(bridgeRunId, child);
      const admitted = process.platform !== 'win32';
      return commit({
        ...prepared, ...(admitted ? fields : {}), pid: child.pid, pgid: child.pid,
        launchState: admitted ? 'admitted' : 'prepared',
      });
    }));
    return { child, launchId, jobStateFile, record };
  } catch (error) {
    if (child?.pid) {
      // No persisted identity is available to another process if this write fails.
      error.childToStop = child;
      error.launchId = launchId;
      error.jobStateFile = jobStateFile;
    }
    throw error;
  }
}

export async function waitForManagedAdmission(child, launchId, jobStateFile, maxWaitMs = 6500) {
  if (process.platform !== 'win32') return;
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    try {
      const receipt = fs.readFileSync(jobStateFile + '.admission', 'utf8');
      const prefix = `${launchId}:admitted:${child.pid}:`;
      if (receipt.startsWith(prefix) && /^\d+$/.test(receipt.slice(prefix.length))) return;
      throw new Error('Windows job admission was cancelled or could not be authenticated.');
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    if (child.exitCode !== null || child.signalCode !== null) break;
    await sleep(30);
  }
  throw new Error('Windows job admission was not confirmed.');
}

// Darwin's KERN_PROCARGS2 returns argc, executable path, argv, and the
// NUL-delimited environment. The system Ruby is only used for this recovery
// path; an unavailable or denied sysctl leaves the process group unverified.
const DARWIN_ENV_CHECK = `
require 'fiddle'
require 'json'
sysctl = Fiddle::Function.new(Fiddle::Handle::DEFAULT['sysctl'],
  [Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP,
   Fiddle::TYPE_VOIDP, Fiddle::TYPE_SIZE_T], Fiddle::TYPE_INT)
pidinfo = Fiddle::Function.new(Fiddle::Handle::DEFAULT['proc_pidinfo'],
  [Fiddle::TYPE_INT, Fiddle::TYPE_INT, Fiddle::TYPE_LONG_LONG, Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
generation = ->(pid) do
  buffer = "\\0".b * 136 # 64-bit Darwin struct proc_bsdinfo
  next nil unless pidinfo.call(pid, 3, 0, buffer, buffer.bytesize) == buffer.bytesize
  buffer.byteslice(-16, 16).unpack('Q2').join(':')
end
report_unknown = ->(pid, before) do
  after = generation.call(pid)
  if before && before == after
    puts "g#{pid}:#{before}:2"
  else
    puts "u#{pid}"
  end
end
markers = JSON.parse(ARGV.shift).map(&:b)
ARGV.each do |value|
  pid = Integer(value, 10)
  before = generation.call(pid)
  unless before
    report_unknown.call(pid, before)
    next
  end
  mib = [1, 49, pid].pack('i!*') # CTL_KERN, KERN_PROCARGS2, PID
  size = [0].pack('J')
  unless sysctl.call(mib, 3, nil, size, nil, 0) == 0
    report_unknown.call(pid, before)
    next
  end
  capacity = size.unpack1('J')
  unless capacity.between?(4, 4 * 1024 * 1024)
    report_unknown.call(pid, before)
    next
  end
  data = "\\0".b * capacity
  unless sysctl.call(mib, 3, data, size, nil, 0) == 0
    report_unknown.call(pid, before)
    next
  end
  data = data.byteslice(0, size.unpack1('J'))
  argc = data.unpack1('i!')
  unless argc && argc > 0
    report_unknown.call(pid, before)
    next
  end
  offset = data.index("\\0", 4)
  unless offset
    report_unknown.call(pid, before)
    next
  end
  offset += 1
  offset += 1 while data.getbyte(offset) == 0
  argc.times do
    ending = data.index("\\0", offset)
    unless ending
      offset = nil
      break
    end
    offset = ending + 1
  end
  after = generation.call(pid)
  if offset && after && before == after
    entries = data.byteslice(offset..).to_s.split("\\0")
    match = markers.all? { |marker| entries.include?(marker) }
    puts "g#{pid}:#{after}:#{match ? 1 : 0}"
  else
    report_unknown.call(pid, before)
  end
end
`;

async function processGroups(deadline, parents = null) {
  if (Date.now() >= deadline) throw new Error('Process group scan timed out.');
  const command = execFileAsync('ps', ['-ax', '-o', 'pid=,pgid=,ppid=,uid=,stat='], {
    timeout: Math.max(1, deadline - Date.now()),
    killSignal: 'SIGKILL',
  });
  const { stdout } = await command;
  return new Map(stdout.split('\n').flatMap((line) => {
    if (!line.trim()) return [];
    const match = line.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)$/);
    if (!match) throw new Error('Malformed process group observation.');
    parents?.set(Number(match[1]), Number(match[3]));
    return Number(match[1]) !== command.child.pid && Number(match[4]) === process.getuid() && !match[5].startsWith('Z')
      ? [[Number(match[1]), Number(match[2])]]
      : [];
  }));
}

async function processGroupMemberPids(pgid, deadline) {
  return [...await processGroups(deadline)].filter(([, group]) => group === pgid).map(([pid]) => pid);
}

async function markedProcessIds(memberPids, marker, deadline) {
  const markers = Array.isArray(marker) ? marker : [marker];
  if (!memberPids.length) return { owned: [], unreadable: [], generations: new Map() };
  if (process.platform === 'linux') {
    const owned = [];
    const unreadable = [];
    const generations = new Map();
    const generation = (pid) => {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
      const value = stat.slice(stat.lastIndexOf(')') + 2).trim().split(/\s+/)[19];
      if (!/^\d+$/.test(value || '')) throw new Error('Invalid process creation timestamp.');
      return value;
    };
    for (const pid of memberPids) {
      if (Date.now() >= deadline) throw new Error('Process identity lookup timed out.');
      let before;
      try {
        before = generation(pid);
        const env = fs.readFileSync(`/proc/${pid}/environ`, 'utf8');
        const after = generation(pid);
        if (before !== after) throw new Error('Process changed identity during observation.');
        generations.set(pid, after);
        const entries = env.split('\0');
        if (markers.every((entry) => entries.includes(entry))) owned.push(pid);
      } catch {
        unreadable.push(pid);
        try {
          if (before && before === generation(pid)) generations.set(pid, before);
        } catch {}
      }
    }
    return { owned, unreadable, generations };
  }
  if (process.platform !== 'darwin' || Date.now() >= deadline) throw new Error('Process identity lookup unavailable.');
  const { stdout } = await execFileAsync(
    '/usr/bin/ruby',
    ['--disable=gems,rubyopt', '-e', DARWIN_ENV_CHECK, '--', JSON.stringify(markers), ...memberPids.map(String)],
    { timeout: Math.max(1, deadline - Date.now()), killSignal: 'SIGKILL', maxBuffer: 128 * 1024, env: { PATH: '/usr/bin:/bin' } }
  );
  const lines = stdout.trim().split('\n').filter(Boolean);
  const known = lines.map((line) => line.match(/^g(\d+):(\d+:\d+):([012])$/)).filter(Boolean);
  const unreadable = lines.filter((line) => /^u\d+$/.test(line)).map((line) => Number(line.slice(1)));
  const observed = new Set([...known.map((match) => Number(match[1])), ...unreadable]);
  if (observed.size !== memberPids.length || lines.length !== memberPids.length ||
      memberPids.some((pid) => !observed.has(pid))) throw new Error('Incomplete process identity observation.');
  return {
    owned: known.filter((match) => match[3] === '1').map((match) => Number(match[1])),
    unreadable: [...unreadable, ...known.filter((match) => match[3] === '2').map((match) => Number(match[1]))],
    generations: new Map(known.map((match) => [Number(match[1]), match[2]])),
  };
}

export async function verifyOwnedProcessGroup(pgid, bridgeRunId = null, deadline = Date.now() + 2000) {
  if (!Number.isInteger(pgid) || pgid <= 0 || !bridgeRunId || process.platform === 'win32') return false;
  try {
    const members = await processGroupMemberPids(pgid, deadline);
    const marker = `NAMI_ORCA_BRIDGE_RUN_ID=${bridgeRunId}`;
    const first = await markedProcessIds(members, marker, deadline);
    if (!first.owned.length) return false;
    const current = await processGroupMemberPids(pgid, deadline);
    const rechecked = await markedProcessIds(current, marker, deadline);
    return rechecked.owned.some((pid) => first.owned.includes(pid) &&
      first.generations.get(pid) === rechecked.generations.get(pid));
  } catch {
    return false;
  }
}

export async function discoverOwnedProcessGroups(instanceId, deadline, options = {}) {
  const marker = `NAMI_ORCA_BRIDGE_RUN_ID=${instanceId}`;
  let snapshot = await processGroups(deadline);
  let prior = await markedProcessIds([...snapshot.keys()], marker, deadline);
  while (Date.now() < deadline) {
    const next = await processGroups(deadline);
    const observed = await markedProcessIds([...next.keys()], marker, deadline);
    const parents = new Map();
    const confirmed = await processGroups(deadline, parents);
    const verified = await markedProcessIds([...confirmed.keys()], marker, deadline);
    const ownedNow = new Set(verified.owned);
    const ownedGroups = new Set([options.pgid, ...verified.owned.map((pid) => confirmed.get(pid))].filter(Number.isInteger));
    const related = (pid) => {
      const seen = new Set();
      while (pid && !seen.has(pid)) {
        if (ownedNow.has(pid) || ownedGroups.has(confirmed.get(pid))) return true;
        seen.add(pid);
        pid = parents.get(pid);
      }
      return false;
    };
    const confirmedStable = verified.owned.every((pid) =>
      next.get(pid) === confirmed.get(pid) && snapshot.get(pid) === confirmed.get(pid) &&
      verified.generations.get(pid) === observed.generations.get(pid) &&
      observed.generations.get(pid) === prior.generations.get(pid));
    if (confirmedStable) {
      const relevantUnreadable = verified.unreadable.some(related);
      if (relevantUnreadable) throw new Error('A process that could belong to this launch could not be classified.');
      return new Map(verified.owned.map((pid) => [confirmed.get(pid), pid]));
    }
    snapshot = next;
    prior = observed;
  }
  throw new Error('Process membership did not stabilize before the deadline.');
}

export async function observeLaunchTree(record, deadline = Date.now() + 1200) {
  if (process.platform === 'win32') {
    if (!record.launchId || !record.jobStateFile) return { leader: null, tree: null };
    try {
      const job = windowsJobCommand('observe', record.launchId, [
        '-StateFile', record.jobStateFile, '-SupervisorPid', String(record.pid || 0),
        ...(Number.isInteger(record.port) ? ['-Port', String(record.port)] : []),
      ]);
      const { stdout } = await execFileAsync(job.shell, job.args, {
        timeout: Math.max(1, deadline - Date.now()), killSignal: 'SIGKILL', windowsHide: true,
      });
      const observed = JSON.parse(stdout);
      return {
        leader: typeof observed.leader === 'boolean' ? observed.leader : null,
        tree: typeof observed.tree === 'boolean' ? observed.tree : null,
        listener: typeof observed.listener === 'boolean' ? observed.listener : null,
      };
    } catch {
      return { leader: null, tree: null };
    }
  }
  if (!record.launchId) return { leader: null, tree: null };
  const marker = `NAMI_ORCA_BRIDGE_RUN_ID=${record.launchId}`;
  const [tree, leader] = await Promise.allSettled([
    discoverOwnedProcessGroups(record.launchId, deadline, { pgid: record.pgid || record.pid }),
    record.pid ? observeProcessEnvironment(record.pid, marker, deadline) : Promise.resolve(null),
  ]);
  return {
    leader: leader.status === 'fulfilled' ? leader.value : null,
    tree: tree.status === 'fulfilled' ? tree.value.size > 0 : null,
  };
}

export async function observeProcessEnvironmentIdentity(pid, required, deadline) {
  try {
    const result = await markedProcessIds([pid], required, deadline);
    return result.owned.includes(pid) ? result.generations.get(pid) : null;
  } catch {
    return null;
  }
}

export async function observeProcessEnvironment(pid, marker, deadline) {
  try {
    const { owned, unreadable } = await markedProcessIds([pid], marker, deadline);
    return unreadable.includes(pid) ? null : owned.includes(pid);
  } catch {
    return null;
  }
}

export function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function isProcessGroupAlive(pgid) {
  if (process.platform === 'win32') return false;
  if (!Number.isInteger(pgid) || pgid <= 0) return false;
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export async function getProcessStartTime(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (process.platform === 'win32') return null;
  if (!isProcessAlive(pid)) return null;
  try {
    const { stdout } = await execFileAsync('ps', ['-o', 'lstart=', '-p', String(pid)], {
      timeout: 2000,
    });
    const trimmed = String(stdout || '').trim();
    return trimmed || null;
  } catch {
    return null;
  }
}

export function resolveCrossPlatformSpawn(cmd, args = [], options = {}) {
  const platform = options.platform || process.platform;
  const cmdStr = String(cmd || '');
  if (platform === 'win32' && /\.(cmd|bat)$/i.test(cmdStr)) {
    // NEVER forward caller-controlled arguments through cmd.exe (shell injection vector).
    // Resolve either a sibling native .exe or a direct Node.js .js/.mjs entrypoint inside the shim.
    const siblingExe = cmdStr.replace(/\.(cmd|bat)$/i, '.exe');
    if (fs.existsSync(siblingExe)) {
      return { command: siblingExe, args };
    }
    const cliName = path.basename(cmdStr).replace(/\.(cmd|bat)$/i, '').toLowerCase();
    const packageName = Object.hasOwn(WINDOWS_NODE_AGENT_PACKAGES, cliName) ? WINDOWS_NODE_AGENT_PACKAGES[cliName] : null;
    if (packageName) {
      try {
        const root = fs.realpathSync(path.join(path.dirname(cmdStr), 'node_modules', packageName));
        const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
        const entry = typeof manifest.bin === 'string' ? manifest.bin : manifest.bin?.[cliName];
        if (manifest.name === packageName && typeof entry === 'string' && /\.[mc]?js$/i.test(entry)) {
          const resolved = fs.realpathSync(path.resolve(root, entry));
          const relative = path.relative(root, resolved);
          if (relative && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative) && fs.statSync(resolved).isFile()) {
            return { command: process.execPath, args: [resolved, ...args] };
          }
        }
      } catch {
        // Invalid package metadata leaves the agent unavailable.
      }
    } else if (fs.existsSync(cmdStr)) {
      try {
        const shimText = fs.readFileSync(cmdStr, 'utf8');
        const nodeMatch = shimText.match(/\bnode(?:\.exe)?\s+"([^"]+\.(?:m?js|cjs))"/i);
        if (nodeMatch) {
          const rawTarget = nodeMatch[1]
            .replace(/%~dp0/gi, `${path.dirname(cmdStr)}${path.sep}`)
            .replace(/%dp0%/gi, `${path.dirname(cmdStr)}${path.sep}`);
          const resolvedEntry = path.resolve(path.dirname(cmdStr), rawTarget);
          if (fs.existsSync(resolvedEntry)) {
            return { command: process.execPath, args: [resolvedEntry, ...args] };
          }
        }
      } catch {
        // fall through to fail-closed error
      }
    }
    throw new SecurityError(
      `Refusing to execute Windows batch wrapper "${path.basename(cmdStr)}" via cmd.exe with untrusted arguments; install or point to a native .exe or Node.js entrypoint.`,
      'WINDOWS_BATCH_SHELL_UNSAFE'
    );
  }
  return { command: cmdStr, args };
}

export function isRunnableWindowsAgent(file) {
  if (/\.exe$/i.test(file)) return true;
  if (!/\.(cmd|bat)$/i.test(file)) return false;
  try { resolveCrossPlatformSpawn(file, [], { platform: 'win32' }); return true; }
  catch { return false; }
}

export function resolveOrcaCommand(file, args) {
  return /\.mjs$/i.test(file)
    ? { command: process.execPath, args: [file, ...args] }
    : resolveCrossPlatformSpawn(file, args);
}

export function waitForChildSpawn(child) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const onSpawn = () => {
      if (settled) return;
      settled = true;
      child.off('error', onError);
      resolve({ pid: child.pid });
    };
    const onError = (err) => {
      if (settled) return;
      settled = true;
      child.off('spawn', onSpawn);
      reject(err);
    };
    child.once('spawn', onSpawn);
    child.once('error', onError);
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function terminateProcessTree(pid, pgid = null, maxWaitMs = 4500, options = {}) {
  const started = Date.now();
  const budget = Math.max(1, Math.min(4800, Number(maxWaitMs) || 4500));
  const deadline = Math.min(options.deadline ?? Infinity, started + budget);
  const child = options.activeChild;
  const group = pgid ?? pid;
  const result = (stopped, signal, extra = {}) => ({
    stopped, alreadyExited: false, elapsedMs: Date.now() - started, signal, ...extra,
  });
  const liveChild = () => child instanceof ChildProcess && child.pid === pid &&
    child.exitCode === null && child.signalCode === null && isProcessAlive(pid);

  if (process.platform === 'win32') {
    if (typeof options.bridgeRunId !== 'string' || !/^[a-zA-Z0-9_-]{1,128}$/.test(options.bridgeRunId) || !options.jobStateFile || Date.now() >= deadline) {
      return result(false, 'JOB_IDENTITY_UNVERIFIED', { unverifiedPid: true });
    }
    const job = windowsJobCommand('stop', options.bridgeRunId, [
      '-StateFile', options.jobStateFile, '-SupervisorPid', String(pid || 0), '-Deadline', String(deadline),
    ]);
    try {
      const { stdout } = await execFileAsync(job.shell, job.args, {
        timeout: Math.max(1, deadline - Date.now()),
        killSignal: 'SIGKILL',
        windowsHide: true,
      });
      const evidence = JSON.parse(stdout);
      const admitted = fs.readFileSync(options.jobStateFile + '.admission', 'utf8');
      const verifiedReceipt = (
        admitted === `${options.bridgeRunId}:cancelled` ||
        admitted.startsWith(`${options.bridgeRunId}:admitted:`)
      ) && (
        fs.readFileSync(options.jobStateFile + '.stopped', 'utf8') === options.bridgeRunId
      );
      if (Date.now() >= deadline) return result(false, 'STOP_TIMEOUT', { unverifiedPid: true });
      if (evidence.stopped !== true || !verifiedReceipt) return result(false, 'WINDOWS_JOB_STOP_UNVERIFIED', { unverifiedPid: true });
      return result(true, 'WINDOWS_JOB_STOP', { alreadyExited: evidence.alreadyStopped === true });
    } catch {
      return result(false, 'WINDOWS_JOB_STOP_UNVERIFIED', { unverifiedPid: true });
    }
  }

  const treeAlive = () => isProcessAlive(pid) || isProcessGroupAlive(group);
  if (!treeAlive()) return result(true, 'NONE', { alreadyExited: true });
  if (!Number.isInteger(group) || group <= 0) {
    return result(false, 'GROUP_IDENTITY_UNVERIFIED', { unverifiedPid: true });
  }

  const authorizeGroup = async () => {
    const proofDeadline = Math.min(deadline, Date.now() + 1200);
    if (liveChild()) {
      try {
        const members = await processGroupMemberPids(group, proofDeadline);
        if (members.includes(pid) && liveChild()) return true;
      } catch {
        // Fall back to the exact run marker for a detached group.
      }
    }
    return verifyOwnedProcessGroup(group, options.bridgeRunId, proofDeadline);
  };
  const signalGroup = async (signal) => {
    const verified = await authorizeGroup();
    if (!verified || Date.now() >= deadline) return false;
    try {
      process.kill(-group, signal);
      return true;
    } catch {
      return !treeAlive();
    }
  };

  if (!await signalGroup('SIGTERM')) {
    return treeAlive()
      ? result(false, 'GROUP_IDENTITY_UNVERIFIED', { unverifiedPid: true })
      : result(true, 'NONE', { alreadyExited: true });
  }
  const graceful = Math.min(deadline, Date.now() + Math.min(1000, Math.floor(budget / 3)));
  while (Date.now() < graceful && treeAlive()) {
    await sleep(Math.min(30, Math.max(0, graceful - Date.now())));
  }
  if (!treeAlive()) return result(true, 'SIGTERM');

  if (!await signalGroup('SIGKILL')) {
    return treeAlive()
      ? result(false, 'GROUP_IDENTITY_UNVERIFIED', { unverifiedPid: true })
      : result(true, 'SIGTERM');
  }
  while (Date.now() < deadline && treeAlive()) {
    await sleep(Math.min(30, Math.max(0, deadline - Date.now())));
  }
  return result(!treeAlive(), treeAlive() ? 'SIGKILL_TIMEOUT' : 'SIGKILL');
}

export async function terminateLaunchTree(pid, pgid, maxWaitMs, options) {
  if (process.platform === 'win32' || !options.bridgeRunId) {
    return terminateProcessTree(pid, pgid, maxWaitMs, options);
  }
  const started = Date.now();
  const deadline = Math.min(options.deadline ?? Infinity, started + maxWaitMs);
  const identity = options.bridgeRunId;
  let signal = 'NONE';
  try {
    const group = pgid || pid;
    const groups = await discoverOwnedProcessGroups(identity, deadline, { pgid: group });
    if ((isProcessGroupAlive(group) || isProcessAlive(pid)) && !groups.has(group)) groups.set(group, pid);
    for (const [launchGroup, member] of groups) {
      const stop = await terminateProcessTree(member, launchGroup, maxWaitMs, { ...options, deadline });
      if (!stop.stopped) return stop;
      signal = stop.signal;
    }
    const survivors = await discoverOwnedProcessGroups(identity, deadline, { pgid: group });
    if (!survivors.size && !isProcessAlive(pid) && !isProcessGroupAlive(group)) {
      return { stopped: true, signal, elapsedMs: Date.now() - started, alreadyExited: groups.size === 0 };
    }
  } catch {
    // Lack of a completed identity scan is not evidence of exit.
  }
  return {
    stopped: false,
    signal: Date.now() >= deadline ? 'STOP_TIMEOUT' : 'LAUNCH_EXIT_UNVERIFIED',
    elapsedMs: Date.now() - started,
    unverifiedPid: true,
  };
}

async function whichBinary(cmd) {
  const localBinDir = path.join(os.homedir(), '.local', 'bin');
  const candidates =
    process.platform === 'win32'
      ? [
          path.join(localBinDir, `${cmd}.exe`),
          path.join(localBinDir, `${cmd}.cmd`),
        ]
      : [
          path.join(localBinDir, cmd),
          `/opt/homebrew/bin/${cmd}`,
          `/usr/local/bin/${cmd}`,
          `/Applications/Orca.app/Contents/Resources/bin/${cmd}`,
        ];
  for (const c of candidates) {
    if (fs.existsSync(c) && (process.platform !== 'win32' || isRunnableWindowsAgent(c))) return c;
  }
  try {
    const locator = process.platform === 'win32' ? 'where' : 'which';
    const { stdout } = await execFileAsync(locator, [cmd], { timeout: 3000 });
    const lines = stdout
      .trim()
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    if (process.platform === 'win32') {
      return lines.find((line) => /\.exe$/i.test(line) && fs.existsSync(line)) ||
        lines.find((line) => fs.existsSync(line) && isRunnableWindowsAgent(line)) || null;
    }
    return lines[0] || null;
  } catch {
    return null;
  }
}

async function readVersion(binPath, args = ['--version']) {
  if (!binPath) return null;
  try {
    const resolved = resolveCrossPlatformSpawn(binPath, args);
    const { stdout, stderr } = await execFileAsync(resolved.command, resolved.args, { timeout: 5000 });
    return (stdout || stderr).trim().split('\n')[0] || null;
  } catch {
    return null;
  }
}

export async function probeOrcaFleet() {
  const orcaBin = resolveOrcaBin();
  let orcaAgents = [];
  let orcaAvailable = false;
  let orcaRuntimeId = null;

  if (orcaBin) {
    try {
      const command = resolveOrcaCommand(orcaBin, ['agent', 'installed', '--json']);
      const { stdout } = await execFileAsync(command.command, command.args, { timeout: 8000 });
      const parsed = JSON.parse(stdout);
      if (parsed?.ok && Array.isArray(parsed?.result?.agents)) {
        orcaAvailable = true;
        orcaAgents = parsed.result.agents;
        orcaRuntimeId = parsed?._meta?.runtimeId || null;
      }
    } catch {
      // Fallback to direct binary probe below
    }
  }

  const knownCliMap = {
    codex: { bin: 'codex', role: 'maker-coder', nonInteractiveMode: 'codex exec --json -s workspace-write' },
    antigravity: { bin: 'agy', role: 'checker-reviewer', nonInteractiveMode: 'agy -p --mode plan --sandbox --output-format json' },
    cursor: { bin: 'cursor', role: 'ide-agent', nonInteractiveMode: 'orca agent launch --agent cursor' },
    namiwork: { bin: 'namiwork', role: 'orchestrator', nonInteractiveMode: 'namiwork run --output-format json' },
  };

  const agents = [];
  const seen = new Set();

  for (const oa of orcaAgents) {
    seen.add(oa.id);
    const meta = knownCliMap[oa.id] || { bin: oa.id, role: 'general', nonInteractiveMode: 'orca-managed' };
    const binPath = await whichBinary(meta.bin);
    const version = binPath && (oa.id === 'codex' || oa.id === 'antigravity') ? await readVersion(binPath) : null;
    agents.push({
      id: oa.id,
      name: oa.name,
      default: Boolean(oa.default),
      orcaManaged: true,
      available: Boolean(binPath) || true,
      binaryPath: binPath,
      version,
      recommendedRole: meta.role,
      nonInteractiveMode: meta.nonInteractiveMode,
    });
  }

  for (const [id, meta] of Object.entries(knownCliMap)) {
    if (seen.has(id)) continue;
    const binPath = await whichBinary(meta.bin);
    if (binPath) {
      const version = id === 'codex' || id === 'antigravity' ? await readVersion(binPath) : null;
      agents.push({
        id,
        name: id,
        default: false,
        orcaManaged: false,
        available: true,
        binaryPath: binPath,
        version,
        recommendedRole: meta.role,
        nonInteractiveMode: meta.nonInteractiveMode,
      });
    }
  }

  return {
    orcaBin,
    orcaAvailable,
    orcaRuntimeId,
    agents,
    checkedAt: new Date().toISOString(),
  };
}

function parseCodexJsonl(stdout) {
  let threadId = null;
  let lastMessage = '';
  let usage = null;
  const events = [];

  for (const line of stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      const ev = JSON.parse(trimmed);
      events.push(ev.type || 'unknown');
      if (ev.type === 'thread.started' && ev.thread_id) {
        threadId = ev.thread_id;
      }
      if (ev.type === 'item.completed' && ev.item?.type === 'agent_message' && typeof ev.item.text === 'string') {
        lastMessage = ev.item.text;
      }
      if (ev.type === 'turn.completed' && ev.usage) {
        usage = ev.usage;
      }
    } catch {
      // ignore non-json noise
    }
  }
  return { threadId, lastMessage, usage, eventCount: events.length };
}

function parseAgyJson(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) return { conversationId: null, response: '', status: 'EMPTY', usage: null };
  // Try full parse first, then last JSON line
  const candidates = [trimmed, ...trimmed.split('\n').reverse().filter((l) => l.trim().startsWith('{'))];
  for (const c of candidates) {
    try {
      const obj = JSON.parse(c);
      if (obj && (obj.conversation_id || obj.response !== undefined || obj.status)) {
        return {
          conversationId: obj.conversation_id || null,
          response: typeof obj.response === 'string' ? obj.response : '',
          status: obj.status || 'UNKNOWN',
          durationSeconds: obj.duration_seconds ?? null,
          usage: obj.usage || null,
        };
      }
    } catch {
      // try next candidate
    }
  }
  return { conversationId: null, response: trimmed, status: 'RAW_TEXT', usage: null };
}

export function waitForBgWrapperAck(wrapperChild, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let buf = '';
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };
    const timer = setTimeout(() => {
      finish(reject, new Error('Timed out waiting for background wrapper startup acknowledgement.'));
    }, timeoutMs);

    wrapperChild.once('error', (err) => finish(reject, err));
    wrapperChild.once('close', (code) => {
      if (!settled) {
        finish(reject, new Error(`Background wrapper exited prematurely with code ${code}.`));
      }
    });
    wrapperChild.stdout?.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const nl = buf.indexOf('\n');
      if (nl !== -1) {
        const line = buf.slice(0, nl).trim();
        try {
          const parsed = JSON.parse(line);
          if (parsed?.ok) {
            finish(resolve, parsed);
          } else {
            finish(reject, new Error(parsed?.error || 'Background wrapper reported launch failure.'));
          }
        } catch {
          finish(reject, new Error('Invalid startup acknowledgement from background wrapper.'));
        }
      }
    });
  });
}

export async function spawnAgentRun({
  bridgeRunId,
  agent,
  prompt,
  workspace,
  readOnly = false,
  resumeId = null,
  model = null,
  timeoutSec = 300,
  detachedWait = true,
  ledger = null,
  runningStatus = 'running',
}) {
  const startedAt = Date.now();
  let cmd;
  let args;
  const extraPaths =
    process.platform === 'win32'
      ? [path.join(os.homedir(), '.local', 'bin')]
      : [path.join(os.homedir(), '.local', 'bin'), '/opt/homebrew/bin', '/usr/local/bin'];
  const mergedPath = [...extraPaths, process.env.PATH || ''].filter(Boolean).join(path.delimiter);
  let env = { ...process.env, PATH: mergedPath };

  if (agent === 'codex') {
    cmd = (await whichBinary('codex')) || 'codex';
    const sandbox = readOnly ? 'read-only' : 'workspace-write';
    if (resumeId) {
      if (readOnly) {
        throw new SecurityError(
          'Codex resume does not support enforcing read-only sandbox; start a fresh read-only run instead.',
          'READ_ONLY_RESUME_UNSUPPORTED'
        );
      }
      args = ['exec', 'resume', resumeId, '--json', '--', prompt];
    } else {
      args = ['exec', '-C', workspace, '--skip-git-repo-check', '-s', sandbox, '--json'];
      if (model) args.push('-m', model);
      args.push('--', prompt);
    }
  } else if (agent === 'antigravity' || agent === 'agy') {
    cmd = (await whichBinary('agy')) || 'agy';
    const mode = readOnly ? 'plan' : 'accept-edits';
    args = ['-p', prompt, '--mode', mode, '--sandbox', '--output-format', 'json', '--print-timeout', `${timeoutSec}s`];
    if (resumeId) {
      args.push('--conversation', resumeId);
    }
    if (model) {
      args.push('--model', model);
    }
  } else if (agent === 'sleep-test') {
    // Real OS child process strictly for automated <=5s stop verification in tests
    cmd = process.execPath;
    args = ['-e', 'setInterval(() => {}, 1000);'];
  } else {
    throw new Error(`Unsupported agent "${agent}". Supported: codex, antigravity.`);
  }

  const resolvedSpawn = resolveCrossPlatformSpawn(cmd, args);
  const spawnChild = (launchId, jobStateFile) => spawnManagedProcess(resolvedSpawn.command, resolvedSpawn.args, {
    cwd: workspace,
    env: { ...env, NAMI_ORCA_BRIDGE_RUN_ID: launchId || String(bridgeRunId || '') },
    detached: process.platform !== 'win32',
    stdio: ['ignore', 'pipe', 'pipe'],
  }, launchId, jobStateFile);
  let leaderResult = null;
  let resolveLeader;
  const leaderExit = new Promise((resolve) => { resolveLeader = resolve; });
  let stdout = '';
  let stderr = '';
  let exitResult = null;
  let resolveExit;
  const exitPromise = new Promise((resolve) => { resolveExit = resolve; });
  const watch = (child) => {
    if (!detachedWait) return;
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (chunk) => { stdout += chunk; });
    child.stderr?.on('data', (chunk) => { stderr += chunk; });
    child.once('exit', (code, signal) => {
      leaderResult = { code, signal };
      resolveLeader(leaderResult);
    });
    child.once('close', (code, signal) => {
      exitResult = { code, signal };
      resolveExit(exitResult);
    });
  };
  let child;
  let launchId = bridgeRunId;
  let jobStateFile = null;
  let launchError;
  try {
    if (ledger) {
      ({ child, launchId, jobStateFile } = launchRecordedChild(ledger, bridgeRunId, spawnChild));
    } else {
      child = spawnChild(launchId);
      child.on('error', () => {});
      registerActiveChild(bridgeRunId, child);
    }
    if (child) {
      watch(child);
      await waitForChildSpawn(child);
      await waitForManagedAdmission(child, launchId, jobStateFile);
    }
  } catch (error) {
    launchError = error;
    if (error.childToStop || child?.pid) {
      const spawned = error.childToStop || child;
      await terminateProcessTree(spawned.pid, spawned.pid, 3000, {
        activeChild: spawned, bridgeRunId: error.launchId || launchId, jobStateFile: error.jobStateFile || jobStateFile,
      });
    }
  }
  if (launchError || !child) {
    return {
      status: launchError ? 'failed' : 'cancelled',
      exitCode: null,
      pid: null,
      pgid: null,
      dispatchId: null,
      launchId,
      stdout: '',
      stderr: launchError?.message || '',
      elapsedMs: Date.now() - startedAt,
    };
  }
  const pid = child.pid;
  const pgid = pid;

  const processStartTime = await getProcessStartTime(pid);

  if (ledger) {
    try {
      ledger.update(bridgeRunId, (current) => (
        current?.launchId === launchId && !hasStopIntent(current)
          ? { ...current, status: runningStatus, processStartTime, launchState: 'admitted' }
          : null
      ));
    } catch (error) {
      const cleanup = await terminateLaunchTree(pid, pgid, 4000, { activeChild: child, bridgeRunId: launchId, jobStateFile });
      return { status: 'failed', launchId, pid, pgid, cleanup, elapsedMs: Date.now() - startedAt };
    }
  }

  if (!detachedWait) {
    // Caller only wants background launch handle (e.g., async dispatch or stop test)
    child.unref();
    return {
      status: 'running',
      pid,
      pgid,
      processStartTime,
      dispatchId: null,
      stdout: '',
      stderr: '',
      elapsedMs: Date.now() - startedAt,
    };
  }
  let result = await new Promise((resolve) => {
    let settled = false;
    let timingOut = false;
    const finish = (val) => {
      if (settled || (timingOut && !val.timedOut)) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };
    const timer = setTimeout(async () => {
      timingOut = true;
      const cleanup = await terminateLaunchTree(pid, pgid, 4000, { activeChild: child, bridgeRunId: launchId, jobStateFile });
      finish({ code: null, signal: 'TIMEOUT', timedOut: true, cleanup });
    }, timeoutSec * 1000);

    if (process.platform !== 'win32' && leaderResult) {
      finish({ ...leaderResult, timedOut: false });
      return;
    }
    if (exitResult) {
      finish({ code: exitResult.code, signal: exitResult.signal, timedOut: false });
      return;
    }

    child.once('error', (err) => {
      finish({ code: 1, signal: null, error: err.message, timedOut: false });
    });

    if (process.platform !== 'win32') {
      leaderExit.then((value) => finish({ ...value, timedOut: false }));
    } else if (jobStateFile) {
      const readLeader = async () => {
        while (!settled) {
          try {
            const receipt = JSON.parse(fs.readFileSync(jobStateFile + '.leader', 'utf8'));
            if (receipt.launchId === launchId && Number.isInteger(receipt.code)) {
              finish({ code: receipt.code, signal: null, timedOut: false });
              return;
            }
          } catch {
            // The process may still be running or publishing its receipt.
          }
          await sleep(25);
        }
      };
      void readLeader();
    }
    exitPromise.then((res) => {
      finish({ code: res.code, signal: res.signal, timedOut: false });
    });
  });

  if (!result.timedOut) {
    const cleanup = await terminateLaunchTree(pid, pgid, 4000, { activeChild: child, bridgeRunId: launchId, jobStateFile });
    const drained = cleanup.stopped && await Promise.race([
      exitPromise.then(() => true), sleep(150).then(() => false),
    ]);
    if (!drained) {
      return { status: 'failed', launchId, pid, pgid, cleanup, elapsedMs: Date.now() - startedAt };
    }
    result = { ...result, cleanup };
  }

  const elapsedMs = Date.now() - startedAt;

  if (agent === 'codex') {
    const parsed = parseCodexJsonl(stdout);
    const ok = result.code === 0 && !result.timedOut;
    return {
      status: result.timedOut ? 'timeout' : ok ? 'completed' : 'failed',
      exitCode: result.code,
      signal: result.signal,
      pid,
      pgid,
      processStartTime,
      launchId,
      cleanup: result.cleanup || null,
      dispatchId: parsed.threadId,
      message: parsed.lastMessage,
      usage: parsed.usage,
      elapsedMs,
      hasStderr: Boolean(stderr.trim()),
    };
  }

  if (agent === 'antigravity' || agent === 'agy') {
    const parsed = parseAgyJson(stdout);
    const ok = result.code === 0 && !result.timedOut && parsed.status !== 'ERROR';
    return {
      status: result.timedOut ? 'timeout' : ok ? 'completed' : 'failed',
      exitCode: result.code,
      signal: result.signal,
      pid,
      pgid,
      launchId,
      cleanup: result.cleanup || null,
      dispatchId: parsed.conversationId,
      message: parsed.response,
      usage: parsed.usage,
      elapsedMs,
      hasStderr: Boolean(stderr.trim()),
    };
  }

  return {
    status: result.timedOut ? 'timeout' : result.code === 0 ? 'completed' : 'stopped',
    launchId,
    cleanup: result.cleanup || null,
    exitCode: result.code,
    signal: result.signal,
    pid,
    pgid,
    dispatchId: null,
    message: stdout.trim(),
    elapsedMs,
  };
}
