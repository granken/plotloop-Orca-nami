import { readBoundTerminal, readCreatedTerminalHandle, readTerminalRows, rejectedOrcaResponse, remoteTerminalClosed } from './orca-terminal-evidence.mjs';
import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  cancelUnifiedRun,
  createEventRecorder,
  dispatchUnifiedStream,
} from './agent-matrix.mjs';
import {
  getProcessStartTime,
  isProcessAlive,
  bufferChildStartup,
  handOffDetachedRun,
  launchRecordedChild,
  spawnManagedProcess,
  resolveCrossPlatformSpawn,
  resolveOrcaCommand,
  terminateLaunchTree,
  terminateProcessTree,
  waitForBgWrapperAck,
  waitForChildSpawn,
  waitForManagedAdmission,
} from './executors.mjs';

const BG_WRAPPER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), 'bg-wrapper.mjs');
import {
  DEFAULT_LEDGER_DIR,
  RunLedger,
  TERMINAL_RUN_STATUSES,
  hasStopIntent,
  newBridgeRunId,
  sha256ArtifactNoFollow,
} from './ledger.mjs';
import {
  resolveNamiWorkBin,
  resolveOrcaBin,
  resolvePeerConnection,
  verifyLocalPeerBinding,
} from './mesh-manager.mjs';
import {
  DEFAULT_SANDBOX_ROOT,
  REMOTE_PROTECTED_DIRECTORY_PATTERN,
  SecurityError,
  assertSafeArtifact,
  assertSafeDispatchTarget,
  assertSafeNodeName,
  assertSafePath,
  assertSafeRemoteCwd,
  encodePosixArg,
  encodePosixCommand,
  encodePowerShellDispatchCommand,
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

function verifyWorkspaceBinding(dirPath, binding) {
  if (fs.realpathSync(dirPath) !== binding.root) throw new Error("Workspace moved.");
  for (const [file, expected] of binding.ancestors) {
    const stat = fs.lstatSync(file);
    if (!stat.isDirectory() || stat.isSymbolicLink() || `${stat.dev}:${stat.ino}` !== expected) {
      throw new Error("Workspace ancestry changed.");
    }
  }
}

function bindWorkspace(dirPath) {
  const root = fs.realpathSync(dirPath);
  const binding = { root, ancestors: [] };
  for (let directory = root; ; directory = path.dirname(directory)) {
    const stat = fs.lstatSync(directory);
    binding.ancestors.push([directory, `${stat.dev}:${stat.ino}`]);
    if (path.dirname(directory) === directory) break;
  }
  verifyWorkspaceBinding(dirPath, binding);
  return binding;
}

/**
 * Hash regular files inside a physical directory without blocking the server.
 * Git metadata, dependency folders, and protected paths are outside the scope.
 */
export async function snapshotDirectoryHashes(dirPath, maxFiles = 5000, prior = null, deadline = Date.now() + 6500) {
  const unavailable = (reason) => {
    return {
      exists: false,
      incomplete: true,
      skippedReasons: [reason],
      fileCount: 0,
      dirCount: 0,
      files: {},
      dirs: {},
      aggregateSha256: null,
    };
  };
  if (!dirPath || !fs.existsSync(dirPath)) return unavailable('directory_missing');
  if (prior && !prior.rootBinding) return unavailable('workspace_identity_missing');
  let rootBinding;
  try {
    rootBinding = prior?.rootBinding || bindWorkspace(dirPath);
    verifyWorkspaceBinding(dirPath, rootBinding);
  } catch { return unavailable("workspace_identity_changed"); }
  const budgetMs = Math.min(6500, deadline - Date.now());
  if (budgetMs <= 0) return unavailable('snapshot_deadline_exceeded');
  const worker = fileURLToPath(new URL('./snapshot-worker.mjs', import.meta.url));
  const result = await new Promise((resolve) => {
    const child = spawn(process.execPath, [worker], {
      cwd: rootBinding.root, windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'],
      env: { ...process.env, NODE_OPTIONS: '' },
    });
    const chunks = [];
    let bytes = 0;
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const abort = () => { child.kill('SIGKILL'); finish(null); };
    const timer = setTimeout(abort, budgetMs);
    child.stdout.on('data', (chunk) => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > 8 * 1024 * 1024) abort();
      else chunks.push(chunk);
    });
    child.once('error', () => finish(null));
    child.once('close', (code) => {
      if (!settled) finish(code === 0 ? Buffer.concat(chunks, bytes).toString('utf8') : null);
    });
    child.stdin.on('error', () => finish(null));
    child.stdin.end(JSON.stringify({ rootBinding, maxFiles, maxBytes: 512 * 1024 * 1024, deadline: Date.now() + budgetMs }));
  });
  if (result === null) return unavailable('snapshot_process_unverified');
  let snapshot;
  try { snapshot = JSON.parse(result); verifyWorkspaceBinding(dirPath, rootBinding); }
  catch { return unavailable('workspace_identity_changed'); }
  if (snapshot.error) return unavailable(snapshot.error);
  const { files, dirs, skippedReasons: reasonsArr, excludedPaths } = snapshot;
  const hash = crypto.createHash('sha256');
  const sortedDirs = Object.keys(dirs).sort();
  for (const d of sortedDirs) {
    hash.update(`D:${d}:${dirs[d].mode}\n`);
  }
  const sortedKeys = Object.keys(files).sort();
  for (const k of sortedKeys) {
    hash.update(`F:${k}:${files[k].bytes}:${files[k].mode}:${files[k].sha256}\n`);
  }

  return {
    exists: true,
    rootBinding,
    incomplete: reasonsArr.length > 0,
    skippedReasons: reasonsArr,
    excludedPaths: excludedPaths.sort(),
    fileCount: sortedKeys.length,
    dirCount: sortedDirs.length,
    files,
    dirs,
    aggregateSha256: hash.digest('hex'),
  };
}

export function compareDirectorySnapshots(before, after) {
  if (!before?.exists || !after?.exists) {
    return {
      verified: false,
      incomplete: true,
      unchanged: false,
      tamperDetected: false,
      verificationStatus: 'snapshot_missing',
      beforeAggregateSha256: before?.aggregateSha256 || null,
      afterAggregateSha256: after?.aggregateSha256 || null,
      fileCountBefore: before?.fileCount || 0,
      fileCountAfter: after?.fileCount || 0,
      addedFiles: [],
      removedFiles: [],
      modifiedFiles: [],
      addedDirs: [],
      removedDirs: [],
    };
  }

  const addedFiles = [];
  const removedFiles = [];
  const modifiedFiles = [];
  const addedDirs = [];
  const removedDirs = [];
  const hasOwn = (obj, k) => Boolean(obj && Object.prototype.hasOwnProperty.call(obj, k));
  const beforeFiles = before.files || Object.create(null);
  const afterFiles = after.files || Object.create(null);
  const beforeDirs = before.dirs || Object.create(null);
  const afterDirs = after.dirs || Object.create(null);

  for (const rel of Object.keys(beforeFiles)) {
    const info = beforeFiles[rel];
    if (!hasOwn(afterFiles, rel)) {
      removedFiles.push(rel);
    } else if (
      afterFiles[rel].sha256 !== info.sha256 ||
      afterFiles[rel].bytes !== info.bytes ||
      afterFiles[rel].mode !== info.mode
    ) {
      modifiedFiles.push(rel);
    }
  }
  for (const rel of Object.keys(afterFiles)) {
    if (!hasOwn(beforeFiles, rel)) {
      addedFiles.push(rel);
    }
  }
  for (const rel of Object.keys(beforeDirs)) {
    const info = beforeDirs[rel];
    if (!hasOwn(afterDirs, rel)) {
      removedDirs.push(rel);
    } else if (afterDirs[rel].mode !== info.mode) {
      modifiedFiles.push(`${rel}/`);
    }
  }
  for (const rel of Object.keys(afterDirs)) {
    if (!hasOwn(beforeDirs, rel)) {
      addedDirs.push(rel);
    }
  }

  const incomplete = Boolean(before.incomplete || after.incomplete);
  const diffFound =
    before.aggregateSha256 !== after.aggregateSha256 ||
    addedFiles.length > 0 ||
    removedFiles.length > 0 ||
    modifiedFiles.length > 0 ||
    addedDirs.length > 0 ||
    removedDirs.length > 0;

  return {
    verified: !incomplete,
    incomplete,
    scope: 'workspace-excluding-git-metadata-dependencies-and-protected-paths',
    excludedPaths: [...new Set([...(before.excludedPaths || []), ...(after.excludedPaths || [])])].sort(),
    skippedReasons: [...new Set([...(before.skippedReasons || []), ...(after.skippedReasons || [])])],
    unchanged: !incomplete && !diffFound,
    tamperDetected: diffFound,
    verificationStatus: diffFound ? 'tamper_detected' : incomplete ? 'incomplete_snapshot' : 'verified_unchanged',
    beforeAggregateSha256: before.aggregateSha256,
    afterAggregateSha256: after.aggregateSha256,
    fileCountBefore: before.fileCount,
    fileCountAfter: after.fileCount,
    addedFiles,
    removedFiles,
    modifiedFiles,
    addedDirs,
    removedDirs,
  };
}

/**
 * Build injection-safe argv for target execution on local or remote peer.
 */
export function buildTargetArgv(
  target,
  {
    prompt = '',
    cwd = DEFAULT_SANDBOX_ROOT,
    readOnly = false,
    model = null,
    timeoutSec = 240,
    namiworkBin = null,
    agentBin = null,
    useCurrentDir = false,
  } = {}
) {
  const safeTarget = assertSafeDispatchTarget(target, { allowTestAgents: true });

  if (safeTarget === 'namiwork') {
    const bin = namiworkBin || 'namiwork';
    const argv = [
      bin,
      'run',
      String(prompt || ''),
      '--output-format',
      'json',
      '--timeout',
      String(timeoutSec),
    ];
    // In read-only mode, omit --workspace (which causes namiwork to overwrite results/final_answer.md)
    // and enforce plan mode. On remote peers, pass "." so the agent uses the exact verified CWD.
    if (readOnly) {
      argv.push('--mode', 'plan');
    } else {
      argv.push('--workspace', useCurrentDir ? '.' : cwd, '--permission-mode', 'auto');
    }
    if (model) argv.push('--model', String(model));
    return argv;
  }

  if (safeTarget === 'codex') {
    const bin = agentBin || 'codex';
    const sandbox = readOnly ? 'read-only' : 'workspace-write';
    const argv = [bin, 'exec'];
    if (!useCurrentDir) {
      argv.push('-C', cwd);
    }
    argv.push('--skip-git-repo-check', '-s', sandbox, '--json');
    if (model) argv.push('-m', String(model));
    argv.push('--', String(prompt || ''));
    return argv;
  }

  if (safeTarget === 'claude') {
    const bin = agentBin || 'claude';
    const argv = [bin, '-p', String(prompt || ''), '--output-format', 'stream-json', '--verbose'];
    if (readOnly) argv.push('--permission-mode', 'plan');
    if (model) argv.push('--model', String(model));
    return argv;
  }

  if (safeTarget === 'antigravity') {
    const bin = agentBin || 'agy';
    const mode = readOnly ? 'plan' : 'accept-edits';
    const argv = [
      bin,
      '-p',
      String(prompt || ''),
      '--mode',
      mode,
      '--sandbox',
      '--output-format',
      'json',
      '--print-timeout',
      `${timeoutSec}s`,
    ];
    if (model) argv.push('--model', String(model));
    return argv;
  }

  if (safeTarget === 'cursor') {
    const bin = agentBin || 'cursor-agent';
    const argv = [bin, '-p', String(prompt || ''), '--output-format', 'stream-json'];
    if (readOnly) argv.push('--mode', 'plan');
    if (model) argv.push('--model', String(model));
    return argv;
  }

  if (safeTarget === 'sleep-test') {
    return [process.execPath, '-e', 'console.log("PEER_SLEEP_STARTED"); setInterval(() => {}, 1000);'];
  }

  if (safeTarget === 'mock-stream-test') {
    return [
      process.execPath,
      '-e',
      [
        'const prompt = process.argv[1] || "";',
        'console.log(JSON.stringify({',
        '  ok: true,',
        '  session_id: "peer_mock_sess_001",',
        '  requested: "gpt-6.2-astra",',
        '  actual: "gpt-6.2-astra",',
        '  fallback_used: false,',
        '  message: "PEER_OK: " + prompt.slice(0, 80)',
        '}));',
      ].join(' '),
      String(prompt || 'smoke'),
    ];
  }

  throw new SecurityError(`Unsupported target "${safeTarget}".`, 'INVALID_TARGET');
}

function newExitMarker() {
  return `__NAMI_ORCA_EXIT_${crypto.randomBytes(8).toString('hex')}__`;
}

export function buildRemoteShellCommand(
  argv,
  cwd,
  platform,
  { keepShellAlive = false, allowedRoot = null, exitMarker = newExitMarker(), cursorMode = null } = {}
) {
  if (!allowedRoot || typeof allowedRoot !== 'string' || !allowedRoot.trim()) {
    throw new SecurityError(
      'Remote dispatch requires a configured destination workspace root (defaultCwd) to enforce containment.',
      'REMOTE_WORKSPACE_ROOT_REQUIRED'
    );
  }
  if (platform === 'win32') {
    const encoded = encodePowerShellDispatchCommand({
      cwd,
      allowedRoot,
      argv,
      exitMarker,
      cursorMode,
    });
    return {
      shell: 'powershell',
      exitMarker,
      encodedCommand: encoded.encodedCommand,
      command: encoded.command,
    };
  }

  const encoded = encodePosixCommand(argv);
  const safeCwdArg = encodePosixArg(cwd);
  const safeRootArg = encodePosixArg(allowedRoot);
  const safeMarkerArg = encodePosixArg(exitMarker);
  const exitSuffix = keepShellAlive ? '' : '; exit "$__ec"';
  let execute = encoded.command;
  if (cursorMode) {
    const safeExecutable = encodePosixArg(argv[0]);
    const args = argv.slice(1).map(encodePosixArg).join(' ');
    const helpSection =
      "awk -v option=\"$1\" -v value=\"$2\" '" +
      "{line=$0; sub(/^[[:space:]]+/, \"\", line); sub(/^-[A-Za-z], *--/, \"--\", line); " +
      "if (line ~ /^-/) inOption=(line ~ (\"^\" option \"([ =]<[[:alnum:]_-]+>)?([[:blank:]]{2,}.*)?[[:space:]]*$\")); " +
      "else if ($0 !~ /^[[:space:]]+[^[:space:]]/) inOption=0; " +
      "if (inOption) {choices=\"\"; values=\"(choices|values):[[:blank:]]*[[:alnum:]_-]+([[:blank:]]*[,|][[:blank:]]*[[:alnum:]_-]+)*[[:blank:]]*\"; " +
      "if (match(tolower(line), \"^((possible|allowed|valid) )?\" values \"$\")) choices=substr(line,RSTART,RLENGTH); " +
      "else if (match(tolower(line), \"[[](possible|allowed|valid) \" values \"[]] *$\")) { " +
      "prefix=substr(line,1,RSTART-1); gsub(/\\[[^][]*\\]/, \"\", prefix); if(prefix !~ /[\\[\\]]/) choices=substr(line,RSTART,RLENGTH); } " +
      "sub(/^[^:]*:/, \"\", choices); " +
      "n=split(choices, words, /[^[:alnum:]_-]+/); for(i=1;i<=n;i++) if(words[i]==value) found=1}} END{exit !found}'";
    const requirePlan = cursorMode === 'plan' ? ' && __nami_help_option --mode plan' : '';
    execute =
      `{ __nami_help_option() { printf '%s\\n' "$__help" | ${helpSection}; }; ` +
      `__agent=$(command -v ${safeExecutable}) && case "$__agent" in /*) true ;; *) false ;; esac && ` +
      `__help=$("$__agent" --help 2>&1) && __help=$(printf '%s\\n' "$__help" | tr -d '\\r') && printf '%s\\n' "$__help" | grep -Eq '^[[:blank:]]*-p[[:blank:]]*,[[:blank:]]*--(print|single)([[:blank:]]*[[]?<[^<>]+>[]]?)?([[:blank:]]{2,}.*)?[[:blank:]]*$' && ` +
      `__nami_help_option --output-format stream-json${requirePlan}; } ` +
      `&& "$__agent" ${args}`;
  }
  // Enter cwd in the main shell FIRST (single cd -P, no subshell-then-re-cd TOCTOU),
  // append sentinel "." to pwd -P so command substitution preserves ALL trailing newlines,
  // fail closed if pwd -P fails, and compare exact physical bytes against allowedRoot.
  const command =
    `__rroot=$(cd -P -- ${safeRootArg} 2>/dev/null && pwd -P && printf .) || { printf 'REMOTE_WORKSPACE_ROOT_INVALID\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126; }; ` +
    `__rroot=\${__rroot%?}; __rroot=\${__rroot%?}; ` +
    `cd -P -- ${safeCwdArg} 2>/dev/null || { printf 'REMOTE_WORKSPACE_CWD_INVALID\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126; }; ` +
    `__rcwd=$(pwd -P && printf .) || { printf 'REMOTE_WORKSPACE_CWD_INVALID\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126; }; ` +
    `__rcwd=\${__rcwd%?}; __rcwd=\${__rcwd%?}; ` +
    `if printf '%s\\n' "$__rcwd" "$__rroot" | LC_ALL=C grep -Eiq ${encodePosixArg(REMOTE_PROTECTED_DIRECTORY_PATTERN)}; then printf 'SENSITIVE_PATH_DENIED\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126; fi; ` +
    `case "$__rcwd" in "$__rroot"|"$__rroot"/*) ;; /*) [ "$__rroot" = "/" ] || { printf 'REMOTE_WORKSPACE_OUTSIDE_ALLOWED_ROOT\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126; } ;; *) printf 'REMOTE_WORKSPACE_OUTSIDE_ALLOWED_ROOT\\n' >&2; printf '\\n%s:126\\n' ${safeMarkerArg}; exit 126;; esac; ` +
    `${execute}; __ec=$?; printf '\\n%s:%d\\n' ${safeMarkerArg} "$__ec"${exitSuffix}`;
  return {
    shell: 'posix',
    exitMarker,
    encodedCommand: encoded.command,
    command,
  };
}

function stripAnsi(str) {
  return String(str || '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r/g, '');
}

function extractExitCodeFromTail(cleanText, exitMarker = null) {
  const markers = exitMarker ? [exitMarker] : ['__NAMI_ORCA_EXIT__'];
  let found = null;
  for (const line of String(cleanText || '').split('\n')) {
    const trimmed = line.trim();
    for (const marker of markers) {
      if (trimmed.startsWith(`${marker}:`)) {
        const rawCode = trimmed.slice(marker.length + 1).trim();
        if (/^\d+$/.test(rawCode)) {
          found = Number(rawCode);
        }
      }
    }
  }
  return found;
}

function parseStructuredReceipt(rawText, { requestedModel = null, defaultAgent = null, exitMarker = null } = {}) {
  const cleanText = stripAnsi(String(rawText || '').replace(/\r\n/g, '\n'));
  const exitCode = extractExitCodeFromTail(cleanText, exitMarker);

  const markerPrefix = exitMarker || '__NAMI_ORCA_EXIT__';
  const stripped = cleanText
    .split('\n')
    .filter((line) => !line.trim().startsWith(`${markerPrefix}:`))
    .join('\n')
    .trim();
  let parsedObj = null;

  // Try full JSON parse, then scan lines from end for JSON objects, then handle PTY 80-col wrapped JSON
  const candidates = [stripped, ...stripped.split('\n').reverse()];
  for (const line of candidates) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) continue;
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object') {
        parsedObj = obj;
        break;
      }
    } catch {
      // keep scanning
    }
  }
  if (!parsedObj) {
    const joined = stripped.replace(/\n/g, '');
    for (let end = joined.lastIndexOf('}'); end >= 0 && !parsedObj; end = joined.lastIndexOf('}', end - 1)) {
      let depth = 0;
      let inStr = false;
      let esc = false;
      for (let i = end; i >= 0; i -= 1) {
        const ch = joined[i];
        if (inStr) {
          if (ch === '"') {
            let bs = 0;
            for (let j = i - 1; j >= 0 && joined[j] === '\\'; j -= 1) bs += 1;
            if (bs % 2 === 0) inStr = false;
          }
          continue;
        }
        if (ch === '"') {
          inStr = true;
        } else if (ch === '}') {
          depth += 1;
        } else if (ch === '{') {
          depth -= 1;
          if (depth === 0) {
            const slice = joined.slice(i, end + 1);
            try {
              const obj = JSON.parse(slice);
              if (obj && typeof obj === 'object') {
                parsedObj = obj;
              }
            } catch {
              // continue scanning
            }
            break;
          }
        }
      }
    }
  }

  const extractModelName = (val) => {
    if (!val) return null;
    if (typeof val === 'string') {
      const trimmed = val.trim();
      return trimmed && trimmed !== '[object Object]' ? trimmed : null;
    }
    if (typeof val === 'object') {
      for (const key of ['actual', 'selected', 'selectedModel', 'id', 'model', 'slug', 'name', 'requested']) {
        if (typeof val[key] === 'string' && val[key].trim()) return val[key].trim();
      }
    }
    return null;
  };

  const explicitRequested =
    extractModelName(parsedObj?.requested) ||
    extractModelName(parsedObj?.requestedModel) ||
    extractModelName(parsedObj?.model?.requested) ||
    extractModelName(parsedObj?.modelMeta?.requested);
  const actual =
    extractModelName(parsedObj?.actual) ||
    extractModelName(parsedObj?.actualModel) ||
    extractModelName(parsedObj?.selectedModel) ||
    extractModelName(parsedObj?.model?.actual) ||
    extractModelName(parsedObj?.model) ||
    extractModelName(parsedObj?.modelMeta?.actual) ||
    explicitRequested ||
    extractModelName(requestedModel) ||
    extractModelName(defaultAgent) ||
    null;
  const isDefaultPlaceholder =
    !explicitRequested &&
    (!requestedModel || requestedModel === 'namiwork-default' || requestedModel === defaultAgent);
  const requested = explicitRequested || (isDefaultPlaceholder && actual ? actual : extractModelName(requestedModel) || extractModelName(defaultAgent) || actual);
  const fallbackUsed =
    typeof parsedObj?.fallback_used === 'boolean'
      ? parsedObj.fallback_used
      : typeof parsedObj?.fallbackUsed === 'boolean'
        ? parsedObj.fallbackUsed
        : typeof parsedObj?.model?.fallback_used === 'boolean'
          ? parsedObj.model.fallback_used
          : Boolean(requested && actual && requested !== actual);

  const sessionId =
    parsedObj?.session_id ||
    parsedObj?.sessionId ||
    parsedObj?.thread_id ||
    parsedObj?.conversation_id ||
    parsedObj?.dispatchId ||
    null;

  // Never fall back to raw PTY tail (which can echo launch commands, prompts, or Base64 payloads)
  const message =
    parsedObj?.message ||
    parsedObj?.final_answer ||
    parsedObj?.result ||
    parsedObj?.response ||
    parsedObj?.summary ||
    '';

  const rawArtifacts = Array.isArray(parsedObj?.artifacts) ? parsedObj.artifacts : [];

  return {
    exitCode,
    sessionId: sessionId ? sanitizeString(String(sessionId)) : null,
    message: sanitizeString(String(message || '')),
    modelMeta: {
      requested: requested ? sanitizeString(String(requested)) : null,
      actual: actual ? sanitizeString(String(actual)) : null,
      fallback_used: fallbackUsed,
      zeroDegradation: !fallbackUsed,
    },
    artifacts: rawArtifacts,
  };
}

async function execOrcaJson(orcaBin, baseArgs, cmdArgs, { env = null, timeoutMs = 15000 } = {}) {
  try {
    const command = resolveOrcaCommand(orcaBin, [...baseArgs, ...cmdArgs]);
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
        } else if (Array.isArray(baseArgs) && baseArgs.includes("--environment")) {
          delete childEnv.ORCA_PAIRING_CODE;
        }
        return childEnv;
      })(),
    });
    const text = (stdout || '').trim();
    if (!text) return { ok: false, data: null, error: 'EMPTY_OUTPUT', stderr: sanitizeString(stderr || '') };
    try {
      return { ok: true, data: JSON.parse(text), error: null, stderr: sanitizeString(stderr || '') };
    } catch {
      const lines = text.split('\n').reverse();
      for (const line of lines) {
        const t = line.trim();
        if (t.startsWith('{') && t.endsWith('}')) {
          try {
            return { ok: true, data: JSON.parse(t), error: null, stderr: sanitizeString(stderr || '') };
          } catch {
            // continue
          }
        }
      }
      return { ok: false, data: null, error: 'INVALID_JSON', stderr: sanitizeString(stderr || '') };
    }
  } catch (err) {
    // Never leak raw err.message or stderr (which can include full command lines, prompts, or Base64 payloads)
    const rejected = rejectedOrcaResponse(err);
    if (rejected) return { ok: true, data: rejected, error: null };
    return {
      ok: false,
      transportFailed: !String(err?.stdout || '').trim(),
      data: null,
      error: err?.code === 'ETIMEDOUT' || err?.killed ? 'ORCA_EXEC_TIMEOUT' : 'ORCA_EXEC_FAILED',
      exitCode: typeof err?.code === 'number' ? err.code : null,
    };
  }
}

async function ensureRemoteWorktreeSelector(orcaBin, baseArgs, env, safeCwd, allowedRoot, deadline) {
  let repoId = null;
  const workspaceRoot = allowedRoot || safeCwd;

  if (Date.now() >= deadline) return [];
  const repoListRes = await execOrcaJson(orcaBin, baseArgs, ['repo', 'list', '--json'], { env, timeoutMs: Math.min(8000, deadline - Date.now()) });
  const repos = repoListRes.ok && Array.isArray(repoListRes.data?.result?.repos) ? repoListRes.data.result.repos : [];
  const existingRepo = repos.find((r) => r.path === workspaceRoot);

  if (existingRepo) repoId = existingRepo.id;

  const selectors = [];
  if (repoId) {
    selectors.push(`folder:${repoId}`);
    selectors.push(`id:${repoId}::${workspaceRoot}`);
  }
  selectors.push(`path:${safeCwd}`);

  if (Date.now() >= deadline) return [];
  const wtRes = await execOrcaJson(orcaBin, baseArgs, ['worktree', 'list', '--limit', '50', '--json'], {
    env,
    timeoutMs: Math.min(6000, deadline - Date.now()),
  });
  const worktrees = wtRes.ok && Array.isArray(wtRes.data?.result?.worktrees) ? wtRes.data.result.worktrees : [];
  for (const wt of worktrees) {
    if (wt.path === workspaceRoot || wt.path === safeCwd || (repoId && wt.repoId === repoId)) {
      if (wt.identity) selectors.unshift(`identity:${wt.identity}`);
      if (wt.id) selectors.push(`id:${wt.id}`);
    }
  }

  return [...new Set(selectors)];
}

function extractTerminalTailText(readData) {
  const term = readData?.result?.terminal || readData?.result || {};
  const tail = term.tail;
  if (Array.isArray(tail)) {
    return tail
      .map((row) => (typeof row === 'string' ? row : row?.text ?? row?.line ?? ''))
      .join('\n');
  }
  if (typeof tail === 'string') return tail;
  if (typeof term.output === 'string') return term.output;
  if (typeof term.text === 'string') return term.text;
  if (typeof term.content === 'string') return term.content;
  if (Array.isArray(term.lines)) {
    return term.lines
      .map((row) => (typeof row === 'string' ? row : row?.text ?? row?.line ?? ''))
      .join('\n');
  }
  return '';
}

async function runLocalNamiWorkDispatch({
  ledger,
  bridgeRunId,
  safeCwd,
  prompt,
  readOnly,
  model,
  timeoutSec,
  background,
  validatedArtifacts,
  beforeDirSnapshot,
  allowlistRoots = null,
  namiworkBin,
  testCommandOverride,
  allowTestAgents,
}) {
  const recorder = createEventRecorder();
  recorder.push('queued', {
    node: 'local',
    target: 'namiwork',
    cwd: safeCwd,
    readOnly: Boolean(readOnly),
  });

  let record = ledger.save(
    sanitizeData({
      bridgeRunId,
      type: 'peer-dispatch',
      node: 'local',
      peerSource: 'local',
      platform: process.platform,
      target: 'namiwork',
      agent: 'namiwork',
      workspace: safeCwd,
      readOnly: Boolean(readOnly),
      status: 'queued',
      pid: null,
      pgid: null,
      dispatchId: null,
      createdAt: new Date().toISOString(),
      modelMeta: {
        requested: model || 'namiwork-default',
        actual: model || 'namiwork-default',
        fallback_used: false,
        zeroDegradation: true,
      },
      events: recorder.list(),
      artifacts: [],
    })
  );

  let argv;
  if (allowTestAgents && Array.isArray(testCommandOverride) && testCommandOverride.length > 0) {
    argv = testCommandOverride;
  } else {
    const resolvedBin = resolveNamiWorkBin({ namiworkBin });
    if (!resolvedBin) {
      throw new Error('Local namiwork CLI binary not found.');
    }
    argv = buildTargetArgv('namiwork', {
      prompt,
      cwd: safeCwd,
      readOnly,
      model,
      timeoutSec,
      namiworkBin: resolvedBin,
    });
  }

  const [cmd, ...args] = argv;
  const startedAt = Date.now();
  const executionDeadline = startedAt + timeoutSec * 1000;
  const resolvedSpawn = resolveCrossPlatformSpawn(cmd, args);
  let launchCmd = resolvedSpawn.command;
  let launchArgs = resolvedSpawn.args;
  let bgSpecFile = null;
  let launchId = null;
  let jobStateFile = null;
  let startup = null;
  let child = null;

  try {
    // Abort before launching if queued run was already cancelled or stopping
    const preLaunchRec = ledger.get(bridgeRunId);
    const preLaunchStatus = String(preLaunchRec?.status || '');
    if (
      preLaunchRec?.stopRequested ||
      preLaunchStatus === 'stopping' ||
      TERMINAL_RUN_STATUSES.has(preLaunchStatus) ||
      preLaunchStatus === 'stop_failed'
    ) {
      return sanitizeData({
        ok: false,
        ...preLaunchRec,
      });
    }

    if (background) {
      const absStateDir = path.resolve(ledger.stateDir);
      bgSpecFile = path.resolve(
        absStateDir,
        `.bg-${bridgeRunId}-${crypto.randomBytes(6).toString('hex')}.json`
      );
      const fd = fs.openSync(
        bgSpecFile,
        fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0),
        0o600
      );
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({
            bridgeRunId,
            stateDir: absStateDir,
            cwd: safeCwd,
            command: resolvedSpawn.command,
            args: resolvedSpawn.args,
            startedAt,
            executionDeadline,
          }),
          'utf8'
        );
      } finally {
        fs.closeSync(fd);
      }
      launchCmd = process.execPath;
      launchArgs = [BG_WRAPPER_PATH, bgSpecFile];
    }

    const launch = launchRecordedChild(ledger, bridgeRunId, (id, recoveryFile) => spawnManagedProcess(launchCmd, launchArgs, {
      cwd: safeCwd,
      env: { ...process.env, PATH: buildExpandedPath(), NAMI_ORCA_BRIDGE_RUN_ID: id },
      detached: process.platform !== 'win32',
      stdio: background ? ['ignore', 'pipe', 'ignore'] : ['ignore', 'pipe', 'pipe'],
    }, id, recoveryFile), { status: 'running', command: path.basename(cmd), ...(background ? { executionDeadline } : {}) });
    ({ child, launchId, jobStateFile } = launch);
    record = launch.record || record;
    if (!child) {
      if (bgSpecFile) fs.unlinkSync(bgSpecFile);
      return sanitizeData({ ok: false, ...record });
    }

    startup = bufferChildStartup(child, background);
    const backgroundAck = background ? waitForBgWrapperAck(child, 6500) : null;
    backgroundAck?.catch(() => {});
    await waitForChildSpawn(child);
    await waitForManagedAdmission(child, launchId, jobStateFile);
    if (background) {
      await backgroundAck;
      child.stdout?.destroy();
      await handOffDetachedRun({
        stateDir: ledger.stateDir, method: 'local-timeout',
        args: { bridgeRunId, launchId, deadline: executionDeadline },
      }, 2500);
    }
  } catch (spawnErr) {
    const spawned = spawnErr.childToStop || child;
    if (spawned?.pid) {
      await terminateProcessTree(spawned.pid, spawned.pid, 3000, {
        activeChild: spawned, bridgeRunId: spawnErr.launchId || launchId,
        jobStateFile: spawnErr.jobStateFile || jobStateFile,
      });
    }
    if (bgSpecFile) {
      try { fs.unlinkSync(bgSpecFile); } catch {}
    }
    recorder.push('failed', { reason: 'spawn_failed', error: sanitizeString(spawnErr?.message || String(spawnErr)) });
    record = ledger.update(bridgeRunId, () => ({
      ...record,
      status: 'failed',
      elapsedMs: Date.now() - startedAt,
      error: sanitizeString(spawnErr?.message || String(spawnErr)),
      events: recorder.list(),
    }));
    return sanitizeData({ ok: false, errorCode: 'SPAWN_FAILED', ...record });
  }
  const pid = child.pid;
  const pgid = pid;
  recorder.push('running', { pid, pgid, command: path.basename(cmd) });

  // Attach stdout/stderr/close observation IMMEDIATELY before any await so fast exits are never missed
  let stdout = '';
  let stderr = '';
  let earlyClose = startup.exit;
  let resolveClose = null;
  const closePromise = new Promise((resolve) => {
    resolveClose = resolve;
  });

  if (!background) {
    child.stdout?.on('data', (chunk) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr?.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });
    child.once('close', (code, signal) => {
      if (!earlyClose) {
        earlyClose = { code, signal };
        resolveClose(earlyClose);
      }
    });
  } else {
    child.once('exit', (code, signal) => {
      ledger.update(
        bridgeRunId,
        (cur) => cur?.launchId === launchId ? ({
          status: Date.now() >= executionDeadline ? 'timeout' : code === 0 ? 'completed' : 'failed',
          completedAtMs: Date.now(),
          exitCode: code ?? null,
          signal: signal ?? null,
          elapsedMs: Date.now() - startedAt,
          processAlive: null,
        }) : null,
        { allowOverwriteTerminal: false }
      );
    });
  }

  startup.replay();
  const processStartTime = await getProcessStartTime(pid);

  record = ledger.update(bridgeRunId, (current) => (
    current?.launchId === launchId ? { ...current, status: 'running', launchState: 'admitted', processStartTime, events: recorder.list() } : null
  ));
  if (record?.launchId !== launchId || hasStopIntent(record) || TERMINAL_RUN_STATUSES.has(record.status)) {
    return sanitizeData({ ok: background && record?.status === 'completed', ...record });
  }


  if (background) {
    child.unref();
    return sanitizeData({ ok: true, ...record });
  }

  const execRes = await new Promise((resolve) => {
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
      const cleanup = await terminateLaunchTree(pid, pgid, 4500, {
        activeChild: child, bridgeRunId: launchId, jobStateFile,
      });
      finish({ code: null, signal: 'TIMEOUT', timedOut: true, cleanup });
    }, timeoutSec * 1000);

    if (earlyClose) {
      finish({ code: earlyClose.code, signal: earlyClose.signal, timedOut: false });
      return;
    }

    child.once('error', (err) => {
      finish({ code: 1, signal: null, error: err.message, timedOut: false });
    });

    closePromise.then((res) => {
      finish({ code: res.code, signal: res.signal, timedOut: false });
    });
  });

  if (!execRes.cleanup) execRes.cleanup = await terminateLaunchTree(pid, pgid, 4500, {
    activeChild: child, bridgeRunId: launchId, jobStateFile,
  });
  if (!execRes.cleanup.stopped) {
    recorder.push('failed', { reason: 'launch_exit_unverified' });
    record = ledger.update(bridgeRunId, {
      status: execRes.timedOut ? 'timeout' : 'failed', errorCode: 'LAUNCH_EXIT_UNVERIFIED',
      processCleanup: execRes.cleanup, processAlive: null, events: recorder.list(),
    });
    return sanitizeData({ ok: false, ...record });
  }

  const elapsedMs = Date.now() - startedAt;
  const receipt = parseStructuredReceipt(stdout, {
    requestedModel: model || 'namiwork-default',
    defaultAgent: 'namiwork',
  });

  const afterDirSnapshot = readOnly ? await snapshotDirectoryHashes(safeCwd, 5000, beforeDirSnapshot) : null;
  const dirIntegrity = readOnly ? compareDirectorySnapshots(beforeDirSnapshot, afterDirSnapshot) : null;

  const artifacts = [];
  let artifactVerificationFailed = false;
  const hashArtifact = (artifact) => {
    try {
      return sha256ArtifactNoFollow(artifact, safeCwd, allowlistRoots ? { allowlistRoots } : {});
    } catch (artifactErr) {
      artifactVerificationFailed = true;
      const errorCode =
        artifactErr?.code === 'ENOENT'
          ? 'ARTIFACT_MISSING'
          : artifactErr?.code === 'SYMLINK_ESCAPE_DENIED' || artifactErr?.code === 'INVALID_ARTIFACT_TYPE'
            ? artifactErr.code
            : 'ARTIFACT_VERIFICATION_FAILED';
      return {
        path: artifact,
        verified: false,
        locallyHashed: true,
        errorCode,
      };
    }
  };
  for (const ap of validatedArtifacts) {
    const info = hashArtifact(ap);
    artifacts.push(info);
  }
  const finalAnswerRel = path.join('results', 'final_answer.md');
  const finalAnswerCandidate = path.join(safeCwd, finalAnswerRel);
  if (!readOnly) {
    let finalAnswerStat = null;
    try {
      finalAnswerStat = fs.lstatSync(finalAnswerCandidate, { throwIfNoEntry: false });
    } catch {
      finalAnswerStat = null;
    }
    if (finalAnswerStat) {
      const info = hashArtifact(finalAnswerRel);
      if (info && !artifacts.some((a) => a.path === info.path)) {
        artifacts.push(info);
      }
    }
  }

  const persistedNow = ledger.get(bridgeRunId);
  const wasCancelled =
    persistedNow?.status === 'cancelled' ||
    persistedNow?.status === 'stopped' ||
    execRes.signal === 'SIGTERM' ||
    execRes.signal === 'SIGKILL';

  const tamperDetected = Boolean(dirIntegrity?.tamperDetected);
  const readOnlyVerifiedUnchanged = !readOnly || Boolean(dirIntegrity?.verified && dirIntegrity?.unchanged);
  const terminalStatus = wasCancelled
    ? 'cancelled'
    : execRes.timedOut
      ? 'timeout'
      : execRes.code !== 0 || tamperDetected || !readOnlyVerifiedUnchanged || artifactVerificationFailed
      ? 'failed'
      : 'completed';

  recorder.push('progress', { detail: 'namiwork_output_collected', elapsedMs });
  recorder.push(terminalStatus === 'timeout' ? 'failed' : terminalStatus, {
    ...(terminalStatus === 'timeout' ? { reason: 'timeout' } : {}),
    exitCode: execRes.code ?? null,
    signal: execRes.signal ?? null,
    elapsedMs,
    tamperDetected,
    ...(artifactVerificationFailed ? { errorCode: 'ARTIFACT_VERIFICATION_FAILED' } : {}),
  });

  record = ledger.update(
    bridgeRunId,
    (cur) => ({
      ...(cur || record),
      status: terminalStatus,
      exitCode: execRes.code ?? null,
      signal: execRes.signal ?? null,
      processCleanup: execRes.cleanup || null,
      processAlive: execRes.cleanup ? !execRes.cleanup.stopped : false,
      elapsedMs,
      dispatchId: receipt.sessionId,
      sessionId: receipt.sessionId,
      message: receipt.message,
      summary: receipt.message.slice(0, 240),
      modelMeta: receipt.modelMeta,
      hasStderr: Boolean(stderr.trim()),
      ...(artifactVerificationFailed ? { errorCode: 'ARTIFACT_VERIFICATION_FAILED' } : {}),
      integrity: {
        readOnlyRequested: Boolean(readOnly),
        readOnlyEnforced: Boolean(readOnly && readOnlyVerifiedUnchanged),
        verified: Boolean(readOnly && dirIntegrity?.verified),
        tamperDetected,
        unchanged: readOnly ? Boolean(dirIntegrity?.unchanged) : null,
        directoryCheck: dirIntegrity,
      },
      artifacts,
      events: recorder.list(),
    }),
    { allowOverwriteTerminal: false }
  );

  return sanitizeData({
    ok: record.status === 'completed',
    ...record,
  });
}

function remotePeerBinding(peer) {
  if (peer.source === 'orca-env' && peer.orcaEnvironment && peer.environmentId) {
    return crypto.createHash('sha256').update(JSON.stringify([
      'environment', peer.environmentId, peer.runtimeId || null,
    ])).digest('hex');
  }
  if (peer.source === 'custom-peer' && peer.pairingCode) {
    return crypto.createHash('sha256').update(JSON.stringify([
      'custom-peer', peer.endpoint || null, peer.pairingCode,
    ])).digest('hex');
  }
  return null;
}

function sameRemoteTarget(current, target) {
  return current && current.peerBinding === target.peerBinding &&
    current.terminalCreateLeaseId === target.terminalCreateLeaseId &&
    current.terminalHandle === target.terminalHandle;
}

function claimTerminalCleanup(ledger, bridgeRunId, target, deadline, userStop = false) {
  const cleanupId = newBridgeRunId('close');
  let claimed = false;
  const record = ledger.update(bridgeRunId, (current) => {
    if (!sameRemoteTarget(current, target) || current.terminalClosed === true) return null;
    if (current.cleanupLeaseExpiresAt > Date.now()) {
      return userStop && !hasStopIntent(current) ? { stopRequested: true, status: 'stopping' } : null;
    }
    claimed = true;
    return {
      cleanupLeaseId: cleanupId, cleanupLeaseExpiresAt: deadline,
      ...(userStop ? { stopRequested: true, status: 'stopping' } : {}),
    };
  }, { allowOverwriteTerminal: true, deadline });
  return { cleanupId: claimed ? cleanupId : null, record };
}

export async function runRemotePeerDispatch({
  ledger,
  bridgeRunId,
  peerConn,
  peerOptions = {},
  allowedRemoteRoot,
  safeTarget,
  safeCwd,
  prompt,
  readOnly,
  model,
  timeoutSec,
  deadline,
  onAttached = null,
  onOutcome = null,
  validatedArtifacts,
  beforeDirSnapshot,
  localInspectionBinding = null,
  allowlistRoots = null,
  namiworkBin = null,
  agentBin = null,
  testCommandOverride,
  allowTestAgents,
}) {
  const orcaBin = peerConn.orcaBin || resolveOrcaBin();
  if (!orcaBin) {
    throw new Error('orca CLI binary is required for remote peer dispatch.');
  }
  if (!peerConn.orcaEnvironment && !peerConn.pairingCode) {
    throw new SecurityError(
      `Peer "${peerConn.node}" has no Orca environment or pairing code configured.`,
      'PEER_CREDENTIALS_MISSING'
    );
  }

  const peerBinding = remotePeerBinding(peerConn);
  if (!peerBinding) throw new SecurityError('Remote peer has no verifiable connection identity.', 'PEER_BINDING_REQUIRED');
  const localRuntime = localInspectionBinding ? peerConn.localPeerBinding : null;
  const matchesAuthorizedRuntime = (response) => !localRuntime || response?.data?._meta?.runtimeId === localRuntime.runtimeId;

  const baseArgs = peerConn.orcaEnvironment ? ['--environment', peerConn.environmentId] : [];
  const env = peerConn.pairingCode ? { ORCA_PAIRING_CODE: peerConn.pairingCode } : null;

  const argv =
    allowTestAgents && Array.isArray(testCommandOverride) && testCommandOverride.length > 0
      ? testCommandOverride
      : buildTargetArgv(safeTarget, {
          prompt,
          cwd: safeCwd,
          readOnly,
          model,
          timeoutSec,
          namiworkBin: allowTestAgents ? namiworkBin : null,
          agentBin: allowTestAgents ? agentBin : null,
          useCurrentDir: true,
        });

  const exitMarker = newExitMarker();
  const encoded = buildRemoteShellCommand(argv, safeCwd, peerConn.platform || 'darwin', {
    keepShellAlive: !onAttached,
    allowedRoot: allowedRemoteRoot,
    exitMarker,
    cursorMode: safeTarget === 'cursor' ? (readOnly ? 'plan' : 'print') : null,
  });

  const recorder = createEventRecorder();
  recorder.push('queued', {
    node: peerConn.node,
    target: safeTarget,
    platform: peerConn.platform,
    readOnly: Boolean(readOnly),
    encoding: encoded.shell,
  });

  let record = ledger.save(
    sanitizeData({
      bridgeRunId,
      type: 'peer-dispatch',
      node: peerConn.node,
      peerSource: peerConn.source,
      peerBinding,
      platform: peerConn.platform,
      orcaEnvironment: peerConn.orcaEnvironment || null,
      environmentId: peerConn.environmentId || null,
      target: safeTarget,
      agent: safeTarget,
      workspace: safeCwd,
      readOnly: Boolean(readOnly),
      status: 'queued',
      terminalHandle: null,
      dispatchId: null,
      createdAt: new Date().toISOString(),
      commandEncoding: encoded.shell,
      modelMeta: {
        requested: model || safeTarget,
        actual: model || safeTarget,
        fallback_used: false,
        zeroDegradation: true,
      },
      events: recorder.list(),
      artifacts: [],
    })
  );

  const startedAt = Date.now();
  const isRemoteCancelled = () => {
    const cur = ledger.get(bridgeRunId);
    const st = String(cur?.status || '');
    return Boolean(cur && (cur.stopRequested || st === 'stopping' || TERMINAL_RUN_STATUSES.has(st) || st === 'stop_failed'));
  };
  // Abort before selector discovery if queued run was already cancelled
  if (isRemoteCancelled()) {
    return sanitizeData({
      ok: false,
      ...ledger.get(bridgeRunId),
    });
  }

  const selectors = await ensureRemoteWorktreeSelector(orcaBin, baseArgs, env, safeCwd, allowedRemoteRoot, deadline);

  let createRes = null;
  let usedSelector = null;
  let createLeaseId = null;
  let createAttemptIssued = false;
  const termTitle = `nami-peer-${bridgeRunId}`.slice(0, 48);
  if (localRuntime && !await verifyLocalPeerBinding(localRuntime)) {
    const lost = ledger.update(bridgeRunId, { status: 'failed', errorCode: 'PEER_RUNTIME_BINDING_LOST', terminalClosed: true });
    return sanitizeData({ ok: false, ...lost });
  }

  for (const selector of selectors) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    const leaseId = newBridgeRunId('remote');
    let admitted = false;
    record = ledger.withLaunchAdmission(() => ledger.update(bridgeRunId, (current) => {
      if (!current || hasStopIntent(current) || Date.now() >= deadline) return null;
      admitted = true;
      return {
        terminalCreatePending: true,
        terminalCreateLeaseId: leaseId,
        terminalTitle: termTitle,
        terminalCreateOwnerPid: process.pid,
        terminalCreateExpiresAt: Date.now() + 12_500,
      };
    }));
    if (!admitted) {
      if (Date.now() >= deadline && !hasStopIntent(record)) break;
      return sanitizeData({ ok: false, ...record });
    }
    createLeaseId = leaseId;
    createAttemptIssued = false;
    if (Date.now() >= deadline) break;
    createAttemptIssued = true;
    const attempt = await execOrcaJson(
      orcaBin,
      baseArgs,
      ['terminal', 'create', '--worktree', selector, '--title', termTitle, '--command', encoded.command, '--json'],
      { env, timeoutMs: Math.max(1, Math.min(12000, deadline - Date.now())) }
    );
    if (!matchesAuthorizedRuntime(attempt) && !(attempt.ok && attempt.data?.ok === false)) {
      createRes = { ok: false, data: null };
      break;
    }
    if (readCreatedTerminalHandle(attempt, termTitle)) {
      createRes = attempt;
      usedSelector = selector;
      break;
    }
    createRes = attempt;
    if (!attempt.ok || attempt.data?.ok !== false) break;
    record = ledger.update(bridgeRunId, (current) => current?.terminalCreateLeaseId !== createLeaseId ? null : ({
      ...current, terminalCreatePending: false,
      ...(hasStopIntent(current) ? { status: 'cancelled', terminalClosed: true } : {}),
    }), { allowOverwriteTerminal: true });
    if (hasStopIntent(record)) return sanitizeData({ ok: false, ...record });
  }

  const terminalHandle = readCreatedTerminalHandle(createRes, termTitle);

  if (!terminalHandle) {
    // Persist ONLY a strictly bridge-owned static diagnostic enum (never remote-supplied error.code or error.message)
    const safeErrorCode = !createRes?.ok
      ? 'REMOTE_TERMINAL_CREATE_TRANSPORT_FAILED'
      : createRes?.data?.ok === false
        ? 'REMOTE_TERMINAL_CREATE_REJECTED'
        : 'REMOTE_TERMINAL_HANDLE_MISSING';
    recorder.push('failed', { reason: 'remote_terminal_create_failed', diagnosticCode: safeErrorCode });
    record = ledger.update(bridgeRunId, (current) => {
      if ((current?.terminalCreateLeaseId || null) !== createLeaseId || current.terminalHandle) return null;
      const uncertain = Boolean(createAttemptIssued && (!createRes?.ok || createRes?.data?.ok !== false));
      return {
        ...current,
        status: hasStopIntent(current) ? (uncertain ? 'stop_failed' : 'cancelled') : Date.now() >= deadline ? 'timeout' : 'failed',
        terminalCreatePending: uncertain,
        terminalCreateUncertain: uncertain,
        elapsedMs: Date.now() - startedAt,
        error: safeErrorCode,
        events: recorder.list(),
      };
    }, { allowOverwriteTerminal: true });
    if (record?.terminalCreateUncertain) {
      const recoveryDeadline = Date.now() + 5000;
      while (Date.now() < recoveryDeadline) {
        let stopped;
        try {
          stopped = await stopPeerTask({
            ...peerOptions, ledger, bridgeRunId,
            stopDeadline: Math.min(recoveryDeadline, Date.now() + 1700),
            automaticCleanup: true,
          });
        } catch {}
        if (stopped?.stopped) {
          break;
        }
        const remaining = recoveryDeadline - Date.now();
        if (remaining > 0) await new Promise((resolve) => setTimeout(resolve, Math.min(250, remaining)));
      }
      record = ledger.get(bridgeRunId) || record;
    }
    return sanitizeData({
      ok: false,
      errorCode: 'REMOTE_TERMINAL_CREATE_FAILED',
      ...record,
    });
  }

  let readRes = null;
  let lastTailText = '';
  let exitMarkerSeen = false;
  let terminalExited = false;
  let authoritativeExitCode = null;
  let timedOut = false;
  let closeSucceeded = false;
  let listVerifiedClosed = false;
  let lateCancellation = false;
  const localInspectable = Boolean(localInspectionBinding);

  const publishOutcome = async () => {
    const elapsedMs = Date.now() - startedAt;
    const tailText = lastTailText || extractTerminalTailText(readRes?.data);
    const receipt = parseStructuredReceipt(tailText, {
      requestedModel: model || safeTarget,
      defaultAgent: safeTarget,
      exitMarker,
    });
    // Prefer authoritative terminal API exitCode when present; otherwise require per-run marker (fail closed if missing)
    const effectiveExitCode = Number.isInteger(authoritativeExitCode)
      ? authoritativeExitCode
      : receipt.exitCode;

    // Check read-only directory SHA-256 integrity ONLY if cwd is locally inspectable (loopback peer)
    let inspectionFailed = localInspectable && !closeSucceeded;
    let dirIntegrity = null;

    const artifacts = [];
    const artifactChecks = [];
    if (localInspectable && !inspectionFailed) {
      try {
        if (!await verifyLocalPeerBinding(localRuntime)) throw new Error('Local peer identity changed before filesystem verification.');
        verifyWorkspaceBinding(safeCwd, localInspectionBinding);
        if (readOnly) dirIntegrity = compareDirectorySnapshots(beforeDirSnapshot, await snapshotDirectoryHashes(safeCwd, 5000, beforeDirSnapshot));
        for (const ap of validatedArtifacts) {
          try {
            const hashed = sha256ArtifactNoFollow(ap, safeCwd, allowlistRoots ? { allowlistRoots } : {});
            artifacts.push(hashed);
            artifactChecks.push({ path: ap, verified: true, sha256: hashed.sha256, bytes: hashed.bytes });
          } catch (artifactErr) {
            inspectionFailed = true;
            const errorCode =
              artifactErr?.code === 'ENOENT'
                ? 'ARTIFACT_MISSING'
                : artifactErr?.code === 'SYMLINK_ESCAPE_DENIED' || artifactErr?.code === 'INVALID_ARTIFACT_TYPE'
                  ? artifactErr.code
                  : 'ARTIFACT_VERIFICATION_FAILED';
            artifacts.push({
              path: ap,
              verified: false,
              locallyHashed: true,
              errorCode,
            });
            artifactChecks.push({ path: ap, verified: false, errorCode });
          }
        }
        verifyWorkspaceBinding(safeCwd, localInspectionBinding);
      } catch {
        inspectionFailed = true;
      }
    }
    if (localInspectable && inspectionFailed) {
      for (const ap of validatedArtifacts) {
        if (!artifacts.some((a) => a.path === ap)) {
          artifacts.push({
            path: ap,
            verified: false,
            locallyHashed: true,
            errorCode: 'INSPECTION_UNAVAILABLE',
          });
        }
      }
    }
    for (const artifact of (receipt.artifacts || []).slice(0, 64)) {
      if (typeof artifact?.path !== 'string' || !artifact.path || artifact.path.length > 4096 ||
          /[\0\r\n]/.test(artifact.path) || artifacts.some((item) => item.path === artifact.path)) continue;
      artifacts.push({
        path: artifact.path,
        bytes: Number.isSafeInteger(artifact.bytes) && artifact.bytes >= 0 ? artifact.bytes : null,
        sha256: /^[a-f0-9]{64}$/i.test(artifact.sha256 ?? '') ? String(artifact.sha256).toLowerCase() : null,
        locallyHashed: false,
        verified: false,
      });
    }

    const persistedNow = ledger.get(bridgeRunId);
    const wasCancelled = persistedNow?.status === 'cancelled' || persistedNow?.status === 'stopped';
    const tamperDetected = Boolean(dirIntegrity?.tamperDetected);
    // Fail closed: missing exit code never counts as success
    const exitOk = !timedOut && effectiveExitCode === 0;

    const terminalStatus = wasCancelled
      ? 'cancelled'
      : timedOut
        ? 'timeout'
        : !exitOk || tamperDetected || inspectionFailed || (readOnly && localInspectable && !dirIntegrity?.verified)
        ? 'failed'
        : 'completed';

    recorder.push(terminalStatus === 'timeout' ? 'failed' : terminalStatus, {
      ...(terminalStatus === 'timeout' ? { reason: 'timeout' } : {}),
      exitCode: effectiveExitCode,
      elapsedMs,
      tamperDetected,
    });

    record = ledger.update(
      bridgeRunId,
      (cur) => {
        if (!cur || cur.peerBinding !== peerBinding || cur.terminalCreateLeaseId !== createLeaseId ||
            cur.terminalHandle !== terminalHandle || hasStopIntent(cur)) return null;
        return {
          ...cur,
          status: terminalStatus,
          exitCode: effectiveExitCode,
          elapsedMs,
          terminalHandle,
          dispatchId: receipt.sessionId,
          sessionId: receipt.sessionId,
          message: receipt.message,
          summary: receipt.message.slice(0, 240),
          modelMeta: receipt.modelMeta,
          integrity: {
            readOnlyRequested: Boolean(readOnly),
            readOnlyEnforced: Boolean(readOnly && localInspectable && dirIntegrity?.verified && dirIntegrity?.unchanged),
            verified: Boolean(readOnly && localInspectable && dirIntegrity?.verified && dirIntegrity?.unchanged),
            verificationStatus: readOnly
              ? localInspectable
              ? dirIntegrity?.verificationStatus || (inspectionFailed ? 'inspection_unverified' : 'incomplete_snapshot')
                : 'unverified_remote_fs'
              : 'not_applicable',
            tamperDetected,
            unchanged: readOnly
              ? localInspectable && dirIntegrity?.verified
                ? Boolean(dirIntegrity.unchanged)
                : null
              : null,
            directoryCheck: dirIntegrity,
          },
          artifacts,
          events: recorder.list(),
        };
      },
      { allowOverwriteTerminal: false }
    );

    return sanitizeData({
      ok: record.status === 'completed',
      ...record,
      cleanupPending: record.terminalClosed !== true,
    });
  };

  try {
    recorder.push('running', {
      node: peerConn.node,
      terminalHandle,
      worktreeSelector: usedSelector,
    });

    let attached = false;
    record = ledger.update(bridgeRunId, (current) => {
      if (!current || current.peerBinding !== peerBinding ||
          current.terminalCreateLeaseId !== createLeaseId || current.terminalCreateOwnerPid !== process.pid ||
          (current.terminalHandle && current.terminalHandle !== terminalHandle) ||
          current.terminalClosed === true) return null;
      attached = true;
      lateCancellation = hasStopIntent(current);
      return {
      ...current,
      status: hasStopIntent(current) ? 'stopping' : 'running',
      terminalHandle,
      terminalCreatePending: false,
      worktreeSelector: usedSelector,
      events: recorder.list(),
      };
    }, { allowOverwriteTerminal: true });
    if (!attached || hasStopIntent(record) || TERMINAL_RUN_STATUSES.has(String(record?.status || ''))) {
      return sanitizeData({ ok: false, ...record });
    }

    onAttached?.(sanitizeData({ ok: true, ...record }));

    while (Date.now() < deadline) {
      const persistedCheck = ledger.get(bridgeRunId);
      if (!persistedCheck || hasStopIntent(persistedCheck) || TERMINAL_RUN_STATUSES.has(persistedCheck.status)) {
        return sanitizeData({ ok: false, ...persistedCheck });
      }

      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      if (localRuntime && !await verifyLocalPeerBinding(localRuntime)) {
        break;
      }
      const attemptRead = await execOrcaJson(
        orcaBin,
        baseArgs,
        ['terminal', 'read', '--terminal', terminalHandle, '--limit', '500', '--json'],
        { env, timeoutMs: Math.min(8000, remaining) }
      );
      if (Date.now() >= deadline) break;
      const termObj = matchesAuthorizedRuntime(attemptRead) ? readBoundTerminal(attemptRead, terminalHandle) : null;
      if (termObj) {
        readRes = attemptRead;
        if (termObj.status === 'exited' && Number.isSafeInteger(termObj.exitCode)) {
          authoritativeExitCode = termObj.exitCode;
        }
        const candidateTail = extractTerminalTailText(attemptRead.data);
        if (candidateTail) {
          lastTailText = candidateTail;
        }
        if (extractExitCodeFromTail(stripAnsi(lastTailText), exitMarker) !== null) {
          exitMarkerSeen = true;
          break;
        }
        if (termObj.status === 'exited') {
          terminalExited = true;
          break;
        }
      }

      const remainingSleep = deadline - Date.now();
      if (remainingSleep > 0) await new Promise((r) => setTimeout(r, Math.min(150, remainingSleep)));
    }
    if (!exitMarkerSeen && !terminalExited && Date.now() >= deadline) {
      timedOut = true;
    }
    recorder.push('progress', {
      detail: 'remote_terminal_exited',
      waitOk: Boolean(exitMarkerSeen || terminalExited),
      timedOut,
    });
    if (!localInspectable) {
      const settled = await publishOutcome();
      onOutcome?.(settled);
      return settled;
    }
    const exitCode = authoritativeExitCode ?? extractExitCodeFromTail(stripAnsi(lastTailText), exitMarker);
    ledger.update(bridgeRunId, (current) => sameRemoteTarget(current, {
      terminalHandle, peerBinding, terminalCreateLeaseId: createLeaseId,
    }) ? { executionStatus: timedOut ? 'timeout' : exitCode === 0 ? 'completed' : 'failed', executionExitCode: exitCode } : null);
  } finally {
    const ownTarget = { terminalHandle, peerBinding, terminalCreateLeaseId: createLeaseId };
    const ownedRecord = ledger.get(bridgeRunId);
    const ownCleanup = ownedRecord && (lateCancellation || !hasStopIntent(ownedRecord))
      ? claimTerminalCleanup(ledger, bridgeRunId, ownTarget, Date.now() + 4400) : null;
    if (ownCleanup?.cleanupId) {
      const bindingOkForClose = !localRuntime || (await verifyLocalPeerBinding(localRuntime));
      const closeAttempt = bindingOkForClose
        ? await execOrcaJson(
            orcaBin,
            baseArgs,
            ['terminal', 'close', '--terminal', terminalHandle, '--json'],
            { env, timeoutMs: 3000 }
          ).catch(() => ({ ok: false }))
        : { ok: false };
      // Verify live terminal list with the same rule as stopPeerTask so cleanup never overwrites contradictory stop evidence
      listVerifiedClosed = false;

      const listAttempt = bindingOkForClose
        ? await execOrcaJson(
            orcaBin,
            baseArgs,
            ['terminal', 'list', '--json'],
            { env, timeoutMs: 1200 }
          ).catch(() => ({ ok: false }))
        : { ok: false };
      const listed = matchesAuthorizedRuntime(listAttempt) ? readTerminalRows(listAttempt) : null;
      if (listed) listVerifiedClosed = remoteTerminalClosed(listed, terminalHandle);
      closeSucceeded = listed ? listVerifiedClosed : Boolean(
        listAttempt.transportFailed && matchesAuthorizedRuntime(closeAttempt) && closeAttempt?.ok &&
        closeAttempt.data?.ok === true && closeAttempt.data.result?.closed === true
      );
      try {
        ledger.update(
          bridgeRunId,
          (cur) => {
            if (!sameRemoteTarget(cur, ownTarget) || cur.cleanupLeaseId !== ownCleanup.cleanupId) return null;
            // Preserve stronger stop evidence (confirmed still running) unless live list now proves closed
            const preservedClosed =
              cur?.terminalClosed === false && !listVerifiedClosed ? false : closeSucceeded;
            return {
              ...(cur || record),
              terminalHandle,
              terminalClosed: preservedClosed,
              processCleanup: { stopped: preservedClosed, signal: 'ORCA_TERMINAL_CLOSE' },
              cleanupLeaseExpiresAt: null,
              ...(hasStopIntent(cur) ? {
                status: preservedClosed ? 'cancelled' : 'stop_failed',
                eventStatus: preservedClosed ? 'cancelled' : 'failed',
              } : {}),
            };
          },
          { allowOverwriteTerminal: true }
        );
      } catch {
        // never mask primary exception
      }
    }
  }
  const settled = await publishOutcome();
  onOutcome?.(settled);
  return settled;
}

/**
 * Cross-node peer dispatcher supporting both `--target namiwork` and local/remote
 * Agent CLIs (`codex`, `claude`, `antigravity`, `cursor`), with strict path guardrails,
 * POSIX/PowerShell command encoding, read-only directory SHA-256 verification, and board refresh.
 */
export async function dispatchPeerTask({
  ledger = null,
  stateDir = DEFAULT_LEDGER_DIR,
  node = 'local',
  target,
  prompt,
  cwd = DEFAULT_SANDBOX_ROOT,
  readOnly = false,
  model = null,
  artifactPaths = [],
  timeoutSec = 240,
  background = false,
  allowlistRoots = null,
  allowTestAgents = false,
  peersFile = null,
  pluginDir = null,
  pluginStateDir = null,
  orcaBin = null,
  namiworkBin = null,
  agentBin = null,
  testCommandOverride = null,
  onBoardRefresh = null,
  boardOptions = null,
} = {}) {
  const startedAt = Date.now();
  const activeLedger = ledger || new RunLedger(stateDir);
  if (!Number.isFinite(timeoutSec) || timeoutSec <= 0 || timeoutSec > 86400) {
    throw new SecurityError('timeoutSec must be positive and at most 86400 seconds.', 'INVALID_TIMEOUT');
  }
  const safeNode = assertSafeNodeName(node);
  const safeTarget = assertSafeDispatchTarget(target, { allowTestAgents });

  if (!prompt && safeTarget !== 'sleep-test' && !testCommandOverride) {
    throw new SecurityError('prompt is required.', 'INVALID_PROMPT');
  }

  const peerOpts = { peersFile, pluginDir, pluginStateDir, orcaBin };
  const deadline = startedAt + timeoutSec * 1000;
  const bridgeRunId = newBridgeRunId('peer');
  const refreshBoardDetached = () => {
    if (!background && boardOptions) {
      void handOffDetachedRun({ stateDir: activeLedger.stateDir, method: 'board', boardOptions }, 2500).catch(() => {});
    }
  };
  const recordDiscoveryTimeout = () => {
    const record = activeLedger.save({
      bridgeRunId, type: 'peer-dispatch', node: safeNode, agent: safeTarget, target: safeTarget,
      status: 'timeout', errorCode: 'REMOTE_DISCOVERY_TIMEOUT', terminalClosed: true,
      createdAt: new Date(startedAt).toISOString(), elapsedMs: Date.now() - startedAt,
    });
    refreshBoardDetached();
    return sanitizeData({ ok: false, ...record });
  };
  let peerConn;
  try { peerConn = await resolvePeerConnection(safeNode, { ...peerOpts, deadline }); }
  catch (error) {
    if (Date.now() >= deadline || ['STOP_DISCOVERY_TIMEOUT', 'REMOTE_REPO_DISCOVERY_TIMEOUT'].includes(error?.code)) {
      return recordDiscoveryTimeout();
    }
    throw error;
  }
  const isLocal = peerConn.source === 'local';
  if (peerConn.source === 'custom-peer' && !peerConn.pairingCode) {
    throw new SecurityError('Custom peer dispatch requires a pairing code.', 'PEER_CREDENTIALS_MISSING');
  }
  const isLoopbackCustom = peerConn.source === 'custom-peer' && Boolean(peerConn.localPeerBinding);
  const isRemoteNode = !isLocal && !isLoopbackCustom;
  if (isRemoteNode && Date.now() >= deadline) return recordDiscoveryTimeout();

  // Enforce full realpath allowlist for local node AND loopback custom peers
  // Remote nodes have no local sandbox path; fall back to the node's own default workspace
  // when the caller did not pass an explicit cwd (the local sandbox default does not exist there).
  const useRemoteDefaultCwd =
    isRemoteNode && (!cwd || cwd === DEFAULT_SANDBOX_ROOT) && Boolean(peerConn.defaultCwd);
  const effectiveCwd = useRemoteDefaultCwd
    ? peerConn.defaultCwd
    : cwd || peerConn.defaultCwd || DEFAULT_SANDBOX_ROOT;
  const safeCwd = assertSafeRemoteCwd(effectiveCwd, {
    platform: peerConn.platform,
    isLocal: isLocal || isLoopbackCustom,
    allowlistRoots,
  });

  if (isLocal || isLoopbackCustom) {
    fs.mkdirSync(safeCwd, { recursive: true });
  }

  const secOpts = allowlistRoots ? { allowlistRoots } : {};
  // Preserve un-canonicalized workspace-resolved artifact paths so in-workspace symlinks are caught by O_NOFOLLOW
  const validatedArtifacts =
    isLocal || isLoopbackCustom
      ? (artifactPaths || []).map((p) => {
          assertSafeArtifact(safeCwd, p, secOpts);
          return path.isAbsolute(p) ? path.resolve(p) : path.resolve(safeCwd, p);
        })
      : [];

  // Re-verify custom loopback peer runtime binding BEFORE touching local filesystem or taking initial snapshot
  if (isLoopbackCustom && !(await verifyLocalPeerBinding(peerConn.localPeerBinding))) {
    throw new SecurityError(
      'Custom loopback peer runtime identity binding could not be verified before local workspace inspection.',
      'PEER_RUNTIME_BINDING_LOST'
    );
  }

  const localBinding = isLocal || isLoopbackCustom ? bindWorkspace(safeCwd) : null;
  if (localBinding) {
    const admitted = assertSafeRemoteCwd(localBinding.root, { platform: peerConn.platform, isLocal: true, allowlistRoots });
    if (fs.realpathSync(admitted) !== localBinding.root) throw new SecurityError("Workspace identity changed at admission.", "WORKSPACE_IDENTITY_CHANGED");
    verifyWorkspaceBinding(safeCwd, localBinding);
  }
  const beforeDirSnapshot =
    readOnly && localBinding
      ? await snapshotDirectoryHashes(safeCwd, 5000, { rootBinding: localBinding }, deadline)
      : null;

  let result;

  if (isLocal && safeTarget === 'namiwork') {
    result = await runLocalNamiWorkDispatch({
      ledger: activeLedger,
      bridgeRunId,
      safeCwd,
      prompt,
      readOnly,
      model,
      timeoutSec,
      background,
      validatedArtifacts,
      beforeDirSnapshot,
      allowlistRoots,
      namiworkBin,
      testCommandOverride,
      allowTestAgents,
    });
  } else if (isLocal) {
    // Delegate local external Agent dispatch to unified stream runner, then tag peer metadata & directory SHA-256 check
    const unified = await dispatchUnifiedStream({
      ledger: activeLedger,
      agent: safeTarget,
      workspace: safeCwd,
      prompt,
      readOnly: Boolean(readOnly),
      artifactPaths,
      model,
      timeoutSec,
      background: Boolean(background),
      allowlistRoots,
      allowTestAgents,
    });

    const inspectDirectory = !background && readOnly && unified.processCleanup?.stopped === true;
    const afterDirSnapshot = inspectDirectory ? await snapshotDirectoryHashes(safeCwd, 5000, beforeDirSnapshot) : null;
    const dirIntegrity = inspectDirectory ? compareDirectorySnapshots(beforeDirSnapshot, afterDirSnapshot) : null;
    const tamperDetected = Boolean(unified.integrity?.tamperDetected || dirIntegrity?.tamperDetected);
    const unverifiable = !background && readOnly && !dirIntegrity?.verified;

    const enriched = activeLedger.update(
      unified.bridgeRunId,
      (cur) => {
        const preserveStatus = hasStopIntent(cur) || ['cancelled', 'stopped', 'timeout'].includes(cur?.status);
        return {
          ...(cur || unified),
          type: 'peer-dispatch',
          node: 'local',
          peerSource: 'local',
          platform: process.platform,
          target: safeTarget,
          status: preserveStatus ? cur.status : tamperDetected || unverifiable ? 'failed' : (cur?.status || unified.status),
          modelMeta: {
            requested: model || safeTarget,
            actual: model || safeTarget,
            fallback_used: false,
            zeroDegradation: true,
          },
          integrity: {
            ...(unified.integrity || {}),
            readOnlyRequested: Boolean(readOnly),
            readOnlyEnforced: Boolean(
              readOnly && !background && dirIntegrity?.verified && dirIntegrity?.unchanged
            ),
            verified: Boolean(
              readOnly && !background && dirIntegrity?.verified && dirIntegrity?.unchanged
            ),
            verificationStatus: !readOnly
              ? 'not_applicable'
              : background
                ? 'pending_background_run'
                : dirIntegrity?.verificationStatus || 'cleanup_unverified',
            tamperDetected,
            unchanged:
              readOnly && !background && dirIntegrity?.verified ? Boolean(dirIntegrity.unchanged) : null,
            directoryCheck: dirIntegrity,
          },
        };
      },
      { allowOverwriteTerminal: true }
    );

    result = sanitizeData({
      ok: enriched.status === 'completed' || (background && enriched.status === 'running'),
      ...enriched,
    });
  } else {
    const pathImpl = peerConn.platform === 'win32' ? path.win32 : path.posix;
    const comparison = (value) => {
      const normalized = pathImpl.normalize(value);
      return peerConn.platform === 'win32' ? normalized.toLowerCase() : normalized;
    };
    const remoteRoots = peerConn.workspaceRoots?.length ? peerConn.workspaceRoots : [peerConn.defaultCwd].filter(Boolean);
    const allowedRemoteRoot = [...remoteRoots].sort((left, right) => right.length - left.length).find((root) => {
      const relative = pathImpl.relative(comparison(root), comparison(safeCwd));
      return relative !== '..' && !relative.startsWith('..' + pathImpl.sep) && !pathImpl.isAbsolute(relative);
    });
    if (!allowedRemoteRoot) throw new SecurityError('Remote workspace is outside the registered roots.', 'REMOTE_WORKSPACE_OUTSIDE_ALLOWED_ROOT');
    const remoteArgs = {
      bridgeRunId,
      peerConn,
      peerOptions: peerOpts,
      allowedRemoteRoot,
      safeTarget,
      safeCwd,
      prompt,
      readOnly,
      model,
      timeoutSec,
      deadline,
      validatedArtifacts,
      beforeDirSnapshot,
      localInspectionBinding: isLoopbackCustom ? localBinding : null,
      allowlistRoots,
      namiworkBin,
      agentBin,
      testCommandOverride,
      allowTestAgents,
    };
    if (Date.now() >= deadline) return recordDiscoveryTimeout();
    try {
      result = await handOffDetachedRun({
        stateDir: activeLedger.stateDir, method: background ? 'remote-background' : 'remote',
        args: remoteArgs, boardOptions,
      }, Math.max(1, deadline - Date.now()));
    } catch (error) {
      if (error?.code !== 'DETACHED_ACK_TIMEOUT') throw error;
      const observed = activeLedger.get(bridgeRunId);
      const status = TERMINAL_RUN_STATUSES.has(observed?.status) ? observed.status : observed?.executionStatus ? 'verification_pending' : 'timeout';
      return sanitizeData({
        ...observed, ok: observed?.status === 'completed', bridgeRunId, status, cleanupPending: observed?.terminalClosed !== true,
        ...(boardOptions ? { boardRefreshScheduled: true, boardOutputPath: boardOptions.outPath } : {}),
      });
    }
  }

  if (!background && isLocal && boardOptions) {
    refreshBoardDetached();
  } else if (!background && !boardOptions && typeof onBoardRefresh === 'function') {
    void Promise.resolve().then(onBoardRefresh).catch(() => {});
  }

  return sanitizeData({
    ...result,
    ...(boardOptions ? { boardRefreshScheduled: !isLocal || !background, boardOutputPath: boardOptions.outPath } : {}),
  });
}

/**
 * Cross-node emergency stop (<= 5s): terminates either a local child process tree
 * or a remote Orca / headless orcad terminal session and records a cancelled event.
 */
export async function stopPeerTask({
  ledger = null,
  stateDir = DEFAULT_LEDGER_DIR,
  bridgeRunId,
  maxWaitMs = 4500,
  localStoppedStatus = 'cancelled',
  stopDeadline = null,
  automaticCleanup = false,
  peersFile = null,
  pluginDir = null,
  pluginStateDir = null,
  orcaBin = null,
} = {}) {
  const started = Date.now();
  const maxBudget = Math.min(Math.max(Number(maxWaitMs) || 4500, 1000), 4800);
  const deadline = stopDeadline ?? (started + maxBudget);
  if (Date.now() >= deadline) return { ok: false, stopped: false, errorCode: 'STOP_TIMEOUT', bridgeRunId };
  const activeLedger = ledger || new RunLedger(stateDir);
  if (!bridgeRunId) {
    return { ok: false, errorCode: 'INVALID_RUN_ID', error: 'bridgeRunId (or run) is required.' };
  }

  let record = activeLedger.get(bridgeRunId);
  if (Date.now() >= deadline) return { ok: false, stopped: false, errorCode: 'STOP_TIMEOUT', bridgeRunId };
  if (!record) {
    return { ok: false, errorCode: 'RUN_NOT_FOUND', error: `Run "${bridgeRunId}" not found.` };
  }

  const budgetMs = Math.max(0, deadline - started);
  const commandDeadline = deadline - 150;
  if (!budgetMs) return { ok: false, stopped: false, errorCode: 'STOP_TIMEOUT', bridgeRunId };

  if (!record.terminalHandle && !record.peerBinding && (!record.node || record.node === 'local')) {
    const local = await cancelUnifiedRun(activeLedger, bridgeRunId, budgetMs, localStoppedStatus, deadline);
    return sanitizeData({ ...local, node: 'local', credentialsRedacted: true });
  }

  let boundConnection;
  const resolveConnection = async () => {
    if (!boundConnection) {
      if (Date.now() >= commandDeadline) throw new SecurityError('Stop deadline expired before peer discovery.', 'STOP_TIMEOUT');
      const candidate = await resolvePeerConnection(record.node, {
        peersFile, pluginDir, pluginStateDir, orcaBin, skipWorkspaceProbe: true,
        boundEnvironmentId: record.environmentId,
        boundCustomPeer: record.peerSource === 'custom-peer',
        probeTimeoutMs: Math.max(1, Math.min(1200, commandDeadline - Date.now())),
      });
      if (!record.peerBinding || remotePeerBinding(candidate) !== record.peerBinding) {
        throw new SecurityError('The peer connection no longer matches the dispatch binding.', 'PEER_BINDING_MISMATCH');
      }
      boundConnection = candidate;
    }
    return boundConnection;
  };
  const createAbandoned = record.terminalCreateUncertain ||
    !isProcessAlive(record.terminalCreateOwnerPid) || Date.now() >= record.terminalCreateExpiresAt;
  if (!record.terminalHandle && record.terminalCreatePending && createAbandoned && record.terminalTitle) {
    const peer = await resolveConnection();
    const baseArgs = peer.orcaEnvironment ? ['--environment', peer.environmentId] : [];
    const env = peer.pairingCode ? { ORCA_PAIRING_CODE: peer.pairingCode } : null;
    const remaining = commandDeadline - Date.now();
    if (remaining > 0) {
      const list = await execOrcaJson(peer.orcaBin, baseArgs, ['terminal', 'list', '--json'], {
        env, timeoutMs: Math.min(1200, remaining),
      });
      const terminals = readTerminalRows(list);
      const matches = terminals ? terminals.filter((item) => item.title === record.terminalTitle) : [];
      const recovered = matches.length === 1 ? (matches[0].handle || matches[0].id) : null;
      if (recovered) {
        record = activeLedger.update(bridgeRunId, (cur) => {
          if (!cur?.terminalCreatePending || cur.terminalTitle !== record.terminalTitle ||
              cur.terminalHandle || cur.peerBinding !== record.peerBinding ||
              cur.terminalCreateLeaseId !== record.terminalCreateLeaseId ||
              cur.terminalCreateOwnerPid !== record.terminalCreateOwnerPid ||
              cur.terminalCreateExpiresAt !== record.terminalCreateExpiresAt ||
              (!cur.terminalCreateUncertain && isProcessAlive(cur.terminalCreateOwnerPid) &&
                Date.now() < cur.terminalCreateExpiresAt)) return null;
          return {
            terminalHandle: recovered, terminalCreatePending: false, terminalCreateUncertain: false,
            ...(!automaticCleanup ? { stopRequested: true } : {}),
          };
        }, { allowOverwriteTerminal: true, deadline });
      }
    }
  }

  // Close the terminal that owns the dispatched command.
  if (record.terminalHandle) {
    if (Date.now() >= commandDeadline) return { ok: false, stopped: false, errorCode: 'STOP_TIMEOUT', bridgeRunId };
    const peerConn = await resolveConnection();
    const preserveOutcome = automaticCleanup && !hasStopIntent(record) ||
      TERMINAL_RUN_STATUSES.has(record.status) && !hasStopIntent(record);
    const authority = claimTerminalCleanup(activeLedger, bridgeRunId, record, deadline, !preserveOutcome);
    if (!authority.cleanupId) {
      const verified = sameRemoteTarget(authority.record, record) && authority.record.terminalClosed === true;
      return sanitizeData({ ok: verified, stopped: verified, pending: !verified, bridgeRunId, status: authority.record?.status });
    }
    const resolvedOrca = peerConn.orcaBin || resolveOrcaBin({ orcaBin });
    const baseArgs = peerConn.orcaEnvironment ? ['--environment', peerConn.environmentId] : [];
    const env = peerConn.pairingCode ? { ORCA_PAIRING_CODE: peerConn.pairingCode } : null;

    const stopCommand = (args, maxMs) => {
      const remaining = commandDeadline - Date.now();
      if (remaining <= 0) return { ok: false };
      return execOrcaJson(resolvedOrca, baseArgs, args, { env, timeoutMs: Math.min(maxMs, remaining) });
    };

    await stopCommand(['terminal', 'send', '--terminal', record.terminalHandle, '--interrupt', '--json'], 700);
    const closeRes = await stopCommand(
      ['terminal', 'close', '--terminal', record.terminalHandle, '--json'],
      2300
    );
    const closeOk = closeRes.ok && closeRes.data?.ok === true;

    // Confirm terminal is no longer running (fail closed if BOTH close and list fail!)
    let stillRunning = null;
    const listRes = await stopCommand(['terminal', 'list', '--json'], 1200);
    const terminalRows = readTerminalRows(listRes);
    const listOk = Boolean(terminalRows);
    if (terminalRows) stillRunning = !remoteTerminalClosed(terminalRows, record.terminalHandle);

    // If terminal list succeeded, trust its live state (never override an explicitly still-running handle!)
    const stopped = listOk ? stillRunning === false : Boolean(listRes.transportFailed && closeOk && closeRes.data?.result?.closed === true);
    const elapsedMs = Date.now() - started;

    const recorder = createEventRecorder(record.events || []);
    recorder.push(stopped ? preserveOutcome ? 'progress' : 'cancelled' : 'failed', {
      node: record.node,
      terminalHandle: record.terminalHandle,
      elapsedMs,
      closeOk,
      listOk,
      stillRunning,
      reason: stopped ? 'remote_terminal_closed' : 'remote_stop_unverified_or_failed',
    });

    let committed = false;
    const updated = activeLedger.update(
      bridgeRunId,
      (cur) => {
        if (!sameRemoteTarget(cur, record) || cur.cleanupLeaseId !== authority.cleanupId) return null;
        committed = true;
        return {
        ...cur,
        status: preserveOutcome && !hasStopIntent(cur) ? cur.status : stopped ? 'cancelled' : 'stop_failed',
        terminalClosed: stopped,
        cleanupLeaseExpiresAt: null,
        stoppedAt: new Date().toISOString(),
        stopElapsedMs: elapsedMs,
        stopSignal: 'ORCA_TERMINAL_CLOSE',
        events: recorder.list(),
        };
      },
      { allowOverwriteTerminal: true, deadline }
    );

    if (!committed) return { ok: false, stopped: false, errorCode: 'STOP_TARGET_CHANGED', bridgeRunId };

    return sanitizeData({
      ok: stopped,
      bridgeRunId,
      node: record.node,
      terminalHandle: record.terminalHandle,
      stopped,
      elapsedMs,
      signal: 'ORCA_TERMINAL_CLOSE',
      status: updated.status,
      events: updated.events,
      credentialsRedacted: true,
    });
  }

  // The dispatcher may already have sent a create with no handle returned yet.
  if (record.terminalCreatePending || !TERMINAL_RUN_STATUSES.has(String(record.status || ''))) {
    let racedHandleOrPid = null;
    let pending = false;
    const updated = activeLedger.update(
      bridgeRunId,
      (cur) => {
        if (!cur) return null;
        if (cur.terminalHandle || cur.pid) {
          racedHandleOrPid = cur;
          return null;
        }
        if (cur.terminalCreatePending) {
          pending = true;
          return automaticCleanup ? null : { status: 'stopping', stopRequested: true };
        }
        if (TERMINAL_RUN_STATUSES.has(String(cur.status || ''))) return null;
        const recorder = createEventRecorder(cur.events || []);
        recorder.push('cancelled', { node: cur.node, reason: 'cancelled_before_launch' });
        return {
          status: 'cancelled',
          stopRequested: true,
          stoppedAt: new Date().toISOString(),
          stopElapsedMs: Date.now() - started,
          stopSignal: 'CANCELLED_BEFORE_LAUNCH',
          events: recorder.list(),
        };
      },
      { allowOverwriteTerminal: true, deadline }
    );
    if (pending) {
      return sanitizeData({
        ok: false, stopped: false, pending: true, bridgeRunId,
        errorCode: updated.terminalCreateUncertain ? 'REMOTE_CREATE_UNCONFIRMED' : 'REMOTE_CREATE_IN_PROGRESS',
        status: updated.status,
      });
    }
    // If a concurrent dispatcher published a PID or terminalHandle right before our lock, re-enter stopPeerTask to kill it
    if (racedHandleOrPid) {
      return await stopPeerTask({
        ledger: activeLedger,
        stateDir,
        bridgeRunId,
        maxWaitMs: Math.max(500, budgetMs - (Date.now() - started)),
        stopDeadline: deadline,
        localStoppedStatus,
        peersFile,
        pluginDir,
        pluginStateDir,
        orcaBin,
      });
    }
    return sanitizeData({
      ok: true,
      bridgeRunId,
      node: updated.node || record.node || 'local',
      stopped: true,
      elapsedMs: Date.now() - started,
      signal: 'CANCELLED_BEFORE_LAUNCH',
      status: updated.status,
      events: updated.events || [],
      credentialsRedacted: true,
    });
  }

  return sanitizeData({
    ok: true,
    bridgeRunId,
    node: record.node || 'local',
    stopped: true,
    elapsedMs: Date.now() - started,
    signal: 'ALREADY_TERMINATED',
    status: record.status || 'completed',
    events: record.events || [],
    credentialsRedacted: true,
  });
}
