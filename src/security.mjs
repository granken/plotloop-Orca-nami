import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_SANDBOX_ROOT = path.resolve(
  process.env.NAMI_ORCA_SANDBOX_ROOT || path.join(os.homedir(), 'Developer', 'nami-orca-bridge-sandbox')
);

export const WINDOWS_NODE_AGENT_PACKAGES = Object.freeze({ codex: '@openai/codex', claude: '@anthropic-ai/claude-code' });

export function encodeWindowsBatchPath(file) {
  if (/["\0\r\n]/.test(file)) throw new SecurityError('Invalid Windows wrapper path.', 'INVALID_WRAPPER_PATH');
  return file.replace(/%/g, '%%');
}

export function protectWindowsState(target, { repair = false, deadline = Infinity } = {}) {
  if (process.platform !== 'win32') return;
  const resolved = path.resolve(target);
  const stat = fs.lstatSync(resolved, { throwIfNoEntry: false });
  if (!stat) return;
  if (stat.isSymbolicLink() || fs.realpathSync(resolved).toLowerCase() !== resolved.toLowerCase()) {
    throw new SecurityError('Windows private state must use a physical local path.', 'STATE_ACL_UNSAFE');
  }
  const script = `
$ErrorActionPreference = 'Stop'
$target = $env:NAMI_ORCA_ACL_TARGET
$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sidType = [System.Security.Principal.SecurityIdentifier]
$allowed = @($owner.Value, 'S-1-5-18')
$acl = Get-Acl -LiteralPath $target
if ($acl.GetOwner($sidType).Value -ne $owner.Value) { throw 'STATE_ACL_OWNER_MISMATCH' }
if ($env:NAMI_ORCA_ACL_REPAIR -eq '1') {
  $entry = Get-Item -LiteralPath $target -Force
  if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw 'STATE_ACL_REPARSE_POINT' }
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($rule in $acl.GetAccessRules($true, $false, $sidType)) { $acl.RemoveAccessRuleSpecific($rule) }
  $inherit = if ($entry.PSIsContainer) { [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit' } else { [System.Security.AccessControl.InheritanceFlags]::None }
  foreach ($value in ($allowed | Select-Object -Unique)) {
    $sid = [System.Security.Principal.SecurityIdentifier]::new($value)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, 'None', 'Allow')
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $target -AclObject $acl
  $acl = Get-Acl -LiteralPath $target
}
foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
  if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $allowed) { throw 'STATE_ACL_NOT_PRIVATE' }
}
`;
  const shell = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const timeout = Math.min(5000, deadline - Date.now());
  if (timeout <= 0) throw new SecurityError('Windows state verification deadline expired.', 'STOP_TIMEOUT');
  try {
    execFileSync(shell, ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], {
      env: { ...process.env, NAMI_ORCA_ACL_TARGET: resolved, NAMI_ORCA_ACL_REPAIR: repair ? '1' : '0' },
      stdio: 'ignore', windowsHide: true, timeout,
    });
  } catch {
    throw new SecurityError('Unable to verify private Windows state permissions.', 'STATE_ACL_UNSAFE');
  }
}

export function openPrivateDirectory(directory, { create = false } = {}) {
  const requested = path.resolve(directory);
  const invalid = () => new SecurityError('State requires a private, owned physical directory.', 'STATE_DIR_UNSAFE');
  const present = fs.lstatSync(requested, { throwIfNoEntry: false });
  if (!present && !create) return null;
  if (!present) fs.mkdirSync(requested, { recursive: true, mode: 0o700 });
  const leaf = fs.lstatSync(requested);
  if (!leaf.isDirectory() || leaf.isSymbolicLink()) throw invalid();
  const physical = fs.realpathSync(requested);
  const chain = [];
  const win = process.platform === 'win32';
  const uid = win ? null : process.getuid();
  for (let current = physical; ; current = path.dirname(current)) {
    const stat = fs.lstatSync(current);
    if (!stat.isDirectory() || stat.isSymbolicLink() || (!win && (
      (stat.uid !== uid && stat.uid !== 0) ||
      ((stat.mode & 0o022) !== 0 && !(stat.uid === 0 && (stat.mode & 0o1000) !== 0))
    ))) throw invalid();
    chain.push([current, stat.dev, stat.ino]);
    if (path.dirname(current) === current) break;
  }
  if (win) protectWindowsState(physical, { repair: !present });
  else {
    if (leaf.uid !== uid) throw invalid();
    if (create && (leaf.mode & 0o777) !== 0o700) fs.chmodSync(physical, 0o700);
  }
  const validate = () => {
    if (fs.realpathSync(requested) !== physical || fs.lstatSync(requested).isSymbolicLink()) throw invalid();
    for (const [current, dev, ino] of chain) {
      const stat = fs.lstatSync(current);
      if (!stat.isDirectory() || stat.isSymbolicLink() || stat.dev !== dev || stat.ino !== ino ||
          (!win && ((current === physical && (stat.uid !== uid || (stat.mode & 0o777) !== 0o700)) ||
          (stat.mode & 0o022) !== 0 && !(stat.uid === 0 && (stat.mode & 0o1000) !== 0)))) throw invalid();
    }
  };
  validate();
  return { physical, validate };
}

export function readPrivateStateText(file, directory, { maxBytes = 16 * 1024 * 1024, validateWindowsAcl = false } = {}) {
  if (!directory) return null;
  directory.validate();
  const target = path.join(directory.physical, path.basename(file));
  const win = process.platform === "win32";
  const invalid = () => new SecurityError("State file identity or permissions could not be verified.", "STATE_FILE_UNSAFE");
  const allowed = (stat) => stat.isFile() && stat.nlink === 1 && stat.size <= maxBytes &&
    (win || (stat.uid === process.getuid() && (stat.mode & 0o777) === 0o600));
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const before = fs.lstatSync(target, { throwIfNoEntry: false });
    if (!before) return null;
    if (!allowed(before)) throw invalid();
    if (win && validateWindowsAcl) protectWindowsState(target);
    let fd;
    try {
      fd = fs.openSync(target, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
      const opened = fs.fstatSync(fd);
      if (opened.dev !== before.dev || opened.ino !== before.ino || opened.nlink === 0) continue;
      if (!allowed(opened)) throw invalid();
      directory.validate();
      if (fs.realpathSync(target) !== target) throw invalid();
      const bytes = Buffer.alloc(opened.size + 1);
      const length = fs.readSync(fd, bytes, 0, bytes.length, 0);
      const ended = fs.fstatSync(fd);
      directory.validate();
      if (ended.nlink === 0) continue;
      if (length !== opened.size || !allowed(ended) || ended.ctimeMs !== opened.ctimeMs || ended.mtimeMs !== opened.mtimeMs) throw invalid();
      return bytes.toString("utf8", 0, length);
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    } finally { if (fd !== undefined) fs.closeSync(fd); }
  }
  throw new SecurityError("State file was replaced repeatedly during observation.", "STATE_FILE_BUSY");
}

const SENSITIVE_DIR_NAMES = new Set([
  '.ssh',
  '.aws',
  '.gnupg',
  '.xiaona',
  '.namiwork',
  '.secrets',
  '.kube',
  '.docker',
]);

const SENSITIVE_FILE_PATTERNS = [
  /^\.env($|\.)/i,
  /\.key$/i,
  /\.pem$/i,
  /\.p12$/i,
  /\.pfx$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i,
  /credentials/i,
  /secret/i,
  /token\.json$/i,
];

const HARD_DENY_PREFIXES = [
  '/etc',
  '/private/etc',
  '/System',
  '/var/root',
];

export const REMOTE_PROTECTED_DIRECTORY_PATTERN =
  '^(/(private/)?etc|/system|/(private/)?var/root|[a-z]:/windows/(system32|syswow64))(/|$)|' +
  '(^|/)(library/keychains|\\.(ssh|aws|gnupg|xiaona|namiwork|secrets|kube|docker))(/|$)';

export function assertOwnedHtmlDestination(file, marker, { legacy = null, overwrite = false } = {}) {
  if (path.extname(file).toLowerCase() !== '.html') {
    throw new SecurityError('The export destination must be an HTML file.', 'INVALID_HTML_DESTINATION');
  }
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat || overwrite) return;
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
    throw new SecurityError('The export destination must be an owned regular file.', 'UNOWNED_HTML_DESTINATION');
  }
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      throw new SecurityError('The export destination changed during verification.', 'UNOWNED_HTML_DESTINATION');
    }
    const bytes = Buffer.alloc(2048);
    const header = bytes.subarray(0, fs.readSync(fd, bytes)).toString('utf8');
    if (!header.startsWith(marker) && !(legacy && header.startsWith('<!DOCTYPE html>') && header.includes(legacy))) {
      throw new SecurityError('The destination already contains an unrelated file.', 'UNOWNED_HTML_DESTINATION');
    }
  } finally {
    fs.closeSync(fd);
  }
}

const SAFE_METADATA_KEYS = new Set([
  'authenticated',
  'authMethod',
  'authSource',
  'authStatus',
  'stateFileMode',
  'stateDirMode',
  'peersFileMode',
  'secretRedaction',
  'publicRedaction',
  'hasPrivateCredentials',
  'hasPairingCode',
  'pairingCodeRef',
  'pairingCodeConfigured',
  'credentialsRedacted',
  'sha256',
  'beforeSha256',
  'afterSha256',
  'artifactSha256Short',
  'sha256Short',
  'aggregateSha256',
  'requestedModel',
  'actualModel',
  'fallbackUsed',
  'zeroDegradation',
  'leakedSecrets',
  'key',
]);

const SENSITIVE_OBJECT_KEY_RX =
  /(^pairing$|^pairingCode$|^pairingUrl$|^privateCredentials$|^rawReadiness$|^cookie$|^cookies$|^set-cookie$|^authorization$|^password$|^passwd$|^secret$|^apiKey$|^api_key$|^accessToken$|^refreshToken$|^authToken$|^privateKey$|^private_key$|token|secret|password|passwd|credential|apikey|api_key|bearer|cookie|jwt|nonce|pairing)/i;

export const ALLOWED_DISPATCH_TARGETS = ['namiwork', 'codex', 'claude', 'antigravity', 'cursor'];
const TEST_DISPATCH_TARGETS = ['sleep-test', 'mock-stream-test'];

export class SecurityError extends Error {
  constructor(message, code = 'PATH_DENIED', details = {}) {
    super(message);
    this.name = 'SecurityError';
    this.code = code;
    this.details = details;
  }
}

/**
 * Resolve the canonical realpath of a target path even if leaf segments do not exist yet,
 * by resolving the deepest existing ancestor via fs.realpathSync so symlink escapes are always caught.
 */
export function resolveCanonicalPath(inputPath, baseDir = process.cwd()) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new SecurityError('Path must be a non-empty string.', 'INVALID_PATH');
  }
  const expanded = inputPath.startsWith('~/')
    ? path.join(os.homedir(), inputPath.slice(2))
    : inputPath === '~'
      ? os.homedir()
      : inputPath;

  const abs = path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(baseDir, expanded);

  // Walk upward until we hit an existing filesystem node and resolve all symlinks on that prefix.
  const trailing = [];
  let cursor = abs;
  while (true) {
    if (fs.existsSync(cursor)) {
      const realAncestor = fs.realpathSync(cursor);
      return trailing.length ? path.join(realAncestor, ...trailing.reverse()) : realAncestor;
    }
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return abs;
    }
    trailing.push(path.basename(cursor));
    cursor = parent;
  }
}

export function getAllowlistRoots(explicitRoots) {
  const raw = Array.isArray(explicitRoots) && explicitRoots.length > 0
    ? explicitRoots
    : process.env.NAMI_ORCA_ALLOWLIST
      ? process.env.NAMI_ORCA_ALLOWLIST.split(path.delimiter).map((s) => s.trim()).filter(Boolean)
      : [DEFAULT_SANDBOX_ROOT];

  return raw.map((root) => {
    const expanded = root.startsWith('~/') ? path.join(os.homedir(), root.slice(2)) : root;
    const abs = path.resolve(expanded);
    return fs.existsSync(abs) ? fs.realpathSync(abs) : abs;
  });
}

function isSubPath(target, root) {
  const rel = path.relative(root, target);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

export function checkHardDeny(candidatePath) {
  const home = os.homedir();
  const realHome = fs.existsSync(home) ? fs.realpathSync(home) : home;

  const hardRoots = [
    ...HARD_DENY_PREFIXES,
    path.join(home, '.ssh'),
    path.join(realHome, '.ssh'),
    path.join(home, '.aws'),
    path.join(realHome, '.aws'),
    path.join(home, '.gnupg'),
    path.join(realHome, '.gnupg'),
    path.join(home, '.xiaona'),
    path.join(realHome, '.xiaona'),
    path.join(home, '.namiwork'),
    path.join(realHome, '.namiwork'),
    path.join(home, 'Library', 'Keychains'),
    path.join(realHome, 'Library', 'Keychains'),
  ];

  for (const denied of hardRoots) {
    if (isSubPath(candidatePath, denied)) {
      throw new SecurityError(
        `Access denied: target resolves into protected location (${path.basename(denied) || denied}).`,
        'SENSITIVE_PATH_DENIED',
        { rule: denied }
      );
    }
  }

  const segments = candidatePath.split(path.sep).filter(Boolean);
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (SENSITIVE_DIR_NAMES.has(seg.toLowerCase())) {
      throw new SecurityError(
        `Access denied: path contains protected directory segment "${seg}".`,
        'SENSITIVE_SEGMENT_DENIED',
        { segment: seg }
      );
    }
    const isLeaf = i === segments.length - 1;
    if (isLeaf) {
      for (const rx of SENSITIVE_FILE_PATTERNS) {
        if (rx.test(seg)) {
          throw new SecurityError(
            `Access denied: filename "${seg}" matches protected secret pattern.`,
            'SENSITIVE_FILE_DENIED',
            { filename: seg }
          );
        }
      }
      if (seg === 'config.json' && segments.some((s) => s.startsWith('.'))) {
        throw new SecurityError(
          'Access denied: hidden dot-directory config.json is protected.',
          'SENSITIVE_CONFIG_DENIED',
          { filename: seg }
        );
      }
    }
  }
}

/**
 * Validate a workspace or artifact path against both the hard deny-list and canonical realpath allowlist.
 * Never creates or modifies the target path.
 */
export function assertSafePath(inputPath, { allowlistRoots, baseDir = process.cwd(), requireExists = false } = {}) {
  if (typeof inputPath !== 'string' || !inputPath.trim()) {
    throw new SecurityError('Target path is required.', 'INVALID_PATH');
  }
  if (inputPath.includes('\0')) {
    throw new SecurityError('Null byte in path is forbidden.', 'INVALID_PATH');
  }

  // Check raw expanded path first so even nonexistent sensitive targets fail immediately.
  const expanded = inputPath.startsWith('~/')
    ? path.join(os.homedir(), inputPath.slice(2))
    : path.isAbsolute(inputPath)
      ? path.normalize(inputPath)
      : path.resolve(baseDir, inputPath);
  checkHardDeny(expanded);

  const canonical = resolveCanonicalPath(inputPath, baseDir);
  checkHardDeny(canonical);

  const roots = getAllowlistRoots(allowlistRoots);
  const allowed = roots.some((root) => isSubPath(canonical, root));
  if (!allowed) {
    throw new SecurityError(
      `Access denied: canonical path "${canonical}" is outside allowed workspace roots.`,
      'OUTSIDE_ALLOWLIST',
      { canonicalPath: canonical, allowlistRoots: roots }
    );
  }

  if (requireExists && !fs.existsSync(canonical)) {
    throw new SecurityError(`Path does not exist: "${canonical}".`, 'PATH_NOT_FOUND', { canonicalPath: canonical });
  }

  return canonical;
}

/**
 * Assert a relative artifact path stays strictly inside a validated workspace root.
 */
export function assertSafeArtifact(workspaceCanonical, relativeOrAbsArtifact, opts = {}) {
  const realWorkspace = resolveCanonicalPath(workspaceCanonical);
  const target = path.isAbsolute(relativeOrAbsArtifact)
    ? relativeOrAbsArtifact
    : path.join(realWorkspace, relativeOrAbsArtifact);
  const canonical = assertSafePath(target, { ...opts, baseDir: realWorkspace });
  if (!isSubPath(canonical, realWorkspace)) {
    throw new SecurityError(
      `Artifact "${relativeOrAbsArtifact}" escapes workspace root.`,
      'WORKSPACE_ESCAPE',
      { canonicalPath: canonical, workspace: realWorkspace }
    );
  }
  return canonical;
}

/**
 * Unified secret sanitizer for strings: removes orca://pair URIs, Bearer/Basic auth,
 * API tokens, JWTs, cookies, PEM private keys, .env secrets, and embedded URL credentials.
 */
export function sanitizeString(input) {
  if (typeof input !== 'string' || !input) return input;
  let out = input;

  // 1. PEM private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    '[REDACTED_PRIVATE_KEY]'
  );

  // 2. Orca pairing codes / URIs (any query or hash)
  out = out.replace(/orca:\/\/pair[^\s"'<>)\]}]+/gi, '[REDACTED_ORCA_PAIR]');

  // 3. Embedded credentials in URLs (http/https/ws/wss/ssh/postgres/redis/etc.)
  out = out.replace(
    /([a-z][a-z0-9+.-]*:\/\/)([^:@/\s"'<>]+):([^@/\s"'<>]+)@/gi,
    '$1[REDACTED]@'
  );

  // 4. Sensitive query or fragment parameters in any URL (including private IPs 10.x / 172.16-31.x / 192.168.x / 127.0.0.1)
  out = out.replace(
    /([?&#](?:token|access_token|refresh_token|secret|apikey|api_key|key|password|passwd|code|pairing|auth|sig|signature|cookie|session|jwt|nonce)=)([^&#\s"'<>]+)/gi,
    '$1[REDACTED]'
  );

  // 5. Authorization headers (Bearer / Basic / Token)
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]');
  out = out.replace(/\b(Authorization\s*:\s*)([^\r\n"']+)/gi, '$1[REDACTED]');

  // 6. Cookie / Set-Cookie headers
  out = out.replace(/\b((?:Set-)?Cookie\s*[:=]\s*)([^\r\n]+)/gi, '$1[REDACTED]');

  // 7. Known API key / token formats & JWTs
  out = out.replace(/\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_TOKEN]');
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    '[REDACTED_JWT]'
  );

  // 8. .env-style secret assignments (KEY=value)
  out = out.replace(
    /\b([A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|COOKIE|AUTH_KEY|PAIRING_CODE|DSN)[A-Z0-9_]*)\s*=\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'#;,]+)/g,
    '$1=[REDACTED]'
  );

  // 9. Inline key=value or key: value for password/token/secret/cookie in logs
  out = out.replace(
    /\b(ORCA_PAIRING_CODE|pairing_?code|api_?key|access_?token|refresh_?token|client_?secret|password|passwd)\s*[:=]\s*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'#,;]+)/gi,
    '$1=[REDACTED]'
  );

  return out;
}

/**
 * Recursively sanitize any JSON-serializable object/array/primitive before output,
 * logging, ledger persistence, or HTML rendering.
 */
export function sanitizeData(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') return sanitizeString(value);
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);

  try {
    if (Array.isArray(value)) return value.map((item) => sanitizeData(item, seen));
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === '__proto__' || (!SAFE_METADATA_KEYS.has(k) && SENSITIVE_OBJECT_KEY_RX.test(k))) continue;
      out[k] = sanitizeData(v, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Audit a serialized string (JSON, HTML, log) for accidental secret leaks.
 */
export function containsSensitiveLeak(text) {
  if (typeof text !== 'string' || !text) return { leaked: false, reasons: [] };
  const checks = [
    { name: 'orca_pair_uri', rx: /orca:\/\/pair\?/i },
    { name: 'pem_private_key', rx: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
    { name: 'bearer_token', rx: /\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{12,}/i },
    { name: 'openai_style_key', rx: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/ },
    { name: 'github_token', rx: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
    { name: 'aws_access_key', rx: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: 'jwt_token', rx: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
    { name: 'url_embedded_creds', rx: /[a-z][a-z0-9+.-]*:\/\/(?!\[REDACTED\]@)[^:@/\s"'<>]+:[^@/\s"'<>]+@/i },
    {
      name: 'url_secret_query',
      rx: /[?&#](?:token|secret|apikey|api_key|password|passwd|pairing|cookie)=(?!\[REDACTED\])[^&#\s"'<>]{6,}/i,
    },
    {
      name: 'env_secret_line',
      rx: /\b[A-Z][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|CREDENTIAL|PAIRING_CODE)[A-Z0-9_]*[ \t]*=(?![ \t]*\[REDACTED\])[ \t]*(?:"[^"\r\n]{4,}"|'[^'\r\n]{4,}'|[^\s"'#;,]{4,})/,
    },
    { name: 'cookie_header', rx: /\b(?:Set-)?Cookie[ \t]*:(?![ \t]*\[REDACTED\])[ \t]*[^\r\n]{6,}/i },
  ];

  const reasons = [];
  for (const c of checks) {
    if (c.rx.test(text)) reasons.push(c.name);
  }
  return { leaked: reasons.length > 0, reasons };
}

/**
 * Validate peer/node names so they cannot contain traversal or shell injection payloads.
 */
export function assertSafeNodeName(name) {
  if (typeof name !== 'string' || !name.trim()) {
    throw new SecurityError('Node name must be a non-empty string.', 'INVALID_NODE_NAME');
  }
  const trimmed = name.trim();
  if (trimmed.includes('..') || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(trimmed)) {
    throw new SecurityError(
      `Invalid node name "${sanitizeString(trimmed)}": only alphanumeric, dot, underscore, and hyphen allowed.`,
      'INVALID_NODE_NAME',
      { name: sanitizeString(trimmed) }
    );
  }
  return trimmed;
}

/**
 * Validate cross-node dispatch target strictly against the allowlist.
 */
export function assertSafeDispatchTarget(target, { allowTestAgents = false } = {}) {
  const normalized = String(target || '').trim().toLowerCase();
  const aliasMap = {
    'claude-code': 'claude',
    agy: 'antigravity',
    'cursor-agent': 'cursor',
  };
  const canonical = aliasMap[normalized] || normalized;
  const allowed = allowTestAgents
    ? [...ALLOWED_DISPATCH_TARGETS, ...TEST_DISPATCH_TARGETS]
    : ALLOWED_DISPATCH_TARGETS;
  if (!allowed.includes(canonical)) {
    throw new SecurityError(
      `Unsupported dispatch target "${sanitizeString(String(target || ''))}". Allowed: ${ALLOWED_DISPATCH_TARGETS.join(', ')}.`,
      'INVALID_TARGET',
      { target: sanitizeString(String(target || '')) }
    );
  }
  return canonical;
}

/**
 * Validate a working directory for local or remote peer execution.
 * Local paths go through full canonical realpath allowlist verification;
 * remote paths reject null bytes, shell injection metacharacters, traversal, and protected paths.
 */
export function assertSafeRemoteCwd(cwd, { platform = 'darwin', isLocal = false, allowlistRoots = null } = {}) {
  if (typeof cwd !== 'string' || !cwd.trim()) {
    throw new SecurityError('Working directory (cwd) is required.', 'INVALID_PATH');
  }
  if (/[\0\r\n]/.test(cwd)) {
    throw new SecurityError('Control characters or null bytes in cwd are forbidden.', 'COMMAND_INJECTION_BLOCKED');
  }
  if (/[;&|`$<>]/.test(cwd)) {
    throw new SecurityError(
      'Shell metacharacters in working directory path are forbidden.',
      'COMMAND_INJECTION_BLOCKED'
    );
  }

  if (isLocal) {
    return assertSafePath(cwd, allowlistRoots ? { allowlistRoots } : {});
  }

  const segments = cwd.split(/[\\/]+/).filter(Boolean);
  if (segments.includes('..')) {
    throw new SecurityError('Parent directory traversal ("..") is forbidden in remote cwd.', 'PATH_TRAVERSAL_DENIED');
  }

  const lowerCwd = cwd.toLowerCase().replace(/\\/g, '/');
  const remoteHardDeny = [
    '/etc',
    '/private/etc',
    '/system',
    '/var/root',
    'c:/windows/system32',
    'c:/windows/syswow64',
  ];
  for (const denied of remoteHardDeny) {
    if (lowerCwd === denied || lowerCwd.startsWith(`${denied}/`)) {
      throw new SecurityError(`Access denied: remote cwd targets protected system path.`, 'SENSITIVE_PATH_DENIED');
    }
  }

  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (SENSITIVE_DIR_NAMES.has(seg)) {
      throw new SecurityError(
        `Access denied: remote cwd contains protected directory "${seg}".`,
        'SENSITIVE_SEGMENT_DENIED',
        { segment: seg }
      );
    }
    if (i === segments.length - 1) {
      for (const rx of SENSITIVE_FILE_PATTERNS) {
        if (rx.test(seg)) {
          throw new SecurityError(
            `Access denied: remote path leaf "${seg}" matches protected secret pattern.`,
            'SENSITIVE_FILE_DENIED',
            { filename: seg }
          );
        }
      }
    }
  }

  if (platform === 'win32') {
    if (!/^[A-Za-z]:[\\/]/.test(cwd) && !cwd.startsWith('/')) {
      throw new SecurityError('Remote Windows cwd must be an absolute path.', 'INVALID_PATH');
    }
  } else if (!cwd.startsWith('/')) {
    throw new SecurityError('Remote POSIX cwd must be an absolute path.', 'INVALID_PATH');
  }

  return cwd;
}

function assertSafeExecutableToken(bin) {
  if (typeof bin !== 'string' || !bin.trim()) {
    throw new SecurityError('Executable name must be a non-empty string.', 'COMMAND_INJECTION_BLOCKED');
  }
  if (/[\0\r\n;&|`$<>()]/.test(bin)) {
    throw new SecurityError(
      'Executable contains forbidden shell metacharacters.',
      'COMMAND_INJECTION_BLOCKED'
    );
  }
  return bin;
}

/**
 * Safely single-quote one POSIX shell argument so all metacharacters ($, `, ;, |, &, >, <, newlines)
 * are treated strictly as inert literal bytes.
 */
export function encodePosixArg(arg) {
  const str = String(arg ?? '');
  if (str.includes('\0')) {
    throw new SecurityError('Null byte in POSIX argument is forbidden.', 'COMMAND_INJECTION_BLOCKED');
  }
  return `'${str.replace(/'/g, `'\\''`)}'`;
}

/**
 * Encode an argv array into a strictly injection-safe POSIX shell command string.
 */
export function encodePosixCommand(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new SecurityError('argv must be a non-empty array.', 'INVALID_COMMAND');
  }
  assertSafeExecutableToken(argv[0]);
  const parts = argv.map((arg) => encodePosixArg(arg));
  return {
    shell: 'posix',
    argv: argv.map((a) => String(a ?? '')),
    command: parts.join(' '),
  };
}

function encodePowerShellSingleQuoted(arg) {
  const str = String(arg ?? '');
  if (str.includes('\0')) {
    throw new SecurityError('Null byte in PowerShell argument is forbidden.', 'COMMAND_INJECTION_BLOCKED');
  }
  return `'${str.replace(/['\u2018\u2019\u201A\u201B]/g, (ch) => `${ch}${ch}`)}'`;
}

/**
 * Encode an argv array into a UTF-16LE Base64 PowerShell `-EncodedCommand` invocation.
 * Untrusted arguments are NEVER interpolated as PowerShell source: they are serialized as
 * pure UTF-8 JSON inside a Base64 literal ([A-Za-z0-9+/=]) and decoded as data by a fixed script.
 */
export function encodePowerShellCommand(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new SecurityError('argv must be a non-empty array.', 'INVALID_COMMAND');
  }
  assertSafeExecutableToken(argv[0]);
  const [bin, ...rest] = argv.map((a) => String(a ?? ''));
  for (const item of [bin, ...rest]) {
    if (item.includes('\0')) {
      throw new SecurityError('Null byte in PowerShell argument is forbidden.', 'COMMAND_INJECTION_BLOCKED');
    }
  }
  const payloadB64 = Buffer.from(JSON.stringify({ exe: bin, args: rest }), 'utf8').toString('base64');
  const script =
    `$ErrorActionPreference='Stop';` +
    `$p=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${payloadB64}'))|ConvertFrom-Json;` +
    `& $p.exe @($p.args)`;
  const encodedCommand = Buffer.from(script, 'utf16le').toString('base64');
  return {
    shell: 'powershell',
    argv: [bin, ...rest],
    script,
    encodedCommand,
    command: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encodedCommand}`,
  };
}

/**
 * Encode a Windows PowerShell remote dispatch wrapper where cwd, optional allowedRoot,
 * executable, arguments, and per-run exitMarker are all passed strictly as Base64 JSON data.
 * Enforces remote canonical path allowlist and fails closed on Set-Location failure.
 */
export function encodePowerShellDispatchCommand({ cwd, allowedRoot = null, argv, exitMarker, cursorMode = null }) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new SecurityError('argv must be a non-empty array.', 'INVALID_COMMAND');
  }
  assertSafeExecutableToken(argv[0]);
  const [bin, ...rest] = argv.map((a) => String(a ?? ''));
  for (const item of [cwd, allowedRoot || '', exitMarker || '', bin, ...rest]) {
    if (String(item).includes('\0')) {
      throw new SecurityError('Null byte in PowerShell dispatch payload is forbidden.', 'COMMAND_INJECTION_BLOCKED');
    }
  }
  const payloadB64 = Buffer.from(
    JSON.stringify({
      cwd: String(cwd),
      allowedRoot: allowedRoot ? String(allowedRoot) : null,
      exe: bin,
      args: rest,
      exitMarker: String(exitMarker),
      ...(cursorMode ? { cursorMode } : {}),
    }),
    'utf8'
  ).toString('base64');

  const script = [
    `$ErrorActionPreference = 'Stop'`,
    `$p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${payloadB64}')) | ConvertFrom-Json`,
    `function Resolve-PhysicalPath([string]$targetPath) {`,
    `  $resolved = (Resolve-Path -LiteralPath $targetPath -ErrorAction Stop).Path`,
    `  $cur = $resolved`,
    `  while ($cur -and $cur -ne [System.IO.Path]::GetPathRoot($cur)) {`,
    `    $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop`,
    `    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {`,
    `      if ($item.PSObject.Methods.Name -contains 'ResolveLinkTarget') {`,
    `        $tgt = $item.ResolveLinkTarget($true)`,
    `        if ($null -eq $tgt) { throw 'UNRESOLVABLE_REPARSE_POINT' }`,
    `        $suffix = $resolved.Substring($cur.Length)`,
    `        $resolved = $tgt.FullName.TrimEnd('\\','/') + $suffix`,
    `        $cur = $tgt.FullName`,
    `        continue`,
    `      } else {`,
    `        throw 'REPARSE_POINT_NOT_ALLOWED'`,
    `      }`,
    `    }`,
    `    $cur = Split-Path -Parent $cur`,
    `  }`,
    `  return [System.IO.Path]::GetFullPath($resolved).TrimEnd('\\','/')`,
    `}`,
    `try {`,
    `  if (-not $p.allowedRoot) {`,
    `    throw 'REMOTE_WORKSPACE_ROOT_REQUIRED'`,
    `  }`,
    `  $rcwd = Resolve-PhysicalPath $p.cwd`,
    `  $rroot = Resolve-PhysicalPath $p.allowedRoot`,
    `  foreach ($directory in @($rcwd, $rroot)) {`,
    `    if ($directory.Replace([char]92, [char]47) -match '${REMOTE_PROTECTED_DIRECTORY_PATTERN}') { throw 'SENSITIVE_PATH_DENIED' }`,
    `  }`,
    `  if ($rcwd -ne $rroot -and -not $rcwd.StartsWith($rroot + '\\', [System.StringComparison]::OrdinalIgnoreCase) -and -not $rcwd.StartsWith($rroot + '/', [System.StringComparison]::OrdinalIgnoreCase)) {`,
    `    [Console]::Error.WriteLine('REMOTE_WORKSPACE_OUTSIDE_ALLOWED_ROOT')`,
    `    Write-Output ($p.exitMarker + ':126')`,
    `    exit 126`,
    `  }`,
    `  Set-Location -LiteralPath $rcwd -ErrorAction Stop`,
    `} catch {`,
    `  [Console]::Error.WriteLine($_.Exception.Message)`,
    `  Write-Output ($p.exitMarker + ':126')`,
    `  exit 126`,
    `}`,
    `$ec = 0`,
    `try {`,
    `  $applications = @(Get-Command -Name $p.exe -CommandType Application -All -ErrorAction Stop)`,
    `  $exe = ($applications | Where-Object { [System.IO.Path]::GetExtension($_.Source) -eq '.exe' } | Select-Object -First 1).Source`,
    `  $arguments = @($p.args)`,
    `  if (-not $exe -and -not $p.cursorMode) {`,
    `    $cliName = [System.IO.Path]::GetFileNameWithoutExtension($p.exe)`,
    `    $packageName = @{ ${Object.entries(WINDOWS_NODE_AGENT_PACKAGES).map(([agent, name]) => `${agent} = '${name}'`).join('; ')} }[$cliName]`,
    `    if ($packageName) {`,
    `      $prefix = Split-Path -Parent ($applications | Select-Object -First 1).Source`,
    `      $root = Resolve-PhysicalPath (Join-Path (Join-Path $prefix 'node_modules') $packageName)`,
    `      $manifest = Get-Content -LiteralPath (Join-Path $root 'package.json') -Raw | ConvertFrom-Json`,
    `      $entry = if ($manifest.bin -is [string]) { $manifest.bin } else { $manifest.bin.$cliName }`,
    `      if ($manifest.name -ceq $packageName -and $entry -match '\\.(?:[mc]?js)$') {`,
    `        $entryPoint = Resolve-PhysicalPath (Join-Path $root $entry)`,
    `        if (-not $entryPoint.StartsWith($root + [char]92, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'NATIVE_AGENT_EXECUTABLE_REQUIRED' }`,
    `        $exe = (Get-Command -Name 'node.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source`,
    `        $arguments = @($entryPoint) + $arguments`,
    `      }`,
    `    }`,
    `  }`,
    `  if (-not $exe) { throw 'NATIVE_AGENT_EXECUTABLE_REQUIRED' }`,
    `  if ($p.cursorMode) {`,
    `    $help = (& $exe --help 2>&1 | Out-String)`,
    `    function Has-OptionValue([string]$helpText, [string]$option, [string]$value) {`,
    `      $inOption = $false`,
    `      foreach ($line in ($helpText -split '\\r?\\n')) {`,
    `        if ($line -match '^[ \\t]*(?:-[A-Za-z],[ \\t]*)?(--[A-Za-z][A-Za-z-]*)(?:[ =]<[A-Za-z0-9_-]+>)?(?:[ \\t]{2,}.*)?[ \\t]*$') { $inOption = $Matches[1] -ceq $option }`,
    `        elseif ($line -match '^\\s*-\\S' -or $line -notmatch '^[ \\t]+\\S') { $inOption = $false }`,
    `        $choices = $null`,
    `        $valueDeclaration = '(?:choices|values):[ \\t]*([A-Za-z0-9_-]+(?:[ \\t]*[,|][ \\t]*[A-Za-z0-9_-]+)*)'`,
    `        if ($line -match ('^[ \\t]+(?:(?:possible|allowed|valid) )?' + $valueDeclaration + '[ \\t]*$') -or $line -match ('^[ \\t]+(?:[^\\[\\]]|\\[[^\\[\\]]*\\])*\\[(?:possible|allowed|valid) ' + $valueDeclaration + '\\][ \\t]*$')) { $choices = $Matches[1] }`,
    `        if ($inOption -and $choices -and (($choices -split '[^A-Za-z0-9_-]+') -ccontains $value)) { return $true }`,
    `      }`,
    `      return $false`,
    `    }`,
    `    if ($LASTEXITCODE -ne 0 -or $help -notmatch '(?m)^[ \\t]*-p[ \\t]*,[ \\t]*--(?:print|single)(?:[ \\t]*\\[?<[^<>\\r\\n]+>\\]?)?(?:[ \\t]{2,}.*)?[ \\t\\r]*$' -or -not (Has-OptionValue $help '--output-format' 'stream-json') -or ($p.cursorMode -eq 'plan' -and -not (Has-OptionValue $help '--mode' 'plan'))) { throw 'CURSOR_HEADLESS_UNAVAILABLE' }`,
    `  }`,
    `  $psi = New-Object System.Diagnostics.ProcessStartInfo`,
    `  $psi.FileName = $exe`,
    `  $psi.WorkingDirectory = $rcwd`,
    `  $psi.UseShellExecute = $false`,
    `  $quoted = foreach ($arg in $arguments) {`,
    `    '"' + ([regex]::Replace([regex]::Replace([string]$arg, '(\\\\*)"', '$1$1\\"'), '(\\\\+)$', '$1$1')) + '"'`,
    `  }`,
    `  $psi.Arguments = $quoted -join ' '`,
    `  $child = [System.Diagnostics.Process]::Start($psi)`,
    `  try { $child.WaitForExit(); $ec = $child.ExitCode } finally { $child.Dispose() }`,
    `} catch {`,
    `  [Console]::Error.WriteLine($_.Exception.Message)`,
    `  $ec = 1`,
    `}`,
    `Write-Output ''`,
    `Write-Output ($p.exitMarker + ':' + $ec)`,
    `exit $ec`,
  ].join('\n');

  const encodedCommand = Buffer.from(script, 'utf16le').toString('base64');
  return {
    shell: 'powershell',
    argv: [bin, ...rest],
    script,
    encodedCommand,
    command: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encodedCommand}`,
  };
}

/**
 * Re-validate an artifact path inside workspaceRoot and open it with O_NOFOLLOW to prevent
 * post-run symlink-swap TOCTOU escapes. Returns Buffer contents + canonical path.
 */
export function readArtifactSafeNoFollow(artifactPath, workspaceRoot, secOpts = {}, consumeChunk = null) {
  const absWorkspace = path.resolve(workspaceRoot);
  const realWorkspace = fs.realpathSync(absWorkspace);

  // Compute relative path inside workspaceRoot without following symlinks inside the workspace
  let relFromWs;
  if (path.isAbsolute(artifactPath)) {
    const absArt = path.resolve(artifactPath);
    const relFromReal = path.relative(realWorkspace, absArt);
    const relFromAbs = path.relative(absWorkspace, absArt);
    if (!relFromReal.startsWith('..') && !path.isAbsolute(relFromReal)) {
      relFromWs = relFromReal;
    } else if (!relFromAbs.startsWith('..') && !path.isAbsolute(relFromAbs)) {
      relFromWs = relFromAbs;
    } else {
      throw new SecurityError(
        `Artifact "${artifactPath}" escapes workspace root.`,
        'WORKSPACE_ESCAPE',
        { path: absArt }
      );
    }
  } else {
    relFromWs = path.normalize(artifactPath);
    if (relFromWs.startsWith('..') || path.isAbsolute(relFromWs)) {
      throw new SecurityError(
        `Artifact "${artifactPath}" escapes workspace root.`,
        'WORKSPACE_ESCAPE',
        { path: artifactPath }
      );
    }
  }

  const rawTarget = path.join(realWorkspace, relFromWs);
  const relSegments = relFromWs.split(/[\\/]+/).filter((s) => s && s !== '.');
  const identities = [];
  let walkCur = realWorkspace;
  const rootIdentity = fs.lstatSync(realWorkspace);
  identities.push([realWorkspace, rootIdentity]);
  for (const seg of relSegments) {
    walkCur = path.join(walkCur, seg);
    let lst;
    try {
      lst = fs.lstatSync(walkCur);
    } catch (err) {
      if (err?.code === 'ENOENT') throw err;
      throw err;
    }
    if (lst.isSymbolicLink()) {
      throw new SecurityError(
        `Access denied: artifact path component "${seg}" is a symlink (O_NOFOLLOW blocked).`,
        'SYMLINK_ESCAPE_DENIED',
        { path: walkCur }
      );
    }
    identities.push([walkCur, lst]);
  }

  const safePath = assertSafeArtifact(realWorkspace, rawTarget, secOpts);
  const verifyChain = () => {
    if (fs.realpathSync(absWorkspace) !== realWorkspace || fs.realpathSync(safePath) !== safePath) {
      throw new SecurityError('Artifact path changed during verification.', 'TOCTOU_IDENTITY_MISMATCH');
    }
    for (const [entry, previous] of identities) {
      checkHardDeny(entry);
      const next = fs.lstatSync(entry);
      if (next.isSymbolicLink() || next.dev !== previous.dev || next.ino !== previous.ino) {
        throw new SecurityError('Artifact ancestry changed during verification.', 'TOCTOU_IDENTITY_MISMATCH');
      }
    }
  };
  // Open non-blocking + O_NOFOLLOW so FIFOs cannot stall and symlinks cannot be followed
  const openFlags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(safePath, openFlags);
  } catch (err) {
    if (err?.code === 'ELOOP' || err?.code === 'EMLINK') {
      throw new SecurityError(
        `Access denied: artifact "${path.basename(safePath)}" is a symlink (O_NOFOLLOW blocked).`,
        'SYMLINK_ESCAPE_DENIED',
        { path: safePath }
      );
    }
    throw err;
  }
  try {
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile() || fdStat.nlink !== 1) {
      throw new SecurityError(
        `Access denied: artifact "${path.basename(safePath)}" must be a regular file with one link.`,
        'INVALID_ARTIFACT_TYPE',
        { path: safePath }
      );
    }
    const realPost = fs.realpathSync(safePath);
    verifyChain();
    assertSafeArtifact(realWorkspace, realPost, secOpts);
    if (!isSubPath(realPost, realWorkspace)) {
      throw new SecurityError(
        'Access denied: artifact canonical path escaped workspace root.',
        'SYMLINK_ESCAPE_DENIED',
        { path: safePath }
      );
    }
    // Bind containment strictly to the open descriptor without following symlinks on the anchored leaf path
    const pathStat = fs.lstatSync(realPost);
    if (pathStat.isSymbolicLink() || !pathStat.isFile() || fdStat.dev !== pathStat.dev || fdStat.ino !== pathStat.ino) {
      throw new SecurityError(
        'Access denied: artifact descriptor identity changed during verification (TOCTOU blocked).',
        'TOCTOU_IDENTITY_MISMATCH',
        { path: safePath }
      );
    }
    const maxBytes = 512 * 1024 * 1024;
    const deadline = Date.now() + 6500;
    const limitExceeded = () => new SecurityError('Artifact exceeds the read time or byte limit.', 'ARTIFACT_READ_LIMIT');
    if (fdStat.size > maxBytes) throw limitExceeded();
    const buffer = Buffer.allocUnsafe(64 * 1024);
    const chunks = consumeChunk ? null : [];
    let bytes = 0;
    while (true) {
      if (Date.now() >= deadline) throw limitExceeded();
      const count = fs.readSync(fd, buffer, 0, Math.min(buffer.length, maxBytes - bytes + 1), null);
      if (!count) break;
      bytes += count;
      if (bytes > maxBytes) throw limitExceeded();
      const chunk = buffer.subarray(0, count);
      if (consumeChunk) consumeChunk(chunk);
      else chunks.push(Buffer.from(chunk));
    }
    const ended = fs.fstatSync(fd);
    verifyChain();
    assertSafeArtifact(realWorkspace, realPost, secOpts);
    const finalPath = fs.lstatSync(realPost);
    if (bytes !== fdStat.size || ended.nlink !== 1 || fdStat.ctimeMs !== ended.ctimeMs ||
        fdStat.mtimeMs !== ended.mtimeMs || finalPath.isSymbolicLink() || !finalPath.isFile() ||
        finalPath.dev !== ended.dev || finalPath.ino !== ended.ino ||
        fs.realpathSync(safePath) !== realPost) {
      throw new SecurityError('Artifact changed while it was read.', 'TOCTOU_IDENTITY_MISMATCH');
    }
    return { path: realPost, bytes, ...(chunks ? { data: Buffer.concat(chunks, bytes) } : {}) };
  } finally {
    fs.closeSync(fd);
  }
}
