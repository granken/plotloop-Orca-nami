import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { checkHardDeny } from './security.mjs';

const config = JSON.parse(fs.readFileSync(0, 'utf8'));
const { rootBinding, deadline, maxFiles, maxBytes } = config;
const files = Object.create(null);
const dirs = Object.create(null);
const skipped = new Set();
const excludedPaths = [];
const buffer = Buffer.allocUnsafe(65536);
let count = 0;
let totalBytes = 0;

const identity = (stat) => `${stat.dev}:${stat.ino}`;
function assertDirectory(expected, absolute) {
  if (Date.now() >= deadline) throw new Error('snapshot_deadline_exceeded');
  if (identity(fs.statSync('.')) !== expected || fs.realpathSync('.') !== absolute) {
    throw new Error('workspace_identity_changed');
  }
}

function hashFile(name, stat, parentIdentity, directory) {
  // The child process's current directory is a kernel-held directory anchor.
  // Never open a symlink or wait for a substituted FIFO to produce data.
  const fd = fs.openSync(name, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
    assertDirectory(parentIdentity, directory);
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || identity(opened) !== identity(stat) ||
        identity(fs.lstatSync(name)) !== identity(opened) || fs.realpathSync(name) !== path.join(directory, name)) {
      throw new Error('snapshot_file_identity_changed');
    }
    const digest = crypto.createHash('sha256');
    let bytes = 0;
    for (;;) {
      if (Date.now() >= deadline) throw new Error('snapshot_deadline_exceeded');
      const remaining = maxBytes - totalBytes;
      if (remaining <= 0) throw new Error('snapshot_byte_limit_exceeded');
      const read = fs.readSync(fd, buffer, 0, Math.min(buffer.length, remaining), null);
      if (!read) break;
      bytes += read;
      totalBytes += read;
      digest.update(buffer.subarray(0, read));
    }
    const finished = fs.fstatSync(fd);
    if (bytes !== opened.size || finished.nlink !== 1 || opened.ctimeMs !== finished.ctimeMs ||
        opened.mtimeMs !== finished.mtimeMs || identity(fs.lstatSync(name)) !== identity(opened)) {
      throw new Error('snapshot_file_identity_changed');
    }
    assertDirectory(parentIdentity, directory);
    return { bytes, sha256: digest.digest('hex'), mode: opened.mode & 0o7777 };
  } finally { fs.closeSync(fd); }
}

function walk(relative, directory, expected, depth) {
  assertDirectory(expected, directory);
  if (depth > 64) throw new Error('snapshot_depth_limit_exceeded');
  const entries = fs.opendirSync('.');
  try {
    let item;
    while ((item = entries.readSync())) {
      assertDirectory(expected, directory);
      if (++count > maxFiles) throw new Error('max_files_limit_reached');
      const childRelative = relative ? relative + '/' + item.name : item.name;
      if (item.name === '.git' || item.name === 'node_modules') {
        excludedPaths.push(childRelative);
        continue;
      }
      try { checkHardDeny(path.join(directory, item.name)); }
      catch (error) {
        if (!error?.code?.startsWith('SENSITIVE_')) throw error;
        excludedPaths.push(childRelative);
        continue;
      }
      let stat;
      try { stat = fs.lstatSync(item.name); }
      catch { skipped.add('unreadable_entry'); continue; }
      if (stat.isSymbolicLink()) {
        skipped.add('symlink_skipped');
      } else if (stat.isDirectory()) {
        const child = path.join(directory, item.name);
        process.chdir(item.name);
        walk(childRelative, child, identity(stat), depth + 1);
        process.chdir('..');
        assertDirectory(expected, directory);
        dirs[childRelative] = { mode: stat.mode & 0o7777 };
      } else if (stat.isFile()) {
        if (stat.nlink !== 1) skipped.add('hardlink_skipped');
        else files[childRelative] = hashFile(item.name, stat, expected, directory);
      } else skipped.add('special_file_skipped');
    }
  } finally { entries.closeSync(); }
  assertDirectory(expected, directory);
}

try {
  const rootIdentity = rootBinding.ancestors[0][1];
  assertDirectory(rootIdentity, rootBinding.root);
  checkHardDeny(rootBinding.root);
  dirs['.'] = { mode: fs.statSync('.').mode & 0o7777 };
  walk('', rootBinding.root, rootIdentity, 0);
  process.stdout.write(JSON.stringify({ files, dirs, skippedReasons: [...skipped], excludedPaths: excludedPaths.sort() }));
} catch (error) {
  const known = /^(workspace_identity_changed|max_files_limit_reached|snapshot_[a-z_]+)$/.test(error?.message || '');
  process.stdout.write(JSON.stringify({ error: known ? error.message : 'unreadable_workspace' }));
}
