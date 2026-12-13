import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ORCAD_RUNTIME_BIN =
  '/Applications/Orca.app/Contents/Helpers/Orca Agents.app/Contents/MacOS/Orca Agents';
export const ORCAD_ENTRY_SCRIPT =
  '/Applications/Orca.app/Contents/Resources/orcad-template/orcad.js';

export function isWindowsNativeExecutable(file) {
  if (!/\.exe$/i.test(file)) return false;
  let fd;
  try {
    fd = fs.openSync(file, 'r');
    const header = Buffer.alloc(64);
    if (fs.readSync(fd, header, 0, header.length, 0) !== header.length || header.readUInt16LE(0) !== 0x5a4d) return false;
    const peOffset = header.readUInt32LE(60);
    const signature = Buffer.alloc(4);
    return peOffset >= 64 && peOffset <= fs.fstatSync(fd).size - signature.length &&
      fs.readSync(fd, signature, 0, signature.length, peOffset) === signature.length &&
      signature.readUInt32LE(0) === 0x00004550;
  } catch { return false; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
}

function orcaResourceDirectories() {
  const env = process.env;
  const roots = [env.ORCA_APP_RESOURCES_DIR];
  if (process.platform === 'darwin') roots.push('/Applications/Orca.app/Contents/Resources', path.join(os.homedir(), 'Applications', 'Orca.app', 'Contents', 'Resources'));
  else if (process.platform === 'linux') roots.push(env.APPDIR && path.join(env.APPDIR, 'resources'), '/opt/Orca/resources', '/usr/lib/orca-ide/resources');
  else if (process.platform === 'win32') {
    for (const folder of [env.LOCALAPPDATA && path.join(env.LOCALAPPDATA, 'Programs'), env.ProgramFiles, env['ProgramFiles(x86)']]) {
      if (folder) roots.push(path.join(folder, 'Orca', 'resources'));
    }
  }
  const cli = process.platform === 'linux' ? 'orca-ide' : process.platform === 'win32' ? 'orca.exe' : 'orca';
  for (const dir of (env.PATH || '').split(path.delimiter).filter(path.isAbsolute)) {
    try {
      const binDir = path.dirname(fs.realpathSync(path.join(dir, cli)));
      const resources = path.dirname(binDir);
      if (path.basename(binDir).toLowerCase() === 'bin' && path.basename(resources).toLowerCase() === 'resources') roots.push(resources);
    } catch {}
  }
  return [...new Set(roots.filter(Boolean).map((directory) => path.resolve(directory)))];
}

export function discoverHeadlessRuntime() {
  for (const directory of orcaResourceDirectories()) {
    const template = path.join(directory, 'orcad-template');
    const targets = path.join(template, 'targets');
    const target = `${process.platform}-${process.arch}`;
    const executable = process.platform === 'win32' ? 'orcad.exe' : 'orcad';
    const libc = process.platform === 'linux' && process.report.getReport().header.glibcVersionRuntime ? 'glibc' : 'musl';
    const slots = process.platform === 'linux' ? [`${target}-${libc}`, target, `${target}-${libc}217`] : [target, `${target}-msvc`];
    const native = [path.join(template, executable), ...slots.map((slot) => path.join(targets, slot, executable))]
      .find((file) => fs.statSync(file, { throwIfNoEntry: false })?.isFile());
    if (native) return { runtimeBin: native, entryScript: null };
    const legacyEntry = path.join(template, 'orcad.js');
    if (fs.statSync(legacyEntry, { throwIfNoEntry: false })?.isFile()) {
      const macHelper = path.join(path.dirname(directory), 'Helpers', 'Orca Agents.app', 'Contents', 'MacOS', 'Orca Agents');
      const runtimeBin = process.platform === 'darwin' && fs.existsSync(macHelper) ? macHelper : process.execPath;
      return { runtimeBin, entryScript: legacyEntry };
    }
  }
  return { runtimeBin: ORCAD_RUNTIME_BIN, entryScript: ORCAD_ENTRY_SCRIPT };
}

export function resolveOrcaBin(options = {}) {
  const name = process.platform === 'win32' ? 'orca.exe' : process.platform === 'linux' ? 'orca-ide' : 'orca';
  const pathCandidates = (process.env.PATH || '').split(path.delimiter).filter(path.isAbsolute).flatMap((directory) => {
    try {
      const candidate = fs.realpathSync(path.join(directory, name));
      const parent = path.dirname(candidate);
      if (process.platform === 'win32' && (path.basename(parent).toLowerCase() !== 'bin' ||
          path.basename(path.dirname(parent)).toLowerCase() !== 'resources')) return [];
      return [candidate];
    } catch { return []; }
  });
  const explicit = options.orcaBin || process.env.ORCA_CLI_COMMAND;
  const candidates = explicit ? [explicit] : [
    ...orcaResourceDirectories().map((directory) => path.join(directory, 'bin', name)),
    ...pathCandidates,
    ...(process.platform === 'darwin' ? ['/usr/local/bin/orca', '/opt/homebrew/bin/orca', path.join(os.homedir(), '.local', 'bin', 'orca')] : []),
  ];
  for (const file of candidates) {
    try {
      if (!file) continue;
      const physical = fs.realpathSync(path.resolve(file));
      if (!fs.statSync(physical).isFile()) continue;
      if (process.platform === 'win32' && !/\.mjs$/i.test(physical) && !isWindowsNativeExecutable(physical)) continue;
      fs.accessSync(physical, process.platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
      return physical;
    } catch {}
  }
  return null;
}
