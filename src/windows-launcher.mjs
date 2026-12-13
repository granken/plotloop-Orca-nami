import fs from 'node:fs';
import path from 'node:path';
import { encodeWindowsBatchPath } from './security.mjs';

const MARKER = 'nami-orca-bridge-managed-wrapper';
const psLiteral = (value) => "'" + value.replace(/'/g, "''") + "'";

export function renderWindowsLauncher(source) {
  const node = psLiteral(fs.realpathSync(process.execPath));
  const entry = psLiteral(path.resolve(source));
  return '\ufeff' + [
    '# ' + MARKER,
    '$ErrorActionPreference = "Stop"',
    '$node = ' + node,
    '$entry = ' + entry,
    'function ConvertTo-NativeArgument([string]$Value) {',
    '  $Value = $Value -replace \'(\\\\*)"\', \'$1$1\\"\' -replace \'(\\\\+)$\', \'$1$1\'',
    "  '\"' + $Value + '\"'",
    '}',
    '$start = [Diagnostics.ProcessStartInfo]::new()',
    '$start.FileName = $node',
    '$start.UseShellExecute = $false',
    '$start.WorkingDirectory = $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.Path',
    '$nativeArgs = @($entry) + $args',
    '$start.Arguments = ($nativeArgs | ForEach-Object { ConvertTo-NativeArgument $_ }) -join " "',
    '$child = [Diagnostics.Process]::Start($start)',
    'try { $child.WaitForExit(); exit $child.ExitCode }',
    'finally { $child.Dispose() }',
    '',
  ].join('\r\n');
}

export function isManagedWindowsLauncher(content, source, destination) {
  const resolved = path.resolve(source);
  if (/\.cmd$/i.test(destination)) {
    const expected = `@echo off\r\nsetlocal DisableDelayedExpansion\r\nrem ${MARKER}\r\nnode "${encodeWindowsBatchPath(resolved)}" %*\r\n`;
    return content === expected;
  }
  return /\.ps1$/i.test(destination) && content.includes('# ' + MARKER + '\r\n') &&
    content.includes('$entry = ' + psLiteral(resolved) + '\r\n');
}
