const TERMINAL_HANDLE = /^[A-Za-z0-9:_-]{1,160}$/;

export function rejectedOrcaResponse(error) {
  if (error?.killed || typeof error?.code !== 'number') return null;
  for (const stream of [error.stdout, error.stderr]) {
    try {
      const payload = JSON.parse(String(stream || '').trim());
      if (payload?.ok === false && typeof payload.error?.code === 'string') return payload;
    } catch {}
  }
  return null;
}

function terminalPayload(response) {
  if (response?.ok !== true || response.data?.ok !== true) return null;
  const terminal = response.data.result?.terminal ?? response.data.result;
  if (!terminal || typeof terminal !== 'object' || Array.isArray(terminal)) return null;
  const identifiers = [terminal.handle, terminal.id].filter((value) => value != null);
  if (!identifiers.length || identifiers.some((value) => typeof value !== 'string' || !TERMINAL_HANDLE.test(value))) return null;
  const canonicalHandle = terminal.handle != null ? terminal.handle : null;
  const fallbackId = terminal.handle == null && terminal.id != null ? terminal.id : null;
  return { terminal, identifiers, canonicalHandle, fallbackId };
}

export function readCreatedTerminalHandle(response, expectedTitle = null) {
  const payload = terminalPayload(response);
  if (!payload || (expectedTitle !== null && payload.terminal.title !== expectedTitle)) return null;
  return payload.canonicalHandle ?? payload.fallbackId;
}

export function readBoundTerminal(response, handle, { allowIdOnly = false } = {}) {
  const payload = terminalPayload(response);
  if (!payload ||
      (payload.terminal.status != null && typeof payload.terminal.status !== 'string') ||
      (payload.terminal.exitCode != null && !Number.isSafeInteger(payload.terminal.exitCode))) return null;
  const matchesHandle = payload.canonicalHandle !== null
    ? payload.canonicalHandle === handle
    : allowIdOnly && payload.fallbackId === handle;
  if (!matchesHandle) return null;
  return payload.terminal;
}

export function readTerminalRows(response) {
  const rows = response?.data?.result?.terminals;
  if (!(response?.ok && response.data.ok === true && Array.isArray(rows))) return null;
  const used = new Set();
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) return null;
    const identifiers = new Set([row.handle, row.id].filter((value) => value != null));
    if (!identifiers.size || [...identifiers].some((value) => (
      typeof value !== 'string' || !TERMINAL_HANDLE.test(value) || used.has(value)
    ))) return null;
    if ((row.title != null && typeof row.title !== 'string') ||
        (row.status != null && typeof row.status !== 'string')) return null;
    for (const value of identifiers) used.add(value);
  }
  return rows;
}

export function remoteTerminalClosed(terminals, handle, { allowIdOnly = true } = {}) {
  const match = terminals.find((terminal) => (
    terminal.handle != null
      ? terminal.handle === handle
      : allowIdOnly && terminal.id === handle
  ));
  return !match || ['closed', 'exited', 'stopped'].includes(match.status);
}
