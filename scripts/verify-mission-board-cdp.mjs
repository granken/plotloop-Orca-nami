#!/usr/bin/env node
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { REPO_ROOT, resolveDefaultMissionBoardPath } from '../src/mission-board.mjs';

const demo = process.argv.includes('--demo');
const input = process.argv.slice(2).find((arg) => arg !== '--demo');
const CHROME_BIN =
  process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const EVIDENCE_DIR = path.resolve(
  process.env.NAMI_ORCA_EVIDENCE_DIR ||
    path.join(
      process.env.ORCA_DRIVER_STATE_DIR || path.join(os.homedir(), '.namiwork', 'plugins', 'orca-driver', 'state'),
      'evidence'
    )
);
const BOARD_HTML = path.resolve(input || process.env.NAMI_ORCA_BOARD_HTML ||
  (demo ? path.join(REPO_ROOT, 'ui', 'mission-board.html') : resolveDefaultMissionBoardPath()));
const DESKTOP_PNG = path.join(EVIDENCE_DIR, 'board_desktop_1280x860.png');
const MOBILE_PNG = path.join(EVIDENCE_DIR, 'board_mobile_390x844.png');
const RESULTS_JSON = path.join(EVIDENCE_DIR, 'board_cdp_results.json');

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * Minimal zero-dependency RFC 6455 WebSocket client over node:http for Node >= 20.0.0
 * (does not depend on experimental global WebSocket).
 */
class MinimalWsClient {
  constructor(wsUrl) {
    this.url = new URL(wsUrl);
    this.socket = null;
    this.buf = Buffer.alloc(0);
    this.fragments = [];
    this.fragmentOpcode = null;
    this.onMessage = null;
    this.onClose = null;
    this.closed = false;
  }

  _notifyClose(reason) {
    if (this.closed) return;
    this.closed = true;
    if (typeof this.onClose === 'function') {
      try {
        this.onClose(reason);
      } catch {
        // ignore
      }
    }
  }

  connect(timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let timer = null;
      const done = (fn, val) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        fn(val);
      };
      const key = crypto.randomBytes(16).toString('base64');
      const req = http.request({
        hostname: this.url.hostname,
        port: Number(this.url.port) || 80,
        path: `${this.url.pathname}${this.url.search}`,
        headers: {
          Connection: 'Upgrade',
          Upgrade: 'websocket',
          'Sec-WebSocket-Version': '13',
          'Sec-WebSocket-Key': key,
        },
      });
      timer = setTimeout(() => {
        try {
          req.destroy();
        } catch {
          // ignore
        }
        done(reject, new Error(`CDP WebSocket upgrade timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      req.on('error', (err) => done(reject, err));
      req.on('response', (res) => {
        res.resume();
        done(reject, new Error(`WebSocket upgrade rejected with HTTP ${res.statusCode}`));
      });
      req.on('upgrade', (_res, socket, head) => {
        this.socket = socket;
        if (head && head.length > 0) this.buf = Buffer.concat([this.buf, head]);
        socket.on('data', (chunk) => {
          this.buf = Buffer.concat([this.buf, chunk]);
          this._drainFrames();
        });
        socket.on('close', () => this._notifyClose(new Error('CDP WebSocket closed')));
        socket.on('error', (err) => this._notifyClose(err));
        this._drainFrames();
        done(resolve);
      });
      req.end();
    });
  }

  _drainFrames() {
    while (this.buf.length >= 2) {
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = Boolean(b0 & 0x80);
      const opcode = b0 & 0x0f;
      const masked = Boolean(b1 & 0x80);
      let payloadLen = b1 & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (this.buf.length < 4) return;
        payloadLen = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buf.length < 10) return;
        payloadLen = Number(this.buf.readBigUInt64BE(2));
        offset = 10;
      }
      const maskBytes = masked ? 4 : 0;
      if (this.buf.length < offset + maskBytes + payloadLen) return;
      let payload = this.buf.subarray(offset + maskBytes, offset + maskBytes + payloadLen);
      if (masked) {
        const mask = this.buf.subarray(offset, offset + 4);
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i += 1) payload[i] ^= mask[i & 3];
      }
      this.buf = this.buf.subarray(offset + maskBytes + payloadLen);
      if (opcode === 0x09) {
        this._sendFrame(0x0a, payload);
      } else if (opcode === 0x08) {
        this.close();
      } else if (opcode === 0x01) {
        if (fin) {
          this.fragments = [];
          this.fragmentOpcode = null;
          if (typeof this.onMessage === 'function') this.onMessage(payload.toString('utf8'));
        } else {
          this.fragments = [Buffer.from(payload)];
          this.fragmentOpcode = 0x01;
        }
      } else if (opcode === 0x00 && this.fragmentOpcode === 0x01) {
        this.fragments.push(Buffer.from(payload));
        if (fin) {
          const assembled = Buffer.concat(this.fragments).toString('utf8');
          this.fragments = [];
          this.fragmentOpcode = null;
          if (typeof this.onMessage === 'function') this.onMessage(assembled);
        }
      }
    }
  }

  _sendFrame(opcode, payloadBuf) {
    if (!this.socket || this.socket.destroyed) return;
    const len = payloadBuf.length;
    const mask = crypto.randomBytes(4);
    let header;
    if (len < 126) {
      header = Buffer.alloc(6);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | len;
      mask.copy(header, 2);
    } else if (len < 65536) {
      header = Buffer.alloc(8);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(len, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.alloc(14);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(len), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i += 1) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.socket.write(Buffer.concat([header, masked]));
  }

  send(text) {
    this._sendFrame(0x01, Buffer.from(String(text), 'utf8'));
  }

  close() {
    this._notifyClose(new Error('CDP WebSocket closed locally'));
    try {
      this.socket?.end();
      this.socket?.destroy();
    } catch {
      // ignore
    }
  }
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  _rejectAllPending(err) {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.rej(err);
      this.pending.delete(id);
    }
  }

  async connect() {
    const ws = new MinimalWsClient(this.wsUrl);
    this.ws = ws;
    ws.onClose = (err) => this._rejectAllPending(err || new Error('CDP connection closed'));
    ws.onMessage = (data) => {
      const msg = JSON.parse(String(data));
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { res, rej, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message || JSON.stringify(msg.error)));
        else res(msg.result);
      } else if (msg.method) {
        const arr = this.listeners.get(msg.method) || [];
        for (const fn of arr) {
          try {
            fn(msg.params);
          } catch {
            // ignore listener errors
          }
        }
      }
    };
    await ws.connect();
  }

  on(method, fn) {
    const arr = this.listeners.get(method) || [];
    arr.push(fn);
    this.listeners.set(method, arr);
  }

  send(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((res, rej) => {
      if (!this.ws || this.ws.closed) {
        rej(new Error(`Cannot send CDP method "${method}": WebSocket is closed`));
        return;
      }
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          rej(new Error(`CDP method "${method}" timed out after ${timeoutMs}ms`));
        }
      }, timeoutMs);
      this.pending.set(id, { res, rej, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression: `(function(){ ${expression} })()`,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
    }
    return res.result?.value;
  }

  waitForEvent(method, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Timeout waiting for ${method}`)), timeoutMs);
      const wrapper = (params) => {
        clearTimeout(timer);
        const arr = this.listeners.get(method) || [];
        this.listeners.set(method, arr.filter((f) => f !== wrapper));
        resolve(params);
      };
      this.on(method, wrapper);
    });
  }

  close() {
    try {
      this.ws?.close();
    } catch {
      // ignore
    }
  }
}

async function launchChrome(userDataDir) {
  const args = [
    '--headless=new',
    '--use-gl=angle',
    '--use-angle=metal',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-sync',
    '--metrics-recording-only',
    '--window-size=1280,860',
    'about:blank',
  ];

  const child = spawn(CHROME_BIN, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const port = await new Promise((resolve, reject) => {
    let stderr = '';
    const timer = setTimeout(() => {
      reject(new Error(`Chrome failed to emit DevTools port in time. stderr=${stderr.slice(-500)}`));
    }, 15000);

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
      const m = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });

    child.once('exit', (code, sig) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early code=${code} sig=${sig} stderr=${stderr.slice(-500)}`));
    });
  });

  // Poll /json/list until page target appears
  let wsUrl = null;
  for (let i = 0; i < 30; i += 1) {
    try {
      const resp = await fetch(`http://127.0.0.1:${port}/json/list`);
      const targets = await resp.json();
      const pageTarget = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (pageTarget) {
        wsUrl = pageTarget.webSocketDebuggerUrl;
        break;
      }
    } catch {
      // retry
    }
    await sleep(100);
  }
  if (!wsUrl) throw new Error('Failed to locate Chrome page target WebSocket URL');

  return { child, port, wsUrl };
}

async function main() {
  const boardHtml = fs.readFileSync(BOARD_HTML, 'utf8');
  const embedded = boardHtml.match(/<script id="mission-board-data" type="application\/json">([^<]+)<\/script>/)?.[1];
  if (!embedded) throw new Error('Mission board data is missing.');
  const data = JSON.parse(embedded);
  const runId = process.env.NAMI_ORCA_BOARD_RUN_ID;
  const runStatus = process.env.NAMI_ORCA_BOARD_RUN_STATUS;
  const integrityStatus = process.env.NAMI_ORCA_BOARD_INTEGRITY;
  let expectedBatchIndex = 0;
  if (!demo) {
    if (!runId || !runStatus || !['unchanged', 'changed', 'unverified'].includes(integrityStatus)) {
      throw new Error('Live verification requires NAMI_ORCA_BOARD_RUN_ID, NAMI_ORCA_BOARD_RUN_STATUS and NAMI_ORCA_BOARD_INTEGRITY.');
    }
    expectedBatchIndex = data.batches.findIndex((batch) => batch.batchId === runId);
    const batch = data.batches[expectedBatchIndex];
    if (!batch || batch.status !== runStatus || batch.integrityStatus !== integrityStatus) {
      throw new Error('Live mission board does not contain the expected run, status and integrity evidence.');
    }
  }
  const tempProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'nami-orca-cdp-'));

  let chrome = null;
  let cdp = null;

  try {
    const snapshotPath = path.join(tempProfile, 'mission-board.html');
    fs.writeFileSync(snapshotPath, boardHtml, { mode: 0o600, flag: 'wx' });
    const boardUrl = pathToFileURL(snapshotPath).href;
    chrome = await launchChrome(tempProfile);
    cdp = new CdpClient(chrome.wsUrl);
    await cdp.connect();

    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Log.enable');

    let currentErrors = [];
    let currentExceptions = [];

    cdp.on('Runtime.consoleAPICalled', (params) => {
      if (params.type === 'error') {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        currentErrors.push({ source: 'console.error', text });
      }
    });
    cdp.on('Log.entryAdded', (params) => {
      if (params.entry?.level === 'error') {
        currentErrors.push({ source: 'log.error', text: params.entry.text || '' });
      }
    });
    cdp.on('Runtime.exceptionThrown', (params) => {
      currentExceptions.push({
        text: params.exceptionDetails?.text || 'Uncaught exception',
        description: params.exceptionDetails?.exception?.description || '',
      });
    });

    async function loadAtViewport(width, height, mobile) {
      currentErrors = [];
      currentExceptions = [];
      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width,
        height,
        deviceScaleFactor: 1,
        mobile,
      });
      const loadWait = cdp.waitForEvent('Page.loadEventFired', 15000);
      await cdp.send('Page.navigate', { url: boardUrl });
      await loadWait;
      await sleep(450);
      const rendered = await cdp.evalJs(`
        const embedded = document.getElementById('mission-board-data')?.textContent;
        const selector = document.getElementById('batch-selector');
        const batch = document.getElementById('compare-grid').dataset;
        selector.value = ${expectedBatchIndex};
        selector.dispatchEvent(new Event('change', { bubbles: true }));
        return {
          embedded, selection: selector.value, flow: document.querySelector('#swimlane-box .flow-svg')?.textContent || '',
          runId: batch.runId, status: batch.runStatus, integrity: batch.integrityStatus,
        };
      `);
      if (rendered.embedded !== embedded || rendered.selection !== String(expectedBatchIndex)) {
        throw new Error('Browser rendered a different board or did not select the expected run.');
      }
      if (!demo) {
        const label = { unchanged: 'SHA-256 unchanged', changed: 'Tamper Alert', unverified: 'Integrity unverified' }[integrityStatus];
        if (rendered.runId !== runId || rendered.status !== runStatus || rendered.integrity !== integrityStatus ||
            !rendered.flow.includes(label)) throw new Error('Rendered run or integrity evidence does not match the expected run.');
      }
    }

    // =========================================================================
    // 1. Desktop 1280x860 Verification & Real Interactive Checks
    // =========================================================================
    await loadAtViewport(1280, 860, false);

    const desktopBase = await cdp.evalJs(`
      const docSw = document.documentElement.scrollWidth;
      const bodySw = document.body.scrollWidth;
      const maxSw = Math.max(docSw, bodySw);
      return {
        title: document.title,
        theme: document.documentElement.getAttribute('data-theme'),
        innerWidth: window.innerWidth,
        innerHeight: window.innerHeight,
        docScrollWidth: docSw,
        bodyScrollWidth: bodySw,
        scrollWidth: maxSw,
        overflow: maxSw > 1280,
        kpiNodes: document.getElementById('kpi-nodes')?.textContent?.trim() || '',
        kpiAgents: document.getElementById('kpi-agents')?.textContent?.trim() || '',
        kpiBatches: document.getElementById('kpi-batches')?.textContent?.trim() || '',
        kpiSessions: document.getElementById('kpi-sessions')?.textContent?.trim() || '',
        meshCardCount: document.querySelectorAll('#mesh-grid .node-card').length,
        atlasCardCount: document.querySelectorAll('#atlas-grid .atlas-card').length,
        laneRowCount: document.querySelectorAll('#swimlane-box .lane-row').length,
        resultCardCount: document.querySelectorAll('#compare-grid .result-card').length,
        historyItemCount: document.querySelectorAll('#history-list .history-item').length,
        batchOptionsCount: document.querySelectorAll('#batch-selector option').length,
      };
    `);

    const desktopInteractions = await cdp.evalJs(`
      const report = {};
      const expectedBatches = ${JSON.stringify((data.batches || []).map((batch) => ({
        id: batch.batchId || batch.id,
        status: batch.status || '',
        verdict: batch.verdict,
        integrity: batch.integrityStatus || 'unverified',
      })))};

      // A. Device filter check
      const devSel = document.getElementById('atlas-device-filter');
      const allAtlasCount = document.querySelectorAll('#atlas-grid .atlas-card').length;
      const devValues = Array.from(devSel.options).map(o => o.value);
      const targetDev = devValues[1] || 'all';
      devSel.value = targetDev;
      devSel.dispatchEvent(new Event('change', { bubbles: true }));
      const filteredDevCount = document.querySelectorAll('#atlas-grid .atlas-card').length;
      devSel.value = 'all';
      devSel.dispatchEvent(new Event('change', { bubbles: true }));
      const restoredDevCount = document.querySelectorAll('#atlas-grid .atlas-card').length;
      report.deviceFilter = {
        testedDevice: targetDev,
        before: allAtlasCount,
        after: filteredDevCount,
        restored: restoredDevCount,
        applicable: targetDev !== 'all',
        passed: targetDev === 'all' || (filteredDevCount > 0 && filteredDevCount <= allAtlasCount && restoredDevCount === allAtlasCount),
      };

      // B. Role filter check
      const roleSel = document.getElementById('atlas-role-filter');
      roleSel.value = '独立只读质检';
      roleSel.dispatchEvent(new Event('change', { bubbles: true }));
      const roleCards = Array.from(document.querySelectorAll('#atlas-grid .atlas-card'));
      const allHaveRole = roleCards.every(c => c.textContent.includes('独立只读质检'));
      roleSel.value = 'all';
      roleSel.dispatchEvent(new Event('change', { bubbles: true }));
      report.roleFilter = {
        testedRole: '独立只读质检',
        before: allAtlasCount,
        after: roleCards.length,
        allHaveRole,
        passed: roleCards.length <= allAtlasCount && allHaveRole,
      };

      // C. Batch selector switch check (requires >=2 batches and asserts visible status & integrity across transitions)
      const batchSel = document.getElementById('batch-selector');
      const selected = batchSel.value;
      function isElementVisible(el) {
        if (!el) return false;
        const style = window.getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        return style.display !== 'none' && style.visibility !== 'hidden' && Number(style.opacity) > 0 && rect.width > 0 && rect.height > 0;
      }
      function expectedBatchIsRendered(index) {
        const expected = expectedBatches[Number(index)];
        const actual = document.getElementById('compare-grid').dataset;
        const statusEl = document.querySelector('#swimlane-box .batch-status');
        const integrityEl = document.querySelector('#swimlane-box .batch-integrity');
        const statusText = statusEl?.textContent;
        const integrityText = integrityEl?.textContent;
        const labels = { unchanged: 'SHA-256 unchanged', changed: 'Tamper Alert', unverified: 'Integrity unverified' };
        return Boolean(
          expected &&
          actual.runId === expected.id &&
          actual.runStatus === expected.status &&
          actual.integrityStatus === expected.integrity &&
          isElementVisible(statusEl) &&
          isElementVisible(integrityEl) &&
          statusText === (expected.status || 'unknown') + ' · ' + expected.verdict &&
          integrityText === labels[expected.integrity]
        );
      }
      const batch0Cards = document.querySelectorAll('#compare-grid .result-card').length;
      const batch0Lanes = document.querySelectorAll('#swimlane-box .lane-row').length;
      const selectedBatchMatches = expectedBatchIsRendered(selected);
      const hasSecondBatch = batchSel.options.length > 1;
      let batch1Cards = 0;
      let batch1Changed = false;
      let batchRestored = false;
      if (hasSecondBatch) {
        batchSel.value = selected === '0' ? '1' : '0';
        batchSel.dispatchEvent(new Event('change', { bubbles: true }));
        batch1Cards = document.querySelectorAll('#compare-grid .result-card').length;
        batch1Changed = expectedBatchIsRendered(batchSel.value);
        batchSel.value = selected;
        batchSel.dispatchEvent(new Event('change', { bubbles: true }));
        batchRestored = expectedBatchIsRendered(selected);
      }
      const batch0RestoredCards = document.querySelectorAll('#compare-grid .result-card').length;
      report.batchSwitch = {
        batchCount: batchSel.options.length,
        batch0Cards,
        batch0Lanes,
        batch1Cards,
        batch1Changed,
        batchRestored,
        batch0RestoredCards,
        applicable: hasSecondBatch,
        passed: hasSecondBatch && selectedBatchMatches && batch0Cards > 0 && batch0Cards === batch0Lanes &&
          batch1Changed && batch1Cards > 0 && batchRestored && batch0RestoredCards === batch0Cards,
      };

      // D. Cross-node history filter & search check
      const hNode = document.getElementById('history-node-filter');
      const hSrc = document.getElementById('history-source-filter');
      const hSearch = document.getElementById('history-search');
      const histAllCount = document.querySelectorAll('#history-list .history-item').length;
      const expandBtn = document.getElementById('history-expand-btn');
      let expandedCount = histAllCount;
      let collapsedCount = histAllCount;
      if (expandBtn) {
        expandBtn.click();
        expandedCount = document.querySelectorAll('#history-list .history-item').length;
        const collapseBtn = document.getElementById('history-expand-btn');
        if (collapseBtn) collapseBtn.click();
        collapsedCount = document.querySelectorAll('#history-list .history-item').length;
      }

      const nonAllNodeOpt = Array.from(hNode.options).find((o) => o.value && o.value !== 'all');
      const targetNode = nonAllNodeOpt ? nonAllNodeOpt.value : 'all';
      hNode.value = targetNode;
      hNode.dispatchEvent(new Event('change', { bubbles: true }));
      const nodeItems = Array.from(document.querySelectorAll('#history-list .history-item'));
      const nodeOk =
        targetNode === 'all' ||
        (nodeItems.length > 0 && nodeItems.every(el => el.textContent.includes(targetNode)));

      hNode.value = 'all';
      hNode.dispatchEvent(new Event('change', { bubbles: true }));
      const source = Array.from(hSrc.options).find((option) => option.value && option.value !== 'all')?.value || 'all';
      hSrc.value = source;
      hSrc.dispatchEvent(new Event('change', { bubbles: true }));
      const nwItems = Array.from(document.querySelectorAll('#history-list .history-item'));
      const sourceOk = source === 'all' || (nwItems.length > 0 && nwItems.every(el => el.textContent.includes(source)));

      hSrc.value = 'all';
      hSrc.dispatchEvent(new Event('change', { bubbles: true }));
      hSearch.value = document.querySelector('#history-list .history-item .history-title')?.textContent?.trim() || '';
      hSearch.dispatchEvent(new Event('input', { bubbles: true }));
      const searchItems = document.querySelectorAll('#history-list .history-item').length;

      hSearch.value = '';
      hSearch.dispatchEvent(new Event('input', { bubbles: true }));
      const histRestored = document.querySelectorAll('#history-list .history-item').length;

      report.historyViewSwitch = {
        initialShown: histAllCount,
        expandedCount,
        collapsedCount,
        filteredNodeCount: nodeItems.length,
        nodeOk,
        filteredSourceCount: nwItems.length,
        sourceOk,
        searchCount: searchItems,
        restored: histRestored,
        passed: histAllCount > 0 && expandedCount >= histAllCount && collapsedCount === histAllCount && nodeOk && sourceOk && searchItems > 0 && histRestored === histAllCount,
      };

      // E. Dark / Light theme toggle check
      const themeBtn = document.getElementById('theme-toggle');
      const themeInitial = document.documentElement.getAttribute('data-theme');
      themeBtn.click();
      const themeLight = document.documentElement.getAttribute('data-theme');
      const scrollWidthLight = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
      themeBtn.click();
      const themeBack = document.documentElement.getAttribute('data-theme');
      const scrollWidthDark = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
      report.themeToggle = {
        initial: themeInitial,
        afterClick1: themeLight,
        scrollWidthLight,
        afterClick2: themeBack,
        scrollWidthDark,
        passed: themeInitial === 'dark' && themeLight === 'light' && themeBack === 'dark' && scrollWidthLight <= 1280 && scrollWidthDark <= 1280,
      };

      return report;
    `);

    await sleep(250);
    fs.mkdirSync(EVIDENCE_DIR, { recursive: true, mode: 0o700 });
    const desktopShot = await cdp.send('Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: true,
    });
    fs.writeFileSync(DESKTOP_PNG, Buffer.from(desktopShot.data, 'base64'), { mode: 0o600 });

    const desktopErrors = [...currentErrors];
    const desktopExceptions = [...currentExceptions];

    // =========================================================================
    // 2. Mobile 390x844 Verification
    // =========================================================================
    await loadAtViewport(390, 844, true);

    const mobileBase = await cdp.evalJs(`
      const docSw = document.documentElement.scrollWidth;
      const bodySw = document.body.scrollWidth;
      const maxSw = Math.max(docSw, bodySw);
      const overflowingEls = [];
      for (const el of document.querySelectorAll('*')) {
        const rect = el.getBoundingClientRect();
        if (rect.width > 0 && rect.right > 391) {
          overflowingEls.push({
            tag: el.tagName,
            id: el.id || null,
            className: typeof el.className === 'string' ? el.className : '',
            right: Math.round(rect.right * 10) / 10,
            width: Math.round(rect.width * 10) / 10,
          });
          if (overflowingEls.length >= 10) break;
        }
      }
      return {
        title: document.title,
        theme: document.documentElement.getAttribute('data-theme'),
        innerWidth: window.innerWidth,
        innerHeight: window.innerHeight,
        docScrollWidth: docSw,
        bodyScrollWidth: bodySw,
        scrollWidth: maxSw,
        scrollHeight: document.documentElement.scrollHeight,
        searchInputHeight: Math.round(document.getElementById('history-search')?.getBoundingClientRect().height || 0),
        overflow: maxSw > 390,
        overflowingEls,
      };
    `);

    const mobileThemeCheck = await cdp.evalJs(`
      const btn = document.getElementById('theme-toggle');
      btn.click();
      const t1 = document.documentElement.getAttribute('data-theme');
      const sw1 = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
      btn.click();
      const t2 = document.documentElement.getAttribute('data-theme');
      const sw2 = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth);
      return { afterClick1: t1, scrollWidthLight: sw1, afterClick2: t2, scrollWidthDark: sw2, passed: t1 === 'light' && t2 === 'dark' && sw1 <= 390 && sw2 <= 390 };
    `);

    await sleep(250);
    const mobileShot = await cdp.send('Page.captureScreenshot', {
      format: 'png',
      captureBeyondViewport: true,
    });
    fs.writeFileSync(MOBILE_PNG, Buffer.from(mobileShot.data, 'base64'), { mode: 0o600 });

    const mobileErrors = [...currentErrors];
    const mobileExceptions = [...currentExceptions];

    const allInteractionsPassed = Object.values(desktopInteractions).every((v) => v.passed === true);
    const ok =
      !desktopBase.overflow &&
      desktopBase.scrollWidth <= 1280 &&
      desktopErrors.length === 0 &&
      desktopExceptions.length === 0 &&
      allInteractionsPassed &&
      !mobileBase.overflow &&
      mobileBase.scrollWidth <= 390 &&
      mobileBase.searchInputHeight > 0 && mobileBase.searchInputHeight <= 48 &&
      mobileBase.scrollHeight <= 16000 &&
      mobileErrors.length === 0 &&
      mobileExceptions.length === 0 &&
      mobileThemeCheck.passed;

    const results = {
      ok,
      verifiedAt: new Date().toISOString(),
      boardPath: BOARD_HTML,
      mode: demo ? 'synthetic-demo' : 'live-run',
      ...(demo ? {} : { runId, runStatus, integrityStatus }),
      chromeBinary: CHROME_BIN,
      chromeFlags: ['--headless=new', '--use-gl=angle', '--use-angle=metal'],
      viewports: {
        desktop_1280x860: {
          ...desktopBase,
          consoleErrors: desktopErrors,
          exceptions: desktopExceptions,
          interactions: desktopInteractions,
          allInteractionsPassed,
          screenshot: DESKTOP_PNG,
          screenshotBytes: fs.statSync(DESKTOP_PNG).size,
        },
        mobile_390x844: {
          ...mobileBase,
          themeToggle: mobileThemeCheck,
          consoleErrors: mobileErrors,
          exceptions: mobileExceptions,
          screenshot: MOBILE_PNG,
          screenshotBytes: fs.statSync(MOBILE_PNG).size,
        },
      },
    };

    fs.writeFileSync(RESULTS_JSON, JSON.stringify(results, null, 2) + '\n', { mode: 0o600 });
    console.log(JSON.stringify(results, null, 2));
    if (!ok) process.exitCode = 1;
  } finally {
    cdp?.close();
    if (chrome?.child?.pid && isAlive(chrome.child.pid)) {
      try {
        process.kill(chrome.child.pid, 'SIGTERM');
      } catch {
        // ignore
      }
      const deadline = Date.now() + 2500;
      while (Date.now() < deadline && isAlive(chrome.child.pid)) {
        await sleep(50);
      }
      if (isAlive(chrome.child.pid)) {
        try {
          process.kill(chrome.child.pid, 'SIGKILL');
        } catch {
          // ignore
        }
      }
    }
    fs.rmSync(tempProfile, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('[verify-mission-board-cdp] FATAL:', err?.stack || err?.message || err);
  process.exit(1);
});
