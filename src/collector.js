'use strict';

const { execFile } = require('node:child_process');
const { getDemoConnections } = require('./demoData');

const STATE_MAP = {
  ESTABLISHED: 'Established',
  LISTENING: 'Listen',
  LISTEN: 'Listen',
  SYN_SENT: 'SynSent',
  SYN_RECEIVED: 'SynReceived',
  TIME_WAIT: 'TimeWait',
  CLOSE_WAIT: 'CloseWait',
  FIN_WAIT_1: 'FinWait1',
  FIN_WAIT_2: 'FinWait2',
  CLOSING: 'Closing',
  LAST_ACK: 'LastAck',
};

function runCmd(cmd, args, timeout = 5000) {
  return new Promise((resolve, reject) => {
    execFile(cmd, args, { timeout, maxBuffer: 8 * 1024 * 1024 }, (err, stdout) => {
      if (err) return reject(err);
      resolve(stdout || '');
    });
  });
}

/**
 * Splits "192.168.1.5:443" or "[::1]:3050" or "[fe80::1%12]:443" into { address, port }.
 */
function parseEndpoint(endpoint) {
  const s = String(endpoint || '').trim();
  if (!s) return { address: '', port: 0 };
  if (s.startsWith('[')) {
    const closeIdx = s.lastIndexOf(']');
    if (closeIdx > 0) {
      const address = s.slice(1, closeIdx);
      const port = parseInt(s.slice(closeIdx + 2), 10) || 0;
      return { address, port };
    }
  }
  const lastColon = s.lastIndexOf(':');
  if (lastColon === -1) return { address: s, port: 0 };
  return {
    address: s.slice(0, lastColon),
    port: parseInt(s.slice(lastColon + 1), 10) || 0,
  };
}

/**
 * Parses `netstat -ano` output cleanly (supports both IPv4 & IPv6 TCP lines).
 */
function parseNetstatOutput(stdout) {
  const rows = [];
  const lines = String(stdout || '').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line.startsWith('TCP')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 5) continue;

    const local = parseEndpoint(parts[1]);
    const remote = parseEndpoint(parts[2]);
    const rawState = (parts[3] || '').toUpperCase();
    const pid = parseInt(parts[4], 10);
    if (!Number.isFinite(pid)) continue;

    rows.push({
      pid,
      proto: 'TCP',
      localAddress: local.address,
      localPort: local.port,
      remoteAddress: remote.address,
      remotePort: remote.port,
      state: STATE_MAP[rawState] || parts[3] || 'Unknown',
    });
  }
  return rows;
}

/**
 * Parses `tasklist /FO CSV /NH` -> Map<pid, processName>
 */
function parseTasklistCsv(stdout) {
  const map = new Map();
  map.set(0, 'System Idle');
  map.set(4, 'System');
  const lines = String(stdout || '').split(/\r?\n/);
  for (const line of lines) {
    if (!line.startsWith('"')) continue;
    const m = line.match(/^"([^"]+)","(\d+)"/);
    if (m) {
      map.set(parseInt(m[2], 10), m[1]);
    }
  }
  return map;
}

// Cache PID -> executable path and exePath -> Authenticode signature status
const pathCache = new Map();
const sigCache = new Map();
let lastPathRefresh = 0;
let lastSigRefresh = 0;

/**
 * Verifies Windows Authenticode digital signatures for outbound executables.
 * Passes paths via env/base64-safe PowerShell array (never string-interpolated).
 */
async function resolveSignatures(exePaths) {
  const unique = Array.from(new Set(exePaths.filter((p) => p && !sigCache.has(p)))).slice(0, 15);
  const now = Date.now();
  if (!unique.length || now - lastSigRefresh < 8000) return;
  lastSigRefresh = now;
  if (sigCache.size > 1000) sigCache.clear();

  const b64 = Buffer.from(JSON.stringify(unique), 'utf8').toString('base64');
  const script = `
    $paths = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}')) | ConvertFrom-Json
    foreach ($p in $paths) {
      try {
        $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
        $ok = ($sig.Status -eq 'Valid')
        $signer = if ($sig.SignerCertificate) { ($sig.SignerCertificate.Subject -split ',')[0] -replace '^CN=','' } else { '' }
        "$p|$ok|$signer"
      } catch {
        "$p|null|"
      }
    }
  `.trim();

  try {
    const out = await runCmd('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], 9000);
    for (const line of out.split(/\r?\n/)) {
      const parts = line.split('|');
      if (parts.length < 3) continue;
      const exePath = parts[0];
      const status = parts[1].trim().toLowerCase();
      const signer = parts.slice(2).join('|').trim().replace(/^"+|"+$/g, '');
      if (status === 'true') sigCache.set(exePath, { signed: true, signer: signer || 'Verified' });
      else if (status === 'false') sigCache.set(exePath, { signed: false, signer: 'Unsigned' });
      else sigCache.set(exePath, { signed: null, signer: '' });
    }
  } catch {
    // Non-fatal: keep signed as null
  }
}

async function resolveProcessPaths(pids) {
  const missing = pids.filter((pid) => pid > 4 && !pathCache.has(pid));
  const now = Date.now();
  if (!missing.length || now - lastPathRefresh < 10000) return;
  lastPathRefresh = now;

  if (pathCache.size > 1500) pathCache.clear();

  try {
    const out = await runCmd(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Get-Process | ForEach-Object { try { if ($_.Path) { "$($_.Id)|$($_.Path)" } } catch {} }',
      ],
      6000
    );
    for (const line of out.split(/\r?\n/)) {
      const idx = line.indexOf('|');
      if (idx > 0) {
        const pid = parseInt(line.slice(0, idx), 10);
        const exePath = line.slice(idx + 1).trim();
        if (Number.isFinite(pid) && exePath) pathCache.set(pid, exePath);
      }
    }
  } catch {
    // Non-fatal: process names from tasklist are still available
  }
}

/**
 * Fast, universal Windows read-only TCP connection reader.
 * Uses native `netstat -ano` + `tasklist` (works without admin rights or WMI/CIM quirks),
 * enriched with cached executable paths and Authenticode signature checks.
 */
async function readWindowsConnections() {
  const [tcp4, tcp6, tasks] = await Promise.all([
    runCmd('netstat.exe', ['-ano', '-p', 'TCP'], 5000),
    runCmd('netstat.exe', ['-ano', '-p', 'TCPv6'], 5000).catch(() => ''),
    runCmd('tasklist.exe', ['/FO', 'CSV', '/NH'], 5000).catch(() => ''),
  ]);

  const rawRows = [...parseNetstatOutput(tcp4), ...parseNetstatOutput(tcp6)];
  const nameMap = parseTasklistCsv(tasks);

  const uniquePids = Array.from(new Set(rawRows.map((r) => r.pid)));
  await resolveProcessPaths(uniquePids);

  const outboundPaths = rawRows
    .filter((r) => r.state === 'Established' || r.state === 'SynSent')
    .map((r) => pathCache.get(r.pid))
    .filter(Boolean);
  await resolveSignatures(outboundPaths);

  return rawRows.map((r) => {
    const processPath = pathCache.get(r.pid) || '';
    const sig = sigCache.get(processPath) || { signed: null, signer: '' };
    return {
      ...r,
      processName: nameMap.get(r.pid) || (r.pid === 0 ? 'System Idle' : r.pid === 4 ? 'System' : 'unknown'),
      processPath,
      signed: sig.signed,
      signer: sig.signer,
      country: 'Live',
    };
  });
}

async function collectConnections({ demo = false, includeThreats = true, tick = 0 } = {}) {
  if (demo) {
    return getDemoConnections({ includeThreats, tick });
  }
  if (process.platform !== 'win32') {
    throw new Error('Live collection currently targets Windows. Run with --demo on other platforms.');
  }
  return readWindowsConnections();
}

module.exports = {
  collectConnections,
  readWindowsConnections,
  parseNetstatOutput,
  parseEndpoint,
  parseTasklistCsv,
};
