'use strict';

/**
 * Pure heuristic risk analyzer for active network connections.
 * Flags suspicious patterns transparently without claiming to be a full antivirus.
 */

const SUSPICIOUS_PATH_RE = /(\\appdata\\local\\temp\\|\\windows\\temp\\|\\downloads\\|\\users\\public\\|\/tmp\/)/i;
const HIGH_RISK_PORTS = new Set([4444, 5555, 6667, 1337, 31337, 9001, 9050, 8081, 4443]);
const STANDARD_PORTS = new Set([80, 443, 53, 123, 8080, 8443, 22, 587, 993, 995, 27015, 27036, 5228, 3478]);
const OUTBOUND_STATES = new Set(['Established', 'SynSent']);

function isLocalAddress(addr) {
  if (!addr) return true;
  // Strip IPv6 brackets, zone index (%12), and IPv4-mapped prefix (::ffff:)
  const clean = String(addr)
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/%.*$/, '')
    .replace(/^::ffff:/i, '')
    .toLowerCase();

  if (!clean || clean === '0.0.0.0' || clean === '::' || clean === '::1' || clean === '*') return true;

  // IPv4 private, loopback, link-local, CGNAT, multicast
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) {
    const [a, b] = clean.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  // IPv6 ULA (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
  if (clean.includes(':')) {
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (/^fe[89ab]/.test(clean)) return true;
    if (clean.startsWith('ff')) return true;
    return false;
  }

  return false;
}

/**
 * Scores a single connection record.
 * Returns { riskLevel: 'high'|'medium'|'low', riskScore: number, reasons: string[] }
 */
function scoreConnection(conn, procCounts = new Map()) {
  const reasons = [];
  let score = 0;

  const isOutbound = OUTBOUND_STATES.has(conn.state) && !isLocalAddress(conn.remoteAddress);
  const exePath = conn.processPath || '';
  const port = Number(conn.remotePort || 0);

  if (isOutbound && exePath && SUSPICIOUS_PATH_RE.test(exePath)) {
    score += 55;
    reasons.push('Runs from a temporary, Downloads, or Public folder');
  }

  if (isOutbound && HIGH_RISK_PORTS.has(port)) {
    score += 50;
    reasons.push(`Connects to uncommon/high-risk port ${port}`);
  } else if (
    isOutbound &&
    port > 0 &&
    !STANDARD_PORTS.has(port) &&
    port < 49152 &&
    exePath &&
    SUSPICIOUS_PATH_RE.test(exePath)
  ) {
    score += 20;
    reasons.push(`Non-standard outbound port ${port}`);
  }

  if (isOutbound && conn.signed === false) {
    score += 30;
    reasons.push('Executable appears unsigned');
  }

  if (
    isOutbound &&
    conn.processName &&
    /^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32)(\.exe)?$/i.test(conn.processName)
  ) {
    score += 45;
    reasons.push('Scripting/system host making external connection');
  }

  const count = procCounts.get(conn.pid) || 0;
  // Avoid false positives on signed browsers opening many normal HTTPS (443) sockets
  const isNormalSignedWeb = conn.signed === true && STANDARD_PORTS.has(port);
  if (isOutbound && count >= 20 && !isNormalSignedWeb) {
    score += 25;
    reasons.push(`High connection burst (${count} active sockets)`);
  }

  const riskLevel = score >= 50 ? 'high' : score >= 25 ? 'medium' : 'low';
  return { riskLevel, riskScore: Math.min(100, score), reasons };
}

function analyzeSnapshot(rawConnections) {
  const list = Array.isArray(rawConnections) ? rawConnections : [];
  const procCounts = new Map();
  for (const c of list) {
    if (OUTBOUND_STATES.has(c.state) && !isLocalAddress(c.remoteAddress)) {
      procCounts.set(c.pid, (procCounts.get(c.pid) || 0) + 1);
    }
  }

  const enriched = list.map((c) => {
    const risk = scoreConnection(c, procCounts);
    return { ...c, ...risk };
  });

  // Sort high-risk first, then active outbound, then listening
  const rank = { high: 0, medium: 1, low: 2 };
  enriched.sort((a, b) => {
    if (rank[a.riskLevel] !== rank[b.riskLevel]) return rank[a.riskLevel] - rank[b.riskLevel];
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    const aOut = OUTBOUND_STATES.has(a.state) && !isLocalAddress(a.remoteAddress);
    const bOut = OUTBOUND_STATES.has(b.state) && !isLocalAddress(b.remoteAddress);
    if (aOut && !bOut) return -1;
    if (bOut && !aOut) return 1;
    return String(a.processName || '').localeCompare(String(b.processName || ''));
  });

  const seenAlertKeys = new Set();
  const alerts = [];
  for (const c of enriched) {
    if (c.riskLevel !== 'high' && c.riskLevel !== 'medium') continue;
    const id = `${c.pid}-${c.localPort}-${c.remoteAddress}-${c.remotePort}`;
    if (seenAlertKeys.has(id)) continue;
    seenAlertKeys.add(id);
    alerts.push({
      id,
      riskLevel: c.riskLevel,
      riskScore: c.riskScore,
      processName: c.processName,
      pid: c.pid,
      remote: `${c.remoteAddress}:${c.remotePort}`,
      reasons: c.reasons,
      detectedAt: Date.now(),
    });
  }

  const uniqueApps = new Set(
    enriched
      .map((c) => c.processName)
      .filter((name) => name && name !== 'unknown')
  );
  const uniqueRemoteIps = new Set(
    enriched
      .filter((c) => OUTBOUND_STATES.has(c.state) && !isLocalAddress(c.remoteAddress))
      .map((c) => c.remoteAddress)
  );

  return {
    generatedAt: Date.now(),
    summary: {
      totalConnections: enriched.length,
      outboundActive: enriched.filter((c) => OUTBOUND_STATES.has(c.state) && !isLocalAddress(c.remoteAddress)).length,
      listeningPorts: enriched.filter((c) => c.state === 'Listen').length,
      uniqueApps: uniqueApps.size,
      uniqueRemoteIps: uniqueRemoteIps.size,
      highRiskCount: enriched.filter((c) => c.riskLevel === 'high').length,
      mediumRiskCount: enriched.filter((c) => c.riskLevel === 'medium').length,
    },
    connections: enriched,
    alerts,
  };
}

module.exports = { scoreConnection, analyzeSnapshot, isLocalAddress };
