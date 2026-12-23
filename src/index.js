'use strict';

const http = require('node:http');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const dns = require('node:dns').promises;
const { collectConnections } = require('./collector');
const { analyzeSnapshot, isLocalAddress } = require('./analyzer');
const { EventTracker } = require('./tracker');
const { WhitelistStore } = require('./whitelist');
const { sendThreatAlert } = require('./notifier');

const MAX_SSE_CLIENTS = 50;
const MAX_BODY_BYTES = 4096;
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

const DEMO_RDNS = {
  '203.0.113.45': ['edge-cloud.example.net'],
  '198.51.100.14': ['cdn-eu-01.example.net'],
  '192.0.2.77': ['voice-gateway.example.net'],
  '198.51.100.88': ['game-eu.example.net'],
  '203.0.113.19': ['git-sync.example.net'],
  '192.0.2.12': ['telemetry-os.example.net'],
  '198.51.100.203': ['unverified-host.example.invalid'],
  '203.0.113.199': ['suspicious-relay.example.invalid'],
  '192.0.2.211': ['unknown-drop.example.invalid'],
};

function parsePort(val, fallback = 3050) {
  const n = parseInt(val, 10);
  if (!Number.isInteger(n) || n < 0 || n > 65535) return fallback;
  return n;
}

function loadEnvFile(envPath) {
  if (!fs.existsSync(envPath)) return;
  for (const raw of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) process.env[key] = val;
  }
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('Body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function createWatchApp({
  demo = false,
  includeThreats = true,
  intervalMs = 3000,
  baseDir = path.join(__dirname, '..'),
  webhookUrl = '',
  whitelistPath = null,
} = {}) {
  const publicDir = path.resolve(baseDir, 'public');
  const sseClients = new Set();
  const tracker = new EventTracker();
  const whitelist = new WhitelistStore(whitelistPath);
  const rdnsCache = new Map();
  let tick = 0;
  let lastSnapshot = {
    ...analyzeSnapshot([]),
    mode: demo ? 'demo' : 'live',
    timeline: [],
    history: [],
    whitelist: whitelist.list(),
    webhookEnabled: Boolean(webhookUrl),
  };
  let collecting = false;
  let lastManualScan = 0;

  function broadcast(snapshot) {
    const payload = `data: ${JSON.stringify(snapshot)}\n\n`;
    for (const res of sseClients) {
      try {
        res.write(payload);
      } catch {
        sseClients.delete(res);
      }
    }
  }

  function decorateWithWhitelist(rawSnap) {
    const trusted = new Set(whitelist.list());
    const connections = (rawSnap.connections || []).map((c) => ({
      ...c,
      trusted: trusted.has(String(c.processName || '').trim().toLowerCase()),
    }));
    const alerts = (rawSnap.alerts || []).filter(
      (a) => !trusted.has(String(a.processName || '').trim().toLowerCase())
    );
    const activeHigh = connections.filter((c) => !c.trusted && c.riskLevel === 'high').length;
    const activeMed = connections.filter((c) => !c.trusted && c.riskLevel === 'medium').length;
    return {
      ...rawSnap,
      connections,
      alerts,
      summary: {
        ...rawSnap.summary,
        highRiskCount: activeHigh,
        mediumRiskCount: activeMed,
        trustedCount: connections.filter((c) => c.trusted).length,
      },
      whitelist: whitelist.list(),
      webhookEnabled: Boolean(webhookUrl),
    };
  }

  async function refresh({ forceThreats } = {}) {
    if (collecting) return lastSnapshot;
    collecting = true;
    try {
      tick += 1;
      const raw = await collectConnections({
        demo,
        includeThreats: forceThreats !== undefined ? forceThreats : includeThreats,
        tick,
      });
      const analyzed = decorateWithWhitelist(analyzeSnapshot(raw));
      const { newHighRiskAlerts, timeline, history } = tracker.record(analyzed);

      lastSnapshot = {
        ...analyzed,
        mode: demo ? 'demo' : 'live',
        timeline,
        history,
      };
      broadcast(lastSnapshot);

      // Fire optional Discord Webhook ONLY for NEW, non-trusted high-risk alerts
      if (webhookUrl && !demo) {
        for (const alert of newHighRiskAlerts) {
          if (whitelist.has(alert.processName)) continue;
          const res = await sendThreatAlert({ webhookUrl, alert });
          const note = res.delivered
            ? 'Discord webhook sent'
            : res.skipped
            ? 'Webhook skipped'
            : `Webhook FAILED (${res.reason})`;
          console.log(`[+1WATCH] HIGH-RISK ${alert.processName} -> ${alert.remote} (${note})`);
        }
      }

      return lastSnapshot;
    } catch (err) {
      console.error('[+1WATCH] Scan error:', err.message);
      return lastSnapshot;
    } finally {
      collecting = false;
    }
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
    const pathname = reqUrl.pathname;

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'"
    );

    if (req.method === 'GET' && pathname === '/api/snapshot') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(lastSnapshot));
      return;
    }

    if (req.method === 'POST' && pathname === '/api/scan') {
      const now = Date.now();
      if (now - lastManualScan < 2000) {
        res.writeHead(429, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'Please wait 2 seconds between manual scans.' }));
        return;
      }
      lastManualScan = now;
      const snap = await refresh();
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(snap));
      return;
    }

    if (req.method === 'GET' && pathname === '/api/whitelist') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ whitelist: whitelist.list() }));
      return;
    }

    if (req.method === 'POST' && pathname === '/api/whitelist') {
      try {
        const body = await readJsonBody(req);
        const proc = String(body.processName || '').trim();
        if (!proc || proc.length > 120) {
          res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'Invalid processName' }));
          return;
        }
        if (body.action === 'remove') whitelist.remove(proc);
        else whitelist.add(proc);

        lastSnapshot = { ...lastSnapshot, ...decorateWithWhitelist(lastSnapshot) };
        broadcast(lastSnapshot);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(lastSnapshot));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.method === 'POST' && pathname === '/api/rdns') {
      try {
        const body = await readJsonBody(req);
        const ip = String(body.ip || '').trim();
        if (!net.isIP(ip)) {
          res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'Invalid IP address' }));
          return;
        }
        if (rdnsCache.has(ip)) {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ ip, hostnames: rdnsCache.get(ip), cached: true }));
          return;
        }
        if (demo) {
          const hostnames = DEMO_RDNS[ip] || ['demo-host.example.net'];
          rdnsCache.set(ip, hostnames);
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ ip, hostnames, demo: true }));
          return;
        }
        if (isLocalAddress(ip)) {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ ip, hostnames: ['localhost / private'] }));
          return;
        }
        let hostnames = [];
        try {
          hostnames = await Promise.race([
            dns.reverse(ip),
            new Promise((_, reject) => setTimeout(() => reject(new Error('DNS timeout')), 3500)),
          ]);
        } catch {
          hostnames = [];
        }
        if (rdnsCache.size > 500) rdnsCache.clear();
        rdnsCache.set(ip, hostnames);
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ip, hostnames }));
      } catch (err) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.method === 'GET' && pathname === '/api/events') {
      if (sseClients.size >= MAX_SSE_CLIENTS) {
        res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Too many live streams open.');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`data: ${JSON.stringify(lastSnapshot)}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (req.method === 'GET' && pathname === '/api/export') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="1watch-report.json"',
        'Cache-Control': 'no-store',
      });
      res.end(JSON.stringify(lastSnapshot, null, 2));
      return;
    }

    if (req.method === 'GET') {
      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const fullPath = path.resolve(publicDir, rel);
      if (!fullPath.startsWith(publicDir + path.sep) && fullPath !== path.join(publicDir, 'index.html')) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      res.writeHead(200, { 'Content-Type': MIME[path.extname(fullPath)] || 'application/octet-stream' });
      fs.createReadStream(fullPath).pipe(res);
      return;
    }

    res.writeHead(405);
    res.end('Method not allowed');
  });

  const keepAlive = setInterval(() => {
    for (const res of sseClients) {
      try {
        res.write(': ping\n\n');
      } catch {
        sseClients.delete(res);
      }
    }
  }, 20000);
  keepAlive.unref();

  let timer = null;
  server.on('close', () => {
    clearInterval(keepAlive);
    if (timer) clearInterval(timer);
    for (const res of sseClients) res.end();
    sseClients.clear();
  });

  function startPolling() {
    if (timer) return;
    timer = setInterval(() => refresh(), intervalMs);
    timer.unref();
  }

  return { server, refresh, startPolling, getSnapshot: () => lastSnapshot };
}

if (require.main === module) {
  const baseDir = path.join(__dirname, '..');
  loadEnvFile(path.join(baseDir, '.env'));

  const demo = process.argv.includes('--demo');
  const port = parsePort(process.env.PORT, 3050);
  const intervalMs = Math.max(1500, parseInt(process.env.SCAN_INTERVAL_MS || '3000', 10) || 3000);
  const webhookUrl = (process.env.DISCORD_WEBHOOK_URL || '').trim();
  const host = '127.0.0.1';

  const { server, refresh, startPolling } = createWatchApp({
    demo,
    intervalMs,
    baseDir,
    webhookUrl,
    whitelistPath: demo ? null : path.join(baseDir, 'whitelist.json'),
  });

  server.listen(port, host, async () => {
    const boundPort = server.address().port;
    await refresh();
    startPolling();
    console.log(`👁️ +1WATCH Inspector running at http://${host}:${boundPort}`);
    console.log(`🛡️ Mode: ${demo ? 'DEMO (100% synthetic RFC 5737 traffic)' : 'LIVE (Windows read-only netstat + Authenticode scan)'}`);
    console.log(`🔔 Discord Webhook: ${webhookUrl ? 'CONFIGURED' : 'DISABLED (set DISCORD_WEBHOOK_URL in .env)'}`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createWatchApp, parsePort };
