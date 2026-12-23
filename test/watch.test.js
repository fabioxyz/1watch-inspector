'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { scoreConnection, analyzeSnapshot, isLocalAddress } = require('../src/analyzer');
const { parseNetstatOutput, parseEndpoint, parseTasklistCsv } = require('../src/collector');
const { getDemoConnections } = require('../src/demoData');
const { createWatchApp, parsePort } = require('../src/index');
const { EventTracker } = require('../src/tracker');
const { WhitelistStore } = require('../src/whitelist');
const { isValidDiscordWebhook, sendThreatAlert } = require('../src/notifier');

test('isLocalAddress identifies IPv4 private/CGNAT/multicast and IPv6 link-local/ULA/zone IDs', () => {
  assert.equal(isLocalAddress('127.0.0.1'), true);
  assert.equal(isLocalAddress('192.168.1.10'), true);
  assert.equal(isLocalAddress('10.0.0.5'), true);
  assert.equal(isLocalAddress('100.64.1.5'), true);
  assert.equal(isLocalAddress('224.0.0.251'), true);
  assert.equal(isLocalAddress('0.0.0.0'), true);
  assert.equal(isLocalAddress('::1'), true);
  assert.equal(isLocalAddress('[fe80::1%12]'), true);
  assert.equal(isLocalAddress('fd12:3456:789a::1'), true);
  assert.equal(isLocalAddress('ff02::fb'), true);
  assert.equal(isLocalAddress('::ffff:127.0.0.1'), true);

  assert.equal(isLocalAddress('198.51.100.203'), false);
  assert.equal(isLocalAddress('2606:4700:4700::1111'), false);
});

test('risk analyzer flags Temp executables on suspicious ports (Established and SynSent) as high risk', () => {
  for (const state of ['Established', 'SynSent']) {
    const res = scoreConnection({
      pid: 999,
      processName: 'updater_svc.exe',
      processPath: 'C:\\Users\\DemoUser\\AppData\\Local\\Temp\\updater_svc.exe',
      signed: false,
      remoteAddress: '198.51.100.203',
      remotePort: 4444,
      state,
    });
    assert.equal(res.riskLevel, 'high');
    assert.ok(res.riskScore >= 50);
    assert.ok(res.reasons.length >= 2);
  }
});

test('risk analyzer does not falsely flag IPv6 link-local or normal Chrome HTTPS connections', () => {
  const chrome = scoreConnection({
    pid: 4120,
    processName: 'chrome.exe',
    processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    signed: true,
    remoteAddress: '203.0.113.45',
    remotePort: 443,
    state: 'Established',
  });
  assert.equal(chrome.riskLevel, 'low');
  assert.equal(chrome.riskScore, 0);

  const ipv6Local = scoreConnection({
    pid: 500,
    processName: 'powershell.exe',
    processPath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    remoteAddress: 'fe80::1%12',
    remotePort: 4444,
    state: 'Established',
  });
  assert.equal(ipv6Local.riskLevel, 'low');
});

test('parseNetstatOutput & parseEndpoint handle IPv4 and IPv6 TCP lines accurately', () => {
  const sample = [
    '  TCP    127.0.0.1:54120        198.51.100.203:4444    ESTABLISHED     9418',
    '  TCP    0.0.0.0:3050           0.0.0.0:0              LISTENING       7400',
    '  TCP    [::1]:55001            [2606:4700:4700::1111]:443  SYN_SENT   4120',
  ].join('\r\n');

  const rows = parseNetstatOutput(sample);
  assert.equal(rows.length, 3);
  assert.equal(rows[0].state, 'Established');
  assert.equal(rows[0].remoteAddress, '198.51.100.203');
  assert.equal(rows[0].remotePort, 4444);
  assert.equal(rows[1].state, 'Listen');
  assert.equal(rows[2].state, 'SynSent');
  assert.equal(rows[2].remoteAddress, '2606:4700:4700::1111');
  assert.equal(rows[2].remotePort, 443);

  assert.deepEqual(parseEndpoint('[fe80::1%12]:443'), { address: 'fe80::1%12', port: 443 });
});

test('parseTasklistCsv maps PIDs and includes System/Idle', () => {
  const csv = '"chrome.exe","4120","Console","1","120,000 K"\r\n"Discord.exe","6380","Console","1","90,000 K"';
  const map = parseTasklistCsv(csv);
  assert.equal(map.get(4120), 'chrome.exe');
  assert.equal(map.get(6380), 'Discord.exe');
  assert.equal(map.get(4), 'System');
});

test('analyzeSnapshot sorts high-risk alerts first and deduplicates alert IDs', () => {
  const snap = analyzeSnapshot(getDemoConnections({ includeThreats: true }));
  assert.equal(snap.summary.highRiskCount, 3);
  assert.equal(snap.connections[0].riskLevel, 'high');
  assert.equal(snap.alerts.length, 3);
});

test('parsePort safely falls back on invalid values', () => {
  assert.equal(parsePort('8080', 3050), 8080);
  assert.equal(parsePort('abc', 3050), 3050);
  assert.equal(parsePort('-5', 3050), 3050);
  assert.equal(parsePort('99999', 3050), 3050);
});

test('server serves demo snapshot, rate-limits /api/scan, sets CSP, and blocks path traversal', async () => {
  const { server, refresh } = createWatchApp({ demo: true });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  await refresh();
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const res = await fetch(`${base}/api/snapshot`);
    assert.equal(res.status, 200);
    assert.ok(res.headers.get('content-security-policy'));
    const json = await res.json();
    assert.equal(json.mode, 'demo');
    assert.equal(json.summary.highRiskCount, 3);

    const scan1 = await fetch(`${base}/api/scan`, { method: 'POST' });
    assert.equal(scan1.status, 200);
    const scan2 = await fetch(`${base}/api/scan`, { method: 'POST' });
    assert.equal(scan2.status, 429);

    const trav = await fetch(`${base}/..%2fpackage.json`);
    assert.equal(trav.status, 404);

    // On-demand reverse DNS in demo mode
    const rdns = await fetch(`${base}/api/rdns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '198.51.100.203' }),
    });
    assert.equal(rdns.status, 200);
    const rdnsJson = await rdns.json();
    assert.ok(rdnsJson.hostnames[0].includes('example.invalid'));

    // Reject invalid IP in rDNS
    const badRdns = await fetch(`${base}/api/rdns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: 'not-an-ip' }),
    });
    assert.equal(badRdns.status, 400);

    // Whitelist add/remove lowers active high-risk count and removes from alerts
    const wlAdd = await fetch(`${base}/api/whitelist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ processName: 'updater_svc.exe', action: 'add' }),
    });
    assert.equal(wlAdd.status, 200);
    const afterTrust = await wlAdd.json();
    assert.equal(afterTrust.summary.highRiskCount, 2);
    assert.equal(afterTrust.alerts.some((a) => a.processName === 'updater_svc.exe'), false);
  } finally {
    server.close();
  }
});

test('connection burst does not falsely flag signed browsers on HTTPS 443', () => {
  const counts = new Map([[4120, 28], [9999, 28]]);
  const chrome = scoreConnection(
    { pid: 4120, processName: 'chrome.exe', signed: true, remoteAddress: '203.0.113.45', remotePort: 443, state: 'Established' },
    counts
  );
  assert.equal(chrome.riskLevel, 'low');

  const unsignedBurst = scoreConnection(
    { pid: 9999, processName: 'weird.exe', signed: false, remoteAddress: '203.0.113.45', remotePort: 443, state: 'Established' },
    counts
  );
  assert.equal(unsignedBurst.riskLevel, 'high');
});

test('EventTracker records timeline diffs and rolling history', () => {
  const tracker = new EventTracker();
  const s1 = analyzeSnapshot(getDemoConnections({ includeThreats: true }));
  const r1 = tracker.record(s1);
  assert.equal(r1.history.length, 1);
  assert.ok(r1.newHighRiskAlerts.length >= 1);
  assert.ok(r1.timeline.some((e) => e.kind === 'high_risk'));

  // Second identical snapshot emits no duplicate high-risk alert
  const r2 = tracker.record(s1);
  assert.equal(r2.newHighRiskAlerts.length, 0);
  assert.equal(r2.history.length, 2);
});

test('WhitelistStore normalizes names case-insensitively', () => {
  const wl = new WhitelistStore(null);
  wl.add('Chrome.EXE');
  assert.equal(wl.has('chrome.exe'), true);
  assert.equal(wl.remove('CHROME.exe'), true);
  assert.equal(wl.has('chrome.exe'), false);
});

test('Discord webhook validator accepts only official Discord webhook URLs', async () => {
  assert.equal(isValidDiscordWebhook('https://discord.com/api/webhooks/123/abc'), true);
  assert.equal(isValidDiscordWebhook('https://evil.example.com/api/webhooks/123/abc'), false);
  const skipped = await sendThreatAlert({ webhookUrl: '', alert: { processName: 'x', remote: '1.2.3.4:4444', riskLevel: 'high', riskScore: 80, reasons: [] } });
  assert.equal(skipped.skipped, true);
});
