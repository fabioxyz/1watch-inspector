'use strict';

/**
 * 100% synthetic demo dataset for safe testing and video recording.
 * Uses RFC 5737 documentation IPs (192.0.2.x, 198.51.100.x, 203.0.113.x)
 * so zero real public/local IPs or user PC apps are ever exposed.
 */

const DEMO_POOL = [
  { pid: 4120, processName: 'chrome.exe', processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', signed: true, signer: 'Google LLC', proto: 'TCP', localAddress: '127.0.0.1', localPort: 54120, remoteAddress: '203.0.113.45', remotePort: 443, state: 'Established', country: 'US · Cloud' },
  { pid: 4120, processName: 'chrome.exe', processPath: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', signed: true, signer: 'Google LLC', proto: 'TCP', localAddress: '127.0.0.1', localPort: 54128, remoteAddress: '198.51.100.14', remotePort: 443, state: 'Established', country: 'EU · CDN' },
  { pid: 6380, processName: 'Discord.exe', processPath: 'C:\\Users\\DemoUser\\AppData\\Local\\Discord\\app\\Discord.exe', signed: true, signer: 'Discord Inc.', proto: 'TCP', localAddress: '127.0.0.1', localPort: 55002, remoteAddress: '192.0.2.77', remotePort: 443, state: 'Established', country: 'US · Voice' },
  { pid: 8912, processName: 'steam.exe', processPath: 'C:\\Program Files (x86)\\Steam\\steam.exe', signed: true, signer: 'Valve Corp.', proto: 'TCP', localAddress: '127.0.0.1', localPort: 55310, remoteAddress: '198.51.100.88', remotePort: 27015, state: 'Established', country: 'EU · Game' },
  { pid: 2204, processName: 'Code.exe', processPath: 'C:\\Users\\DemoUser\\AppData\\Local\\Programs\\VS Code\\Code.exe', signed: true, signer: 'Microsoft Corp.', proto: 'TCP', localAddress: '127.0.0.1', localPort: 56044, remoteAddress: '203.0.113.19', remotePort: 443, state: 'Established', country: 'US · Git' },
  { pid: 1096, processName: 'svchost.exe', processPath: 'C:\\Windows\\System32\\svchost.exe', signed: true, signer: 'Microsoft Windows', proto: 'TCP', localAddress: '127.0.0.1', localPort: 57112, remoteAddress: '192.0.2.12', remotePort: 443, state: 'Established', country: 'US · OS' },
  { pid: 7400, processName: 'node.exe', processPath: 'C:\\Program Files\\nodejs\\node.exe', signed: true, signer: 'OpenJS Foundation', proto: 'TCP', localAddress: '127.0.0.1', localPort: 3000, remoteAddress: '0.0.0.0', remotePort: 0, state: 'Listen', country: 'Local' },
  { pid: 3340, processName: 'sshd.exe', processPath: 'C:\\Windows\\System32\\OpenSSH\\sshd.exe', signed: true, signer: 'Microsoft Windows', proto: 'TCP', localAddress: '0.0.0.0', localPort: 22, remoteAddress: '0.0.0.0', remotePort: 0, state: 'Listen', country: 'Local' },
];

const DEMO_THREATS = [
  { pid: 9418, processName: 'updater_svc.exe', processPath: 'C:\\Users\\DemoUser\\AppData\\Local\\Temp\\updater_svc.exe', signed: false, signer: 'Unsigned', proto: 'TCP', localAddress: '127.0.0.1', localPort: 58901, remoteAddress: '198.51.100.203', remotePort: 4444, state: 'Established', country: 'Unknown' },
  { pid: 9742, processName: 'powershell.exe', processPath: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', signed: true, signer: 'Microsoft Windows', proto: 'TCP', localAddress: '127.0.0.1', localPort: 59122, remoteAddress: '203.0.113.199', remotePort: 1337, state: 'Established', country: 'Unknown' },
  { pid: 8814, processName: 'free_nitro_tool.exe', processPath: 'C:\\Users\\DemoUser\\Downloads\\free_nitro_tool.exe', signed: false, signer: 'Unsigned', proto: 'TCP', localAddress: '127.0.0.1', localPort: 59204, remoteAddress: '192.0.2.211', remotePort: 8443, state: 'Established', country: 'Unknown' },
];

function getDemoConnections({ includeThreats = true, tick = 0 } = {}) {
  const base = DEMO_POOL.map((c, idx) => ({
    ...c,
    localPort: c.state === 'Listen' ? c.localPort : c.localPort + ((tick + idx) % 7),
  }));
  if (!includeThreats) return base;
  return [...base, ...DEMO_THREATS.map((c) => ({ ...c }))];
}

module.exports = { getDemoConnections };
