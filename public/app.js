'use strict';

let currentData = { connections: [], summary: {}, timeline: [], history: [], mode: 'live' };
let activeView = 'all';
let query = '';
let paused = false;
let selectedKey = null;
const rdnsResults = new Map();

const VIEW_TITLES = {
  all: 'Live Radar',
  flagged: 'Threat Alerts',
  outbound: 'Outbound Traffic',
  listen: 'Listening Ports',
  trusted: 'Trusted Apps',
};

window.addEventListener('error', (e) => {
  const el = document.getElementById('shieldText');
  if (el) el.textContent = 'JS ERR: ' + (e.message || 'unknown').slice(0, 45);
});
window.addEventListener('unhandledrejection', (e) => {
  const el = document.getElementById('shieldText');
  if (el) el.textContent = 'ERR: ' + String(e.reason || 'rejected').slice(0, 45);
});

const isTauri = Boolean(window.__TAURI__?.core?.invoke || window.__TAURI_INTERNALS__?.invoke);
function tauriInvoke(cmd, args) {
  if (window.__TAURI__?.core?.invoke) return window.__TAURI__.core.invoke(cmd, args);
  if (window.__TAURI_INTERNALS__?.invoke) return window.__TAURI_INTERNALS__.invoke(cmd, args);
  return Promise.reject(new Error('Tauri IPC bridge unavailable'));
}

if (isTauri) {
  document.getElementById('appEdition').textContent = 'DESKTOP EDITION';
  document.getElementById('modeToggleBtn').style.display = 'block';
}

function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function rowKey(c) {
  return `${c.pid}|${c.localPort}|${c.remoteAddress}|${c.remotePort}|${c.state}`;
}

function renderChart(history) {
  const el = document.getElementById('activityChart');
  if (!history || !history.length) {
    el.innerHTML = '<svg class="chart-svg" viewBox="0 0 600 84"><line x1="0" y1="70" x2="600" y2="70" stroke="rgba(255,255,255,0.08)" stroke-dasharray="4 4"/></svg>';
    return;
  }
  const series = history.length === 1 ? [history[0], history[0]] : history;
  const maxVal = Math.max(10, ...series.map((h) => Math.max(h.outbound || 0, h.highRisk || 0)));
  const step = 600 / Math.max(1, series.length - 1);
  const outPts = series.map((h, i) => `${(i * step).toFixed(1)},${(76 - ((h.outbound || 0) / maxVal) * 64).toFixed(1)}`).join(' ');
  const highPts = series.map((h, i) => `${(i * step).toFixed(1)},${(76 - ((h.highRisk || 0) / maxVal) * 64).toFixed(1)}`).join(' ');
  el.innerHTML = `<svg class="chart-svg" viewBox="0 0 600 84" preserveAspectRatio="none">
    <line x1="0" y1="12" x2="600" y2="12" stroke="rgba(255,255,255,0.05)" />
    <line x1="0" y1="44" x2="600" y2="44" stroke="rgba(255,255,255,0.05)" />
    <line x1="0" y1="76" x2="600" y2="76" stroke="rgba(255,255,255,0.08)" />
    <polyline fill="none" stroke="#38bdf8" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" points="${outPts}" />
    <polyline fill="none" stroke="#ff3b4d" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" points="${highPts}" />
  </svg>`;
}

function renderTimeline(timeline) {
  const el = document.getElementById('timeline');
  document.getElementById('evCount').textContent = `${(timeline || []).length} events`;
  if (!timeline || !timeline.length) {
    el.innerHTML = '<div style="color:#616470;padding:6px 0">Monitoring live connection changes...</div>';
    return;
  }
  el.innerHTML = timeline.slice(0, 14).map((ev) => {
    const t = new Date(ev.at).toLocaleTimeString();
    return `<div class="fev ${esc(ev.kind)}"><span>${esc(ev.message)}</span><span class="fev-t">${esc(t)}</span></div>`;
  }).join('');
}

function renderInspector(conn) {
  const box = document.getElementById('inspector');
  if (!conn) {
    box.innerHTML = '<div class="ins-title">Process Inspector</div><div class="ins-empty">Click any connection row to inspect its signature, path, risk factors, and reverse DNS.</div>';
    return;
  }
  const color = conn.trusted ? 'var(--green)' : conn.riskLevel === 'high' ? 'var(--red)' : conn.riskLevel === 'medium' ? 'var(--amber)' : 'var(--green)';
  const sigText = conn.signed === true ? `✓ Valid (${conn.signer || 'Verified'})` : conn.signed === false ? '⚠ Unsigned Executable' : 'Unchecked / System';
  const isOut = conn.state !== 'Listen' && conn.remoteAddress && conn.remoteAddress !== '0.0.0.0';
  const dnsVal = rdnsResults.get(conn.remoteAddress);
  const reasonsHtml = !conn.trusted && (conn.reasons || []).length
    ? conn.reasons.map((r) => `<div class="reason-item">⚠ ${esc(r)}</div>`).join('')
    : '<div style="font-size:11px;color:var(--green)">✓ No suspicious heuristics triggered</div>';

  box.innerHTML = `
    <div class="ins-title">Process Inspector</div>
    <div>
      <div class="ins-proc">${esc(conn.processName)}</div>
      <div class="ins-sub">PID ${esc(conn.pid)} · ${esc(conn.proto)} · ${esc(conn.state)}</div>
    </div>
    <div class="kv">
      <div class="k">Risk Score (${conn.trusted ? 'TRUSTED' : esc(conn.riskScore) + '/100'})</div>
      <div class="gauge"><i style="width:${conn.trusted ? 10 : Math.max(8, conn.riskScore)}%;background:${color}"></i></div>
    </div>
    <div class="kv">
      <div class="k">Digital Signature</div>
      <div class="v">${esc(sigText)}</div>
    </div>
    <div class="kv">
      <div class="k">Executable Path</div>
      <div class="v">${esc(conn.processPath || 'Protected system process')}</div>
    </div>
    <div class="kv">
      <div class="k">Remote Endpoint</div>
      <div class="v">${isOut ? esc(conn.remoteAddress + ':' + conn.remotePort) : 'Listening locally (:' + esc(conn.localPort) + ')'}${dnsVal ? '\n↳ ' + esc(dnsVal) : ''}</div>
    </div>
    <div class="kv">
      <div class="k">Heuristic Analysis</div>
      ${reasonsHtml}
    </div>
    <div class="ins-actions">
      ${conn.processPath ? `<button class="ins-btn" id="insCopy" data-path="${esc(conn.processPath)}">Copy Executable Path</button>` : ''}
      ${isOut ? `<button class="ins-btn" id="insDns" data-ip="${esc(conn.remoteAddress)}">Lookup Reverse DNS</button>` : ''}
      <button class="ins-btn primary" id="insTrust" data-proc="${esc(conn.processName)}" data-action="${conn.trusted ? 'remove' : 'add'}">${conn.trusted ? 'Remove from Trusted' : 'Mark App as Trusted'}</button>
    </div>
  `;
}

function getFilteredRows() {
  return (currentData.connections || []).filter((c) => {
    if (activeView === 'flagged' && (c.riskLevel === 'low' || c.trusted)) return false;
    if (activeView === 'outbound' && c.state !== 'Established' && c.state !== 'SynSent') return false;
    if (activeView === 'listen' && c.state !== 'Listen') return false;
    if (activeView === 'trusted' && !c.trusted) return false;
    if (query) {
      const hay = `${c.processName} ${c.processPath} ${c.signer || ''} ${c.remoteAddress}:${c.remotePort} ${c.localPort} ${(c.reasons || []).join(' ')}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });
}

function renderTable() {
  const rows = getFilteredRows();
  const tb = document.getElementById('tbody');
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:32px">No matching connections in this view.</td></tr>';
    return;
  }

  let selectedConn = null;
  tb.innerHTML = rows.map((c) => {
    const k = rowKey(c);
    const isSel = k === selectedKey;
    if (isSel) selectedConn = c;
    const cls = [
      c.trusted ? 'row-trusted' : c.riskLevel === 'high' ? 'row-high' : c.riskLevel === 'medium' ? 'row-medium' : '',
      isSel ? 'selected' : '',
    ].join(' ');
    const badge = c.trusted
      ? '<span class="badge low">TRUSTED</span>'
      : `<span class="badge ${esc(c.riskLevel)}">${esc(c.riskLevel)} ${esc(c.riskScore)}</span>`;
    const sig = c.signed === true
      ? `<span class="sig ok">✓ ${esc((c.signer || 'Signed').slice(0, 18))}</span>`
      : c.signed === false
      ? '<span class="sig bad">UNSIGNED</span>'
      : '';
    const remote = c.state === 'Listen' ? '—' : `${esc(c.remoteAddress)}:${esc(c.remotePort)}`;
    return `<tr class="${cls}" data-key="${esc(k)}">
      <td>${badge}</td>
      <td><div class="app-cell">${esc(c.processName)} ${sig}</div></td>
      <td class="mono">${remote}</td>
      <td class="mono">:${esc(c.localPort)}</td>
      <td style="color:var(--muted)">${esc(c.state)}</td>
    </tr>`;
  }).join('');

  if (selectedConn) renderInspector(selectedConn);
}

function render(data) {
  currentData = data;
  const s = data.summary || {};
  const high = s.highRiskCount || 0;
  const med = s.mediumRiskCount || 0;

  document.getElementById('kHigh').textContent = String(high);
  document.getElementById('kMed').textContent = String(med);
  document.getElementById('kOut').textContent = String(s.outboundActive || 0);
  document.getElementById('kApps').textContent = String(s.uniqueApps || 0);

  document.getElementById('cAll').textContent = String(s.totalConnections || 0);
  const cFlag = document.getElementById('cFlag');
  cFlag.textContent = String(high + med);
  cFlag.className = 'cnt' + (high > 0 ? ' danger' : '');
  document.getElementById('cOut').textContent = String(s.outboundActive || 0);
  document.getElementById('cListen').textContent = String(s.listeningPorts || 0);
  document.getElementById('cTrust').textContent = String(s.trustedCount || 0);

  const sp = document.getElementById('shieldPill');
  const st = document.getElementById('shieldText');
  if (high > 0) {
    sp.className = 'shield-pill threat';
    st.textContent = `${high} HIGH-RISK DETECTED`;
  } else if (med > 0) {
    sp.className = 'shield-pill threat';
    st.textContent = `${med} WARNING${med === 1 ? '' : 'S'}`;
  } else {
    sp.className = 'shield-pill';
    st.textContent = 'SHIELD CLEAN';
  }

  const sbMode = document.getElementById('sbMode');
  sbMode.className = data.mode === 'demo' ? 'sb-demo' : 'sb-live';
  sbMode.textContent = data.mode === 'demo' ? '● DEMO MODE (SYNTHETIC)' : '● LIVE WINDOWS SCAN';
  document.getElementById('sbStats').textContent = `${s.totalConnections || 0} sockets · ${s.uniqueRemoteIps || 0} remote IPs`;
  document.getElementById('sbUpdated').textContent = 'Updated ' + new Date(data.generatedAt || Date.now()).toLocaleTimeString();

  if (isTauri) {
    document.getElementById('modeToggleBtn').textContent =
      data.mode === 'demo' ? 'Switch to Live Scan' : 'Switch to Demo Mode';
  }

  renderChart(data.history || []);
  renderTimeline(data.timeline || []);
  renderTable();
}

// Navigation
document.querySelectorAll('.nav-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    activeView = btn.dataset.view;
    document.getElementById('viewTitle').textContent = VIEW_TITLES[activeView] || 'Live Radar';
    renderTable();
  });
});

document.getElementById('searchBox').addEventListener('input', (e) => {
  query = e.target.value.trim().toLowerCase();
  renderTable();
});

document.getElementById('pauseBtn').addEventListener('click', () => {
  paused = !paused;
  const b = document.getElementById('pauseBtn');
  b.textContent = paused ? 'Resume' : 'Pause';
  b.classList.toggle('active', paused);
});

document.getElementById('tbody').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-key]');
  if (!tr) return;
  selectedKey = tr.getAttribute('data-key');
  const conn = (currentData.connections || []).find((c) => rowKey(c) === selectedKey);
  renderTable();
  renderInspector(conn);
});

document.getElementById('inspector').addEventListener('click', async (e) => {
  const copy = e.target.closest('#insCopy');
  if (copy) {
    try {
      await navigator.clipboard.writeText(copy.getAttribute('data-path') || '');
      copy.textContent = 'Copied!';
      setTimeout(() => { copy.textContent = 'Copy Executable Path'; }, 1200);
    } catch {}
    return;
  }

  const dns = e.target.closest('#insDns');
  if (dns) {
    const ip = dns.getAttribute('data-ip');
    dns.disabled = true;
    dns.textContent = 'Resolving...';
    try {
      let hostnames = [];
      if (isTauri) {
        hostnames = await tauriInvoke('lookup_rdns', { ip });
      } else {
        const res = await fetch('/api/rdns', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ip }),
        });
        if (res.ok) hostnames = (await res.json()).hostnames || [];
      }
      rdnsResults.set(ip, (hostnames || []).join(', ') || 'No PTR record');
      const conn = (currentData.connections || []).find((c) => rowKey(c) === selectedKey);
      renderInspector(conn);
    } catch {
      dns.textContent = 'Lookup Failed';
    }
    return;
  }

  const trust = e.target.closest('#insTrust');
  if (trust) {
    const processName = trust.getAttribute('data-proc');
    const action = trust.getAttribute('data-action');
    if (isTauri) {
      render(await tauriInvoke('update_whitelist', { processName, action }));
    } else {
      const res = await fetch('/api/whitelist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ processName, action }),
      });
      if (res.ok) render(await res.json());
    }
  }
});

if (isTauri) {
  document.getElementById('exportBtn').addEventListener('click', (e) => {
    e.preventDefault();
    const blob = new Blob([JSON.stringify(currentData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = '1watch-report.json';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  document.getElementById('modeToggleBtn').addEventListener('click', async () => {
    const nextDemo = currentData.mode !== 'demo';
    render(await tauriInvoke('set_mode', { demo: nextDemo }));
  });
}

document.getElementById('scanBtn').addEventListener('click', async () => {
  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  btn.textContent = '...';
  try {
    if (isTauri) {
      render(await tauriInvoke('get_snapshot'));
    } else {
      const res = await fetch('/api/scan', { method: 'POST' });
      if (res.ok) render(await res.json());
    }
  } finally {
    setTimeout(() => { btn.disabled = false; btn.textContent = 'Scan'; }, 500);
  }
});

// Direct in-process push hook from Rust (works even if WebView2 ipc.localhost is blocked by proxy/VPN)
window.__onRustSnapshot = (snap) => {
  document.getElementById('appEdition').textContent = 'DESKTOP EDITION';
  document.getElementById('modeToggleBtn').style.display = 'block';
  if (!paused) render(snap);
};

if (isTauri) {
  let inFlight = false;
  const poll = async () => {
    if (paused || inFlight) return;
    inFlight = true;
    try {
      render(await tauriInvoke('get_snapshot'));
    } catch {
      // Fallback: Rust setup thread pushes directly via window.__onRustSnapshot
    } finally {
      inFlight = false;
    }
  };
  poll();
} else {
  const es = new EventSource('/api/events');
  es.onmessage = (e) => { if (!paused) render(JSON.parse(e.data)); };
  es.onerror = () => { document.getElementById('sbMode').textContent = '● RECONNECTING...'; };
}
