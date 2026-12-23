'use strict';

const ALLOWED_WEBHOOK_HOSTS = new Set([
  'discord.com',
  'discordapp.com',
  'ptb.discord.com',
  'canary.discord.com',
]);

function isValidDiscordWebhook(urlStr, allowCustomForTest = false) {
  if (!urlStr) return false;
  let u;
  try {
    u = new URL(urlStr);
  } catch {
    return false;
  }
  if (allowCustomForTest) return u.protocol === 'http:' || u.protocol === 'https:';
  return u.protocol === 'https:' && ALLOWED_WEBHOOK_HOSTS.has(u.hostname) && u.pathname.startsWith('/api/webhooks/');
}

async function sendThreatAlert({ webhookUrl, alert, timeoutMs = 7000, allowCustomHost = false }) {
  if (!webhookUrl) return { delivered: false, skipped: true, reason: 'Webhook not configured' };
  if (!isValidDiscordWebhook(webhookUrl, allowCustomHost)) {
    return { delivered: false, skipped: false, reason: 'Invalid Discord webhook URL' };
  }

  const isHigh = alert.riskLevel === 'high';
  const embed = {
    title: `${isHigh ? '🚨 HIGH-RISK' : '⚠️ UNUSUAL'} Connection — ${alert.processName}`,
    color: isHigh ? 0xff3b4d : 0xffb020,
    fields: [
      { name: 'Process / PID', value: `\`${alert.processName}\` (PID \`${alert.pid}\`)`, inline: true },
      { name: 'Remote', value: `\`${alert.remote}\``, inline: true },
      { name: 'Risk Score', value: `**${alert.riskScore}/100**`, inline: true },
      { name: 'Reasons', value: (alert.reasons || []).slice(0, 4).map((r) => `• ${r}`).join('\n') || 'Flagged heuristic', inline: false },
    ],
    footer: { text: '+1WATCH Connection Inspector' },
    timestamp: new Date(alert.detectedAt || Date.now()).toISOString(),
  };

  try {
    const res = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ embeds: [embed], allowed_mentions: { parse: [] } }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { delivered: false, skipped: false, reason: `HTTP ${res.status}` };
    return { delivered: true, skipped: false, reason: null };
  } catch (err) {
    const isTimeout = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return {
      delivered: false,
      skipped: false,
      reason: isTimeout ? `Timeout after ${timeoutMs}ms` : err?.message || 'Network error',
    };
  }
}

module.exports = { sendThreatAlert, isValidDiscordWebhook };
