'use strict';

const { isLocalAddress } = require('./analyzer');

const MAX_TIMELINE = 40;
const MAX_HISTORY = 40;

/**
 * Tracks diffs across snapshots to build:
 *  - Live Event Timeline (new outbound connections, high-risk threats, closures)
 *  - Rolling Activity Graph history (outbound vs highRisk/mediumRisk counts)
 */
class EventTracker {
  constructor() {
    this.seenConnKeys = new Set();
    this.seenAlertIds = new Set();
    this.initialized = false;
    this.timeline = [];
    this.history = [];
  }

  _pushEvent(ev) {
    this.timeline.unshift({ ...ev, at: ev.at || Date.now() });
    if (this.timeline.length > MAX_TIMELINE) {
      this.timeline.length = MAX_TIMELINE;
    }
  }

  /**
   * Returns { newHighRiskAlerts, timeline, history }
   */
  record(snapshot) {
    const now = snapshot.generatedAt || Date.now();
    const currentKeys = new Set();
    const newHighRiskAlerts = [];

    for (const c of snapshot.connections || []) {
      const isOut = (c.state === 'Established' || c.state === 'SynSent') && !isLocalAddress(c.remoteAddress);
      if (!isOut) continue;
      const key = `${c.pid}|${c.processName}|${c.remoteAddress}:${c.remotePort}`;
      currentKeys.add(key);

      if (!this.seenConnKeys.has(key)) {
        if (c.riskLevel === 'high' && !c.trusted) {
          this._pushEvent({
            kind: 'high_risk',
            processName: c.processName,
            remote: `${c.remoteAddress}:${c.remotePort}`,
            message: `${c.processName} opened HIGH-RISK connection to ${c.remoteAddress}:${c.remotePort}`,
            at: now,
          });
        } else if (this.initialized) {
          this._pushEvent({
            kind: 'new_outbound',
            processName: c.processName,
            remote: `${c.remoteAddress}:${c.remotePort}`,
            message: `${c.processName} connected to ${c.remoteAddress}:${c.remotePort}`,
            at: now,
          });
        }
      }
    }

    if (this.initialized) {
      for (const oldKey of this.seenConnKeys) {
        if (!currentKeys.has(oldKey)) {
          const [, proc, remote] = oldKey.split('|');
          this._pushEvent({
            kind: 'closed',
            processName: proc,
            remote,
            message: `${proc} closed connection to ${remote}`,
            at: now,
          });
        }
      }
    }

    for (const a of snapshot.alerts || []) {
      if (a.riskLevel === 'high' && !this.seenAlertIds.has(a.id)) {
        this.seenAlertIds.add(a.id);
        newHighRiskAlerts.push(a);
      }
    }
    if (this.seenAlertIds.size > 2000) this.seenAlertIds.clear();

    this.seenConnKeys = currentKeys;
    this.initialized = true;

    this.history.push({
      at: now,
      outbound: snapshot.summary?.outboundActive || 0,
      highRisk: snapshot.summary?.highRiskCount || 0,
      mediumRisk: snapshot.summary?.mediumRiskCount || 0,
    });
    if (this.history.length > MAX_HISTORY) this.history.shift();

    return {
      newHighRiskAlerts,
      timeline: this.timeline,
      history: this.history,
    };
  }
}

module.exports = { EventTracker };
