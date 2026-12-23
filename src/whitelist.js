'use strict';

const fs = require('node:fs');
const path = require('node:path');

class WhitelistStore {
  constructor(filePath = null) {
    this.filePath = filePath;
    this.names = new Set();
    this._load();
  }

  _normalize(name) {
    return String(name || '').trim().toLowerCase().slice(0, 120);
  }

  _load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          const norm = this._normalize(item);
          if (norm) this.names.add(norm);
        }
      }
    } catch {
      // Ignore corrupt file
    }
  }

  _save() {
    if (!this.filePath) return;
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.list(), null, 2), 'utf8');
      fs.renameSync(tmp, this.filePath);
    } catch (err) {
      console.error('[+1WATCH] Failed to save whitelist:', err.message);
    }
  }

  has(name) {
    return this.names.has(this._normalize(name));
  }

  add(name) {
    const norm = this._normalize(name);
    if (!norm) return false;
    this.names.add(norm);
    this._save();
    return true;
  }

  remove(name) {
    const norm = this._normalize(name);
    const removed = this.names.delete(norm);
    if (removed) this._save();
    return removed;
  }

  list() {
    return Array.from(this.names).sort();
  }
}

module.exports = { WhitelistStore };
