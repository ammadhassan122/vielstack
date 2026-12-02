'use strict';

/**
 * In-memory attack log, newest first. Entries are lost on restart and are not
 * shared between processes.
 */

const crypto = require('node:crypto');

const MAX_LOGS = 50;
const attackLogs = [];

/**
 * @param {object} entry ip, method, path, attackType, payload, score, deceptionResponse
 * @returns {object} the stored record
 */
function addLog(entry = {}) {
  const record = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ip: entry.ip ?? 'unknown',
    method: entry.method ?? 'UNKNOWN',
    path: entry.path ?? '',
    attackType: entry.attackType ?? 'Unknown',
    payload: entry.payload ?? '',
    score: entry.score ?? 0,
    deceptionResponse: entry.deceptionResponse ?? null,
    status: 'DECEIVED',
  };
  attackLogs.unshift(record);
  attackLogs.length = Math.min(attackLogs.length, MAX_LOGS);
  return record;
}

/** A copy, so callers cannot modify the log. */
function getLogs() {
  return structuredClone(attackLogs);
}

module.exports = { addLog, getLogs, MAX_LOGS };
