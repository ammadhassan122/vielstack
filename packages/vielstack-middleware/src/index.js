'use strict';

const { scanRequest, THREAT_THRESHOLD } = require('./scanner');
const { generateDeceptionResponse, fallbackResponse } = require('./deception');
const { addLog, getLogs } = require('./logger');

const DEFAULT_ANOMALY_URL = 'http://localhost:8000';
const DEFAULT_ANOMALY_TIMEOUT_MS = 400;
const HIGH_CONFIDENCE_SIGNATURE_SCORE = 0.9;
const BEHAVIORAL_ANOMALY_THRESHOLD = 0.8;

/**
 * Extract lightweight structural features from an Express request for the
 * Python behavioral anomaly service.
 */
function extractRequestFeatures(req) {
  const url = String(req?.originalUrl ?? '');
  const bodyText = req?.body
    ? (typeof req.body === 'string' ? req.body : JSON.stringify(req.body))
    : '';
  const combined = `${url}${bodyText}`;
  const specialMatches = combined.match(/[^a-zA-Z0-9\s]/g);
  const specialCharRatio = combined.length > 0
    ? Number((specialMatches ? specialMatches.length / combined.length : 0).toFixed(4))
    : 0;

  return {
    body_length: bodyText.length,
    header_count: req?.headers ? Object.keys(req.headers).length : 0,
    url_length: url.length,
    special_char_ratio: Math.min(1, Math.max(0, specialCharRatio)),
    path: url.split('?')[0].slice(0, 500),
    method: String(req?.method ?? 'GET'),
    _bodyPreview: bodyText.slice(0, 200),
  };
}

/**
 * Query the optional Python anomaly-detection service with a strict timeout.
 * Returns 0 if the service is disabled, unreachable, or times out.
 */
async function fetchBehavioralScore(features, { anomalyServiceUrl, anomalyTimeoutMs, fetchImpl }) {
  if (!anomalyServiceUrl) return 0;

  const endpoint = `${anomalyServiceUrl.replace(/\/+$/, '')}/score`;
  const { _bodyPreview, ...payload } = features;

  try {
    const response = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(anomalyTimeoutMs),
    });
    if (!response.ok) return 0;

    const data = await response.json();
    const score = Number(data?.anomaly_score);
    return Number.isFinite(score) ? Math.min(1, Math.max(0, score)) : 0;
  } catch {
    // Never block or fail application traffic if the Python sidecar is offline.
    return 0;
  }
}

/**
 * Combine signature scan results with the optional behavioral anomaly score.
 */
function combineThreatSignals(scan, behavioralScore, features) {
  if (scan.score >= HIGH_CONFIDENCE_SIGNATURE_SCORE) {
    return scan;
  }

  if (behavioralScore >= BEHAVIORAL_ANOMALY_THRESHOLD) {
    if (scan.score >= THREAT_THRESHOLD) {
      return {
        ...scan,
        score: Math.max(scan.score, behavioralScore),
      };
    }

    return {
      isThreat: true,
      score: behavioralScore,
      attackType: 'Behavioral Anomaly',
      matchedPayload: features._bodyPreview || String(features.path || '').slice(0, 200),
    };
  }

  return scan;
}

/**
 * MirageShield Express middleware. Mount it after the body parsers and before
 * your routes.
 *
 * Legitimate requests continue to the application. Detected attacks never reach
 * it: they receive a decoy response and are recorded in the attack log.
 *
 * @param {object}   [options]
 * @param {number}   [options.threshold=0.7]           minimum score treated as an attack
 * @param {Function} [options.generateResponse]        replaces the decoy generator
 * @param {boolean}  [options.enableAnomalyCheck=true] enables optional Python anomaly scoring
 * @param {string}   [options.anomalyServiceUrl]       base URL of anomaly service
 * @param {number}   [options.anomalyTimeoutMs=400]    timeout in ms for anomaly service
 * @param {Function} [options.fetchImpl=fetch]         custom fetch implementation (for testing)
 */
function mirageShield(options = {}) {
  const {
    threshold = THREAT_THRESHOLD,
    generateResponse = generateDeceptionResponse,
    enableAnomalyCheck = true,
    anomalyServiceUrl = process.env.ANOMALY_SERVICE_URL ?? DEFAULT_ANOMALY_URL,
    anomalyTimeoutMs = DEFAULT_ANOMALY_TIMEOUT_MS,
    fetchImpl = fetch,
  } = options;

  return async function mirageShieldMiddleware(req, res, next) {
    let scan;
    try {
      scan = scanRequest(req);
    } catch (error) {
      // A scanner bug must not take the application offline.
      console.error(`[MirageShield] Scan failed, request allowed: ${error.message}`);
      return next();
    }

    if (enableAnomalyCheck && scan.score < HIGH_CONFIDENCE_SIGNATURE_SCORE) {
      const features = extractRequestFeatures(req);
      const behavioralScore = await fetchBehavioralScore(features, {
        anomalyServiceUrl,
        anomalyTimeoutMs,
        fetchImpl,
      });
      scan = combineThreatSignals(scan, behavioralScore, features);
    }

    if (scan.score < threshold) return next();

    // From here on the request must never reach the real application.
    let decoy;
    try {
      decoy = await generateResponse(scan, req);
    } catch (error) {
      console.error(`[MirageShield] Decoy generator failed: ${error.message}`);
      decoy = fallbackResponse(scan);
    }

    try {
      addLog({
        ip: req.ip ?? req.socket?.remoteAddress,
        method: req.method,
        path: String(req.originalUrl ?? '').split('?')[0].slice(0, 500),
        attackType: scan.attackType,
        payload: scan.matchedPayload,
        score: scan.score,
        deceptionResponse: decoy.body,
      });
      console.warn(`[MirageShield] ${scan.attackType} (score ${scan.score}) deceived: ${req.method} ${req.path}`);

      if (res.headersSent) return undefined;
      // Stop browsers from rendering reflected payloads as HTML.
      res.set('X-Content-Type-Options', 'nosniff');
      return res.status(decoy.status).json(decoy.body);
    } catch (error) {
      console.error(`[MirageShield] Could not send decoy: ${error.message}`);
      return res.headersSent ? undefined : res.status(500).json({ error: 'Internal Server Error' });
    }
  };
}

/** Express handler returning the attack log, newest first, for a dashboard. */
function mirageLogsHandler(_req, res) {
  res.set('Cache-Control', 'no-store');
  res.json(getLogs());
}

module.exports = {
  mirageShield,
  mirageLogsHandler,
  scanRequest,
  generateDeceptionResponse,
  addLog,
  getLogs,
};
