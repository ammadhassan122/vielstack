'use strict';

/**
 * OWASP-style request scanner.
 *
 * Each rule carries a confidence score. Rules below the blocking threshold
 * (0.7) are deliberately weak signals that also occur in ordinary text, so on
 * their own they never block a request.
 */

const THREAT_THRESHOLD = 0.7;

// Bounds that keep scanning cheap for hostile input.
const MAX_STRING_LENGTH = 100_000;
const MAX_VALUES = 5_000;
const MAX_DEPTH = 10;
const MAX_MATCH_LENGTH = 200;

// Every quantifier is bounded or non-overlapping to avoid catastrophic backtracking.
const RULES = [
  // ── SQL injection ──────────────────────────────────────────────────────────
  {
    attackType: 'SQL Injection',
    score: 0.95,
    // ' OR 1=1   " OR "a"="a   ') AND 2=2
    pattern: /['"`]\s{0,10}\)?\s{0,10}\b(?:or|and)\b\s{1,10}\(?\s{0,10}(['"`]?)(\w{1,30})\1\s{0,10}=\s{0,10}['"`]?\2(?!\w)/i,
  },
  {
    attackType: 'SQL Injection',
    score: 0.95,
    pattern: /\bunion\b\s{1,20}(?:(?:all|distinct)\s{1,20})?\bselect\b/i,
  },
  {
    attackType: 'SQL Injection',
    score: 0.95,
    // ; DROP TABLE users   '; DELETE FROM accounts
    pattern: /;\s{0,10}(?:drop\s{1,10}(?:table|database|schema)|truncate\s{1,10}table|delete\s{1,10}from|insert\s{1,10}into|alter\s{1,10}table|update\s{1,10}\w{1,60}\s{1,10}set)\b/i,
  },
  {
    attackType: 'SQL Injection',
    score: 0.9,
    // Time based and metadata probes
    pattern: /\b(?:sleep|pg_sleep|benchmark)\s{0,5}\(\s{0,5}\d|\bwaitfor\s{1,10}delay\b|\binformation_schema\s{0,5}\.|\bload_file\s{0,5}\(|\binto\s{1,10}outfile\b/i,
  },
  {
    attackType: 'SQL Injection',
    score: 0.85,
    // admin' --    x' #
    pattern: /\w['"`]\s{0,10}\)?\s{0,10}(?:--(?:\s|$)|#\s{0,10}$|\/\*)/,
  },
  {
    attackType: 'SQL Injection',
    score: 0.8,
    // ' OR 1   ' or true
    pattern: /['"`]\s{0,10}\)?\s{0,10}\bor\b\s{1,10}(?:true\b|\d{1,10}\s{0,10}(?:--|#|$))/i,
  },
  {
    attackType: 'SQL Injection',
    score: 0.4,
    pattern: /\bselect\b[^;]{1,100}?\bfrom\b/i,
  },

  // ── Cross-site scripting ───────────────────────────────────────────────────
  {
    attackType: 'Cross-Site Scripting (XSS)',
    score: 0.95,
    pattern: /<\s{0,5}\/?\s{0,5}script\b/i,
  },
  {
    attackType: 'Cross-Site Scripting (XSS)',
    score: 0.9,
    // <img src=x onerror=alert(1)>
    pattern: /<[a-z][^<>]{0,200}?[\s/'"]on[a-z]{3,30}\s{0,5}=/i,
  },
  {
    attackType: 'Cross-Site Scripting (XSS)',
    score: 0.85,
    // Event handlers injected into an existing attribute: " onerror=...
    pattern: /\bon(?:error|load|click|mouseover|focus|toggle|animationstart)\s{0,5}=/i,
  },
  {
    attackType: 'Cross-Site Scripting (XSS)',
    score: 0.85,
    pattern: /\bjavascript\s{0,5}:\s{0,5}(?:[\w$.]{1,40}\s{0,5}[(`=])|<\s{0,5}(?:iframe|object|embed|svg)\b[^<>]{0,200}?(?:src|data|href)\s{0,5}=\s{0,5}['"]?\s{0,5}(?:javascript|data):/i,
  },

  // ── Path traversal ─────────────────────────────────────────────────────────
  {
    attackType: 'Path Traversal',
    score: 0.95,
    pattern: /(?:\.\.[\\/]){1,20}[^\s]{0,100}?(?:etc[\\/](?:passwd|shadow|hosts)|windows[\\/]|boot\.ini|\.env\b|id_rsa)/i,
  },
  {
    attackType: 'Path Traversal',
    score: 0.75,
    pattern: /(?:^|[\\/=:\s])\.\.[\\/]/,
  },
  {
    attackType: 'Path Traversal',
    score: 0.9,
    pattern: /(?:^|[=\s])\/etc\/(?:passwd|shadow)\b/i,
  },

  // ── Command injection ──────────────────────────────────────────────────────
  {
    attackType: 'Command Injection',
    score: 0.95,
    // ; rm -rf /    && rm -fr
    pattern: /(?:;|\||&&|\n)\s{0,10}(?:sudo\s{1,10})?rm\s{1,10}-[a-z]{0,10}(?:rf|fr|r\b|f\b)/i,
  },
  {
    attackType: 'Command Injection',
    score: 0.85,
    // Shell separator followed by a command that has arguments or ends the value
    pattern: /(?:;|\||&&)\s{0,10}(?:cat|wget|curl|nc|ncat|bash|sh|zsh|powershell|cmd\.exe|whoami|uname|chmod|chown)(?:\s{1,10}(?:-{1,2}\w|\/|https?:|\d{1,3}\.)|\s{0,10}(?:$|;|\||&))/i,
  },
  {
    attackType: 'Command Injection',
    score: 0.85,
    pattern: /\$\(\s{0,5}(?:cat|id|whoami|uname|curl|wget|rm|ls)\b[^)]{0,200}\)|`\s{0,5}(?:cat|id|whoami|uname|curl|wget|rm)\b[^`]{0,200}`/i,
  },
];

function safeDecode(value) {
  // Decode valid escapes one run at a time so a stray "%" cannot disable decoding.
  return value.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
}

/** The raw string plus its decoded forms, to catch single and double encoding. */
function variants(raw) {
  const input = raw.slice(0, MAX_STRING_LENGTH);
  const once = safeDecode(input);
  const twice = safeDecode(once);
  const all = [input, once, twice];
  // SQL comments are a common way to replace spaces: UNION/**/SELECT
  if (twice.includes('/*')) all.push(twice.replace(/\/\*[^*]{0,100}\*\//g, ' '));
  return [...new Set(all)];
}

/** Every string in the value, including object keys. */
function collectStrings(root) {
  const strings = [];
  const stack = [[root, 0]];
  let visited = 0;

  while (stack.length && visited < MAX_VALUES) {
    const [value, depth] = stack.pop();
    visited += 1;

    if (typeof value === 'string') {
      strings.push(value);
    } else if (Buffer.isBuffer(value)) {
      strings.push(value.toString('utf8', 0, MAX_STRING_LENGTH));
    } else if (value && typeof value === 'object' && depth < MAX_DEPTH) {
      for (const [key, child] of Object.entries(value)) {
        if (!Array.isArray(value)) strings.push(key);
        stack.push([child, depth + 1]);
      }
    }
  }
  return strings;
}

/**
 * Inspect an Express request.
 *
 * @param {import('express').Request} req
 * @returns {{ isThreat: boolean, score: number, attackType: string, matchedPayload: string }}
 */
function scanRequest(req) {
  // In URLs "+" means a space; in bodies it is a literal plus.
  const url = String(req?.originalUrl ?? '').replace(/\+/g, ' ');
  const candidates = [url, ...collectStrings(req?.query), ...collectStrings(req?.body)];

  let best = { score: 0, attackType: 'None', matchedPayload: '' };

  for (const candidate of candidates) {
    for (const text of variants(candidate)) {
      for (const rule of RULES) {
        if (rule.score <= best.score) continue;
        const match = rule.pattern.exec(text);
        if (!match) continue;
        // Include some surrounding text so the log shows the attack in context.
        const start = Math.max(0, match.index - 40);
        best = {
          score: rule.score,
          attackType: rule.attackType,
          matchedPayload: text.slice(start, start + MAX_MATCH_LENGTH).trim(),
        };
      }
    }
  }

  return { isThreat: best.score >= THREAT_THRESHOLD, ...best };
}

module.exports = { scanRequest, THREAT_THRESHOLD };
