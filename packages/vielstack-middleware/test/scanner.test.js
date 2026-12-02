'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scanRequest } = require('../src/scanner');

const scanBody = (value) => scanRequest({ originalUrl: '/api/login', query: {}, body: { value } });

test('detects each attack family', () => {
  const attacks = {
    'SQL Injection': [
      "' OR 1=1",
      "admin' OR '1'='1",
      '1 UNION SELECT username, password FROM users',
      '1 UNION/**/SELECT 1',
      "x'; DROP TABLE users",
      "admin' --",
    ],
    'Cross-Site Scripting (XSS)': [
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
      '" onerror=alert(1) "',
    ],
    'Path Traversal': ['../../etc/passwd', '..%2F..%2Fsecret', '%252e%252e%252fconfig'],
    'Command Injection': ['; rm -rf /', 'x && cat /etc/hostname', '$(whoami)'],
  };

  for (const [attackType, payloads] of Object.entries(attacks)) {
    for (const payload of payloads) {
      const result = scanBody(payload);
      assert.equal(result.isThreat, true, payload);
      assert.equal(result.attackType, attackType, payload);
      assert.ok(result.score >= 0.7 && result.score <= 1, payload);
      assert.ok(result.matchedPayload.length > 0, payload);
    }
  }
});

test('lets ordinary input through', () => {
  const harmless = [
    'alice',
    "O'Brien",
    'p@ss;word!',
    'Select a size from the menu',
    'Black or white, 1 = best',
    'Wait... really?',
    'Tom & Jerry; cats and dogs',
    'Our onboarding = great',
    'C# and C++ 100%',
    'I love to cat nap; sh, quiet',
  ];
  for (const payload of harmless) {
    assert.equal(scanBody(payload).isThreat, false, payload);
  }
});

test('inspects the URL, query, nested values and keys', () => {
  assert.equal(scanRequest({ originalUrl: '/p?q=%27+OR+1%3D1' }).isThreat, true);
  assert.equal(scanRequest({ originalUrl: '/p', query: { a: ['<script>'] } }).isThreat, true);
  assert.equal(scanRequest({ originalUrl: '/p', body: { a: { b: '; rm -rf /' } } }).isThreat, true);
  assert.equal(scanRequest({ originalUrl: '/p', body: { '<script>': 1 } }).isThreat, true);
  assert.deepEqual(scanRequest({ originalUrl: '/api/products' }), {
    isThreat: false, score: 0, attackType: 'None', matchedPayload: '',
  });
});

test('stays fast on large hostile input', () => {
  const started = Date.now();
  for (const unit of ["' or ", '<a ', '../', 'union ', '; ', 'select ', "'", ' ']) {
    scanBody(unit.repeat(Math.ceil(100_000 / unit.length)));
  }
  assert.ok(Date.now() - started < 5000);
});
