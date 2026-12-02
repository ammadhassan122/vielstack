'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { mirageShield, mirageLogsHandler, getLogs } = require('../src');

function fakeResponse() {
  return {
    headersSent: false,
    headers: {},
    set(name, value) { this.headers[name] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
}

const request = (body) => ({
  method: 'POST', originalUrl: '/api/login', path: '/api/login', ip: '127.0.0.1', query: {}, body,
});

test('legitimate requests reach the application', async () => {
  let passed = false;
  await mirageShield()(request({ username: 'alice' }), fakeResponse(), () => { passed = true; });
  assert.equal(passed, true);
});

test('attacks are answered with the decoy and logged', async () => {
  const res = fakeResponse();
  const shield = mirageShield({
    generateResponse: async () => ({ status: 500, body: { errno: 1064 } }),
  });
  await shield(request({ username: "' OR 1=1" }), res, () => assert.fail('reached the app'));
  assert.equal(res.statusCode, 500);
  assert.deepEqual(res.body, { errno: 1064 });
  assert.equal(getLogs()[0].status, 'DECEIVED');
  assert.equal(getLogs()[0].attackType, 'SQL Injection');
});

test('a failing generator still never reaches the application', async () => {
  const res = fakeResponse();
  const shield = mirageShield({ generateResponse: async () => { throw new Error('down'); } });
  await shield(request({ q: '<script>' }), res, () => assert.fail('reached the app'));
  assert.equal(res.statusCode, 200);
});

test('keeps only the latest 50 logs', async () => {
  const shield = mirageShield({ generateResponse: async () => ({ status: 200, body: {} }) });
  for (let i = 0; i < 60; i++) {
    await shield(request({ q: `<script>${i}` }), fakeResponse(), () => {});
  }
  const res = fakeResponse();
  mirageLogsHandler({}, res);
  assert.equal(res.body.length, 50);
  assert.match(res.body[0].payload, /<script>59/);
});

test('high behavioral anomaly score triggers deception', async () => {
  const res = fakeResponse();
  const shield = mirageShield({
    anomalyServiceUrl: 'http://anomaly.local:8000',
    fetchImpl: async () => ({
      ok: true,
      json: async () => ({ anomaly_score: 0.91, is_anomalous: true }),
    }),
    generateResponse: async () => ({ status: 200, body: { ok: true, decoy: true } }),
  });

  await shield(request({ note: 'unusual-length-payload' }), res, () => assert.fail('reached the app'));
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.body, { ok: true, decoy: true });
  assert.equal(getLogs()[0].attackType, 'Behavioral Anomaly');
  assert.equal(getLogs()[0].score, 0.91);
});

test('unreachable anomaly service lets normal requests pass through', async () => {
  let passed = false;
  const shield = mirageShield({
    anomalyServiceUrl: 'http://anomaly.local:8000',
    fetchImpl: async () => { throw new Error('ECONNREFUSED'); },
  });

  await shield(request({ username: 'bob' }), fakeResponse(), () => { passed = true; });
  assert.equal(passed, true);
});
