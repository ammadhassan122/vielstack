'use strict';

const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '.env'), quiet: true });

const express = require('express');
const cors = require('cors');
const { mirageShield, mirageLogsHandler } = require('vielstack-middleware');

const PORT = Number(process.env.PORT) || 4000;
const DASHBOARD_ORIGIN = process.env.DASHBOARD_ORIGIN || 'http://localhost:3000';

const app = express();
app.disable('x-powered-by');

// The shield must come after the body parsers and before every protected route.
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// Attack feed for the admin dashboard. Mounted before the shield so dashboard polling is never intercepted.
app.get('/api/mirage/logs', cors({ origin: DASHBOARD_ORIGIN }), mirageLogsHandler);

app.use(mirageShield());

app.post('/api/login', (req, res) => {
  const { username, password } = req.body ?? {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
    return res.status(400).json({ success: false, message: 'username and password are required.' });
  }
  // Demo only: any non-empty credentials are accepted.
  return res.json({
    success: true,
    message: 'Welcome to Victim E-Commerce Store!',
    token: 'real-jwt-token-123',
  });
});

app.get('/api/products', (_req, res) => {
  res.json({
    products: [
      { id: 1, name: 'Wireless Headphones', price: 79.99, inStock: true },
      { id: 2, name: 'Mechanical Keyboard', price: 109.5, inStock: true },
      { id: 3, name: 'USB-C Docking Station', price: 149.0, inStock: false },
    ],
  });
});

app.use((err, _req, res, _next) => {
  const status = err.status >= 400 && err.status < 500 ? err.status : 500;
  if (status === 500) console.error(err);
  res.status(status).json({ error: status === 500 ? 'Internal Server Error' : 'Bad Request' });
});

// Local interface only: this app exists to be attacked.
app.listen(PORT, '127.0.0.1', (error) => {
  if (error) throw error;
  console.log(`Victim store listening on http://localhost:${PORT}`);
});
