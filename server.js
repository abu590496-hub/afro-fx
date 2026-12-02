'use strict';

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const { Pool } = require('pg');

const app = express();

// ================= CONFIGURATION =================
const PORT = Number(process.env.PORT || 3000);
const APP_ENV = process.env.APP_ENV || 'development';
const DATABASE_URL = process.env.DATABASE_URL || '';
const PGSSL = String(process.env.PGSSL || '').toLowerCase() === 'true';
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-in-production-32chars!';
const JWT_EXPIRES_IN_SEC = Number(process.env.JWT_EXPIRES_IN_SEC || 3600);
const REFRESH_TOKEN_TTL_DAYS = Number(process.env.REFRESH_TOKEN_TTL_DAYS || 14);
const FEE_BPS = BigInt(process.env.FEE_BPS || 50); // 50 bps = 0.50%
const FX_RATE_URL = process.env.FX_RATE_URL || '';
const FX_CACHE_TTL_MS = Number(process.env.FX_CACHE_TTL_MS || 60000);
const AUTO_MIGRATE = String(process.env.AUTO_MIGRATE || 'true').toLowerCase() !== 'false';
const TRUST_PROXY = Number(process.env.TRUST_PROXY || (APP_ENV === 'production' ? 1 : 0));

const SUPPORTED_CURRENCIES = ['NGN', 'XOF', 'GHS', 'ZAR', 'KES'];
const MINOR_UNITS = {
  NGN: 100n,
  XOF: 1n,
  GHS: 100n,
  ZAR: 100n,
  KES: 100n,
};

// Static fallback rates relative to 1 NGN (in major units)
const FALLBACK_RATES_PER_NGN = {
  NGN: 1,
  XOF: 0.38,
  GHS: 0.0098,
  ZAR: 0.0115,
  KES: 0.082,
};

let fxCache = {
  expiresAt: 0,
  ratesPerNgn: { ...FALLBACK_RATES_PER_NGN },
  source: 'static_fallback',
};

if (TRUST_PROXY > 0) {
  app.set('trust proxy', TRUST_PROXY);
}

app.use(helmet());
app.use(express.json({ limit: '1mb' }));

const corsOrigins = (process.env.CORS_ORIGINS || '*')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || corsOrigins.includes('*') || corsOrigins.includes(origin)) {
        return callback(null, true);
      }
      return callback(new Error('CORS origin not allowed'));
    },
    credentials: true,
  })
);

app.use(
  rateLimit({
    windowMs: Number(process.env.RATE_LIMIT_WINDOW_MS || 60000),
    max: Number(process.env.RATE_LIMIT_MAX || 120),
    standardHeaders: true,
    legacyHeaders: false,
  })
);

// Serve static frontend assets and index.html on root route
app.use(express.static(__dirname));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ================= POSTGRES POOL =================
function createPool(connectionString = DATABASE_URL) {
  if (!connectionString) {
    throw new Error('DATABASE_URL is required');
  }
  const useSsl = PGSSL || /render\.com|neon\.tech|supabase\.co|sslmode=require/i.test(connectionString);
  return new Pool({
    connectionString,
    ssl: useSsl ? { rejectUnauthorized: false } : false,
  });
}

const pool = DATABASE_URL ? createPool(DATABASE_URL) : null;

// ================= CRYPTO & TOKEN HELPERS =================
function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(str) {
  const padded = String(str).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
}

function signAccessToken(payload) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const fullPayload = {
    ...payload,
    iat: now,
    exp: now + JWT_EXPIRES_IN_SEC,
  };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(fullPayload));
  const data = `${encodedHeader}.${encodedPayload}`;
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(data).digest();
  return `${data}.${base64UrlEncode(sig)}`;
}

function verifyAccessToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed token');
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const data = `${encodedHeader}.${encodedPayload}`;
  const expectedSig = crypto.createHmac('sha256', JWT_SECRET).update(data).digest();
  const actualSig = Buffer.from(
    encodedSig.replace(/-/g, '+').replace(/_/g, '/'),
    'base64'
  );
  if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
    throw new Error('Invalid token signature');
  }
  const payload = JSON.parse(base64UrlDecode(encodedPayload));
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || now >= payload.exp) {
    throw new Error('Token expired');
  }
  return payload;
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const [salt, keyHex] = String(storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(String(password), salt, 64);
  const stored = Buffer.from(keyHex, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function hashRefreshToken(rawToken) {
  return crypto.createHash('sha256').update(String(rawToken)).digest('hex');
}

function generateRefreshToken() {
  return crypto.randomBytes(40).toString('hex');
}

// ================= SCHEMA & SEED =================
async function ensureSchema(db) {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      full_name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT DEFAULT '',
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallets (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      currency TEXT NOT NULL,
      balance_minor BIGINT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, currency)
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      revoked BOOLEAN NOT NULL DEFAULT FALSE,
      replaced_by_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS idempotency_keys (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      response_json JSONB NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, idempotency_key)
    );

    CREATE TABLE IF NOT EXISTS ledger_entries (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL,
      entry_type TEXT NOT NULL,
      currency TEXT NOT NULL,
      amount_minor BIGINT NOT NULL,
      balance_after_minor BIGINT NOT NULL,
      rate_source TEXT DEFAULT 'system',
      channel TEXT DEFAULT '',
      reference_note TEXT DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function seedUserWallets(client, userId) {
  const starterBalances = {
    NGN: 250000n * MINOR_UNITS.NGN,
    XOF: 150000n * MINOR_UNITS.XOF,
    GHS: 1200n * MINOR_UNITS.GHS,
    ZAR: 1500n * MINOR_UNITS.ZAR,
    KES: 12000n * MINOR_UNITS.KES,
  };

  for (const currency of SUPPORTED_CURRENCIES) {
    await client.query(
      `
      INSERT INTO wallets (user_id, currency, balance_minor)
      VALUES ($1, $2, $3)
      ON CONFLICT (user_id, currency) DO NOTHING
      `,
      [userId, currency, starterBalances[currency].toString()]
    );
  }
}

async function issueSessionTokens(client, user) {
  const accessToken = signAccessToken({
    sub: user.id,
    email: user.email,
    name: user.full_name,
  });
  const rawRefresh = generateRefreshToken();
  const refreshHash = hashRefreshToken(rawRefresh);
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);

  await client.query(
    `
    INSERT INTO refresh_tokens (user_id, token_hash, expires_at, revoked)
    VALUES ($1, $2, $3, FALSE)
    `,
    [user.id, refreshHash, expiresAt.toISOString()]
  );

  return {
    accessToken,
    refreshToken: rawRefresh,
    expiresIn: JWT_EXPIRES_IN_SEC,
    user: {
      id: user.id,
      fullName: user.full_name,
      email: user.email,
      phone: user.phone || '',
    },
  };
}

// ================= FX RATE ENGINE =================
async function getFxRates() {
  const now = Date.now();
  if (now < fxCache.expiresAt) {
    return fxCache;
  }

  if (FX_RATE_URL) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(FX_RATE_URL, { signal: controller.signal });
      clearTimeout(timeout);

      if (res.ok) {
        const data = await res.json();
        const candidate = data?.ratesPerNgn || data?.rates || {};
        const nextRates = { NGN: 1 };
        let validCount = 0;

        for (const cur of SUPPORTED_CURRENCIES) {
          if (cur === 'NGN') continue;
          const val = Number(candidate[cur]);
          if (Number.isFinite(val) && val > 0) {
            nextRates[cur] = val;
            validCount += 1;
          } else {
            nextRates[cur] = FALLBACK_RATES_PER_NGN[cur];
          }
        }

        if (validCount > 0) {
          fxCache = {
            expiresAt: now + FX_CACHE_TTL_MS,
            ratesPerNgn: nextRates,
            source: 'live_api',
          };
          return fxCache;
        }
      }
    } catch (_) {
      // Fall through to cached or static fallback
    }
  }

  fxCache = {
    expiresAt: now + Math.min(FX_CACHE_TTL_MS, 15000),
    ratesPerNgn: { ...FALLBACK_RATES_PER_NGN },
    source: 'static_fallback',
  };
  return fxCache;
}

function getPairRate(ratesPerNgn, fromCurrency, toCurrency) {
  if (fromCurrency === toCurrency) return 1;
  const fromPerNgn = ratesPerNgn[fromCurrency];
  const toPerNgn = ratesPerNgn[toCurrency];
  if (!fromPerNgn || !toPerNgn) {
    throw new Error('Unsupported currency pair');
  }
  return toPerNgn / fromPerNgn;
}

// ================= AUTH MIDDLEWARE =================
function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) {
    return res.status(401).json({ error: 'Missing Bearer token' });
  }
  try {
    req.auth = verifyAccessToken(match[1].trim());
    return next();
  } catch (err) {
    return res.status(401).json({ error: err.message || 'Unauthorized' });
  }
}

// ================= ROUTES =================
app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    const fx = await getFxRates();
    return res.json({
      ok: true,
      service: 'AFRO-FX',
      company: "A'A JZ INTERNATIONAL NG LIMITED",
      env: APP_ENV,
      fxSource: fx.source,
      currencies: SUPPORTED_CURRENCIES,
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'Database unavailable' });
  }
});

app.get('/api/fx/rates', async (req, res) => {
  const fx = await getFxRates();
  return res.json({
    base: 'NGN',
    feeBps: Number(FEE_BPS),
    source: fx.source,
    ratesPerNgn: fx.ratesPerNgn,
  });
});

app.post('/api/auth/register', async (req, res) => {
  const fullName = String(req.body?.fullName || req.body?.name || '').trim();
  const email = String(req.body?.email || '').trim().toLowerCase();
  const phone = String(req.body?.phone || '').trim();
  const password = String(req.body?.password || '');

  if (!fullName || !email || !password || password.length < 8) {
    return res.status(400).json({
      error: 'fullName, valid email, and password (min 8 chars) are required',
    });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const existing = await client.query('SELECT id FROM users WHERE email = $1', [email]);
    if (existing.rows.length > 0) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Email already registered' });
    }

    const userId = `usr_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
    const passwordHash = hashPassword(password);

    const inserted = await client.query(
      `
      INSERT INTO users (id, full_name, email, phone, password_hash)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id, full_name, email, phone
      `,
      [userId, fullName, email, phone, passwordHash]
    );

    await seedUserWallets(client, userId);
    const session = await issueSessionTokens(client, inserted.rows[0]);
    await client.query('COMMIT');
    return res.status(201).json(session);
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
});

app.post('/api/auth/login', async (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!email || !password) {
    return res.status(400).json({ error: 'email and password are required' });
  }

  const client = await pool.connect();
  try {
    const found = await client.query(
      'SELECT id, full_name, email, phone, password_hash FROM users WHERE email = $1',
      [email]
    );
    if (found.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const user = found.rows[0];
    if (!verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    await client.query('BEGIN');
    await seedUserWallets(client, user.id);
    const session = await issueSessionTokens(client, user);
    await client.query('COMMIT');
    return res.json(session);
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Login failed' });
  } finally {
    client.release();
  }
});

app.post('/api/auth/refresh', async (req, res) => {
  const rawRefresh = String(req.body?.refreshToken || '').trim();
  if (!rawRefresh) {
    return res.status(400).json({ error: 'refreshToken is required' });
  }

  const tokenHash = hashRefreshToken(rawRefresh);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const resRow = await client.query(
      'SELECT id, user_id, expires_at, revoked FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE',
      [tokenHash]
    );

    if (resRow.rows.length === 0) {
      await client.query('ROLLBACK');
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    const row = resRow.rows[0];
    if (row.revoked) {
      await client.query('UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1', [row.user_id]);
      await client.query('COMMIT');
      return res.status(401).json({ error: 'Refresh token reuse detected; session revoked' });
    }

    if (new Date(row.expires_at).getTime() <= Date.now()) {
      await client.query('UPDATE refresh_tokens SET revoked = TRUE WHERE id = $1', [row.id]);
      await client.query('COMMIT');
      return res.status(401).json({ error: 'Refresh token expired' });
    }

    const nextRawRefresh = generateRefreshToken();
    const nextHash = hashRefreshToken(nextRawRefresh);
    const nextExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);

    await client.query(
      'UPDATE refresh_tokens SET revoked = TRUE, replaced_by_hash = $1 WHERE id = $2',
      [nextHash, row.id]
    );
    await client.query(
      'INSERT INTO refresh_tokens (user_id, token_hash, expires_at, revoked) VALUES ($1, $2, $3, FALSE)',
      [row.user_id, nextHash, nextExpiresAt.toISOString()]
    );

    const userRes = await client.query(
      'SELECT id, full_name, email, phone FROM users WHERE id = $1',
      [row.user_id]
    );
    const user = userRes.rows[0] || { id: row.user_id, email: '', full_name: row.user_id, phone: '' };
    const accessToken = signAccessToken({
      sub: user.id,
      email: user.email,
      name: user.full_name,
    });

    await client.query('COMMIT');
    return res.json({
      accessToken,
      refreshToken: nextRawRefresh,
      expiresIn: JWT_EXPIRES_IN_SEC,
      user: {
        id: user.id,
        fullName: user.full_name,
        email: user.email,
        phone: user.phone || '',
      },
    });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Token refresh failed' });
  } finally {
    client.release();
  }
});

app.post('/api/auth/logout', async (req, res) => {
  const rawRefresh = String(req.body?.refreshToken || '').trim();
  if (rawRefresh) {
    await pool.query('UPDATE refresh_tokens SET revoked = TRUE WHERE token_hash = $1', [
      hashRefreshToken(rawRefresh),
    ]);
  }
  return res.json({ ok: true });
});

app.get('/api/wallets', requireAuth, async (req, res) => {
  const userId = req.auth.sub;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await seedUserWallets(client, userId);
    const rows = await client.query(
      'SELECT currency, balance_minor FROM wallets WHERE user_id = $1 ORDER BY currency ASC',
      [userId]
    );
    await client.query('COMMIT');

    const wallets = rows.rows.map((r) => {
      const minor = BigInt(r.balance_minor);
      const scale = MINOR_UNITS[r.currency] || 100n;
      const major = Number(minor) / Number(scale);
      return {
        currency: r.currency,
        balanceMinor: minor.toString(),
        balanceMajor: major,
      };
    });

    return res.json({ userId, wallets });
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Failed to load wallets' });
  } finally {
    client.release();
  }
});

app.post('/api/swap', requireAuth, async (req, res) => {
  const userId = req.auth.sub;
  const fromCurrency = String(req.body?.fromCurrency || '').toUpperCase();
  const toCurrency = String(req.body?.toCurrency || '').toUpperCase();
  const amountMajor = Number(req.body?.amountMajor);
  const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotencyKey || '').trim();

  if (!SUPPORTED_CURRENCIES.includes(fromCurrency) || !SUPPORTED_CURRENCIES.includes(toCurrency)) {
    return res.status(400).json({ error: 'Unsupported currency' });
  }
  if (fromCurrency === toCurrency) {
    return res.status(400).json({ error: 'fromCurrency and toCurrency must differ' });
  }
  if (!Number.isFinite(amountMajor) || amountMajor <= 0) {
    return res.status(400).json({ error: 'amountMajor must be positive' });
  }
  if (!idempotencyKey) {
    return res.status(400).json({ error: 'Idempotency-Key header is required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const idem = await client.query(
      'SELECT response_json FROM idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
      [userId, idempotencyKey]
    );
    if (idem.rows.length > 0) {
      await client.query('COMMIT');
      return res.status(200).json({ ...idem.rows[0].response_json, idempotentReplay: true });
    }

    await seedUserWallets(client, userId);

    const fromScale = MINOR_UNITS[fromCurrency];
    const toScale = MINOR_UNITS[toCurrency];
    const debitMinor = BigInt(Math.round(amountMajor * Number(fromScale)));
    if (debitMinor <= 0n) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Amount too small' });
    }

    const walletRes = await client.query(
      'SELECT currency, balance_minor FROM wallets WHERE user_id = $1 AND currency IN ($2, $3) FOR UPDATE',
      [userId, fromCurrency, toCurrency]
    );

    const balanceMap = {};
    for (const row of walletRes.rows) {
      balanceMap[row.currency] = BigInt(row.balance_minor);
    }

    const currentFromMinor = balanceMap[fromCurrency] ?? 0n;
    const currentToMinor = balanceMap[toCurrency] ?? 0n;

    if (currentFromMinor < debitMinor) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: `Insufficient ${fromCurrency} balance` });
    }

    const fx = await getFxRates();
    const rawRate = getPairRate(fx.ratesPerNgn, fromCurrency, toCurrency);
    const feeMultiplier = 1 - Number(FEE_BPS) / 10000;
    const grossToMajor = (Number(debitMinor) / Number(fromScale)) * rawRate;
    const netToMajor = grossToMajor * feeMultiplier;
    const creditMinor = BigInt(Math.max(1, Math.round(netToMajor * Number(toScale))));

    const nextFromMinor = currentFromMinor - debitMinor;
    const nextToMinor = currentToMinor + creditMinor;

    await client.query(
      'UPDATE wallets SET balance_minor = $1, updated_at = NOW() WHERE user_id = $2 AND currency = $3',
      [nextFromMinor.toString(), userId, fromCurrency]
    );
    await client.query(
      'UPDATE wallets SET balance_minor = $1, updated_at = NOW() WHERE user_id = $2 AND currency = $3',
      [nextToMinor.toString(), userId, toCurrency]
    );

    await client.query(
      `
      INSERT INTO ledger_entries (user_id, entry_type, currency, amount_minor, balance_after_minor, rate_source, reference_note)
      VALUES ($1, 'SWAP_DEBIT', $2, $3, $4, $5, $6)
      `,
      [userId, fromCurrency, (-debitMinor).toString(), nextFromMinor.toString(), fx.source, `Swap to ${toCurrency}`]
    );

    await client.query(
      `
      INSERT INTO ledger_entries (user_id, entry_type, currency, amount_minor, balance_after_minor, rate_source, reference_note)
      VALUES ($1, 'SWAP_CREDIT', $2, $3, $4, $5, $6)
      `,
      [userId, toCurrency, creditMinor.toString(), nextToMinor.toString(), fx.source, `Swap from ${fromCurrency}`]
    );

    const payload = {
      ok: true,
      fromCurrency,
      toCurrency,
      debitedMajor: Number(debitMinor) / Number(fromScale),
      creditedMajor: Number(creditMinor) / Number(toScale),
      feeBps: Number(FEE_BPS),
      rateSource: fx.source,
      balances: {
        [fromCurrency]: Number(nextFromMinor) / Number(fromScale),
        [toCurrency]: Number(nextToMinor) / Number(toScale),
      },
    };

    await client.query(
      `
      INSERT INTO idempotency_keys (user_id, idempotency_key, endpoint, response_json)
      VALUES ($1, $2, '/api/swap', $3::jsonb)
      `,
      [userId, idempotencyKey, JSON.stringify(payload)]
    );

    await client.query('COMMIT');
    return res.json(payload);
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Swap failed' });
  } finally {
    client.release();
  }
});

app.post('/api/cash/:action', requireAuth, async (req, res) => {
  const userId = req.auth.sub;
  const action = String(req.params.action || '').toLowerCase();
  if (!['deposit', 'withdraw'].includes(action)) {
    return res.status(404).json({ error: 'Invalid cash action' });
  }

  const currency = String(req.body?.currency || '').toUpperCase();
  const amountMajor = Number(req.body?.amountMajor);
  const channel = String(req.body?.channel || 'Mobile Money').trim();
  const destination = String(req.body?.destination || '').trim();
  const idempotencyKey = String(req.headers['idempotency-key'] || req.body?.idempotencyKey || '').trim();

  if (!SUPPORTED_CURRENCIES.includes(currency)) {
    return res.status(400).json({ error: 'Unsupported currency' });
  }
  if (!Number.isFinite(amountMajor) || amountMajor <= 0) {
    return res.status(400).json({ error: 'amountMajor must be positive' });
  }
  if (!idempotencyKey) {
    return res.status(400).json({ error: 'Idempotency-Key header is required' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const idem = await client.query(
      'SELECT response_json FROM idempotency_keys WHERE user_id = $1 AND idempotency_key = $2',
      [userId, idempotencyKey]
    );
    if (idem.rows.length > 0) {
      await client.query('COMMIT');
      return res.status(200).json({ ...idem.rows[0].response_json, idempotentReplay: true });
    }

    await seedUserWallets(client, userId);
    const scale = MINOR_UNITS[currency];
    const deltaMinor = BigInt(Math.round(amountMajor * Number(scale)));
    if (deltaMinor <= 0n) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Amount too small' });
    }

    const wRes = await client.query(
      'SELECT balance_minor FROM wallets WHERE user_id = $1 AND currency = $2 FOR UPDATE',
      [userId, currency]
    );
    const currentMinor = BigInt(wRes.rows[0]?.balance_minor ?? 0);

    if (action === 'withdraw' && currentMinor < deltaMinor) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: `Insufficient ${currency} balance` });
    }

    const nextMinor = action === 'deposit' ? currentMinor + deltaMinor : currentMinor - deltaMinor;
    const signedMinor = action === 'deposit' ? deltaMinor : -deltaMinor;
    const entryType = action === 'deposit' ? 'DEPOSIT' : 'WITHDRAWAL';

    await client.query(
      'UPDATE wallets SET balance_minor = $1, updated_at = NOW() WHERE user_id = $2 AND currency = $3',
      [nextMinor.toString(), userId, currency]
    );

    await client.query(
      `
      INSERT INTO ledger_entries (user_id, entry_type, currency, amount_minor, balance_after_minor, rate_source, channel, reference_note)
      VALUES ($1, $2, $3, $4, $5, 'cash_rail', $6, $7)
      `,
      [
        userId,
        entryType,
        currency,
        signedMinor.toString(),
        nextMinor.toString(),
        channel,
        destination ? `${channel} -> ${destination}` : channel,
      ]
    );

    const payload = {
      ok: true,
      action,
      currency,
      amountMajor: Number(deltaMinor) / Number(scale),
      channel,
      destination,
      balanceMajor: Number(nextMinor) / Number(scale),
    };

    await client.query(
      `
      INSERT INTO idempotency_keys (user_id, idempotency_key, endpoint, response_json)
      VALUES ($1, $2, $3, $4::jsonb)
      `,
      [userId, idempotencyKey, `/api/cash/${action}`, JSON.stringify(payload)]
    );

    await client.query('COMMIT');
    return res.json(payload);
  } catch (err) {
    await client.query('ROLLBACK');
    return res.status(500).json({ error: 'Cash operation failed' });
  } finally {
    client.release();
  }
});

app.get('/api/ledger', requireAuth, async (req, res) => {
  const userId = req.auth.sub;
  const limit = Math.min(100, Math.max(1, Number(req.query?.limit || 25)));
  const offset = Math.max(0, Number(req.query?.offset || 0));

  const rows = await pool.query(
    `
    SELECT id, entry_type, currency, amount_minor, balance_after_minor, rate_source, channel, reference_note, created_at
    FROM ledger_entries
    WHERE user_id = $1
    ORDER BY id DESC
    LIMIT $2 OFFSET $3
    `,
    [userId, limit, offset]
  );

  const items = rows.rows.map((r) => {
    const scale = MINOR_UNITS[r.currency] || 100n;
    return {
      id: r.id,
      entryType: r.entry_type,
      currency: r.currency,
      amountMajor: Number(BigInt(r.amount_minor)) / Number(scale),
      balanceAfterMajor: Number(BigInt(r.balance_after_minor)) / Number(scale),
      rateSource: r.rate_source,
      channel: r.channel,
      referenceNote: r.reference_note,
      createdAt: r.created_at,
    };
  });

  return res.json({ items, limit, offset });
});

// ================= BOOTSTRAP =================
async function startServer() {
  if (!pool) {
    throw new Error('DATABASE_URL is not configured');
  }
  if (AUTO_MIGRATE) {
    await ensureSchema(pool);
  }
  return app.listen(PORT, () => {
    console.log(`AFRO-FX server listening on port ${PORT}`);
  });
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}

module.exports = { app, pool, ensureSchema, startServer };
