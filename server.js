"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { promisify } = require("util");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const { CURRENCIES, FxUnavailableError, convertNet, formatScaled, createFxService } = require("./lib/fx");
const { parseAmountToMinor, formatMinor, feeCeil } = require("./lib/money");

const scryptAsync = promisify(crypto.scrypt);
const app = express();

/* ------------------------------------------------------------------ */
/* Saituna (configuration)                                              */
/* ------------------------------------------------------------------ */

const PORT = Number(process.env.PORT) || 3000;
const APP_ENV = (process.env.APP_ENV || "sandbox").trim();
// Fail closed: duk abin da ba "sandbox" ko "test" ba ana ɗaukarsa production
const IS_DEV = APP_ENV === "sandbox" || APP_ENV === "test";
const IS_PROD = !IS_DEV;
if (!["sandbox", "test", "production"].includes(APP_ENV)) {
  console.warn(`GARGADI: APP_ENV="${APP_ENV}" ba a sani ba; ana ɗaukarsa production.`);
}

function fatal(msg) {
  console.error(`FATAL: ${msg}`);
  process.exit(1);
}

if (!/^\d{1,4}$/.test(process.env.FEE_BPS || "50") || Number(process.env.FEE_BPS || "50") > 1000) {
  fatal("FEE_BPS dole ya zama lamba tsakanin 0 da 1000.");
}
const FEE_BPS = BigInt(process.env.FEE_BPS || "50"); // 50 = 0.5%

const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "15m";
const REFRESH_TOKEN_TTL_DAYS =
  Number(process.env.REFRESH_TOKEN_TTL_DAYS) > 0 ? Number(process.env.REFRESH_TOKEN_TTL_DAYS) : 7;

const dbUrl =
  APP_ENV === "test" && process.env.DATABASE_URL_TEST ? process.env.DATABASE_URL_TEST : process.env.DATABASE_URL;
if (!dbUrl) fatal("Ba a saita DATABASE_URL (ko DATABASE_URL_TEST) ba.");

let JWT_SECRET = (process.env.JWT_SECRET || "").trim();
if (JWT_SECRET.length < 32) {
  if (IS_PROD) fatal("A production, JWT_SECRET dole ya zama aƙalla haruffa 32.");
  JWT_SECRET = crypto.randomBytes(48).toString("hex"); // sandbox: bazuwar, ba a rubuta a code
  console.warn("GARGADI: JWT_SECRET ba a saita ba; an ƙirƙiri na ɗan lokaci (tokens za su ɓace idan an sake farawa).");
}

const ALLOW_STATIC_RATES = IS_DEV || process.env.ALLOW_STATIC_RATES === "true";
const FX_RATE_URL = (process.env.FX_RATE_URL || "").trim();
if (IS_PROD && !FX_RATE_URL && !ALLOW_STATIC_RATES) {
  fatal("A production, FX_RATE_URL wajibi ne (ko ALLOW_STATIC_RATES=true da gangan).");
}
if (IS_PROD && ALLOW_STATIC_RATES) console.warn("GARGADI: ana ba da izinin farashin kafaffe a production.");

const fx = createFxService({
  url: FX_RATE_URL,
  ttlMs: Number(process.env.FX_CACHE_TTL_MS) || 120_000,
  staleMaxMs: Number(process.env.FX_STALE_MAX_MS) || 1_800_000,
  timeoutMs: Number(process.env.FX_FETCH_TIMEOUT_MS) || 4_000,
  failBackoffMs: Number(process.env.FX_FAIL_BACKOFF_MS) || 15_000,
  maxDeviationBps: Number(process.env.FX_MAX_DEVIATION_BPS) || 500,
  allowStatic: ALLOW_STATIC_RATES,
  liveSourceName: (process.env.FX_LIVE_SOURCE_NAME || "live-fx-api").trim()
});

// Kuɗin farawa a sandbox/test kaɗai. A production kowane sabon walat yana farawa da sifili.
const STARTER_BALANCES_MINOR = Object.freeze({
  NGN: 250000_00n,
  XOF: 85000_00n,
  GHS: 1200_00n,
  ZAR: 3000_00n,
  KES: 25000_00n
});

if (process.env.TRUST_PROXY) {
  const tp = Number(process.env.TRUST_PROXY);
  if (!Number.isNaN(tp)) app.set("trust proxy", tp);
}

/* ------------------------------------------------------------------ */
/* Database                                                             */
/* ------------------------------------------------------------------ */

const useSsl = process.env.PGSSL === "true" || (IS_PROD && process.env.PGSSL !== "false");
const pool = new Pool({
  connectionString: dbUrl,
  // Ana tantance takardar shaida (rejectUnauthorized: true). Idan mai bada yana da CA na kansa, saita PGSSL_CA.
  ssl: useSsl
    ? { rejectUnauthorized: true, ...(process.env.PGSSL_CA ? { ca: fs.readFileSync(process.env.PGSSL_CA, "utf8") } : {}) }
    : false,
  max: Number(process.env.PG_POOL_MAX) || 10
});
pool.on("error", (err) => {
  console.error("Kuskure a Postgres pool:", err.message);
});

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// Transaction guda: idan wani abu ya jefa kuskure, ana ROLLBACK
async function withTx(fn) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch (_) {
      /* an riga an rufe haɗin */
    }
    throw err;
  } finally {
    client.release();
  }
}

async function initDb() {
  if (process.env.AUTO_MIGRATE === "false") return;
  const sql = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
  await withTx(async (db) => {
    await db.query("SELECT pg_advisory_xact_lock(727001)"); // kada instances da yawa su yi migration a lokaci guda
    await db.query(sql);
  });
}

/* ------------------------------------------------------------------ */
/* Kalmar sirri (scrypt), JWT, refresh tokens                           */
/* ------------------------------------------------------------------ */

const SCRYPT = { N: 16384, r: 8, p: 1 };
const DUMMY_SALT = crypto.randomBytes(16);
const sha256Hex = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await scryptAsync(password, salt, 64, SCRYPT);
  return ["scrypt", SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString("base64"), hash.toString("base64")].join("$");
}

// Ana yin lissafi koda babu user, don kada lokaci ya bayyana ko email yana nan
async function verifyPassword(password, stored) {
  const parts = (stored || "").split("$");
  const valid = parts.length === 6 && parts[0] === "scrypt";
  const salt = valid ? Buffer.from(parts[4], "base64") : DUMMY_SALT;
  const expected = valid ? Buffer.from(parts[5], "base64") : Buffer.alloc(64);
  const got = await scryptAsync(password, salt, 64, SCRYPT);
  return valid && got.length === expected.length && crypto.timingSafeEqual(got, expected);
}

function parseCredentials(body) {
  const b = body && typeof body === "object" && !Array.isArray(body) ? body : {};
  const email = typeof b.email === "string" ? b.email.trim().toLowerCase() : "";
  const password = typeof b.password === "string" ? b.password : "";
  if (email.length > 254 || !/^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/.test(email)) {
    throw new HttpError(400, "Shigar da email mai inganci.");
  }
  if (password.length < 10 || password.length > 128) {
    throw new HttpError(400, "Kalmar sirri ta kasance haruffa 10 zuwa 128.");
  }
  return { email, password };
}

function signAccessToken(userId) {
  const token = jwt.sign({}, JWT_SECRET, { algorithm: "HS256", subject: userId, expiresIn: JWT_EXPIRES_IN });
  const d = jwt.decode(token);
  return { token, expiresInSeconds: d.exp - d.iat };
}

async function issueRefreshToken(db, userId) {
  const raw = crypto.randomBytes(48).toString("hex");
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);
  const { rows } = await db.query(
    `INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1,$2,$3) RETURNING id, expires_at`,
    [userId, sha256Hex(raw), expiresAt.toISOString()]
  );
  return { token: raw, id: rows[0].id, expiresAt: rows[0].expires_at };
}

function sendTokens(res, status, user, refresh) {
  const access = signAccessToken(user.id);
  res.set("Cache-Control", "no-store");
  return res.status(status).json({
    tokenType: "Bearer",
    accessToken: access.token,
    expiresIn: JWT_EXPIRES_IN,
    expiresInSeconds: access.expiresInSeconds,
    refreshToken: refresh.token,
    refreshExpiresAt: refresh.expiresAt,
    user
  });
}

/* ------------------------------------------------------------------ */
/* Taimako                                                              */
/* ------------------------------------------------------------------ */

async function readBalances(db, userId) {
  const { rows } = await db.query("SELECT currency, amount_minor FROM balances WHERE user_id = $1", [userId]);
  const map = Object.fromEntries(rows.map((r) => [r.currency, formatMinor(r.amount_minor)]));
  return Object.fromEntries(CURRENCIES.map((c) => [c, map[c] ?? "0.00"]));
}

const ledgerItem = (r) => ({
  id: r.id,
  seq: Number(r.seq),
  type: r.type,
  from: r.from_currency,
  to: r.to_currency,
  sent: r.sent_minor !== null ? formatMinor(r.sent_minor) : null,
  fee: r.fee_minor !== null ? formatMinor(r.fee_minor) : null,
  received: r.received_minor !== null ? formatMinor(r.received_minor) : null,
  rateSource: r.rate_source,
  idempotencyKey: r.idempotency_key,
  note: r.note,
  createdAt: r.created_at
});

const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* ------------------------------------------------------------------ */
/* Middleware                                                           */
/* ------------------------------------------------------------------ */

app.disable("x-powered-by");
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: { "upgrade-insecure-requests": IS_DEV ? null : [] }
    }
  })
);

const allowedOrigins = (process.env.CORS_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
if (IS_PROD && allowedOrigins.length === 0) {
  console.warn("GARGADI: CORS_ORIGINS fanko a production; ba a yarda da kowane browser origin.");
}
const corsMw = cors({
  origin(origin, cb) {
    if (!origin) return cb(null, true); // kira daga server/curl (ba browser ba)
    if (allowedOrigins.includes(origin)) return cb(null, true);
    if (IS_DEV && allowedOrigins.length === 0) return cb(null, true);
    return cb(new HttpError(403, "CORS origin ba a yarda da shi ba."));
  },
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type", "Authorization", "Idempotency-Key"],
  exposedHeaders: ["Idempotent-Replayed"]
});
app.use((req, res, next) => {
  const origin = req.get("origin");
  if (!origin) return next();
  // Frontend da wannan uwar garke ke bayarwa (same-origin) ba ya buƙatar CORS
  const host = (app.get("trust proxy") && req.get("x-forwarded-host")) || req.get("host");
  try {
    if (new URL(origin).host === host) return next();
  } catch (_) {
    /* origin mara kyau: a bar cors ya yanke hukunci */
  }
  return corsMw(req, res, next);
});

const limiter = (envName, def, message) =>
  rateLimit({
    windowMs: 60_000,
    limit: Number(process.env[envName]) || def,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: message }
  });
app.use(limiter("RATE_LIMIT_GENERAL", 120, "Buƙatu sun yi yawa. Ka sake gwadawa nan gaba kaɗan."));
const swapLimiter = limiter("RATE_LIMIT_SWAP", 20, "An yi yawan buƙatun swap. A ɗan jira kaɗan.");
const authLimiter = limiter("RATE_LIMIT_AUTH", 10, "An yi yawan ƙoƙarin shiga. A ɗan jira kaɗan.");

app.use(express.json({ limit: "10kb" }));

// Frontend (HTML/JS/CSS) daga babban fayil na public/
app.use(express.static(path.join(__dirname, "public"), { maxAge: IS_PROD ? "1h" : 0 }));

function requireAuth(req, res, next) {
  const m = /^Bearer\s+(\S+)$/i.exec((req.get("authorization") || "").trim());
  if (!m) return next(new HttpError(401, "Ana buƙatar Bearer token."));
  try {
    const payload = jwt.verify(m[1], JWT_SECRET, { algorithms: ["HS256"] });
    if (!payload.sub || typeof payload.sub !== "string") throw new Error("babu sub");
    req.userId = payload.sub;
    return next();
  } catch (_) {
    return next(new HttpError(401, "Token ba shi da inganci ko kuma ya ƙare."));
  }
}

/* ------------------------------------------------------------------ */
/* Hanyoyi: lafiya da farashi                                           */
/* ------------------------------------------------------------------ */

app.get("/api/status", (req, res) => res.json({ project: "AFRO-FX Backend", env: APP_ENV, status: "online" }));

app.get(
  "/health",
  asyncH(async (req, res) => {
    await pool.query("SELECT 1");
    res.json({ status: "ok", env: APP_ENV });
  })
);

app.get(
  "/api/rates",
  asyncH(async (req, res) => {
    const r = await fx.getRates();
    const ngnPerUnit = {};
    for (const c of CURRENCIES) ngnPerUnit[c] = Number(formatScaled(r.rates[c], 6));
    res.json({ base: "NGN", rateSource: r.rateSource, cached: r.cached, updatedAt: r.updatedAt, ngnPerUnit });
  })
);

/* ------------------------------------------------------------------ */
/* Hanyoyi: auth                                                        */
/* ------------------------------------------------------------------ */

app.post(
  "/api/auth/register",
  authLimiter,
  asyncH(async (req, res) => {
    const { email, password } = parseCredentials(req.body);
    const passwordHash = await hashPassword(password);
    const userId = crypto.randomUUID();

    let refresh;
    try {
      refresh = await withTx(async (db) => {
        await db.query("INSERT INTO users (id, email, password_hash) VALUES ($1,$2,$3)", [userId, email, passwordHash]);
        for (const c of CURRENCIES) {
          const amount = IS_DEV ? STARTER_BALANCES_MINOR[c] : 0n;
          await db.query("INSERT INTO balances (user_id, currency, amount_minor) VALUES ($1,$2,$3)", [
            userId,
            c,
            amount.toString()
          ]);
        }
        await db.query("INSERT INTO ledger (user_id, type, rate_source, note) VALUES ($1,'INIT',$2,$3)", [
          userId,
          "afrofx-init",
          "Buɗe walat"
        ]);
        return issueRefreshToken(db, userId);
      });
    } catch (err) {
      if (err.code === "23505") throw new HttpError(409, "Ana amfani da wannan email riga.");
      throw err;
    }
    return sendTokens(res, 201, { id: userId, email }, refresh);
  })
);

app.post(
  "/api/auth/login",
  authLimiter,
  asyncH(async (req, res) => {
    const { email, password } = parseCredentials(req.body);
    const row = (await pool.query("SELECT id, password_hash FROM users WHERE email = $1", [email])).rows[0];
    const ok = await verifyPassword(password, row && row.password_hash);
    if (!row || !ok) throw new HttpError(401, "Email ko kalmar sirri ba daidai ba ne.");
    const refresh = await withTx((db) => issueRefreshToken(db, row.id));
    return sendTokens(res, 200, { id: row.id, email }, refresh);
  })
);

app.post(
  "/api/auth/refresh",
  authLimiter,
  asyncH(async (req, res) => {
    const raw = req.body && typeof req.body.refreshToken === "string" ? req.body.refreshToken.trim() : "";
    if (raw.length < 32 || raw.length > 256) throw new HttpError(400, "Ana buƙatar refreshToken mai inganci.");
    const hash = sha256Hex(raw);

    const result = await withTx(async (db) => {
      const found = (
        await db.query(
          `SELECT r.id, r.user_id, r.expires_at, r.revoked_at, u.email
           FROM refresh_tokens r JOIN users u ON u.id = r.user_id
           WHERE r.token_hash = $1 FOR UPDATE OF r`,
          [hash]
        )
      ).rows[0];
      if (!found) return { status: 401, error: "Refresh token ba shi da inganci." };

      // Reuse detection: an sake amfani da token da aka riga aka soke => a soke duk sessions na user
      if (found.revoked_at !== null) {
        await db.query("UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", [
          found.user_id
        ]);
        return { status: 401, error: "An gano sake amfani da token da aka soke. An rufe dukkan sessions don tsaro." };
      }
      if (new Date(found.expires_at).getTime() <= Date.now()) {
        await db.query("UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1", [found.id]);
        return { status: 401, error: "Refresh token ya ƙare. A sake yin login." };
      }

      const next = await issueRefreshToken(db, found.user_id);
      await db.query("UPDATE refresh_tokens SET revoked_at = now(), replaced_by_id = $1 WHERE id = $2", [
        next.id,
        found.id
      ]);
      return { status: 200, user: { id: found.user_id, email: found.email }, refresh: next };
    });

    if (result.status !== 200) throw new HttpError(result.status, result.error);
    return sendTokens(res, 200, result.user, result.refresh);
  })
);

app.post(
  "/api/auth/logout",
  authLimiter,
  asyncH(async (req, res) => {
    const raw = req.body && typeof req.body.refreshToken === "string" ? req.body.refreshToken.trim() : "";
    if (!raw) throw new HttpError(400, "Ana buƙatar refreshToken don fita (logout).");
    await pool.query("UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL", [
      sha256Hex(raw)
    ]);
    res.json({ message: "An fita kuma an soke refresh token." });
  })
);

/* ------------------------------------------------------------------ */
/* Hanyoyi: walat da ledger                                             */
/* ------------------------------------------------------------------ */

app.get(
  "/api/wallet",
  requireAuth,
  asyncH(async (req, res) => {
    res.json({
      userId: req.userId,
      currencies: CURRENCIES,
      feeBps: Number(FEE_BPS),
      balances: await readBalances(pool, req.userId)
    });
  })
);

app.get(
  "/api/ledger",
  requireAuth,
  asyncH(async (req, res) => {
    const limitRaw = req.query.limit !== undefined ? Number(req.query.limit) : 20;
    const offsetRaw = req.query.offset !== undefined ? Number(req.query.offset) : 0;
    const limit = Number.isInteger(limitRaw) && limitRaw > 0 ? Math.min(limitRaw, 100) : 20;
    const offset = Number.isInteger(offsetRaw) && offsetRaw >= 0 ? offsetRaw : 0;

    const [rows, total] = await Promise.all([
      pool.query("SELECT * FROM ledger WHERE user_id = $1 ORDER BY seq DESC LIMIT $2 OFFSET $3", [
        req.userId,
        limit,
        offset
      ]),
      pool.query("SELECT COUNT(*)::int AS n FROM ledger WHERE user_id = $1", [req.userId])
    ]);
    res.json({ userId: req.userId, total: total.rows[0].n, limit, offset, items: rows.rows.map(ledgerItem) });
  })
);

/* ------------------------------------------------------------------ */
/* Swap                                                                 */
/* ------------------------------------------------------------------ */

async function findIdempotent(db, userId, key, bodyHash) {
  const row = (
    await db.query(
      "SELECT body_hash, status, payload FROM idempotency_keys WHERE user_id = $1 AND key = $2 AND expires_at > now()",
      [userId, key]
    )
  ).rows[0];
  if (!row) return null;
  if (row.body_hash !== bodyHash) {
    return { status: 422, body: { error: "An yi amfani da wannan Idempotency-Key da wata buƙata daban." } };
  }
  return { status: row.status, body: row.payload, replayed: true };
}

app.post(
  "/api/swap",
  swapLimiter,
  requireAuth,
  asyncH(async (req, res) => {
    const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {};

    const key = (req.get("idempotency-key") || "").trim();
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(key)) {
      throw new HttpError(400, "Ana buƙatar Idempotency-Key (haruffa/lambobi/-/_ 8 zuwa 128).");
    }
    if (typeof body.from !== "string" || typeof body.to !== "string") {
      throw new HttpError(400, "from da to dole su zama kirtani (string).");
    }
    const from = body.from.trim().toUpperCase();
    const to = body.to.trim().toUpperCase();
    if (!CURRENCIES.includes(from) || !CURRENCIES.includes(to)) {
      throw new HttpError(400, "Ba a goyi bayan ɗaya daga cikin kuɗaɗen ba.");
    }
    if (from === to) throw new HttpError(400, "Ba za a canza kuɗi zuwa iri ɗaya ba.");

    const sent = parseAmountToMinor(body.amount);
    if (sent === null) {
      throw new HttpError(400, "Adadi ba daidai ba ne (sama da sifili, har lambobi 2 bayan digo, a cikin iyaka).");
    }

    const fee = feeCeil(sent, FEE_BPS);
    const net = sent - fee;
    if (net <= 0n) throw new HttpError(400, "Adadin ya yi ƙanƙanta bayan cire kuɗin sabis.");

    const userId = req.userId;
    const bodyHash = sha256Hex(JSON.stringify({ from, to, amountMinor: sent.toString() }));

    // Idan buƙatar ta riga ta yi nasara, a maimaita sakamakon ba tare da jiran farashi ba
    const early = await findIdempotent(pool, userId, key, bodyHash);
    if (early) {
      if (early.replayed) res.set("Idempotent-Replayed", "true");
      return res.status(early.status).json(early.body);
    }

    // Farashi (ba a riƙe haɗin database yayin jiran network). Idan babu farashi mai kyau => 503.
    const rates = await fx.getRates();
    const received = convertNet(net, from, to, rates.rates);
    if (received === null || received <= 0n) throw new HttpError(400, "Adadin da za a karɓa ya yi ƙanƙanta (0).");

    const result = await withTx(async (db) => {
      // 1) Idempotency a cikin transaction ɗaya da canjin (yana kuma maye gurbin key da ya ƙare)
      const ins = await db.query(
        `INSERT INTO idempotency_keys (user_id, key, body_hash, expires_at)
         VALUES ($1,$2,$3, now() + interval '24 hours')
         ON CONFLICT (user_id, key) DO UPDATE
           SET body_hash = EXCLUDED.body_hash, status = 0, payload = NULL, expires_at = EXCLUDED.expires_at
           WHERE idempotency_keys.expires_at <= now()
         RETURNING key`,
        [userId, key, bodyHash]
      );
      if (ins.rowCount === 0) {
        const existing = await findIdempotent(db, userId, key, bodyHash);
        if (!existing) throw new HttpError(409, "Ka sake gwadawa.");
        return existing;
      }

      // 2) Kulle layukan ma'auni biyu a tsari ɗaya (don gujewa deadlock)
      const locked = await db.query(
        `SELECT currency, amount_minor FROM balances
         WHERE user_id = $1 AND currency = ANY($2) ORDER BY currency FOR UPDATE`,
        [userId, [from, to]]
      );
      const bal = Object.fromEntries(locked.rows.map((r) => [r.currency, BigInt(r.amount_minor)]));
      if (bal[from] === undefined || bal[to] === undefined) throw new Error("Layin ma'auni ya ɓace.");
      if (bal[from] < sent) throw new HttpError(400, `Ba ka da isasshen ${from} a walat.`);

      // 3) Canji
      await db.query("UPDATE balances SET amount_minor = amount_minor - $3 WHERE user_id = $1 AND currency = $2", [
        userId,
        from,
        sent.toString()
      ]);
      await db.query("UPDATE balances SET amount_minor = amount_minor + $3 WHERE user_id = $1 AND currency = $2", [
        userId,
        to,
        received.toString()
      ]);

      // 4) Ledger (append-only)
      const led = (
        await db.query(
          `INSERT INTO ledger (user_id, type, from_currency, to_currency, sent_minor, fee_minor, received_minor,
                               rate_source, idempotency_key, note)
           VALUES ($1,'SWAP',$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
          [
            userId,
            from,
            to,
            sent.toString(),
            fee.toString(),
            received.toString(),
            rates.rateSource,
            key,
            `Swap ${from} -> ${to}`
          ]
        )
      ).rows[0];

      const payload = {
        message: "An kammala canji cikin nasara.",
        transaction: {
          id: led.id,
          seq: Number(led.seq),
          type: "SWAP",
          from,
          to,
          sent: formatMinor(sent),
          fee: formatMinor(fee),
          received: formatMinor(received),
          rateSource: rates.rateSource,
          idempotencyKey: key,
          createdAt: led.created_at
        },
        balances: await readBalances(db, userId)
      };

      // 5) Ajiye sakamako don maimaitawa
      await db.query("UPDATE idempotency_keys SET status = 200, payload = $3::jsonb WHERE user_id = $1 AND key = $2", [
        userId,
        key,
        JSON.stringify(payload)
      ]);
      return { status: 200, body: payload };
    });

    if (result.replayed) res.set("Idempotent-Replayed", "true");
    return res.status(result.status).json(result.body);
  })
);

/* ------------------------------------------------------------------ */
/* Kurakurai                                                            */
/* ------------------------------------------------------------------ */

app.use((req, res) => res.status(404).json({ error: "Ba a sami wannan hanyar (route) ba." }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
  if (err instanceof FxUnavailableError) {
    console.warn("Farashi ba ya samuwa:", err.message);
    return res.status(503).json({ error: "Farashin canji ba ya samuwa a yanzu. Ka sake gwadawa nan gaba kaɗan." });
  }
  if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Tsarin JSON ba shi da kyau." });
  if (err.type === "entity.too.large") return res.status(413).json({ error: "Buƙatar ta yi girma da yawa." });
  console.error("Server error:", err);
  return res.status(500).json({ error: "An sami matsala a uwar garke." });
});

/* ------------------------------------------------------------------ */
/* Farawa da rufewa                                                     */
/* ------------------------------------------------------------------ */

async function start() {
  await initDb();

  setInterval(() => {
    pool
      .query(
        `WITH a AS (DELETE FROM idempotency_keys WHERE expires_at < now())
         DELETE FROM refresh_tokens
         WHERE expires_at < now() - interval '30 days' OR revoked_at < now() - interval '30 days'`
      )
      .catch((e) => console.error("Cleanup:", e.message));
  }, 10 * 60 * 1000).unref();

  const server = app.listen(PORT, () => {
    console.log(`AFRO-FX backend yana aiki a kan port ${PORT} (${APP_ENV})`);
  });

  const shutdown = () => {
    server.close(() => pool.end().then(() => process.exit(0)));
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

module.exports = { app, initDb, pool, start };

if (require.main === module) {
  start().catch((err) => fatal(`An kasa haɗawa ko shirya Postgres: ${err.message}`));
}
