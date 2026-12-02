"use strict";

const CURRENCIES = Object.freeze(["NGN", "XOF", "GHS", "ZAR", "KES"]);

// Ana adana farashi a matsayin "NGN ga kowane 1 unit" da scale na 1e12 (daidaito mai yawa)
const SCALE_DIGITS = 12;
const SCALE = 10n ** BigInt(SCALE_DIGITS);

class FxUnavailableError extends Error {
  constructor(message) {
    super(message);
    this.name = "FxUnavailableError";
  }
}

// number ko string na decimal -> BigInt mai scale 1e12 (ba tare da floating point na lissafi ba)
function toScaled(value) {
  let s;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value <= 0 || value >= 1e15) return null;
    s = value.toString();
    if (!/^\d+(\.\d+)?$/.test(s)) s = value.toFixed(15); // misali 1e-7
  } else if (typeof value === "string") {
    s = value.trim();
  } else {
    return null;
  }
  if (!/^\d+(\.\d+)?$/.test(s)) return null;
  const [i, f = ""] = s.split(".");
  const v = BigInt(i) * SCALE + BigInt(f.padEnd(SCALE_DIGITS, "0").slice(0, SCALE_DIGITS));
  return v > 0n ? v : null;
}

// Farashin kafaffe (sandbox/gwaji kaɗai, sai dai an ba da izini a fili)
const STATIC_NGN_PER_UNIT = Object.freeze({
  NGN: toScaled("1"),
  XOF: toScaled("2.55"),
  GHS: toScaled("110"),
  ZAR: toScaled("92"),
  KES: toScaled("12.5")
});

// Provider yana dawo da { base: "NGN", rates: { XOF: <XOF ga 1 NGN>, ... } }
function parseProviderRates(payload) {
  if (!payload || typeof payload !== "object" || !payload.rates || typeof payload.rates !== "object") {
    throw new Error("Tsarin JSON na FX provider ba shi da 'rates'.");
  }
  const base = payload.base ?? payload.base_code ?? payload.baseCurrency;
  if (base !== undefined && String(base).toUpperCase() !== "NGN") {
    throw new Error(`Base na FX provider ba NGN ba ne (${String(base)}).`);
  }
  const out = { NGN: SCALE };
  for (const c of CURRENCIES) {
    if (c === "NGN") continue;
    const unitsPerNgn = toScaled(payload.rates[c]);
    if (!unitsPerNgn) throw new Error(`Farashin ${c} ba shi da inganci daga FX provider.`);
    const ngnPerUnit = (SCALE * SCALE) / unitsPerNgn;
    if (ngnPerUnit <= 0n) throw new Error(`Lissafin farashin ${c} ya zama 0.`);
    out[c] = ngnPerUnit;
  }
  return out;
}

// received = net * farashin(from) / farashin(to), an zagaye ƙasa
function convertNet(netMinor, from, to, rates) {
  const fromRate = rates[from];
  const toRate = rates[to];
  if (!fromRate || !toRate || toRate <= 0n) return null;
  return (netMinor * fromRate) / toRate;
}

function formatScaled(value, outDigits = 6) {
  const unit = 10n ** BigInt(SCALE_DIGITS - outDigits);
  const t = value / unit;
  const base = 10n ** BigInt(outDigits);
  return `${t / base}.${(t % base).toString().padStart(outDigits, "0")}`;
}

function createFxService({
  url = "",
  fetchFn = globalThis.fetch,
  now = Date.now,
  ttlMs = 120_000,
  staleMaxMs = 1_800_000,
  timeoutMs = 4_000,
  failBackoffMs = 15_000,
  maxDeviationBps = 500, // 5%
  allowStatic = false,
  liveSourceName = "live-fx-api",
  staticRates = STATIC_NGN_PER_UNIT
} = {}) {
  let cache = null; // { rates, source, fetchedAt }
  let lastFailureAt = 0;
  let lastFailureMsg = "";
  let inflight = null;

  const iso = (ms) => new Date(ms).toISOString();

  function fromCache(warning) {
    return {
      rates: cache.rates,
      rateSource: warning ? `${cache.source}-stale` : cache.source,
      cached: true,
      warning,
      updatedAt: iso(cache.fetchedAt)
    };
  }

  function fallback(reason) {
    const t = now();
    if (cache && t - cache.fetchedAt <= staleMaxMs) return fromCache(reason);
    if (allowStatic) {
      return {
        rates: staticRates,
        rateSource: "afrofx-static-fallback-v1",
        cached: false,
        warning: reason,
        updatedAt: iso(t)
      };
    }
    throw new FxUnavailableError(reason);
  }

  // Ƙi farashi da ya sauya fiye da iyaka daga na baya (kariya daga bayanai marasa kyau)
  function checkDeviation(next) {
    if (!cache || now() - cache.fetchedAt > staleMaxMs) return;
    const limit = BigInt(maxDeviationBps);
    for (const c of CURRENCIES) {
      const prev = cache.rates[c];
      const cur = next[c];
      const diff = prev > cur ? prev - cur : cur - prev;
      if (diff * 10000n > prev * limit) {
        throw new Error(`Farashin ${c} ya sauya fiye da ${maxDeviationBps / 100}% daga na baya; an ƙi shi.`);
      }
    }
  }

  async function fetchLive() {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        redirect: "error",
        signal: controller.signal
      });
      if (!res.ok) throw new Error(`FX provider ya dawo da status ${res.status}`);
      return parseProviderRates(await res.json());
    } finally {
      clearTimeout(timer);
    }
  }

  async function refresh() {
    try {
      const rates = await fetchLive();
      checkDeviation(rates);
      cache = { rates, source: liveSourceName, fetchedAt: now() };
      lastFailureAt = 0;
      lastFailureMsg = "";
      return fromCache(undefined);
    } catch (err) {
      lastFailureAt = now();
      lastFailureMsg = err.message;
      return fallback(err.message);
    }
  }

  async function getRates({ forceRefresh = false } = {}) {
    const t = now();
    if (!forceRefresh && cache && t - cache.fetchedAt <= ttlMs) return fromCache(undefined);
    if (!url) return fallback("FX_RATE_URL ba a saita ba.");
    // Idan provider ya gaza kwanan nan, kada a sake ƙoƙari nan take (kada buƙatu su jira)
    if (!forceRefresh && lastFailureAt && t - lastFailureAt < failBackoffMs) return fallback(lastFailureMsg);
    if (!inflight) inflight = refresh().finally(() => (inflight = null));
    return inflight;
  }

  return { getRates };
}

module.exports = {
  CURRENCIES,
  SCALE,
  STATIC_NGN_PER_UNIT,
  FxUnavailableError,
  toScaled,
  parseProviderRates,
  convertNet,
  formatScaled,
  createFxService
};
