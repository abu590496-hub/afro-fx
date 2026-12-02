"use strict";

(() => {
  const CURRENCIES = ["NGN", "XOF", "GHS", "ZAR", "KES"];
  const API = ""; // same-origin: server yana bayar da frontend da API tare
  const $ = (id) => document.getElementById(id);

  /* ---------------- Harsuna (ha / fr / en) ---------------- */
  const I18N = {
    ha: {
      login: "Shiga", register: "Buɗe asusu", logout: "Fita", email: "Email", password: "Kalmar sirri",
      passwordHint: "Aƙalla haruffa 10", balances: "Ma'aunin kuɗi", swap: "Canja kuɗi", from: "Daga", to: "Zuwa",
      amount: "Adadi", doSwap: "Canja yanzu", fee: "Kuɗin sabis", receive: "Za ka karɓa (kimanta)", rate: "Farashi",
      history: "Tarihin mu'amala", more: "Ƙari", empty: "Babu mu'amala tukuna.", loading: "Ana lodawa…",
      sandbox: "Yanayin gwaji: kuɗin da kake gani na gwaji ne, ba na gaske ba.",
      swapOk: "An kammala canji:", errNetwork: "Ba a iya haɗawa da uwar garke. Duba intanet ɗinka.",
      errSession: "Zamanka ya ƙare. Ka sake shiga.", errGeneric: "Wani abu ya faru. Ka sake gwadawa.",
      sameCur: "Zaɓi kuɗi guda biyu daban-daban.", badAmount: "Shigar da adadi mai inganci (misali 1000.50).",
      pending: "Ba a tabbatar ko an yi canjin ba. Idan ka sake danna, za a yi amfani da maɓalli ɗaya don kada a canja sau biyu.",
      sent: "An aika", initNote: "An buɗe walat", wait: "Ana aiki…"
    },
    fr: {
      login: "Connexion", register: "Créer un compte", logout: "Déconnexion", email: "E-mail", password: "Mot de passe",
      passwordHint: "Au moins 10 caractères", balances: "Soldes", swap: "Échanger", from: "De", to: "Vers",
      amount: "Montant", doSwap: "Échanger", fee: "Frais de service", receive: "Vous recevrez (estimation)", rate: "Taux",
      history: "Historique", more: "Plus", empty: "Aucune opération pour l'instant.", loading: "Chargement…",
      sandbox: "Mode test : les montants affichés sont fictifs.",
      swapOk: "Échange effectué :", errNetwork: "Impossible de joindre le serveur. Vérifiez votre connexion.",
      errSession: "Session expirée. Reconnectez-vous.", errGeneric: "Une erreur est survenue. Réessayez.",
      sameCur: "Choisissez deux devises différentes.", badAmount: "Saisissez un montant valide (ex. 1000.50).",
      pending: "Résultat incertain. Si vous réessayez, la même clé sera utilisée pour éviter un double échange.",
      sent: "Envoyé", initNote: "Portefeuille ouvert", wait: "En cours…"
    },
    en: {
      login: "Log in", register: "Create account", logout: "Log out", email: "Email", password: "Password",
      passwordHint: "At least 10 characters", balances: "Balances", swap: "Swap", from: "From", to: "To",
      amount: "Amount", doSwap: "Swap now", fee: "Service fee", receive: "You'll receive (estimate)", rate: "Rate",
      history: "History", more: "More", empty: "No transactions yet.", loading: "Loading…",
      sandbox: "Test mode: the balances shown are not real money.",
      swapOk: "Swap completed:", errNetwork: "Can't reach the server. Check your connection.",
      errSession: "Session expired. Please log in again.", errGeneric: "Something went wrong. Please try again.",
      sameCur: "Choose two different currencies.", badAmount: "Enter a valid amount (e.g. 1000.50).",
      pending: "Outcome unknown. If you retry, the same key is reused so you won't be charged twice.",
      sent: "Sent", initNote: "Wallet opened", wait: "Working…"
    }
  };

  const store = {
    get(area, k) { try { return area.getItem(k); } catch (_) { return null; } },
    set(area, k, v) { try { area.setItem(k, v); } catch (_) { /* ba a samu ajiya ba */ } },
    del(area, k) { try { area.removeItem(k); } catch (_) { /* */ } }
  };

  let lang = store.get(localStorage, "afrofx.lang");
  if (!I18N[lang]) lang = (navigator.language || "").toLowerCase().startsWith("fr") ? "fr" : "ha";
  const t = (k) => (I18N[lang] && I18N[lang][k]) || I18N.ha[k] || k;

  /* ---------------- Yanayi (state) ---------------- */
  let accessToken = null; // a memory kawai
  let mode = "login";
  let wallet = null; // { balances, feeBps }
  let rates = null; // { ngnPerUnit }
  let ledgerItems = [];
  let ledgerTotal = 0;
  let pendingSwap = null; // { sig, key } don sake gwadawa lafiya
  let envName = null;

  const getRT = () => store.get(sessionStorage, "afrofx.rt");
  const setRT = (v) => store.set(sessionStorage, "afrofx.rt", v);
  function clearSession() { accessToken = null; store.del(sessionStorage, "afrofx.rt"); }

  /* ---------------- HTTP ---------------- */
  class ApiError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }

  async function rawFetch(path, { method = "GET", body, headers = {}, auth = false } = {}) {
    const h = { Accept: "application/json", ...headers };
    if (body !== undefined) h["Content-Type"] = "application/json";
    if (auth && accessToken) h.Authorization = `Bearer ${accessToken}`;
    let res;
    try {
      res = await fetch(API + path, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
    } catch (_) {
      throw new ApiError(0, t("errNetwork"));
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* ba JSON ba */ }
    if (!res.ok) throw new ApiError(res.status, (data && data.error) || t("errGeneric"));
    return data;
  }

  function setSession(d) {
    accessToken = d.accessToken;
    setRT(d.refreshToken);
  }

  let refreshing = null;
  function refreshSession() {
    const rt = getRT();
    if (!rt) return Promise.reject(new ApiError(401, t("errSession")));
    if (!refreshing) {
      refreshing = rawFetch("/api/auth/refresh", { method: "POST", body: { refreshToken: rt } })
        .then(setSession)
        .catch((e) => {
          if (e.status === 400 || e.status === 401) { clearSession(); throw new ApiError(401, t("errSession")); }
          throw e; // kuskuren network: kada a fitar da user
        })
        .finally(() => { refreshing = null; });
    }
    return refreshing;
  }

  // Idan token ya ƙare (401) ana sabunta shi sau ɗaya sannan a maimaita buƙatar
  async function authed(path, opts = {}) {
    try {
      return await rawFetch(path, { ...opts, auth: true });
    } catch (e) {
      if (e.status !== 401) throw e;
      await refreshSession();
      return rawFetch(path, { ...opts, auth: true });
    }
  }

  /* ---------------- Kuɗi: tsarawa da kimantawa ---------------- */
  function fmt(s) {
    const neg = s.startsWith("-");
    const [i, f = "00"] = s.replace("-", "").split(".");
    return `${neg ? "-" : ""}${i.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${f}`;
  }

  function parseMinor(str) {
    const m = /^(\d{1,12})(?:\.(\d{1,2}))?$/.exec(String(str).trim());
    if (!m) return null;
    const v = BigInt(m[1]) * 100n + BigInt((m[2] || "").padEnd(2, "0"));
    return v > 0n && v <= 10000000000n ? v : null;
  }

  const minorToStr = (v) => `${v / 100n}.${(v % 100n).toString().padStart(2, "0")}`;
  const rateScaled = (c) => BigInt(Math.round(rates.ngnPerUnit[c] * 1e6));

  /* ---------------- DOM helpers ---------------- */
  function el(tag, props = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else n[k] = v;
    }
    for (const kid of kids) n.append(kid);
    return n;
  }

  function show(view) {
    $("loading").hidden = view !== "loading";
    $("auth-view").hidden = view !== "auth";
    $("app-view").hidden = view !== "app";
    $("logout").hidden = view !== "app";
  }

  function setBusy(btn, busy, label) {
    btn.disabled = busy;
    if (busy) { btn.dataset.label = btn.textContent; btn.textContent = t("wait"); }
    else if (btn.dataset.label) { btn.textContent = label || btn.dataset.label; delete btn.dataset.label; }
  }

  function applyI18n() {
    document.documentElement.lang = lang;
    document.querySelectorAll("[data-i18n]").forEach((n) => { n.textContent = t(n.dataset.i18n); });
    $("lang").value = lang;
    $("auth-submit").textContent = t(mode);
    $("password").autocomplete = mode === "login" ? "current-password" : "new-password";
    $("password-hint").hidden = mode !== "register";
    showBanner();
    if (wallet) { renderBalances(); renderLedger(); updateQuote(); }
  }

  function showBanner() {
    const b = $("env-banner");
    b.hidden = !envName || envName === "production";
    b.textContent = t("sandbox");
  }

  /* ---------------- Auth ---------------- */
  function setMode(m) {
    mode = m;
    $("tab-login").setAttribute("aria-selected", String(m === "login"));
    $("tab-register").setAttribute("aria-selected", String(m === "register"));
    $("auth-error").textContent = "";
    applyI18n();
  }

  $("tab-login").addEventListener("click", () => setMode("login"));
  $("tab-register").addEventListener("click", () => setMode("register"));

  $("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("auth-submit");
    $("auth-error").textContent = "";
    setBusy(btn, true);
    try {
      const d = await rawFetch(`/api/auth/${mode}`, {
        method: "POST",
        body: { email: $("email").value.trim(), password: $("password").value }
      });
      setSession(d);
      $("password").value = "";
      await enterApp();
    } catch (err) {
      $("auth-error").textContent = err.message;
    } finally {
      setBusy(btn, false, t(mode));
    }
  });

  $("logout").addEventListener("click", async () => {
    const rt = getRT();
    if (rt) rawFetch("/api/auth/logout", { method: "POST", body: { refreshToken: rt } }).catch(() => {});
    clearSession();
    wallet = null; ledgerItems = []; pendingSwap = null;
    show("auth");
  });

  /* ---------------- Manhajar app ---------------- */
  function renderBalances() {
    const box = $("balances");
    box.textContent = "";
    for (const c of CURRENCIES) {
      box.append(el("div", { class: "bal" }, el("div", { class: "code", textContent: c }), el("div", { class: "amt", textContent: fmt(wallet.balances[c]) })));
    }
  }

  function fillSelects() {
    for (const id of ["from", "to"]) {
      const s = $(id);
      s.textContent = "";
      for (const c of CURRENCIES) s.append(el("option", { value: c, textContent: c }));
    }
    $("from").value = "NGN";
    $("to").value = "XOF";
  }

  function updateQuote() {
    const box = $("quote");
    box.textContent = "";
    if (!wallet || !rates) return;
    const from = $("from").value;
    const to = $("to").value;
    const minor = parseMinor($("amount").value);
    if (!minor || from === to) return;
    const bps = BigInt(wallet.feeBps);
    const fee = (minor * bps + 9999n) / 10000n;
    const net = minor - fee;
    if (net <= 0n) return;
    const received = (net * rateScaled(from)) / rateScaled(to);
    const unit = (Number(rateScaled(from)) / Number(rateScaled(to))).toFixed(4);
    const row = (label, value) => el("div", {}, el("span", { textContent: label }), el("strong", { textContent: value }));
    box.append(
      row(t("rate"), `1 ${from} ≈ ${unit} ${to}`),
      row(t("fee"), `${fmt(minorToStr(fee))} ${from}`),
      row(t("receive"), `${fmt(minorToStr(received))} ${to}`)
    );
  }

  ["from", "to", "amount"].forEach((id) => $(id).addEventListener("input", updateQuote));
  $("flip").addEventListener("click", () => {
    const a = $("from").value;
    $("from").value = $("to").value;
    $("to").value = a;
    updateQuote();
  });

  function setMsg(text, kind) {
    const m = $("swap-msg");
    m.textContent = text;
    m.className = `msg ${kind || ""}`;
  }

  $("swap-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setMsg("");
    const from = $("from").value;
    const to = $("to").value;
    const amount = $("amount").value.trim();
    if (from === to) return setMsg(t("sameCur"), "err");
    if (!parseMinor(amount)) return setMsg(t("badAmount"), "err");

    // Maɓalli ɗaya ga buƙata ɗaya: idan an sake gwadawa bayan kuskuren network, ba a canja sau biyu
    const sig = `${from}|${to}|${amount}`;
    if (!pendingSwap || pendingSwap.sig !== sig) pendingSwap = { sig, key: `web-${crypto.randomUUID()}` };

    const btn = $("swap-submit");
    setBusy(btn, true);
    try {
      const d = await authed("/api/swap", {
        method: "POST",
        body: { from, to, amount },
        headers: { "Idempotency-Key": pendingSwap.key }
      });
      pendingSwap = null;
      wallet.balances = d.balances;
      renderBalances();
      $("amount").value = "";
      updateQuote();
      setMsg(`${t("swapOk")} ${fmt(d.transaction.sent)} ${from} → ${fmt(d.transaction.received)} ${to}`, "ok");
      loadLedger(true).catch(() => {});
    } catch (err) {
      if (err.status === 401) { show("auth"); $("auth-error").textContent = err.message; return; }
      const definitive = err.status === 400 || err.status === 413 || err.status === 422;
      if (definitive) pendingSwap = null;
      const unsure = err.status === 0 || err.status >= 500;
      setMsg(unsure ? `${err.message} ${t("pending")}` : err.message, "err");
    } finally {
      setBusy(btn, false);
    }
  });

  /* ---------------- Ledger ---------------- */
  function renderLedger() {
    const ul = $("ledger");
    ul.textContent = "";
    const dtf = new Intl.DateTimeFormat(lang === "ha" ? "en-GB" : lang, { dateStyle: "medium", timeStyle: "short" });
    for (const it of ledgerItems) {
      const when = dtf.format(new Date(it.createdAt));
      if (it.type === "SWAP") {
        ul.append(el("li", {},
          el("div", {},
            el("div", { class: "main", textContent: `${it.from} → ${it.to}` }),
            el("div", { class: "sub", textContent: `${t("sent")} ${fmt(it.sent)} ${it.from} · ${t("fee")} ${fmt(it.fee)}` })),
          el("div", { class: "right" },
            el("div", { class: "main", textContent: `+${fmt(it.received)} ${it.to}` }),
            el("div", { textContent: when }))));
      } else {
        ul.append(el("li", {}, el("div", { class: "sub", textContent: t("initNote") }), el("div", { class: "right", textContent: when })));
      }
    }
    $("ledger-empty").hidden = ledgerItems.length > 0;
    $("more").hidden = ledgerItems.length >= ledgerTotal;
  }

  async function loadLedger(reset) {
    const offset = reset ? 0 : ledgerItems.length;
    const d = await authed(`/api/ledger?limit=10&offset=${offset}`);
    ledgerTotal = d.total;
    ledgerItems = reset ? d.items : ledgerItems.concat(d.items);
    renderLedger();
  }
  $("more").addEventListener("click", () => loadLedger(false).catch((e) => setMsg(e.message, "err")));

  async function enterApp() {
    show("loading");
    try {
      const [w, r] = await Promise.all([authed("/api/wallet"), rawFetch("/api/rates")]);
      wallet = { balances: w.balances, feeBps: w.feeBps };
      rates = r;
      fillSelects();
      renderBalances();
      await loadLedger(true);
      updateQuote();
      show("app");
    } catch (e) {
      if (e.status === 401) { show("auth"); $("auth-error").textContent = e.message; return; }
      show("auth");
      $("auth-error").textContent = e.message;
      throw e;
    }
  }

  /* ---------------- Farawa ---------------- */
  $("lang").addEventListener("change", (e) => {
    lang = e.target.value;
    store.set(localStorage, "afrofx.lang", lang);
    applyI18n();
  });

  (async function init() {
    applyI18n();
    rawFetch("/api/status").then((s) => { envName = s.env; showBanner(); }).catch(() => {});
    if (getRT()) {
      show("loading");
      try {
        await refreshSession();
        await enterApp();
      } catch (e) {
        show("auth");
        if (e.status !== 401) $("auth-error").textContent = e.message;
      }
    } else {
      show("auth");
    }
  })();
})();
