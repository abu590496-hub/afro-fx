"use strict";

// Duk kuɗi ana adana su a mafi ƙanƙantar raka'a (lamba cikakkiya, BigInt), lambobi 2 bayan digo.
const MAX_AMOUNT_MINOR = 100_000_000_00n; // 100,000,000.00

// "1000.50" -> 100050n. Yana dawowa da null idan adadin bai inganta ba.
function parseAmountToMinor(input) {
  let s;
  if (typeof input === "number") {
    if (!Number.isFinite(input)) return null;
    s = input.toString();
  } else if (typeof input === "string") {
    s = input.trim();
  } else {
    return null;
  }
  const m = /^(\d{1,12})(?:\.(\d{1,2}))?$/.exec(s);
  if (!m) return null;
  const minor = BigInt(m[1]) * 100n + BigInt((m[2] || "").padEnd(2, "0"));
  if (minor <= 0n || minor > MAX_AMOUNT_MINOR) return null;
  return minor;
}

function formatMinor(value) {
  const minor = BigInt(value);
  const neg = minor < 0n;
  const abs = neg ? -minor : minor;
  return `${neg ? "-" : ""}${abs / 100n}.${(abs % 100n).toString().padStart(2, "0")}`;
}

// Kuɗin sabis, an zagaye SAMA (ba a ba da swap ƙanana kyauta)
function feeCeil(sentMinor, feeBps) {
  return (sentMinor * feeBps + 9999n) / 10000n;
}

module.exports = { MAX_AMOUNT_MINOR, parseAmountToMinor, formatMinor, feeCeil };
