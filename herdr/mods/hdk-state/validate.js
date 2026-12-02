// SPDX-FileCopyrightText: 2026 Bora Eresici
// SPDX-License-Identifier: Apache-2.0
//
// Fail-closed validation of one collector state file (schemas/state.schema.json, v1).
// A file that breaks any rule is rejected whole; nothing from it is shown.
// Mirrors the schema by hand because mods have no JSON Schema validator.

// REJECT: exactly the characters schemas/state.schema.json forbids (C0/C1, zero-width,
// bidi embedding/override/isolate, line/para separators, BOM) plus lone surrogates.
// A file that passes the schema is never rejected here.
const REJECT = [
  [0x00, 0x1f], [0x7f, 0x9f], [0x200b, 0x200f], [0x2028, 0x202e], [0x2066, 0x2069],
  [0xfeff, 0xfeff], [0xd800, 0xdfff],
];
// STRIP: other invisible or formatting characters; harmless to keep the file, removed
// before display so they cannot hide text (soft hyphen, ALM, invisible operators, TAG block...).
// Variation selectors (U+FE0E/FE0F) are kept: emoji such as "⚠️" need them.
const STRIP = [
  [0xad, 0xad], [0x61c, 0x61c], [0x115f, 0x1160], [0x180e, 0x180e], [0x2060, 0x2065],
  [0x206a, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0d], [0xffa0, 0xffa0],
  [0xe0000, 0xe007f], [0xe0100, 0xe01ef],
];
const inRanges = (c, ranges) => ranges.some(([lo, hi]) => c >= lo && c <= hi);
function hasBadChar(v) {
  for (const ch of v) if (inRanges(ch.codePointAt(0), REJECT)) return true;
  return false;
}
/** Removes STRIP characters; use on every string before it is shown. */
export function clean(v) {
  let out = "";
  for (const ch of v) if (!inRanges(ch.codePointAt(0), STRIP)) out += ch;
  return out;
}
const FUTURE_SKEW_MS = 120000;

const DATE = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,9})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/;
const ID = /^[A-Za-z0-9_.:-]{1,100}$/;
const SOURCE = /^[a-z0-9][a-z0-9_-]{1,40}$/;
const ENV = /^[a-z0-9-]{1,40}$/;
const SKILL = /^[a-z0-9][a-z0-9-]{1,63}$/;
const ARG = /^(?![-/@])(?!.*\.\.)(?!.*:\/\/)[A-Za-z0-9_.:@#/-]{1,120}$/;
const LINK = /^https:\/\/(?![^/]*xn--)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){0,10}(:\d{1,5})?(\/[A-Za-z0-9._~%!$&'()*+,;=:@/?#-]{0,400})?$/i;
const FILE_STATUS = ["ok", "warn", "error", "unknown", "auth_expired", "unreachable"];
const ITEM_STATUS = ["ok", "warn", "error", "unknown"];

class Invalid extends Error {}
const fail = (where) => { throw new Invalid(where); };
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const onlyKeys = (o, keys, where) => { for (const k of Object.keys(o)) if (!keys.includes(k)) fail(`${where}: unknown key`); };
const text = (v, max, where) => {
  if (typeof v !== "string" || v.length > max || hasBadChar(v)) fail(where);
  return v;
};
const date = (v, where) => {
  if (typeof v !== "string" || !DATE.test(v) || Number.isNaN(Date.parse(v))) fail(where);
  return v;
};
const int = (v, lo, hi, where) => {
  if (!Number.isInteger(v) || v < lo || v > hi) fail(where);
  return v;
};

function item(it, i) {
  const w = `items[${i}]`;
  if (!isObj(it)) fail(w);
  onlyKeys(it, ["id", "title", "status", "env", "value", "unit", "time", "link", "action"], w);
  if (typeof it.id !== "string" || !ID.test(it.id)) fail(`${w}.id`);
  text(it.title, 200, `${w}.title`);
  if (!ITEM_STATUS.includes(it.status)) fail(`${w}.status`);
  if ("env" in it && (typeof it.env !== "string" || !ENV.test(it.env))) fail(`${w}.env`);
  if ("value" in it) {
    const v = it.value;
    if (typeof v === "number") { if (!Number.isFinite(v) || Math.abs(v) > 1e15) fail(`${w}.value`); }
    else text(v, 60, `${w}.value`);
  }
  if ("unit" in it) text(it.unit, 20, `${w}.unit`);
  if ("time" in it) date(it.time, `${w}.time`);
  if ("link" in it && (typeof it.link !== "string" || it.link.length > 500 || !LINK.test(it.link))) fail(`${w}.link`);
  if ("action" in it) {
    const a = it.action;
    if (!isObj(a)) fail(`${w}.action`);
    onlyKeys(a, ["skill", "args"], `${w}.action`);
    if (typeof a.skill !== "string" || !SKILL.test(a.skill)) fail(`${w}.action.skill`);
    if ("args" in a) {
      if (!Array.isArray(a.args) || a.args.length > 5) fail(`${w}.action.args`);
      a.args.forEach((s, j) => { if (typeof s !== "string" || !ARG.test(s)) fail(`${w}.action.args[${j}]`); });
    }
  }
  return it;
}

/** Parses and validates; returns {ok:true, state} or {ok:false, error} (error never echoes file content). */
export function parseState(raw) {
  try {
    if (typeof raw !== "string" || raw.length > 1024 * 1024) fail("size");
    let s;
    try { s = JSON.parse(raw); } catch { fail("json"); }
    if (!isObj(s)) fail("root");
    onlyKeys(s, ["schema_version", "source", "generated_at", "stale_after_seconds", "status", "message", "summary", "items"], "root");
    if (s.schema_version !== 1) fail("schema_version");
    if (typeof s.source !== "string" || !SOURCE.test(s.source)) fail("source");
    date(s.generated_at, "generated_at");
    if ("stale_after_seconds" in s) int(s.stale_after_seconds, 30, 86400, "stale_after_seconds");
    if (!FILE_STATUS.includes(s.status)) fail("status");
    if ("message" in s) text(s.message, 300, "message");
    if ("summary" in s) {
      if (!isObj(s.summary)) fail("summary");
      onlyKeys(s.summary, ["ok", "warn", "error"], "summary");
      for (const k of Object.keys(s.summary)) int(s.summary[k], 0, 1e6, `summary.${k}`);
    }
    if (!Array.isArray(s.items) || s.items.length > 200) fail("items");
    s.items.forEach(item);
    const ids = new Set();
    for (const it of s.items) { if (ids.has(it.id)) fail("items: duplicate id"); ids.add(it.id); }
    return { ok: true, state: s };
  } catch (e) {
    if (e instanceof Invalid) return { ok: false, error: e.message };
    return { ok: false, error: "internal" };
  }
}

/** Seconds since generated_at, and whether it is stale. A timestamp more than two minutes
 *  in the future counts as stale too: a wrong clock or a forged file must not look fresh. */
export function age(state, now = Date.now()) {
  const diff = now - Date.parse(state.generated_at);
  const future = diff < -FUTURE_SKEW_MS;
  const secs = Math.max(0, Math.round(diff / 1000));
  return { secs, future, stale: future || secs > (state.stale_after_seconds ?? 300) };
}
