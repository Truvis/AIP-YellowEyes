// kqlvalues.js: the values of the Kusto Query Language, for kqlrun.js.
//
// One JavaScript type per Kusto type, so that a value says itself what it is:
//   string            string. Never null: a missing string is "" (Null values, see below)
//   long, int         bigint, so that 64 bits stay 64 bits
//   real              number
//   bool              boolean
//   datetime          DateTime, in ticks of 100 ns since the year 1, which is Kusto's resolution
//   timespan          Timespan, in the same ticks
//   dynamic           Dynamic around a JSON value: string, boolean, bigint, number, null, Array
//                     or Map (Map keeps the order of the members and has no inherited names)
//   null of any type  null. A dynamic null is null too, not a Dynamic
//
// Microsoft's pages these rules come from, all below https://learn.microsoft.com/en-us/kusto/query/ :
//   scalar-data-types/null-values, scalar-data-types/dynamic, scalar-data-types/datetime,
//   scalar-data-types/timespan, parse-json-function, tolong-function, tostring-function
//
// What Microsoft does not document, or what this file does not do, is a KqlError and never a guess.
'use strict';

class KqlError extends Error {}

const TICKS = { ms: 10000n, s: 10000000n, m: 600000000n, h: 36000000000n, d: 864000000000n };
const UNIX_EPOCH = 621355968000000000n;            // 1970-01-01 in ticks since 0001-01-01

class DateTime {
  constructor(ticks) { this.ticks = ticks; }
}
class Timespan {
  constructor(ticks) { this.ticks = ticks; }
}
class Dynamic {
  constructor(value) { this.value = value; }
}
const dyn = (v) => (v === null || v === undefined ? null : new Dynamic(v));
// raw is the JSON value inside a dynamic, and any other value as it is.
const raw = (v) => (v instanceof Dynamic ? v.value : v);

// ---- JSON ----------------------------------------------------------------------------------

const NUMBER = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/y;
const STRING = /"(?:[^"\\\u0000-\u001f]|\\.)*"/y;
const LONG_MAX = (1n << 63n) - 1n, LONG_MIN = -(1n << 63n);

// parseJson reads one JSON text. JSON.parse would turn every number into a double; here a whole
// number stays a bigint. It returns undefined for a text that is not JSON.
function parseJson(text) {
  let at = 0;
  const bad = new SyntaxError('not JSON');
  const space = () => { while (at < text.length && ' \t\n\r'.includes(text[at])) at++; };
  const take = (re) => { re.lastIndex = at; const m = re.exec(text); if (!m) throw bad; at = re.lastIndex; return m; };
  const value = () => {
    space();
    const c = text[at];
    if (c === '"') return JSON.parse(take(STRING)[0]);
    if (c === '{') {
      const o = new Map();
      at++; space();
      if (text[at] === '}') { at++; return o; }
      for (;;) {
        space();
        const k = JSON.parse(take(STRING)[0]);
        space();
        if (text[at++] !== ':') throw bad;
        o.set(k, value());
        space();
        const d = text[at++];
        if (d === '}') return o;
        if (d !== ',') throw bad;
      }
    }
    if (c === '[') {
      const a = [];
      at++; space();
      if (text[at] === ']') { at++; return a; }
      for (;;) {
        a.push(value());
        space();
        const d = text[at++];
        if (d === ']') return a;
        if (d !== ',') throw bad;
      }
    }
    for (const [word, v] of [['true', true], ['false', false], ['null', null]]) if (text.startsWith(word, at)) { at += word.length; return v; }
    const m = take(NUMBER);
    if (m[1] || m[2]) return Number(m[0]);
    const n = BigInt(m[0]);
    return n > LONG_MAX || n < LONG_MIN ? Number(m[0]) : n;
  };
  try {
    const v = value();
    space();
    return at === text.length ? v : undefined;
  } catch (e) {
    if (e instanceof SyntaxError || e instanceof RangeError) return undefined;
    throw e;
  }
}

// jsonText writes a value as JSON without spaces: a bigint in full, times as strings, and NaN and
// the infinities, for which JSON has no number, as strings too.
function jsonText(v) {
  if (v === null || v === undefined) return 'null';
  if (v instanceof Dynamic) return jsonText(v.value);
  if (v instanceof DateTime || v instanceof Timespan) return JSON.stringify(v instanceof DateTime ? formatDateTime(v) : formatTimespan(v));
  if (typeof v === 'bigint') return v.toString();
  if (typeof v === 'number' && !Number.isFinite(v)) return JSON.stringify(String(v));
  if (Array.isArray(v)) return '[' + v.map(jsonText).join(',') + ']';
  if (v instanceof Map) return '{' + [...v].map(([k, x]) => JSON.stringify(k) + ':' + jsonText(x)).join(',') + '}';
  if (typeof v === 'object') return '{' + Object.keys(v).map((k) => JSON.stringify(k) + ':' + jsonText(v[k])).join(',') + '}';
  return JSON.stringify(v);
}

// fromPlain makes the JSON value of this file out of an ordinary JavaScript object (a test's).
function fromPlain(v) {
  if (typeof v === 'number') return Number.isSafeInteger(v) ? BigInt(v) : v;
  if (Array.isArray(v)) return v.map(fromPlain);
  if (v && typeof v === 'object' && !(v instanceof Map)) return new Map(Object.entries(v).map(([k, x]) => [k, fromPlain(x)]));
  return v === undefined ? null : v;
}

// toPlain is the other direction, for results: numbers where they are exact, times as text.
function toPlain(v) {
  if (v instanceof Dynamic) return toPlain(v.value);
  if (v instanceof DateTime) return formatDateTime(v);
  if (v instanceof Timespan) return formatTimespan(v);
  if (typeof v === 'bigint') return Number.isSafeInteger(Number(v)) ? Number(v) : v;
  if (Array.isArray(v)) return v.map(toPlain);
  if (v instanceof Map) return Object.fromEntries([...v].map(([k, x]) => [k, toPlain(x)]));
  return v === undefined ? null : v;
}

// ---- time ----------------------------------------------------------------------------------

const ISO = /^(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d)(?:\.(\d+))?)?)?\s*(Z|[+-]\d\d:?\d\d)?$/i;

// parseDateTime reads ISO 8601, which is what the sensor writes. A time without a zone is UTC.
// It returns null for a text without any digit (no date at all) and refuses the many other forms
// Kusto understands.
function parseDateTime(s) {
  const m = ISO.exec(s.trim());
  if (!m) {
    if (!/\d/.test(s)) return null;
    throw new KqlError(`a date that is not ISO 8601: ${JSON.stringify(s)}`);
  }
  const [y, mo, d, h, mi, sec] = [1, 2, 3, 4, 5, 6].map((i) => Number(m[i] || 0));
  const day = new Date(Date.UTC(y, mo - 1, d));
  if (day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d || h > 23 || mi > 59 || sec > 59) return null;
  let ticks = BigInt(Date.UTC(y, mo - 1, d, h, mi, sec)) * TICKS.ms + UNIX_EPOCH;
  ticks += BigInt((m[7] || '').slice(0, 7).padEnd(7, '0'));
  if (m[8] && m[8].toUpperCase() !== 'Z') {
    const z = m[8].replace(':', '');
    const off = BigInt(z.slice(1, 3)) * TICKS.h + BigInt(z.slice(3, 5)) * TICKS.m;
    ticks += z[0] === '+' ? -off : off;
  }
  return new DateTime(ticks);
}

function formatDateTime(t) {
  const since = t.ticks - UNIX_EPOCH;
  const frac = ((since % TICKS.s) + TICKS.s) % TICKS.s;
  return new Date(Number((since - frac) / TICKS.ms)).toISOString().slice(0, 19) + '.' + frac.toString().padStart(7, '0') + 'Z';
}

// The units of a timespan literal. https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/timespan
const UNITS = { d: TICKS.d, day: TICKS.d, days: TICKS.d, h: TICKS.h, hr: TICKS.h, hrs: TICKS.h, hour: TICKS.h, hours: TICKS.h,
  m: TICKS.m, min: TICKS.m, minute: TICKS.m, minutes: TICKS.m, s: TICKS.s, sec: TICKS.s, second: TICKS.s, seconds: TICKS.s,
  ms: TICKS.ms, milli: TICKS.ms, millis: TICKS.ms, millisecond: TICKS.ms, milliseconds: TICKS.ms,
  microsecond: 10n, microseconds: 10n, tick: 1n, ticks: 1n };

// parseTimespan reads 5m, 1.5h and [-][days.]hh:mm:ss[.fffffff]; undefined for anything else.
function parseTimespan(s) {
  let m = /^(-?)(\d+)(?:\.(\d+))?\s*([a-z]+)$/i.exec(s.trim());
  if (m && UNITS[m[4].toLowerCase()]) {
    const unit = UNITS[m[4].toLowerCase()];
    const t = BigInt(m[2]) * unit + (m[3] ? BigInt(Math.round(Number('0.' + m[3]) * Number(unit))) : 0n);
    return new Timespan(m[1] ? -t : t);
  }
  m = /^(-?)(?:(\d+)\.)?(\d\d?):(\d\d)(?::(\d\d)(?:\.(\d{1,7}))?)?$/.exec(s.trim());
  if (!m) return undefined;
  const t = BigInt(m[2] || 0) * TICKS.d + BigInt(m[3]) * TICKS.h + BigInt(m[4]) * TICKS.m + BigInt(m[5] || 0) * TICKS.s + BigInt((m[6] || '').padEnd(7, '0'));
  return new Timespan(m[1] ? -t : t);
}

function formatTimespan(t) {
  const n = t.ticks < 0n ? -t.ticks : t.ticks;
  const two = (x) => x.toString().padStart(2, '0');
  const days = n / TICKS.d, frac = n % TICKS.s;
  return (t.ticks < 0n ? '-' : '') + (days ? `${days}.` : '') + `${two((n / TICKS.h) % 24n)}:${two((n / TICKS.m) % 60n)}:${two((n / TICKS.s) % 60n)}` +
    (frac ? '.' + frac.toString().padStart(7, '0') : '');
}

// ---- conversions ---------------------------------------------------------------------------

// kindOf names the type of a value, for messages and for the rules of comparing.
function kindOf(v) {
  if (v === null) return 'null';
  if (typeof v === 'bigint') return 'long';
  if (typeof v === 'number') return 'real';
  if (typeof v === 'boolean') return 'bool';
  if (typeof v === 'string') return 'string';
  if (v instanceof DateTime) return 'datetime';
  if (v instanceof Timespan) return 'timespan';
  return 'dynamic';
}

// toStr is tostring(): "" for null; the text itself for a string, also one inside a dynamic;
// JSON for an array or an object. Microsoft's page does not say how a bool or a whole number of
// type real is written, so those are refused. A JSON true inside a dynamic is "true", its JSON
// text, which is what the published Sentinel rules compare with.
function toStr(v) {
  if (v === null) return '';
  const r = raw(v);
  switch (kindOf(r)) {
    case 'string': return r;
    case 'long': return r.toString();
    case 'datetime': return formatDateTime(r);
    case 'timespan': return formatTimespan(r);
    case 'bool':
      if (v instanceof Dynamic) return r ? 'true' : 'false';
      throw new KqlError('tostring() of a bool: Microsoft does not document the text');
    case 'real':
      if (Number.isInteger(r) || !Number.isFinite(r)) throw new KqlError('tostring() of a whole number of type real: Microsoft does not document the text');
      return String(r);
    default: return jsonText(r);
  }
}

// toLong is tolong(): null where the conversion does not succeed. A string has to be a whole
// number, in decimal or as 0x...; one with a fraction and a bool are refused, because the page does
// not say what becomes of them.
function toLong(v) {
  const r = raw(v);
  switch (kindOf(r)) {
    case 'null': return null;
    case 'long': return r;
    case 'real': return Number.isFinite(r) ? inLong(BigInt(Math.trunc(r))) : null;
    case 'string': {
      const s = r.trim();
      if (/^[+-]?\d+$/.test(s)) return inLong(BigInt(s.replace('+', '')));
      if (/^0x[0-9a-f]+$/i.test(s)) return inLong(BigInt(s));
      if (/^[+-]?\d*\.\d+$|^[+-]?\d+\.\d*$/.test(s)) throw new KqlError(`tolong() of the text ${JSON.stringify(r)}: whether the fraction is cut or the result is null is not documented`);
      return null;
    }
    case 'dynamic': return null;
    default: throw new KqlError(`tolong() of a ${kindOf(r)}`);
  }
}
const inLong = (n) => (n > LONG_MAX || n < LONG_MIN ? null : n);

function toInt(v) {
  const n = toLong(v);
  return n === null || n > 2147483647n || n < -2147483648n ? null : n;
}

function toReal(v) {
  const r = raw(v);
  switch (kindOf(r)) {
    case 'null': case 'dynamic': return null;
    case 'long': return Number(r);
    case 'real': return r;
    case 'string': return /^\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*$/.test(r) ? Number(r) : null;
    default: throw new KqlError(`toreal() of a ${kindOf(r)}`);
  }
}

function toBool(v) {
  const r = raw(v);
  switch (kindOf(r)) {
    case 'null': case 'dynamic': return null;
    case 'bool': return r;
    case 'long': case 'real': return Number(r) !== 0;
    case 'string': {
      const s = r.trim().toLowerCase();
      return s === 'true' ? true : s === 'false' ? false : /^[+-]?\d+$/.test(s) ? Number(s) !== 0 : null;
    }
    default: throw new KqlError(`tobool() of a ${kindOf(r)}`);
  }
}

function toDateTime(v) {
  const r = raw(v);
  if (r === null || r instanceof DateTime) return r;
  if (typeof r === 'string') return parseDateTime(r);
  throw new KqlError(`todatetime() of a ${kindOf(r)}`);
}

// typed turns the JSON value of a column into a value of the column's type, as the table has it.
// A value of another type is an error: the events come from a sensor that promises the types.
function typed(v, type, where) {
  if (v === null || v === undefined) return type === 'string' ? '' : null;
  const wrong = () => new KqlError(`${where} is a ${kindOf(v)}, the column is a ${type}`);
  switch (type) {
    case 'string': if (typeof v !== 'string') throw wrong(); return v;
    case 'long': case 'int': if (typeof v !== 'bigint') throw wrong(); return v;
    case 'real': if (typeof v !== 'bigint' && typeof v !== 'number') throw wrong(); return Number(v);
    case 'bool': if (typeof v !== 'boolean') throw wrong(); return v;
    case 'datetime': {
      const t = typeof v === 'string' ? parseDateTime(v) : null;
      if (!t) throw wrong();
      return t;
    }
    case 'dynamic': return dyn(v);
    default: throw new KqlError(`columns of type ${type} are not supported (${where})`);
  }
}

// ---- comparing -----------------------------------------------------------------------------

const lower = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// compare orders two values that are not null: -1, 0 or 1. Strings are compared by their
// characters, capital letters before small ones.
function compare(x, y) {
  const a = raw(x), b = raw(y);
  const ka = kindOf(a), kb = kindOf(b);
  const num = (k) => k === 'long' || k === 'real';
  if (num(ka) && num(kb)) return a < b ? -1 : a > b ? 1 : a == b ? 0 : NaN;        // eslint-disable-line eqeqeq
  if (ka !== kb || ka === 'dynamic') throw new KqlError(`comparing a ${ka} with a ${kb}`);
  if (ka === 'datetime' || ka === 'timespan') return lower(a.ticks, b.ticks);
  return lower(a, b);
}

// keyOf is a text that two values share exactly when they are the same value: the key of groups,
// joins and sets.
function keyOf(v) {
  const r = raw(v);
  if (r === null) return 'null';
  if (r instanceof DateTime || r instanceof Timespan) return kindOf(r) + ':' + r.ticks;
  if (typeof r === 'number' && Number.isInteger(r)) return 'long:' + r;
  return kindOf(r) + ':' + (typeof r === 'string' ? r : jsonText(r));
}

module.exports = { KqlError, TICKS, DateTime, Timespan, Dynamic, dyn, raw, parseJson, jsonText, fromPlain, toPlain, parseDateTime, formatDateTime,
  parseTimespan, formatTimespan, kindOf, toStr, toLong, toInt, toReal, toBool, toDateTime, typed, compare, keyOf, LONG_MAX, LONG_MIN };
