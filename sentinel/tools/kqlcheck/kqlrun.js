#!/usr/bin/env node
// kqlrun.js: run a query of the kit over events, without a workspace.
//
//   node kqlrun.js --events '/var/log/yelloweye/events-*.json' ../../queries/sensor-health.kql
//   node kqlrun.js --events FILE --now 2026-12-24T20:00:00Z --let 'start=ago(2h)' QUERY.kql
//   node kqlrun.js --events FILE --table Heartbeat=heartbeats.json -q 'LinuxSensorEvents_CL | count'
//   node kqlrun.js --batch jobs.jsonl                (many queries in one process, see main)
//
// kqlcheck.js says whether a query is well formed. This file says what it returns: it takes the
// syntax tree that Microsoft's Kusto.Language library makes of the query, with the types and the
// result columns the library worked out, and carries it out over JSON Lines events.
//
// It is an interpreter of a part of the language, written from Microsoft's documentation, and not
// Microsoft's engine. Two rules keep it honest:
//   - A construct it does not know, or whose result the documentation leaves open, is an error
//     that names it. There is no silent guess.
//   - Where the documentation allows several results (take_any over different values, arg_max with
//     a tie, prev() after a sort with equal keys), it takes the first in the order of the input
//     and says so in a note, on stderr or in the field "notes".
//
// Options:
//   --events PATTERN   JSON Lines files with the sensor's events. "*" and "?" work in quotes, too.
//                      May be given more than once. An event can say when it arrived with a member
//                      "_arrived"; without one it arrived at its TimeGenerated. ingestion_time()
//                      returns that.
//   --table NAME=FILE  rows for another table (Heartbeat, Syslog, DeviceProcessEvents); NAME= is
//                      an empty one. A query on a table without rows given is an error.
//   --now TIME         what now() and ago() go by (ISO 8601). Default: the clock.
//   --let NAME=VALUE   replaces the value of a let statement at the top of the query, or of a
//                      parameter ("// params:"). VALUE is KQL. For a let that is a datetime, a
//                      timespan means that long before now: --let start=1h is start = ago(1h).
//                      For one that is a string the quotes can be left out.
//   -q TEXT            the query itself instead of a file
//
// Other programs: const { run } = require('./kqlrun.js'); see run.
'use strict';
const fs = require('fs');
const path = require('path');
const W = require('./workspace.js');
const V = require('./kqlvalues.js');
const { K } = W;
const { KqlError, TICKS, DateTime, Timespan, Dynamic, dyn, raw, kindOf, toStr, compare, keyOf } = V;

// ---- the syntax tree -------------------------------------------------------------------------

// cls is the class of a node without its namespace, list the elements of a list node (each may be
// wrapped together with the comma behind it), textOf the source of a node.
const cls = (n) => { const m = /([A-Za-z]+)(`\d+\[.*)?$/s.exec(global.Bridge.getTypeName(n).replace(/`.*$/s, '')); return m ? m[1] : '?'; };
const list = (l) => { const out = []; for (let i = 0; l && i < l.Count; i++) { const e = l.getItem(i); out.push(cls(e) === 'SeparatedElement' ? e.GetChild(0) : e); } return out; };
const textOf = (n, sc) => sc.src.text.slice(n.TextStart, n.End);

// typeName is Kusto's name of the type the library found for an expression, colsOf the columns of
// a tabular one.
const typeName = (n) => { const t = n.ResultType; if (!t) return 'unknown'; return /^dynamic/.test(t.Name) ? 'dynamic' : t.Name; };
const colsOf = (n) => {
  const c = n.ResultType && n.ResultType.Columns, out = [];
  if (!c) return null;
  for (let i = 0; i < c.Count; i++) { const t = c.getItem(i).Type.Name; out.push({ name: c.getItem(i).Name, type: /^dynamic/.test(t) ? 'dynamic' : t }); }
  return out;
};
const isTable = (n) => Boolean(n.ResultType && n.ResultType.Columns && /TableSymbol$/.test(global.Bridge.getTypeName(n.ResultType)));

// fail stops with the place and the text of the construct. pin gives a KqlError from a value
// function its place.
function where(n, sc) {
  const before = sc.src.text.slice(0, n.TextStart).split('\n');
  return `${sc.src.label}:${before.length - sc.src.shift}`;
}
function fail(n, sc, what) {
  const t = textOf(n, sc).replace(/\s+/g, ' ');
  throw new KqlError(`${where(n, sc)}: ${what}: ${t.length > 120 ? t.slice(0, 117) + '...' : t}`);
}
const pin = (n, sc, f) => (ctx) => {
  try { return f(ctx); } catch (e) {
    if (e instanceof KqlError && !e.pinned) { try { fail(n, sc, e.message); } catch (x) { x.pinned = true; throw x; } }
    throw e;
  }
};
const note = (n, sc, what) => sc.run.notes.add(`${where(n, sc)}: ${what}`);

// analyze parses a text and lets the library resolve it. Errors it finds end the run here, so
// that everything below can rely on names and types. shift is the number of lines the text has
// more in front than the file it came from.
const analyzed = new Map();
function analyze(text, label, shift = 0) {
  const key = label + '\0' + text;
  if (!analyzed.has(key)) {
    const code = K.KustoCode.ParseAndAnalyze(text, W.globals);
    const d = code.GetDiagnostics();
    for (let i = 0; i < d.Count; i++) {
      const x = d.getItem(i);
      if (x.Severity === 'Error') throw new KqlError(`${label}:${text.slice(0, x.Start).split('\n').length - shift}: ${x.Message}`);
    }
    analyzed.set(key, { text, label, shift, syntax: code.Syntax });
  }
  return analyzed.get(key);
}

// ---- tables ------------------------------------------------------------------------------------

// A Table is what flows through the pipes. serialized: the order of the rows counts, so prev()
// may be used; tied: they were sorted, and some had equal keys. A row is an object without a
// prototype of its own, except that extend lays its columns over the row before.
class Table {
  constructor(cols, rows, serialized = false, tied = false) { this.cols = cols; this.rows = rows; this.serialized = serialized; this.tied = tied; }
}
// The arrival time stands beside the columns, under a key no query can name.
const ARRIVED = Symbol('arrived');
const missing = (type) => (type === 'string' ? '' : null);

// tableOf makes a table of the workspace from rows given as JSON objects (Map, or an ordinary
// object from a test). A member that is not a column is an error, "_arrived" excepted.
function tableOf(name, objects) {
  const cols = W.tables[name];
  if (!cols) throw new KqlError(`no table ${name} is known here (tables: ${Object.keys(W.tables).join(', ')})`);
  const type = new Map(cols.map((c) => [c.name, c.type]));
  const time = cols[0].type === 'datetime' ? cols[0].name : null;
  const rows = objects.map((o, i) => {
    const at = `${name}, row ${i + 1}, column `;
    const row = Object.create(null);
    for (const c of cols) row[c.name] = missing(c.type);
    for (const [k, v] of o instanceof Map ? o : V.fromPlain(o)) {
      if (k === '_arrived') row[ARRIVED] = V.typed(v, 'datetime', at + k);
      else if (!type.has(k)) throw new KqlError(`${at}${k} is not in the table`);
      else row[k] = V.typed(v, type.get(k), at + k);
    }
    if (row[ARRIVED] === undefined) row[ARRIVED] = time ? row[time] : null;
    return row;
  });
  return new Table(cols, rows);
}

// readRows reads JSON Lines files.
function readRows(name, files) {
  const objects = [];
  for (const f of files) {
    fs.readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
      if (!line.trim()) return;
      const o = V.parseJson(line);
      if (!(o instanceof Map)) throw new KqlError(`${f}:${i + 1}: not a JSON object`);
      objects.push(o);
    });
  }
  return tableOf(name, objects);
}

// newRow puts values under the names of the columns.
function newRow(cols, values) {
  const r = Object.create(null);
  cols.forEach((c, i) => { r[c.name] = values[i] === null && c.type === 'string' ? '' : values[i]; });
  return r;
}

// ---- scalar functions --------------------------------------------------------------------------

const two = (f) => [2, 2, f], one = (f) => [1, 1, f];
const str = (v, what) => { const r = raw(v); if (r === null) return ''; if (typeof r !== 'string') throw new KqlError(`${what} of a ${kindOf(r)}`); return r; };
const isEmpty = (v) => { const r = raw(v); return r === null || r === ''; };
const array = (v, what) => { const r = raw(v); if (!Array.isArray(r)) throw new KqlError(`${what} of a ${kindOf(r)}`); return r; };
const small = (v) => Number(raw(v));

// floorTo is bin(): the largest multiple of the size that is not above the value. For times the
// multiples are counted from the year 1, the zero of the ticks.
// https://learn.microsoft.com/en-us/kusto/query/bin-function
function floorTo(v, size) {
  if (v === null || size === null) return null;
  const down = (a, b) => { if (b <= 0n) throw new KqlError('bin() with a size that is not above zero'); const m = ((a % b) + b) % b; return a - m; };
  if (v instanceof DateTime && size instanceof Timespan) return new DateTime(down(v.ticks, size.ticks));
  if (v instanceof Timespan && size instanceof Timespan) return new Timespan(down(v.ticks, size.ticks));
  if (typeof v === 'bigint' && typeof size === 'bigint') return down(v, size);
  if (typeof v !== 'bigint' && typeof v !== 'number') throw new KqlError(`bin() of a ${kindOf(v)} and a ${kindOf(size)}`);
  if (Number(size) <= 0) throw new KqlError('bin() with a size that is not above zero');
  return Math.floor(Number(v) / Number(size)) * Number(size);
}

// regex turns a pattern of Kusto (RE2) into one of JavaScript. What only one of the two knows is
// refused: look-around and back references do not exist in RE2.
// https://learn.microsoft.com/en-us/kusto/query/regex
const patterns = new Map();
function regex(pattern, flags = '') {
  const key = flags + '/' + pattern;
  if (!patterns.has(key)) {
    let p = pattern, f = flags + 'u';
    const lead = /^\(\?([is]+)\)/.exec(p);
    if (lead) { p = p.slice(lead[0].length); f += lead[1]; }
    if (/\(\?(?!:|<[A-Za-z_])/.test(p.replace(/\\./g, '')) || /\\[1-9pPQEACzZ]/.test(p) || /\[\[:/.test(p)) throw new KqlError(`a regular expression with a construct that is not supported here: ${pattern}`);
    try { patterns.set(key, new RegExp(p, f)); } catch (e) { throw new KqlError(`a regular expression that JavaScript does not read: ${pattern} (${e.message})`); }
  }
  const r = patterns.get(key);
  r.lastIndex = 0;
  return r;
}

// roundTo is round(). The examples on Microsoft's page (2.15 to one digit is 2.2, 21.5 to minus
// one is 20) show that the scaled number is rounded. How an exact half is rounded they do not
// show: it goes away from zero here, with a note.
// https://learn.microsoft.com/en-us/kusto/query/round-function
function roundTo(v, digits, say) {
  if (v === null || digits === null) return null;
  const d = Number(digits), scale = 10 ** Math.abs(d);
  const x = d >= 0 ? Number(v) * scale : Number(v) / scale;
  const r = Math.sign(x) * Math.round(Math.abs(x));
  if (Math.abs(x) % 1 === 0.5) say('round() of an exact half: Microsoft does not document the direction, away from zero is taken');
  return d >= 0 ? r / scale : r * scale;
}

// SCALAR: name to [fewest arguments, most arguments, function of the values]. The functions that
// need more than their values (iff and case, prev, now, round with its note) stand in compileCall.
const SCALAR = {
  tostring: one(toStr), tolong: one(V.toLong), toint: one(V.toInt), toreal: one(V.toReal), todouble: one(V.toReal), tobool: one(V.toBool),
  todatetime: one(V.toDateTime),
  // A text that is not JSON comes back as a dynamic string, "" as null.
  // https://learn.microsoft.com/en-us/kusto/query/parse-json-function
  parse_json: one((v) => {
    if (v === null || v instanceof Dynamic) return v;
    if (typeof v !== 'string') throw new KqlError(`parse_json() of a ${kindOf(v)}`);
    if (v.trim() === '') return null;
    const j = V.parseJson(v);
    return dyn(j === undefined ? v : j);
  }),
  // isempty(): true for "" and null, false for an empty array or object.
  // https://learn.microsoft.com/en-us/kusto/query/isempty-function
  isempty: one(isEmpty), isnotempty: one((v) => !isEmpty(v)), notempty: one((v) => !isEmpty(v)),
  // A string is never null. https://learn.microsoft.com/en-us/kusto/query/isnull-function
  isnull: one((v) => v === null), isnotnull: one((v) => v !== null), notnull: one((v) => v !== null),
  not: one((v) => (v === null ? null : !raw(v))),
  bin: two(floorTo), floor: two(floorTo),
  abs: one((v) => (v === null ? null : v instanceof Timespan ? new Timespan(v.ticks < 0n ? -v.ticks : v.ticks) : v < 0 ? -v : v)),
  startofday: one((v) => floorTo(v, new Timespan(TICKS.d))),
  tolower: one((v) => str(v, 'tolower()').toLowerCase()), toupper: one((v) => str(v, 'toupper()').toUpperCase()),
  strlen: one((v) => BigInt([...str(v, 'strlen()')].length)),
  strcat: [1, 64, (...a) => a.map(toStr).join('')],
  strcat_delim: [2, 64, (...a) => { const [d, ...rest] = a.map(toStr); return rest.join(d); }],
  strcat_array: two((a, d) => (a === null ? '' : array(a, 'strcat_array()').map((x) => toStr(dyn(x))).join(toStr(d)))),
  substring: [2, 3, (s, from, n) => {
    const t = [...str(s, 'substring()')], a = small(from);
    if (a < 0) throw new KqlError('substring() from a negative position');
    return t.slice(a, n === undefined ? undefined : a + small(n)).join('');
  }],
  indexof: two((s, x) => BigInt(str(s, 'indexof()').indexOf(str(x, 'indexof()')))),
  // split() of "" is [""]. https://learn.microsoft.com/en-us/kusto/query/split-function
  split: [2, 3, (s, d, i) => {
    if (d === '') throw new KqlError('split() with an empty delimiter');
    const parts = str(s, 'split()').split(d);
    return dyn(i === undefined ? parts : parts.slice(small(i), small(i) + 1));
  }],
  trim: two((re, s) => str(s, 'trim()').replace(regex(`^(?:${re})`), '').replace(regex(`(?:${re})$`), '')),
  trim_start: two((re, s) => str(s, 'trim_start()').replace(regex(`^(?:${re})`), '')),
  trim_end: two((re, s) => str(s, 'trim_end()').replace(regex(`(?:${re})$`), '')),
  replace_string: [3, 3, (s, a, b) => str(s, 'replace_string()').split(a).join(b)],
  // extract() returns "" where nothing matches. https://learn.microsoft.com/en-us/kusto/query/extract-function
  extract: [3, 3, (re, g, s) => { const m = regex(re).exec(str(s, 'extract()')); return m ? m[Number(g)] || '' : ''; }],
  pack_array: [1, 64, (...a) => dyn(a.map(raw))],
  array_length: one((v) => (Array.isArray(raw(v)) ? BigInt(raw(v).length) : null)),
  array_concat: [1, 64, (...a) => dyn(a.flatMap((x) => array(x, 'array_concat()')))],
  set_has_element: two((a, x) => array(a, 'set_has_element()').some((y) => keyOf(y) === keyOf(x))),
};
SCALAR.todynamic = SCALAR.parse_json;
SCALAR.boolean = SCALAR.tobool;

// ---- operators between scalars -------------------------------------------------------------------

// hasTerm is "has": the word stands in the text with no letter or digit next to its first and
// last character. Kusto splits a text into maximal sequences of alphanumeric characters, and
// compares without regard to case.
// https://learn.microsoft.com/en-us/kusto/query/datatypes-string-operators
// The page speaks of terms only. A search text that begins or ends with another character (".so",
// "/etc/") is taken to need no boundary at that end; where that decides, and where the neighbour
// is a letter outside ASCII, a note says so. before and after select which ends are looked at
// (hasprefix looks at the first alone, hassuffix at the last).
const ALNUM = /[A-Za-z0-9]/, OTHER_ALNUM = /[^\x00-\x7f]/u;
function hasTerm(text, word, say, { cs = false, before = true, after = true } = {}) {
  if (word === '') return true;
  const t = cs ? text : text.toLowerCase(), w = cs ? word : word.toLowerCase();
  let doubtful = false;
  for (let i = t.indexOf(w); i >= 0; i = t.indexOf(w, i + 1)) {
    let ok = true, sure = true;
    for (const [look, edge, next] of [[before, w[0], t[i - 1]], [after, w[w.length - 1], t[i + w.length]]]) {
      if (!look || next === undefined) continue;
      if (ALNUM.test(edge)) { if (ALNUM.test(next)) ok = false; else if (OTHER_ALNUM.test(next)) sure = false; } else if (ALNUM.test(next)) sure = false;
    }
    if (ok && sure) return true;
    if (ok) doubtful = true;
  }
  if (doubtful) say(`"${word}" is found next to a letter or digit; "has" is taken to need a boundary only where the search text itself begins or ends with an ASCII letter or digit`);
  return doubtful;
}

// STRING_OPS: the string operators by their text. Each has a form with "!" in front.
const ci = (f) => (a, b) => f(a.toLowerCase(), b.toLowerCase());
const STRING_OPS = {
  '=~': ci((a, b) => a === b),
  contains: ci((a, b) => a.includes(b)), contains_cs: (a, b) => a.includes(b),
  startswith: ci((a, b) => a.startsWith(b)), startswith_cs: (a, b) => a.startsWith(b),
  endswith: ci((a, b) => a.endsWith(b)), endswith_cs: (a, b) => a.endsWith(b),
  has: (a, b, say) => hasTerm(a, b, say), has_cs: (a, b, say) => hasTerm(a, b, say, { cs: true }),
  hasprefix: (a, b, say) => hasTerm(a, b, say, { after: false }), hassuffix: (a, b, say) => hasTerm(a, b, say, { before: false }),
  'matches regex': (a, b) => regex(b).test(a),
};

// equal is "==". Null with null is null, null with anything else is false; for "!=" it is null and
// true. https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
// (The page on logical operators has false for null == null. In a where the two are the same.)
function equal(a, b) {
  if (a === null && b === null) return null;
  if (a === null || b === null) return false;
  return compare(a, b) === 0;
}
const negate = (v) => (v === null ? null : !v);

// arithmetic: a null on either side gives null. Whole numbers stay whole, a division cuts the
// fraction, and 64 bits wrap around. With a real on one side, dividing by zero gives an infinity
// or NaN, as the page on real says. For two whole numbers no page says it, so that is an error.
// https://learn.microsoft.com/en-us/kusto/query/numerical-operators, .../datetime-timespan-arithmetic
// and .../scalar-data-types/real
function arithmetic(op, a, b) {
  if (a === null || b === null) return null;
  const ka = kindOf(a), kb = kindOf(b), bad = () => new KqlError(`${ka} ${op} ${kb}`);
  const isNum = (k) => k === 'long' || k === 'real';
  if (ka === 'long' && kb === 'long') {
    if ((op === '/' || op === '%') && b === 0n) throw new KqlError('a division of whole numbers by zero is not documented');
    if (op === '%' && (a < 0n || b < 0n)) throw new KqlError('% with a negative number');
    const r = op === '+' ? a + b : op === '-' ? a - b : op === '*' ? a * b : op === '/' ? a / b : a % b;
    return BigInt.asIntN(64, r);
  }
  if (isNum(ka) && isNum(kb)) {
    if (op === '%') throw bad();
    const x = Number(a), y = Number(b);
    return op === '+' ? x + y : op === '-' ? x - y : op === '*' ? x * y : x / y;
  }
  if (a instanceof DateTime && b instanceof DateTime && op === '-') return new Timespan(a.ticks - b.ticks);
  if (a instanceof DateTime && b instanceof Timespan && (op === '+' || op === '-')) return new DateTime(op === '+' ? a.ticks + b.ticks : a.ticks - b.ticks);
  if (a instanceof Timespan && b instanceof DateTime && op === '+') return new DateTime(a.ticks + b.ticks);
  if (a instanceof Timespan && b instanceof Timespan) {
    if (op === '+' || op === '-') return new Timespan(op === '+' ? a.ticks + b.ticks : a.ticks - b.ticks);
    if (op === '/' && b.ticks !== 0n) return Number(a.ticks) / Number(b.ticks);
  }
  const scale = (t, n, div) => new Timespan(typeof n === 'bigint' ? (div ? t.ticks / n : t.ticks * n) : BigInt(Math.trunc(div ? Number(t.ticks) / n : Number(t.ticks) * n)));
  if (a instanceof Timespan && isNum(kb) && (op === '*' || (op === '/' && Number(b) !== 0))) return scale(a, b, op === '/');
  if (isNum(ka) && b instanceof Timespan && op === '*') return scale(b, a, false);
  throw bad();
}

// ---- expressions -----------------------------------------------------------------------------------

// A scope: src (the analyzed text), run (the state of this run: now, the tables, the notes) and
// vars (name to { value } of a scalar let, { table } or { lambda }). compile turns an expression into
// a function of a context: { row, index, table, say, groups }. aggs, where given, collects the
// aggregates of a summarize; their results stand in ctx.groups when the function is called.
function compile(n, sc, aggs) {
  const f = pin(n, sc, compileNode(n, sc, aggs));
  // A string is never null, whatever the way it came about: a missing member, prev() before the
  // first row, a left row without a partner.
  return typeName(n) === 'string' ? (ctx) => { const v = f(ctx); return v === null ? '' : v; } : f;
}

function literal(n, sc) {
  const t = textOf(n, sc), inner = /^\w+\s*\(\s*(.*?)\s*\)$/s.exec(t);
  const word = inner ? inner[1] : t;
  if (cls(n) === 'CompoundStringLiteralExpression') return String(n.LiteralValue);
  if (typeName(n) === 'string') return String(n.LiteralValue);
  if (/^null$/i.test(word)) return null;
  switch (typeName(n)) {
    case 'long': case 'int': if (/^(-?\d+|0x[0-9a-f]+)$/i.test(word)) return BigInt(word); break;
    case 'real': if (/^-?(\d+\.?\d*|\.\d+)(e[+-]?\d+)?$/i.test(word)) return Number(word); break;
    case 'bool': if (/^(true|false)$/i.test(word)) return word.toLowerCase() === 'true'; break;
    case 'datetime': return V.parseDateTime(word) || fail(n, sc, 'a date that is not supported');
    case 'timespan': { const x = V.parseTimespan(word); if (x) return x; break; }
    default:
  }
  return fail(n, sc, 'a literal that is not supported');
}

function compileNode(n, sc, aggs) {
  const kind = cls(n);
  switch (kind) {
    case 'LiteralExpression': case 'CompoundStringLiteralExpression': { const v = literal(n, sc); return () => v; }
    case 'DynamicExpression': {
      const v = V.parseJson(textOf(n.Expression, sc));
      if (v === undefined) fail(n, sc, 'a dynamic literal that is not JSON');
      return () => dyn(v);
    }
    case 'ParenthesizedExpression': return compile(n.Expression, sc, aggs);
    case 'NameReference': return compileName(n, sc, aggs);
    case 'PrefixUnaryExpression': {
      const f = compile(n.Expression, sc, aggs), minus = n.Operator.Text === '-';
      return (ctx) => { const v = f(ctx); if (!minus || v === null) return v; return v instanceof Timespan ? new Timespan(-v.ticks) : -v; };
    }
    // A member of a dynamic value: null where the value is no object or has no such member.
    // https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/dynamic
    case 'PathExpression': {
      const f = compile(n.Expression, sc, aggs);
      if (cls(n.Selector) !== 'NameReference') fail(n, sc, 'a path that is not supported');
      const name = n.Selector.SimpleName;
      return (ctx) => { const o = raw(f(ctx)); return o instanceof Map && o.has(name) ? dyn(o.get(name)) : null; };
    }
    case 'ElementExpression': {
      const f = compile(n.Expression, sc, aggs), g = compile(n.Selector.Expression, sc, aggs);
      return (ctx) => {
        const o = raw(f(ctx)), k = raw(g(ctx));
        if (o instanceof Map) return typeof k === 'string' && o.has(k) ? dyn(o.get(k)) : null;
        if (Array.isArray(o) && typeof k === 'bigint') return dyn(o[Number(k < 0n ? BigInt(o.length) + k : k)]);
        return null;
      };
    }
    case 'BinaryExpression': return compileBinary(n, sc, aggs);
    case 'InExpression': case 'HasAnyExpression': case 'HasAllExpression': return compileIn(n, sc, aggs);
    case 'BetweenExpression': {
      const v = compile(n.Left, sc, aggs), a = compile(n.Right.First, sc, aggs), b = compile(n.Right.Second, sc, aggs);
      const not = n.Operator.Text.startsWith('!');
      return (ctx) => {
        const x = v(ctx), lo = a(ctx);
        let hi = b(ctx);
        if (x === null || lo === null || hi === null) return null;
        // between (datetime .. timespan) counts the end from the beginning.
        // https://learn.microsoft.com/en-us/kusto/query/between-operator
        if (lo instanceof DateTime && hi instanceof Timespan) hi = new DateTime(lo.ticks + hi.ticks);
        return (compare(x, lo) >= 0 && compare(x, hi) <= 0) !== not;
      };
    }
    case 'FunctionCallExpression': return compileCall(n, sc, aggs);
    case 'ToScalarExpression': {
      let v;
      return () => {
        if (v === undefined) { const t = evalTable(n.Expression, sc); v = t.rows.length ? t.rows[0][t.cols[0].name] : null; if (t.rows.length > 1) note(n, sc, `toscalar() of ${t.rows.length} rows: the first is taken`); }
        return v;
      };
    }
    default: return fail(n, sc, `${kind} is not supported`);
  }
}

function compileName(n, sc, aggs) {
  const sym = n.ReferencedSymbol, what = sym ? global.Bridge.getTypeName(sym).split('.').pop() : '?', name = n.SimpleName;
  if (what === 'ColumnSymbol') {
    if (aggs) fail(n, sc, 'a column outside an aggregate function in summarize');
    return (ctx) => { const v = ctx.row[name]; if (v === undefined) throw new KqlError(`the row has no column ${name}`); return v; };
  }
  const v = sc.vars.get(name);
  if (v && 'value' in v) return () => v.value;
  return fail(n, sc, `a name that is not supported here (${what})`);
}

function compileBinary(n, sc, aggs) {
  const op = n.Operator.Text.toLowerCase().replace(/\s+/g, ' ');
  const a = compile(n.Left, sc, aggs), b = compile(n.Right, sc, aggs);
  switch (op) {
    // false wins over null in "and", true wins over null in "or"; otherwise null stays null.
    // https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
    case 'and': return (ctx) => { const x = a(ctx); if (x === false) return false; const y = b(ctx); return y === false ? false : x === null || y === null ? null : true; };
    case 'or': return (ctx) => { const x = a(ctx); if (x === true) return true; const y = b(ctx); return y === true ? true : x === null || y === null ? null : false; };
    case '==': return (ctx) => equal(a(ctx), b(ctx));
    case '!=': case '<>': return (ctx) => negate(equal(a(ctx), b(ctx)));
    case '<': case '>': case '<=': case '>=': return (ctx) => {
      const x = a(ctx), y = b(ctx);
      if (x === null || y === null) return null;
      const c = compare(x, y);
      return op === '<' ? c < 0 : op === '>' ? c > 0 : op === '<=' ? c <= 0 : c >= 0;
    };
    case '+': case '-': case '*': case '/': case '%': return (ctx) => {
      const x = a(ctx), y = b(ctx);
      if (x instanceof Dynamic || y instanceof Dynamic) throw new KqlError('arithmetic with a dynamic value (convert it first)');
      return arithmetic(op, x, y);
    };
    default:
  }
  const not = op.startsWith('!'), base = op === '!~' ? '=~' : not ? op.slice(1) : op, f = STRING_OPS[base];
  if (!f) return fail(n, sc, `the operator ${op} is not supported`);
  const say = (what) => note(n, sc, what);
  return (ctx) => {
    const x = a(ctx), y = b(ctx);
    if (x === null || y === null) throw new KqlError(`${op} with a null dynamic value is not documented (use tostring)`);
    return f(toStr(x), toStr(y), say) !== not;
  };
}

// compileIn: in, in~, has_any and has_all with their negations. The right side is a list of
// values, a dynamic array, or a tabular expression, whose first column is taken. "in" is a chain
// of "==" joined by "or", so a null on the left is in no list.
// https://learn.microsoft.com/en-us/kusto/query/in-cs-operator
function compileIn(n, sc, aggs) {
  const op = n.Operator.Text.toLowerCase(), not = op.startsWith('!'), base = not ? op.slice(1) : op;
  const left = compile(n.Left, sc, aggs), items = list(n.Right.Expressions);
  const parts = items.map((e) => (isTable(e) ? { table: e } : { f: compile(e, sc, aggs) }));
  const column = (e) => { const t = evalTable(e, sc); return t.rows.map((r) => r[t.cols[0].name]); };
  const values = (ctx) => parts.flatMap((p) => {
    if (p.table) return p.values || (p.values = column(p.table));
    const v = p.f(ctx);
    return v instanceof Dynamic && Array.isArray(v.value) ? v.value.map(dyn) : [v];
  });
  // Lists that do not depend on the row are the rule. They are made once.
  const fixed = items.every((e) => isTable(e) || cls(e) === 'LiteralExpression' || cls(e) === 'DynamicExpression' || (cls(e) === 'NameReference' && sc.vars.has(e.SimpleName)));
  let cached;
  const get = (ctx) => (fixed ? cached || (cached = values(ctx)) : values(ctx));
  const say = (what) => note(n, sc, what);
  if (base === 'in' || base === 'in~') {
    const fold = (v) => (base === 'in~' && typeof raw(v) === 'string' ? raw(v).toLowerCase() : v);
    let set;
    return (ctx) => {
      const x = left(ctx);
      const keys = fixed && set ? set : new Set(get(ctx).filter((v) => v !== null).map((v) => keyOf(fold(v))));
      if (fixed) set = keys;
      return (x !== null && keys.has(keyOf(fold(x)))) !== not;
    };
  }
  if (base !== 'has_any' && base !== 'has_all') fail(n, sc, `the operator ${op} is not supported`);
  return (ctx) => {
    const x = left(ctx);
    if (x === null) throw new KqlError(`${op} with a null dynamic value is not documented (use tostring)`);
    const test = (v) => hasTerm(toStr(x), toStr(v), say);
    return (base === 'has_any' ? get(ctx).some(test) : get(ctx).every(test)) !== not;
  };
}

// compileCall: a function of the query, an aggregate, one of the functions that need more than the
// values of their arguments, or one of SCALAR.
const IN_COMPILE = new Set(['now', 'ago', 'iff', 'iif', 'case', 'coalesce', 'prev', 'next', 'row_number', 'ingestion_time', 'round']);
function compileCall(n, sc, aggs) {
  const name = n.Name.SimpleName, args = list(n.ArgumentList.Expressions);
  const known = sc.vars.get(name);
  if (known && known.lambda) return () => callLambda(n, known.lambda, args, sc);
  if (AGGREGATES[name]) {
    if (!aggs) fail(n, sc, 'an aggregate function outside summarize');
    const at = aggs.push(AGGREGATES[name](n, args, sc)) - 1;
    return (ctx) => ctx.groups[at];
  }
  if (!SCALAR[name] && !IN_COMPILE.has(name)) fail(n, sc, `the function ${name}() is not supported`);
  const f = args.map((a) => compile(a, sc, aggs));
  const windowed = (step) => {
    const offset = f[1] ? f[1]({}) : 1n, other = f[2];
    return (ctx) => {
      if (!ctx.table.serialized) throw new KqlError(`${name}() needs a serialized row set (order by or serialize in front of it)`);
      if (ctx.table.tied) note(n, sc, `${name}() after a sort in which some rows had equal keys: which of them comes first is not defined`);
      const at = ctx.index + step * Number(offset), row = ctx.table.rows[at];
      return row ? f[0]({ ...ctx, row, index: at }) : other ? other(ctx) : null;
    };
  };
  switch (name) {
    // The one now() of a query: every call returns the same moment.
    // https://learn.microsoft.com/en-us/kusto/query/now-function
    case 'now': return () => (f[0] ? arithmetic('+', sc.run.now, f[0]({})) : sc.run.now);
    case 'ago': return (ctx) => arithmetic('-', sc.run.now, f[0](ctx));
    // A null predicate is not true, so the else branch is taken.
    // https://learn.microsoft.com/en-us/kusto/query/scalar-data-types/null-values
    case 'iff': case 'iif': return (ctx) => (f[0](ctx) === true ? f[1](ctx) : f[2](ctx));
    case 'case': return (ctx) => {
      for (let i = 0; i + 1 < f.length; i += 2) if (f[i](ctx) === true) return f[i + 1](ctx);
      return f[f.length - 1](ctx);
    };
    case 'coalesce': return (ctx) => { let v = null; for (const g of f) { v = g(ctx); if (v !== null && v !== '') return v; } return v; };
    // Before the first row prev() is null, or the third argument.
    // https://learn.microsoft.com/en-us/kusto/query/prev-function
    case 'prev': return windowed(-1);
    case 'next': return windowed(1);
    case 'row_number': return (ctx) => {
      if (args.length) throw new KqlError('row_number() with arguments');
      if (!ctx.table.serialized) throw new KqlError('row_number() needs a serialized row set (order by or serialize in front of it)');
      return BigInt(ctx.index + 1);
    };
    // Only on the rows of a table as they were read. https://learn.microsoft.com/en-us/kusto/query/ingestion-time-function
    case 'ingestion_time': return (ctx) => {
      const t = ctx.row[ARRIVED];
      if (t === undefined) throw new KqlError('ingestion_time() on rows that no longer come straight from a table');
      return t;
    };
    case 'round': return (ctx) => roundTo(f[0](ctx), f[1] ? f[1](ctx) : 0n, (what) => note(n, sc, what));
    default:
  }
  const s = SCALAR[name];
  if (args.length < s[0] || args.length > s[1]) fail(n, sc, `${name}() with ${args.length} argument(s)`);
  return (ctx) => s[2](...f.map((g) => g(ctx)));
}

// ---- aggregates ------------------------------------------------------------------------------------

// AGGREGATES: name to a function of the call that returns { start, add, end }: the state of a new
// group, one row added to it, and its result (for arg_max and take_any(*) an array, one value per
// column). Nulls are left out by all of them but count().
// https://learn.microsoft.com/en-us/kusto/query/summarize-operator
// dcount() is an estimate in Kusto and exact here: the two agree on small numbers only.
const reduce = (start, add, end = (s) => s) => ({ start, add, end });
const arg = (args, i, sc) => compile(args[i], sc);
// The smallest or the largest value. better is the sign of compare() that replaces the one held.
const extreme = (better) => (n, args, sc) => {
  const f = arg(args, 0, sc);
  return reduce(() => ({ v: null }), (s, ctx) => { const v = f(ctx); if (v !== null && (s.v === null || compare(v, s.v) === better)) s.v = v; }, (s) => s.v);
};
// The value of a row where a condition holds, for the ...if forms. The condition is the second
// argument: make_set_if(value, condition, limit).
const when = (make) => (n, args, sc) => {
  const f = arg(args, 1, sc), inner = make(n, args.filter((_, i) => i !== 1), sc);
  return reduce(inner.start, (s, ctx) => { if (f(ctx) === true) inner.add(s, ctx); }, inner.end);
};
const total = (n, args, sc) => {
  const f = arg(args, 0, sc);
  return reduce(() => ({ v: null }), (s, ctx) => { const v = f(ctx); if (v !== null) s.v = s.v === null ? v : arithmetic('+', s.v, v); },
    (s) => (s.v !== null ? s.v : typeName(n) === 'long' || typeName(n) === 'int' ? 0n : typeName(n) === 'timespan' ? new Timespan(0n) : 0));
};
// make_set and make_list. The order in a set is not defined, and neither is which values are kept
// when there are more than the limit. "" is a value like any other: only nulls are left out.
// https://learn.microsoft.com/en-us/kusto/query/make-set-aggregation-function
const collect = (unique) => (n, args, sc) => {
  const f = arg(args, 0, sc), max = args[1] ? Number(compile(args[1], sc)({})) : 1048576;
  return reduce(() => new Map(), (s, ctx) => { const v = f(ctx); if (v !== null) { const k = unique ? keyOf(v) : s.size; if (!s.has(k)) s.set(k, raw(v)); } }, (s) => {
    if (s.size > max) note(n, sc, `more than ${max} values: which of them are kept is not defined`);
    return new Dynamic([...s.values()].slice(0, max));
  });
};
const distinct = (n, args, sc) => {
  if (args.length > 1) fail(n, sc, 'an accuracy is not supported');
  const f = arg(args, 0, sc);
  return reduce(() => new Set(), (s, ctx) => { const v = f(ctx); if (v !== null) s.add(keyOf(v)); }, (s) => BigInt(s.size));
};
// columnsOf lists what arg_max(x, a, b, *) or take_any(*) returns of a row: a function per value.
// "*" stands for the columns the library lists for the call beyond the ones named before it.
const columnsOf = (n, args, sc, names) => {
  const out = [];
  for (const a of args) {
    if (cls(a) !== 'StarExpression') { out.push(compile(a, sc)); continue; }
    for (const c of names.slice(out.length + (names.length > 0 && n.Name.SimpleName.startsWith('arg_') ? 1 : 0))) out.push((ctx) => ctx.row[c.name]);
  }
  return out;
};
// arg_max and arg_min: the row with the largest (smallest) value. A row where it is null counts
// only if the group has no other. https://learn.microsoft.com/en-us/kusto/query/arg-max-aggregation-function
const argExtreme = (better) => (n, args, sc) => {
  const f = arg(args, 0, sc), rest = columnsOf(n, args.slice(1), sc, colsOf(n) || []);
  const values = (ctx) => rest.map((g) => g(ctx));
  return reduce(() => ({ v: null, ctx: null }), (s, ctx) => {
    const v = f(ctx);
    const c = s.ctx === null ? better : v === null ? (s.v === null ? 0 : -better) : s.v === null ? better : compare(v, s.v);
    if (c === better) { s.v = v; s.ctx = ctx; } else if (c === 0 && values(ctx).some((x, i) => keyOf(x) !== keyOf(rest[i](s.ctx)))) note(n, sc, 'rows with the same value and other columns that differ: which of them is returned is not defined');
  }, (s) => [s.v, ...(s.ctx ? values(s.ctx) : rest.map(() => null))]);
};
const AGGREGATES = {
  count: () => reduce(() => ({ n: 0n }), (s) => { s.n++; }, (s) => s.n),
  countif: (n, args, sc) => { const f = arg(args, 0, sc); return reduce(() => ({ n: 0n }), (s, ctx) => { if (f(ctx) === true) s.n++; }, (s) => s.n); },
  sum: total, sumif: when(total), min: extreme(-1), max: extreme(1), minif: when(extreme(-1)), maxif: when(extreme(1)),
  dcount: distinct, dcountif: when(distinct), make_set: collect(true), make_set_if: when(collect(true)), make_list: collect(false), make_list_if: when(collect(false)),
  arg_max: argExtreme(1), arg_min: argExtreme(-1),
  // take_any(x) returns a value that is not empty if there is one; with several columns or "*",
  // one row. https://learn.microsoft.com/en-us/kusto/query/take-any-aggregation-function
  take_any: (n, args, sc) => {
    const single = args.length === 1 && cls(args[0]) !== 'StarExpression';
    const rest = columnsOf(n, args, sc, colsOf(n) || []);
    const several = () => note(n, sc, 'different values in a group: which of them is returned is not defined');
    if (single) return reduce(() => ({ v: null }), (s, ctx) => { const v = rest[0](ctx); if (v === null || v === '') return; if (s.v === null) s.v = v; else if (keyOf(v) !== keyOf(s.v)) several(); }, (s) => s.v);
    return reduce(() => ({ v: null }), (s, ctx) => { const v = rest.map((g) => g(ctx)); if (s.v === null) s.v = v; else if (v.some((x, i) => keyOf(x) !== keyOf(s.v[i]))) several(); }, (s) => s.v || rest.map(() => null));
  },
};

// ---- tabular operators -------------------------------------------------------------------------------

const contexts = (t) => t.rows.map((row, index) => ({ row, index, table: t }));
// parameters checks the "name = value" settings of an operator: hints are for the engine's speed
// and mean nothing here, the names in allowed are returned, the rest is an error.
function parameters(op, sc, allowed) {
  const out = {};
  for (const p of list(op.Parameters)) {
    const name = p.Name.SimpleName;
    if (name.startsWith('hint.')) continue;
    if (!allowed.includes(name)) fail(p, sc, 'a parameter that is not supported');
    out[name] = textOf(p.Expression, sc).toLowerCase();
  }
  return out;
}
// unwrap separates "Name = expression" into its two parts. name is null for an expression alone.
function unwrap(e, sc) {
  if (cls(e) === 'SimpleNamedExpression') return { name: e.Name.SimpleName, expr: e.Expression };
  if (cls(e) === 'CompoundNamedExpression') fail(e, sc, 'a list of names is not supported');
  return { name: cls(e) === 'NameReference' ? e.SimpleName : null, expr: e };
}

function extend(t, op, sc) {
  const parts = list(op.Expressions).map((e) => unwrap(e, sc));
  parts.forEach((p) => { if (!p.name) fail(p.expr, sc, 'an expression without a name in extend'); });
  const cols = colsOf(op), fs_ = parts.map((p) => compile(p.expr, sc));
  const rows = contexts(t).map((ctx) => {
    const values = fs_.map((f) => f(ctx)), row = Object.create(ctx.row);
    parts.forEach((p, i) => { row[p.name] = values[i]; });
    return row;
  });
  return new Table(cols, rows, t.serialized, t.tied);
}

// order returns a sorted copy of the rows and whether any two had equal keys. "desc" is the
// default; nulls come first in ascending and last in descending order.
// https://learn.microsoft.com/en-us/kusto/query/sort-operator
function order(t, exprs, sc) {
  const keys = exprs.map((e) => {
    if (cls(e) !== 'OrderedExpression') return { f: compile(e, sc), desc: true, first: false };
    const o = e.Ordering, desc = !(o && o.AscOrDescKeyword && /^(asc|granny-asc)$/i.test(o.AscOrDescKeyword.Text));
    const nulls = o && o.NullsClause ? /first/i.test(o.NullsClause.FirstOrLastKeyword.Text) : !desc;
    return { f: compile(e.Expression, sc), desc, first: nulls };
  });
  let tied = false;
  const items = contexts(t).map((ctx) => ({ row: ctx.row, index: ctx.index, k: keys.map((x) => x.f(ctx)) }));
  items.sort((a, b) => {
    for (let i = 0; i < keys.length; i++) {
      const x = a.k[i], y = b.k[i];
      if (x === null && y === null) continue;
      if (x === null || y === null) return (x === null) === keys[i].first ? -1 : 1;
      const c = compare(x, y);
      if (c) return keys[i].desc ? -c : c;
    }
    tied = true;
    return a.index - b.index;
  });
  return { rows: items.map((x) => x.row), tied, same: (i, j) => keys.every((_, k) => keyOf(items[i].k[k]) === keyOf(items[j].k[k])) };
}

function summarize(t, op, sc) {
  if (list(op.Parameters).some((p) => !p.Name.SimpleName.startsWith('hint.'))) fail(op, sc, 'a parameter of summarize that is not supported');
  if (op.ByClause && op.ByClause.BinClause) fail(op, sc, 'bin= is not supported');
  const cols = colsOf(op), by = op.ByClause ? list(op.ByClause.Expressions).map((e) => compile(unwrap(e, sc).expr, sc)) : [];
  const aggs = [], outs = list(op.Aggregates).map((e) => compile(unwrap(e, sc).expr, sc, aggs));
  const groups = new Map();
  const begin = (key, values) => { const g = { values, state: aggs.map((a) => a.start()) }; groups.set(key, g); return g; };
  if (!by.length) begin('', []);                                 // without "by" there is one row, also for no input
  for (const ctx of contexts(t)) {
    const values = by.map((f) => f(ctx)), key = values.map(keyOf).join('\0');
    const g = groups.get(key) || begin(key, values);
    aggs.forEach((a, i) => a.add(g.state[i], ctx));
  }
  const rows = [...groups.values()].map((g) => {
    const done = { groups: aggs.map((a, i) => a.end(g.state[i])) };
    const values = [...g.values, ...outs.flatMap((f) => f(done))];
    if (values.length !== cols.length) fail(op, sc, `${values.length} values for ${cols.length} columns`);
    return newRow(cols, values);
  });
  return new Table(cols, rows);
}

// join pairs rows with equal keys. The default kind is innerunique: of the left rows with the
// same key only one takes part. Microsoft does not say that null keys match or do not, so one is
// an error; an empty string is a value like any other.
// https://learn.microsoft.com/en-us/kusto/query/join-operator and .../lookup-operator
function join(t, op, sc) {
  const isLookup = cls(op) === 'LookupOperator', p = parameters(op, sc, ['kind']);
  const flavor = p.kind || (isLookup ? 'leftouter' : 'innerunique');
  if (!(isLookup ? ['leftouter', 'inner'] : ['innerunique', 'inner', 'leftouter', 'leftanti', 'anti', 'leftantisemi', 'leftsemi']).includes(flavor)) fail(op, sc, `kind=${flavor} is not supported`);
  const right = evalTable(op.Expression, sc), clause = op.ConditionClause || op.LookupClause;
  if (!clause || cls(clause) !== 'JoinOnClause') fail(op, sc, 'a join without "on"');
  const pairs = list(clause.Expressions).map((e) => {
    if (cls(e) === 'NameReference') return [e.SimpleName, e.SimpleName];
    const side = (x, s) => (cls(x) === 'PathExpression' && cls(x.Expression) === 'NameReference' && x.Expression.SimpleName === s ? x.Selector.SimpleName : null);
    if (cls(e) === 'BinaryExpression' && e.Operator.Text === '==') {
      for (const [a, b] of [[e.Left, e.Right], [e.Right, e.Left]]) if (side(a, '$left') && side(b, '$right')) return [side(a, '$left'), side(b, '$right')];
    }
    return fail(e, sc, 'a join condition that is not supported');
  });
  const keyFor = (row, i) => pairs.map((q) => { if (row[q[i]] === null) fail(clause, sc, `a null key (${q[i]}): Microsoft does not document whether nulls match`); return keyOf(row[q[i]]); }).join('\0');
  const partners = new Map();
  for (const r of right.rows) { const k = keyFor(r, 1); if (partners.has(k)) partners.get(k).push(r); else partners.set(k, [r]); }
  if (/anti/.test(flavor)) return new Table(colsOf(op), t.rows.filter((l) => !partners.has(keyFor(l, 0))));
  if (flavor === 'leftsemi') return new Table(colsOf(op), t.rows.filter((l) => partners.has(keyFor(l, 0))));
  let left = t.rows;
  if (flavor === 'innerunique') {
    const seen = new Set();
    left = left.filter((l) => { const k = keyFor(l, 0); return !seen.has(k) && seen.add(k); });
    if (left.length < t.rows.length) note(op, sc, 'join without a kind (innerunique): several left rows have the same key, and which of them is kept is not defined');
  }
  const cols = colsOf(op), keys = new Set(pairs.map((q) => q[1])), other = isLookup ? right.cols.filter((c) => !keys.has(c.name)) : right.cols;
  if (cols.length !== t.cols.length + other.length) fail(op, sc, `the join has ${cols.length} columns, not ${t.cols.length} and ${other.length}`);
  const pair = (l, r) => newRow(cols, [...t.cols.map((c) => l[c.name]), ...other.map((c) => (r ? r[c.name] : missing(c.type)))]);
  return new Table(cols, left.flatMap((l) => {
    const found = partners.get(keyFor(l, 0));
    return found ? found.map((r) => pair(l, r)) : flavor === 'leftouter' ? [pair(l, null)] : [];
  }));
}

// union puts the rows of all its legs together. A column that a leg does not have is null there; one
// that has different types in two legs becomes two columns, with the type behind the name.
// https://learn.microsoft.com/en-us/kusto/query/union-operator
function union(op, sc, first) {
  const p = parameters(op, sc, ['kind', 'isfuzzy']), cols = colsOf(op);
  const legs = [...(first ? [first] : []), ...list(op.Expressions).map((e) => evalTable(e, sc))];
  const rows = legs.flatMap((t) => {
    const from = cols.map((c) => t.cols.find((x) => x.type === c.type && (x.name === c.name || `${x.name}_${x.type}` === c.name)));
    if (p.kind !== 'inner' && from.filter(Boolean).length !== t.cols.length) fail(op, sc, 'columns that cannot be told apart');
    return t.rows.map((r) => newRow(cols, from.map((c, i) => (c ? r[c.name] : missing(cols[i].type)))));
  });
  return new Table(cols, rows);
}

const DOTNET = { string: 'System.String', long: 'System.Int64', int: 'System.Int32', real: 'System.Double', bool: 'System.SByte', datetime: 'System.DateTime', timespan: 'System.TimeSpan', dynamic: 'System.Object' };

// applyOperator carries out one operator behind a pipe. Which of them keep the order of the rows:
// https://learn.microsoft.com/en-us/kusto/query/window-functions and .../serialize-operator
function applyOperator(op, t, sc) {
  const same = (cols, rows) => new Table(cols, rows, t.serialized, t.tied);
  const count = (e) => { const v = compile(e, sc)({}); if (typeof v !== 'bigint') fail(e, sc, 'a number of rows is expected'); return Number(v); };
  switch (cls(op)) {
    case 'FilterOperator': { parameters(op, sc, []); const f = compile(op.Condition, sc); return same(t.cols, contexts(t).filter((ctx) => f(ctx) === true).map((ctx) => ctx.row)); }
    case 'ExtendOperator': return extend(t, op, sc);
    case 'SerializeOperator': { const r = list(op.Expressions).length ? extend(new Table(t.cols, t.rows, true, t.tied), op, sc) : t; return new Table(r.cols, r.rows, true, t.tied); }
    case 'ProjectOperator': {
      const cols = colsOf(op), f = list(op.Expressions).map((e) => compile(unwrap(e, sc).expr, sc));
      if (f.length !== cols.length) fail(op, sc, 'an expression that gives several columns');
      return same(cols, contexts(t).map((ctx) => newRow(cols, f.map((g) => g(ctx)))));
    }
    case 'ProjectAwayOperator': case 'ProjectKeepOperator': case 'ProjectReorderOperator': { const cols = colsOf(op); return same(cols, t.rows.map((r) => newRow(cols, cols.map((c) => r[c.name])))); }
    case 'ProjectRenameOperator': {
      const cols = colsOf(op), names = new Map(list(op.Expressions).map((e) => { const u = unwrap(e, sc); return [u.name, u.expr.SimpleName]; }));
      return same(cols, t.rows.map((r) => newRow(cols, cols.map((c) => r[names.get(c.name) || c.name]))));
    }
    case 'SummarizeOperator': return summarize(t, op, sc);
    case 'SortOperator': { const o = order(t, list(op.Expressions), sc); return new Table(t.cols, o.rows, true, o.tied); }
    case 'TopOperator': {
      const o = order(t, [op.ByExpression], sc), n = count(op.Expression);
      if (n > 0 && n < o.rows.length && o.same(n - 1, n)) note(op, sc, 'rows with equal keys at the cut: which of them are kept is not defined');
      return new Table(t.cols, o.rows.slice(0, n), true, o.tied);
    }
    case 'TakeOperator': {
      const n = count(op.Expression);
      if (n < t.rows.length && !t.serialized) note(op, sc, 'take without an order: which rows are returned is not defined');
      return same(t.cols, t.rows.slice(0, n));
    }
    case 'DistinctOperator': {
      const cols = colsOf(op), e = list(op.Expressions), seen = new Set();
      const f = e.length === 1 && cls(e[0]) === 'StarExpression' ? cols.map((c) => (ctx) => ctx.row[c.name]) : e.map((x) => compile(unwrap(x, sc).expr, sc));
      return new Table(cols, contexts(t).map((ctx) => f.map((g) => g(ctx))).filter((v) => { const k = v.map(keyOf).join('\0'); return !seen.has(k) && seen.add(k); }).map((v) => newRow(cols, v)));
    }
    case 'CountOperator': return new Table(colsOf(op), [newRow(colsOf(op), [BigInt(t.rows.length)])]);
    case 'JoinOperator': case 'LookupOperator': return join(t, op, sc);
    case 'UnionOperator': return union(op, sc, t);
    case 'GetSchemaOperator': return new Table(colsOf(op), t.cols.map((c, i) => newRow(colsOf(op), [c.name, BigInt(i), DOTNET[c.type], c.type])), true);
    default: return fail(op, sc, `the operator ${cls(op)} is not supported`);
  }
}

// evalTable computes a tabular expression.
function evalTable(n, sc) {
  switch (cls(n)) {
    case 'PipeExpression': return applyOperator(n.Operator, evalTable(n.Expression, sc), sc);
    case 'ParenthesizedExpression': case 'MaterializeExpression': return evalTable(n.Expression, sc);
    case 'NameReference': {
      const v = sc.vars.get(n.SimpleName);
      if (v && v.get) return v.get();
      if (v && v.lambda) return callLambda(n, v.lambda, [], sc);
      return named(n, n.SimpleName, [], sc);
    }
    case 'FunctionCallExpression': {
      const name = n.Name.SimpleName, args = list(n.ArgumentList.Expressions), v = sc.vars.get(name);
      return v && v.lambda ? callLambda(n, v.lambda, args, sc) : named(n, name, args, sc);
    }
    case 'UnionOperator': return union(n, sc, null);
    case 'PrintOperator': {
      const cols = colsOf(n);
      return new Table(cols, [newRow(cols, list(n.Expressions).map((e) => compile(unwrap(e, sc).expr, sc)({ row: {}, index: 0, table: new Table([], []) })))]);
    }
    case 'RangeOperator': {
      const [a, b, s] = [n.From, n.To, n.Step].map((e) => compile(e, sc)({})), cols = colsOf(n), rows = [];
      if (compare(arithmetic('+', a, s), a) <= 0) fail(n, sc, 'a range that does not go up');
      for (let v = a; compare(v, b) <= 0; v = arithmetic('+', v, s)) rows.push(newRow(cols, [v]));
      return new Table(cols, rows, true);
    }
    case 'DataTableExpression': {
      const cols = colsOf(n), v = list(n.Values).map((e) => compile(e, sc)({})), rows = [];
      for (let i = 0; i < v.length; i += cols.length) rows.push(newRow(cols, cols.map((c, j) => (c.type === 'real' && typeof v[i + j] === 'bigint' ? Number(v[i + j]) : v[i + j]))));
      return new Table(cols, rows);
    }
    default: return fail(n, sc, `${cls(n)} is not supported`);
  }
}

// ---- names, functions and statements -----------------------------------------------------------------

// named finds a table of the workspace or calls one of its functions.
function named(n, name, args, sc) {
  const f = W.functions.find((x) => x.name === name);
  if (f) {
    const params = W.paramList(f.params), given = new Map();
    args.forEach((a, i) => {
      const u = cls(a) === 'SimpleNamedExpression' ? { name: a.Name.SimpleName, expr: a.Expression } : { name: (params[i] || {}).name, expr: a };
      given.set(u.name, { value: compile(u.expr, sc)({}) });
    });
    for (const p of params) if (p.value === null && !given.has(p.name)) fail(n, sc, `the parameter ${p.name} has no value`);
    const lets = W.paramLets(f.params);
    return evalBody(analyze(lets + f.body, `functions/${f.name}.kql`, params.length), sc.run, given);
  }
  if (args.length) fail(n, sc, 'a function that is not known here');
  const t = sc.run.tables.get(name);
  return t || fail(n, sc, `no rows were given for the table ${name}`);
}

// callLambda calls a function that a let statement of the query defines.
function callLambda(n, lambda, args, sc) {
  const params = list(lambda.node.Parameters.Parameters), vars = new Map(lambda.sc.vars), inner = { ...lambda.sc, vars };
  params.forEach((p, i) => {
    const name = p.NameAndType.Name.SimpleName, a = args[i];
    if (a ? isTable(a) || cls(a) === 'SimpleNamedExpression' : !p.DefaultValue) fail(a || n, sc, `the parameter ${name}: only values in their order are supported`);
    vars.set(name, { value: a ? compile(a, sc)({}) : compile(p.DefaultValue.GetChild(1), lambda.sc)({}) });
  });
  const body = lambda.node.Body;
  for (const s of list(body.Statements)) statement(s, inner);
  return isTable(body.Expression) ? evalTable(body.Expression, inner) : compile(body.Expression, inner)({});
}

// statement takes in one let. A tabular one is computed when it is first used, and then kept.
function statement(s, sc, given) {
  if (cls(s) !== 'LetStatement') fail(s, sc, `${cls(s)} is not supported`);
  const name = s.Name.SimpleName, e = s.Expression, here = { ...sc, vars: new Map(sc.vars) };
  if (given && given.has(name)) sc.vars.set(name, given.get(name));
  else if (cls(e) === 'FunctionDeclaration') sc.vars.set(name, { lambda: { node: e, sc: here } });
  else if (isTable(e)) { let t; sc.vars.set(name, { get: () => t || (t = evalTable(e, here)) }); }
  else sc.vars.set(name, { value: compile(e, here)({}) });
}

// evalBody runs the statements of a text. given has the values of parameters. They replace the let
// statements that paramLets put in front of the text, one a line, and no others.
function evalBody(src, run, given) {
  const sc = { src, run, vars: new Map() };
  const all = list(src.syntax.Statements), last = all.pop();
  all.forEach((s, i) => statement(s, sc, i < src.shift ? given : null));
  if (!last || cls(last) !== 'ExpressionStatement') throw new KqlError(`${src.label}: the text does not end with a query`);
  if (!isTable(last.Expression)) fail(last, sc, 'a query that does not return a table');
  return evalTable(last.Expression, sc);
}

// withLets replaces the values of let statements in the text of a query.
function withLets(text, label, lets) {
  let out = text;
  for (const [name, value] of Object.entries(lets || {})) {
    const src = analyze(out, label), s = list(src.syntax.Statements).find((x) => cls(x) === 'LetStatement' && x.Name.SimpleName === name);
    if (!s) throw new KqlError(`${label}: there is no "let ${name}" at the top of the query`);
    const type = typeName(s.Expression);
    let v = String(value).trim();
    if (type === 'datetime' && V.parseTimespan(v)) v = `ago(${v})`;
    else if (type === 'datetime' && /^\d{4}-/.test(v)) v = `datetime(${v})`;
    else if (type === 'string' && !/^[@hH]?["']/.test(v)) v = JSON.stringify(v);
    out = out.slice(0, s.Expression.TextStart) + v + out.slice(s.Expression.End);
    const after = list(analyze(out, label).syntax.Statements).find((x) => cls(x) === 'LetStatement' && x.Name.SimpleName === name);
    if (type !== typeName(after.Expression)) throw new KqlError(`${label}: "let ${name}" is a ${type}, ${v} is a ${typeName(after.Expression)}`);
  }
  return out;
}

// run is the interface for other programs.
//   run(text, { events, tables, now, lets, label })
//     events   the rows of LinuxSensorEvents_CL: objects, or a Table from readRows
//     tables   the same for other tables, by name
//     now      ISO text, a Date, or nothing for the clock
//     lets     { name: value } as for --let
// It returns { columns: [{ name, type }], rows: [ordinary objects], notes: [text] }: times and
// timespans as text, long numbers as numbers where they are exact and as bigint otherwise.
// Everything that stops a query is a KqlError.
function run(text, opt = {}) {
  const label = opt.label || 'query', tables = new Map();
  for (const [name, rows] of Object.entries({ ...(opt.events ? { [W.SENSOR_TABLE]: opt.events } : {}), ...(opt.tables || {}) })) tables.set(name, rows instanceof Table ? rows : tableOf(name, rows));
  const now = opt.now ? V.parseDateTime(opt.now instanceof Date ? opt.now.toISOString() : opt.now) : V.parseDateTime(new Date().toISOString());
  if (!now) throw new KqlError(`not a time: ${opt.now}`);
  const state = { now, tables, notes: new Set() };
  // A saved function run as a query: its parameters become let statements.
  const params = /^\/\/ params:(.*)$/m.exec(text.split('\n')[0]), lets = params ? W.paramLets(params[1].trim()) : '';
  const t = evalBody(analyze(withLets(lets + text, label, opt.lets), label, lets.split('\n').length - 1), state);
  return { columns: t.cols, rows: t.rows.map((r) => Object.fromEntries(t.cols.map((c) => [c.name, V.toPlain(r[c.name])]))), notes: [...state.notes] };
}

// ---- command line --------------------------------------------------------------------------------------

// glob finds the files of a pattern with * and ? in any part of the path.
function glob(pattern) {
  if (!/[*?]/.test(pattern)) return [pattern];
  let found = [path.isAbsolute(pattern) ? '/' : '.'];
  for (const part of pattern.split('/').filter(Boolean)) {
    const re = new RegExp('^' + part.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
    found = found.flatMap((d) => {
      if (!/[*?]/.test(part)) return fs.existsSync(path.join(d, part)) ? [path.join(d, part)] : [];
      return fs.statSync(d).isDirectory() ? fs.readdirSync(d).filter((f) => re.test(f) && !f.startsWith('.')).sort().map((f) => path.join(d, f)) : [];
    });
  }
  return found;
}

// main reads the options. A batch is a file (or "-", standard input) with one JSON object a line:
//   { "id": 1, "query": "path" or "text": "KQL", "events": ["file", ...], "tables": { "Heartbeat": ["file"] },
//     "now": "ISO", "lets": { "start": "1h" } }
// and gives one a line: { "id": 1, "rows": [...], "notes": [...] } or { "id": 1, "error": "..." }.
// Files named by several jobs are read once.
function main(argv) {
  const opt = { events: [], tables: {}, lets: {} };
  let text = null, label = 'query';
  const usage = (m) => { console.error(`kqlrun: ${m}\nusage: node kqlrun.js --events PATTERN [--table NAME=FILE] [--now TIME] [--let NAME=VALUE] QUERY.kql | -q TEXT | --batch FILE`); return 2; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], value = () => { if (i + 1 >= argv.length) throw new KqlError(`${a} needs a value`); return argv[++i]; };
    const pair = () => { const v = value(), at = v.indexOf('='); if (at < 1) throw new KqlError(`${a} needs NAME=VALUE`); return [v.slice(0, at), v.slice(at + 1)]; };
    if (a === '--events') opt.events.push(...glob(value()));
    else if (a === '--table') { const [k, v] = pair(); opt.tables[k] = v ? glob(v) : []; }
    else if (a === '--let') { const [k, v] = pair(); opt.lets[k] = v; }
    else if (a === '--now') opt.now = value();
    else if (a === '-q') text = value();
    else if (a === '--batch') return batch(value());
    else if (a === '--help' || a === '-h') { usage('run a query over events'); return 0; }
    else if (a.startsWith('-')) return usage(`unknown option ${a}`);
    else if (text !== null) return usage('one query at a time');
    else { text = fs.readFileSync(a, 'utf8'); label = path.basename(a); }
  }
  if (text === null) return usage('no query');
  if (!opt.events.length) console.error('kqlrun: no events (--events); the table is empty');
  const tables = Object.fromEntries(Object.entries(opt.tables).map(([k, files]) => [k, readRows(k, files)]));
  const r = run(text, { events: readRows(W.SENSOR_TABLE, opt.events), tables, now: opt.now, lets: opt.lets, label });
  for (const row of r.rows) console.log(V.jsonText(row));
  for (const n of r.notes) console.error('note: ' + n);
  return 0;
}

function batch(file) {
  const loaded = new Map();
  const load = (name, files) => { const key = name + '\0' + files.join('\0'); if (!loaded.has(key)) loaded.set(key, readRows(name, files)); return loaded.get(key); };
  for (const line of fs.readFileSync(file === '-' ? 0 : file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const j = JSON.parse(line);
    let out;
    try {
      const tables = Object.fromEntries(Object.entries(j.tables || {}).map(([k, f]) => [k, load(k, f)]));
      const r = run(j.text !== undefined ? j.text : fs.readFileSync(j.query, 'utf8'), { label: j.query ? path.basename(j.query) : 'query', events: load(W.SENSOR_TABLE, j.events || []), tables, now: j.now, lets: j.lets });
      out = { id: j.id, rows: r.rows, notes: r.notes };
    } catch (e) {
      if (!(e instanceof KqlError)) throw e;
      out = { id: j.id, error: e.message };
    }
    process.stdout.write(V.jsonText(out) + '\n');
  }
  return 0;
}

module.exports = { run, readRows, KqlError };
if (require.main === module) {
  try { process.exitCode = main(process.argv.slice(2)); } catch (e) {
    if (!(e instanceof KqlError) && e.code !== 'ENOENT') throw e;
    console.error('kqlrun: ' + e.message);
    process.exitCode = 1;
  }
}
