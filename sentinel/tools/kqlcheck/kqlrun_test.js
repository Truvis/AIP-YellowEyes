#!/usr/bin/env node
// kqlrun_test.js: is the interpreter right? kqlrun.js judges the kit's queries, so it needs a
// judge of its own.
//
//   node kqlrun_test.js
//
// 1. Examples whose result stands on a page of Microsoft's documentation (the page is named), and
//    rules those pages state in words.
// 2. What must be refused: constructs that are not supported, and those whose result is not
//    documented. A runner that returned something for them would be wrong without saying so.
// 3. Notes: queries with several correct results have to say so, others must not.
// 4. Events, tables, --now, --let, the parameters of functions, the command line and batches.
'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { run, KqlError } = require('./kqlrun.js');

let passed = 0, failed = 0;
function check(label, f) {
  try { f(); passed++; console.log(`ok   ${label}`); } catch (e) { failed++; console.log(`FAIL ${label}\n       ${e.message.split('\n').slice(0, 12).join('\n       ')}`); }
}
const NOW = '2026-01-02T03:04:05.1234567Z';
// value runs "print <expression>" and returns the value.
const value = (expr) => run(`print x = ${expr}`, { now: NOW }).rows[0].x;
const rows = (text) => run(text, { now: NOW }).rows;
const refuses = (label, text, want, opt) => check(`refused: ${label}`, () => {
  assert.throws(() => run(text, { now: NOW, events: [], ...opt }), (e) => e instanceof KqlError && (want.test(e.message) || assert.fail(`refused for another reason: ${e.message}`)));
});

// ---- 1. what the documentation says ------------------------------------------------------------

// page, expression, value. The pages are below https://learn.microsoft.com/en-us/kusto/query/
const DOCUMENTED = [
  ['round-function', 'round(2.98765, 3)', 2.988], ['round-function', 'round(2.15, 1)', 2.2], ['round-function', 'round(2.15)', 2],
  ['round-function', 'round(-50.55, -2)', -100], ['round-function', 'round(21.5, -1)', 20],
  ['bin-function', 'bin(4.5, 1)', 4], ['bin-function', 'bin(time(16d), 7d)', '14.00:00:00'],
  ['split-function', 'split("aa_bb", "_")', ['aa', 'bb']], ['split-function', 'split("aaa_bbb_ccc", "_", 1)', ['bbb']], ['split-function', 'split("", "_")', ['']],
  ['isempty-function', 'isempty("")', true], ['isempty-function', 'isempty("x")', false], ['isempty-function', 'isempty(parse_json(""))', true],
  ['isempty-function', 'isempty(parse_json("[]"))', false], ['isempty-function', 'isempty(parse_json("{}"))', false],
  ['datatypes-string-operators', '"KustoExplorerQueryRun" has "Explorer"', false], ['datatypes-string-operators', '"KustoExplorerQueryRun" contains "Explorer"', true],
  ['tostring-function', 'tostring(123)', '123'], ['tostring-function', 'tostring(long(null))', ''],
  ['parse-json-function (a text that is not JSON is kept)', 'tostring(parse_json("{not json"))', '{not json'],
  ['scalar-data-types/null-values', 'long(null) == long(null)', null], ['scalar-data-types/null-values', 'long(null) != long(null)', null],
  ['scalar-data-types/null-values', 'long(null) == 1', false], ['scalar-data-types/null-values', 'long(null) != 1', true],
  ['scalar-data-types/null-values (binary operators)', 'long(null) + 1', null], ['scalar-data-types/null-values (binary operators)', 'long(null) > 1', null],
  ['scalar-data-types/null-values', 'bool(null) and false', false], ['scalar-data-types/null-values', 'bool(null) or true', true],
  ['logical-operators', 'iff(bool(null) and true, true, false)', false], ['logical-operators', 'not(bool(null))', null],
];
for (const [page, expr, want] of DOCUMENTED) check(`${page}: ${expr} is ${JSON.stringify(want)}`, () => assert.deepStrictEqual(value(expr), want));

// The tables of the pages about join.
const X = 'datatable(Key:string, Value1:long)["a",1, "b",2, "b",3, "c",4]';
const Y = 'datatable(Key:string, Value2:long)["b",10, "c",20, "c",30, "d",40]';
const joined = (kind, x = X) => rows(`${x} | join ${kind} (${Y}) on Key`).map((r) => [r.Key, r.Value1, r.Value2]);
check('join-innerunique: without a kind the left side is deduplicated, the first row stays', () => assert.deepStrictEqual(joined(''), [['b', 2, 10], ['c', 4, 20], ['c', 4, 30]]));
check('join-inner: a row for every pair', () => assert.deepStrictEqual(joined('kind=inner'), [['b', 2, 10], ['b', 3, 10], ['c', 4, 20], ['c', 4, 30]]));
check('join-leftanti: left rows without a partner', () => assert.deepStrictEqual(rows(`${X} | join kind=leftanti (${Y}) on Key`), [{ Key: 'a', Value1: 1 }]));
check('join-leftsemi: left rows with a partner', () => assert.deepStrictEqual(rows(`${X} | join kind=leftsemi (${Y}) on Key`).map((r) => r.Value1), [2, 3, 4]));
check('join-leftouter: every left row, null and "" where there is no partner', () => assert.deepStrictEqual(rows(`${X} | join kind=leftouter (${Y}) on Key`)[0], { Key: 'a', Value1: 1, Key1: '', Value2: null }));
check('lookup-operator: leftouter, and the key column once', () => assert.deepStrictEqual(rows(`${X} | lookup (${Y}) on Key`)[0], { Key: 'a', Value1: 1, Value2: null }));

const N = 'datatable(g:string, v:long, s:string)["a",3,"x", "a",long(null),"y", "a",1,"", "b",long(null),"z"]';
check('summarize-operator: nulls are left out, count() counts them', () => assert.deepStrictEqual(
  rows(`${N} | summarize n = count(), lo = min(v), hi = max(v), t = sum(v), d = dcount(v), l = make_list(v) by g`),
  [{ g: 'a', n: 3, lo: 1, hi: 3, t: 4, d: 2, l: [3, 1] }, { g: 'b', n: 1, lo: null, hi: null, t: 0, d: 0, l: [] }]));
check('summarize-operator: no input gives one row without "by" and none with it', () => {
  assert.deepStrictEqual(rows(`${N} | where v > 9 | summarize n = count(), t = sum(v), hi = max(v), s = make_set(s)`), [{ n: 0, t: 0, hi: null, s: [] }]);
  assert.deepStrictEqual(rows(`${N} | where v > 9 | summarize count() by g`), []);
});
check('arg-max: the row with the largest value; a null counts only when there is nothing else', () => assert.deepStrictEqual(
  rows(`${N} | summarize arg_max(v, *) by g`), [{ g: 'a', v: 3, s: 'x' }, { g: 'b', v: null, s: 'z' }]));
check('arg-min, a renamed result and a computed column', () => assert.deepStrictEqual(
  rows(`${N} | summarize low = arg_min(v, strcat(s, "!")) by g`).map((r) => Object.values(r)), [['a', 1, '!'], ['b', null, 'z!']]));
check('take-any: a value that is not empty', () => assert.deepStrictEqual(rows('datatable(s:string)["", "x"] | summarize a = take_any(s)'), [{ a: 'x' }]));
check('make-set-if: the condition stands before the limit', () => assert.deepStrictEqual(rows('range x from 1 to 5 step 1 | summarize a = make_set_if(x, x > 2, 2), b = countif(x > 2), c = sumif(x, x > 2)'), [{ a: [3, 4], b: 3, c: 12 }]));
check('make-set: nulls are left out, an empty string is a value', () => assert.deepStrictEqual(rows('datatable(s:string)["", "x", "x"] | summarize a = make_set(s)'), [{ a: ['', 'x'] }]));
check('sort-operator: descending by default, nulls last then and first in ascending order', () => {
  const v = (o) => rows(`${N} | order by v ${o}, s asc | project s`).map((r) => r.s);
  assert.deepStrictEqual([v(''), v('asc'), v('asc nulls last')], [['x', '', 'y', 'z'], ['y', 'z', '', 'x'], ['', 'x', 'y', 'z']]);
});
check('prev-function: null or the default before the first row', () => assert.deepStrictEqual(
  rows('range x from 1 to 3 step 1 | extend p = prev(x), q = prev(x, 2, 0), n = next(x)'),
  [{ x: 1, p: null, q: 0, n: 2 }, { x: 2, p: 1, q: 0, n: 3 }, { x: 3, p: 2, q: 1, n: null }]));
check('prev() of a string before the first row is "", since a string is never null', () => assert.deepStrictEqual(
  rows('datatable(s:string)["", "a"] | serialize | extend same = s == prev(s)').map((r) => r.same), [true, false]));
check('union-operator: missing columns are null, a column with two types is two columns', () => assert.deepStrictEqual(
  rows('union (print a = 1, b = "x"), (print a = "y", c = 2)'), [{ a_long: 1, a_string: '', b: 'x', c: null }, { a_long: null, a_string: 'y', b: '', c: 2 }]));
check('where-operator: a null condition is not true', () => assert.strictEqual(rows(`${N} | where v > 0`).length, 2));

// ---- types and operators --------------------------------------------------------------------------

const VALUES = [
  ['5 / 2', 2], ['5.0 / 2', 2.5], ['7 % 3', 1], ['isnull(1.0 / 0)', false], ['0.0 / 0 >= 50', false], ['9223372036854775807 + 1', -9223372036854775808n],
  ['1h / 1m', 60], ['2 * 90s', '00:03:00'], ['datetime(2026-01-02) - datetime(2026-01-01)', '1.00:00:00'], ['datetime(2026-01-01) - 1h', '2025-12-31T23:00:00.0000000Z'],
  ['now()', NOW], ['ago(1d)', '2026-01-01T03:04:05.1234567Z'], ['now() - ago(15m)', '00:15:00'], ['bin(now(), 1h)', '2026-01-02T03:00:00.0000000Z'], ['bin(-3, 2)', -4],
  ['todatetime("2026-01-01T02:00:00+02:00")', '2026-01-01T00:00:00.0000000Z'], ['todatetime("never")', null], ['todatetime("2026-02-30")', null],
  ['tolong("17")', 17], ['tolong("x")', null], ['tolong(2.9)', 2], ['toint("3000000000")', null], ['tobool("TRUE")', true],
  ['tolong(parse_json(@\'{"n":"17"}\').n)', 17], ['tostring(parse_json(@\'{"n":{"a":[1,"x y"]}}\').n)', '{"a":[1,"x y"]}'], ['tostring(parse_json(@\'{"n":true}\').n)', 'true'],
  ['isnull(parse_json(@\'{"n":1}\').m.k)', true], ['parse_json(@\'{"n":null}\').n == 1', false], ['dynamic([1,2,3])[-1]', 3], ['dynamic({"a b":4})["a b"]', 4],
  ['tolong(parse_json(@\'{"n":9007199254740993}\').n)', 9007199254740993n],
  ['"a" == "A"', false], ['"a" =~ "A"', true], ['"a" in ("A", "b")', false], ['"a" in~ ("A", "b")', true], ['"a" !in ("b", "c")', true], ['long(null) in (1, 2)', false], ['long(null) !in (1, 2)', true],
  ['3 in (dynamic([1, 3]))', true], ['3 between (1 .. 3)', true], ['4 !between (1 .. 3)', true],
  ['"/usr/bin/curl -o x" has "curl"', true], ['"libcurl4" has "curl"', false], ['"a_curl_b" has "curl"', true], ['"CURL" has_cs "curl"', false], ['"run nc now" has_any ("wget", "nc")', true],
  ['"run nc now" has_all ("run", "wget")', false], ['"/usr/bin/curl" has "bin/curl"', true], ['"curl2" hasprefix "curl"', true], ['"/etc/ssh/x" startswith "/ETC"', true], ['"x.so" endswith_cs ".SO"', false],
  ['"/lib/x.so.1" matches regex @"\\.so(\\.|$)"', true], ['"ABC" matches regex "(?i)abc"', true], ['extract(@"id=(\\d+)", 1, "id=42 x")', '42'], ['extract("q", 0, "abc")', ''],
  ['case(false, 1, bool(null), 2, 3)', 3], ['coalesce(long(null), 5)', 5], ['strcat("a", 1, long(null), "b")', 'a1b'], ['strcat_array(pack_array("a", 2), "; ")', 'a; 2'], ['strcat_array(dynamic([]), "; ")', ''],
  ['array_concat(dynamic([1]), dynamic(["x"]))', [1, 'x']], ['array_length(dynamic([1, 2]))', 2], ['array_length(parse_json("x"))', null], ['set_has_element(dynamic(["a"]), "a")', true],
  ['substring("abcdef", 1, 2)', 'bc'], ['strlen("a\u00e9")', 2], ['trim("/+", "//a/b//")', 'a/b'], ['replace_string("a.b", ".", "-")', 'a-b'], ['tolower("AB")', 'ab'], ['indexof("abc", "c")', 2],
  ['"c:\\\\d"', 'c:\\d'], ["@'c:\\d'", 'c:\\d'], ['h"x"', 'x'], ['toscalar(range i from 3 to 3 step 1)', 3], ['startofday(now())', '2026-01-02T00:00:00.0000000Z'],
];
for (const [expr, want] of VALUES) check(`${expr} is ${typeof want === 'bigint' ? want : JSON.stringify(want)}`, () => assert.deepStrictEqual(value(expr), want));
check('extend reads the row as it was before, also for a column it replaces', () => assert.deepStrictEqual(rows('print a = 1 | extend a = 2, b = a'), [{ a: 2, b: 1 }]));
check('extend and project keep the order of a sort, join and summarize do not', () => {
  assert.strictEqual(rows('range x from 1 to 2 step 1 | order by x desc | extend y = x | project y | extend p = prev(y)')[1].p, 2);
  assert.throws(() => rows('range x from 1 to 2 step 1 | summarize by x | extend p = prev(x)'), /serialized row set/);
});
check('project-away, project-rename, project-keep, distinct, top, take, count, getschema', () => {
  assert.deepStrictEqual(rows(`${N} | project-away v | project-rename t = s | distinct g | top 1 by g desc`), [{ g: 'b' }]);
  assert.deepStrictEqual(rows(`${N} | order by s asc | take 1 | project-keep s`), [{ s: '' }]);
  assert.deepStrictEqual(rows(`${N} | count`), [{ Count: 4 }]);
  assert.deepStrictEqual(rows(`${N} | getschema | project ColumnName, ColumnType`)[1], { ColumnName: 'v', ColumnType: 'long' });
});
check('let: values, tables, functions with and without a default', () => assert.deepStrictEqual(
  rows('let n = 2; let T = range x from 1 to 3 step 1; let f = (a:long, b:long = 10) { a * b + n }; T | where x >= n | project y = f(x), z = f(x, 1)'.replace('f(x)', 'f(2)').replace('f(x, 1)', 'f(3, 1)')), [{ y: 22, z: 5 }, { y: 22, z: 5 }]));

// ---- 2. what has to be refused ----------------------------------------------------------------------

refuses('an operator that is not supported', 'range x from 1 to 3 step 1 | sample 1', /SampleOperator is not supported/);
refuses('a function that is not supported', 'print format_datetime(now(), "yy")', /format_datetime\(\) is not supported/);
refuses('an aggregate that is not supported', 'range x from 1 to 3 step 1 | summarize percentile(x, 50)', /percentile\(\) is not supported/);
refuses('a kind of join that is not supported', `${X} | join kind=fullouter (${Y}) on Key`, /kind=fullouter is not supported/);
refuses('a parameter that changes the result', `union withsource = T (${X}), (${Y})`, /parameter that is not supported/);
refuses('a null as a join key', 'print a = long(null) | join kind=inner (print a = 1) on a', /null key/);
refuses('the text of a bool', 'print tostring(true)', /not document/);
refuses('a look-ahead in a regular expression', 'print "ab" matches regex "a(?=b)"', /not supported/);
refuses('a date in another form', 'print todatetime("12/24/2026")', /not ISO 8601/);
refuses('a whole number divided by zero', 'print 1 / 0', /not documented/);
refuses('a bool in tolong()', 'print tolong(true)', /tolong\(\) of a bool/);
refuses('a number with a fraction in tolong()', 'print tolong("1.5")', /not documented/);
refuses('a comparison of different types inside a dynamic', 'print parse_json(@\'{"n":5}\').n == "5"', /comparing a long with a string/);
refuses('a string operator on a missing member', 'print parse_json("{}").n !has "x"', /not documented/);
refuses('ingestion_time() behind summarize', 'LinuxSensorEvents_CL | summarize by DeviceName | extend t = ingestion_time()', /no longer come straight from a table/, { events: [{ DeviceName: 'a' }] });
refuses('a table without rows given', 'Heartbeat | count', /no rows were given for the table Heartbeat/);
refuses('a name that does not exist', 'LinuxSensorEvents_CL | project ProcesCommandLine', /does not refer to any known column/);
refuses('an event with a column that is not in the table', 'LinuxSensorEvents_CL', /row 1, column Nonsense is not in the table/, { events: [{ Nonsense: 1 }] });
refuses('an event with a value of another type', 'LinuxSensorEvents_CL', /row 1, column ReportId is a string, the column is a long/, { events: [{ ReportId: '5' }] });

// ---- 3. notes -----------------------------------------------------------------------------------------

const notes = (label, text, want) => check(`note: ${label}`, () => {
  const n = run(text, { now: NOW }).notes;
  assert.ok(want ? n.length === 1 && want.test(n[0]) : n.length === 0, `notes: ${JSON.stringify(n)}`);
});
notes('arg_max with a tie between different rows', 'datatable(a:long, b:string)[1,"x", 1,"y"] | summarize arg_max(a, b)', /which of them is returned is not defined/);
notes('no note for a tie between equal rows', 'datatable(a:long, b:string)[1,"x", 1,"x"] | summarize arg_max(a, b)', null);
notes('take_any over different values', 'datatable(b:string)["x", "y"] | summarize take_any(b)', /which of them is returned is not defined/);
notes('no note for take_any over one value and an empty one', 'datatable(b:string)["x", ""] | summarize take_any(b)', null);
notes('prev() after a sort with equal keys', 'datatable(a:long, b:string)[1,"x", 1,"y"] | order by a asc | extend p = prev(b)', /equal keys/);
notes('no note for prev() after a complete order', 'datatable(a:long, b:string)[1,"x", 1,"y"] | order by a asc, b asc | extend p = prev(b)', null);
notes('make_set with more values than its limit', 'range x from 1 to 3 step 1 | summarize make_set(x, 2)', /more than 2 values/);
notes('take without an order', `${X} | take 1`, /not defined/);
notes('join without a kind and with duplicates on the left', `${X} | join (${Y}) on Key`, /innerunique/);
notes('has with a search text that begins with a dot', 'print "x.so" has ".so"', /boundary/);
notes('round of an exact half', 'print round(0.25, 1)', /exact half/);

// ---- 4. events, options, functions, command line ----------------------------------------------------------

const EVENTS = [{ TimeGenerated: '2026-01-02T03:00:00.5Z', DeviceName: 'a', ReportId: 1, _arrived: '2026-01-02T03:01:00Z' }, { TimeGenerated: '2026-01-02T01:00:00Z', DeviceName: 'b', ReportId: 2 }];
check('events: missing strings are "", missing numbers null, times keep their fraction', () => assert.deepStrictEqual(
  run('LinuxSensorEvents_CL | where DeviceName == "a" | project TimeGenerated, FileName, ProcessId, IsMemfdExec', { events: EVENTS }).rows, [{ TimeGenerated: '2026-01-02T03:00:00.5000000Z', FileName: '', ProcessId: null, IsMemfdExec: null }]));
check('ingestion_time() is _arrived, and TimeGenerated without it', () => assert.deepStrictEqual(
  run('LinuxSensorEvents_CL | extend late = ingestion_time() - TimeGenerated | project late', { events: EVENTS }).rows, [{ late: '00:00:59.5000000' }, { late: '00:00:00' }]));
const Q = 'let start = ago(1d);\nlet name = "a";\nLinuxSensorEvents_CL | where TimeGenerated > start and DeviceName == name | count';
check('lets: a timespan for a let that is a datetime, a string with and without quotes', () => {
  const n = (lets) => run(Q, { events: EVENTS, now: NOW, lets }).rows[0].Count;
  assert.deepStrictEqual([n({}), n({ start: '1m' }), n({ name: 'b' }), n({ name: '"b"', start: '1h' }), n({ start: 'datetime(2026-01-02T03:00:00Z)' })], [1, 0, 1, 0, 1]);
});
check('lets: a name that is not there and a value of another type are errors', () => {
  assert.throws(() => run(Q, { events: EVENTS, lets: { strat: '1h' } }), /no "let strat"/);
  assert.throws(() => run(Q, { events: EVENTS, lets: { start: '5' } }), /not defined for the operand types datetime and long/);
  assert.throws(() => run('let n = 1; print n', { lets: { n: '1.5' } }), /"let n" is a long, 1.5 is a real/);
});
check('functions of the workspace: with a default, with a value by name, and as a query of their own', () => {
  const n = (q, lets) => run(q, { events: EVENTS, now: NOW, lets }).rows.length;
  const text = fs.readFileSync(path.join(__dirname, '..', '..', 'functions', 'LinuxDeviceTimeline.kql'), 'utf8');
  assert.deepStrictEqual([n('LinuxDeviceTimeline("a")'), n('LinuxDeviceTimeline("b", 1h)'), n('LinuxDeviceTimeline("b", lookback = 3h)'), n(text, { device: 'b' })], [1, 0, 1, 1]);
});

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kqlrun-test-'));
const file = path.join(tmp, 'events-1.json'), query = path.join(tmp, 'q.kql');
fs.writeFileSync(file, EVENTS.map((e) => JSON.stringify(e)).join('\n') + '\n');
fs.writeFileSync(query, Q);
const cli = (...a) => spawnSync(process.execPath, [path.join(__dirname, 'kqlrun.js'), ...a], { encoding: 'utf8' });
check('command line: a pattern in quotes, --now, --let, a file', () => {
  const r = cli('--events', path.join(tmp, 'events-*.json'), '--now', NOW, '--let', 'name=b', query);
  assert.deepStrictEqual([r.status, r.stdout, r.stderr], [0, '{"Count":1}\n', '']);
});
check('command line: an error names the place, and the exit code is 1', () => {
  const r = cli('--events', file, '-q', 'LinuxSensorEvents_CL\n| sample 1');
  assert.ok(r.status === 1 && /query:2: the operator SampleOperator is not supported: sample 1/.test(r.stderr) && r.stdout === '', r.stderr);
});
check('batch: several queries, one of them wrong, in one process', () => {
  const jobs = path.join(tmp, 'jobs.jsonl');
  fs.writeFileSync(jobs, [{ id: 1, query, events: [file], now: NOW }, { id: 2, text: 'Nothing', events: [file] }, { id: 3, text: 'Heartbeat | count', events: [file], tables: { Heartbeat: [] } }].map((x) => JSON.stringify(x)).join('\n'));
  const out = cli('--batch', jobs).stdout.trim().split('\n').map((x) => JSON.parse(x));
  assert.deepStrictEqual([out[0], out[1].id, /Nothing/.test(out[1].error), out[2]], [{ id: 1, rows: [{ Count: 1 }], notes: [] }, 2, true, { id: 3, rows: [{ Count: 0 }], notes: [] }]);
});
fs.rmSync(tmp, { recursive: true, force: true });

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
