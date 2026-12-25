#!/usr/bin/env node
// query_test.js: the queries that have no Python model, run over small sets of events: the
// queries on the configuration and on holes, the smoke test, the union with Defender, the functions
// of the kit, and every query that stands in README.md and DEPLOY-AND-TEST.md.
//
//   node query_test.js
//
// Each has events it has to report, and next to them the ones it must not. The queries on the
// sensor's health have models and are compared with them over real output of the sensor:
// exec-corpus/telemetry/query_cross_check.py. Two of them are here as well, for hosts that no run of
// that comparison has: one that was suspended, and one whose clock was wrong at the start.
'use strict';
const assert = require('assert');
const W = require('./workspace.js');
const { NOW, DAY, HOUR, at, ev, proc, beat, times, tester, query } = require('./testevents.js');

const t = tester();
const tested = new Set();
const kit = (rel) => { const q = W.queries.find((x) => x.rel === rel); if (!q) throw new Error(`no query ${rel}`); tested.add(rel); return q.body; };
const seen = new Set();
// doc finds the query of a document by a piece of its text, so that a changed text is noticed.
const docs = [...new Set(W.docQueries().map((q) => q.body))];
const doc = (piece) => {
  const q = docs.filter((x) => x.includes(piece));
  if (q.length !== 1) throw new Error(`${q.length} queries with ${JSON.stringify(piece)} in the documents`);
  seen.add(q[0]);
  return q[0];
};
const pick = (rows, ...names) => rows.map((r) => names.map((n) => r[n]));
const same = assert.deepStrictEqual;
const host = (n, boot = 'boot-1') => ({ DeviceName: n, DeviceId: `id-${n}`, SensorBootId: boot });

// ---- sensor-missing.kql ----------------------------------------------------------------------
const agent = (name, ago = 5, o = {}) => ({ TimeGenerated: at(ago), Computer: name, OSType: 'Linux', OSName: 'Ubuntu', Category: 'Azure Monitor Agent', ...o });
const without = (heartbeats, events) => pick(query(kit('sensor-missing.kql'), events, { tables: { Heartbeat: heartbeats } }), 'Computer', 'LastSensorHeartbeat');
t.check('sensor-missing: a machine without a sensor, and one whose sensor has been silent for ten days', () => same(
  without([agent('a'), agent('a', 6), agent('b'), agent('c')], [beat(5, host('a')), beat(10 * DAY, host('b'))]).map((r) => [r[0], r[1] === null]).sort(), [['b', false], ['c', true]]));
t.check('sensor-missing: the same name with a domain or in capitals is the same machine', () => same(without([agent('Web-01.corp.example'), agent('web-02')], [beat(5, host('web-01')), beat(5, host('WEB-02.corp.example'))]), []));
t.check('sensor-missing: Windows, a machine that is gone, and other events than heartbeats', () => same(
  without([agent('w', 5, { OSType: 'Windows' }), agent('gone', 3 * DAY), agent('d')], [proc(5, '/a', 'a', {}, host('d'))]).map((r) => r[0]), ['d']));

// ---- sensor-config.kql -----------------------------------------------------------------------

const config = (rows) => pick(rows, 'DeviceName', 'Config', 'Profile', 'Changes', 'HostsWithSameConfig', 'Odd');
t.check('sensor-config: a fleet with the same settings has no odd host and no changes', () => same(
  config(query(kit('sensor-config.kql'), ['a', 'b', 'c'].flatMap((h) => times(3, (i) => beat(i * HOUR, host(h)))))),
  [['a', 'builtin', 'balanced', 1, 3, false], ['b', 'builtin', 'balanced', 1, 3, false], ['c', 'builtin', 'balanced', 1, 3, false]]));
t.check('sensor-config: a changed file is a change, with the time it was taken up, and the host is the odd one', () => {
  const rows = query(kit('sensor-config.kql'), [...['b', 'c'].map((h) => beat(10, host(h))), beat(5 * HOUR, host('a', 'x1')), beat(4 * HOUR, host('a', 'x1')), beat(3 * HOUR, host('a', 'x2'), { Config: '8c258b8b5f3f7bfa' }), beat(10, host('a', 'x2'), { Config: '8c258b8b5f3f7bfa' })]);
  same(config(rows)[0], ['a', '8c258b8b5f3f7bfa', 'balanced', 2, 1, true]);
  same([rows[0].Since.slice(0, 19), rows[0].LastSeen.slice(0, 19)], ['2026-01-10T09:00:00', '2026-01-10T11:50:00']);
});
t.check('sensor-config: a change that was taken back counts twice', () => same(
  config(query(kit('sensor-config.kql'), [beat(300, host('a', 'x1')), beat(200, host('a', 'x2'), { Config: 'aaaa' }), beat(100, host('a', 'x3'))])), [['a', 'builtin', 'balanced', 3, 1, true]]));
t.check('sensor-config: a change of the profile alone, or of the event types that are off', () => same(
  config(query(kit('sensor-config.kql'), [beat(300, host('a', 'x1')), beat(200, host('a', 'x2'), { Profile: 'minimal' }), beat(300, host('b', 'y1')), beat(200, host('b', 'y2'), { ActionsOff: 'DnsQuery' })])).map((r) => [r[0], r[3]]), [['a', 2], ['b', 2]]));
t.check('sensor-config: a restart without a change is none, and hosts do not mix', () => same(
  config(query(kit('sensor-config.kql'), [beat(300, host('a', 'x1')), beat(200, host('a', 'x2')), beat(250, host('b', 'y1')), beat(150, host('b', 'y2'))])), [['a', 'builtin', 'balanced', 1, 2, false], ['b', 'builtin', 'balanced', 1, 2, false]]));
t.check('sensor-config: a host made quiet on the command line is odd although its file is the same', () => same(
  config(query(kit('sensor-config.kql'), [beat(10, host('a'), { Profile: 'minimal' }), beat(10, host('b')), beat(10, host('c'))]))[0], ['a', 'builtin', 'minimal', 1, 1, true]));
t.check('sensor-config: two hosts without a DeviceId are two; heartbeats of sensors before the configuration file are left out', () => same(
  config(query(kit('sensor-config.kql'), [beat(10, { ...host('a'), DeviceId: '' }), beat(10, { ...host('b'), DeviceId: '' }), beat(10, host('old'), { Config: undefined })])), [['a', 'builtin', 'balanced', 1, 2, false], ['b', 'builtin', 'balanced', 1, 2, false]]));

// ---- holes in the numbers ----------------------------------------------------------------------

// session is one start of a sensor: events with the numbers of "ids", the first "from" minutes ago
// and the last "to" minutes ago, with a heartbeat at both ends that says how long the sensor runs.
const session = (ids, from, to, up = (ago) => (from - ago) * 60 + 1) => ids.map((n, i) => {
  const ago = from - ((from - to) * i) / (ids.length - 1);
  const e = i === 0 || i === ids.length - 1 ? beat(ago, {}, { UptimeSec: Math.round(up(ago)) }) : ev('FileDeleted', ago, { FolderPath: '/a' });
  return { ...e, ReportId: n };
});
const range = (a, b) => times(b - a + 1, (i) => a + i);
const locate = (events, opt) => pick(query(kit('reportid-gaps-locate.kql'), events, { lets: { device: 'web-01', boot: 'boot-1' }, ...opt }), 'MissingFrom', 'MissingTo', 'MissingEvents');
t.check('locate: two holes, each with its ends and the events on either side', () => {
  const events = session([...range(1, 10), ...range(14, 20), ...range(22, 30)], 300, 60);
  same(locate(events), [[11, 13, 3], [21, 21, 1]]);
  const r = query(kit('reportid-gaps-locate.kql'), events, { lets: { device: 'web-01', boot: 'boot-1' } })[0];
  assert.ok(r.LastEventBefore < r.FirstEventAfter);
});
t.check('locate: nothing is missing, also where an event arrived twice', () => { const e = session(range(1, 30), 300, 60); same(locate([...e, e[4], e[5]]), []); });
t.check('locate: the beginning is missing', () => same(locate(session(range(6, 30), 300, 60)), [[1, 5, 5]]));
t.check('locate: a session that is older than the lookback begins where it begins', () => same(locate(session(range(500, 530), 300, 60, () => 9 * 86400)), []));
t.check('locate: another host and another session are not mixed in', () => same(
  locate([...session([...range(1, 10), ...range(12, 30)], 300, 60), { ...session(range(1, 30), 300, 60)[10], DeviceName: 'web-02' }, { ...session(range(1, 30), 300, 60)[10], SensorBootId: 'boot-2' }]), [[11, 11, 1]]));
const missing = (events) => pick(query(kit('reportid-gaps.kql'), events), 'FirstId', 'MissingEvents');
t.check('gaps: a hole, a lost beginning, and nothing', () => same(
  [missing(session([...range(1, 10), ...range(14, 30)], 300, 60)), missing(session(range(6, 30), 300, 60)), missing(session(range(1, 30), 300, 60))], [[[1, 3]], [[1, 5]], []]));
t.check('gaps: a host that was suspended for two days, and one whose clock was a day ahead at first, miss nothing', () => {
  const late = session(range(40, 60), 300, 60, () => 6 * 60 * 60 + 60);              // in view: from id 40 on
  const early = { ...beat(2 * DAY, {}, { UptimeSec: 60 }), ReportId: 2 };             // the running time leaves the sleep out
  const ahead = { ...beat(-20 * HOUR, {}, { UptimeSec: 60 }), ReportId: 2 };
  same([missing([...late, early]), missing([...late, ahead])], [[], []]);
});

// ---- smoke-test.kql, defender-union.kql -----------------------------------------------------------

t.check('smoke-test: rows, hosts and the longest delay for each version and event type; older rows are left out', () => same(
  pick(query(kit('smoke-test.kql'), [{ ...beat(10), _arrived: at(7) }, { ...beat(10, host('b')), _arrived: at(9) }, beat(9, host('b')), proc(5, '/bin/a', 'a'), beat(180), { ...beat(20), SensorVersion: 'test0' }]), 'SensorVersion', 'ActionType', 'Rows', 'Hosts', 'MaxIngestDelay'),
  [['test', 'ProcessCreated', 1, 1, '00:00:00'], ['test', 'SensorHeartbeat', 3, 2, '00:03:00'], ['test0', 'SensorHeartbeat', 1, 1, '00:00:00']]));
const mde = (ago, cmd) => ({ Timestamp: at(ago), DeviceName: 'win', ActionType: 'ProcessCreated', FileName: 'a', FolderPath: '/a', ProcessCommandLine: cmd, AccountName: 'u' });
t.check('defender-union: both sides in one order, without ends of programs and older rows', () => same(
  pick(query(kit('defender-union.kql'), [proc(20, '/bin/a', 'linux'), proc(2 * DAY, '/bin/a', 'old'), ev('ProcessExited', 5, { ProcessId: 1, ProcessUniqueId: 'x' }), beat(3)], { tables: { DeviceProcessEvents: [mde(30, 'mde-1'), mde(10, 'mde-2'), mde(3 * DAY, 'old')] } }), 'Source', 'ProcessCommandLine'),
  [['MDE', 'mde-2'], ['LinuxSensor', 'linux'], ['MDE', 'mde-1']]));

// ---- the functions -------------------------------------------------------------------------------

// Every event type goes to one function and to no other, except the two of the sensor itself.
const contract = Object.keys(require('../../contract.json').required_by_action);
const FULL = { FolderPath: '/a', PreviousFolderPath: '/b', FileMode: '0755', ProcessId: 1, ProcessUniqueId: 'x', ProcessCommandLine: 'a', ProcessCreationTime: at(1), AccountName: 'u', AccountUid: 1, RemoteIP: '192.0.2.1', RemotePort: 1, LocalIP: '192.0.2.2', LocalPort: 2, Protocol: 'Tcp', LogonType: 'Other', RemoteUrl: 'a.example' };
t.check('functions: each event type of the contract is in one view', () => {
  const events = contract.map((a) => ev(a, 5, FULL, { Reason: 'x' }));
  const n = {};
  for (const f of ['LinuxDeviceProcessEvents', 'LinuxDeviceFileEvents', 'LinuxDeviceNetworkEvents', 'LinuxDeviceLogonEvents', 'LinuxDeviceEvents']) for (const r of query(f, events)) n[r.ActionType] = (n[r.ActionType] || 0) + 1;
  same(contract.filter((a) => n[a] !== 1), ['SensorHeartbeat', 'SensorDropped']);
});
t.check('LinuxDeviceLogonEvents: the members of AdditionalFields that are columns', () => same(
  pick(query('LinuxDeviceLogonEvents', [ev('LogonFailed', 5, { AccountName: 'u', LogonType: 'Elevation', LoginSessionId: 7 }, { FailureReason: 'authentication', Terminal: 'pts/0', Command: 'id' })]), 'LogonId', 'FailureReason', 'Terminal', 'Command', 'ClaimedExe', 'RemoteDeviceName'),
  [[7, 'authentication', 'pts/0', 'id', '', '']]));
t.check('LinuxDeviceTimeline: the detail for each kind of event, in the order of the numbers within a moment', () => {
  const list = [proc(9, '/bin/a', 'a b'), ev('FileRenamed', 8, { FolderPath: '/new', PreviousFolderPath: '/old' }), ev('FileModeChanged', 7, { FolderPath: '/f', FileMode: '4755' }), ev('FileSystemMounted', 6, { FolderPath: '/mnt' }, { MountSource: 'x' }),
    ev('SensitiveFileRead', 5, { FolderPath: '/etc/shadow' }), ev('DnsQuery', 4, { RemoteUrl: 'a.example', RemoteIP: '192.0.2.1', RemotePort: 53, Protocol: 'Udp' }), ev('LogonFailed', 3, { AccountName: 'u', LogonType: 'RemoteInteractive', RemoteIP: '192.0.2.1' }), ev('LogonSuccess', 3, { AccountName: 'u', LogonType: 'Interactive' }),
    ev('ConnectionSuccess', 2, { LocalIP: '192.0.2.2', LocalPort: 1, RemoteIP: '192.0.2.1', RemotePort: 2, Protocol: 'Tcp' }), ev('ListeningConnectionCreated', 2, { LocalIP: '192.0.2.2', LocalPort: 1, Protocol: 'Tcp' }), ev('UserAccountCreated', 1, { AccountName: 'n' }, { Operation: 'add-user' })];
  same(query('LinuxDeviceTimeline("web-01", 1h)', [...list, { ...beat(1), DeviceName: 'web-02' }, beat(90)]).map((r) => r.Detail),
    ['a b', '/old -> /new', '/f mode 4755', '/mnt {"MountSource":"x"}', '/etc/shadow', 'a.example (192.0.2.1)', 'RemoteInteractive u from 192.0.2.1', 'Interactive u', '192.0.2.2:1 -> 192.0.2.1:2 Tcp', 'listen 192.0.2.2:1 Tcp', 'n {"Operation":"add-user"}']);
});

// ---- README.md, "Example queries" -------------------------------------------------------------------

t.check('README: what ran on one host in the last hour', () => same(
  pick(query(doc('DeviceName == "web-01" and ActionType == "ProcessCreated"'), [proc(10, '/bin/b', 'b'), proc(20, '/bin/a', 'a'), proc(90, '/bin/c', 'too old'), proc(10, '/bin/c', 'elsewhere', {}, host('web-02')), ev('ProcessExited', 9, { ProcessId: 1, ProcessUniqueId: 'x' })]), 'ProcessCommandLine'), [['a'], ['b']]));
t.check('README: root commands by the person who logged in; root logins and daemons are left out', () => same(
  pick(query(doc('LoginUid != 0'), [proc(10, '/a', 'a', {}, { LoginUid: 1000, LoginSessionId: 3 }), proc(9, '/a', 'a', {}, { LoginUid: 1000, LoginSessionId: 3 }), proc(9, '/a', 'a', {}, { LoginUid: 0, LoginSessionId: 4 }), proc(9, '/a', 'a'), proc(9, '/a', 'a', {}, { LoginUid: 1000, LoginSessionId: 5, AccountUid: 1000 }),
    ev('ProcessExited', 9, { ProcessId: 1, ProcessUniqueId: 'x' })]), 'LoginUid', 'LoginSessionId', 'Commands'), [[1000, 3, 2]]));
const conn = (action, ip, exe) => ev(action, 5, { RemoteIP: ip, RemotePort: 443, LocalIP: '192.0.2.2', LocalPort: 1, Protocol: 'Tcp' }, {}, { FolderPath: exe });
t.check('README: the programs with the most destinations; failed connections do not count', () => same(
  pick(query(doc('Destinations = dcount(RemoteIP)'), [conn('ConnectionSuccess', '192.0.2.1', '/a'), conn('ConnectionSuccess', '192.0.2.1', '/a'), conn('ConnectionSuccess', '192.0.2.1', '/b'), conn('ConnectionSuccess', '192.0.2.3', '/b'), conn('ConnectionFailed', '192.0.2.4', '/a')]), 'InitiatingProcessFolderPath', 'Connections', 'Destinations'),
  [['/b', 2, 2], ['/a', 2, 1]]));
const logon = (action, ago, ip) => ev(action, ago, { AccountName: 'root', LogonType: 'RemoteInteractive', RemoteIP: ip });
t.check('README: failed often and then worked, in this order', () => {
  const guessing = (n) => times(n, (i) => logon('LogonFailed', 60 - i, '203.0.113.9'));
  const text = doc('LastSuccess = max(Timestamp)');
  same([pick(query(text, [...guessing(10), logon('LogonSuccess', 5, '203.0.113.9')]), 'RemoteIP', 'Failed', 'Accounts'), query(text, [...guessing(10), logon('LogonSuccess', 90, '203.0.113.9')]), query(text, [...guessing(9), logon('LogonSuccess', 5, '203.0.113.9')]),
    query(text, [...guessing(10), logon('LogonSuccess', 5, '198.51.100.7')])], [[['203.0.113.9', 10, ['root']]], [], [], []]);
});
t.check('README: the timeline', () => same(query(doc('LinuxDeviceTimeline("web-01", 1h)'), [beat(5), beat(90)]).length, 1));

// ---- DEPLOY-AND-TEST.md, 3.6, 3.7 and phase 4 ----------------------------------------------------------

const synthetic = { SensorVersion: 'synthetic-1' };
t.check('DEPLOY-AND-TEST: getschema names every column with its type', () => same(query(doc('getschema'), []).map((r) => [r.ColumnName, r.ColumnType]), W.tables[W.SENSOR_TABLE].map((c) => [c.name, c.type])));
t.check('DEPLOY-AND-TEST: ten rows of a function, the timeline of a lab host', () => same(
  [query(doc('LinuxDeviceProcessEvents | take 10'), times(12, () => proc(5, '/a', 'a'))).length, query(doc('LinuxDeviceTimeline("lab-sensor-01", 1d)'), [beat(5, host('lab-sensor-01')), beat(5)]).length], [10, 1]));
t.check('DEPLOY-AND-TEST: redacted and leaked secrets are counted, those of real sensors are not', () => same(
  query(doc('Leaked = countif'), [proc(5, '/a', 'curl -u u:[REDACTED]', {}, synthetic), proc(5, '/a', 'a', { CommandLine: 'curl -u u:NotARealSecret123' }, synthetic), proc(5, '/a', 'curl NotARealSecret123')]), [{ Redacted: 1, Leaked: 1 }]));
t.check('DEPLOY-AND-TEST: no FilePath', () => same(query(doc('countif(isnotempty(FilePath))'), [beat(5), { ...beat(5), FilePath: '/x' }]), [{ countif_: 1 }]));
t.check('DEPLOY-AND-TEST: the marks of the corpus', () => same(query(doc('has "MARK-T"'), [proc(5, '/a', 'a MARK-T'), proc(5, '/a', 'a MARK-T14'), proc(5, '/a', 'a')]).length, 1));

const line = (o) => ({ TimeGenerated: NOW, Computer: 'web-01', Facility: 'local0', SeverityLevel: 'info', ProcessName: 'yelloweye', SyslogMessage: typeof o === 'string' ? o : JSON.stringify(o) });
t.check('DEPLOY-AND-TEST: events that came through syslog, and a message that is none', () => {
  const tables = { Syslog: [line(beat(5)), line(proc(5, '/a', 'a')), line(proc(5, '/a', 'a')), { ...line(beat(5)), ProcessName: 'cron' }] };
  same([query(doc('LinuxSensorEventsSyslog(1h)'), [], { tables }).map((r) => Object.values(r)).sort(), query(doc('LinuxSensorEventsSyslog(1d)'), [], { tables }).length], [[['ProcessCreated', 2], ['SensorHeartbeat', 1]], 3]);
});
t.check('sensor-silence and sensor-integrity over syslog, with the two changes DEPLOY-AND-TEST names', () => {
  const swap = (rel) => W.queries.find((q) => q.rel === rel).body.replace('LinuxSensorEvents_CL', 'LinuxSensorEventsSyslog(7d)').replace('ingestion_time()', 'CollectorTime');
  const old = { ...line(beat(60)), TimeGenerated: at(60) }, tables = { Syslog: [old] };
  const lost = { ...beat(5), ActionType: 'SensorDropped', AdditionalFields: JSON.stringify({ Reason: 'unaccounted', Count: 3 }) };
  same([query(swap('sensor-silence.kql'), [], { tables }).length, query(swap('sensor-silence.kql'), [], { tables: { Syslog: [old, line(beat(1))] } }).length,
    query(swap('sensor-integrity.kql'), [], { tables: { Syslog: [line(lost)] } }).map((r) => r.Reason),
    query(swap('sensor-integrity.kql'), [], { tables: { Syslog: [{ ...line(lost), TimeGenerated: at(200) }] } }).length], [1, 0, ['unaccounted'], 0]);
});
t.check('DEPLOY-AND-TEST: the beginning of a query that the parser takes the place of', () => same(query(doc('LinuxSensorEvents_CL | where TimeGenerated > ago(1d)'), [beat(5), beat(2 * DAY)]).length, 1));

// A query that is neither here nor among those with a model is only known to be well formed.
const MODELLED = ['sensor-health.kql', 'sensor-silence.kql', 'sensor-integrity.kql', 'sensor-loss.kql', 'sensor-rate-limited.kql'];
for (const q of W.queries) if (!q.rel.startsWith('hunting/') && !MODELLED.includes(q.rel) && !tested.has(q.rel)) console.log(`note ${q.rel}: no test here, and no model`);
t.check('every query of the documents has a test here', () => same(docs.filter((q) => !seen.has(q)), []));
t.done();
