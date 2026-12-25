// testevents.js: events for the tests of the queries (query_test.js, hunting_test.js).
//
// ev writes one the way the sensor does: the columns of table.json, the ones contract.json asks
// for, and AdditionalFields as JSON text. A test event the sensor could never send proves nothing,
// so a column or an event type that does not exist, or a column of the contract that is missing,
// is an error here and not a strange result later.
'use strict';
const fs = require('fs');
const path = require('path');
const W = require('./workspace.js');
const { run } = require('./kqlrun.js');

const NOW = '2026-01-10T12:00:00Z';
const DAY = 24 * 60, HOUR = 60;                         // times are given in minutes before now
const at = (ago) => new Date(Date.parse(NOW) - ago * 60000).toISOString();
const contract = JSON.parse(fs.readFileSync(path.join(W.SENTINEL, 'contract.json'), 'utf8')).required_by_action;
const columns = new Set(W.tables[W.SENSOR_TABLE].map((c) => c.name));

let id = 0;
// ev is one event, "ago" minutes before NOW. actor stands for the InitiatingProcess columns.
function ev(action, ago, cols = {}, extra = {}, actor = {}) {
  const who = { FileName: 'bash', FolderPath: '/usr/bin/bash', Id: 4000, CommandLine: '-bash', AccountName: 'root', ParentFileName: 'sshd', ...actor };
  const e = { TimeGenerated: at(ago), DeviceName: 'web-01', DeviceId: 'id-web-01', SensorBootId: 'boot-1', SensorVersion: 'test', ActionType: action, ReportId: ++id };
  for (const [k, v] of Object.entries(who)) if (v !== undefined) e[`InitiatingProcess${k}`] = v;
  Object.assign(e, cols);
  for (const k of ['FolderPath', 'PreviousFolderPath']) {
    const name = k.replace('FolderPath', 'FileName');
    if (e[k] !== undefined && e[name] === undefined) e[name] = path.basename(e[k]).replace(/ \(deleted\)$/, '');
  }
  if (Object.keys(extra).length) e.AdditionalFields = JSON.stringify(extra);
  if (!contract[action]) throw new Error(`${action} is not in contract.json`);
  for (const c of contract[action]) if (e[c] === undefined) throw new Error(`${action} without ${c}: ${JSON.stringify(cols)}`);
  for (const c of Object.keys(e)) if (!columns.has(c) && c !== '_arrived') throw new Error(`${c} is not a column`);
  for (const c of Object.keys(e)) if (e[c] === undefined) delete e[c];
  return e;
}
// proc is a program that was started. parent stands for the InitiatingProcess columns.
const proc = (ago, folder, commandLine, parent = {}, cols = {}, extra = {}) => ev('ProcessCreated', ago, {
  FolderPath: folder, ProcessId: 5000 + id, ProcessCommandLine: commandLine, ProcessCreationTime: at(ago), ProcessUniqueId: `boot-1:${5000 + id}:1`, ExecPath: folder,
  ProcessCurrentDirectory: '/root', IsMemfdExec: false, IsLoaderExec: false, AccountName: 'root', AccountUid: 0, ...cols }, extra, parent);
// beat is a heartbeat. It has no process.
const beat = (ago, cols = {}, extra = {}) => ev('SensorHeartbeat', ago, cols, { Reason: 'interval', UptimeSec: 100 * 86400, Profile: 'balanced', Config: 'builtin', ...extra },
  { FileName: undefined, FolderPath: undefined, Id: undefined, CommandLine: undefined, AccountName: undefined, ParentFileName: undefined });
const times = (n, f) => Array.from({ length: n }, (_, i) => f(i));

// tester counts and prints. query runs one over events, given in any order.
function tester() {
  let passed = 0, failed = 0;
  return {
    check(label, f) {
      try { f(); passed++; console.log(`ok   ${label}`); } catch (e) { failed++; console.log(`FAIL ${label}\n       ${e.message.split('\n').slice(0, 24).join('\n       ')}`); }
    },
    done() { console.log(`\n${passed} passed, ${failed} failed`); process.exit(failed ? 1 : 0); },
  };
}
const query = (text, events, opt = {}) => run(text, { now: NOW, events: [...events].sort((a, b) => (a.TimeGenerated < b.TimeGenerated ? -1 : 1)), ...opt }).rows;

module.exports = { NOW, DAY, HOUR, at, ev, proc, beat, times, tester, query };
