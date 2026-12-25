// workspace.js: the workspace the kit's queries run in, as Microsoft's Kusto.Language library
// sees it. kqlcheck.js (parse and type-check) and kqlrun.js (run a query over events) share it,
// so that both judge a query against the same tables and functions.
//   - LinuxSensorEvents_CL built from ../../table.json
//   - the workspace functions from ../../functions/*.kql
//   - a DeviceProcessEvents subset (documented Defender columns) for the union example
//   - the Syslog table (documented columns), for the parser of the syslog transport
//   - the Heartbeat table of the Azure Monitor Agent (documented columns)
// It also finds the queries: ../../queries and the directories below it, and the ones that stand
// in README.md and DEPLOY-AND-TEST.md.
'use strict';
const fs = require('fs');
const path = require('path');

// The analyzer is the browser build of Kusto.Language (C# translated to JavaScript). It expects
// a window object and attaches itself to it, hence the first line. After the two requires the
// library is reachable as global.Kusto.Language.
global.window = global;
require('@kusto/language-service-next/bridge.js');
require('@kusto/language-service-next/Kusto.Language.Bridge.js');
const K = global.Kusto.Language;

const SENTINEL = path.resolve(__dirname, '..', '..');
const KIT = path.resolve(SENTINEL, '..');
const table = JSON.parse(fs.readFileSync(path.join(SENTINEL, 'table.json'), 'utf8'));
// Kusto's names for the types that table.json has in the REST API's spelling.
const KTYPE = { string: 'string', int: 'int', long: 'long', real: 'real', boolean: 'bool', dateTime: 'datetime', guid: 'guid', dynamic: 'dynamic' };
const SENSOR_TABLE = table.properties.schema.name;

// tables: name to a list of { name, type }. text() reads the form "Name:type, Name:type".
const text = (s) => s.split(',').map((x) => { const [name, type] = x.trim().split(':'); return { name, type }; });
const tables = {
  [SENSOR_TABLE]: table.properties.schema.columns.map((c) => ({ name: c.name, type: KTYPE[c.type] })),
  DeviceProcessEvents: text(
    'Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, FileName:string, FolderPath:string, ' +
    'SHA256:string, ProcessId:long, ProcessCommandLine:string, AccountName:string, InitiatingProcessFileName:string, ' +
    'InitiatingProcessCommandLine:string, InitiatingProcessId:long, ReportId:long'),
  // https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog
  Syslog: text(
    'TimeGenerated:datetime, EventTime:datetime, Computer:string, CollectorHostName:string, HostName:string, HostIP:string, ' +
    'Facility:string, SeverityLevel:string, ProcessName:string, ProcessID:int, SyslogMessage:string, SourceSystem:string, ' +
    'Type:string, _ResourceId:string, _SubscriptionId:string, _IsBillable:string, _BilledSize:real'),
  // A subset: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/heartbeat
  Heartbeat: text(
    'TimeGenerated:datetime, ComputerIP:string, Computer:string, Category:string, OSType:string, ' +
    'OSName:string, OSMajorVersion:string, OSMinorVersion:string, Version:string, ComputerEnvironment:string, VMUUID:string, ' +
    'SubscriptionId:string, ResourceGroup:string, ResourceProvider:string, Resource:string, ResourceId:string, ' +
    'ResourceType:string, SourceSystem:string, Type:string, _ResourceId:string, _SubscriptionId:string'),
};

// schemaOf writes columns the way the library reads them: (name:type, ...). tableSymbol makes the
// symbol of a table. Constructor overloads have numbered names in the translated library; the one
// used here takes the name, the schema as text and a description.
const schemaOf = (cols) => '(' + cols.map((c) => `${c.name}:${c.type}`).join(', ') + ')';
const tableSymbol = (name, cols) => new K.Symbols.TableSymbol.$ctor7(name, schemaOf(cols), null);

// readKql returns the name of a file, its parameter list (from a first line that begins with
// "// params:") and its whole text.
function readKql(file) {
  const body = fs.readFileSync(file, 'utf8');
  const first = body.split('\n')[0];
  const params = first.startsWith('// params:') ? first.slice('// params:'.length).trim() : '';
  return { name: path.basename(file, '.kql'), file, params, body };
}

// kqlFiles lists the .kql files of a directory and of the directories in it, in a fixed order,
// with the path relative to the start.
function kqlFiles(dir, prefix = '') {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    if (e.isDirectory()) out.push(...kqlFiles(path.join(dir, e.name), `${prefix}${e.name}/`));
    else if (e.name.endsWith('.kql')) out.push({ rel: prefix + e.name, file: path.join(dir, e.name) });
  }
  return out;
}
const functions = kqlFiles(path.join(SENTINEL, 'functions')).map((f) => readKql(f.file));
const queries = kqlFiles(path.join(SENTINEL, 'queries')).map((f) => ({ ...readKql(f.file), rel: f.rel }));

// SAMPLE has a value for a parameter without a default, by type: enough to analyze a body.
const SAMPLE = { string: '"lab-sensor-01"', timespan: '1d', int: 'int(0)', long: 'long(0)', datetime: 'now()', bool: 'false' };

// paramList splits "device:string, lookback:timespan = 1d" into its parameters. value is the
// default, or null.
function paramList(params) {
  if (!params) return [];
  return params.split(',').map((p) => {
    const m = p.trim().match(/^(\w+)\s*:\s*(\w+)\s*(?:=\s*(.+))?$/);
    if (!m) throw new Error(`cannot read the parameter "${p.trim()}"`);
    return { name: m[1], type: m[2], value: m[3] ? m[3].trim() : null };
  });
}
// paramLets declares the parameters of a function as let statements, one a line, to stand in
// front of its body.
const paramLets = (params) => paramList(params).map((p) => `let ${p.name} = ${p.value === null ? SAMPLE[p.type] : p.value};\n`).join('');

// Function symbols: (name, parameterList, body, description). Bodies are wrapped in { } as KQL
// function bodies are.
const fnCtor = Object.keys(K.Symbols.FunctionSymbol).find((k) => /^\$ctor\d+$/.test(k) && K.Symbols.FunctionSymbol[k].length === 4 &&
  /parameterList/.test(K.Symbols.FunctionSymbol[k].toString()));
if (!fnCtor) throw new Error('could not locate FunctionSymbol(name, parameterList, body, description) constructor');
const fnSymbol = (f) => new K.Symbols.FunctionSymbol[fnCtor](f.name, '(' + f.params.replace(/\s*=\s*/g, '=') + ')', '{\n' + f.body + '\n}', null);

// globalsFor is the set of symbols a query is resolved against. The workspace is globals.
const globalsFor = (name, symbols) => K.GlobalState.Default.WithDatabase(new K.Symbols.DatabaseSymbol.$ctor1(name, symbols, false));
const globals = globalsFor('workspace', [...Object.keys(tables).map((t) => tableSymbol(t, tables[t])), ...functions.map(fnSymbol)]);

// docQueries returns the queries that stand in the two documents: every fenced block marked
// kusto, and the ones written inside a line (the checks of DEPLOY-AND-TEST.md, 3.6), which are
// recognized by their beginning: the table or a function of the kit, followed by a pipe or by
// arguments. In a table of a document a pipe is written "\|". A name with nothing but words in the
// parentheses is a signature in the text, not a query.
function docQueries() {
  const names = [SENSOR_TABLE, ...functions.map((f) => f.name)].join('|');
  const inline = new RegExp('`((?:' + names + ')(?: *\\\\?\\||\\()[^`]*)`', 'g');
  const out = [];
  for (const doc of ['README.md', 'DEPLOY-AND-TEST.md']) {
    const file = path.join(KIT, doc);
    if (!fs.existsSync(file)) continue;              // a copy of sentinel/ without the documents
    let block = null;
    fs.readFileSync(file, 'utf8').split('\n').forEach((line, i) => {
      if (block) {
        if (line.trim() === '```') { out.push(block); block = null; } else block.body += line + '\n';
      } else if (line.trim() === '```kusto') block = { label: `${doc}:${i + 1}`, body: '' };
      else for (const m of line.matchAll(inline)) {
        if (!/^\w+\([a-z, ]*\)$/.test(m[1])) out.push({ label: `${doc}:${i + 1}`, body: m[1].replace(/\\\|/g, '|') });
      }
    });
  }
  return out;
}

module.exports = { K, SENTINEL, KIT, SENSOR_TABLE, tables, functions, queries, globals, globalsFor, tableSymbol, paramList, paramLets, docQueries };
