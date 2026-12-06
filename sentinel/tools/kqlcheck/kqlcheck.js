#!/usr/bin/env node
// kqlcheck.js: parse and semantically analyze every KQL file in the kit with Microsoft's
// Kusto.Language analyzer (npm @kusto/language-service-next), against the real schema:
//   - LinuxSensorEvents_CL built from ../../table.json
//   - the workspace functions from ../../functions/*.kql (so queries that call them resolve)
//   - a DeviceProcessEvents subset (documented Defender columns) for the union example
//   - the Syslog table (documented columns), for the parser of the syslog transport, whose
//     result must have exactly the columns and types of LinuxSensorEvents_CL
//   - the DCR transform, analyzed against a `source` table with the DCR stream columns
// It also runs two deliberately broken queries and fails if they are NOT flagged, so a
// silent pass can't come from a misconfigured checker.
// Run: cd sentinel/tools/kqlcheck && npm install && node kqlcheck.js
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

// The schema of the table in the form the analyzer wants: (name:type, ...) with Kusto's type
// names.
const SENTINEL = path.resolve(__dirname, '..', '..');
const table = JSON.parse(fs.readFileSync(path.join(SENTINEL, 'table.json'), 'utf8'));
const KTYPE = { string: 'string', int: 'int', long: 'long', real: 'real', boolean: 'bool', dateTime: 'datetime', guid: 'guid', dynamic: 'dynamic' };
const cols = table.properties.schema.columns;
const schemaOf = (c) => '(' + c.map((x) => `${x.name}:${KTYPE[x.type]}`).join(', ') + ')';

// The tables a query can refer to. Constructor overloads have numbered names in the translated
// library; the one used here takes the name, the schema as text and a description.
const sensorTable = new K.Symbols.TableSymbol.$ctor7(table.properties.schema.name, schemaOf(cols), null);
const dpe = new K.Symbols.TableSymbol.$ctor7('DeviceProcessEvents',
  '(Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, FileName:string, FolderPath:string, ' +
  'SHA256:string, ProcessId:long, ProcessCommandLine:string, AccountName:string, InitiatingProcessFileName:string, ' +
  'InitiatingProcessCommandLine:string, InitiatingProcessId:long, ReportId:long)', null);

// The Syslog table, as documented: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog
const syslog = new K.Symbols.TableSymbol.$ctor7('Syslog',
  '(TimeGenerated:datetime, EventTime:datetime, Computer:string, CollectorHostName:string, HostName:string, HostIP:string, ' +
  'Facility:string, SeverityLevel:string, ProcessName:string, ProcessID:int, SyslogMessage:string, SourceSystem:string, ' +
  'Type:string, _ResourceId:string, _SubscriptionId:string, _IsBillable:string, _BilledSize:real)', null);

// readKql returns the name of a file, its parameter list (from a first line that begins with
// "// params:") and its whole text.
function readKql(file) {
  const text = fs.readFileSync(file, 'utf8');
  const first = text.split('\n')[0];
  const params = first.startsWith('// params:') ? first.slice('// params:'.length).trim() : '';
  return { name: path.basename(file, '.kql'), params, body: text };
}
const fnDir = path.join(SENTINEL, 'functions');
const qDir = path.join(SENTINEL, 'queries');
const functions = fs.readdirSync(fnDir).filter((f) => f.endsWith('.kql')).map((f) => readKql(path.join(fnDir, f)));
const queries = fs.readdirSync(qDir).filter((f) => f.endsWith('.kql')).map((f) => readKql(path.join(qDir, f)));

// Function symbols: (name, parameterList, body, description). Bodies are wrapped in { } as KQL function bodies are.
const fnCtor = Object.keys(K.Symbols.FunctionSymbol).find((k) => /^\$ctor\d+$/.test(k) && K.Symbols.FunctionSymbol[k].length === 4 &&
  /parameterList/.test(K.Symbols.FunctionSymbol[k].toString()));
function fnSymbol(f) {
  const plist = '(' + f.params.replace(/\s*=\s*/g, '=') + ')';
  const ctor = fnCtor ? K.Symbols.FunctionSymbol[fnCtor] : null;
  if (!ctor) throw new Error('could not locate FunctionSymbol(name, parameterList, body, description) constructor');
  return new ctor(f.name, plist, '{\n' + f.body + '\n}', null);
}
const members = [sensorTable, dpe, syslog, ...functions.map(fnSymbol)];
const db = new K.Symbols.DatabaseSymbol.$ctor1('workspace', members, false);
const globals = K.GlobalState.Default.WithDatabase(db);

// analyze parses and analyzes one query. It returns the diagnostics, the errors among them,
// and the columns of the result when the result is a table. g is the set of symbols to resolve
// against; the workspace is the default.
function analyze(label, text, g) {
  const code = K.KustoCode.ParseAndAnalyze(text, g || globals);
  const d = code.GetDiagnostics();
  const out = [];
  for (let i = 0; i < d.Count; i++) {
    const x = d.getItem(i);
    out.push({ severity: x.Severity, message: x.Message, at: x.Start });
  }
  // The columns the query returns, as "Name:type", when it returns a table.
  let columns = null;
  const rt = code.ResultType;
  if (rt && rt.Columns) {
    columns = [];
    for (let i = 0; i < rt.Columns.Count; i++) columns.push(`${rt.Columns.getItem(i).Name}:${rt.Columns.getItem(i).Type.Name}`);
  }
  return { label, diags: out, errors: out.filter((x) => x.severity === 'Error'), columns };
}

// Differences between the columns a query returns and the columns of the custom table.
function schemaDiff(columns) {
  const want = cols.map((x) => `${x.name}:${KTYPE[x.type]}`);
  if (!columns) return ['the query does not return a table'];
  const diff = [];
  for (const w of want) if (!columns.includes(w)) diff.push(`missing or wrong type: ${w}`);
  for (const c of columns) if (!want.includes(c)) diff.push(`not in the table: ${c}`);
  return diff;
}

// report prints one line per file and every diagnostic under it. Only errors fail the check.
let failed = 0;
const report = (r) => {
  const status = r.errors.length ? 'FAIL' : 'ok  ';
  console.log(`${status} ${r.label}`);
  for (const x of r.diags) console.log(`       ${x.severity} @${x.at}: ${x.message}`);
  if (r.errors.length) failed++;
};

// Function bodies are analyzed with their parameters declared as let statements.
for (const f of functions) {
  const lets = f.params ? f.params.split(',').map((p) => {
    const m = p.trim().match(/^(\w+)\s*:\s*(\w+)\s*(?:=\s*(.+))?$/);
    const sample = { string: '"lab-sensor-01"', timespan: '1d', int: 'int(0)', long: 'long(0)', datetime: 'now()', bool: 'false' }[m[2]];
    return `let ${m[1]} = ${m[3] ? m[3].trim() : sample};\n`;
  }).join('') : '';
  const r = analyze(`functions/${f.name}.kql`, lets + f.body);
  report(r);
  // A parser for another transport must return exactly the custom table's columns and types,
  // or the kit's queries would behave differently on that transport.
  if (f.name === 'LinuxSensorEventsSyslog') {
    const diff = schemaDiff(r.columns);
    if (diff.length) { console.log(`FAIL ${f.name} does not return the columns of ${table.properties.schema.name}:`); diff.slice(0, 8).forEach((x) => console.log('       ' + x)); failed++; }
    else console.log(`ok   ${f.name} returns the ${cols.length} columns of ${table.properties.schema.name} with the same types`);
    // Controls: the comparison must notice a dropped column and a changed type.
    const broken = [['a dropped column', f.body.replace(/,\s*Protocol = tostring\(j\.Protocol\)/, '')],
      ['a changed type', f.body.replace('ReportId = tolong(j.ReportId)', 'ReportId = tostring(j.ReportId)')]];
    for (const [what, body] of broken) {
      const d = body === f.body ? [] : schemaDiff(analyze(what, lets + body).columns);
      if (d.length) console.log(`ok   negative control flagged (parser with ${what}): ${d[0]}`);
      else { console.log(`FAIL negative control NOT flagged (parser with ${what})`); failed++; }
    }
  }
}
for (const q of queries) report(analyze(`queries/${q.name}.kql`, q.body));

// DCR transform, against the stream columns (DCR uses the same names; types map 1:1)
const sourceTable = new K.Symbols.TableSymbol.$ctor7('source', schemaOf(cols), null);
const dcrGlobals = K.GlobalState.Default.WithDatabase(new K.Symbols.DatabaseSymbol.$ctor1('dcr', [sourceTable], false));
const dcrTemplate = JSON.parse(fs.readFileSync(path.join(SENTINEL, 'dcr.template.json'), 'utf8'));
for (const flow of dcrTemplate.properties.dataFlows) report(analyze(`dcr transformKql (${flow.transformKql.length} characters)`, flow.transformKql, dcrGlobals));

// Negative controls: these must be flagged, or the checker is not really checking.
const negatives = [
  ['typo in a column name', 'LinuxSensorEvents_CL | project ProcesCommandLine'],
  ['type error', 'LinuxSensorEvents_CL | where ReportId > "abc" and TimeGenerated + 1'],
];
for (const [label, q] of negatives) {
  const r = analyze(label, q);
  if (r.errors.length) console.log(`ok   negative control flagged (${label}): ${r.errors[0].message}`);
  else { console.log(`FAIL negative control NOT flagged (${label})`); failed++; }
}
console.log(failed ? `\n${failed} failure(s)` : '\nall KQL parses and type-checks against the kit schema');
process.exit(failed ? 1 : 0);
