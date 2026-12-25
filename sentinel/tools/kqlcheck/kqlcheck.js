#!/usr/bin/env node
// kqlcheck.js: parse and semantically analyze every KQL file in the kit with Microsoft's
// Kusto.Language analyzer (npm @kusto/language-service-next), against the real schema, which
// workspace.js puts together:
//   - LinuxSensorEvents_CL built from ../../table.json
//   - the workspace functions from ../../functions/*.kql (so queries that call them resolve)
//   - the other tables a query of the kit reads (DeviceProcessEvents, Syslog, Heartbeat)
// Checked are the functions, every query below ../../queries (hunting/ included), the queries in
// README.md and DEPLOY-AND-TEST.md, and:
//   - the parser of the syslog transport, whose result must have exactly the columns and types
//     of LinuxSensorEvents_CL
//   - the DCR transform, analyzed against a `source` table with the DCR stream columns
// It also runs two deliberately broken queries and fails if they are NOT flagged, so a
// silent pass can't come from a misconfigured checker.
// What a query computes is kqlrun.js's subject, not this file's.
// Run: cd sentinel/tools/kqlcheck && npm install && node kqlcheck.js
'use strict';
const fs = require('fs');
const path = require('path');
const W = require('./workspace.js');
const { K, SENTINEL, SENSOR_TABLE, globals } = W;
const cols = W.tables[SENSOR_TABLE];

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
  const want = cols.map((x) => `${x.name}:${x.type}`);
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
for (const f of W.functions) {
  const lets = W.paramLets(f.params);
  const r = analyze(`functions/${f.name}.kql`, lets + f.body);
  report(r);
  // A parser for another transport must return exactly the custom table's columns and types,
  // or the kit's queries would behave differently on that transport.
  if (f.name === 'LinuxSensorEventsSyslog') {
    // CollectorTime is one more on purpose: the time of arrival, which no column of the table has.
    const own = (r.columns || []).filter((c) => c !== 'CollectorTime:dateTime' && c !== 'CollectorTime:datetime');
    const diff = schemaDiff(own);
    if (own.length === (r.columns || []).length) diff.push('CollectorTime is missing');
    if (diff.length) { console.log(`FAIL ${f.name} does not return the columns of ${SENSOR_TABLE}:`); diff.slice(0, 8).forEach((x) => console.log('       ' + x)); failed++; }
    else console.log(`ok   ${f.name} returns the ${cols.length} columns of ${SENSOR_TABLE} with the same types`);
    // Controls: the comparison must notice a dropped column and a changed type.
    const broken = [['a dropped column', f.body.replace(/,\s*Protocol = tostring\(j\.Protocol\)/, '')],
      ['a changed type', f.body.replace('ReportId = tolong(j.ReportId)', 'ReportId = tostring(j.ReportId)')]];
    for (const [what, body] of broken) {
      const d = body === f.body ? [] : schemaDiff(analyze(what, lets + body).columns.filter((c) => !c.startsWith('CollectorTime:')));
      if (d.length) console.log(`ok   negative control flagged (parser with ${what}): ${d[0]}`);
      else { console.log(`FAIL negative control NOT flagged (parser with ${what})`); failed++; }
    }
  }
}
for (const q of W.queries) report(analyze(`queries/${q.rel}`, q.body));
for (const q of W.docQueries()) report(analyze(q.label, q.body));

// DCR transform, against the stream columns (DCR uses the same names; types map 1:1)
const dcrGlobals = W.globalsFor('dcr', [W.tableSymbol('source', cols)]);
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
