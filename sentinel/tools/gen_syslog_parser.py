#!/usr/bin/env python3
"""Generate functions/LinuxSensorEventsSyslog.kql from table.json.

The sensor can send every event as a syslog message whose text is the same JSON object it
writes to the files (--syslog). Collected by the Azure Monitor Agent, those messages land
in the Syslog table with the JSON in SyslogMessage. This function turns them back into rows
with exactly the columns and types of LinuxSensorEvents_CL and the time of the collector as
one more, so every query in the kit runs on either transport. It is generated so that it cannot drift from the table.

  python3 -I sentinel/tools/gen_syslog_parser.py            write the function
  python3 -I sentinel/tools/gen_syslog_parser.py --check    exit 1 if the file is out of date
"""
import json
import pathlib
import sys

# OUT is the file this script owns. It must not be edited by hand: --check compares it with
# the generated text byte for byte, and the kit's self-test runs that. To change the comment
# at the top of the function, change HEADER here and generate again.
# CONVERT names the KQL conversion for each column type of table.json. HEADER is the fixed
# first part of the function: its comment, the filter on the collector's time, the sensor's
# tag and the JSON parse.
SENTINEL = pathlib.Path(__file__).resolve().parent.parent
OUT = SENTINEL / "functions" / "LinuxSensorEventsSyslog.kql"
CONVERT = {"string": "tostring", "long": "tolong", "int": "toint", "boolean": "tobool", "dateTime": "todatetime", "real": "toreal"}
HEADER = """\
// params: lookback:timespan = 1d
// The sensor's events when they arrive through syslog (--syslog) and the Syslog table: the same
// columns and types as LinuxSensorEvents_CL, and CollectorTime. Generated from table.json by
// tools/gen_syslog_parser.py.
// TimeGenerated is the sensor's event time, taken from the JSON. CollectorTime is the Syslog
// table's own TimeGenerated: when the collector handled the message. Only that can limit the
// scan, so lookback filters on it with 15 minutes of slack. Filter again on the event time
// if the exact window matters. The queries that go by the time of arrival (sensor-silence,
// sensor-integrity) need CollectorTime in the place of ingestion_time().
// The sensor writes \\u003b for every semicolon, because Log Analytics removes semicolons from
// syslog messages; parse_json restores them.
Syslog
| where TimeGenerated > ago(lookback + 15m)
| where ProcessName == "yelloweye"
| extend j = parse_json(SyslogMessage)
| where isnotempty(j.ActionType)
"""


# build returns the whole function: the header, then one project with a typed conversion per
# column of the table, wrapped at about 118 characters. Computer is a column of the Syslog
# table itself. FilePath exists for the file transport only and is left empty.
def build() -> str:
    cols = json.loads((SENTINEL / "table.json").read_text())["properties"]["schema"]["columns"]
    parts = []
    for c in cols:
        name, typ = c["name"], c["type"]
        if name == "Computer":
            parts.append("Computer")
        elif name == "FilePath":
            parts.append('FilePath = ""')  # set by the agent for file collection only
        else:
            parts.append(f"{name} = {CONVERT[typ]}(j.{name})")
    parts.append("CollectorTime = TimeGenerated")  # in one project every expression sees the columns that came in, not the new ones
    lines, line = [], "| project "
    for i, p in enumerate(parts):
        piece = p + ("," if i < len(parts) - 1 else "")
        if len(line) + len(piece) > 118:
            lines.append(line.rstrip())
            line = "          "
        line += piece + " "
    lines.append(line.rstrip())
    return HEADER + "\n".join(lines) + "\n"


# main writes the file, or with --check only compares.
def main() -> int:
    text = build()
    if "--check" in sys.argv[1:]:
        if not OUT.exists() or OUT.read_text() != text:
            print(f"{OUT.name} is out of date: run gen_syslog_parser.py")
            return 1
        print(f"{OUT.name} matches table.json")
        return 0
    OUT.write_text(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
