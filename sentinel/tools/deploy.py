#!/usr/bin/env python3
"""deploy.py: render (and optionally deploy) the Sentinel side of the Linux sensor.

Renders three kinds of Azure REST bodies from the files in sentinel/:
  table.json            -> Log Analytics custom table LinuxSensorEvents_CL   (Tables API 2025-02-01)
  dcr.template.json     -> data collection rule for AMA Custom JSON Logs     (DCR API 2023-03-11)
  functions/*.kql       -> workspace functions (saved searches)              (SavedSearches API 2025-02-01)

Without --deploy it only writes bodies and URLs to --out, so you can review them
(and check_bodies.py can validate them). With --deploy it calls `az rest` for each,
in order: table, DCR, functions. Requires the Azure CLI, already logged in.

Same command in bash, zsh, fish and PowerShell (use `py -3` instead of `python3` on Windows):
  python3 sentinel/tools/deploy.py --subscription <id> --resource-group <rg> \
      --workspace <name> --location <region> --out build [--deploy]
"""
import argparse
import json
import pathlib
import shutil
import subprocess
import sys
import time

# The API versions the bodies are written for. check_bodies.py validates against the
# specifications of the same versions (tools/specs/), so a change here needs the matching file
# there. DCR_TYPE maps a column type of the table to its name in a stream declaration of the
# rule: the two APIs spell dateTime differently, and a stream has no guid type.
HERE = pathlib.Path(__file__).resolve().parent
SENTINEL = HERE.parent
ARM = "https://management.azure.com"
API_TABLES = "2025-02-01"
API_DCR = "2023-03-11"
API_SAVED = "2025-02-01"
DCR_TYPE = {"string": "string", "int": "int", "long": "long", "real": "real",
            "boolean": "boolean", "dateTime": "datetime", "dynamic": "dynamic", "guid": "string"}


# The query text is deployed as the file has it, comments included. Only the first line is
# also read as the parameter list.
def load_functions():
    """functions/<Name>.kql; an optional first line '// params: a:string, b:timespan = 1d'."""
    out = []
    for path in sorted((SENTINEL / "functions").glob("*.kql")):
        text = path.read_text(encoding="utf-8")
        params = ""
        first = text.splitlines()[0] if text else ""
        if first.startswith("// params:"):
            params = first.split(":", 1)[1].strip()
        out.append({"name": path.stem, "params": params, "query": text.rstrip() + "\n"})
    return out


# render builds the list of (name, URL, body), one per PUT, in the order the requests have to
# be made: the table first, because the rule writes into it and the functions query it.
def render(args):
    table = json.loads((SENTINEL / "table.json").read_text(encoding="utf-8"))
    if args.plan:
        table["properties"]["plan"] = args.plan
    tname = table["properties"]["schema"]["name"]
    ws_id = (f"/subscriptions/{args.subscription}/resourceGroups/{args.resource_group}"
             f"/providers/Microsoft.OperationalInsights/workspaces/{args.workspace}")

    dcr = json.loads((SENTINEL / "dcr.template.json").read_text(encoding="utf-8"))
    dcr["location"] = args.location
    # Every stream of the rule gets the columns of the table, with the types renamed.
    cols = [{"name": c["name"], "type": DCR_TYPE[c["type"]]} for c in table["properties"]["schema"]["columns"]]
    for decl in dcr["properties"]["streamDeclarations"].values():
        decl["columns"] = cols
    dcr["properties"]["destinations"]["logAnalytics"][0]["workspaceResourceId"] = ws_id
    if args.dce_id:
        dcr["properties"]["dataCollectionEndpointId"] = args.dce_id
    if args.file_pattern:
        dcr["properties"]["dataSources"]["logFiles"][0]["filePatterns"] = [args.file_pattern]

    rg = f"{ARM}/subscriptions/{args.subscription}/resourceGroups/{args.resource_group}"
    items = [
        ("table", f"{ARM}{ws_id}/tables/{tname}?api-version={API_TABLES}", table),
        ("dcr", f"{rg}/providers/Microsoft.Insights/dataCollectionRules/{args.dcr_name}?api-version={API_DCR}", dcr),
    ]
    # One saved search per function. functionAlias is the name queries call it by.
    for fn in load_functions():
        # The service takes a body without an etag as a new saved search. "*" says: replace what is
        # there, whatever its version, so a second deployment updates the functions.
        # https://learn.microsoft.com/en-us/rest/api/loganalytics/saved-searches/create-or-update
        body = {"etag": "*", "properties": {"category": "Linux Sensor", "displayName": fn["name"], "query": fn["query"],
                               "functionAlias": fn["name"], "version": 2}}
        if fn["params"]:
            body["properties"]["functionParameters"] = fn["params"]
        sid = f"linuxsensor-{fn['name'].lower()}"
        items.append((f"function-{fn['name']}", f"{ARM}{ws_id}/savedSearches/{sid}?api-version={API_SAVED}", body))
    return items


# wait_for_table asks until the table has been made. Azure answers the PUT before that (it is a
# long-running operation), and a rule that names a table which is not there yet is refused.
def wait_for_table(az, url, tries=60, pause=10):
    for i in range(tries):
        r = subprocess.run([az, "rest", "--method", "get", "--url", url, "--query", "properties.provisioningState", "--output", "tsv"],
                           capture_output=True, text=True, check=False)
        state = r.stdout.strip()
        if r.returncode == 0 and state == "Succeeded":
            return True
        if i + 1 < tries:
            time.sleep(pause)
    print(f"the table is not ready after {tries * pause} seconds (last answer: {state or r.stderr.strip()[:200]})", file=sys.stderr)
    return False


# main renders and writes the body and the URL of every request into --out, and stops there
# unless --deploy is given. With it, each body is PUT with the Azure CLI. A PUT can be
# repeated safely, so a run that failed halfway is simply run again.
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--subscription", required=True)
    ap.add_argument("--resource-group", required=True, help="resource group of the Log Analytics workspace (DCR goes here too)")
    ap.add_argument("--workspace", required=True, help="Log Analytics workspace name (the Sentinel workspace)")
    ap.add_argument("--location", required=True, help="workspace region, e.g. eastus; the DCR must be in the same region")
    ap.add_argument("--dcr-name", default="dcr-linux-sensor")
    ap.add_argument("--dce-id", default="", help="data collection endpoint resource ID, only if you use Private Link")
    ap.add_argument("--plan", choices=["Analytics", "Basic"], default="", help="override table plan")
    ap.add_argument("--file-pattern", default="", help="override /var/log/yelloweye/events-*.json")
    ap.add_argument("--out", default="build")
    ap.add_argument("--deploy", action="store_true", help="call az rest; without this, only render")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    items = render(args)
    for name, url, body in items:
        (out / f"{name}.body.json").write_text(json.dumps(body, indent=2) + "\n", encoding="utf-8")
        (out / f"{name}.url").write_text(url + "\n", encoding="utf-8")
    print(f"rendered {len(items)} request bodies into {out}/")

    if not args.deploy:
        print("review them, run check_bodies.py, then re-run with --deploy")
        return 0
    az = shutil.which("az")
    if not az:
        print("Azure CLI (az) not found on PATH", file=sys.stderr)
        return 1
    for name, url, _ in items:
        print(f"PUT {name} ...", flush=True)
        r = subprocess.run([az, "rest", "--method", "put", "--url", url,
                            "--body", f"@{out / (name + '.body.json')}", "--output", "none"], check=False)
        if r.returncode != 0:
            print(f"failed on {name}; fix and re-run (PUTs are idempotent)", file=sys.stderr)
            return r.returncode
        if name == "table" and not wait_for_table(az, url):
            return 1
    dcr_id = items[1][1].split(ARM, 1)[1].split("?", 1)[0]
    print("\nDone. Data collection rule ID:\n  " + dcr_id)
    print("Next: install AMA on each Linux host and associate it with this DCR (see DEPLOY-AND-TEST.md, phase 2).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
