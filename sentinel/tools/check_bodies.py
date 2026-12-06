#!/usr/bin/env python3
"""check_bodies.py: validate rendered request bodies before anything touches Azure.

  1. JSON Schema validation against Microsoft's published REST API specs
     (vendored in tools/specs/, from github.com/Azure/azure-rest-api-specs), plus a
     strict pass that flags property names the spec does not define (typos the
     service might silently ignore).
  2. Cross-checks the service would only report at deploy time, or not at all:
     DCR stream columns vs table columns and types, stream and destination names,
     outputStream vs table name, file pattern wildcard rules, saved-search params.

Usage: check_bodies.py <build-dir>     (after: deploy.py ... --out <build-dir>)
Needs: pip install jsonschema
"""
import json
import pathlib
import re
import sys

from jsonschema import Draft4Validator

# The API specifications that come with the kit (Swagger 2.0 files from Microsoft's
# repository). FILES gives each one a short key. EXTERNAL maps the relative paths by which the
# specifications refer to each other onto those keys.
SPECS = pathlib.Path(__file__).resolve().parent / "specs"
FILES = {
    "dcr": "dataCollectionRules_API.json",
    "tables": "Tables_2025-02-01.json",
    "saved": "SavedSearches_2025-02-01.json",
    "ct1": "ct_v1_types.json",
    "ct2": "ct_v2_types.json",
    "ct5mi": "ct_v5_managedidentity.json",
    "oic1": "oi_common_v1_types.json",
}
EXTERNAL = {  # relative $ref prefixes used by the specs -> key in FILES
    "common-types/resource-management/v1/types.json": "ct1",
    "common-types/resource-management/v2/types.json": "ct2",
    "common-types/resource-management/v5/managedidentity.json": "ct5mi",
    "common/v1/types.json": "oic1",
}


# Swagger's definitions are JSON Schema draft 4 with additions. Three things are changed on the
# way in. A reference into another file becomes a reference into the one merged dictionary. An
# enum that is marked extensible (x-ms-enum with modelAsString) loses its list of values,
# because the service accepts values the list does not have yet. And the keys JSON Schema does
# not know are dropped.
def merged_definitions():
    """One flat definitions dict; every $ref rewritten to #/definitions/<file>__<name>."""
    defs = {}
    for key, fname in FILES.items():
        spec = json.loads((SPECS / fname).read_text())

        def fix(node, key=key, fname=fname):
            if isinstance(node, dict):
                if "enum" in node and node.get("x-ms-enum", {}).get("modelAsString"):
                    # extensible enum: the listed values are known values, not a closed set
                    node = {k: v for k, v in node.items() if k != "enum"}
                out = {}
                for k, v in node.items():
                    if k == "$ref" and isinstance(v, str):
                        path, _, frag = v.partition("#")
                        target = key
                        if path:
                            target = next((t for suffix, t in EXTERNAL.items() if path.endswith(suffix)), None)
                            if target is None:
                                raise SystemExit(f"unmapped $ref {v} in {fname}")
                        out[k] = f"#/definitions/{target}__{frag.rsplit('/', 1)[-1]}"
                    elif k in ("x-ms-enum", "example", "x-ms-examples"):
                        continue
                    else:
                        out[k] = fix(v, key, fname)
                return out
            if isinstance(node, list):
                return [fix(x, key, fname) for x in node]
            return node

        for name, schema in spec.get("definitions", {}).items():
            defs[f"{key}__{name}"] = fix(schema)
    return defs


# resolve follows references until it arrives at a schema.
def resolve(defs, schema):
    while "$ref" in schema:
        schema = defs[schema["$ref"].rsplit("/", 1)[-1]]
    return schema


def known_props(defs, schema):
    """Property names an object schema allows, following $ref and allOf; None = anything goes."""
    schema = resolve(defs, schema)
    props = dict(schema.get("properties", {}))
    for part in schema.get("allOf", []):
        sub = known_props(defs, part)
        if sub is None:
            return None
        props.update(sub)
    if not props:
        return None                      # no declared properties: not a closed object
    if schema.get("additionalProperties") not in (None, False):
        return None                      # explicitly open object (a map)
    return props


# unknown_keys lists, by path, the properties of a body that the specification does not
# define. Schema validation alone accepts them (an object is open unless it says otherwise),
# and the service may ignore them without a word, which is how a misspelled setting goes
# unnoticed.
def unknown_keys(defs, schema, inst, path="$"):
    found = []
    if isinstance(inst, dict):
        props = known_props(defs, schema)
        if props is not None:
            for k, v in inst.items():
                if k not in props:
                    found.append(f"{path}.{k}")
                else:
                    found += unknown_keys(defs, props[k], v, f"{path}.{k}")
        else:
            addl = resolve(defs, schema).get("additionalProperties")
            if isinstance(addl, dict):
                for k, v in inst.items():
                    found += unknown_keys(defs, addl, v, f"{path}.{k}")
    elif isinstance(inst, list):
        items = resolve(defs, schema).get("items")
        if isinstance(items, dict):
            for i, v in enumerate(inst):
                found += unknown_keys(defs, items, v, f"{path}[{i}]")
    return found


# validate runs both passes over one body and returns the problems as text.
def validate(defs, defname, body, label):
    errs = []
    root = {"definitions": defs, "$ref": f"#/definitions/{defname}"}
    for e in Draft4Validator(root).iter_errors(body):
        errs.append(f"{label}: schema: {'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}")
    errs += [f"{label}: property not in the API spec: {p}" for p in unknown_keys(defs, {"$ref": f"#/definitions/{defname}"}, body)]
    return errs


# cross_checks holds the rules that span more than one body or that the specifications do not
# express. Each problem is one sentence.
def cross_checks(table, dcr, saved):
    errs = []
    tschema = table.get("properties", {}).get("schema", {})
    tcols = {c.get("name"): c.get("type") for c in tschema.get("columns", [])}
    tname = tschema.get("name", "")
    want = {"string": "string", "int": "int", "long": "long", "real": "real", "boolean": "boolean",
            "dateTime": "datetime", "dynamic": "dynamic", "guid": "string"}
    if not tname.endswith("_CL"):
        errs.append(f"table name {tname} must end in _CL")
    # the specs mark these enums extensible, so check the documented values explicitly
    for n, t in tcols.items():
        if t not in ("string", "int", "long", "real", "boolean", "dateTime", "guid", "dynamic"):
            errs.append(f"table column {n}: unknown type {t}")
    for sname, decl in dcr.get("properties", {}).get("streamDeclarations", {}).items():
        for c in decl.get("columns", []):
            if c.get("type") not in ("string", "int", "long", "real", "boolean", "datetime", "dynamic"):
                errs.append(f"stream {sname} column {c.get('name')}: unknown type {c.get('type')}")
    for src in dcr.get("properties", {}).get("dataSources", {}).get("logFiles", []):
        if src.get("format") not in ("json", "text"):
            errs.append(f"logFiles {src.get('name')}: format must be json or text")
    if "TimeGenerated" not in tcols or tcols["TimeGenerated"] != "dateTime":
        errs.append("table must have TimeGenerated of type dateTime")
    if len(set(tcols)) != len(tschema.get("columns", [])):
        errs.append("duplicate column names in table.json")
    p = dcr.get("properties", {})
    streams = p.get("streamDeclarations", {})
    for sname, decl in streams.items():
        if not sname.startswith("Custom-"):
            errs.append(f"stream {sname} must start with Custom-")
        for c in decl.get("columns", []):
            if c.get("name") not in tcols:
                errs.append(f"stream column {c.get('name')} is not in the table")
            elif want.get(tcols[c["name"]]) != c.get("type"):
                errs.append(f"stream column {c['name']} is {c.get('type')}, table has {tcols[c['name']]}")
    dests = {d.get("name") for d in p.get("destinations", {}).get("logAnalytics", [])}
    for src in p.get("dataSources", {}).get("logFiles", []):
        for s in src.get("streams", []):
            if s not in streams:
                errs.append(f"logFiles source {src.get('name')} uses undeclared stream {s}")
        if not src.get("filePatterns"):
            errs.append(f"logFiles source {src.get('name')} has no filePatterns")
        for pat in src.get("filePatterns", []):
            parts = pat.split("/")
            if any("*" in part for part in parts[:-2]):
                errs.append(f"file pattern {pat}: wildcards are only allowed in the file name and the folder directly above it")
    for flow in p.get("dataFlows", []):
        for s in flow.get("streams", []):
            if s not in streams:
                errs.append(f"dataFlow uses undeclared stream {s}")
        for d in flow.get("destinations", []):
            if d not in dests:
                errs.append(f"dataFlow uses unknown destination {d}")
        if flow.get("outputStream") != f"Custom-{tname}":
            errs.append(f"outputStream {flow.get('outputStream')} should be Custom-{tname}")
    la = p.get("destinations", {}).get("logAnalytics", [])
    ws = la[0].get("workspaceResourceId", "") if la else ""
    if not re.match(r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.OperationalInsights/workspaces/[^/]+$", ws):
        errs.append(f"workspaceResourceId looks wrong: {ws!r}")
    for label, body in saved:
        fp = body.get("properties", {}).get("functionParameters", "")
        if fp and not re.match(r"^\s*\w+\s*:\s*\w+(\s*=\s*[^,]+)?(\s*,\s*\w+\s*:\s*\w+(\s*=\s*[^,]+)?)*\s*$", fp):
            errs.append(f"{label}: functionParameters not in 'name:type = default, ...' form: {fp}")
    return errs


def main(build):
    b = pathlib.Path(build)
    defs = merged_definitions()
    table = json.loads((b / "table.body.json").read_text())
    dcr = json.loads((b / "dcr.body.json").read_text())
    saved = [(f.name, json.loads(f.read_text())) for f in sorted(b.glob("function-*.body.json"))]
    errs = validate(defs, "tables__Table", table, "table")
    errs += validate(defs, "dcr__DataCollectionRuleResource", dcr, "dcr")
    for label, body in saved:
        errs += validate(defs, "saved__SavedSearch", body, label)
    errs += cross_checks(table, dcr, saved)
    for e in errs:
        print("ERROR", e)
    print(f"checked table, dcr and {len(saved)} functions: {len(errs)} problem(s)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "build"))
