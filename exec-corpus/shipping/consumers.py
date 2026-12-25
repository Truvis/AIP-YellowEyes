#!/usr/bin/env python3
"""consumers.py: do the files in shipping/consumers/ fit what the shipper writes?

  python3 -I consumers.py --vector VECTOR --events DIR      needs the Python packages duckdb and sqlglot

DIR has event files in the Defender format (events-*.json). The real shipper writes them to a directory
laid out as in a bucket; duckdb.sql is then run over that, word for word but for the place. athena.sql
cannot be run without an account: its text is parsed as Athena's dialect, its columns are compared with
the table of the kit (sentinel/table.json) and with the events, its partitions with the directories, and
its query is run in DuckDB after translation. The bucket policy is checked against the places written to.
"""
import argparse, glob, gzip, json, os, re, shutil, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE]
import lab  # noqa: E402
import duckdb, sqlglot  # noqa: E401,E402

C = f"{lab.KIT}/shipping/consumers"
bad = 0


def row(ok, what, detail=""):
    global bad
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}{': ' + str(detail) if detail != '' else ''}"[:400], flush=True)


def statements(text):
    return [s for s in (re.sub(r"(?m)--.*$", "", x).strip() for x in re.sub(r"(?m)^--.*$", "", text).split(";")) if s]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--vector", required=True); a.add_argument("--events", required=True)
    o = a.parse_args()
    d = tempfile.mkdtemp(prefix="yecons.")
    events = [l for f in sorted(glob.glob(f"{o.events}/*.json")) for l in open(f)]
    n = len(events)
    os.makedirs(f"{d}/yelloweye")
    s = lab.Shipper(o.vector, "file", {"FILE_DIR": f"{d}/yelloweye"}, f"{d}/a") if not os.makedirs(f"{d}/a") else None
    open(f"{d}/a/logs/events-2026122410.json", "w").writelines(events)
    s.start()
    there = lambda: sum(open(p).read().count("\n") for p in glob.glob(f"{d}/yelloweye/dt=*/hour=*/*"))
    for _ in range(40):
        if there() >= n:
            break
        time.sleep(0.5)
    s.stop()
    for p in glob.glob(f"{d}/yelloweye/dt=*/hour=*/*.json"):         # as the object stores have it
        gzip.open(p + ".gz", "wb").write(open(p, "rb").read()); os.unlink(p)
    row(True, "written by the shipper", f"{n} events, {len(glob.glob(f'{d}/yelloweye/dt=*/hour=*/*'))} objects")

    # DuckDB
    os.chdir(d)
    db = duckdb.connect()
    out = []
    for q in statements(open(f"{C}/duckdb.sql").read()):
        r = db.sql(q)
        if q.startswith("SELECT"):
            out.append(r.fetchall())
    row(sum(x[2] for x in out[0]) == n, "duckdb.sql: every event is counted", f"{sum(x[2] for x in out[0])} of {n}; {len(out[0])} rows")
    row(all(x[2] == 0 for x in out[1]), "duckdb.sql: no number is missing", out[1])
    row(isinstance(out[2], list), "duckdb.sql: refused logons", f"{len(out[2])} rows")
    again = os.path.dirname(glob.glob("yelloweye/dt=*/hour=*/*")[0]) + "/again.json"
    db.sql(f"COPY (SELECT * FROM events LIMIT 7) TO '{again}' (FORMAT json)")        # a repeated delivery
    row(db.sql("SELECT count(*) FROM events").fetchall()[0][0] == n + 7 and db.sql("SELECT count(*) FROM once").fetchall()[0][0] == n, "duckdb.sql: the view 'once' has each event once")
    os.unlink(again)

    # Athena
    ddl, query = statements(open(f"{C}/athena.sql").read())
    t = sqlglot.parse_one(ddl, dialect="athena")
    cols = {c.name: c.args["kind"].sql(dialect="hive").upper() for c in t.this.expressions}
    want = {c["name"]: {"dateTime": "STRING", "string": "STRING", "long": "BIGINT", "int": "INT", "boolean": "BOOLEAN"}[c["type"]]
            for c in json.load(open(f"{lab.KIT}/sentinel/table.json"))["properties"]["schema"]["columns"] if c["name"] not in ("Computer", "FilePath")}
    row(cols == want, "athena.sql: the columns are those of the kit's table", f"{len(cols)}; differ: {set(cols.items()) ^ set(want.items()) or 'none'}")
    keys = {k for l in events for k in json.loads(l)}
    row(keys <= set(cols), "athena.sql: every column of the events is there", f"{len(keys)}; not: {keys - set(cols) or 'none'}")
    py = {"STRING": str, "BIGINT": int, "INT": int, "BOOLEAN": bool}
    wrong = {k for l in events for k, v in json.loads(l).items() if type(v) is not py[cols[k]]}
    row(not wrong, "athena.sql: and of that type", wrong or "")
    where = re.search(r"'storage\.location\.template' = 's3://my-logs/(.*)/'", ddl).group(1)
    dirs = {os.path.relpath(p, d) for p in glob.glob(f"{d}/yelloweye/*/*")}
    fits = re.compile(re.escape(where).replace(r"\$\{dt\}", r"\d{4}-\d\d-\d\d").replace(r"\$\{hour\}", r"\d\d"))
    row(all(fits.fullmatch(x) for x in dirs), "athena.sql: the partitions are the directories", sorted(dirs)[:3])
    q = sqlglot.transpile(query, read="athena", write="duckdb")[0].replace("yelloweye", "events")
    day = sorted(dirs)[0].split("dt=")[1][:10]
    q = re.sub(r"dt = '[0-9-]+'", f"dt = '{day}'", q)
    got = db.sql(q)
    row(got.columns[0] == "time", "athena.sql: the query runs (in DuckDB, translated)", f"{len(got.fetchall())} rows")

    # The policy for the writer
    p = json.load(open(f"{C}/s3-writer-policy.json"))
    put = [x["Resource"] for x in p["Statement"] if x["Action"] == "s3:PutObject"]
    row(put == ["arn:aws:s3:::my-logs/yelloweye/*"] and {x["Action"] for x in p["Statement"]} == {"s3:PutObject", "s3:ListBucket"}, "s3-writer-policy.json: may write below the prefix, and neither read nor delete")
    print(f"{bad} wrong")
    shutil.rmtree(d)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
