#!/usr/bin/env python3
"""volume_estimate.py: what will LinuxSensorEvents_CL cost to ingest, and which columns drive it?

Billable size follows Azure Monitor's rule for Analytics and Basic tables: the size of the string
representation of each column value written, in GB of 10^9 bytes; Type, _ResourceId, _ItemId,
_IsBillable, _BilledSize, _SubscriptionId and _TenantId don't count, column names don't count,
and empty values aren't written. AMA adds Computer and FilePath to every record. Computer is
counted; the kit's data collection rule drops FilePath, so it is not, unless --filepath says what it
would be. https://learn.microsoft.com/azure/azure-monitor/logs/cost-logs

  python3 volume_estimate.py /var/log/yelloweye/events-*.json --hosts 400 \\
      --rates ProcessCreated=40000,ProcessExited=40000,FileCreated=120000,ConnectionSuccess=15000
  python3 volume_estimate.py --synthetic --hosts 400 --per-host-day 200000 [--price-per-gb 4.30]

Rates are events per host per day for each ActionType. Without --rates, --per-host-day spreads a
total across ActionTypes in the sample's proportions. Prices vary by region, tier and commitment,
so there is no default: pass your effective per-GB price to get a monthly figure.
"""
import argparse
import collections
import json
import pathlib
import subprocess
import sys

# EXCLUDED are the columns Azure Monitor does not bill for (the list in the docstring).
TOOLS = pathlib.Path(__file__).resolve().parent
EXCLUDED = {"Type", "_ResourceId", "_ItemId", "_IsBillable", "_BilledSize", "_SubscriptionId", "_TenantId"}


# value_str is the string form of a value as it is billed: text as it is, a boolean as true or
# false, a number in its JSON form.
def value_str(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return v if isinstance(v, str) else json.dumps(v)


# billable returns the bytes per column of one record. Empty values are not written and cost
# nothing. Computer is what the agent adds to every record, and FilePath where the rule keeps it.
def billable(rec, computer, filepath):
    sizes = {k: len(value_str(v).encode()) for k, v in rec.items() if k not in EXCLUDED and v not in (None, "")}
    sizes.setdefault("Computer", len(computer.encode()))
    if filepath:
        sizes.setdefault("FilePath", len(filepath.encode()))
    return sizes


# load returns the sample records and a note on where they came from. Lines that are not JSON
# objects are skipped: this is an estimate, not a validation.
def load(args):
    if args.synthetic:
        out = subprocess.run([sys.executable, "-I", str(TOOLS / "gen_events.py"), "--stdout", "--hosts", "3", "--rounds", "20",
                              "--seed", "11"], capture_output=True, text=True, check=True).stdout
        return [json.loads(x) for x in out.splitlines() if x.strip()], "synthetic (gen_events.py)"
    recs = []
    for f in args.files:
        for line in pathlib.Path(f).read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if isinstance(r, dict):
                recs.append(r)
    return recs, f"{len(args.files)} file(s)"


# main: for each event type, the average billable size in the sample times the rate gives the
# bytes per host and day. The table shows that per host and for the fleet, and after it the
# columns that weigh most.
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--hosts", type=int, default=1)
    ap.add_argument("--rates", default="", help="ActionType=events_per_host_per_day,...")
    ap.add_argument("--per-host-day", type=float, default=0)
    ap.add_argument("--computer", default="srv-lnx-web-001.corp.example.com", help="typical hostname, for AMA's Computer column")
    ap.add_argument("--filepath", default="", help="AMA's FilePath value, for a rule that keeps the column (e.g. /var/log/yelloweye/events-2026112217.json)")
    ap.add_argument("--price-per-gb", type=float, default=None)
    a = ap.parse_args()
    if not a.files and not a.synthetic:
        ap.error("give sample files or --synthetic")
    recs, src = load(a)
    if not recs:
        sys.exit("no records in the sample")

    by_action, col_bytes = collections.defaultdict(list), collections.Counter()
    for r in recs:
        s = billable(r, a.computer, a.filepath)
        by_action[str(r.get("ActionType"))].append(sum(s.values()))
        col_bytes.update(s)
    if a.rates:
        rates = {k: float(v) for k, v in (x.split("=", 1) for x in a.rates.split(","))}
    elif a.per_host_day:
        rates = {k: a.per_host_day * len(v) / len(recs) for k, v in by_action.items()}
    else:
        sys.exit("give --rates or --per-host-day")

    rows, total = [], 0.0
    for action, rate in sorted(rates.items(), key=lambda kv: -kv[1]):
        sizes = by_action.get(action)
        if not sizes:
            print(f"warning: no {action} records in the sample; skipped", file=sys.stderr)
            continue
        avg = sum(sizes) / len(sizes)
        gb = rate * avg / 1e9
        total += gb
        rows.append((action, rate, avg, gb))
    print(f"Sample: {len(recs)} records from {src}. Billable bytes = string length of each written value.\n")
    print("| ActionType | Events/host/day | Avg billable bytes | GB/day per host | GB/day for fleet | Share |")
    print("|---|---|---|---|---|---|")
    for action, rate, avg, gb in rows:
        print(f"| {action} | {rate:,.0f} | {avg:,.0f} | {gb:.4f} | {gb * a.hosts:,.2f} | {100 * gb / total if total else 0:.0f}% |")
    print(f"| **Total** ({a.hosts} hosts) | | | {total:.4f} | **{total * a.hosts:,.2f}** | |")
    if a.price_per_gb is not None:
        print(f"\nAt {a.price_per_gb:.2f} per GB: {total * a.hosts * a.price_per_gb:,.2f} per day, "
              f"{total * a.hosts * a.price_per_gb * 30.4:,.0f} per month (Analytics ingestion only; no retention beyond the included period).")
    allb = sum(col_bytes.values())
    print("\nColumns by share of billable bytes in the sample:")
    for col, b in col_bytes.most_common(10):
        print(f"  {col:<32} {100 * b / allb:5.1f}%")
    fp = col_bytes.get("FilePath", 0) / allb
    if fp:
        print(f"\nDropping AMA's FilePath column in the DCR transform (| project-away FilePath) saves about {100 * fp:.1f}%.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
