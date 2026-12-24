#!/usr/bin/env python3
"""table.py DIR [DIR ...]: the results of run.py as Markdown. Exit status 1 if something failed.

Of a guest that is in several directories the last one counts."""
import json, os, re, sys


def main():
    found = {}
    for d in sys.argv[1:]:
        for n in sorted(os.listdir(d)):
            if os.path.exists(f"{d}/{n}/result.json"):
                found[n] = json.load(open(f"{d}/{n}/result.json"))
    bad = 0
    print("| Image | Distribution | Kernel | systemd | What runs | Runs as | Security module | auditd | Checks | Acts reported | Logon and wrong password over ssh | Shipped | Own syslog output | Memory |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    notes = []
    for n, r in sorted(found.items()):
        i, rows = r["info"], r["rows"]
        s = i.get("state", {})
        fails = [x for x in rows if not x[1]]
        bad += bool(fails)
        acts = [x for x in rows if x[0].startswith("act")]
        ssh = [x for x in rows if "over ssh" in x[0]]
        ship = [re.match(r"(\d+) of (\d+)", str(x[2])) for x in rows if x[0].startswith("the shipper")]
        root = "10-as-root.conf" in s.get("dropins", "")
        module = f"SELinux {s['selinux'].lower()}" if s.get("selinux") not in ("none", "", None) else "AppArmor" if s.get("apparmor") == "Y" else "none"
        rss = [int(x) // 1024 for x in s.get("rss", "").split() if x.isdigit()]
        syslog = "TCP, rsyslog" if "rsyslog 3 of 3" in i.get("syslog", "") else "TCP" if "tcp 3 of 3" in i.get("syslog", "") else "no"
        audited = f" ({i['auditing']})" if i.get("auditing") else ""
        print(f"| {n} | {s.get('os', '?')} | {s.get('kernel', '?')} | {s.get('systemd', '?')} | {'processes, credentials, logons (fallback)' if i.get('fallback') else 'everything'} | {'root, then nothing' if root else 'its own account'} | {module} | "
              f"{'runs' if s.get('auditd') == 'active' else 'not there'}{audited} | {len(rows) - len(fails)} of {len(rows)} | {sum(bool(x[1]) for x in acts)} of {len(acts)} | {'yes' if ssh and all(x[1] for x in ssh) else 'no'} | "
              f"{ship[-1][1] + ' of ' + ship[-1][2] if ship and ship[-1] else 'not tried'} | {syslog} | {sum(rss)} MiB |")
        notes += [f"- **{n}**: {x[0]}: {x[2]}" for x in fails]
    print(f"\n{len(found)} images, {bad} with a failure.")
    if notes:
        print("\n" + "\n".join(notes))
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
