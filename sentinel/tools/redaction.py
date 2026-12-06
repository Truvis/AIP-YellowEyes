#!/usr/bin/env python3
"""redaction.py: one list of command-line secret-redaction rules, used three ways.

  python3 redaction.py --test             run the rules over the positive and negative corpus,
                                          under RE2 (pip install google-re2) when present, else re
  python3 redaction.py --kql              print the DCR transformKql the rules compile to (it also
                                          drops AMA's FilePath column: no information, ~10% of bytes)
  python3 redaction.py --write-template   put that transform into ../dcr.template.json
  python3 redaction.py --export-json      the same rules and corpus as JSON, embedded in the sensor

Where to redact: in the sensor first. Anything redacted only by the DCR transform has already
left the host, sat in AMA's local cache and crossed into Azure Monitor; the transform keeps it out
of the workspace (and Sentinel workspaces pay nothing for transformations into Analytics tables),
but it is the second line, not the first. The sensor should apply these same patterns.

KQL note: Azure Monitor transformations support replace() but not replace_regex(), and the two
take their arguments in different orders: replace(regex, rewrite, text) versus
replace_regex(text, regex, rewrite). Microsoft's Kusto.Language analyzer has both signatures.
"""
import argparse
import json
import pathlib
import sys

# RE2 is preferred because it is the engine of the other two users of these rules: Go's regexp
# in the sensor and Kusto in the DCR transform. Under Python's own engine a pattern could pass
# that RE2 refuses (a lookahead, a backreference inside the pattern), and the mistake would
# show only at deployment.
try:
    import re2 as rx  # Google RE2: no backtracking, no lookaround, no backreferences in patterns
    ENGINE = "RE2 (google-re2)"
except ImportError:      # pragma: no cover
    import re as rx
    ENGINE = "Python re (install google-re2 to test under RE2)"

SENTINEL = pathlib.Path(__file__).resolve().parent.parent
# COLUMNS are the columns the DCR transform rewrites. V is the shape of a secret value that
# most rules share.
COLUMNS = ["ProcessCommandLine", "InitiatingProcessCommandLine"]
V = "[^\\s'\"]+"           # a secret value: up to the next space or quote

# (name, guard, pattern, rewrite). guard: substring that must appear (case-insensitive) for the
# rule to run, for patterns that are only safe in one program's argument syntax.
# The order matters where two rules could match the same text: each rule works on the result
# of the ones before it, in the sensor, in the transform and here alike. A rewrite keeps what
# stood in front of the secret (the group) and puts [REDACTED] where the secret was, so the
# event still shows that a credential was passed, and how.
RULES = [
    ("url-credentials", None, r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@", r"\1[REDACTED]@"),
    ("authorization-header", None, r"(?i)(authorization:\s*(?:bearer|basic|token|digest)\s+)" + V, r"\1[REDACTED]"),
    ("secret-flags", None,
     r"(?i)((?:^|\s)--?(?:password|passwd|pass|pwd|secret|client[-_]secret|token|access[-_]token|auth[-_]token|api[-_]?key)(?:=|\s+))" + V,
     r"\1[REDACTED]"),
    ("secret-assignments", None, r"(?i)\b([a-z0-9_]*(?:password|passwd|secret|token|api_?key|access_key)[a-z0-9_]*=)" + V, r"\1[REDACTED]"),
    # -u is a common flag (date -u, sort -u, sudo -u): only curl's "-u user:password" form is meant.
    ("curl-user", "curl", r"""((?:^|\s)(?:-u|--user)\s+[^:\s'"]+:)""" + V, r"\1[REDACTED]"),
    ("mysql-inline-password", "mysql", r"""((?:^|\s)-p)[^\s'"-][^\s'"]*""", r"\1[REDACTED]"),
    ("sshpass", "sshpass", r"(\bsshpass\s+-p\s*)" + V, r"\1[REDACTED]"),
    ("jwt", None, r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "[REDACTED-JWT]"),
    ("aws-access-key-id", None, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED-AWS-KEY-ID]"),
]
# The rules compiled once, for this module's own test.
COMPILED = [(n, g, rx.compile(p), r) for n, g, p, r in RULES]


# redact applies every rule in order. This is the reference: daemon/redact.go runs the same
# corpus through Go's engine (yelloweyed --selftest-redact).
def redact(text):
    for _, guard, pat, rew in COMPILED:
        if guard is None or guard in text.lower():
            text = pat.sub(rew, text)
    return text


# Lower-case substrings, at least one of which is present whenever the rule can match. The
# sensor uses them to skip the regex for command lines that cannot match (most of them). They
# are an optimization only: the sensor's tests assert that skipping never changes a result.
NEEDLES = {
    "url-credentials": ["://"],
    "authorization-header": ["authorization:"],
    "secret-flags": ["-pass", "-pwd", "-secret", "-client", "-token", "-access", "-auth", "-api"],
    "secret-assignments": ["password", "passwd", "secret", "token", "apikey", "api_key", "access_key"],
    "curl-user": ["-u", "--user"],
    "mysql-inline-password": ["-p"],
    "sshpass": ["sshpass"],
    "jwt": ["eyj"],
    "aws-access-key-id": ["akia", "asia"],
}


# build.sh writes this output to sensor/daemon/redact_rules.json, which the daemon embeds.
def export_json():
    """Rules and test corpus for the sensor (sensor/daemon/redact_rules.json)."""
    return json.dumps({
        "rules": [{"name": n, "guard": g or "", "pattern": p, "rewrite": r, "needles": NEEDLES[n]} for n, g, p, r in RULES],
        "positive": [[t, sec] for t, sec in POSITIVE],
        "negative": NEGATIVE,
    }, indent=1)


# kql_str writes a KQL verbatim string literal (@'...'): a backslash stands for itself, which
# regular expressions need, and a single quote is doubled.
def kql_str(s):
    return "@'" + s.replace("'", "''") + "'"


# kql_step is one rule for one column: replace(regex, rewrite, text), inside an iff on
# "contains guard" for a guarded rule. contains ignores case, like the guard test here and in
# the sensor.
def kql_step(col, guard, pat, rew):
    step = f"replace({kql_str(pat)}, {kql_str(rew)}, {col})"
    return f"iff({col} contains {kql_str(guard)}, {step}, {col})" if guard else step


def transform_kql():
    """One extend per rule, applied in order, so the text grows linearly with the rule count."""
    lines = ["source"]
    for _, guard, pat, rew in RULES:
        lines.append("| extend " + ", ".join(f"{c} = {kql_step(c, guard, pat, rew)}" for c in COLUMNS))
    # AMA writes the log file's path on every record; it is the same few strings forever and
    # about a tenth of the billable bytes (volume_estimate.py), so it is dropped here.
    lines.append("| project-away FilePath")
    return "\n".join(lines)


# Fake credentials only. (input, secret that must be gone)
POSITIVE = [
    ("psql postgres://app:Sup3rS3cret@db.internal:5432/app", "Sup3rS3cret"),
    ("git clone https://deploy:ghp_FAKEFAKEFAKEFAKE@github.com/acme/repo.git", "ghp_FAKEFAKEFAKEFAKE"),
    ("curl -H 'Authorization: Bearer abc.def.ghi-FAKE' https://api.example.com", "abc.def.ghi-FAKE"),
    ('curl -H "authorization: Basic dXNlcjpGQUtF" https://x.example', "dXNlcjpGQUtF"),
    ("app --password=Hunter2fake --verbose", "Hunter2fake"),
    ("app --password Hunter2fake", "Hunter2fake"),
    ("vault login -token=s.FAKEFAKEFAKE", "s.FAKEFAKEFAKE"),
    ("tool --api-key AKfake-123 run", "AKfake-123"),
    ("tool --client_secret=cs-fake-999", "cs-fake-999"),
    ("env PGPASSWORD=pgfake psql -h db", "pgfake"),
    ("AWS_SECRET_ACCESS_KEY=wJalrFAKEKEY aws s3 ls", "wJalrFAKEKEY"),
    ("docker run -e DB_PASSWORD=dbfake image", "dbfake"),
    ("curl -u admin:adminfake https://x.example", "adminfake"),
    ("curl --user svc:svcfake https://x.example", "svcfake"),
    ("mysql -uroot -pMyFakePass db", "MyFakePass"),
    ("mysqldump -u backup -pDumpFake --all-databases", "DumpFake"),
    ("sshpass -p sshfake ssh admin@host", "sshfake"),
    ("sshpass -psshfake2 ssh admin@host", "sshfake2"),
    ("curl -H 'X-Token: x' https://x?token=urltokenfake", "urltokenfake"),
    ("./run --jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJlZmFrZQ", "eyJzdWIiOiJmYWtlIn0"),
    ("aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
]
# Must come out unchanged: everyday command lines that look close.
NEGATIVE = [
    "ls -p /tmp",
    "grep -ri password /etc/ssh/sshd_config",
    "passwd alice",
    "app --password-file=/etc/app/pw --token-ttl=300",
    "ssh admin@bastion.example.com",
    "curl https://example.com/path?page=2",
    "git log --format=%H -p",
    "python3 -m pip install requests",
    "docker run -e PATH=/usr/bin image",
    "tar -cpf backup.tar /srv",
    "rsync -avp src/ dst/",
    "useradd -p '!' svc",
    "kubectl get secrets -n kube-system",
    "openssl passwd -6",
    "date -u +%Y-%m-%dT%H:%M:%SZ",          # found by the telemetry test: -u followed by a colon is not a credential
    "sort -u hosts:a hosts:b",
    "sudo -u www-data id",
    "ssh -o User=deploy host uptime",
]


# test runs the corpus through redact. A positive case passes when its secret is gone and a
# [REDACTED marker is there, a negative case when the line comes back unchanged. Returns the
# exit code.
def test():
    bad = 0
    for text, secret in POSITIVE:
        out = redact(text)
        if secret in out or "[REDACTED" not in out:
            print(f"FAIL positive: {text!r} -> {out!r}")
            bad += 1
    for text in NEGATIVE:
        out = redact(text)
        if out != text:
            print(f"FAIL negative: {text!r} -> {out!r}")
            bad += 1
    print(f"{ENGINE}: {len(POSITIVE)} positive, {len(NEGATIVE)} negative, {bad} failure(s)")
    return 1 if bad else 0


# main: --export-json prints and ends, because build.sh depends on nothing else being printed.
# Otherwise --kql and --write-template do their work, and the corpus is run when --test is
# given or when nothing else was asked for.
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--kql", action="store_true")
    ap.add_argument("--write-template", action="store_true")
    ap.add_argument("--export-json", action="store_true", help="print rules and corpus as JSON for the sensor")
    a = ap.parse_args()
    if a.export_json:
        print(export_json())
        return 0
    if a.kql:
        print(transform_kql())
    if a.write_template:
        p = SENTINEL / "dcr.template.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        for flow in d["properties"]["dataFlows"]:
            flow["transformKql"] = transform_kql()
        p.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
        print(f"wrote transformKql into {p}")
    if a.test or not (a.kql or a.write_template):
        return test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
