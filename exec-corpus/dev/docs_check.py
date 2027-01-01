#!/usr/bin/env python3
"""docs_check.py: does what the documentation shows work as shown?

  python3 -I docs_check.py [--kit DIR]        no root; needs PyYAML

  links      every relative link leads to a file of the kit, every anchor to a heading
  settings   every block of configuration (jsonc) passes "yelloweyed --check-config"
  shipping   every setup.sh command makes a complete configuration (setup.sh --print), with made-up
             values for what the text keeps in a file of secrets or leaves to the questions
  options    every option of get.sh, install.sh, setup.sh and yelloweyed in a command is one they know
  shell      every block of commands is valid bash, and every block of YAML is YAML
  words      no em dash; no placeholder left behind
"""
import argparse, glob, json, os, re, shlex, subprocess, sys, tempfile
import yaml
KIT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = ["README.md", "INSTALL.md", "kubernetes/README.md", "shipping/README.md", "shipping/RECEIVERS.md", "sensor/README.md", "sensor/TROUBLESHOOTING.md", "DEPLOY-AND-TEST.md", "exec-corpus/README.md", "SECURITY-AND-PERFORMANCE.md"]
bad, count = [], {}


def say(ok, kind, where, what=""):
    count[kind] = count.get(kind, 0) + 1
    if not ok:
        bad.append(f"{kind}: {where}: {what}"[:400])


def anchor(h):
    """GitHub's rule: lower case, without punctuation, spaces become hyphens."""
    h = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h).strip().lower()
    return re.sub(r"[^\w\- ]", "", h).replace(" ", "-")


def headings(path):
    seen, out = {}, set()
    for h in re.findall(r"(?m)^#{1,6} (.*)$", re.sub(r"(?ms)^```.*?^```", "", open(path, encoding="utf-8").read())):
        a = anchor(h); n = seen.get(a, 0); seen[a] = n + 1
        out.add(a if not n else f"{a}-{n}")
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--kit", default=f"{KIT}/sensor/bin")
    o = a.parse_args()
    d = tempfile.mkdtemp(prefix="yedocs.")
    known = {os.path.basename(f): {x for y in re.findall(r"(?m)^\s+(?:-h\|)?(--[a-z0-9-]+(?:\|--[a-z0-9-]+)*)\)", open(f"{KIT}/{f}").read()) for x in y.split("|")} for f in ("get.sh", "sensor/install.sh", "shipping/setup.sh")}
    usage = subprocess.run([f"{o.kit}/yelloweyed", "--help"], capture_output=True, text=True)
    known["yelloweyed"] = {"-" + x for x in re.findall(r"(?m)^\s+(-[a-z][a-z-]*)", usage.stdout + usage.stderr)}
    secret = f"{d}/secrets.env"
    for f in DOCS + sorted(os.path.relpath(x, KIT) for x in glob.glob(f"{KIT}/REVIEW-V11.md")):
        text = open(f"{KIT}/{f}", encoding="utf-8").read()
        here = os.path.dirname(f"{KIT}/{f}")
        say("\u2014" not in text, "words", f, "an em dash")
        say("@@" not in text, "words", f, re.findall(r"@@[A-Z-]+@@", text))
        prose = re.sub(r"(?ms)^```.*?^```", "", text)
        for t in re.findall(r"\]\(([^)\s]+)\)", prose) + re.findall(r'(?:src|href)="([^"]+)"', prose):
            if re.match(r"[a-z]+:", t):
                continue
            path, _, frag = t.partition("#")
            to = os.path.normpath(os.path.join(here, path)) if path else f"{KIT}/{f}"
            say(os.path.exists(to), "links", f, f"{t}: no such file")
            if frag and to.endswith(".md") and os.path.exists(to):
                say(frag in headings(to), "links", f, f"{t}: no such heading")
        for lang, block in re.findall(r"(?ms)^```(\w*)\n(.*?)^```", text):
            line = text[:text.index(block)].count("\n") + 1
            where = f"{f}:{line}"
            if lang == "jsonc":
                body = block if re.sub(r"(?m)^\s*//.*$", "", block).lstrip().startswith("{") else "{" + block + "}"
                open(f"{d}/c.json", "w").write(body); os.chmod(f"{d}/c.json", 0o600)
                r = subprocess.run([f"{o.kit}/yelloweyed", "--config", f"{d}/c.json", "--check-config"], capture_output=True, text=True)
                say(r.returncode == 0, "settings", where, r.stderr.strip())
            elif lang in ("yaml", "yml"):
                try:
                    list(yaml.safe_load_all(block)); say(True, "shell", where)
                except yaml.YAMLError as e:
                    say(False, "shell", where, e)
            elif lang in ("bash", "sh"):
                r = subprocess.run(["bash", "-n"], input=re.sub(r"<[a-z][^<>\n]*>", "X", block), capture_output=True, text=True)
                say(r.returncode == 0, "shell", where, r.stderr.strip())
        # What is typed: the lines of the shell blocks (with their continuations joined) and the code in the prose.
        typed = [l for lang, block in re.findall(r"(?ms)^```(\w*)\n(.*?)^```", text) if lang in ("bash", "sh", "yaml") for l in re.sub(r"\\\n\s*", " ", block).splitlines()]
        typed += [c for c in (c.replace("\\|", "|") for c in re.findall(r"`([^`\n]+)`", prose)) if re.match(r"(sudo |bash |curl .*|\./|/[\w./-]*/|[\w.-]+/)*(get\.sh|install\.sh|setup\.sh|yelloweyed|ye|D) ", c)]
        for cmd in typed:
            where = f"{f}: {cmd.strip()[:90]}"
            m = re.search(r"(?:^|[ /;|])(get\.sh|install\.sh|setup\.sh|yelloweyed|ye|D)(?=[ \"']|$)(.*)", cmd)
            if not m or cmd.lstrip().startswith("#"):
                continue
            tool, tail = {"D": "setup.sh", "ye": "get.sh"}.get(m[1], m[1]), m[2]
            tail = re.split(r"\s#|&&|\s>|;|\s2>", tail)[0].split('"]')[0].strip().strip("\"'")
            for x in re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", tail):
                say(x in known[tool], "options", where, f"{tool} does not know {x}")
            if tool != "setup.sh" and " --ship " not in f" {tail}":
                continue
            try:
                argv = shlex.split(tail)
            except ValueError as e:
                say(False, "shipping", where, e); continue
            if tool == "get.sh":        # what it hands on to setup.sh
                i = argv.index("--ship"); argv = [argv[i + 1]] + argv[i + 2:]
            argv = [x for x in argv if x not in ("--check", "--print", "...")]
            if not argv or argv[0] in ("--list", "--show", "--status", "--update", "--remove", "--uninstall") or re.search(r"\bNAME\b|DEST", argv[0]):
                continue
            dest = argv[0]
            if not os.path.exists(f"{KIT}/shipping/vector/{dest}.yaml"):
                say(False, "shipping", where, f"no destination {dest}"); continue
            # What the command does not give is what setup.sh asks for, or what the text keeps in the file of secrets.
            head = re.findall(r"(?m)^#: (setting|secret|file) +([A-Z0-9_]+)([?=]?)", open(f"{KIT}/shipping/vector/{dest}.yaml").read())
            given = {x.split("=")[0] for i, x in enumerate(argv) if i and argv[i - 1] == "--set"}
            made = (("_URL", "https://x.example.com"), ("_ENDPOINT", "https://x.example.com"), ("_STRING", "BlobEndpoint=https://x.blob.core.windows.net;SharedAccessSignature=sv=1"), ("_ID", "dcr-1"),
                    ("_ADDRESS", "x.example.com:6514"), ("_BROKERS", "x.example.com:9092"), ("_REGION", "eu-central-1"), ("_FILE", f"{d}/file"), ("_DIR", d))
            open(f"{d}/file", "w").write("x\n"); extra = {"elastic": ["ELASTIC_API_KEY"], "kafka": ["KAFKA_PASSWORD"] * ("KAFKA_USER" in given), "http": ["HTTP_AUTH_VALUE"] * ("HTTP_AUTH_HEADER" in given)}.get(dest, [])
            with open(secret, "w") as fh:
                for k in [k for kind, k, more in head if not more and k not in given] + extra:
                    fh.write(f"{k}={next((v for e, v in made if k.endswith(e)), 'made-up')}\n")
            argv = [re.sub(r"^([A-Z_]+_FILE)=.*", rf"\1={d}/file", x) for i, x in enumerate(argv) if x != "--env-file" and not (i and argv[i - 1] == "--env-file")]
            r = subprocess.run(["bash", f"{KIT}/shipping/setup.sh", "--print", *argv, "--env-file", secret], capture_output=True, text=True, stdin=subprocess.DEVNULL)
            say(r.returncode == 0 and "\nsinks:" in r.stdout and not re.search(r"@[A-Z][A-Z0-9_]+@", r.stdout), "shipping", where, r.stderr.strip())
    for x in bad:
        print("FAIL", x)
    print(", ".join(f"{v} {k}" for k, v in sorted(count.items())) + f": {len(bad)} wrong")
    subprocess.run(["rm", "-rf", d])
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
