#!/usr/bin/env python3
"""redaction.py: one list of what a secret looks like on a command line, used three ways.

  python3 redaction.py --test             run the DCR patterns over the positive and negative corpus,
                                          under RE2 (pip install google-re2) when present, else re
  python3 redaction.py --kql              print the DCR transformKql the rules compile to (it also
                                          drops AMA's FilePath column: no information, ~10% of bytes)
  python3 redaction.py --write-template   put that transform into ../dcr.template.json
  python3 redaction.py --export-json      the word lists, the programs, the DCR patterns and the
                                          corpus as JSON, embedded in the sensor

Where to redact: in the sensor first. Anything redacted only by the DCR transform has already
left the host, sat in AMA's local cache and crossed into Azure Monitor; the transform keeps it out
of the workspace (and Sentinel workspaces pay nothing for transformations into Analytics tables),
but it is the second line, not the first.

The two do not work alike. The sensor sees the arguments one by one, so it knows where a value
ends even when there are spaces or quotes in it, and it has a scanner of its own that reads the
lists below (sensor/daemon/redact.go). The transform sees one string, in which the arguments are
joined with spaces, and has regular expressions; they are put together from the same lists. A
secret with a space in it is therefore out of its reach: POSITIVE_ARGS has those cases.

KQL note: Azure Monitor transformations support replace() but not replace_regex(), and the two
take their arguments in different orders: replace(regex, rewrite, text) versus
replace_regex(text, regex, rewrite). Microsoft's Kusto.Language analyzer has both signatures.
"""
import argparse
import json
import pathlib
import shlex
import sys

# RE2 is preferred because it is the engine of the DCR transform, and its dialect is also that
# of Go's regexp, under which the sensor's tests run these patterns. Under Python's own engine
# a pattern could pass that RE2 refuses (a lookahead, a backreference inside the pattern), and
# the mistake would show only at deployment.
try:
    import re2 as rx  # Google RE2: no backtracking, no lookaround, no backreferences in patterns
    ENGINE = "RE2 (google-re2)"
except ImportError:      # pragma: no cover
    import re as rx
    ENGINE = "Python re (install google-re2 to test under RE2)"

SENTINEL = pathlib.Path(__file__).resolve().parent.parent
# COLUMNS are the columns the DCR transform rewrites. MAX_KQL is the most characters Azure
# Monitor takes in one transformation ("Data collection rules" in its list of service limits).
COLUMNS = ["ProcessCommandLine", "InitiatingProcessCommandLine"]
MAX_KQL = 15360

# ---- the lists -------------------------------------------------------------------------
# All in lower case. Upper and lower case are the same everywhere, except in the names of
# programs and in their one-letter flags.

# A name in front of "=" is a secret when one of WORDS is anywhere in it (AWS_SECRET_ACCESS_KEY,
# x_token_2), or when its last part is one of ENDINGS (DB_PASS, MYSQL_PWD). PWD itself is the
# shell's working directory: it counts only when its value does not begin like a path.
WORDS = ["password", "passwd", "passphrase", "secret", "token", "apikey", "api_key", "access_key"]
ENDINGS = ["pass", "pwd"]
# A flag takes a secret when it is one of FLAGS or ends with one of them after a dash
# (--db-password, -vault-token). "-" stands for "_" too.
FLAGS = ["password", "passwd", "passphrase", "pass", "pwd", "storepass", "keypass", "secret", "token",
         "apikey", "api-key", "access-key", "secret-key"]
# Unless its first part is one of SWITCHES: --with-token and --ask-pass take no value, and what
# follows them is something else. The sensor looks at this list. The transform cannot (RE2 has
# no "unless"), so it knows only the flags whose parts in front are in FLAG_PARTS.
SWITCHES = ["no", "ask", "with", "without", "prompt", "show", "print", "get", "list", "read", "use", "is", "has",
            "check", "verify", "require", "force", "allow", "enable", "disable", "generate", "create", "delete",
            "revoke", "rotate", "reset", "renew", "refresh", "save", "store", "skip", "hide"]
FLAG_PARTS = ["access", "admin", "api", "app", "auth", "bearer", "bot", "client", "cluster", "db", "database",
              "ftp", "github", "gitlab", "http", "https", "id", "join", "ldap", "mysql", "new", "old", "pg",
              "postgres", "proxy", "redis", "registry", "root", "secret", "service", "session", "smtp", "sudo",
              "user", "vault"]
# What stands between "Authorization:" and the credential itself.
SCHEMES = ["bearer", "basic", "token", "digest", "negotiate", "ntlm", "apikey", "api-key", "key", "hmac",
           "aws4-hmac-sha256", "bot", "oauth", "jwt", "sso-key"]

# Flags that mean a password in one program and something else in all others (ssh -p is a port,
# mkdir -p has no value), and the programs that run a command line given as an argument.
#   names     the file name of the program, without a version number at its end
#   prefix    names that only begin with one of names are meant as well (mysqldump)
#   switches  one-letter flags without a value, which can stand in front of another in one
#             argument (curl -su user:password)
#   flags     flag -> what its value is. secret: all of it. attached: all of it, and only when it
#             is in the same argument. user: what follows the first colon. source: what follows
#             "pass:", the way OpenSSL names where a passphrase comes from. percent: what follows
#             the first % (smbclient -U user%password). skip: nothing secret, but the next argument
#             is its value.
#   front     only flags in front of the first other argument belong to the program
#   after     the flags are meant only after this word (docker login -p)
#   code      the next argument after a flag that ends with one of these letters is a script;
#             "*": every argument with a space in it is one
#   shell     the script is one for a shell: ; | & and the like end a word there
PROGRAMS = [
    {"names": ["curl"], "prefix": True, "switches": "#012346BGIJLMNORSVZafgijklnpqsv",
     "flags": {"u": "user", "U": "user", "E": "user", "user": "user", "proxy-user": "user", "cert": "user",
               "proxy-cert": "user", "oauth2-bearer": "secret"}},
    {"names": ["mysql", "mariadb", "mariabackup"], "prefix": True, "switches": "ABNqstv", "flags": {"p": "attached"}},
    {"names": ["sshpass"], "switches": "evhV", "flags": {"p": "secret", "f": "skip", "d": "skip", "P": "skip"}, "front": True},
    {"names": ["openssl"], "flags": {"-k": "secret", "-K": "secret", "-hmac": "secret", "-passin": "source", "-passout": "source"}},
    {"names": ["redis-cli"], "flags": {"a": "secret"}},
    {"names": ["docker", "podman"], "after": "login", "flags": {"p": "secret"}},
    {"names": ["ldapsearch", "ldapmodify", "ldapadd", "ldapdelete", "ldapwhoami", "ldapcompare", "ldappasswd"], "flags": {"w": "secret"}},
    {"names": ["mongosh", "mongo", "mongodump", "mongorestore", "mongoexport", "mongoimport"], "flags": {"p": "secret"}},
    {"names": ["sqlcmd", "bcp", "zip", "unzip"], "flags": {"P": "secret"}},
    {"names": ["7z", "7za", "7zr", "rar", "unrar"], "flags": {"p": "attached"}},
    {"names": ["smbclient", "rpcclient", "smbcacls"], "flags": {"U": "percent", "user": "percent"}},
    {"names": ["sh", "bash", "dash", "ash", "ksh", "mksh", "zsh", "fish", "su", "runuser", "script", "flock"], "code": "c", "shell": True},
    {"names": ["ssh"], "code": "*", "shell": True},
    {"names": ["python", "perl", "ruby", "node", "nodejs", "php", "lua"], "code": "ceEr"},
    {"names": ["awk", "gawk", "mawk", "sed", "watch"], "code": "*"},
]
# The word after one of these is the name of something else, not of a program: sudo -u mysql,
# find -name mysql.
NAMING = ["-u", "-U", "-g", "-G", "-o", "-name", "-iname", "-path", "-user", "-group"]

# ---- the patterns of the DCR transform -------------------------------------------------
# V is a secret value: a quoted text, or everything up to the next space, a quote at its end left
# out. What the sensor has replaced is matched first and only by itself, so a second pass over
# "-p[REDACTED];id" does not take ";id" with it. AFTER_FLAG is a value that stands behind a flag
# and a space: the same, unless it is a flag itself (-h, --verbose, or - for standard input).
DONE = r"\[REDACTED\]"
QUOTED = r""""[^"]+"|'[^']+'"""
REST = r"""[^\s'"]*(?:['"]+[^\s'"]+)*"""
V = rf"""(?:{DONE}|{QUOTED}|[^\s'"]{REST})"""
AFTER_FLAG = rf"""(?:{DONE}|{QUOTED}|(?:[^\s'"-]|-[^\s'"-][^\s'"]){REST})"""


# any_of joins words into an alternative. dash is the pattern for a "-" or "_" in them.
def any_of(words, dash="-"):
    return "|".join(w.replace("_", "-").replace("-", dash) for w in words)


FLAG = f"(?:(?:{any_of(FLAG_PARTS)})[-_])*(?:{any_of(FLAGS, '[-_]?')})"
NAME = f"(?:[a-z0-9_]*(?:{any_of(WORDS, '[-_]?')})[a-z0-9_]*|(?:[a-z0-9_]*_)?pass|[a-z0-9_]*_pwd)"
# What makes the user part of an http address look like a token and not like a user's name: longer
# than 20 characters, a capital letter, or a digit with something other than a digit after it.
TOKEN_USER = r"(?:[^/\s:@]{21,}|[^/\s:@]*(?:[A-Z]|[0-9][^/\s:@0-9])[^/\s:@]*)"
CURL = r"""(?s)(\bcurl\b.*?\s(?:-[%s]*%s\s*|--%s(?:=|\s+))["']?[^:\s'"]*:)"""
CURL_SWITCHES = PROGRAMS[0]["switches"]

# (name, guard, pattern, rewrite). guard is a condition in front of the expression: a text that
# has to appear (case-insensitive), for patterns that are only safe in one program's argument
# syntax, or a number, the length a line has to have.
# The order matters where two rules could match the same text: each rule works on the result
# of the ones before it. A rewrite keeps what stood in front of the secret (the group) and puts
# [REDACTED] where the secret was, so the event still shows that a credential was passed, and how.
RULES = [
    ("url-token", None, rf"(https?://){TOKEN_USER}(?::(?:x-oauth-basic)?)?@", r"\1[REDACTED]@"),
    # The password ends at the last @ in front of a slash. Where there is none, it can have a
    # slash in it, unless what follows the colon is a port.
    ("url-credentials", None, r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@\[]*:)(?:[^\s/]+|[0-9]*[^\s/@0-9${<%?#,;][^\s@]*)@", r"\1[REDACTED]@"),
    # The kernel programs capture 4095 bytes of a command line. An address cut off there has lost its @.
    ("url-cut-off", 4000, r"""([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@'"]*:)[^\s@]*[^\s@0-9/][^\s@]*$""", r"\1[REDACTED]"),
    ("authorization-header", None, rf"(?i)(authorization:\s*(?:(?:{any_of(SCHEMES)})\s+)?)" + V, r"\1[REDACTED]"),
    ("secret-header", None, r"(?i)(\b(?:x-[a-z0-9-]*(?:token|key|secret|password)|private-token|api-key):\s*)" + V, r"\1[REDACTED]"),
    ("json-secret", None, rf"""(?i)(["'](?:{NAME}|pwd|authorization)\\?["']\s*:\s*\\?["'])[^"'\\]+""", r"\1[REDACTED]"),
    ("secret-flags", None, rf"""(?i)((?:^|[\s'"])--?{FLAG}\s+)""" + AFTER_FLAG, r"\1[REDACTED]"),
    # "==" and a digit is a version (pip install tokenizers==0.15), not a value.
    ("secret-assignments", None, rf"""(?i)(\b{NAME}=)(?:{DONE}|{QUOTED}|(?:=?[^\s'"=0-9]|[0-9]){REST})""", r"\1[REDACTED]"),
    ("pwd-assignment", None, r"""(?i)(\bpwd=)[^\s'"/$~.`][^\s'"]*""", r"\1[REDACTED]"),
    # -u is a common flag (date -u, sort -u, sudo -u): only curl's "-u user:password" form is meant.
    ("curl-user", "curl", CURL % (CURL_SWITCHES, "u", "user") + V, r"\1[REDACTED]"),
    ("curl-proxy-user", "curl", CURL % (CURL_SWITCHES, "U", "proxy-user") + V, r"\1[REDACTED]"),
    # -p3306:3306 is a port that docker maps, in a line with a container named mysql.
    ("mysql-inline-password", None,
     r"""(?s)(\b(?:mysql|mariadb|mariabackup)[a-z0-9_-]*\s(?:.*?\s)?-[ABNqstv]*p)(?:""" + DONE + r"""|[0-9.:]*[^\s'"0-9.:/-]""" + REST + r"""|[0-9]+(\s|$))""",
     r"\1[REDACTED]\2"),
    ("sshpass", "sshpass", r"(\bsshpass\s+(?:-[evhV]+\s+|-[fdP]\s*\S+\s+)*-[evhV]*p\s*)" + V, r"\1[REDACTED]"),
    ("openssl-key", "openssl", r"(\s-(?:k|K|hmac)\s+|\s-pass(?:in|out)\s+pass:)" + V, r"\1[REDACTED]"),
    ("redis-password", "redis-cli", r"(\bredis-cli\s(?:.*?\s)?-a\s*)" + V, r"\1[REDACTED]"),
    ("docker-login", " login ", r"(\b(?:docker|podman)\s(?:.*?\s)?login\s(?:.*?\s)?-p\s*)" + AFTER_FLAG, r"\1[REDACTED]"),
    ("ldap-password", "ldap", r"(\bldap(?:search|modify|add|delete|whoami|compare|passwd)\s(?:.*?\s)?-w\s*)" + AFTER_FLAG, r"\1[REDACTED]"),
    ("mongo-password", "mongo", r"(\bmongo(?:sh|dump|restore|export|import)?\s(?:.*?\s)?-p\s*)" + AFTER_FLAG, r"\1[REDACTED]"),
    ("capital-p-password", " -p", r"(?s)(\b(?:sqlcmd|bcp|(?:un)?zip)\s(?:.*?\s)?-P\s*)" + AFTER_FLAG, r"\1[REDACTED]"),
    ("7z-password", " -p", r"(\b(?:7z[ar]?|(?:un)?rar)\s(?:.*?\s)?-p)" + V, r"\1[REDACTED]"),
    ("smb-password", "%", r"(\b(?:smbclient|rpcclient|smbcacls)\s(?:.*?\s)?(?:-U\s*|--user[= ])[^\s%]*%)" + V, r"\1[REDACTED]"),
    ("jwt", None, r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "[REDACTED-JWT]"),
    ("aws-access-key-id", None, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED-AWS-KEY-ID]"),
]
# The rules compiled once, for this module's own test.
COMPILED = [(n, g, rx.compile(p), r) for n, g, p, r in RULES]


# redact applies every rule in order: what the DCR transform does to a column. The sensor's
# tests do the same with Go's engine (TestTransformPatterns).
def redact(text):
    for _, guard, pat, rew in COMPILED:
        if guard is None or (len(text) > guard if isinstance(guard, int) else guard in text.lower()):
            text = pat.sub(rew, text)
    return text


# build.sh writes this output to sensor/daemon/redact_rules.json, which the daemon embeds. A
# line of the corpus goes in as it is typed and as the arguments a shell makes of it.
def export_json():
    """Lists, patterns and test corpus for the sensor (sensor/daemon/redact_rules.json)."""
    whole = {
        "words": WORDS, "endings": ENDINGS, "flags": FLAGS, "switches": SWITCHES, "schemes": SCHEMES,
        "programs": PROGRAMS, "naming": NAMING,
        "transform": [{"name": n, "guard": g if isinstance(g, str) else "", "longer": g if isinstance(g, int) else 0,
                       "pattern": p, "rewrite": r} for n, g, p, r in RULES],
        "positive": [{"line": t, "args": shlex.split(t), "secret": s} for t, s in POSITIVE],
        "positive_args": [{"line": t, "args": shlex.split(t), "secret": s} for t, s in POSITIVE_ARGS],
        "negative": [{"line": t, "args": shlex.split(t)} for t in NEGATIVE],
    }
    # One entry of a list per line, so that a change of the lists reads well as a difference.
    return "{\n" + ",\n".join(f' "{k}": [\n' + ",\n".join("  " + json.dumps(e) for e in v) + "\n ]" for k, v in whole.items()) + "\n}"


# kql_str writes a KQL verbatim string literal (@'...'): a backslash stands for itself, which
# regular expressions need, and a single quote is doubled.
def kql_str(s):
    return "@'" + s.replace("'", "''") + "'"


# kql_step is one rule for one column: replace(regex, rewrite, text), inside an iff for a rule
# with a guard. contains ignores case, like the guard test in redact().
def kql_step(col, guard, pat, rew):
    step = f"replace({kql_str(pat)}, {kql_str(rew)}, {col})"
    if guard is None:
        return step
    cond = f"strlen({col}) > {guard}" if isinstance(guard, int) else f"{col} contains {kql_str(guard)}"
    return f"iff({cond}, {step}, {col})"


def transform_kql():
    """One extend per rule, applied in order, so the text grows linearly with the rule count."""
    lines = ["source"]
    for _, guard, pat, rew in RULES:
        lines.append("| extend " + ", ".join(f"{c} = {kql_step(c, guard, pat, rew)}" for c in COLUMNS))
    # AMA writes the log file's path on every record; it is the same few strings forever and
    # about a tenth of the billable bytes (volume_estimate.py), so it is dropped here.
    lines.append("| project-away FilePath")
    return "\n".join(lines)


# Fake credentials only. (command line as typed in a shell, secret that must be gone). The
# sensor has to find them in the arguments and in the line, the transform in the line as typed
# and in the arguments joined with spaces.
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
    # flags
    ("app --db-password hunter2fake", "hunter2fake"),
    ("app --PASSWORD Hunter2fake", "Hunter2fake"),
    ("app --password -hunter2fake", "-hunter2fake"),
    ("gpg --batch --passphrase gpgfake -d f.gpg", "gpgfake"),
    ("keytool -list -keystore ks -storepass ksfake", "ksfake"),
    # names
    ("env MYSQL_PWD=envfake mysql -h db", "envfake"),
    ("env DB_PASS=envfake ./app", "envfake"),
    ("sqlcmd-x 'Server=db;UID=sa;PWD=odbcfake'", "odbcfake"),
    ("GPG_PASSPHRASE=envfake gpg -d f.gpg", "envfake"),
    # programs
    ("curl -uadmin:adminfake https://x.example", "adminfake"),
    ("curl -su admin:adminfake https://x.example", "adminfake"),
    ("curl -fsSLuadmin:adminfake https://x.example", "adminfake"),
    ("curl --user=admin:adminfake https://x.example", "adminfake"),
    ("curl -x proxy:3128 -U u:proxyfake https://x.example", "proxyfake"),
    ("curl --proxy-user u:proxyfake https://x.example", "proxyfake"),
    ("/usr/bin/curl https://x.example -o /tmp/f -u admin:adminfake", "adminfake"),
    ("env A=b curl -u a:adminfake https://x.example", "adminfake"),
    ("mariadb -pMariaFake db", "MariaFake"),
    ("mariadb-dump --all-databases -pMariaFake", "MariaFake"),
    ("sudo -u x mysql -pMyFakePass", "MyFakePass"),
    ("docker exec c mysql -pMyFakePass", "MyFakePass"),
    ("sh -c 'mysql -pMyFakePass'", "MyFakePass"),
    ("sshpass -v -p sshfake ssh admin@host", "sshfake"),
    ("timeout 5 sshpass -p sshfake ssh h", "sshfake"),
    ("openssl enc -aes-256-cbc -k sslfake -in f", "sslfake"),
    ("openssl rsa -in k.pem -passin pass:sslfake", "sslfake"),
    ("openssl genrsa -aes256 -passout pass:sslfake 2048", "sslfake"),
    ("openssl dgst -sha256 -hmac sslfake f", "sslfake"),
    ("redis-cli -h cache -a redisfake ping", "redisfake"),
    ("docker login -u bot -p dockerfake registry.example", "dockerfake"),
    ("ldapsearch -x -D cn=admin,dc=x -w ldapfake -b dc=x", "ldapfake"),
    ("ldapmodify -wldapfake -f x.ldif", "ldapfake"),
    ("mongosh -u admin -p mongofake db", "mongofake"),
    ("mongodump --host h -p mongofake", "mongofake"),
    ("sqlcmd -S db -U sa -P sqlfake -Q 'select 1'", "sqlfake"),
    ("zip -r -P zipfake out.zip /srv", "zipfake"),
    ("7z a -pzipfake out.7z /srv", "zipfake"),
    ("smbclient //fs/share -U 'bob%smbfake' -c ls", "smbfake"),
    ("smbclient --user=bob%smbfake //fs/share", "smbfake"),
    # addresses
    ("redis-cli -u redis://:redisfake@cache:6379/0", "redisfake"),
    ("git clone https://ghp_FAKEFAKEFAKEFAKE@github.com/acme/repo.git", "ghp_FAKEFAKEFAKEFAKE"),
    ("git clone https://TOKEN@github.com/acme/repo.git", "TOKEN"),
    ("git clone https://ghp_FAKEFAKE:x-oauth-basic@github.com/acme/repo.git", "ghp_FAKEFAKE"),
    ("psql postgres://app:Sup3r/S3cret@db/app", "Sup3r/S3cret"),
    ("psql postgres://app:Sup3r@S3cret@db/app", "Sup3r@S3cret"),
    # headers and JSON
    ("curl -H 'Authorization: ApiKey hdrfake' https://x.example", "hdrfake"),
    ("curl -H Authorization:hdrfake https://x.example", "hdrfake"),
    ("curl -H 'X-Vault-Token: s.hdrfake' https://x.example", "s.hdrfake"),
    ("""curl -d '{"user": "bob", "password": "jsonfake"}' https://x.example""", "jsonfake"),
    ("""curl -d '{"user":"bob","api_key":"jsonfake","n":1}' https://x.example""", "jsonfake"),
    ("curl -H 'PRIVATE-TOKEN: hdrfake' https://x.example", "hdrfake"),
]
# The same for lines whose arguments the sensor sees and the transform does not: after the
# shell has taken the quotes away, nothing in the joined line says where the value ends.
POSITIVE_ARGS = [
    ('app --password "correct horse battery"', "horse battery"),
    ('app "--password=correct horse"', "horse"),
    ('env DB_PASSWORD="a bfake" ./app', "bfake"),
    ('docker run -e "DB_PASSWORD=a bfake" image', "bfake"),
    ('sshpass -p "two words" ssh h', "words"),
    ('curl -u "admin:two words" https://x.example', "words"),
    ('mysql "-ptwo words" db', "words"),
    ("""app --password=ab\\"cd\\'ef""", "ef"),
    ("""app --password 'it'"'"'s one'""", "s one"),
    ('curl -H "Authorization: two words" https://x.example', "words"),
    ("app --password --S3cretFake", "--S3cretFake"),
    ("app --ssh_proxy_pass fakepass", "fakepass"),
    ("""sh -c 'mysql -p"two words" db'""", "words"),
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
    "ldapsearch -x -W -b dc=x uid=bob",
    "zip -r out.zip /srv -x '*.pyc'",
    "unzip -p archive.zip file",
    "smbclient -L //fs -U bob",
    "date +%H%M -U",
    "ls 7z -p",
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
    # -p, -u, -k and -a in programs where they are something else
    "ssh -p 22 host",
    "scp -P 22 user@host:/x .",
    "mkdir -p dir",
    "tar -pxf backup.tar",
    "docker run -p 80:80 nginx",
    "docker run -u 1000:1000 -p80:80 img",
    "docker run --name mysql -p3306:3306 img",
    "mysql -h db -P 3306 -u root -p shop",
    "curl -U",
    "ps -u user",
    "ps -p 1",
    "id -u",
    "chown user:group f",
    "chown -R mysql:mysql /var/lib/mysql",
    "grep -k x f",
    "grep -a x f",
    "curl -k https://x.example",
    "openssl req -key file -out csr",
    "openssl rsa -in k.pem -passin file:/etc/pw -passout env:PW",
    "sshpass -f /etc/pw ssh -p 22 host",
    "docker login -u bot --password-stdin registry.example",
    # flags without a value, and a value that is another flag
    "psql --password -h db",
    "app --password --verbose",
    "app --password -",
    "app --password= run",
    "psql --no-password -h db",
    # names
    "env PWD=/srv/app OLDPWD=/ make",
    "bypass=1 make",
    "pip install tokenizers==0.15",
    # addresses
    "git clone https://github.com/a/b",
    "git clone git@github.com:a/b.git",
    "git clone https://bob@bitbucket.example/a/b.git",
    "git clone ssh://git@github.com:22/a/b.git",
    "scp user@host:/x .",
    "psql postgres://host/db",
    "psql postgres://app@host:5432/db",
    "curl http://localhost:8080/path/a@b",
    "npm install --registry http://registry:4873/ @scope/pkg",
    "docker pull registry:5000/a/token-service@sha256:abcdef",
    "curl http://[::1]:8080/a@b",
]


# test runs the corpus through redact, every line as typed and as its arguments joined with
# spaces, which is what the sensor writes. A positive case passes when its secret is gone and a
# [REDACTED marker is there, a negative case when the line comes back unchanged. The transform
# must also fit into what Azure Monitor takes. Returns the exit code.
def test():
    bad = 0
    for typed, secret in POSITIVE:
        for text in (typed, " ".join(shlex.split(typed))):
            out = redact(text)
            if secret in out or "[REDACTED" not in out or redact(out) != out:
                print(f"FAIL positive: {text!r} -> {out!r}")
                bad += 1
    for typed in NEGATIVE:
        for text in (typed, " ".join(shlex.split(typed))):
            out = redact(text)
            if out != text:
                print(f"FAIL negative: {text!r} -> {out!r}")
                bad += 1
    if len(transform_kql()) > MAX_KQL:
        print(f"FAIL the transform has {len(transform_kql())} characters, Azure Monitor takes {MAX_KQL}")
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
    ap.add_argument("--export-json", action="store_true", help="print lists, patterns and corpus as JSON for the sensor")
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
