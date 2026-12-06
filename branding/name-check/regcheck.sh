#!/usr/bin/env bash
# Asks public package registries whether a package of a given name exists.
#
#   bash branding/name-check/regcheck.sh yelloweye hoiho
#   REGISTRIES="pypi npm crates" bash branding/name-check/regcheck.sh yelloweye     # only these registries
#
# One line of output per name and registry: the HTTP status (200 means a package of that name exists,
# 404 means none does) and, for an existing package, the one-line description the registry returns for it.
# Nothing is installed. The answers are JSON, saved in a new temporary folder that is named at the end, and
# read as data only (python3 -I, which keeps the current folder and the environment out of the module path).
#
# Why this and not a search engine: the registry is the authority on whether its own name is taken. What it
# cannot say is whether a project of that name exists somewhere without a package, so a web search belongs
# beside it (see ../NAME.md).
#
# Registries asked by default: PyPI, npm, crates.io, RubyGems. REGISTRIES narrows that list, for a network
# that is known to refuse one of them: asking a host again that has already refused only adds noise. A
# status of ERR means the request did not get through (no network, or a proxy that refuses the host); that
# is "not checked", never "free".
set -u
if [ "$#" -eq 0 ]; then
  echo "usage: [REGISTRIES=\"pypi npm crates rubygems\"] bash regcheck.sh NAME [NAME ...]" >&2
  exit 2
fi
registries=${REGISTRIES:-"pypi npm crates rubygems"}
for registry in $registries; do
  case $registry in
    pypi | npm | crates | rubygems) ;;
    *)
      echo "unknown registry: $registry (known: pypi npm crates rubygems)" >&2
      exit 2
      ;;
  esac
done
answers=$(mktemp -d)
# crates.io answers only requests that name their sender.
agent='name-collision-check (curl)'
for name in "$@"; do
  # A package name is letters, digits, dot, underscore and hyphen. Anything else would change the address
  # that is asked (a slash or a question mark, for one), so such a name is refused and not sent.
  case $name in
    *[!A-Za-z0-9._-]* | "")
      printf '%-13s %-9s %-4s %s\n' "$name" "-" "SKIP" "not a package name: only letters, digits, dot, underscore, hyphen"
      continue
      ;;
  esac
  for registry in $registries; do
    case $registry in
      pypi) url="https://pypi.org/pypi/$name/json" ;;
      npm) url="https://registry.npmjs.org/$name" ;;
      crates) url="https://crates.io/api/v1/crates/$name" ;;
      rubygems) url="https://rubygems.org/api/v1/gems/$name.json" ;;
    esac
    out="$answers/$registry-$name.json"
    # -m 25: give up after 25 seconds. -w prints only the status; the body goes to the file.
    status=$(curl -sS -m 25 -A "$agent" -o "$out" -w '%{http_code}' "$url" 2>"$answers/curl-error.txt") ||
      status="ERR($(head -c 100 "$answers/curl-error.txt" | tr '\n' ' '))"
    description=""
    if [ "$status" = 200 ]; then
      # Each registry keeps the description under another key; this picks the one line worth showing.
      description=$(
        python3 -I - "$registry" "$out" <<'PY'
import json
import sys

registry, path = sys.argv[1], sys.argv[2]
try:
    with open(path, encoding='utf-8') as handle:
        data = json.load(handle)
except (OSError, ValueError) as error:
    print('unreadable answer:', type(error).__name__)
    raise SystemExit
if registry == 'pypi':
    info = data.get('info', {})
    print((info.get('summary') or '')[:110], '| latest', info.get('version'))
elif registry == 'npm':
    print((data.get('description') or '')[:110], '| modified', (data.get('time', {}).get('modified') or '')[:10])
elif registry == 'crates':
    crate = data.get('crate', {})
    print((crate.get('description') or '').strip().replace('\n', ' ')[:110], '| updated', (crate.get('updated_at') or '')[:10])
else:
    print((data.get('info') or '').replace('\n', ' ')[:110], '| version', data.get('version'))
PY
      )
    fi
    printf '%-13s %-9s %-4s %s\n' "$name" "$registry" "$status" "$description"
  done
done
echo "answers kept in $answers" >&2
