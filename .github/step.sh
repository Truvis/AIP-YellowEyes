#!/usr/bin/env bash
# step.sh NAME COMMAND...: one check of the workflow. Runs the command, keeps what it printed in results/NAME.log,
# and puts a line into the summary of the run. When it fails, the end of its output also becomes an annotation,
# so that the reason is on the page of the pull request and not only in a log.
set -uo pipefail
name=$1; shift
mkdir -p results; log=results/$name.log; began=$SECONDS
"$@" 2>&1 | tee "$log"; code=${PIPESTATUS[0]}
last=$(grep -v '^[[:space:]]*$' "$log" | tail -n 1 | tr -d '|`' | cut -c1-200)
[[ -s ${GITHUB_STEP_SUMMARY:-/dev/null} ]] || printf '| Check | Result | Seconds | Last line |\n|---|---|---|---|\n' >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
printf '| %s | %s | %s | %s |\n' "$name" "$([[ $code == 0 ]] && echo ok || echo "**failed ($code)**")" "$((SECONDS - began))" "$last" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
if [[ $code != 0 ]]; then
  # What says FAIL first, then the end. In an annotation % and the ends of lines have to be written like this.
  text=$({ grep -aE '^(\| [^|]+ \| FAIL|FAIL|--- FAIL|panic)' "$log" | head -n 15; echo ...; tail -n 25 "$log"; } | cut -c1-400 | head -c 3800)
  text=${text//%/%25}; text=${text//$'\r'/}; text=${text//$'\n'/%0A}
  echo "::error title=$name (exit code $code)::$text"
fi
exit "$code"
