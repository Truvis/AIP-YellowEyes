# In auditd's place on real distributions, kit v12 (2026-12-25)

Made with `exec-corpus/distro-lab/run.py --auditd` on the publishers' cloud images that come with auditd running (and centos7, whose kernel the script has to refuse). In each guest auditd gets a buffer of 8,192, `-f 2` and four rules with keys, where its image has the tools for that. Then, as the documentation says it:

- **In its place**: `replace-auditd.sh --show`, which may change nothing, then `replace-auditd.sh`, and a second time. auditd is stopped and not started with the host, the one rule left is `-a never,task`, auditing is on and does not stop the host any more, and what the rules were about has their keys.
- **After a restart**: the same again.
- **`--undo`**: auditd runs with the rules and the failure flag it had, and the sensor beside it.
- **The one line**: `get.sh --replace-auditd`.
- **`--uninstall`**: the sensor is gone and auditd is back.

| Image | auditd there | In its place | After a restart | `--undo` | The one line | `--uninstall` | Checks |
|---|---|---|---|---|---|---|---|
| al2 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| al2023 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| alma10 | without `auditctl`, so without rules | 16 of 16 | 4 of 4 | 6 of 6 | 4 of 4 | 3 of 3 | 38 of 38 |
| alma8 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| alma9 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| centos7 | with rules and `-f 2` | refused, as it has to | 1 of 1 | 1 of 1 | 1 of 1 | 4 of 4 | 15 of 15 |
| fedora44 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| leap156 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| leap160 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| oracle9 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |
| rocky9 | with rules and `-f 2` | 24 of 24 | 9 of 9 | 7 of 7 | 9 of 9 | 4 of 4 | 58 of 58 |

11 images, 575 checks, 0 with a failure.
