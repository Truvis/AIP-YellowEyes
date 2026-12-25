# Deploy and Test: Yelloweye for Microsoft Sentinel

TachTech Detection Engineering · Runbook · 23 November 2026, last changed 25 December 2026 (kit v12)

**What this deploys.** The Sentinel side of the Linux telemetry design: a custom table (`LinuxSensorEvents_CL`), a data collection rule that has Azure Monitor Agent (AMA) read the sensor's JSON Lines from `/var/log/yelloweye/`, six Defender-shaped workspace functions and a parser for the syslog transport. It also covers testing collection on lab hosts with the exec corpus, building and testing the kit's reference sensor (phase 2b), and the canary for the sensor itself once yelloweye writes the Defender profile.

**What was proven before handover (sandbox, 2026-11-23; the sensor 2026-12-25).**
- The corpus harness restores host state byte for byte in seven modes, including SIGINT and SIGTERM while snoopy was live in `/etc/ld.so.preload`: 37 of 37 checks passed (`exec-corpus/dev/selftest.sh`). Kit v3 also attacks its own tooling as an unprivileged user (pre-planted work directory, symlinks, writable ancestors, noexec mounts, hostile path text, foreign output directories, tampered prebuilt binaries): 29 of 29 refused (`exec-corpus/dev/security-selftest.sh`).
- The rendered REST bodies validate against Microsoft's published API specs: DCR 2023-03-11, Tables and SavedSearches 2025-02-01.
- All KQL parses and type-checks with Microsoft's Kusto.Language analyzer against the table schema. Generated events pass the event contract.
- Each checker caught every one of its deliberately broken inputs: 30 of 30 checks passed (`sentinel/tools/selftest_kit.py`), including the redaction transform's corpus, a function allowlist for DCR transforms and the health queries run as models over synthetic events.
- A stand-in eBPF process sensor wrote contract-valid events that scored 30 of 30 on the corpus.
- The reference sensor in `sensor/` (ref-0.8.0, loader 0.6.0) passed its telemetry acceptance test, the diagnostics, loss, outage, health-query, hardening and lifecycle tests, ran on 35 distribution kernels from 3.10 to 7.3 in an emulator, and was installed with the one-line installer on the cloud images of 23 distribution releases there. The numbers are in `README.md`, "Testing and evidence", and in `exec-corpus/results/v12/`; what was found and fixed is in `REVIEW-V12.md`. Cost, threat model and query design: `REVIEW-V4.md`.
- Kit v8 added comments to every source file and changed no code. Its binaries differ from v7's in line numbers only, and the tests above passed again on them (`REVIEW-V8.md`, sections 2 and 3). Reading the code turned up 17 findings, which kit v10 fixed.
- Kit v9 gave the kit its name, Yelloweye, and changed nothing else: one table renamed every identifier, file, path and message, and the tests above passed again on the renamed build (`REVIEW-V9.md`). A host that ran an earlier sensor and a workspace deployed from an earlier kit each need a step by hand (`REVIEW-V9.md`, section 4).
- Earlier security and performance findings: `SECURITY-AND-PERFORMANCE.md` (kit v3).

**What was not tested.** Nothing was deployed to Azure from the sandbox. Phase 3 is the first live test of the table, the DCR, AMA collection and the functions. Run it in a test workspace.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis] as in the research doc.

---

## Before you start

| Need | Notes |
|---|---|
| Lab VMs | One per distro and kernel you will support (for example RHEL 8 and 9, Ubuntu 22.04 and 24.04, Debian 12, Amazon Linux 2023). Turn Secure Boot on wherever production has it. Azure VMs or Azure Arc-enabled servers. |
| Test workspace | A Log Analytics workspace with Sentinel that is **not** production. The synthetic events stay in it; Log Analytics doesn't delete rows on request. |
| Workstation | Azure CLI logged in (`az login`), Python 3 with `jsonschema`, optional Node.js for the KQL check |
| Rights | Create tables and saved searches in the workspace, data collection rules and associations in its resource group, and VM or Arc extensions on the lab hosts [INFERENCE: commonly Log Analytics Contributor plus Monitoring Contributor; confirm with your RBAC owner] |

Shell notes. Workstation commands are given for bash/zsh (macOS, Linux), fish and PowerShell 7 (Windows) where they differ. Lab-host commands are Linux-only; bash and fish are identical unless a fish line is shown.

---

## Phase 1: Offline checks on your workstation (about 5 minutes)

bash / zsh (macOS, Linux):
```bash
cd yelloweye/sentinel
python3 -m pip install --user jsonschema
npm --prefix tools/kqlcheck install          # optional: enables the KQL check
python3 tools/selftest_kit.py
```

fish: identical to the bash block.

PowerShell 7 (Windows):
```powershell
cd yelloweye\sentinel
py -3 -m pip install --user jsonschema
npm --prefix tools/kqlcheck install
py -3 tools\selftest_kit.py
```

**Pass:** `33 passed, 0 failed`. Without Node.js it prints `SKIP  kqlcheck.js` and reports 29 checks. `redaction.py --test` needs `pip install google-re2` to test under RE2 (it falls back to Python `re`).

---

## Phase 2: Corpus on each lab host (about 10 minutes per host)

This phase answers whether the observers work on each kernel in your fleet, and which kernel features the sensor can rely on.

Copy the corpus. scp works the same from bash, zsh, fish and PowerShell (Windows OpenSSH):
```bash
scp -r yelloweye/exec-corpus <user>@<lab-host>:~/
```

On the lab host (identical in bash and fish). Root runs this kit, so it lives in a root-owned
directory: a copy your account owns would let anything running as you change what root executes
(build.sh warns; `STRICT_KIT=1` makes that fatal). Everything it stages, runs and writes goes under
`/var/lib/exec-corpus` (override with `XC_BASE`), which it creates 0700 and checks every time.
```bash
sudo dnf install -y gcc python3 bpftrace audit strace                   # RHEL, Fedora, Amazon Linux
sudo apt-get install -y gcc libc6-dev python3 bpftrace auditd strace    # Debian, Ubuntu
sudo install -d -o root -g root -m 0755 /opt/exec-corpus
sudo cp -r ~/exec-corpus/. /opt/exec-corpus/
sudo chown -R root:root /opt/exec-corpus
cd /opt/exec-corpus
sudo ./build.sh                     # FROM_SOURCE=1 ignores prebuilt/ and compiles everything
sudo ./dev/selftest.sh              # optional, lab VMs only: proves the harness restores this host's state
sudo ./dev/security-selftest.sh     # optional, lab VMs only: proves the tooling refuses unsafe paths
sudo ./harness.sh
sudo ./uring-check.sh
sudo ./sensor-security/run.sh       # optional: TOCTOU, argv spoofing, capability and unit checks
uname -r; ls -l /sys/kernel/btf/vmlinux; cat /sys/kernel/security/lsm; cat /sys/kernel/security/lockdown
```

**Pass, per host:**
- `/var/lib/exec-corpus/out/results.md` shows eBPF `sched_process_exec` equal to the "run" count (30 unless rows say `not run`). auditd shows the same, if auditd runs there.
- `uring-check.sh` shows the syscall-entry hook MISSED for both io_uring rows, while the TCP-stack tracepoint and fanotify show `seen`. fanotify file names need kernel 5.9 or later.
- Record per kernel (`exec-corpus/results/v12/kernel-lab.md` has the answers for 35 distribution kernels): BTF present (CO-RE works without BTFHub), `bpf` in the LSM list (BPF LSM hooks usable), lockdown mode. This decides the file module's hook path in section 5.2 of the research doc.

**If eBPF shows `n/a`:** read `/var/lib/exec-corpus/out/bpftrace.err`. Kernel too old, no BTF, or lockdown in confidentiality mode means this host class gets the sensor's own fallback (`--fallback`: processes, credentials, logons) or needs auditd as a provider.

---

## Phase 2b: Reference sensor on a lab host (about 20 minutes)

This phase answers whether the kit's reference sensor logs every event type correctly on this kernel, what it loses under pressure, and whether the health queries would notice. Lab VMs only: the tests run as root, load BPF programs and flood the host with file events for a few seconds.

Copy the whole kit this time; the tests need `sensor/`, `sentinel/` and `exec-corpus/` side by side. scp is the same from bash, zsh, fish and PowerShell:
```bash
scp -r yelloweye <user>@<lab-host>:~/
```

On the lab host (identical in bash and fish):
```bash
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev libzstd-dev gcc golang python3     # Debian, Ubuntu
sudo dnf install -y clang llvm libbpf-devel libbpf-static elfutils-libelf-devel zlib-devel gcc golang python3   # RHEL, Fedora
sudo pacman -S --needed clang llvm libbpf libelf zlib zstd gcc go python                                # Arch, CachyOS
sudo install -d -o root -g root -m 0755 /opt/yelloweye
sudo cp -r ~/yelloweye/. /opt/yelloweye/
sudo chown -R root:root /opt/yelloweye
cd /opt/yelloweye/sensor
sudo ./build.sh
sudo ./bin/yelloweyed --doctor
cd /opt/yelloweye/exec-corpus
sudo ./sensor-security/sensor-diagnostics.sh
sudo ./telemetry/run.sh
sudo env SENSOR_ARGS=--verify-entry ./telemetry/run.sh
sudo useradd --system --shell /usr/sbin/nologin yelloweye
sudo env SENSOR_USER=yelloweye ./telemetry/run.sh
sudo ./telemetry/stress.sh
sudo ./telemetry/outage.sh
sudo ./telemetry/health.sh
sudo ./sensor-security/sensor-hardening.sh
sudo ./sensor-security/sensor-lifecycle.sh
sudo ./sensor-security/sensor-systemd.sh      # needs the systemd package; starts a systemd of its own in namespaces
sudo ./telemetry/receivers.sh                 # needs rsyslog or syslog-ng installed; uses a configuration of its own
```

If a sensor is already running on the host, stop it first (`sudo systemctl stop yelloweyed`). `health.sh`, `sensor-hardening.sh`, `sensor-lifecycle.sh`, `sensor-diagnostics.sh` and `sensor-systemd.sh` read and count the sensor's kernel objects, or require that nothing is left running, and refuse to run next to another instance; the other tests print a note and run, and the other instance logs their floods too.

The Arch package names are [ASSUMPTION: usual repository names; not tested]. `sensor/bin/` already holds the x86_64 binaries the kit was tested with (`sha256sum -c SHA256SUMS` inside it), so `build.sh` can be skipped for a first look; rebuild before relying on them. `useradd` fails harmlessly if the account exists. `liburing-dev` (or `liburing`) adds the io_uring activities.

**Pass, per host:**
- `yelloweyed --doctor` ends with `result: ready` and exit code 0, with one `ok    live test:` line per module. Exit code 3 with a `WARN  kernel programs` line means this kernel cannot run every program: the sensor will start without them and say so (`sensor/README.md`, "Which kernels"). Keep that output; on a kernel the kit was not run on it is the most useful thing to send back. Anything else: `sensor/TROUBLESHOOTING.md`.
- `sensor-diagnostics.sh`: `Failures: 0`. It stages every way the sensor can fail to start (no privilege, no BTF, too few descriptors, bad arguments), forces each kernel program out in turn, closes and stalls the sensor's log, and sends it every signal systemd would. Rows it cannot stage on a host are SKIPPED with the reason. On a kernel that already runs degraded, the rows that expect a full sensor fail, and that is information, not a defect of the host.
- Each `run.sh` ends with `FAIL | 0` in `/var/lib/exec-corpus/telemetry/telemetry-results.md`. KNOWN GAP, KNOWN PHANTOM and RACE LOST rows are the documented limits of hooking syscalls (`REVIEW-V4.md` section 2.3); their counts vary from run to run. On a kernel that runs the sensor degraded, expectations for the event types it declared missing are scored `MODULE OFF` instead of failing, and the whole-run check "missing modules and event types are exactly what the missing programs imply" must pass.
- `stress.sh`: every row PASS. The line to read is "written + lost = done". The last row states a limit, not a success: the rate limit is per process, so the 40 processes of the swarm run get 40 allowances (`REVIEW-V5.md` section 4.1).
- On a kernel that refuses the two UDP programs (some virtual machine monitors build theirs that way) `health.sh`, `sensor-diagnostics.sh` and `sensor-systemd.sh` switch UDP events off for the test and say so in a line.
- `outage.sh`: `53 checks: 53 pass, 0 fail`. It runs the sensor against a syslog receiver that stalls, restarts, comes up late, hangs or refuses, over a unix socket, TCP and UDP. In every scenario the files must be complete and the heartbeat on time; the detail column shows how many syslog messages were lost and how many of those the sensor counted.
- `health.sh`: `0 fail`. Two rows are BLIND by design.
- `sensor-hardening.sh`: `Failures: 0`. The unit checks need `strace` and `systemd-analyze`.
- `sensor-systemd.sh`: `Failures: 0`. It installs the sensor with `install.sh` under a systemd started for the test (PID 1 of fresh namespaces, on a copy-on-write view of the host's root: nothing on the host changes) and checks the unit for real: notify and watchdog, capabilities, restart rules, journald failing under it, the filter and the capabilities of older systemd releases, the syslog paths. On a host whose own init is systemd this is still a second, private systemd. Rows that need rsyslog are SKIPPED without it.
- `receivers.sh`: `0 fail`. The sensor's syslog output through the rsyslog or syslog-ng installed on the host, each started with a configuration of its own, over a unix socket, UDP and TCP. The INFO rows are the ones to read: how much of a burst arrived over UDP, and what a receiver makes of a format it is not set up for.
- `sensor-lifecycle.sh`: `5 checks: 5 pass, 0 fail`. 40 rounds of starting the sensor and ending it at a random moment in a random way, then a 60 s soak. `SEED=<n>` repeats a run, `ROUNDS` and `SOAK` change its length; `sudo env SOAK=300 ./sensor-security/sensor-lifecycle.sh` is worth one run per kernel.

**If the sensor does not start:** `sudo ./bin/yelloweyed --doctor` names the cause and the fix; the exit code of `yelloweyed` itself says which kind it is (10 privilege, 11 no BTF, 12 the kernel lacks a feature, 13 the verifier, 64 a mistake in the arguments or the configuration file; 2 is a crash, and the unit restarts it). `sensor/TROUBLESHOOTING.md` goes through them with the exact messages. To check a kernel before you have a host of it at hand, copy its `/sys/kernel/btf/vmlinux` and run `sudo ./bin/ye-kern --check-btf FILE` (section 5 of that guide).

The doctor and the installer also run from a kit you unpacked as yourself and started with `sudo`: the programs are then yours, not root's, and both tools say so in a line (`REVIEW-V6.md`, finding 8). The tests above want the root-owned copy made at the start of this phase.

What the sensor logs, and in which form, is decided by `/etc/yelloweye/yelloweyed.json`, which the installer puts there with the default profile (`README.md`, "Configuration"). Decide on the profile, the filters and the shape of the output before the table in phase 3 is deployed: the DCR streams the Defender form.

To try it as a service, in `sensor/`: `sudo ./install.sh --dry-run` checks the host and says what it would do; `sudo ./install.sh --enable` installs, starts the service and checks that it came up, or tells you why it did not. Then `journalctl -u yelloweyed`, `sudo tail -f /var/log/yelloweye/events-*.json`, and `sudo /usr/local/libexec/yelloweye/yelloweyed --doctor`, which with the service running tests that one end to end. Remove with `sudo ./install.sh --uninstall`. The unit and the installer were run under systemd 255 in namespaces, and against stand-ins for older releases, not on a machine with systemd as its init. The unit keeps restarting the sensor after failures that may pass (`StartLimitIntervalSec=0`, one attempt every 5 s) and stops for the ones that cannot (exit codes 2 and 10 to 13), so a host that cannot run the sensor ends as a failed unit with the reason in the journal and in the last heartbeat. [INFERENCE: from the unit's settings; https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html]

---

## Phase 3: Ingestion path in a test workspace, with synthetic events (about 30 minutes)

This proves the table, DCR, AMA, permissions and functions before the sensor exists.

### 3.1 Render and check the request bodies

bash / zsh:
```bash
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build
python3 tools/check_bodies.py build
```

fish: identical to the bash block.

PowerShell 7:
```powershell
py -3 tools\deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build
py -3 tools\check_bodies.py build
```

**Pass:** `0 problem(s)`. Review `build/*.body.json` before deploying. Add `--dce-id <resource-id>` only if you use Azure Monitor Private Link. [VERIFIED: [AMA JSON logs](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/data-collection-log-json) lists a DCE as needed for Private Link]

### 3.2 Deploy the table, DCR and functions

Run the same command with `--deploy` (any shell; `py -3` on Windows):
```bash
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build --deploy
```

It creates, in this order:
1. The table, with a REST PUT to the Tables API, as Microsoft's JSON-logs doc does it.
2. The DCR.
3. The seven functions (six Defender-shaped views and `LinuxSensorEventsSyslog`).

All are PUTs, so re-running is safe. Note the DCR ID it prints. [VERIFIED: [AMA JSON logs](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-log-json) requires the table before the DCR]

Retention is not set in `table.json`, so the table inherits the workspace default. To set it explicitly, add `"retentionInDays"` (4 to 730) and `"totalRetentionInDays"` (4 to 4383) under `properties` and re-run. The 2025-02-01 spec describes `-1` as "use the default" but its schema minimum is 4, so the kit leaves both out rather than send `-1`. [VERIFIED: Tables 2025-02-01 spec in `tools/specs/`]

### 3.3 Install AMA and associate each lab host

These commands are identical in bash, zsh, fish and PowerShell; use one line.

Azure VM [VERIFIED: [AMA install doc source](https://github.com/MicrosoftDocs/azure-monitor-docs/blob/main/articles/azure-monitor/agents/azure-monitor-agent-manage.md)]:
```bash
az vm extension set --name AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor --ids <vm-resource-id> --enable-auto-upgrade true
```

Azure Arc-enabled server [VERIFIED: same source]:
```bash
az connectedmachine extension create --name AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor --type AzureMonitorLinuxAgent --machine-name <arc-server-name> --resource-group <rg> --location <arc-server-region> --enable-auto-upgrade true
```

Associate the host with the DCR [VERIFIED: [az monitor data-collection rule association create](https://learn.microsoft.com/en-us/cli/azure/monitor/data-collection/rule/association)]:
```bash
az monitor data-collection rule association create --name linux-sensor --rule-id <dcr-id> --resource <vm-or-arc-resource-id>
```

### 3.4 Prepare the host so AMA can read the files, and nobody else can

AMA does not read files as root. Its `mdsd` service runs as a dedicated `azuremonitoragent` account. [VERIFIED: [AMA manage doc](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-manage)] Guidance outside Microsoft's docs says file collection runs as `syslog`. [INFERENCE: community source, not Microsoft docs; check on the host] Give read access to a dedicated group holding only AMA's accounts.

bash:
```bash
sudo groupadd --system yelloweye-logreaders
ps -o user=,comm= -C mdsd,fluent-bit,amacoreagent | sort -u     # which accounts AMA really runs as here
for u in azuremonitoragent syslog; do id "$u" >/dev/null 2>&1 && sudo usermod -aG yelloweye-logreaders "$u"; done
sudo install -d -m 0750 -o root -g yelloweye-logreaders /var/log/yelloweye
command -v restorecon >/dev/null && sudo restorecon -Rv /var/log/yelloweye       # SELinux hosts
sudo systemctl restart azuremonitoragent                                         # new group membership applies to new processes
```

fish (the two lines that differ):
```fish
for u in azuremonitoragent syslog; id $u >/dev/null 2>&1; and sudo usermod -aG yelloweye-logreaders $u; end
command -v restorecon >/dev/null; and sudo restorecon -Rv /var/log/yelloweye
```

The kit's generator and the stand-in sensor write the directory as 0750 and files as 0640, owned by root with this group. This was tested in the sandbox: a group member could read the files and an unrelated local user got "Permission denied". [VERIFIED: sandbox] The service name `azuremonitoragent` for the restart is [INFERENCE: from community troubleshooting guides; check with `systemctl list-units | grep -i azuremonitor`].

### 3.5 Generate synthetic events on the host

Copy `yelloweye/sentinel` to your home directory on the host (scp as in Phase 2), then put
it somewhere root-owned before root runs it. Running root's tools from `/tmp` is how kit v2's
corpus became a local privilege escalation: another user can create the directory first.
Identical in bash and fish:
```bash
sudo install -d -o root -g root -m 0755 /opt/yelloweye
sudo cp -r ~/sentinel /opt/yelloweye/
sudo chown -R root:root /opt/yelloweye
sudo python3 -I /opt/yelloweye/sentinel/tools/gen_events.py --dir /var/log/yelloweye --hosts 2 --rounds 3 --group yelloweye-logreaders --gap --fake-secret
sudo python3 -I /opt/yelloweye/sentinel/tools/validate_events.py /var/log/yelloweye
sudo -u azuremonitoragent sh -c 'head -c 200 /var/log/yelloweye/events-*.json'   # AMA's account can read it
```

The glob is quoted inside `sh -c` on purpose. The directory is 0750, so your own shell can't list it and would pass the `*` through unexpanded. AMA's account can list it.

The generator prints how many events it appended: 24 per host per round, so 144 for this command. Each event carries `SensorVersion = "synthetic-1"` and only documentation IP ranges. `--gap` skips 3 ReportIds per host per round on purpose, to exercise the gap query.

### 3.6 Verify in Sentinel (Logs blade)

Run `sentinel/queries/smoke-test.kql`, then the checks below.

| Check | Query | Pass |
|---|---|---|
| Rows arrived | `smoke-test.kql` | Total rows for `synthetic-1` equal the generator's count; `MaxIngestDelay` within your tolerance [INFERENCE: minutes are typical for AMA] |
| Column types | `LinuxSensorEvents_CL \| getschema` | Types match `table.json` (long, int, bool, datetime, string) |
| Functions | `LinuxDeviceProcessEvents \| take 10`, `LinuxDeviceTimeline("lab-sensor-01", 1d)` | Rows with Defender column names; the timeline reads as one session |
| Redaction | `LinuxSensorEvents_CL \| where SensorVersion == "synthetic-1" \| summarize Redacted = countif(ProcessCommandLine has "REDACTED"), Leaked = countif(ProcessCommandLine has "NotARealSecret123" or InitiatingProcessCommandLine has "NotARealSecret123")` | `Redacted` = 6 (one curl per host per round for the command above), `Leaked` = 0 |
| No FilePath | `LinuxSensorEvents_CL \| summarize countif(isnotempty(FilePath))` | 0: the transform drops AMA's FilePath |
| Gap detection | `reportid-gaps.kql`, at least 20 minutes after generation (the query leaves out the newest 15 minutes) | `MissingEvents` = 3 × rounds per synthetic host (9 for the command above) |
| Silence | `sensor-silence.kql`, 15 minutes after the rows arrived | The synthetic hosts appear, `LastReason` = interval |
| Health view | `sensor-health.kql`, within an hour of generation | One row per synthetic host, `Attention` empty, `SelfCheck` = file:ok |
| Integrity and loss | `sensor-integrity.kql`, `sensor-loss.kql` | No rows: the synthetic events contain no `SensorDropped` |
| Agent health | on the host: `sudo tail -n 50 /var/opt/microsoft/azuremonitoragent/log/mdsd.err` | No errors about the JSON source [VERIFIED: log path, [AMA troubleshooting](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-troubleshoot-linux-vm)] |

**If nothing arrives:**
1. Confirm the association exists for the host.
2. Run `sudo -u <ama account> sh -c 'head /var/log/yelloweye/events-*.json'` to check AMA's account can read the file.
3. Confirm the file name matches `events-*.json` and the lines are single-line JSON (`sudo python3 -I /opt/yelloweye/sentinel/tools/validate_events.py /var/log/yelloweye`).
4. Read `mdsd.err`.

**If rows arrive with empty columns:** the JSON property names or types don't match the table. `validate_events.py` catches both.

### 3.7 Optional: the syslog transport

The sensor can also send every event as a syslog message carrying the same JSON (`--syslog`). Use it where a syslog pipeline to Sentinel already exists and a second file-collection rule is unwanted. Files remain the transport without loss; see the limits below.

1. Sensor: add `--syslog` with a target to its command line (in the unit: `ExecStart=`). Messages go out as facility `local0`, level info, tag `yelloweye`, in the traditional format (RFC 3164) that rsyslog and syslog-ng read as installed. Three targets, best first for volume: a socket rsyslog reads itself (`unixgram:/run/yelloweye-syslog.sock`, one `imuxsock` input line in rsyslog), `tcp:127.0.0.1:PORT` to a local listener (the unit's network sandbox must be opened for localhost), or `unixgram:/dev/log`, which on a systemd host is journald (fine for a quiet host on Debian and Ubuntu; on RHEL use one of the first two). `sensor/TROUBLESHOOTING.md`, section 6, has each set-up. `/dev/log` is reachable inside the unit's sandbox. [VERIFIED: sandbox, `exec-corpus/results/v7/sensor-systemd.md`, the syslog rows]
2. DCR: add a Linux Syslog data source for facility `local0` with minimum level Info to a rule associated with the host. Facility and level are chosen per data source. [VERIFIED: [syslog collection with AMA](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog)] The kit's DCR template covers the file transport only.
3. Query: `LinuxSensorEventsSyslog(1d)` returns the same 50 columns and types as `LinuxSensorEvents_CL`, and `CollectorTime`. In any query of the kit, replace `LinuxSensorEvents_CL | where TimeGenerated > ago(1d)` with `LinuxSensorEventsSyslog(1d)`. For `sensor-silence.kql` and `sensor-integrity.kql`, which decide on arrival time, also replace `ingestion_time()` with `CollectorTime`: the Syslog table's own `TimeGenerated`. [INFERENCE: that column is set by the collector, per the same page]
4. Check: `LinuxSensorEventsSyslog(1h) | summarize count() by ActionType`, and with both transports on, compare the counts with the table's.

Limits to know before relying on it:
- Any local user can write a message with the tag `yelloweye` to `/dev/log` or to a world-writable rsyslog socket. Events that arrive through syslog can therefore be forged by anyone on the host, heartbeats included; the events file can be written by root only. Do not build detections that matter on this transport alone. [INFERENCE: from how local syslog works]
- Log Analytics removes semicolons from syslog messages. The sensor escapes them as `\u003b` and the function's `parse_json` restores them, so command lines arrive intact. [VERIFIED: same page; sandbox for the escaping]
- What arrives depends on the road, and was measured with real receivers and a real journald (`exec-corpus/results/v7/receivers.md`, `receivers-syslog-ng.md`, `sensor-systemd.md`): over a unix socket of the receiver's own and over TCP, nothing was missing that the sensor had not counted. Over UDP more than half of a 20,000-event burst never arrived and the sensor's count stayed 0. Through `/dev/log` the message passes journald, and what rsyslog gets then depends on the distribution. Debian and Ubuntu: journald hands it on without waiting, through a queue of 512 messages (a burst of 60,086 events lost 2,296 on the way, and 13,055 where the queue was the kernel's 10, as in a container). RHEL: rsyslog reads the journal, which holds only what journald's limit kept, and has a limit of its own, 20,000 messages in 10 minutes (staged, 19,987 of 62,998 arrived). The sensor's count stayed 0 throughout; only journald's and rsyslog's own logs say what they dropped. [VERIFIED: sandbox, systemd 255 and rsyslog 8.2312; RHEL's set-up was staged with Ubuntu's rsyslog and not run on RHEL]
- journald's limit per service is `RateLimitBurst=10000` per 30 seconds, scaled by the free space its journal may use. `LogRateLimitIntervalSec=0` in the unit does not lift it, although this guide said so until kit v6: systemd reads 0 there as "not set". `LogRateLimitBurst=1000000000` does. [VERIFIED: sandbox; [systemd 255, `unit_export_log_ratelimit_interval`](https://raw.githubusercontent.com/systemd/systemd/v255/src/core/unit.c)] This limit applies to journald's copy. Where journald hands messages on to rsyslog (Debian, Ubuntu) it does not apply to those; where rsyslog reads the journal (RHEL) it decides what rsyslog can see at all.
- rsyslog cuts messages at 8 KiB by default (measured). The sensor keeps each message under 8,000 bytes by shortening long columns and counts how often (`SyslogShortened` in the heartbeat).
- A syslog-ng `network()` source reads the RFC 5424 header only with `flags(syslog-protocol)`; without it every message is filed under the program name `1`. That header was the default for `udp:` and `tcp:` targets until kit v6. The default is now the traditional header; `--syslog-format rfc5424` selects the other. [VERIFIED: sandbox, `receivers-syslog-ng-before-fix.md`]
- The sensor never waits for the receiver and starts without it (since v5). A receiver that stalls or restarts costs syslog messages, never file output. What was not sent is counted in the heartbeat's `OutputErrors`; that count is exact for what the sensor could not hand over and a lower bound for what the receiver lost after taking it. `SyslogReconnects` above zero says the connection broke. [VERIFIED: sandbox, `exec-corpus/results/v5/syslog-outage.md`] The check that sees every loss is `reportid-gaps.kql` through the parser.
- `--syslog-queue` (default 4,096 messages) is how much of an outage is bridged before messages are dropped. At 100 events a second the default covers about 40 seconds. [INFERENCE: arithmetic]
- Azure Monitor Agent itself was not part of any test. The receivers forwarded with the configuration the agent installs for them, to a listener in its place, and every message arrived there as the same JSON object. What the agent does with it is Phase 3's to show.

---

## Phase 4: Sensor canary (once yelloweye writes the Defender profile)

**In CI, per kernel in the Phase 2 matrix:**
- Run `exec-corpus/harness.sh` with `SENSOR_GLOB='/var/log/yelloweye/events-*.json'`. The "your sensor" column must equal the run count (30). `validate_events.py` must also show no warnings about relative `ExecPath`: T26 (`execveat` with a relative path) is the case that catches a sensor reporting `bprm->filename` instead of the resolved file.
- Then run `validate_events.py` over the sensor's output. It must report 0 errors.
- When the file and network modules land, add their io_uring cases from `uring-check.sh` as pass/fail rows.

**Canary, 2 hosts per distro, for 72 hours:**
1. Install the sensor package (systemd). A `SensorHeartbeat` shows up in `smoke-test.kql` within 5 minutes.
2. Run the corpus on the host with `SENSOR_GLOB`. Then confirm in Sentinel: `LinuxDeviceProcessEvents | where ProcessCommandLine has "MARK-T"` returns 30 rows per run.
3. Soak:
   - `SensorDropped` stays at 0;
   - `reportid-gaps.kql` stays empty;
   - `mdsd.err` stays clean;
   - sensor CPU and memory stay within budget;
   - `dmesg` shows no BPF or kernel warnings;
   - record daily volume per host for cost.
4. Kill test: `sudo systemctl stop yelloweye` (`yelloweyed` for the reference sensor). The host shows up in `sensor-silence.kql` about 15 minutes after its last heartbeat arrived, with `LastReason` = stop. Repeat with `sudo systemctl kill -s KILL`: `LastReason` is then interval.
5. Tamper test: delete a few lines from the current events file before AMA reads it. `reportid-gaps.kql` flags the hole.
6. Rollback drill: `sudo systemctl disable --now yelloweye`, then remove the package. The DCR association can stay.

---

## Phase 5: Rollout

- Roll out in rings: canary, then 10% per distro, then everything. Promote a ring only when it shows 0 validator errors, 0 gaps, the CPU budget held, and no kernel warnings.
- Turn `sensor-silence.kql`, `sensor-integrity.kql` and `reportid-gaps.kql` into scheduled analytics rules before the first production ring. `sentinel/queries/ADS-sensor-health.md` has the strategy, test results, blind spots and tuning for the first two.
- Plan per table: keep the process table on Analytics for detections. Estimate first with `sentinel/tools/volume_estimate.py` on canary output. If file events dominate and are only hunted, split them with a second dataFlow into a table on the Basic plan, which keeps the columns. The Auxiliary plan is cheaper, but with AMA file collection its table may only have `TimeGenerated` and `RawData`, so every column would be parsed at query time. [VERIFIED: [Auxiliary with AMA](https://learn.microsoft.com/en-gb/azure/azure-monitor/logs/create-custom-table-auxiliary)] [INFERENCE: the split itself is a cost decision]
- At fleet scale, associate the DCR through Azure Policy rather than per host. [ASSUMPTION: confirm the built-in policy definitions in your tenant]

---

## Kit contents

| Path | What it is |
|---|---|
| `INSTALL.md` | What a host needs, the one-line installer and its options, updating, many hosts, hosts without internet or without systemd, containers, uninstalling |
| `get.sh` | The one-line installer |
| `shipping/` | Sending the events on: destinations, templates, the shipper's unit, configurations for other agents, SQL for what lands in a bucket; see its README |
| `REVIEW-V12.md` | Kit v12: in the place of auditd, everything on by default, four reviews and what they found, what it costs next to auditd |
| `REVIEW-V11.md` | Kit v11: the installer, shipping, every combination of settings, 23 distributions, and what all of that found in the sensor |
| `REVIEW-V10.md` | Kit v10: 35 kernels, two independent security reviews and their 30 findings, new event types, the configuration file, cost, and what was not tested |
| `REVIEW-V9.md` | Kit v9: the rename to Yelloweye, the proof that nothing else changed, the tests run again, and what a host or a workspace set up from v8 has to change |
| `REVIEW-V8.md` | Kit v8: comments in every source file, the proof that no code changed, 17 findings from reading every line (fixed in v10) |
| `COMMENTING.md` | What a comment in the kit says, where there are none on purpose, and how to check that a change touched comments only |
| `REVIEW-V7.md` | Kit v7: the unit under a real systemd, older systemd releases, containers, real syslog receivers, 46 kernels |
| `REVIEW-V6.md` | Kit v6: a further bug and security check, compatibility fallbacks, diagnostics |
| `sensor/TROUBLESHOOTING.md` | Symptom, cause and fix for the reference sensor, from faults provoked on the test VM |
| `REVIEW-V5.md` | Kit v5: bug and security checks, what was fixed, what stays open |
| `REVIEW-V4.md` | Kit v4: performance, security and telemetry review of the reference sensor |
| `sensor/` | Reference sensor: kernel programs, loader, daemon, unit, installer, tests; see its README |
| `exec-corpus/` | Corpus, host-safe harness, io_uring check, selftest, stand-in sensor; see its README |
| `exec-corpus/telemetry/` | Acceptance test for a sensor's output (`run.sh`), loss accounting (`stress.sh`), syslog outages (`outage.sh`), real syslog receivers (`receivers.sh`), health queries (`health.sh`) |
| `exec-corpus/sensor-security/` | Design tests, `sensor-hardening.sh`, `sensor-lifecycle.sh`, `sensor-diagnostics.sh` and `sensor-systemd.sh` for the reference sensor |
| `exec-corpus/dev/` | The tools that test the tests: planted bugs for the scorers, the query models and the diagnostics test, the installer's self-test, and two build guards (`bpf_floors.py`, `btf_tracepoints.py`) |
| `exec-corpus/kernel-lab/` | Boots the kernels of real distributions in an emulator and runs the acceptance test in each; needs no root |
| `exec-corpus/distro-lab/` | Runs the one-line installer on the cloud images of real distributions in an emulator |
| `exec-corpus/auditd/` | The same acts under auditd and under the sensor, compared rule by rule |
| `exec-corpus/config-matrix/`, `exec-corpus/shipping/` | Every combination of the settings, and every destination of the shipper |
| `exec-corpus/results/v12/`, `v11/`, `v10/`, `v9/`, `v8/`, `v7/`, `v6/`, `v5/`, `v4/` | Results quoted in `REVIEW-V12.md`, `REVIEW-V11.md`, `REVIEW-V10.md`, `REVIEW-V9.md`, `REVIEW-V8.md`, `REVIEW-V7.md`, `REVIEW-V6.md`, `REVIEW-V5.md` and `REVIEW-V4.md`. Those of v8 and earlier are kept as the tests wrote them, under the kit's old names |
| `branding/` | The name and the logo: SVG and PNG files, the tools that draw and check them, and how the name was picked |
| `sentinel/table.json` | Table definition; the single source of truth for columns |
| `sentinel/contract.json` | Required fields per ActionType |
| `sentinel/dcr.template.json` | DCR; `deploy.py` fills columns, workspace and region |
| `sentinel/functions/*.kql` | `LinuxDeviceProcessEvents`, `LinuxDeviceFileEvents`, `LinuxDeviceNetworkEvents`, `LinuxDeviceLogonEvents`, `LinuxDeviceEvents`, `LinuxDeviceTimeline(device, lookback)`, `LinuxSensorEventsSyslog(lookback)` |
| `sentinel/queries/*.kql` | Smoke test, MDE + sensor union, and the health set: ReportId gaps (and locate), sensor silence, integrity, loss, rate-limited processes, health summary, and which configuration each host runs |
| `sentinel/queries/ADS-sensor-health.md` | The silence and integrity analytics in ADS form |
| `sentinel/tools/query_model.py` | The health queries and the syslog parser as Python, so their logic can be tested without a workspace |
| `sentinel/tools/gen_syslog_parser.py` | Generates `LinuxSensorEventsSyslog.kql` from `table.json` |
| `sentinel/tools/deploy.py` | Render or deploy (az rest) |
| `sentinel/tools/check_bodies.py` | Validate bodies against the vendored Microsoft REST specs plus cross-checks |
| `sentinel/tools/validate_events.py` | Event-contract validator for sensor output |
| `sentinel/tools/gen_events.py` | Synthetic events |
| `sentinel/queries/hunting/` | Thirteen hunting queries, each with its ATT&CK technique, its source, what it needs and what it misses |
| `sentinel/tools/kqlcheck/` | KQL parse and type check (`kqlcheck.js`), a runner that executes the queries over JSON events without a workspace (`kqlrun.js`), and the tests of both and of the queries (Node.js) |
| `sentinel/tools/redaction.py` | Command-line secret redaction rules; compiles them into the DCR transform; tests them under RE2 |
| `sentinel/tools/volume_estimate.py` | Billable GB/day per ActionType and column from a sample of sensor output |
| `sentinel/tools/fuzz_validate_events.py` | Property-based fuzzing of the validator (hypothesis) |
| `sentinel/tools/selftest_kit.py` | All of the above, plus negative controls |
| `SECURITY-AND-PERFORMANCE.md` | Kit v3 findings: tooling LPE fix, sensor design tests, benchmarks, cost and redaction |
