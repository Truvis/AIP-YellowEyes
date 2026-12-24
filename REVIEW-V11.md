# Yelloweye v11: One Line to Install, a Way to Every SIEM, and Real Distributions

TachTech Detection Engineering · Review · 24 December 2026

Scope: can somebody who has never seen this kit install it with one line, configure it from examples, and get the events into something other than Sentinel; and does every combination of the settings do what it says. The versions are `yelloweyed` ref-0.7.0 with `ye-kern` 0.5.0, wire ABI 3.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Lab" as a source means a file in `exec-corpus/results/v11/`.

## Bottom line

1. **One line installs it**, on 23 images of distributions as their publishers ship them, from CentOS 7 to Arch, with their own systemd, sshd, PAM, SELinux and AppArmor (section 1) [VERIFIED: lab, `distributions.md`]. v10 had met the distributions' kernels only.
2. **That found the most important defect of v10**: failed logons and changes of accounts did not arrive on a stock Debian or Ubuntu, because auditing is switched off there and the kernel then passes no message on. The sensor now reads them where they enter the kernel, and it does not matter whether auditing is on. And on RHEL 8 with SELinux enforcing, v10 could be installed and not started (section 1) [VERIFIED: lab].
3. **The events go to 15 kinds of destination** with a shipper of its own, and nothing is lost when a destination is down, refuses the credentials, or the shipper is killed. No destination was a vendor's cloud: four ran against the real server, two against one that speaks the protocol, eight against a stand-in, and one is a directory (section 3) [VERIFIED: lab, `shipping.md`].
4. **9,486 combinations of settings were checked, and every pair of 25 settings ran live** (section 4) [VERIFIED: lab, `config-matrix.md`]. Six settings did something other than they said.
5. **The documentation is run, not only written.** A test takes the configurations, commands, links and options out of the documents and tries them (section 5).

## 1. Real distributions

`exec-corpus/distro-lab/` boots the publisher's cloud image in an emulator, runs `curl ... | sudo bash` in it with the kit from a web server beside it, does ordinary administration with the distribution's own tools (accounts, groups, sudo, su, passwd, a unit, a mount, a module, files, connections, DNS), logs in over ssh with a key and with a wrong password, restarts the host, runs the line again, and uninstalls. Every act has to be in the events, and everything the sensor wrote has to be at the destination of the shipper. The table is in [`distributions.md`](exec-corpus/results/v11/distributions.md).

What it found, all of it invisible in a lab that brings its own user space:

| # | Weight | Defect | What changed | Since |
|---|---|---|---|---|
| 1 | High | Failed logons and account changes did not arrive where auditing is off, as on every stock Debian and Ubuntu | a program at the entrance of the audit system (`audit_receive`), which sees a message before the kernel throws it away. It asks for the right the kernel asks for (`CAP_AUDIT_WRITE` on the host, of the sender and of whoever opened the socket) | v10 |
| 2 | High, arm64 | Debian and Ubuntu give kprobes to root only (`kernel.perf_event_paranoid` 3 and 4). arm64 before Linux 6.4 has nothing but kprobes for three of the programs, so DNS queries and UDP were missing there under the service's own account (the heartbeat said so) | functions are hooked by fentry wherever the kernel has it, which needs no such right; on the rest the installer starts the service as root, with the capabilities it needs and no others | v10 |
| 3 | Medium | RHEL's `groupadd`, `passwd` and `userdel` report numbers and no names, so the events had none | the name is looked up, in the files as they were before the change as well, because that is where a deleted account still is | v10 |
| 4 | Medium | One logon was ten and more `CredentialsChanged`, because sshd and sudo go back and forth between two accounts | each change is reported once per program run, and one that the process had no right to every time | v10 |
| 5 | Medium | `useradd` and `groupadd` report the number of a new account before the file with its name is in its place. A sensor that was quick wrote the event without a name, or with that of a deleted account that had had the number (on Debian 12, 11 of 60 new accounts had no name; now none of 60) | the event waits up to five seconds for the name, and a new account never gets an old one's | v10 |
| 6 | High, new in v11 | The shipper could not start on systemd before 239 (CentOS 7, Ubuntu 18.04, Amazon Linux 2): its filter of system calls names a group that such a systemd does not know, and what is left of the filter is nearly nothing | a drop-in, as the sensor has had one since v10 | v11 |
| 7 | High | With SELinux enforcing on RHEL 8 the service could not be enabled ("Unit file yelloweyed.service does not exist"): `install` of coreutils 8.30 gives a file in `/etc/systemd/system` the label `default_t`, which systemd may not read | `restorecon` for all the installer and the shipper put there, before systemd reads it | v3 |
| 8 | High | With SELinux enforcing, on RHEL 8 and 9, Fedora and openSUSE Leap 16, neither the shipper nor the sensor's own syslog over TCP could connect to anything: programs in `/usr/local/lib` have the label of libraries, so systemd kept them in its own domain, `init_t`, which may not | the programs are in `/usr/local/libexec`, where they become `unconfined_service_t` like any other service. After an update the old directory is a link to the new one | v3; shipper v11 |
| 9 | High | RHEL 8.10 has a systemd now that can give an account `CAP_BPF`, so the installer chose the account; but a kernel before 5.8 gives kprobes to root only, and `FileCreated` was missing (the heartbeat said so) | the installer looks at the kernel as well, and starts the service as root there | v4 |
| 10 | Medium | A sensor with a fault could not be updated by the line that would have put it right: the check before the installation sent its live test through the old sensor | over a service that runs, the check loads every program and leaves the live test out | v6 |
| 11 | Medium | `mount` of Debian 13 uses the newer interface of the kernel, and its events had the place and neither source nor type | both are read from the mount itself | v10 |
| 12 | Medium | The documented way into rsyslog, a socket of its own, delivered nothing on Ubuntu 24.04 and later: the AppArmor profile of rsyslog there does not let it make the socket | the documents have the two lines that allow it, and the lab runs them | v9 |
| 13 | Low, documented | Where sshd looks names up (`UseDNS yes`, as Amazon Linux 2 ships it), the `RemoteIP` of a logon is what the client's name resolves to, which is up to whoever runs that DNS | nothing in the sensor: the audit message has no other. The documents say how to recognise it and where the real address is | v10 |

**A note on RHEL's `chpasswd`.** Up to RHEL 9 it sends no message, because it is built without PAM there; AlmaLinux 10's is built with it [VERIFIED: lab, `chpasswd_pam`]. The change of `/etc/shadow` is a file event; `PasswordChangeAttempt` comes from `passwd`.

## 2. What else the tests of the settings found

| # | Weight | Defect | What changed | Since |
|---|---|---|---|---|
| 1 | Medium | With `"modules": ["process", "kernel"]` no `RawSocketCreated` arrived: the switch for that system call hung on the network module | it hangs on the kernel module | v10 |
| 2 | Low | A 32-bit program's `accept` and UDP `bind` were still reported after those types had been switched off | the switch is asked there too | v10 |
| 3 | Low | `"heartbeat": "0s"`, negative `keep-hours` and `cache-max`, a syslog target without a port and a relative path of a socket were accepted, and the sensor did something else than one would think | refused, by `--check-config` too, with the reason | v10 |
| 4 | Medium | With `--seen 0` and syslog over UDP every message was an event, which was sent as a message, and so on without end, up to the rate limit | the sensor's own messages are reported once a minute | v10 |
| 5 | Low | `sensor-health.kql` called a host degraded where everything arrives as long as auditing is on | it says what depends on auditing, and only until the first message has come | v11 |
| 6 | Low | The doctor, run right after a sensor was stopped or beside another doctor, took what was ending for a running sensor and left its live test out | it looks whether the process is a sensor, and still one | v6 |
| 7 | Medium | On a host so slow that the start takes more than 90 seconds, systemd stopped the sensor and started it over, again and again (Ubuntu 26.04 in the emulator, booting beside four others) | the unit allows five minutes | v3 |
| 8 | Low | Which modules belong to which event type was written down twice, in the loader and in the daemon, and nothing compared them | a unit test does | v10 |

## 3. Shipping

The sensor has no network, by design, so something else reads its files. For Sentinel that is Azure Monitor Agent. For everything else there is `shipping/setup.sh`, which sets up [Vector](https://vector.dev) as a service of its own per destination, and [`shipping/README.md`](shipping/README.md) also has configurations for the agents a host may have already.

**Why not Vector by itself.** When a destination refuses a request in a way Vector does not try again, Vector drops the events, sends the next ones, and its position in the files moves past the hole [VERIFIED: lab, `shipping.md`: 500 of 2,500 events lost with Splunk, LogScale and Cloud Storage]. A token that ran out over a weekend is then a weekend without events and without a word. `shipping/run.sh` keeps a copy of the position that is only moved while nothing was dropped, and goes back to it. An event that a destination objects to for its contents is passed over after an hour, with at most 19 others of its request, and the journal says so. When request after request is refused, that is a setting and not an event, and nothing is passed over. Telling the two apart is the hardest part of the shipper; it was done twice (section 6).

**What it may do.** An account of its own, no capability, the event files read-only, its own directory for writing. Secrets are in files for root and that account, one each, and neither in the configuration nor on a command line [VERIFIED: lab, `oneline.md`].

**The test** (`exec-corpus/shipping/lab.py`) sends 2,500 recorded events to each destination while the destination goes away, the shipper is killed with SIGKILL, and the credentials are refused for a while. All of them have to be there afterwards, as they were written. A second run with a wrong secret has to deliver nothing and say so. It ran with both forms of the events and with two versions of Vector. Three designs that looked right failed it: a document ID in an Elasticsearch data stream (an event that is sent again is refused as a conflict, and taken for lost, for ever), an OpenTelemetry Collector without a queue on disk, and Vector's own handling of 403.

| Destination was | Which |
|---|---|
| the real server | Elasticsearch 9.2.3, OpenSearch, Apache Kafka, Loki |
| one that speaks the protocol and checks signatures | S3 (Versity gateway), Azure Blob Storage (Azurite) |
| a stand-in written from the vendor's documentation | Splunk HEC, LogScale, Google Cloud Storage, Google SecOps, Datadog, Sentinel's Logs Ingestion API, HTTP, syslog over TLS, a directory |

## 4. Every combination of settings

`exec-corpus/config-matrix/matrix.py` has three parts:

- **`--check`**: 9,486 configurations through `--check-config`: each value of each setting with each value of every other, and all combinations of the main ones. What the sensor says it will do is compared with what a second, independent reading of the documentation says it should.
- **`--mistakes`**: 104 wrong or borderline configurations; 91 have to be refused with a reason, 13 are allowed.
- **`--live`**: 66 runs of the sensor that together have every pair of values of 25 settings. In each, a program does one act of every kind, and the events that arrive have to be exactly those that the configuration asks for, in the shape it asks for. It ran on this machine and in a guest with Ubuntu 24.04's own kernel, where every program runs. The endless loop in section 2 showed only there, because this machine's kernel has no UDP events.

## 5. The documentation

`exec-corpus/dev/docs_check.py` reads the documents and tries what they show: 600 checks (315 links, 149 options, 71 shell blocks, 35 shipper settings, 12 configurations, 18 documents for leftovers): 0 wrong. The recipes in `README.md` have a test of their own (`TestRecipes`): each leaves out what its text says and nothing next to it. The commands of "Without systemd" and "Containers" are run in containers of Debian and Alpine by `exec-corpus/telemetry/docker.py`, and the SQL files by `exec-corpus/shipping/consumers.py`.

On its first run it found two of the recipes wrong, both written that day.

## 6. Two reviews of the finished v11

When everything above was done, two reviewers who had not written it read the code and the documents and tried to break them, one the sensor, one the installer and the shipper. They reported 42 points. All are fixed, and those of a program have a test. The ones that mattered:

| Weight | Defect | What changed |
|---|---|---|
| High | A crash at the moment Vector writes its position left a file behind that Vector prefers at the next start: events could be skipped without a word | `run.sh` removes it. Test: `guard.py`, and `lab.py --poison` with the real Vector |
| High | More than five events that a destination refuses for their contents, spread over one burst, were taken for a wrong setting, and the shipper stood still for ever | "One after another" is now read off the numbers of the requests |
| High | The refusals of Elasticsearch and Datadog for the contents of an event were not recognised as such: that event held up all others for ever | Each refusal is judged by itself, with the words of the real servers. While events are passed over, one for another reason ends that at once |
| Medium | A refused shipper started again every ten seconds and sent the same good events each time | The pause grows to five minutes, and requests are small from the first refusal on |
| Medium | Running `setup.sh` again reported "delivered" from what had been delivered before, and a mistake in the new settings replaced a configuration that worked | It waits for a new confirmation, and tests everything new beside the old |
| Medium | The directory above the shipper's own belonged to its account, and root worked in there | It is root's, and root reads the account's files as that account |
| Medium | A service that changed between its own account and root could not go on writing the file of the hour | `install.sh` hands the files over |
| Medium | A `%` in the address or the secret of an HTTP collector was read as a date | It arrives as it is |
| Medium | A program could keep the sensor busy with refused audit messages, and two messages in one packet were read as one | The hook asks for the right first and reads up to four |
| Low | In the fallback without BPF, a process that changed its account and ended at once was missing its `CredentialsChanged` | The kernel's message has the two ids that matter; `/proc` only adds the rest |

Making the new tests harder found two more in `run.sh`. A Vector that logs without a pause kept the position from ever being taken. And bash 4.2 (CentOS 7) throws away the part of a line it has read when its time is up, and with it the news of a drop. `guard.py --faults` now plants 17 mistakes into `run.sh`, one after another, and each has to be noticed.

## 7. Tests

| Test | Result |
|---|---|
| The one line on 23 cloud images of 21 distribution releases | 817 checks, 0 wrong at the end. Eight images ran again after the first round: three for a gap in the documents (AppArmor), five for faults of the lab itself |
| 35 distribution kernels, the telemetry acceptance test in each, with auditing on and off | no failure |
| Every combination of settings | 9,486 configurations and 104 mistakes checked; 66 live runs in the sandbox and 66 on Ubuntu 24.04's kernel: 0 wrong |
| Every destination of the shipper, an outage, a kill and refused credentials in each | 54 of 54, four of them in a second run |
| Events that a destination refuses; `run.sh` by itself | 14 of 14, two of them in a second run; 14 of 14 |
| The kit's files for other agents; the SQL for buckets; containers | 8 of 8; 11 of 11; 12 of 12 |
| The installer and the shipper under systemd 255; the installer by itself | 37 of 37; 37 of 37 |
| Telemetry acceptance on the sandbox host, three configurations | 4,248 expectations each, 0 failures |
| Loss accounting; syslog outages; rsyslog; health queries | 27 of 27; 53 of 53; 50 of 50; 59 checks, 0 fail |
| Diagnostics; hardening; lifecycle; the unit under systemd 255 | 68 of 68; 17 of 17; 5 of 5; 46 of 46 |
| Unit tests of the daemon, also with the race detector | 112 test functions, all pass |
| Planted bugs | 192 of 192 (daemon), 17 of 17 (`run.sh`), 36 of 36 (health queries) |
| Fuzzing, 12 targets | no failure in 4.5 million executions |
| Attacks on the kit's own tooling by a local account; the Sentinel side, offline | 30 of 30; 30 of 30 |

Output and conditions: [`exec-corpus/results/v11/README.md`](exec-corpus/results/v11/README.md), which also lists what was not run again.

## 8. What was not tested, and what stays open

- **No account at a cloud or a SIEM vendor.** The stand-ins check address, credentials, headers and form. Try a destination that has only met a stand-in with one host first. The inputs with which SIEMs read buckets are pointers to the vendors' instructions; only DuckDB and, without an account, Athena's statement were tried.
- **Splunk's Universal Forwarder** did not run: `shipping/agents/splunk/` is written from Splunk's documentation.
- **Kubernetes, a live Azure Monitor Agent, lockdown `confidentiality`, real hardware.** The lab emulates the processor, x86_64 and arm64.
- **The one line trusts GitHub.** The checksums in the kit show damage and not who made it. `INSTALL.md`, "Without piping into a shell", has the way around that; signed releases would be the better answer and need a key that somebody keeps.
- **A 400 for one event holds up the ones behind it for an hour**, by design (section 3). Whoever can make the sensor write an event that the destination refuses can use that. A destination that objects to single events often needs its mapping mended, not a shorter wait.
- **The limits of the hook level** are those of v10: see `README.md`, "Known gaps".
