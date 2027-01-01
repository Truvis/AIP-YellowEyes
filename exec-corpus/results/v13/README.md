# Results, kit v13 (2027-01-01)

What is new: file operations through io_uring, the DaemonSets for Kubernetes, and the tests on GitHub. The binaries are those in `sensor/bin` and `sensor/bin/aarch64` (`SHA256SUMS`): `yelloweyed` ref-0.9.0, `ye-kern` 0.7.0.

Sandbox: x86_64, 4 vCPUs, Ubuntu 24.04, kernel `6.18.44-fc-v5796`. That kernel refuses every program at a function of the kernel, so what is about UDP, audit messages and io_uring ran on the kernels of the lab and on GitHub, and not here.

| File | Produced by | Result |
|---|---|---|
| `kernel-lab.md` | `kernel-lab/run.py`, `kernel-lab/table.py` | 35 of 35 without a failure; 16 of them report file operations through io_uring |
| `kubernetes.md` | `telemetry/kubernetes.py` | 26 of 26 |
| `telemetry-default.md` | `telemetry/run.sh` | 4,368 expectations, 0 fail |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 4,368 expectations, 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=yelloweye telemetry/run.sh` | 4,368 expectations, 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 of 53 |
| `health-queries.md` | `telemetry/health.sh` | 63 checks: 60 pass, 0 fail, 2 blind by design, 1 informational |
| `shipping-loki.md` | `shipping/lab.py --only loki`, before and after the change | 24,000 events from three days after an outage: stuck after a third with the configuration of v12, all there with that of v13 |
| `docker.md` | `telemetry/docker.py` | 12 of 12 |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 18 of 18 |
| `sensor-lifecycle.md` | `sensor-security/sensor-lifecycle.sh` | 6 of 6 |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh`, systemd 255 in namespaces | 46 of 46 |
| `config-matrix.md` | `config-matrix/matrix.py --live` | 67 of 67 live runs as expected, every pair of 29 settings. The 11,628 configurations and 125 mistakes run on GitHub |
| `fault-injection.txt` | `sensor/tools/mutation_check.py` | 291 of 291 caught |
| `program-floors.md` | `dev/bpf_floors.py` | 61 programs, every one calls only what the kernel it is promised on has |
| `docs-check.txt` | `dev/docs_check.py` | 889 checks (503 links, 200 options, 99 shell blocks, 50 shipper settings, 15 configurations, 22 documents for leftovers): 0 wrong |

Also: `go test` (657 pass), `go test -race`, `ye-kern --self-test` (10,799 of 10,799), `selftest_kit.py` (33 passed). Of the planted bugs, all 291 in the daemon were caught (`fault-injection.txt`), and the 3 new ones in the loader. The others in the loader, in the diagnostics and in the queries still apply and were not run again.

## On GitHub

[`tests.yml`](../../../.github/workflows/tests.yml) runs for every pull request, on virtual machines with the kernels Ubuntu makes for clouds. Its first runs found what the sandbox could not:

- **The maps of the programs about io_uring were not frozen**, so root could have emptied them while the sensor ran. They are now, and the self-test of the loader knows every map.
- **The sensor stood still for up to 2 seconds while it stopped**, because the kernel is slow to take the programs about io_uring off and nothing else was done meanwhile. They go first now, while the rest goes on.
- **After an outage of hours the shipper could get stuck on Grafana Loki**, which refuses what is an hour behind the newest of its stream. This is as old as the template for Loki. A test that depends on the clock showed it, one run in ten; late events have a stream for each hour now.
- Several tests took things for granted that are only so in the sandbox: that nothing else runs on the host, that rsyslog may read a configuration anywhere, x86_64, and newer versions of `setpriv` and `systemd-analyze`.

The kernel lab found one more: on preemptible kernels (Fedora 43 and 44, Ubuntu 26.04 on arm64) the kernel skipped some of the programs about io_uring when a process had many operations under way at once. They have second copies now, as those about system calls had already. And the repeated local tests came upon an old one: with `--verify-entry`, calls that ended while the sensor stopped were reported as faked. That was the order in which two programs were taken off; the lifecycle test looks for it now.

## Not run again for v13

The distribution lab (the one-line installer on 21 distributions), the comparison with auditd, the measurements of cost and volume, the fuzzers. Their results are in [`../v12/`](../v12/README.md). What the programs about io_uring cost a program that uses it has not been measured; they sit on functions that nothing else calls.
