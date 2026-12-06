# Sensor diagnostics

cmdwatchd ref-0.4.0 abi 2 on Linux 6.18.44-fc-v726

| Check | Result | Detail |
|---|---|---|
| no privilege: exit 10, names both capabilities | PASS | exit 10 (want 10); says: cw-kern: not enough privilege to load BPF programs: this process has no CAP_BPF and no CAP_PERFMON |
| and the loader's own reason, with what is missing, is in the events file, where a fleet query can see it | PASS | last heartbeat: Reason kern_exit, KernExitCode 10, KernError 'not enough privilege to load BPF programs: this process has no CAP_BPF and no CAP_PERFMON' |
| output directory the account may not create: says so | PASS | exit 1 (want 1); says: cmdwatchd: output directory: mkdir /var/lib/exec-corpus/diag/ev-denied: permission denied (this user may not create or open it: create it for the sensor's account, as ins |
| CAP_BPF without CAP_PERFMON: exit 10, names the missing one | PASS | exit 10 (want 10); says: cw-kern: not enough privilege to load BPF programs: this process has no CAP_PERFMON |
| no kernel BTF: exit 11, names CONFIG_DEBUG_INFO_BTF | PASS | exit 11 (want 11); says: cw-kern: cannot run on this kernel: the kernel has no BTF |
| --strict and a program that cannot load: exit 12 | PASS | exit 12 (want 12); says: cw-kern: cw_tcp_state is not running (TCP connections): left out on request (--test-fail) |
| --strict and no startup snapshot: exit 12 | PASS | exit 12 (want 12); says: cw-kern: --strict: the startup snapshot cannot run on this kernel: cw_snap: left out on request (--test-fail); cw_snap_lite: left out on request (--test-fail) |
| 12 file descriptors (the daemon runs out): says so and how many it needs | PASS | exit 1 (want 1); says: cmdwatchd: cannot start /home/claude/linux-sensor-kit/sensor/bin/cw-kern: fork/exec /home/claude/linux-sensor-kit/sensor/bin/cw-kern: too many open files (out of file des |
| 20 file descriptors (the loader runs out): says so and how many it needs | PASS | exit 1 (want 1); says: cw-kern: cannot attach cw_exec: Too many open files |
| unknown module: named, exit 2 (not worth a restart) | PASS | exit 2 (want 2); says: cmdwatchd: --modules: unknown module "bogus" (the modules are process, file, network, kernel) |
| unknown log level: named, exit 2 | PASS | exit 2 (want 2); says: cmdwatchd: --log-level must be one of error, warn, info, debug |
| loader missing: says where it belongs | PASS | exit 1 (want 1); says: cmdwatchd: cw-kern: stat /var/lib/exec-corpus/diag/nonexistent/cw-kern: no such file or directory (cw-kern belongs next to cmdwatchd: build both with sensor/build.sh, or  |
| loader writable by others: refused | PASS | exit 1 (want 1); says: cmdwatchd: /var/lib/exec-corpus/diag/cw-kern-open is writable by group or others (mode 0777); refusing to run it |
| output directory without a parent: says so | PASS | exit 1 (want 1); says: cmdwatchd: output directory: mkdir /var/lib/exec-corpus/diag/no/such/parent/ev: no such file or directory (the parent directory does not exist: create it, or choose anoth |
| output directory writable by others: refused | PASS | exit 1 (want 1); says: cmdwatchd: output directory: /var/lib/exec-corpus/diag/ev-shared is writable by group or others: anyone who can write there can replace the log |
| output directory on a read-only filesystem: says so | PASS | exit 1 (want 1); says: cmdwatchd: output directory: mkdir /var/lib/exec-corpus/diag/rofs/ev: read-only file system (the filesystem is read-only) |
| the syscall program cannot load: runs without it; heartbeat and stderr name the file module and its event types | PASS | exit 0; last heartbeat {'Modules': 'process,network', 'ModulesMissing': 'file,kernel', 'ProgramsMissing': 'cw_sys_exit', 'ActionsMissing': 'FileCreated,FileDeleted,FileRenamed,FileModeChanged,InboundConnectionAccepted,MemfdCreated,ProcessTraced,CredentialsChanged,BpfProgramLoaded', 'Snapshot': 'full'}; stderr: cmdwatchd: DEGRADED: programs not running: cw_sys_exit: left out on request (--test-fail). Modules without any events: file,kernel. Event ty |
| the socket program cannot load: the network module still reports accepted connections, and says which event types are gone | PASS | exit 0; last heartbeat {'Modules': 'process,file,network,kernel', 'ModulesMissing': '', 'ProgramsMissing': 'cw_tcp_state', 'ActionsMissing': 'ConnectionSuccess,ConnectionFailed,ListeningConnectionCreated', 'Snapshot': 'full'}; stderr: cmdwatchd: DEGRADED: programs not running: cw_tcp_state: left out on request (--test-fail). Modules without any events: none entirely. Event |
| the module-load program cannot load: KernelModuleLoaded is reported as missing, the kernel module still runs | PASS | exit 0; last heartbeat {'Modules': 'process,file,network,kernel', 'ModulesMissing': '', 'ProgramsMissing': 'cw_kmod', 'ActionsMissing': 'KernelModuleLoaded', 'Snapshot': 'full'}; stderr: cw-kern: cw_kmod is not running (kernel module loads): left out on request (--test-fail) |
| the full snapshot cannot load: the short one takes over, nothing is missing | PASS | exit 0; last heartbeat {'Modules': 'process,file,network,kernel', 'ModulesMissing': '', 'ProgramsMissing': '', 'ActionsMissing': '', 'Snapshot': 'lite'}; stderr: cmdwatchd: started: cmdwatchd ref-0.4.0, cw-kern 0.3.0, Linux 6.18.44-fc-v726, modules process,file,network,kernel, snapshot lite, output to |
| no startup snapshot at all: heartbeat and stderr say so | PASS | exit 0; last heartbeat {'Modules': 'process,file,network,kernel', 'ModulesMissing': '', 'ProgramsMissing': '', 'ActionsMissing': '', 'Snapshot': 'unavailable'}; stderr: cmdwatchd: DEGRADED: no startup snapshot on this kernel: processes older than the sensor stay unknown until they exec or fork (UnknownActors |
| stderr closed (EPIPE): the sensor keeps running and stops in order | PASS | alive_before_stop=True exit=0; 11 events, 8 heartbeats, longest pause 1.0 s, last heartbeat 'stop', ReportId without a hole: True |
| stderr full and never read: the sensor keeps running and stops in order | PASS | alive_before_stop=True exit=0; 11 events, 8 heartbeats, longest pause 1.0 s, last heartbeat 'stop', ReportId without a hole: True |
| USR1 prints the state | PASS | 7 lines; first: cmdwatchd: state: version ref-0.4.0, up 1s, log level info, modules process,file,network,kernel, missing none |
| USR2 switches debug logging on and off without a restart | PASS | debug on: 1, heartbeat lines at debug: 1, back to info: 1 |
| USR1 and USR2 sent to both processes (as 'systemctl kill' does): cw-kern is not ended by them | PASS | cw-kern pid 32660 alive: yes |
| HUP to cw-kern is an orderly stop of the sensor | PASS | exit 0, last heartbeat Reason 'stop' |
| what processes did is in the events and never in the log, debug level and state dumps included | PASS | marker in 5 event(s), in 0 of 29 log line(s) |
| cw-kern is started with USR1 and USR2 already ignored: there is no moment in which one could end it | PASS | signals ignored at its start: 0x0000000000000a00 (USR1 is 0x200, USR2 is 0x800) |
| doctor as root: ready, and its live test saw one event per module | PASS | exit 0; live test lines ok: 4; result: ready (0 failed, 0 warnings) |
| the doctor leaves no process and no directory behind | PASS | sensors: '' |
| doctor with a sensor already running: reads its heartbeat, tests through it, starts no second one, shows nobody else's events | PASS | exit 0; 4 live test line(s) through the running sensor;   ok    running sensor: heartbeat 0 s ago (interval): up 1 s, modules process,file,network,kernel, programs mi |
| doctor pointed at a directory the running sensor does not write to: says so instead of failing the test | PASS | exit 3;   WARN  running sensor: output a sensor is running (pid 334) and /var/lib/exec-corpus/diag/ev-elsewhere has no events fi |
| doctor --json parses | PASS | 1300 bytes |
| doctor where a program cannot load: warns, lists the event types that will not arrive, tests the rest | PASS | exit 3; 4 live test lines; result: can run, with the warnings above (0 failed, 1 warnings) |
| doctor under a low descriptor limit: warns before the sensor fails on it | PASS | exit 3;   WARN  open file limit        this shell allows 40 open files; the sensor needs about 32 |
| doctor without privilege: says what it could not check, exit 3 | PASS | exit 3; result: can run, with the warnings above (0 failed, 2 warnings) |
| doctor on a kernel without BTF: names the cause, exit 1 | PASS | exit 1;   FAIL  kernel BTF             /sys/kernel/btf/vmlinux is missing |
| cw-kern --check: every program loads, nothing attached | PASS | exit 0; result: ready: every program loaded (nothing was attached) |
| cw-kern --check with a program left out: degraded, exit 3, the program marked | PASS | exit 3;   program cw_sys_exit    NO       file and kernel events, accepted connections: left out on request (--test-fail) |
| cw-kern --check-btf against this kernel's BTF: every relocation resolves | PASS | exit 0; 424 relocations, 0 unresolved; result ready |
| cw-kern --check-btf against a layout that lacks a field the programs read: names program and field, exit 12 | PASS | exit 12; 4 unresolved; first: prog 'cw_exec': relo #10: <byte_off> [68] struct task_struct.real_parent (0:3 @ offset 16) |
| cw-kern --self-test: the fallback decisions for kernels this host is not (5.8, 5.15, no module support, another architecture) | PASS | exit 0; self-test: 60 of 60 checks passed |
| cw-kern --check-btf without privilege: the feature list, and says what it skipped | PASS |   relocations            skipped  needs CAP_BPF and CAP_PERFMON (run as root); only the feature list above was checked |
| a kit another account unpacked, doctor as root: nothing fails, the live test runs, and it says whose files it ran | PASS | exit 0; info  loader owner           cw-kern and this cmdwatchd belong to uid 65534, not to root: accepted because they lie ; result: ready (0 failed, 0 warnings) |
| the sensor from that kit, as root: starts, warns whose programs it runs, stops in order | PASS | exit 0; last heartbeat: stop; says: cmdwatchd: cw-kern and cmdwatchd belong to uid 65534, not to root: fine for a look from an unpacked  |
| another account's cw-kern next to root's cmdwatchd: refused | PASS | exit 1 (want 1); says: cmdwatchd: /var/lib/exec-corpus/diag/mixed/cw-kern is owned by uid 65534; it must belong to root, to the user running the sensor, or to the owner of the cmdwatchd next to |
| the kit owner's cw-kern in another directory (--kern): refused | PASS | exit 1 (want 1); says: cmdwatchd: /var/lib/exec-corpus/diag/away/cw-kern is owned by uid 65534; it must belong to root, to the user running the sensor, or to the owner of the cmdwatchd next to  |
| doctor on a cw-kern it refuses: names the owner and what to do with the file, and does not point at the installer (which asks the doctor) | PASS | exit 1; -> someone else could have replaced this file. If it is the one you built or unpacked: chown root:root and chmod 0755 on it and on |
| nothing left running | PASS | sensors: '' |

Failures: 0. Skipped: 0.
