# Telemetry acceptance results

4168 expectations from 35 acts; 4689 events in the run window.

| Result | Count |
|---|---|
| PASS | 3406 |
| FAIL | 0 |
| KNOWN GAP | 7 |
| KNOWN PHANTOM | 8 |
| PHANTOM CLOSED | 298 |
| RACE LOST | 442 |
| PRESENT | 1 |
| ABSENT | 3 |
| SKIPPED | 3 |

## By act

| Act | Pass | Fail | Known gap | Known phantom | Race lost | Skipped | Module off |
|---|---|---|---|---|---|---|---|
| file_create | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_mount | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_names | 14 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_deep | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_delete | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_rename | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_chmod | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_chroot | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_compat | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_toctou | 401 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_uring | 1 | 0 | 2 | 0 | 0 | 0 | 0 |
| file_link | 11 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_symlink | 6 | 0 | 3 | 3 | 0 | 0 | 0 |
| file_seccomp | 7 | 0 | 0 | 2 | 0 | 0 | 0 |
| file_fdswap | 2562 | 0 | 0 | 1 | 440 | 0 | 0 |
| file_toctou_str | 597 | 0 | 0 | 2 | 2 | 0 | 0 |
| proc_fork | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_exit | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_args | 8 | 0 | 1 | 0 | 0 | 0 | 0 |
| proc_creds | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_spoof | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_pidns | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_pidreuse | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_thread_exec | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_setuid_exec | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_tcp | 7 | 0 | 0 | 0 | 0 | 1 | 0 |
| net_mapped | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| net_fail | 4 | 0 | 1 | 0 | 0 | 0 | 0 |
| net_selfconnect | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_uring | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_memfd | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_ptrace | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_ptrace_ns | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_bpf | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_kmod | 1 | 0 | 0 | 0 | 0 | 1 | 0 |

## Races (a process trying to make the sensor miss or misname an event)

| Act | Event | Attempts | Sensor right | Sensor beaten | What the process did |
|---|---|---|---|---|---|
| file_fdswap | FileCreated | 3000 | 2560 | 440 (14.7%) | another thread swapped the descriptor before the sensor looked at it |
| file_toctou_str | FileDeleted | 300 | 298 | 2 (0.7%) | the name was rewritten between the kernel reading it and the sensor reading it |

## Hardened-configuration events

- file_seccomp: SensorDropped (with --verify-entry the faked unlink is reported and attributed instead): ABSENT. with --verify-entry the faked unlink is reported and attributed instead
- file_seccomp: SensorDropped (with --verify-entry the faked ptrace is reported and attributed instead): ABSENT. with --verify-entry the faked ptrace is reported and attributed instead
- file_fdswap: SensorDropped (a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is): PRESENT. a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is
- file_fdswap: SensorDropped (swaps in the second round that put a descriptor without the created mark in place): ABSENT. swaps in the second round that put a descriptor without the created mark in place

## Whole-run checks

| Check | Result | Detail |
|---|---|---|
| every line is one JSON object | PASS | 4726 events |
| event contract (validate_events.py) | PASS | 4726 records, 0 errors, 0 warnings  |
| ReportId is 1..N with no gap or duplicate | PASS | {'fff353cc-tp18kh': 4726} |
| startup and shutdown heartbeats | PASS | 3 heartbeat(s) |
| startup self-check came back through the kernel | PASS | ['file:ok', 'not_run'] |
| every module asked for is running | PASS | Modules 'process,file,network,kernel', ModulesMissing '' |
| missing modules and event types are exactly what the missing programs imply | PASS | ActionsMissing [], ModulesMissing [] |
| the self-check never failed | PASS | passed 2, failed 0 |
| no loss anywhere (kernel, decode, output) | PASS | {'KernelDropped': 0, 'RateLimited': 0, 'RecursionMisses': 0, 'Unaccounted': 0, 'DecodeErrors': 0, 'OutputErrors': 0, 'UnknownActors': 0, 'CacheEvictions': 0}; SensorDropped loss events: 0; kernel submitted 4906, written 4725 |
| every notice about a process was provoked by an act | PASS | 264 notice(s): object_mismatch x264 |
| every event names the acting process | PASS | 4331 of 4331 carry InitiatingProcessFileName |
| FolderPath is always absolute | PASS | 0 relative |
| secret marker Telemetry... absent from every output byte | PASS |  |
| secret marker Telemetry... absent from every output byte | PASS |  |
| no secret marker in the sensor's own log | PASS | 2 line(s), 0 at debug level |
| no raw control bytes in the files | PASS |  |
| syslog carries the same events as the files | PASS | 4726 messages: 4726 identical, 0 shortened to fit, 0 bad, 0 missing.  |
| secret marker Telemetry... absent from syslog | PASS |  |
| secret marker Telemetry... absent from syslog | PASS |  |

## Events by ActionType

| ActionType | Events |
|---|---|
| BpfProgramLoaded | 1 |
| ConnectionFailed | 1 |
| ConnectionSuccess | 8 |
| CredentialsChanged | 8 |
| FileCreated | 3600 |
| FileDeleted | 618 |
| FileModeChanged | 4 |
| FileRenamed | 4 |
| InboundConnectionAccepted | 6 |
| ListeningConnectionCreated | 4 |
| MemfdCreated | 2 |
| ProcessCreated | 71 |
| ProcessExited | 92 |
| ProcessTraced | 4 |
| SensorDropped | 264 |
| SensorHeartbeat | 2 |

## Known gaps on this rung

- file_uring: FileCreated: io_uring OPENAT never passes syscall exit; needs the LSM or fentry rung
- file_uring: FileDeleted: io_uring UNLINKAT: same blind spot
- file_symlink: FileDeleted: deleted through a symlinked directory: the event has the name that was passed, not where the file was (needs the dentry: LSM or fentry rung)
- file_symlink: FileModeChanged: chmod follows a symlink to the file; the event names the link
- file_symlink: FileDeleted: deleted as link/../name: resolving '..' as text points at the wrong directory
- proc_args: ProcessCreated: argv beyond the first 4095 bytes is not captured (ArgvTruncated and ArgvBytes mark it)
- net_fail: ConnectionSuccess: UDP is not covered: no TCP state to hook; planned as LSM socket_connect/sendmsg

## Known phantoms on this rung (events that should not exist)

- file_symlink: FileDeleted: delete logged under the symlink's name
- file_symlink: FileModeChanged: chmod logged under the symlink's name
- file_symlink: FileDeleted: delete logged for a path that never existed
- file_seccomp: FileDeleted: seccomp made unlink return 0 without running it (the file still exists). Closed by --verify-entry, or by hooking the operation instead of the syscall
- file_seccomp: ProcessTraced: ptrace(PTRACE_TRACEME) faked the same way
- file_fdswap: FileCreated: a create attributed to a process that only swapped in a descriptor it inherited
- file_toctou_str: FileDeleted: a delete logged for the file that is still there (x2)

## Phantoms this configuration closed

- file_toctou_str: FileDeleted: a delete logged for the file that is still there (x298)

## Skipped

- net_tcp: ConnectionSuccess: no IPv6 loopback
- net_mapped: ConnectionSuccess: no dual-stack listener
- kern_kmod: KernelModuleLoaded: this kernel has no loadable-module support
