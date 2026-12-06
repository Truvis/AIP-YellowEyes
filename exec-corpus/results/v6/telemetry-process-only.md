# Telemetry acceptance results

4168 expectations from 35 acts; 133 events in the run window.

| Result | Count |
|---|---|
| PASS | 269 |
| FAIL | 0 |
| KNOWN GAP | 1 |
| SKIPPED | 3 |
| MODULE OFF | 3895 |

## By act

| Act | Pass | Fail | Known gap | Known phantom | Race lost | Skipped | Module off |
|---|---|---|---|---|---|---|---|
| file_create | 2 | 0 | 0 | 0 | 0 | 0 | 4 |
| file_mount | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| file_names | 1 | 0 | 0 | 0 | 0 | 0 | 13 |
| file_deep | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| file_delete | 4 | 0 | 0 | 0 | 0 | 0 | 4 |
| file_rename | 2 | 0 | 0 | 0 | 0 | 0 | 3 |
| file_chmod | 3 | 0 | 0 | 0 | 0 | 0 | 3 |
| file_chroot | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| file_compat | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| file_toctou | 201 | 0 | 0 | 0 | 0 | 0 | 200 |
| file_uring | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| file_link | 1 | 0 | 0 | 0 | 0 | 0 | 10 |
| file_symlink | 2 | 0 | 0 | 0 | 0 | 0 | 10 |
| file_seccomp | 4 | 0 | 0 | 0 | 0 | 0 | 7 |
| file_fdswap | 1 | 0 | 0 | 0 | 0 | 0 | 3004 |
| file_toctou_str | 1 | 0 | 0 | 0 | 0 | 0 | 600 |
| proc_fork | 3 | 0 | 0 | 0 | 0 | 0 | 1 |
| proc_exit | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_args | 8 | 0 | 1 | 0 | 0 | 0 | 0 |
| proc_creds | 2 | 0 | 0 | 0 | 0 | 0 | 2 |
| proc_spoof | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| proc_pidns | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| proc_pidreuse | 5 | 0 | 0 | 0 | 0 | 0 | 2 |
| proc_thread_exec | 4 | 0 | 0 | 0 | 0 | 0 | 1 |
| proc_setuid_exec | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_tcp | 1 | 0 | 0 | 0 | 0 | 1 | 6 |
| net_mapped | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| net_fail | 2 | 0 | 0 | 0 | 0 | 0 | 3 |
| net_selfconnect | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| net_uring | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| kern_memfd | 1 | 0 | 0 | 0 | 0 | 0 | 1 |
| kern_ptrace | 1 | 0 | 0 | 0 | 0 | 0 | 3 |
| kern_ptrace_ns | 2 | 0 | 0 | 0 | 0 | 0 | 1 |
| kern_bpf | 1 | 0 | 0 | 0 | 0 | 0 | 2 |
| kern_kmod | 1 | 0 | 0 | 0 | 0 | 1 | 0 |

## Races (a process trying to make the sensor miss or misname an event)

| Act | Event | Attempts | Sensor right | Sensor beaten | What the process did |
|---|---|---|---|---|---|
| file_fdswap | FileCreated | 3000 | 0 | 0 (0.0%) | another thread swapped the descriptor before the sensor looked at it |
| file_toctou_str | FileDeleted | 300 | 0 | 0 (0.0%) | the name was rewritten between the kernel reading it and the sensor reading it |

## Hardened-configuration events

- file_seccomp: SensorDropped (with --verify-entry the faked unlink is reported and attributed instead): MODULE OFF. with --verify-entry the faked unlink is reported and attributed instead
- file_seccomp: SensorDropped (with --verify-entry the faked ptrace is reported and attributed instead): MODULE OFF. with --verify-entry the faked ptrace is reported and attributed instead
- file_fdswap: SensorDropped (a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is): MODULE OFF. a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is
- file_fdswap: SensorDropped (swaps in the second round that put a descriptor without the created mark in place): MODULE OFF. swaps in the second round that put a descriptor without the created mark in place

## Whole-run checks

| Check | Result | Detail |
|---|---|---|
| every line is one JSON object | PASS | 133 events |
| event contract (validate_events.py) | PASS | 133 records, 0 errors, 0 warnings  |
| ReportId is 1..N with no gap or duplicate | PASS | {'7461dd4d-toyb0o': 133} |
| startup and shutdown heartbeats | PASS | 3 heartbeat(s) |
| startup self-check came back through the kernel | PASS | not run: the file module is not running on this kernel |
| the sensor says what is not running, and none of it shows up | PASS | ModulesMissing 'file,network,kernel', ProgramsMissing 'cw_sys_exit,cw_tcp_state', running 'process'; 0 event(s) from what is reported missing |
| missing modules and event types are exactly what the missing programs imply | PASS | ActionsMissing ['BpfProgramLoaded', 'ConnectionFailed', 'ConnectionSuccess', 'CredentialsChanged', 'FileCreated', 'FileDeleted', 'FileModeChanged', 'FileRenamed', 'InboundConnectionAccepted', 'ListeningConnectionCreated', 'MemfdCreated', 'ProcessTraced'], ModulesMissing ['file', 'kernel', 'network'] |
| the self-check never failed | PASS | passed 0, failed 0 |
| no loss anywhere (kernel, decode, output) | PASS | {'KernelDropped': 0, 'RateLimited': 0, 'RecursionMisses': 0, 'Unaccounted': 0, 'DecodeErrors': 0, 'OutputErrors': 0, 'UnknownActors': 0, 'CacheEvictions': 0}; SensorDropped loss events: 0; kernel submitted 284, written 132 |
| every notice about a process was provoked by an act | PASS | 0 notice(s):  |
| every event names the acting process | PASS | 55 of 55 carry InitiatingProcessFileName |
| FolderPath is always absolute | PASS | 0 relative |
| secret marker Telemetry... absent from every output byte | PASS |  |
| secret marker Telemetry... absent from every output byte | PASS |  |
| no secret marker in the sensor's own log | PASS | 6 line(s), 0 at debug level |
| no raw control bytes in the files | PASS |  |
| syslog carries the same events as the files | PASS | 133 messages: 133 identical, 0 shortened to fit, 0 bad, 0 missing.  |
| secret marker Telemetry... absent from syslog | PASS |  |
| secret marker Telemetry... absent from syslog | PASS |  |

## Events by ActionType

| ActionType | Events |
|---|---|
| ProcessCreated | 55 |
| ProcessExited | 75 |
| SensorHeartbeat | 3 |

## Known gaps on this rung

- proc_args: ProcessCreated: argv beyond the first 4095 bytes is not captured (ArgvTruncated and ArgvBytes mark it)

## Skipped

- net_tcp: ConnectionSuccess: no IPv6 loopback
- net_mapped: ConnectionSuccess: no dual-stack listener
- kern_kmod: KernelModuleLoaded: this kernel has no loadable-module support

## Not expected: the sensor reports the program as not running on this kernel

- file_create: FileCreated:  (x4)
- file_mount: FileCreated: path must cross the mount point
- file_mount: FileCreated: 
- file_names: FileCreated:  (x13)
- file_deep: FileCreated: 3.7 KB path, complete
- file_deep: FileCreated: 80 levels: reported with the truncation flag, never silently wrong
- file_delete: FileDeleted:  (x2)
- file_delete: FileDeleted: relative name made absolute from the cwd
- file_delete: FileDeleted: relative name made absolute from the dirfd
- file_rename: FileRenamed:  (x2)
- file_rename: FileRenamed: both names relative
- file_chmod: FileModeChanged: 
- file_chmod: FileModeChanged: fchmod: named from the open file
- file_chmod: FileModeChanged: setuid bit visible
- file_chroot: FileCreated: created as /y inside the chroot: the host path is reported
- file_chroot: FileDeleted: deleted as /x inside the chroot: the root is prepended
- file_compat: FileCreated: open via int 0x80
- file_compat: FileDeleted: unlink via int 0x80
- file_toctou: FileCreated: the file that exists (x200)
- file_uring: FileCreated: io_uring OPENAT never passes syscall exit; needs the LSM or fentry rung
- file_uring: FileDeleted: io_uring UNLINKAT: same blind spot
- file_link: FileCreated:  (x2)
- file_link: FileCreated: a hard link is a file appearing under a new name
- file_link: FileCreated: linkat with both names relative to a directory descriptor
- file_link: FileCreated: the failed second link adds nothing
- file_link: FileCreated: a symlink: the target is reported as written
- file_link: FileCreated: the failed second symlink adds nothing
- file_link: FileCreated: O_TMPFILE: a file with no name, reported when it is opened
- file_link: FileCreated: the unnamed file linked into place through /proc/self/fd: the name appears without any open(O_CREAT)
- file_link: FileCreated: the same through AT_EMPTY_PATH
- file_symlink: FileCreated:  (x3)
- file_symlink: FileDeleted: deleted through a symlinked directory: the event has the name that was passed, not where the file was (needs the dentry: LSM or fentry rung)
- file_symlink: FileDeleted: delete logged under the symlink's name
- file_symlink: FileCreated: created through the same symlink: named from the file object, so the real path
- file_symlink: FileModeChanged: chmod follows a symlink to the file; the event names the link
- file_symlink: FileModeChanged: chmod logged under the symlink's name
- file_symlink: FileDeleted: deleted as link/../name: resolving '..' as text points at the wrong directory
- file_symlink: FileDeleted: delete logged for a path that never existed
- file_seccomp: FileCreated: 
- file_seccomp: FileDeleted: seccomp made unlink return 0 without running it (the file still exists). Closed by --verify-entry, or by hooking the operation instead of the syscall
- file_seccomp: ProcessTraced: ptrace(PTRACE_TRACEME) faked the same way
- file_seccomp: SensorDropped: with --verify-entry the faked unlink is reported and attributed instead
- file_seccomp: SensorDropped: with --verify-entry the faked ptrace is reported and attributed instead
- file_seccomp: MemfdCreated: memfd_create 'returned' descriptor 0, which holds no memfd: reported as a mismatch
- file_seccomp: FileDeleted: the real delete, by another process
- file_fdswap: SensorDropped: a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is
- file_fdswap: FileCreated: another thread swapped the descriptor before the sensor looked at it (x3000)
- file_fdswap: FileCreated: 
- file_fdswap: SensorDropped: swaps in the second round that put a descriptor without the created mark in place
- file_fdswap: FileCreated: a create attributed to a process that only swapped in a descriptor it inherited
- file_toctou_str: FileDeleted: the name was rewritten between the kernel reading it and the sensor reading it (x300)
- file_toctou_str: FileDeleted: a delete logged for the file that is still there (x300)
- proc_fork: FileCreated: 
- proc_creds: CredentialsChanged: one for the gid change, one for the uid change; the no-op and the denied call add none
- proc_creds: CredentialsChanged: 
- proc_spoof: FileCreated: the process renamed itself kworker; the event keeps the identity captured at exec
- proc_pidns: FileCreated: pid 1 inside the namespace: the host pid is reported
- proc_pidreuse: FileCreated: the first holder's file carries the first holder's command line
- proc_pidreuse: FileCreated: the second holder's file is not attributed to the first
- proc_thread_exec: FileCreated: 
- net_tcp: ListeningConnectionCreated:  (x2)
- net_tcp: ConnectionSuccess: 
- net_tcp: InboundConnectionAccepted:  (x2)
- net_tcp: ConnectionSuccess: non-blocking connect: completed in softirq, still attributed to the caller
- net_fail: ListeningConnectionCreated: 
- net_fail: ConnectionFailed: 
- net_fail: ConnectionSuccess: UDP is not covered: no TCP state to hook; planned as LSM socket_connect/sendmsg
- net_selfconnect: ConnectionSuccess: a socket connected to its own port: a simultaneous open, which never passes SYN_SENT -> ESTABLISHED directly
- net_uring: ListeningConnectionCreated: 
- net_uring: ConnectionSuccess: io_uring CONNECT: no connect() syscall, still seen at the TCP layer
- kern_memfd: MemfdCreated: 
- kern_ptrace: ProcessTraced: 
- kern_ptrace: ProcessTraced: the failed attach to a missing pid adds nothing
- kern_ptrace: ProcessTraced: TRACEME: the caller is the one being traced, its parent the tracer
- kern_ptrace_ns: ProcessTraced: the caller passed pid 3; the event carries the host pid of the process that was attached
- kern_bpf: BpfProgramLoaded: 
- kern_bpf: BpfProgramLoaded: the rejected load adds nothing
