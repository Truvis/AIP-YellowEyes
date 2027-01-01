# Telemetry acceptance results

4368 expectations from 72 acts; 5262 events in the run window.

| Result | Count |
|---|---|
| PASS | 3959 |
| FAIL | 0 |
| KNOWN GAP | 28 |
| KNOWN PHANTOM | 11 |
| PHANTOM CLOSED | 295 |
| RACE LOST | 51 |
| PRESENT | 1 |
| ABSENT | 3 |
| SKIPPED | 6 |
| MODULE OFF | 14 |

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
| file_uring | 4 | 0 | 11 | 0 | 0 | 0 | 0 |
| file_uring_ways | 4 | 0 | 8 | 0 | 0 | 0 | 0 |
| file_uring_denied | 3 | 0 | 3 | 0 | 0 | 0 | 0 |
| file_uring_many | 1 | 0 | 2 | 0 | 0 | 0 | 0 |
| file_link | 11 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_symlink | 6 | 0 | 3 | 3 | 0 | 0 | 0 |
| file_seccomp | 7 | 0 | 0 | 2 | 0 | 0 | 0 |
| file_fdswap | 2956 | 0 | 0 | 1 | 46 | 0 | 0 |
| file_toctou_str | 591 | 0 | 0 | 5 | 5 | 0 | 0 |
| proc_fork | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_exit | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_args | 8 | 0 | 1 | 0 | 0 | 0 | 0 |
| proc_creds | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_spoof | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_pidns | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_pidreuse | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_thread_exec | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| proc_setuid_exec | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_tcp | 7 | 0 | 0 | 0 | 0 | 1 | 0 |
| net_mapped | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| net_fail | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_selfconnect | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_uring | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_memfd | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_ptrace | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_ptrace_ns | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_bpf | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_kmod | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| file_modify | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_control | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_chown | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_caps | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_sensitive | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| net_udp | 3 | 0 | 0 | 0 | 0 | 1 | 3 |
| net_dns | 1 | 0 | 0 | 0 | 0 | 0 | 7 |
| kern_mount | 9 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_ns | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_rawsock | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_uring | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_vmwrite | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_time | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| logon_audit | 1 | 0 | 0 | 0 | 0 | 0 | 4 |
| logon_noright | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| logon_session | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| logon_forged | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_dirs | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_node | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_rawdev | 3 | 0 | 0 | 0 | 0 | 1 | 0 |
| file_truncate | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_empty | 7 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_socketcall | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_times | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_attr | 5 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_denied | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| file_detail | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_denied | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_signal | 11 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_vmread | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_clone | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_unixsock | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_syscall | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| kern_handle | 2 | 0 | 0 | 0 | 0 | 0 | 0 |

## Races (a process trying to make the sensor miss or misname an event)

| Act | Event | Attempts | Sensor right | Sensor beaten | What the process did |
|---|---|---|---|---|---|
| file_fdswap | FileCreated | 3000 | 2954 | 46 (1.5%) | another thread swapped the descriptor before the sensor looked at it |
| file_toctou_str | FileDeleted | 300 | 295 | 5 (1.7%) | the name was rewritten between the kernel reading it and the sensor reading it |

## Hardened-configuration events

- file_seccomp: SensorDropped (with --verify-entry the faked unlink is reported and attributed instead): ABSENT. with --verify-entry the faked unlink is reported and attributed instead
- file_seccomp: SensorDropped (with --verify-entry the faked ptrace is reported and attributed instead): ABSENT. with --verify-entry the faked ptrace is reported and attributed instead
- file_fdswap: SensorDropped (a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is): PRESENT. a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is
- file_fdswap: SensorDropped (swaps in the second round that put a descriptor without the created mark in place): ABSENT. swaps in the second round that put a descriptor without the created mark in place
- net_dns: DnsQuery (RemoteUrl="d26606.lab.example"): MODULE OFF. the second message of the same call

## Whole-run checks

| Check | Result | Detail |
|---|---|---|
| every line is one JSON object | PASS | 5262 events |
| event contract (validate_events.py) | PASS | 5262 records, 0 errors, 24 warnings  |
| ReportId is 1..N with no gap or duplicate | PASS | {'d679710f-tqz5ri': 5262} |
| startup and shutdown heartbeats | PASS | 3 heartbeat(s) |
| startup self-check came back through the kernel | PASS | ['file:ok', 'not_run'] |
| the sensor says what is not running, and none of it shows up | PASS | ModulesMissing '', ProgramsMissing 'ye_audit,ye_udp4,ye_udp6', running 'process,file,network,kernel,logon'; 0 event(s) from what is reported missing |
| missing modules and event types are exactly what the missing programs imply | PASS | ActionsMissing ['ConnectionSuccess.Udp', 'DnsQuery'], ModulesMissing [] |
| the self-check never failed | PASS | passed 2, failed 0 |
| no loss anywhere (kernel, decode, output) | PASS | {'KernelDropped': 0, 'RateLimited': 0, 'RecursionMisses': 0, 'Unaccounted': 0, 'DecodeErrors': 0, 'OutputErrors': 0, 'UnknownActors': 0, 'CacheEvictions': 0}; SensorDropped loss events: 0; kernel submitted 5524, written 5261 |
| every notice about a process was provoked by an act | PASS | 20 notice(s): object_mismatch x20 |
| every event names the acting process | PASS | 5103 of 5103 carry InitiatingProcessFileName |
| FolderPath is always absolute | PASS | 0 relative |
| secret marker Telemetry... absent from every output byte | PASS |  |
| secret marker Telemetry... absent from every output byte | PASS |  |
| no secret marker in the sensor's own log | PASS | 8 line(s), 0 at debug level |
| no raw control bytes in the files | PASS |  |
| syslog carries the same events as the files | PASS | 5262 messages: 5262 identical, 0 shortened to fit, 0 bad, 0 missing.  |
| secret marker Telemetry... absent from syslog | PASS |  |
| secret marker Telemetry... absent from syslog | PASS |  |

## Events by ActionType

| ActionType | Events |
|---|---|
| BpfProgramLoaded | 1 |
| ConnectionFailed | 1 |
| ConnectionSuccess | 4 |
| CredentialsChanged | 29 |
| DirectoryCreated | 121 |
| DirectoryDeleted | 5 |
| FileAccessDenied | 93 |
| FileAttributesChanged | 5 |
| FileCapabilitiesChanged | 3 |
| FileCreated | 3874 |
| FileDeleted | 619 |
| FileModeChanged | 6 |
| FileModified | 159 |
| FileOpenedByHandle | 1 |
| FileOwnerChanged | 3 |
| FileRenamed | 3 |
| FileSystemMounted | 5 |
| FileSystemUnmounted | 5 |
| FileTimesChanged | 3 |
| HostnameChanged | 1 |
| InboundConnectionAccepted | 2 |
| IoUringCreated | 7 |
| ListeningConnectionCreated | 5 |
| LoginUidSet | 2 |
| MemfdCreated | 2 |
| NamespaceChanged | 6 |
| OperationDenied | 7 |
| ProcessCreated | 97 |
| ProcessExited | 136 |
| ProcessMemoryRead | 1 |
| ProcessMemoryWritten | 1 |
| ProcessSignaled | 13 |
| ProcessTraced | 4 |
| RawDeviceOpened | 1 |
| RawSocketCreated | 4 |
| RootDirectoryChanged | 2 |
| SensitiveFileRead | 4 |
| SensorDropped | 20 |
| SensorHeartbeat | 3 |
| SystemCall | 3 |
| UnixSocketConnected | 1 |

## Known gaps on this rung

- file_uring: FileCreated: io_uring: the programs about it do not run on this kernel (x4)
- file_uring: FileModified: io_uring: the programs about it do not run on this kernel (x2)
- file_uring: FileRenamed: io_uring: the programs about it do not run on this kernel
- file_uring: DirectoryCreated: io_uring: the programs about it do not run on this kernel
- file_uring: FileDeleted: io_uring: the programs about it do not run on this kernel (x2)
- file_uring: DirectoryDeleted: io_uring: the programs about it do not run on this kernel
- file_uring_ways: FileDeleted: io_uring: the programs about it do not run on this kernel (x2)
- file_uring_ways: FileCreated: io_uring: the programs about it do not run on this kernel (x4)
- file_uring_ways: DirectoryCreated: io_uring: the programs about it do not run on this kernel (x2)
- file_uring_denied: FileAccessDenied: io_uring: the programs about it do not run on this kernel (x3)
- file_uring_many: FileCreated: io_uring: the programs about it do not run on this kernel
- file_uring_many: FileDeleted: io_uring: the programs about it do not run on this kernel
- file_symlink: FileDeleted: deleted through a symlinked directory: the event has the name that was passed, not where the file was (needs the dentry: LSM or fentry rung)
- file_symlink: FileModeChanged: chmod follows a symlink to the file; the event names the link
- file_symlink: FileDeleted: deleted as link/../name: resolving '..' as text points at the wrong directory
- proc_args: ProcessCreated: argv beyond the first 4095 bytes is not captured (ArgvTruncated and ArgvBytes mark it)

## Known phantoms on this rung (events that should not exist)

- file_symlink: FileDeleted: delete logged under the symlink's name
- file_symlink: FileModeChanged: chmod logged under the symlink's name
- file_symlink: FileDeleted: delete logged for a path that never existed
- file_seccomp: FileDeleted: seccomp made unlink return 0 without running it (the file still exists). Closed by --verify-entry, or by hooking the operation instead of the syscall
- file_seccomp: ProcessTraced: ptrace(PTRACE_TRACEME) faked the same way
- file_fdswap: FileCreated: a create attributed to a process that only swapped in a descriptor it inherited
- file_toctou_str: FileDeleted: a delete logged for the file that is still there (x5)

## Phantoms this configuration closed

- file_toctou_str: FileDeleted: a delete logged for the file that is still there (x295)

## Skipped

- net_tcp: ConnectionSuccess: no IPv6 loopback
- net_mapped: ConnectionSuccess: no dual-stack listener
- kern_kmod: KernelModuleLoaded: this kernel has no loadable-module support
- net_udp: ConnectionSuccess: no UDP on this address family
- kern_time: SystemTimeChanged: only with YE_ACTS_LAB=1: it sets the clock
- file_rawdev: RawDeviceOpened: /dev/mem cannot be opened here

## Not expected: the sensor reports the program as not running on this kernel

- net_udp: ConnectionSuccess: three datagrams, one flow
- net_udp: ConnectionSuccess: the server's answer
- net_udp: ConnectionSuccess: write on a connected UDP socket
- net_dns: DnsQuery: sendto; the name in lower case
- net_dns: DnsQuery: sendmsg
- net_dns: DnsQuery: sendmmsg on a connected socket, as glibc does it
- net_dns: DnsQuery: the second message of the same call
- net_dns: DnsQuery: a name that cannot be read
- net_dns: ConnectionSuccess: something else that goes to port 53
- net_dns: DnsQuery: a query in crumbs
- logon_audit: LogonSuccess: the message is from this program, whatever it says
- logon_audit: LogonFailed: 
- logon_audit: UserAccountCreated: 
- logon_audit: PasswordChangeAttempt: 

