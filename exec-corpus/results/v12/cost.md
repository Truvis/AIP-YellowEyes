# What recording costs, kit v12 (2026-12-25)

Made with `exec-corpus/bench/sensorbench.py --rounds 5 --scale 0.4`, also with `--audit-rules`, in three passes with all configurations in turn, on 4 processors of a virtual machine with kernel 6.18.44. The same loop of one operation runs with nothing, with auditd 3.1.2 (`flush = NONE`) and with the sensor. The workloads run with a login id, as most rules are about people who have logged in.

- "STIG rules": `30-stig.rules` as auditd ships it. "rules for about what Yelloweye reports": `exec-corpus/auditd/as-verbose.rules`.
- "without the limit for one process": `--rate 0`. As installed the sensor writes up to 500 events a second of one kind from one process after a burst of 2,000, and counts and reports the rest.
- While auditd is not the one that is measured, the rule `-a never,task` is loaded, as `replace-auditd.sh` leaves it.

## The operation itself

The fastest of 15 rounds.

| Operation | nothing | auditd, STIG rules | auditd, rules for about what Yelloweye reports | Yelloweye as installed | Yelloweye without the limit for one process | v11 as installed | v11 without the limit |
|---|---|---|---|---|---|---|---|
| a system call that does nothing (`getppid`) | 80 ns | 160 ns | 180 ns | 97 ns | 95 ns | 107 ns | 112 ns |
| `read` of one byte | 111 ns | 197 ns | 187 ns | 125 ns | 122 ns | 142 ns | 143 ns |
| `open` and `close` of a file | 550 ns | 915 ns | 925 ns | 762 ns | 703 ns | 745 ns | 764 ns |
| the same with `O_CREAT` | 567 ns | 971 ns | 16.0 µs | 832 ns | 826 ns | 851 ns | 872 ns |
| create and delete a file | 4.55 µs | 21.1 µs | 38.8 µs | 5.22 µs | 5.90 µs | 5.28 µs | 5.77 µs |
| a TCP connection to the same host | 10.4 µs | 11.2 µs | 21.5 µs | 11.4 µs | 11.9 µs | 11.6 µs | 12.4 µs |
| `fork`, `exit`, `wait` | 138 µs | 126 µs | 188 µs | 149 µs | 146 µs | 155 µs | 149 µs |
| start `/bin/true` | 1.24 ms | 1.15 ms | 1.43 ms | 1.17 ms | 1.28 ms | 1.34 ms | 1.26 ms |

## The programs that write it down

Processor time of `auditd`, or of `ye-kern` and `yelloweyed` together, for a million operations (the median of three passes), and events for one operation. The work of the kernel for auditd's records is in the table above.

| Operation | auditd, STIG rules | auditd, rules for about what Yelloweye reports | Yelloweye as installed | Yelloweye without the limit for one process | v11 as installed | v11 without the limit |
|---|---|---|---|---|---|---|
| a system call that does nothing (`getppid`) | 0 | 0 | 0 | 0 | 0 | 0 |
| `read` of one byte | 0 | 0 | 0 | 0 | 0 | 0 |
| `open` and `close` of a file | 0 | 0 | 0 | 0 | 0 | 0 |
| the same with `O_CREAT` | 0 | 36.3 s, 1 event | 0 | 0 | 0 | 0 |
| create and delete a file | 46.0 s, 1 event | 98.5 s, 2 events | 0.2 s, 0.053 events | 5.7 s, 2 events | 0.2 s, 0.053 events | 5.0 s, 2 events |
| a TCP connection to the same host | 0 | 63.2 s, 2 events | 0.8 s, 0.26 events | 4.8 s, 2 events | 1.0 s, 0.26 events | 4.2 s, 2 events |
| `fork`, `exit`, `wait` | 0 | 55.0 s, 1 event | 3.3 s, 1 event | 3.3 s, 1 event | 6.7 s, 1 event | 5.0 s, 1 event |
| start `/bin/true` | 0 | 208 s, 2 events | 16.7 s, 2 events | 16.7 s, 2 events | 15.0 s, 2 events | 13.3 s, 2 events |

## The daemon by itself

`go test -bench` over the same made-up records, the fastest of 8 runs.

| | v11 | v12 |
|---|---|---|
| The programs of the kernel side, added to a system call that is nobody's business (`getppid`) | 27 ns | 17 ns |
| The same, added to `open` and `close` of a file that is only read | 196 ns | 212 ns |
| Taking secrets out of a usual command line | 3.8 µs | 0.33 µs |
| A text into JSON | 75 ns | 50 ns |
| The daemon's whole work for one record | 1.71 µs | 1.91 µs |

The last row went up: a record is looked at for more now (limits for each column and member, names that must not break the JSON, more columns that rules can ask for).
