# How much is written about the same work, kit v12 (2026-12-25)

Made with `exec-corpus/bench/volume.py --audit-rules 30-stig.rules`. The work is done once, with the profile `verbose`, and the records of the kernel side are kept; the daemon then reads them again with each profile, so every column is about the same activity. auditd ran at the same time with the example rules for the STIG that the audit project ships. Only what the work itself did is counted, by the tree of its processes. "gzipped": the events of one row compressed on their own.

| Work | minimal | balanced | verbose, detail basic | verbose | auditd with the STIG rules |
|---|---|---|---|---|---|
| unpack 500 files and delete them | 1006 events, 758 KB (14 KB gzipped) | 1510 events, 1143 KB (21 KB gzipped) | 2514 events, 1961 KB (35 KB gzipped) | 2514 events, 2576 KB (43 KB gzipped) | 1502 events, 1100 KB |
| compile and link 10 C files | 74 events, 84 KB (4 KB gzipped) | 126 events, 115 KB (5 KB gzipped) | 138 events, 128 KB (6 KB gzipped) | 138 events, 158 KB (7 KB gzipped) | 16 events, 15 KB |
| 100 commands of a shell script | 101 events, 115 KB (4 KB gzipped) | 203 events, 159 KB (6 KB gzipped) | 203 events, 159 KB (6 KB gzipped) | 203 events, 194 KB (7 KB gzipped) | 0 events, 0 KB |
| 500 TCP connections, both ends | 1001 events, 870 KB (12 KB gzipped) | 1002 events, 870 KB (12 KB gzipped) | 1002 events, 870 KB (12 KB gzipped) | 1002 events, 1062 KB (15 KB gzipped) | 0 events, 0 KB |
| one event on average | 857 bytes | 824 bytes | 828 bytes | 1058 bytes | 752 bytes |
