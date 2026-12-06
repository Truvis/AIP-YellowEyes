Finding 3. The v6 binaries through the rows of sensor-security/sensor-diagnostics.sh on a PID namespace of the sensor's own (a container started without the host's).
v6 has no --procfs option, so the rows that use it fail on the argument; the first three are the like-for-like comparison. The final build passes all of them (diagnostics.md).

| Check | Result | Detail |
|---|---|---|
| doctor in a PID namespace of its own: all four live tests pass by the kernel's number for the doctor, and one warning says where it runs and both ways out | FAIL | exit 1; live tests ok: 3; FAIL  live test: network     opened a TCP connection on loopback: no...; result: cannot run as it is (1 failed, 0 warnings) |
| the sensor in one: it says so at start and in every heartbeat, and its self-check passes by the kernel's number for it | FAIL | exit 0; heartbeat: PidNamespace , ProcLookups , self-checks passed 0 failed 0;  |
| a process of the host acts, and a process in the namespace has the same number: the event does not carry the wrong one's name | FAIL | host process 3357 (bash), namespace process 3357 (cw-decoy); the event names the actor 'cw-decoy' |
| the same with the host's /proc mounted and --procfs: the actor has its own name, read there | FAIL | the event names the actor -; heartbeat: PidNamespace , ProcLookups , self-checks passed  failed  |
| --procfs pointed at the namespace's own /proc: the first self-check notices, lookups stop, and it is not counted as a failed self-check | FAIL | the event names the actor -; ProcLookups , self-checks passed  failed ; says:  |
| --procfs on a directory that is no proc filesystem: exit 64 | FAIL | exit 2 (want 64); says: flag provided but not defined: -procfs |
| doctor in the namespace with --procfs: ready, and it checked the mount against the kernel's number for itself | FAIL | exit 2; ;     	wake the reader once this much is waiting (0: let the kernel decide per record) (default 65536) |
