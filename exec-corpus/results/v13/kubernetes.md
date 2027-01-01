# The DaemonSets of kubernetes/ on a node, ref-0.9.0 (2027-01-01)

Made with `sudo python3 -I exec-corpus/telemetry/kubernetes.py` in the sandbox, whose kernel refuses the programs at functions of the kernel (UDP, audit messages, io_uring) inside and outside of a pod. The sandbox does not let a process lower its OOM score either, which the kubelet wants for every pod: here `runc` was started through a wrapper that leaves that one setting out. The runs on GitHub have neither limit.

```
ok   a node of Kubernetes on this host: vm    Ready   control-plane   0s    v1.34.4+k3s1   192.0.2.2   <none>   Ubuntu 24.04.5 LTS   6.18.44-fc-v5796   containerd://2.1.5-k3s1
ok   README.md: the images: yelloweye.bpf.o: OK
ok   the images are on the node
ok   README.md: the configuration of the shipper
ok   the secret is not in it
ok   README.md: the secret and the two DaemonSets: daemon set "yelloweye" successfully rolled out
ok   both run, on a node with a taint as well
ok   the sensor's log: yelloweyed: started: yelloweyed ref-0.9.0, ye-kern 0.7.0, Linux 6.18.44-fc-v5796, modules process,file,network,kernel,logon, snapshot full, output to files in /var/log/yelloweye
ok   no process has a capability left, all have a seccomp filter and cannot get more: {'yelloweyed': ('0', '10001', '0000000000000000', 'may have 000000e000000000'), 'ye-kern': ('0', '10001', '0000000000000000', 'may have 000000e000000000'), 'vector': ('10001', '10001', '0000000000000000', 'may have 0000000000000000')}
ok   the shipper is not root
ok   the event files: 640 0:10001
ok   what a program of the node does arrives at the collector, which wants the word from the Secret: 1056 events there
ok   with the container's ID from Kubernetes: a program of the pod
ok   with the container's ID from Kubernetes: kubectl exec
ok   with the container's ID from Kubernetes: a new file, by its path in the container
ok   with the container's ID from Kubernetes: a change of mode
ok   with the container's ID from Kubernetes: the password file read
ok   README.md: the pod for an event: default/yelab
ok   an event of the node has its name, its machine id, the account and the parent: {'DeviceName': 'vm', 'DeviceId': '86bc6de5ee66085fd19c8d780ef28d86', 'AccountName': 'root', 'InitiatingProcessFileName': 'python3.13'}
ok   the heartbeat: {'PidNamespace': 'host', 'ProcLookups': 'on', 'Snapshot': 'full', 'ProgramsMissing': 'ye_audit,ye_udp4,ye_udp6', 'ModulesMissing': '', 'KernelDropped': 0}
ok   the shipper's pod was replaced
ok   a sensor whose loader hangs is started again: ready for Kubernetes after 115 s, its first heartbeat seen after 115 s
ok   and what happens then arrives, through the new shipper
ok   nothing is missing between the first and the last event of each start: 1174 events, 0 of them twice, starts 3, holes 0
ok   another yelloweyed.json restarts the sensor with it
ok   README.md: removed. The sensor ended in order, and its files are still there: {'Reason': 'stop', 'files': 4}
Kubernetes v1.34.4+k3s1, 6.18.44-fc-v5796, no systemd, cgroup v1: 0 wrong
```
