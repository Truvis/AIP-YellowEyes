# What the kernels' tracepoints pass, and what the programs read

`dev/btf_tracepoints.py --table` over the same files as `core-audit.md`: the distinct argument lists of the seven tracepoints the programs attach to. The loader makes the same comparison at every start (`tp_args()` in `sensor/kern/cw-kern.c`) and leaves a program out when a kernel passes other arguments than the program reads.

| Tracepoint | The programs read | The kernel passes | Argument names in the kernel | Kernels | Verdict |
|---|---|---|---|---:|---|
| `sched_process_exec` | `(struct task_struct *, int, struct linux_binprm *)` | `(struct task_struct *, int, struct linux_binprm *)` | p, old_pid, bprm | 46 | ok |
| `sched_process_exec` | `(struct task_struct *, int, struct linux_binprm *)` | `absent` | p, old_pid, bprm | 1 | absent |
| `sched_process_fork` | `(struct task_struct *, struct task_struct *)` | `(struct task_struct *, struct task_struct *)` | parent, child | 46 | ok |
| `sched_process_fork` | `(struct task_struct *, struct task_struct *)` | `absent` | parent, child | 1 | absent |
| `sched_process_exit` | `(struct task_struct *)` | `(struct task_struct *)` | not recorded | 36 | ok |
| `sched_process_exit` | `(struct task_struct *)` | `(struct task_struct *, bool)` | p, group_dead | 10 | ok+1 |
| `sched_process_exit` | `(struct task_struct *)` | `absent` | not recorded | 1 | absent |
| `sys_enter` | `(struct pt_regs *, long)` | `(struct pt_regs *, long)` | regs, id | 46 | ok |
| `sys_enter` | `(struct pt_regs *, long)` | `absent` | regs, id | 1 | absent |
| `sys_exit` | `(struct pt_regs *, long)` | `(struct pt_regs *, long)` | regs, ret | 46 | ok |
| `sys_exit` | `(struct pt_regs *, long)` | `absent` | regs, ret | 1 | absent |
| `inet_sock_set_state` | `(struct sock *, int, int)` | `(struct sock *, int, int)` | sk, oldstate, newstate | 46 | ok |
| `inet_sock_set_state` | `(struct sock *, int, int)` | `absent` | sk, oldstate, newstate | 1 | absent |
| `module_load` | `(struct module *)` | `(struct module *)` | mod | 45 | ok |
| `module_load` | `(struct module *)` | `absent` | mod | 1 | absent |
| `module_load` | `(struct module *)` | `absent` | not recorded | 1 | absent |

The three places that state what the programs read (the programs, the loader, this tool) agree: ok    sys_exit               programs ['pt_regs', '8']; loader ['pt_regs', '8']; this file ['pt_regs', '8']
