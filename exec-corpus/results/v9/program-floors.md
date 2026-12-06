| Program | Kind | Kernel functions it calls (newest first) | Needs | Promised from |
|---|---|---|---|---|
| `ye_exec` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_user (5.5), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_exit` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_fork` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_kmod` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), get_current_task (4.8), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_snap` | sleepable iterator | copy_from_user_task (5.18), ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.18 | 5.18 |
| `ye_snap_lite` | iterator | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_sys_enter` | tracepoint with typed arguments | task_storage_get (5.11), get_current_task_btf (5.11), map_lookup_elem (3.19) | 5.11 | 5.11 |
| `ye_sys_exit` | tracepoint with typed arguments | task_storage_get (5.11), get_current_task_btf (5.11), ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_user_str (5.5), probe_read_kernel_str (5.5), get_current_task (4.8), ktime_get_ns (4.1), map_lookup_elem (3.19), map_update_elem (3.19) | 5.11 | 5.11 |
| `ye_tcp_state` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), get_current_task (4.8), map_lookup_elem (3.19), map_update_elem (3.19), map_delete_elem (3.19) | 5.8 | 5.8 |
