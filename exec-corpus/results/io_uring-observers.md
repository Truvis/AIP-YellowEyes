# io_uring vs observers (sandbox, kernel 6.18.44)

## uring_ops output
```
syscall open  -> 3
syscall connect -> 0
io_uring openat -> 4
io_uring connect -> 0
```

## bpftrace (uring.bt)
```
SYS_ENTER_OPENAT pid=2129 file=/etc/ld.so.cache
SYS_ENTER_OPENAT pid=2129 file=/lib/x86_64-linux-gnu/liburing.so.2
SYS_ENTER_OPENAT pid=2129 file=/lib/x86_64-linux-gnu/libc.so.6
SYS_ENTER_OPENAT pid=2129 file=/tmp/xc/fdir/plain-U00-MARK
SYS_ENTER_CONNECT pid=2129
INET_SOCK_SET_STATE SYN_SENT pid=2129 comm=uring_ops dport=47011
INET_SOCK_SET_STATE SYN_SENT pid=2129 comm=uring_ops dport=47011
```

## fanotify (fan_watch)
```
watching /tmp/xc/fdir
FAN_CREATE pid=2129 name=plain-U00-MARK
FAN_CREATE pid=2129 name=uring-U01-MARK
```
