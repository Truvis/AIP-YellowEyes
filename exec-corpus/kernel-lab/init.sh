#!/bin/sh
# init.sh: PID 1 of a kernel-lab guest. It sets up the least a sensor needs, runs one test and
# sends the results out over the console as base64 between two markers, because a console is the
# one device that every distribution's kernel has built in. run.py puts it into the initramfs.
# The variables it uses (MODE, SENSOR_ARGS, ACTS) come from /lab.env, written by run.py. MODE
# check does nothing beyond "ye-kern --check".
export PATH=/bin
/bin/busybox mkdir -p /proc /sys /dev /tmp /run /var/log /etc /root /out /usr/bin /usr/sbin /usr/lib /var/tmp /home/lab
/bin/busybox --install -s /bin
cp /bin/busybox /usr/bin/true       # the acts start this program by its path
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
mount -t tmpfs -o mode=1777 tmp /tmp; mount -t tmpfs run /run; mount -t tmpfs -o mode=0755 log /var/log
mkdir -p /dev/pts /dev/shm; mount -t devpts devpts /dev/pts; mount -t tmpfs shm /dev/shm
mount -t securityfs sec /sys/kernel/security 2>/dev/null
mount -t cgroup2 cg /sys/fs/cgroup 2>/dev/null || { mount -t tmpfs cg /sys/fs/cgroup; mkdir /sys/fs/cgroup/pids; mount -t cgroup -o pids pids /sys/fs/cgroup/pids; } 2>/dev/null
ip link set lo up; hostname lab-guest
echo 0123456789abcdef0123456789abcdef > /etc/machine-id
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\nyelloweye:x:990:990::/nonexistent:/bin/false\n' > /etc/passwd
printf 'root:x:0:\nyelloweye-logreaders:x:990:\n' > /etc/group
. /lab.env
echo "LAB-BOOT $(uname -r) $(uname -m)"
O=/out
{ uname -a; cat /proc/cmdline; ls -l /sys/kernel/btf/vmlinux; cat /sys/kernel/security/lockdown /sys/kernel/security/lsm; } > $O/kernel.txt 2>&1
/sensor/ye-kern --check --json > $O/check.json 2> $O/check.err; echo $? > $O/check.rc
# The other check, the one for a kernel that is not at hand, against this kernel: it has to agree.
[ -e /sys/kernel/btf/vmlinux ] && /sensor/ye-kern --check-btf /sys/kernel/btf/vmlinux --json > $O/checkbtf.json 2>> $O/check.err
case $MODE in
acts)
  mkdir -m 0750 /var/log/ev; mkdir -m 0700 /tmp/work
  export YE_ACTS_LAB=1        # this machine exists for the test: an act may set its clock
  # Everything the sensor can see, and nothing filtered: the acts are about what it sees.
  echo '{"profile": "verbose"}' > /etc/yelloweyed.json
  # What install.sh does on a kernel that cannot run the BPF programs.
  grep -q '"result":"proc_only"' $O/check.json && SENSOR_ARGS="$SENSOR_ARGS --fallback"
  # shellcheck disable=SC2086
  /sensor/yelloweyed --out-dir /var/log/ev --heartbeat 5s ${LAB_CONFIG---config /etc/yelloweyed.json} $SENSOR_ARGS 2> $O/sensor.err &
  SP=$!; n=0
  # Wait for the start heartbeat, the first line of the file. Only with what is built into the shell:
  # a program started here would run while the sensor is still learning which processes there are.
  mkfifo /tmp/nap; exec 9<>/tmp/nap
  while [ $n -lt 80 ]; do set -- /var/log/ev/events-*.json; [ -s "$1" ] && break; kill -0 $SP 2>/dev/null || break; read -t 1 -r _ <&9; n=$((n+1)); done
  date -u +%Y-%m-%dT%H:%M:%SZ > $O/run_start; sleep 1
  for a in ${ACTS:-$(/lab/ye-acts --list)}; do timeout 60 /lab/ye-acts /tmp/work "$a" >> $O/expect.jsonl 2>> $O/acts.err || echo "act $a exit $?" >> $O/acts.err; done
  sleep 3; kill -TERM $SP 2>/dev/null; wait $SP; echo $? > $O/sensor.rc
  cat /var/log/ev/events-*.json > $O/events.json 2>/dev/null ;;
script)
  sh /lab/guest.sh > $O/script.txt 2>&1; echo $? > $O/script.rc ;;
esac
dmesg | tail -n 60 > $O/dmesg.txt
dmesg -n 1 2>/dev/null
echo; echo "LAB-DATA-BEGIN"; tar -cz -C / out | base64; echo "LAB-DATA-END"
poweroff -f
