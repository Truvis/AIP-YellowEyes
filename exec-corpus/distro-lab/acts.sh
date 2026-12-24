#!/bin/bash
# acts.sh: what run.py does in a guest, as root, once the sensor runs: ordinary administration with
# the distribution's own tools. Each act leaves a word of its own (yelab...) that the check looks for.
# Every line is allowed to fail: a tool a distribution does not have is reported as "skipped" and the
# act is then not expected.
main() {
PEER=$1; PORT=$2
have() { command -v "$1" >/dev/null 2>&1; }
did() { echo "did $1"; }
T=/root/yelab; mkdir -p $T; cd $T

/bin/true yelab-exec "two words" && did exec
curl -s -o /dev/null -u yelab:s3cret-yelab "http://$PEER:$PORT/yelab"; have curl && did secret
echo x > $T/yelab-new && did create
echo y >> /etc/yelab-append; echo z >> /etc/yelab-append && did modify
mv $T/yelab-new $T/yelab-renamed && did rename
cp /bin/true $T/yelab-suid && chmod 4755 $T/yelab-suid && did chmod
rm -f $T/yelab-renamed && did delete
cat /etc/shadow > /dev/null && did secretfile
(exec 3<>"/dev/tcp/$PEER/$PORT") && did connect
getent hosts yelab-name.example.com; have getent && did dns
groupadd yelabgrp && did groupadd
useradd -m yelabusr && did useradd
# RHEL builds chpasswd without PAM, and it tells the audit system nothing. passwd does.
if passwd --help 2>&1 | grep -q -e --stdin; then echo 'Yelab-12345-x' | passwd --stdin yelabusr && did passwd
else echo 'yelabusr:Yelab-12345-x' | chpasswd && did passwd; fi
usermod -aG yelabgrp yelabusr && did addgroup
sudo -u nobody /bin/true yelab-sudo && did sudo
su -s /bin/sh yelabusr -c '/bin/true yelab-su' && did su
systemd-run --wait --unit=yelab-unit /bin/true yelab-unit-arg || systemd-run --unit=yelab-unit /bin/true yelab-unit-arg; did unit
mkdir -p /mnt/yelab && mount -t tmpfs yelab /mnt/yelab && did mount && umount /mnt/yelab
if modprobe -n dummy; then modprobe dummy && did module; rmmod dummy; fi
if have unshare; then unshare -m /bin/true yelab-ns && did namespace; fi
userdel -r yelabusr && did userdel
groupdel yelabgrp && did groupdel
rm -f /etc/yelab-append
sleep 2
}
# The script comes in on stdin: it is read to the end before the first program starts.
main "$@" 2>/dev/null </dev/null
