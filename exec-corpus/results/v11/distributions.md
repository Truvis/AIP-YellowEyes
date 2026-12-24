# The one-line installer on whole distributions, kit v11 (2026-12-24)

Made with `exec-corpus/distro-lab/run.py --ship`: each image is the cloud image its publisher offers, compared with the publisher's checksum and started in QEMU (emulated, two processors), with its own kernel, systemd, sshd, PAM and SELinux or AppArmor. In it, the line of `INSTALL.md` installs the sensor and a shipper to a receiver on the host. Then programs, files, connections, logons and accounts have to be reported, the host is restarted, the line is run a second time as an update, and at the end everything is uninstalled.

How to read the columns:

- **What runs**: "fallback" is what kernels without BPF ring buffers or type information get: programs started, credentials and logons.
- **Runs as**: "root, then nothing" where the kernel gives the right to load these programs to root alone. The daemon gives up root and every capability after that, as everywhere.
- **auditd**: whether the image comes with it running. The sensor needs it nowhere.
- **Shipped**: events in the files at the end, and how many of them the receiver had.
- **Own syslog output**: the sensor's `tcp:` output, and its own socket of rsyslog where the image has rsyslog, set up as the documentation says.
- On Amazon Linux 2, sshd passes on the name of the client and not its address (`UseDNS yes`): the logon is reported with the name (`RemoteDeviceName`).

Some guests are from a second run. In the first, Ubuntu 24.04 and later refused rsyslog the socket (the documents have the two lines for AppArmor since), the disks of Amazon Linux and Oracle Linux were cut off by the lab, Arch waited for a clock from the network, and Fedora, on a busy host, did not find its own disk within 90 seconds of a restart.

| Image | Distribution | Kernel | systemd | What runs | Runs as | Security module | auditd | Checks | Acts reported | Logon and wrong password over ssh | Shipped | Own syslog output | Memory |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| al2 | Amazon Linux 2 | 5.10.276-277.1164.amzn2.x86_64 | 219 | everything | root, then nothing | SELinux disabled | runs | 38 of 38 | 22 of 22 | yes | 6277 of 6277 | TCP, rsyslog | 8 MiB |
| al2023 | Amazon Linux 2023.12.20261219 | 6.1.193-244.422.amzn2023.x86_64 | 252 | everything | its own account | SELinux permissive | runs | 38 of 38 | 22 of 22 | yes | 5597 of 5597 | TCP | 8 MiB |
| alma10 | AlmaLinux 10.3 (Mauve Lion) | 6.12.0-264.24.1.el10_3.x86_64 | 257 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 6638 of 6638 | TCP, rsyslog | 30 MiB |
| alma8 | AlmaLinux 8.10 (Cerulean Leopard) | 4.18.0-553.187.1.el8_10.x86_64 | 239 | everything | root, then nothing | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 6353 of 6353 | TCP, rsyslog | 12 MiB |
| alma9 | AlmaLinux 9.9 (Chartreuse Bobcat) | 5.14.0-741.27.1.el9_9.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 6475 of 6475 | TCP, rsyslog | 28 MiB |
| arch | Arch Linux | 7.3.8-arch1-1 | 262 | everything | its own account | none | not there | 38 of 38 | 22 of 22 | yes | 4952 of 4952 | TCP | 31 MiB |
| centos7 | CentOS Linux 7 (Core) | 3.10.0-1160.80.1.el7.x86_64 | 219 | processes, credentials, logons (fallback) | root, then nothing | SELinux enforcing | runs (passed to auditd only, and said so) | 17 of 17 | 3 of 3 | yes | 3493 of 3493 | TCP, rsyslog | 8 MiB |
| debian10 | Debian GNU/Linux 10 (buster) | 4.19.0-27-cloud-amd64 | 241 | processes, credentials, logons (fallback) | root, then nothing | AppArmor | not there (off, and said so) | 26 of 26 | 11 of 11 | yes | 2636 of 2636 | TCP, rsyslog | 9 MiB |
| debian11 | Debian GNU/Linux 11 (bullseye) | 5.10.0-46-cloud-amd64 | 247 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 3982 of 3982 | TCP, rsyslog | 14 MiB |
| debian12 | Debian GNU/Linux 12 (bookworm) | 6.1.0-59-cloud-amd64 | 252 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 4071 of 4071 | TCP | 11 MiB |
| debian12-arm | Debian GNU/Linux 12 (bookworm) | 6.1.0-59-cloud-arm64 | 252 | everything | root, then nothing | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 4205 of 4205 | TCP | 12 MiB |
| debian13 | Debian GNU/Linux 13 (trixie) | 6.12.122+deb13-cloud-amd64 | 257 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 4335 of 4335 | TCP | 28 MiB |
| fedora44 | Fedora Linux 44 (Cloud Edition) | 6.19.10-300.fc44.x86_64 | 259 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 5908 of 5908 | TCP | 25 MiB |
| leap156 | openSUSE Leap 15.6 | 6.4.0-150600.23.100-default | 254 | everything | its own account | AppArmor | runs | 38 of 38 | 22 of 22 | yes | 6431 of 6431 | TCP, rsyslog | 28 MiB |
| leap160 | openSUSE Leap 16.0 | 6.12.0-160000.42-default | 257 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 5698 of 5698 | TCP | 28 MiB |
| oracle9 | Oracle Linux Server 9.8 | 6.12.0-204.92.4.2.el9uek.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 6664 of 6664 | TCP, rsyslog | 31 MiB |
| rocky9 | Rocky Linux 9.9 (Blue Onyx) | 5.14.0-741.22.1.el9_9.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 38 of 38 | 22 of 22 | yes | 10192 of 10192 | TCP, rsyslog | 29 MiB |
| ubuntu1804 | Ubuntu 18.04.6 LTS | 4.15.0-212-generic | 237 | processes, credentials, logons (fallback) | root, then nothing | AppArmor | not there (off, and said so) | 26 of 26 | 11 of 11 | yes | 5861 of 5861 | TCP, rsyslog | 7 MiB |
| ubuntu2004 | Ubuntu 20.04.6 LTS | 5.4.0-216-generic | 245 | processes, credentials, logons (fallback) | its own account | AppArmor | not there (off, and said so) | 26 of 26 | 11 of 11 | yes | 5978 of 5978 | TCP, rsyslog | 7 MiB |
| ubuntu2204 | Ubuntu 22.04.5 LTS | 5.15.0-208-generic | 249 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 6556 of 6556 | TCP, rsyslog | 8 MiB |
| ubuntu2404 | Ubuntu 24.04.5 LTS | 6.8.0-155-generic | 255 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 6795 of 6795 | TCP, rsyslog | 25 MiB |
| ubuntu2404-arm | Ubuntu 24.04.5 LTS | 6.8.0-155-generic | 255 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 6506 of 6506 | TCP, rsyslog | 25 MiB |
| ubuntu2604 | Ubuntu 26.04.1 LTS | 7.0.0-48-generic | 259 | everything | its own account | AppArmor | not there | 38 of 38 | 22 of 22 | yes | 7229 of 7229 | TCP, rsyslog | 27 MiB |

23 images, 0 with a failure.
