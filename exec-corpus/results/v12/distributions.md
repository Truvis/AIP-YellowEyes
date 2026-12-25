# The one-line installer on whole distributions, kit v12 (2026-12-25)

Made with `exec-corpus/distro-lab/run.py --ship`: each image is the cloud image its publisher offers, compared with the publisher's checksum and started in QEMU (emulated, two processors), with its own kernel, systemd, sshd, PAM and SELinux or AppArmor. In it, the line of `INSTALL.md` installs the sensor and a shipper to a receiver on the host. Then programs, files, connections, logons and accounts have to be reported, the host is restarted, the line is run a second time as an update, and at the end everything is uninstalled.

How to read the columns:

- **What runs**: "fallback" is what kernels without BPF ring buffers or type information get: programs started, credentials and logons.
- **Runs as**: "root, then nothing" where the kernel gives the right to load these programs to root alone. The daemon gives up root and every capability after that, as everywhere.
- **auditd**: whether the image comes with it running. The sensor needs it nowhere.
- **Shipped**: events in the files at the end, and how many of them the receiver had.
- **Own syslog output**: the sensor's `tcp:` output, and its own socket of rsyslog where the image has rsyslog, set up as the documentation says.
- On Amazon Linux 2, sshd passes on the name of the client and not its address (`UseDNS yes`): the logon is reported with the name (`RemoteDeviceName`).

| Image | Distribution | Kernel | systemd | What runs | Runs as | Security module | auditd | Checks | Acts reported | Logon and wrong password over ssh | Shipped | Own syslog output | Memory |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| al2 | Amazon Linux 2 | 5.10.276-277.1164.amzn2.x86_64 | 219 | everything | root, then nothing | SELinux disabled | runs | 45 of 45 | 29 of 29 | yes | 9294 of 9294 | TCP, rsyslog | 13 MiB |
| al2023 | Amazon Linux 2023.12.20261219 | 6.1.193-244.422.amzn2023.x86_64 | 252 | everything | its own account | SELinux permissive | runs | 45 of 45 | 29 of 29 | yes | 7308 of 7308 | TCP | 13 MiB |
| alma10 | AlmaLinux 10.3 (Mauve Lion) | 6.12.0-264.24.1.el10_3.x86_64 | 257 | everything | its own account | SELinux enforcing | runs | 44 of 44 | 28 of 28 | yes | 7538 of 7538 | TCP, rsyslog | 34 MiB |
| alma8 | AlmaLinux 8.10 (Cerulean Leopard) | 4.18.0-553.187.1.el8_10.x86_64 | 239 | everything | root, then nothing | SELinux enforcing | runs | 47 of 47 | 31 of 31 | yes | 9020 of 9020 | TCP, rsyslog | 17 MiB |
| alma9 | AlmaLinux 9.9 (Chartreuse Bobcat) | 5.14.0-741.27.1.el9_9.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 46 of 46 | 30 of 30 | yes | 8229 of 8229 | TCP, rsyslog | 34 MiB |
| arch | Arch Linux | 7.3.8-arch1-1 | 262 | everything | its own account | none | not there | 46 of 46 | 30 of 30 | yes | 8197 of 8197 | TCP | 32 MiB |
| centos7 | CentOS Linux 7 (Core) | 3.10.0-1160.80.1.el7.x86_64 | 219 | processes, credentials, logons (fallback) | root, then nothing | SELinux enforcing | runs (passed to auditd only, and said so) | 17 of 17 | 3 of 3 | yes | 3240 of 3240 | TCP, rsyslog | 10 MiB |
| debian10 | Debian GNU/Linux 10 (buster) | 4.19.0-27-cloud-amd64 | 241 | processes, credentials, logons (fallback) | root, then nothing | AppArmor | not there (off, and said so) | 27 of 27 | 12 of 12 | yes | 2395 of 2395 | TCP, rsyslog | 11 MiB |
| debian11 | Debian GNU/Linux 11 (bullseye) | 5.10.0-46-cloud-amd64 | 247 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 5045 of 5045 | TCP, rsyslog | 21 MiB |
| debian12 | Debian GNU/Linux 12 (bookworm) | 6.1.0-59-cloud-amd64 | 252 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 5119 of 5119 | TCP | 17 MiB |
| debian12-arm | Debian GNU/Linux 12 (bookworm) | 6.1.0-59-cloud-arm64 | 252 | everything | root, then nothing | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 5087 of 5087 | TCP | 16 MiB |
| debian13 | Debian GNU/Linux 13 (trixie) | 6.12.122+deb13-cloud-amd64 | 257 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 4800 of 4800 | TCP | 34 MiB |
| fedora44 | Fedora Linux 44 (Cloud Edition) | 6.19.10-300.fc44.x86_64 | 259 | everything | its own account | SELinux enforcing | runs | 47 of 47 | 31 of 31 | yes | 7767 of 7767 | TCP | 28 MiB |
| leap156 | openSUSE Leap 15.6 | 6.4.0-150600.23.100-default | 254 | everything | its own account | AppArmor | runs | 45 of 45 | 29 of 29 | yes | 7716 of 7716 | TCP, rsyslog | 34 MiB |
| leap160 | openSUSE Leap 16.0 | 6.12.0-160000.42-default | 257 | everything | its own account | SELinux enforcing | runs | 46 of 46 | 30 of 30 | yes | 6491 of 6491 | TCP | 34 MiB |
| oracle9 | Oracle Linux Server 9.8 | 6.12.0-204.92.4.2.el9uek.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 47 of 47 | 31 of 31 | yes | 7806 of 7806 | TCP, rsyslog | 34 MiB |
| rocky9 | Rocky Linux 9.9 (Blue Onyx) | 5.14.0-741.22.1.el9_9.x86_64 | 252 | everything | its own account | SELinux enforcing | runs | 46 of 46 | 30 of 30 | yes | 12852 of 12852 | TCP, rsyslog | 38 MiB |
| ubuntu1804 | Ubuntu 18.04.6 LTS | 4.15.0-212-generic | 237 | processes, credentials, logons (fallback) | root, then nothing | AppArmor | not there (off, and said so) | 27 of 27 | 12 of 12 | yes | 5340 of 5340 | TCP, rsyslog | 10 MiB |
| ubuntu2004 | Ubuntu 20.04.6 LTS | 5.4.0-216-generic | 245 | processes, credentials, logons (fallback) | its own account | AppArmor | not there (off, and said so) | 27 of 27 | 12 of 12 | yes | 5467 of 5467 | TCP, rsyslog | 10 MiB |
| ubuntu2204 | Ubuntu 22.04.5 LTS | 5.15.0-208-generic | 249 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 7722 of 7722 | TCP, rsyslog | 13 MiB |
| ubuntu2404 | Ubuntu 24.04.5 LTS | 6.8.0-155-generic | 255 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 7883 of 7883 | TCP, rsyslog | 30 MiB |
| ubuntu2404-arm | Ubuntu 24.04.5 LTS | 6.8.0-155-generic | 255 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 8130 of 8130 | TCP, rsyslog | 30 MiB |
| ubuntu2604 | Ubuntu 26.04.1 LTS | 7.0.0-48-generic | 259 | everything | its own account | AppArmor | not there | 43 of 43 | 27 of 27 | yes | 7910 of 7910 | TCP, rsyslog | 30 MiB |

23 images, 0 with a failure.
