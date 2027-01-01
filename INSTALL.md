# Installing Yelloweye

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash
```

That is all on a Linux host with systemd, x86_64 or arm64. It looks at the host first, installs the sensor as a service, starts it, and says whether it runs. Running it again updates it. [`get.sh`](get.sh) is about 260 lines, and [you do not have to pipe it into a shell](#without-piping-into-a-shell).

- [Before you start](#before-you-start): what the host needs, by distribution
- [What the line does](#what-the-line-does), and what you see
- [Options and examples](#options-and-examples)
- [After it](#after-it): is it running, where are the events, logons and auditing
- [Many hosts](#many-hosts): Ansible, cloud-init, images
- [Without piping into a shell](#without-piping-into-a-shell) · [Hosts without the internet](#hosts-without-the-internet) · [Without systemd](#without-systemd)
- [Updating](#updating) · [Removing](#removing) · [When it does not work](#when-it-does-not-work)

## Before you start

| What | Needed | Look with |
|---|---|---|
| Processor | x86_64 or aarch64 | `uname -m` |
| Kernel | Linux 5.8 or later, or RHEL 8.4 or later (4.18): everything is reported. Older ones down to 3.10: programs started, credentials and logons only, and from 3.16 on failed logons and accounts | `uname -r` |
| Type information of the kernel | `/sys/kernel/btf/vmlinux`. The distributions' kernels in the first group have it, with one exception we know of: Ubuntu's 5.8 for 20.04, which gets what older ones get | `ls /sys/kernel/btf/vmlinux` |
| Service manager | systemd 219 or later. [Without it](#without-systemd) the sensor runs too, and you start it yourself | `systemctl --version` |
| Rights | root, for the installation. The service then runs under an account of its own | |
| Tools | `curl` or `wget`, `tar`, `gzip`, `sha256sum`, `awk`, `sed`, `useradd`. Nothing has to be compiled, and no packages are installed | |
| Space | 60 MB for the kit in `/opt/yelloweye`, 10 MB in `/usr/local`, and room for the event files in `/var/log/yelloweye`: about 0.1 to 1 GB per day and host, three days of it (see [below](#options-and-examples)). With `--ship` 160 MB more in `/usr/local` | `df -h /opt /var/log` |
| Memory | 10 to 40 MB on the hosts below; the unit holds the service back above 384 MB | |
| Network | `raw.githubusercontent.com` and `codeload.github.com`, port 443, for the installation; with `--ship` also `packages.timber.io` (55 MB), and the destination. The sensor itself has none, by design | |
| Not needed | auditd (it can run beside it, or [make room for it](README.md#replacing-auditd)), kernel headers, a compiler, a package repository | |

`--check` looks at all of that and installs nothing (the kit is unpacked beside `/opt/yelloweye` for the time it takes):

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- --check
```

### By distribution

Each of these was started from its publisher's own cloud image, and the line above was run in it (the results are in [`exec-corpus/results/v12/distributions.md`](exec-corpus/results/v12/distributions.md)).

| Distribution | Kernel | systemd | What is reported | The service starts as | Security module |
|---|---|---|---|---|---|
| Ubuntu 18.04.6 | 4.15 | 237 | programs, credentials, logons; failed logons and accounts with `audit=1` | root, gives it up | AppArmor |
| Ubuntu 20.04.6 | 5.4 | 245 | programs, credentials, logons; failed logons and accounts with `audit=1` | its own account | AppArmor |
| Ubuntu 22.04.5 | 5.15 | 249 | every event type | its own account | AppArmor |
| Ubuntu 24.04.5 | 6.8 | 255 | every event type | its own account | AppArmor |
| Ubuntu 26.04.1 | 7.0 | 259 | every event type | its own account | AppArmor |
| Ubuntu 24.04.5 (arm64) | 6.8 | 255 | every event type | its own account | AppArmor |
| Debian 10 | 4.19 | 241 | programs, credentials, logons; failed logons and accounts with `audit=1` | root, gives it up | AppArmor |
| Debian 11 | 5.10 | 247 | every event type | its own account | AppArmor |
| Debian 12 | 6.1 | 252 | every event type | its own account | AppArmor |
| Debian 13 | 6.12 | 257 | every event type | its own account | AppArmor |
| Debian 12 (arm64) | 6.1 | 252 | every event type | root, gives it up | AppArmor |
| AlmaLinux 8.10 | 4.18 | 239 | every event type | root, gives it up | SELinux, enforcing |
| AlmaLinux 9.9 | 5.14 | 252 | every event type | its own account | SELinux, enforcing |
| AlmaLinux 10.3 | 6.12 | 257 | every event type | its own account | SELinux, enforcing |
| Rocky Linux 9.9 | 5.14 | 252 | every event type | its own account | SELinux, enforcing |
| Oracle Linux Server 9.8 | 6.12 | 252 | every event type | its own account | SELinux, enforcing |
| CentOS Linux 7 | 3.10 | 219 | programs, credentials, logons | root, gives it up | SELinux, enforcing |
| Fedora Linux 44 | 6.19 | 259 | every event type | its own account | SELinux, enforcing |
| Amazon Linux 2 | 5.10 | 219 | every event type | root, gives it up | none |
| Amazon Linux 2023.12.20261219 | 6.1 | 252 | every event type | its own account | SELinux, permissive |
| openSUSE Leap 15.6 | 6.4 | 254 | every event type | its own account | AppArmor |
| openSUSE Leap 16.0 | 6.12 | 257 | every event type | its own account | SELinux, enforcing |
| Arch Linux | 7.3 | 262 | every event type | its own account | none |

**SELinux and AppArmor** can stay as they are: nothing was denied under the policies these images come with. The programs lie in `/usr/local/libexec` for that reason: what a service starts from `/usr/local/lib` may not connect to anything under SELinux.

## What the line does

1. Looks at the processor, the kernel, systemd and the tools, and stops before it changes anything if one is missing.
2. Fetches the kit from GitHub and compares the two programs with the checksums in it.
3. Puts the kit into `/opt/yelloweye`, where only root can write, and runs [`sensor/install.sh`](sensor/install.sh) from there. That loads every kernel program once to see whether this kernel takes it, creates the account `yelloweye` and the group `yelloweye-logreaders`, installs the service, starts it, and does one harmless thing of each kind to see whether the event arrives.
4. With `--ship`, sets up the way to a SIEM or a bucket ([`shipping/README.md`](shipping/README.md)).

On Debian 12, with `--ship http`, it says (some lines left out):

```text
yelloweye: host: x86_64, Linux 6.1.0-59-cloud-amd64, Debian GNU/Linux 12 (bookworm), systemd 252
yelloweye: kit: yelloweyed ref-0.9.0, ye-kern 0.7.0, checksums match
ship: http: the settings are complete
install: binaries match bin/SHA256SUMS (the build the kit was tested with)
install: checking this host (bin/yelloweyed --doctor):
install:   yelloweyed ref-0.9.0 doctor
install:     ok    kernel                 Linux 6.1.0-59-cloud-amd64
install:     ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
install:     ok    loader                 /opt/yelloweye/sensor/bin/ye-kern, version 0.7.0
install:     ok    kernel programs        every program loads on this kernel (nothing was attached); startup snapshot: full
install:     info  auditing               switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported
install:                                  -> 'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed
install:     ok    live test: process     started a program: the event arrived
install:     ok    live test: file        created and deleted a file: the event arrived
install:     ok    live test: network     opened a TCP connection on loopback: the event arrived
install:     ok    live test: kernel      created a memfd: the event arrived
install:   result: ready (0 failed, 0 warnings)
install:   yelloweyed: started: yelloweyed ref-0.9.0, ye-kern 0.7.0, Linux 6.1.0-59-cloud-amd64, modules process,file,network,kernel,logon, snapshot full, output to files in /var/log/yelloweye
install: yelloweyed is running. Events are written to /var/log/yelloweye/events-YYYYMMDDHH.json; '/usr/local/libexec/yelloweye/yelloweyed --doctor' as root tests it end to end.
ship: vector: 0.60.0 installed in /usr/local/libexec/yelloweye-ship, checksum matches
ship: yelloweye-ship@http runs: from /var/log/yelloweye to Any collector that takes JSON lines over HTTP: Cribl, Sumo Logic, Panther, Logstash, Fluentd, Vector
ship: delivered: the destination has confirmed the first 1134561 bytes of events
yelloweye: done. Look at the events:   sudo sh -c 'tail -f /var/log/yelloweye/events-*.json'
yelloweye: what is logged, and how:    /etc/yelloweye/yelloweyed.json (then: systemctl restart yelloweyed)
yelloweye: is everything all right?    sudo /usr/local/libexec/yelloweye/yelloweyed --doctor
```

What is on the host afterwards:

| Where | What |
|---|---|
| `/usr/local/libexec/yelloweye/` | `yelloweyed`, the daemon, and `ye-kern`, the loader of the kernel programs |
| `/etc/yelloweye/yelloweyed.json` | [The configuration](README.md#configuration). It is yours: no later run changes it |
| `/var/log/yelloweye/` | The event files, one an hour, for root and the group `yelloweye-logreaders` |
| `yelloweyed.service` | The service, with drop-ins only where this host needs them |
| `/opt/yelloweye/` | The kit: installer, shipper, documentation, the Sentinel side |
| `yelloweye-audit.service`, `/etc/yelloweye/auditd-before` | Only with `--replace-auditd`: what keeps auditing on without rules, and what `--uninstall` needs to bring auditd back |

## Options and examples

Options go behind `bash -s --`. `ye` stands for the line with the URL:

```bash
ye() { curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- "$@"; }
```

| You want | Run |
|---|---|
| Less: programs, connections, logons, new files, the rare things (not: changes to files that are there already) | `ye --profile minimal` |
| Most of it, and about half the volume (as installed it is `verbose`: everything it can see) | `ye --profile balanced` |
| It in the place of auditd: configured from the audit rules of the host, auditd stopped ([what that means](README.md#replacing-auditd); `--check` shows it first) | `ye --replace-auditd` |
| The event files kept for a week (default: 72 hours; `0`: for ever) | `ye --keep-hours 168` |
| Your own configuration | `ye --config ./yelloweyed.json`, or `--config https://config.example.com/yelloweyed.json` |
| Another configuration on a host that has one (the old one is kept beside it) | `ye --replace-config --config ./yelloweyed.json` |
| The events in S3 | `ye --ship s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1` |
| The events in Splunk, the token from a file | `ye --ship splunk --env-file /root/splunk.env` |
| A version you have chosen: a tag, a branch or a commit | `ye --ref 0123abcd...` |
| Through a proxy | `curl -x http://proxy:3128 -fsSL https://.../get.sh \| sudo https_proxy=http://proxy:3128 bash` |

`--profile` and `--keep-hours` are for the first installation: on a host that has a configuration they say so and change nothing. There, edit `/etc/yelloweye/yelloweyed.json` and restart the service, or add `--replace-config`, which starts again from the default with these two put in and keeps the old file beside it.

The profiles, every event type and the filters are in the [main README](README.md#configuration). A configuration is checked before anything is changed; one with a mistake in it installs nothing.

## After it

```bash
systemctl status yelloweyed
sudo /usr/local/libexec/yelloweye/yelloweyed --doctor           # tests the running service from end to end
sudo sh -c 'tail -f /var/log/yelloweye/events-*.json'       # quoted: your own shell may not look into the directory
```

To let an account read the events, put it into the group: `sudo usermod -aG yelloweye-logreaders NAME`. The files have command lines, account names and addresses in them, so that should be the log agent and few others.

**Logons and auditing.** Programs such as sshd, sudo, su, passwd and useradd report what they do to the kernel's audit system. The sensor reads those messages where they enter the kernel, so auditing does not have to be switched on, and auditd is not needed. (Stock Debian and Ubuntu have it switched off.) Only on kernels that cannot run the BPF programs is it different: there the doctor says `WARN auditing`, and the kernel parameter `audit=1`, or `auditctl -e 1` until the next start, brings failed logons and changes of accounts. Before Linux 3.16 (RHEL and CentOS 7) nothing does: the kernel gives these messages to auditd alone, and a logon is reported from its new session number, without the address.

**Containers.** Install the sensor on the host, once. It sees the processes in all containers of the host, with `ContainerId`. Where only the cluster can change the nodes, there are [DaemonSets for Kubernetes](kubernetes/README.md).

## Many hosts

The line can be run again at any time, so it fits every tool that runs commands. For all hosts to get the same, put one commit into the URL and into `--ref`: the first is the installer, the second the kit. Without it, both come from `main` as it is at that moment.

| It ends with | When |
|---|---|
| 0 | The sensor runs, and so does what `--ship` asked for |
| 1 | The sensor is not installed, or does not run. It says why. After `--uninstall`: something could not be removed |
| 3 | The sensor runs, and the destination of `--ship` has not confirmed any events yet. A host that is set up before its bucket exists gives a 3: the shipper goes on trying |
| 4 | The sensor runs, and the shipper could not be set up, or not be updated. It says why |
| 5 | The sensor runs, and with `--replace-auditd`: not in the place of auditd. It says why; auditd runs as before, unless it says otherwise |

```yaml
# Ansible
- name: Yelloweye
  hosts: linux
  become: true
  tasks:
    - name: Fetch the installer
      ansible.builtin.get_url:
        url: "https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/{{ yelloweye_ref }}/get.sh"     # a commit, or main
        dest: /root/yelloweye-get.sh
        mode: "0700"
    - name: Our configuration
      ansible.builtin.copy: {src: yelloweyed.json, dest: /root/yelloweyed.json, mode: "0600"}
    - name: Install or update
      ansible.builtin.command: bash /root/yelloweye-get.sh --ref {{ yelloweye_ref }} --replace-config --config /root/yelloweyed.json
      register: yelloweye
      changed_when: true
      failed_when: yelloweye.rc not in [0, 3]          # with 4 the sensor runs, and the shipper needs you
```

```yaml
#cloud-config
runcmd:
  - [sh, -c, "curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | bash -s -- --profile minimal --ship s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1"]
```

**Images.** Install into the image as on a host, then stop the service and empty `/var/log/yelloweye` before you seal it. Every start of the sensor has an ID of its own (`SensorBootId`), so clones do not get in each other's way. `DeviceId` is `/etc/machine-id`: empty that file too (`: > /etc/machine-id`), or all clones are one device.

**First a few, then all.** Run it on some hosts for a day with the default profile, look which event types are most of the volume, and write filters for what you know. The [example queries](README.md#example-queries) and [`shipping/consumers/duckdb.sql`](shipping/consumers/duckdb.sql) show the first.

## Without piping into a shell

Piping a script into a root shell means trusting whoever can change it at that moment. To see what you run, and to run what you have seen:

```bash
git clone https://github.com/Truvis/AIP-YellowEyes.git && cd AIP-YellowEyes
less get.sh sensor/install.sh
sudo bash get.sh --source .
```

The checksums in `sensor/bin/SHA256SUMS` show that a download is whole. They come from the same place as the programs, so they do not show who made them. For that, build them yourself: [Building from source](README.md#building-from-source) gives the same files, byte for byte, with the toolchain in `sensor/bin/BUILDINFO`.

## Hosts without the internet

On a machine with the internet:

```bash
curl -fsSL -o yelloweye.tar.gz https://codeload.github.com/Truvis/AIP-YellowEyes/tar.gz/main
tar -xzf yelloweye.tar.gz --strip-components=1 --wildcards '*/get.sh'
sha256sum yelloweye.tar.gz
```

Carry both files over, or put them on a web server of your own, and on the host:

```bash
sudo bash get.sh --source ./yelloweye.tar.gz --sha256 <what sha256sum said>
sudo bash get.sh --source https://mirror.example.com/yelloweye.tar.gz --sha256 <the same>
```

For `--ship` the host also needs the archive of Vector ([Running it](shipping/README.md#running-it) has its name and address):

```bash
sudo bash get.sh --source ./yelloweye.tar.gz --ship s3 --set S3_BUCKET=my-logs --set VECTOR_URL=/root/vector-0.60.0-x86_64-unknown-linux-musl.tar.gz
```

## Without systemd

The sensor needs no service manager; `install.sh` and the unit do. As root, in the unpacked kit:

```bash
install -d /usr/local/libexec/yelloweye /etc/yelloweye
install -m 0755 sensor/bin/yelloweyed sensor/bin/ye-kern /usr/local/libexec/yelloweye/        # arm64: sensor/bin/aarch64/
install -m 0644 sensor/yelloweyed.json /etc/yelloweye/
groupadd --system yelloweye-logreaders
useradd --system --gid yelloweye-logreaders --no-create-home --shell /usr/sbin/nologin yelloweye
install -d -o yelloweye -g yelloweye-logreaders -m 0750 /var/log/yelloweye
/usr/local/libexec/yelloweye/yelloweyed --doctor --config /etc/yelloweye/yelloweyed.json
```

Then let your init system start this, and start it again when it ends with 1 or 2 ([exit codes](README.md#exit-codes)). It gives the sensor what the unit gives it: its own account and three capabilities, and no way to more.

```bash
setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups \
  --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read \
  --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs \
  /usr/local/libexec/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye
```

Linux before 5.11 counts the kernel programs against the limit for locked memory: there, `ulimit -l unlimited` comes first, as root. `setpriv` is part of util-linux; the one of BusyBox (Alpine) does not know these options, so install `setpriv` there, or start the sensor as root: it gives up what it does not need. What is missing without the unit is its sandbox. The programs are static and do not mind musl.

Where the doctor says that the kernel cannot run the BPF programs, add `--fallback`, and in the three lists of capabilities `+net_admin,+sys_ptrace` in the place of `+bpf,+perfmon`.

## Updating

Run the line again. It replaces the kit, the programs and the unit, restarts the service, and leaves the configuration alone (when the default has changed since, the new one is put beside it as `yelloweyed.json.new`). A shipper on the host is updated as well: its program, its unit and Vector, without asking for a setting or a secret, and only what was running is started again. The events of the seconds in between are missing, and the heartbeats before and after say so.

After an update of the kernel nothing has to be done: the programs adapt themselves at every start. After an update of the *distribution*, run the line again: it takes back what only the old one needed.

## Removing

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- --uninstall
```

The sensor's configuration, the event files and the accounts stay. The shipper goes with its settings, secrets and position: set it up again and it sends all the event files there are. To remove those too: `sudo rm -r /etc/yelloweye /var/log/yelloweye && sudo userdel yelloweye && sudo groupdel yelloweye-logreaders`.

## When it does not work

`sudo /usr/local/libexec/yelloweye/yelloweyed --doctor` (or, when nothing is installed yet, `sudo /opt/yelloweye/sensor/bin/yelloweyed --doctor`) says what is wrong and what to do about it. What it can say, and more, is in [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md).

| The installer says | What to do |
|---|---|
| `this kernel cannot run the BPF programs` | It goes on, with programs and logons only. A newer kernel of the same distribution gives the rest: Ubuntu 20.04 `linux-generic-hwe-20.04`, Debian 10 `linux-image-5.10-amd64` from backports |
| `the service will start as root` | systemd before 246 cannot give an account the capabilities it takes (RHEL 8, Ubuntu 20.04), or this kernel gives kprobes to root only (RHEL 8, and Debian and Ubuntu on arm64 before Linux 6.4). The sensor gives up what it does not need once it runs |
| `cannot fetch ...` | A proxy (above), or [no internet](#hosts-without-the-internet) |
| `the binaries do not match` | A damaged download, or somebody changed it. Nothing was installed |
| `PID 1 is not systemd` | A container, WSL without systemd, or another init system: [Without systemd](#without-systemd) |
